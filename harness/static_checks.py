"""Narrow, artifact-level checks of compiled AndroidManifest attributes.

These checks compare explicit APK declarations with an approved policy. They do
not determine effective runtime behavior or assess an entire MASVS control.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from .artifact import ArtifactError, inspect_apk, sdk_root, sha256_file


class StaticCheckError(RuntimeError):
    pass


AAPT2_BUILD_TOOLS_VERSION = "36.0.0"
AAPT2_VERSION = "Android Asset Packaging Tool (aapt) 2.20-13193326"
MAX_DUMP_BYTES = 2_000_000
CHECK_IDS = {
    "debuggable": "ORG-APK-MANIFEST-DEBUGGABLE",
    "allowBackup": "ORG-APK-MANIFEST-ALLOW-BACKUP",
    "usesCleartextTraffic": "ORG-APK-MANIFEST-CLEARTEXT",
}
_APPLICATION = re.compile(r"^\s*E: application(?:\s|$)")
_ELEMENT = re.compile(r"^\s*E: ")
_ATTRIBUTE = re.compile(
    r"^\s*A: (?:android:|http://schemas\.android\.com/apk/res/android:)"
    r"(?P<name>[A-Za-z][A-Za-z0-9]*)"
    r"(?:\(0x[0-9a-fA-F]+\))?=(?P<value>.*)$"
)
_RESOURCE_REF = re.compile(r"@(?P<id>0x[0-9a-fA-F]{8})\b")
_RESOURCE_ENTRY = re.compile(r"^\s*resource\s+(?P<id>0x[0-9a-fA-F]{8})\s+(?P<type>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:\s|$)")
_RESOURCE_FILE = re.compile(r"^\s*\([^)]*\)\s+\(file\)\s+(?P<path>\S+)\s+type=XML(?:\s|$)")
_XML_ELEMENT = re.compile(r"^(?P<indent>\s*)E:\s+(?P<name>[A-Za-z][A-Za-z0-9-]*)(?:\s|$)")
_XML_ATTRIBUTE = re.compile(r"^\s*A:\s+(?P<name>[A-Za-z][A-Za-z0-9-]*)=(?P<value>.*)$")


def _pinned_aapt2() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    path = sdk_root() / "build-tools" / AAPT2_BUILD_TOOLS_VERSION / ("aapt2" + suffix)
    if not path.is_file():
        raise StaticCheckError(
            f"Pinned aapt2 build-tools {AAPT2_BUILD_TOOLS_VERSION} is missing: {path}"
        )
    return path.resolve()


def _run_aapt2(arguments: list[str], *, timeout: int = 20) -> str:
    try:
        completed = subprocess.run(
            arguments, capture_output=True, check=False, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StaticCheckError(f"aapt2 collection failed: {type(exc).__name__}") from exc
    if len(completed.stdout) > MAX_DUMP_BYTES or len(completed.stderr) > MAX_DUMP_BYTES:
        raise StaticCheckError("aapt2 output exceeds the 2 MB inspection limit")
    if completed.returncode:
        error = completed.stderr.decode("utf-8", errors="replace")[:500]
        raise StaticCheckError(f"aapt2 exited {completed.returncode}: {error}")
    return (completed.stdout + completed.stderr).decode("utf-8", errors="replace")


def _parse_boolean(raw: str) -> bool | None:
    value = raw.split(" (Raw:", 1)[0].strip().lower()
    if value in {"true", "1", "-1", "0xffffffff"}:
        return True
    if value in {"false", "0", "0x0", "0x00000000"}:
        return False
    match = re.fullmatch(r"\(type 0x12\)(0x[0-9a-f]+)", value)
    if match:
        number = int(match.group(1), 16)
        if number == 0:
            return False
        if number in {1, 0xFFFFFFFF}:
            return True
    return None


def parse_application_attributes(xmltree: str) -> dict[str, list[str]]:
    """Read only direct application attributes, excluding nested components."""
    if len(xmltree.encode("utf-8")) > MAX_DUMP_BYTES:
        raise StaticCheckError("Manifest dump exceeds the 2 MB inspection limit")
    applications = 0
    inside = False
    attributes: dict[str, list[str]] = {}
    for line in xmltree.splitlines():
        if _APPLICATION.match(line):
            applications += 1
            inside = True
            continue
        if inside and _ELEMENT.match(line):
            inside = False
        if not inside:
            continue
        match = _ATTRIBUTE.match(line)
        if match:
            attributes.setdefault(match.group("name"), []).append(match.group("value"))
    if applications != 1:
        raise StaticCheckError(f"Expected one <application> element, observed {applications}")
    return attributes


def _network_config_resource_path(resource_dump: str, resource_id: str) -> str:
    """Resolve one compiled XML resource ID without guessing from its name."""
    if len(resource_dump.encode("utf-8")) > MAX_DUMP_BYTES:
        raise StaticCheckError("Resource table dump exceeds the 2 MB inspection limit")
    in_entry = False
    paths: set[str] = set()
    for line in resource_dump.splitlines():
        entry = _RESOURCE_ENTRY.match(line)
        if entry:
            in_entry = (entry.group("id").lower() == resource_id.lower()
                        and entry.group("type").startswith("xml/"))
            continue
        if in_entry:
            file_entry = _RESOURCE_FILE.match(line)
            if file_entry:
                paths.add(file_entry.group("path"))
    if len(paths) != 1:
        raise StaticCheckError("Network Security Config resource ID has no unique XML file")
    path = next(iter(paths))
    if not re.fullmatch(r"res/xml(?:-[A-Za-z0-9]+)?/[A-Za-z0-9_.-]+\.xml", path):
        raise StaticCheckError("Network Security Config resource path is unsupported")
    return path


def parse_network_security_config(xmltree: str) -> dict[str, Any]:
    """List explicit compiled NSC declarations, without inferring runtime traffic."""
    if len(xmltree.encode("utf-8")) > MAX_DUMP_BYTES:
        raise StaticCheckError("Network Security Config dump exceeds the 2 MB inspection limit")
    stack: list[tuple[int, str]] = []
    roots = 0
    cleartext: list[dict[str, Any]] = []
    user_anchors: list[dict[str, Any]] = []
    for line in xmltree.splitlines():
        element = _XML_ELEMENT.match(line)
        if element:
            depth = len(element.group("indent"))
            while stack and stack[-1][0] >= depth:
                stack.pop()
            name = element.group("name")
            if not stack:
                if name != "network-security-config":
                    raise StaticCheckError("Compiled XML is not a Network Security Config")
                roots += 1
            stack.append((depth, name))
            continue
        attribute = _XML_ATTRIBUTE.match(line)
        if not attribute or not stack:
            continue
        names = [name for _, name in stack]
        scope = "debug-overrides" if "debug-overrides" in names else (
            "domain-config" if "domain-config" in names else (
                "base-config" if "base-config" in names else "other"
            )
        )
        if attribute.group("name") == "cleartextTrafficPermitted" and names[-1] in {"base-config", "domain-config"}:
            value = _parse_boolean(attribute.group("value"))
            if value is None:
                raise StaticCheckError("Network Security Config cleartext value is not a boolean")
            cleartext.append({"scope": scope, "value": value})
        elif (attribute.group("name") == "src" and names[-1] == "certificates"
              and "trust-anchors" in names):
            source = attribute.group("value").split(" (Raw:", 1)[0].strip().strip('"')
            if source == "user":
                user_anchors.append({"scope": scope})
    if roots != 1:
        raise StaticCheckError(f"Expected one Network Security Config root, observed {roots}")
    candidates = [
        {"kind": "CLEARTEXT_PERMITTED", "scope": item["scope"]}
        for item in cleartext if item["value"] is True
    ]
    candidates.extend(
        {"kind": "USER_CA_TRUST", "scope": item["scope"]}
        for item in user_anchors if item["scope"] != "debug-overrides"
    )
    return {
        "cleartext_declarations": cleartext,
        "user_trust_anchor_declarations": user_anchors,
        "review_candidates": candidates,
        "security_verdict": None,
        "limitations": [
            "Explicit configuration does not prove which network APIs or destinations the app uses",
            "Domain inheritance, device API level, and runtime traffic require separate assessment",
        ],
    }


def evaluate_manifest_attributes(
    attributes: dict[str, list[str]],
    expectations: dict[str, bool] | None,
    *,
    target_sdk: str | None,
) -> list[dict[str, Any]]:
    """Evaluate exact declarations only, with policy and effective-flag limits."""
    policy = {} if expectations is None else expectations
    if not isinstance(policy, dict) or any(
        key not in CHECK_IDS or type(value) is not bool for key, value in policy.items()
    ):
        raise StaticCheckError("Expectations must map supported manifest flags to booleans")
    network_config = bool(attributes.get("networkSecurityConfig"))
    try:
        target_api = int(target_sdk) if target_sdk is not None else None
    except ValueError:
        target_api = None
    results = []
    for name, test_id in CHECK_IDS.items():
        raw_values = attributes.get(name, [])
        expected = policy.get(name)
        observed = _parse_boolean(raw_values[0]) if len(raw_values) == 1 else None
        if expected is None:
            verdict, reason = "INCONCLUSIVE", "No approved expectation for this app and build"
        elif not raw_values:
            verdict, reason = "INCONCLUSIVE", "Attribute is absent; platform defaults and effective behavior need separate assessment"
        elif len(raw_values) != 1:
            verdict, reason = "INCONCLUSIVE", "Duplicate attribute lines make this dump ambiguous"
        elif observed is None:
            verdict, reason = "INCONCLUSIVE", "aapt2 value is not a recognized explicit boolean"
        elif name == "usesCleartextTraffic" and network_config:
            verdict, reason = "INCONCLUSIVE", "Network Security Config can override this flag on Android API 24+"
        elif name == "usesCleartextTraffic" and target_api is not None and target_api >= 38:
            verdict, reason = "INCONCLUSIVE", "Android deprecates and ignores this flag for target API 38+"
        elif name == "usesCleartextTraffic" and target_api is None:
            verdict, reason = "INCONCLUSIVE", "Unknown target SDK prevents interpretation of cleartext flag"
        else:
            verdict = "PASS" if observed == expected else "FAIL"
            reason = (
                "Compiled manifest explicitly matches the approved flag expectation"
                if verdict == "PASS" else
                "Compiled manifest explicitly contradicts the approved flag expectation"
            )
        results.append({
            "test_id": test_id, "attribute": name, "expected": expected,
            "observed": observed, "explicit": len(raw_values) == 1,
            "raw_values": raw_values, "verdict": verdict, "reason": reason,
            "assertion_scope": "compiled_application_manifest_attribute_only",
            "dimension": "ARTIFACT", "masvs_control_verdict": None,
        })
    return results


def inspect_manifest_flags(
    apk_path: str | Path,
    *,
    expectations: dict[str, bool] | None = None,
    expected_package: str | None = None,
    include_manifest_dump: bool = False,
) -> dict[str, Any]:
    """Inspect a signed APK with the pinned local aapt2 and evaluate narrow policy flags."""
    try:
        artifact = inspect_apk(apk_path)
    except ArtifactError as exc:
        raise StaticCheckError(f"APK identity could not be verified: {exc}") from exc
    if expected_package and artifact.package_id != expected_package:
        raise StaticCheckError("Observed APK package differs from the selected scope")
    if not artifact.signature_verified:
        raise StaticCheckError("APK signature is not verified")
    aapt2 = _pinned_aapt2()
    version = _run_aapt2([str(aapt2), "version"], timeout=10).strip().splitlines()[0]
    if version != AAPT2_VERSION:
        raise StaticCheckError(f"Pinned aapt2 version mismatch: observed {version!r}")
    xmltree = _run_aapt2(
        [str(aapt2), "dump", "xmltree", str(Path(apk_path).resolve()), "--file", "AndroidManifest.xml"],
        timeout=20,
    )
    if sha256_file(Path(apk_path)) != artifact.sha256:
        raise StaticCheckError("APK bytes changed during manifest collection")
    attributes = parse_application_attributes(xmltree)
    checks = evaluate_manifest_attributes(attributes, expectations, target_sdk=artifact.target_sdk)
    network_config: dict[str, Any] = {"status": "NOT_DECLARED"}
    network_config_xml: str | None = None
    raw_references = attributes.get("networkSecurityConfig", [])
    if raw_references:
        try:
            if len(raw_references) != 1:
                raise StaticCheckError("Network Security Config reference is duplicated")
            reference = _RESOURCE_REF.search(raw_references[0])
            if not reference:
                raise StaticCheckError("Network Security Config reference has no compiled resource ID")
            resource_id = reference.group("id").lower()
            resource_dump = _run_aapt2(
                [str(aapt2), "dump", "resources", str(Path(apk_path).resolve())], timeout=30,
            )
            resource_path = _network_config_resource_path(resource_dump, resource_id)
            network_config_xml = _run_aapt2(
                [str(aapt2), "dump", "xmltree", str(Path(apk_path).resolve()),
                 "--file", resource_path], timeout=20,
            )
            network_config = {
                "status": "PARSED", "resource_id": resource_id,
                "resource_path": resource_path,
                "resource_table_dump_sha256": hashlib.sha256(resource_dump.encode("utf-8")).hexdigest(),
                "xml_dump_sha256": hashlib.sha256(network_config_xml.encode("utf-8")).hexdigest(),
                **parse_network_security_config(network_config_xml),
            }
        except StaticCheckError as exc:
            network_config = {
                "status": "UNRESOLVED", "reason": str(exc),
                "security_verdict": None, "review_candidates": [],
            }
    if sha256_file(Path(apk_path)) != artifact.sha256:
        raise StaticCheckError("APK bytes changed during static collection")
    result = {
        "source_kind": "STATIC_ARTIFACT", "dimension": "ARTIFACT",
        "artifact_sha256": artifact.sha256, "package_id": artifact.package_id,
        "signature_verified": artifact.signature_verified,
        "signer_sha256": artifact.signer_sha256,
        "target_sdk": artifact.target_sdk,
        "collector": {"name": "aapt2 dump xmltree", "version": version,
                      "build_tools": AAPT2_BUILD_TOOLS_VERSION,
                      "binary_sha256": sha256_file(aapt2)},
        "manifest_dump_sha256": hashlib.sha256(xmltree.encode("utf-8")).hexdigest(),
        "network_security_config_declared": bool(attributes.get("networkSecurityConfig")),
        "network_security_config": network_config,
        "checks": checks,
        "masvs_control_verdict": None,
        "limitations": [
            "Manifest declarations do not prove effective runtime networking or backup behavior",
            "These three organization-specific checks do not complete a MASVS control assessment",
        ],
    }
    if include_manifest_dump:
        result["manifest_dump"] = xmltree
        if network_config_xml is not None:
            result["network_security_config_dump"] = network_config_xml
    return result
