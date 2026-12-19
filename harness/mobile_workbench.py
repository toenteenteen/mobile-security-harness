"""Scope-bound Android inventory and explicit component observations.

Inventory is static declaration data plus an optional exact installed-APK check.
Component actions are observations, never security verdicts or report attempts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from itertools import product
import re
import shlex
from urllib.parse import urlsplit
from uuid import uuid4
import zipfile

from .artifact import inspect_apk, sha256_file, verify_installed_apk
from .config import ConfigError, ScopeConfig
from .device import ADBDevice, DeviceLease
from .static_checks import inspect_manifest_flags


class WorkbenchError(ValueError):
    """A proposed inventory or device operation failed its scope checks."""


MAX_COMPONENTS = 200
MAX_FILTERS = 30
MAX_PERMISSIONS = 300
MAX_DEEP_LINKS = 200
MAX_DEEP_LINK_COMBINATIONS = 20_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.$]{0,199}\Z")
_PERMISSION = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,199}\Z")
_HOST = re.compile(r"[A-Za-z0-9.-]{1,200}\Z")
_PATH = re.compile(r"/[A-Za-z0-9._/~\-]{0,199}\Z")
_ELEMENT = re.compile(r"^(\s*)E: ([A-Za-z][A-Za-z0-9-]*)(?:\s|$)")
_ATTRIBUTE = re.compile(r"^\s*A: ([^=]+)=(.*)$")
_HEX_ID = re.compile(r"\(0x[0-9a-fA-F]+\)$")
_RAW_STRING = re.compile(r'\(Raw: "((?:[^"\\]|\\.)*)"\)')
_QUOTED = re.compile(r'^"((?:[^"\\]|\\.)*)"')
_DEX_DESCRIPTOR = re.compile(rb"L(?:[A-Za-z_$][A-Za-z0-9_$]*/)+[A-Za-z_$][A-Za-z0-9_$]*;")


@dataclass
class _Node:
    name: str
    attributes: dict[str, str] = field(default_factory=dict)
    children: list["_Node"] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _scope(config: ScopeConfig) -> None:
    if (not config.authorization or config.authorization.strip().upper() in
            {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}):
        raise WorkbenchError("A recorded assessment authorization is required")
    if (not config.scope_id or config.scope_id.strip().upper() in
            {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}):
        raise WorkbenchError("A non-placeholder scope ID is required")
    config.validate_package(config.package_id)


def _attr_value(raw: str) -> str | None:
    """Decode an aapt2 scalar without exposing unresolved resource references."""
    match = _RAW_STRING.search(raw) or _QUOTED.match(raw)
    if match:
        return match.group(1)
    value = raw.strip()
    if value.startswith("@") or not value or any(ord(c) < 32 for c in value):
        return None
    return value.split(" (", 1)[0]


def _xml_tree(xmltree: str) -> _Node:
    root: _Node | None = None
    stack: list[tuple[int, _Node]] = []
    for line in xmltree.splitlines():
        element = _ELEMENT.match(line)
        if element:
            indent = len(element.group(1))
            node = _Node(element.group(2))
            while stack and stack[-1][0] >= indent:
                stack.pop()
            if stack:
                stack[-1][1].children.append(node)
            elif root is None:
                root = node
            else:
                raise WorkbenchError("Compiled manifest has multiple roots")
            stack.append((indent, node))
            continue
        attribute = _ATTRIBUTE.match(line)
        if attribute and stack:
            key = _HEX_ID.sub("", attribute.group(1)).rsplit(":", 1)[-1]
            value = _attr_value(attribute.group(2))
            if value is not None and key not in stack[-1][1].attributes:
                stack[-1][1].attributes[key] = value
    if root is None or root.name != "manifest":
        raise WorkbenchError("Compiled Android manifest root was not found")
    return root


def _children(node: _Node, name: str) -> list[_Node]:
    return [child for child in node.children if child.name == name]


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    normalized = value.lower().strip()
    if normalized in {"true", "1", "-1", "0xffffffff", "(type 0x12)0xffffffff"}:
        return True
    if normalized in {"false", "0", "0x0", "(type 0x12)0x0"}:
        return False
    return None


def _component_name(raw: str | None, package: str) -> str | None:
    if not raw:
        return None
    name = package + raw if raw.startswith(".") else raw if "." in raw else package + "." + raw
    return name if _IDENTIFIER.fullmatch(name) else None


def _names(nodes: list[_Node]) -> tuple[list[str], int]:
    names = sorted({value for node in nodes[:MAX_FILTERS]
                    if (value := node.attributes.get("name")) and _PERMISSION.fullmatch(value)})
    return names, max(0, len(nodes) - MAX_FILTERS)


def _filter(node: _Node) -> dict:
    data: list[dict] = []
    actions, actions_truncated = _names(_children(node, "action"))
    categories, categories_truncated = _names(_children(node, "category"))
    data_nodes = _children(node, "data")
    for entry in data_nodes[:MAX_FILTERS]:
        item = {key: value for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern")
                if (value := entry.attributes.get(key)) is not None and len(value) <= 200}
        if item:
            data.append(item)
    return {
        "actions": actions,
        "actions_truncated": actions_truncated,
        "categories": categories,
        "categories_truncated": categories_truncated,
        "data": data,
        "data_truncated": len(data_nodes) > MAX_FILTERS,
    }


def _component(node: _Node, package: str) -> dict | None:
    name = _component_name(node.attributes.get("name"), package)
    if name is None:
        return None
    filter_nodes = _children(node, "intent-filter")
    filters = [_filter(item) for item in filter_nodes[:MAX_FILTERS]]
    permission = node.attributes.get("permission")
    read_permission = node.attributes.get("readPermission")
    write_permission = node.attributes.get("writePermission")
    authorities = node.attributes.get("authorities")
    return {
        "name": name,
        "exported": _bool(node.attributes.get("exported")),
        "permission": permission if permission and _PERMISSION.fullmatch(permission) else None,
        "read_permission": read_permission if read_permission and _PERMISSION.fullmatch(read_permission) else None,
        "write_permission": write_permission if write_permission and _PERMISSION.fullmatch(write_permission) else None,
        "authorities": authorities[:200] if authorities and re.fullmatch(r"[A-Za-z0-9_.;]{1,200}", authorities) else None,
        "intent_filters": filters,
        "intent_filters_truncated": max(0, len(filter_nodes) - MAX_FILTERS),
        "launchable": node.name in {"activity", "activity-alias"} and
                      _bool(node.attributes.get("exported")) is True,
    }


def _manifest_components(xmltree: str, package: str, allowed_hosts: tuple[str, ...]) -> tuple[dict, dict]:
    root = _xml_tree(xmltree)
    if root.attributes.get("package") != package:
        raise WorkbenchError("Compiled manifest package differs from selected scope")
    applications = _children(root, "application")
    if len(applications) != 1:
        raise WorkbenchError("Expected one compiled application declaration")
    app = applications[0]
    components: dict[str, list[dict]] = {"activities": [], "services": [], "receivers": [], "providers": []}
    totals: dict[str, int] = {}
    for key, tags in (("activities", {"activity", "activity-alias"}),
                      ("services", {"service"}), ("receivers", {"receiver"}),
                      ("providers", {"provider"})):
        nodes = [child for child in app.children if child.name in tags]
        totals[key] = len(nodes)
        components[key] = [item for node in nodes[:MAX_COMPONENTS]
                           if (item := _component(node, package)) is not None]
    permission_nodes = [child for child in root.children
                        if child.name in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}]
    totals["permissions"] = len(permission_nodes)
    components["permissions"] = [
        {"name": name, "max_sdk_version": node.attributes.get("maxSdkVersion"),
         "granted": None, "runtime_state": "UNKNOWN"}
        for node in permission_nodes[:MAX_PERMISSIONS]
        if (name := node.attributes.get("name")) and _PERMISSION.fullmatch(name)
    ]
    unique_links: dict[tuple, dict] = {}
    combinations_checked = 0
    budget_exhausted = False
    incomplete = (totals["activities"] > MAX_COMPONENTS or
                  any(item["intent_filters_truncated"] for item in components["activities"]))
    for activity in components["activities"]:
        if budget_exhausted:
            break
        for intent_filter in activity["intent_filters"]:
            if budget_exhausted:
                break
            incomplete = (incomplete or bool(intent_filter["actions_truncated"] or
                                             intent_filter["categories_truncated"] or
                                             intent_filter["data_truncated"]))
            if ("android.intent.action.VIEW" not in intent_filter["actions"] or
                    "android.intent.category.BROWSABLE" not in intent_filter["categories"] or
                    "android.intent.category.DEFAULT" not in intent_filter["categories"]):
                continue
            data_entries = intent_filter["data"]
            schemes = sorted({scheme for item in data_entries
                              if (scheme := item.get("scheme", "").lower()) in {"http", "https"}})
            authorities: set[tuple[str, int | None]] = set()
            paths: set[tuple[str | None, str | None]] = set()
            pattern_present = False
            for data in data_entries:
                host = data.get("host", "").lower()
                port = data.get("port")
                if (_HOST.fullmatch(host) and
                        (port is None or port.isdigit() and 1 <= int(port) <= 65535)):
                    authorities.add((host, int(port) if port else None))
                for key, index in (("path", 0), ("pathPrefix", 1)):
                    value = data.get(key)
                    if value is not None and _PATH.fullmatch(value):
                        paths.add((value, None) if index == 0 else (None, value))
                pattern_present = pattern_present or "pathPattern" in data
            if not paths:
                paths.add((None, None))
            ordered_authorities = sorted(authorities, key=lambda item: (item[0], item[1] or 0))
            ordered_paths = sorted(paths, key=lambda item: (item[0] or "", item[1] or ""))
            for scheme, (host, port), (path, prefix) in product(schemes, ordered_authorities, ordered_paths):
                if combinations_checked >= MAX_DEEP_LINK_COMBINATIONS:
                    budget_exhausted = True
                    break
                combinations_checked += 1
                key = (activity["name"], scheme, host, port, path, prefix)
                action_allowed = bool(activity["launchable"] and host in allowed_hosts and
                                      not intent_filter["data_truncated"] and
                                      not (pattern_present and path is None and prefix is None))
                existing = unique_links.get(key)
                if existing is not None:
                    existing["action_allowed"] = existing["action_allowed"] or action_allowed
                    continue
                if len(unique_links) >= MAX_DEEP_LINKS + 1:
                    continue
                authority = host + (":" + str(port) if port is not None else "")
                unique_links[key] = {
                    "activity": activity["name"], "scheme": scheme, "host": host,
                    "port": port, "path": path, "path_prefix": prefix,
                    "uri_pattern": f"{scheme}://{authority}{path or prefix or '/'}",
                    "action_allowed": action_allowed,
                }
    unique_overflow = len(unique_links) > MAX_DEEP_LINKS
    components["deep_links"] = list(unique_links.values())[:MAX_DEEP_LINKS]
    truncation = {key: max(0, count - (MAX_PERMISSIONS if key == "permissions" else
                                     MAX_COMPONENTS))
                  for key, count in totals.items()}
    truncation["deep_links"] = None if (incomplete or unique_overflow or budget_exhausted) else 0
    truncation["deep_links_omitted_at_least"] = 1 if unique_overflow else 0
    truncation["deep_link_combinations_checked"] = combinations_checked
    truncation["deep_links_incomplete"] = incomplete or unique_overflow or budget_exhausted
    return components, truncation


def _obfuscation(apk_path: str) -> dict:
    """Report DEX signals as heuristics, never proof of a protection product."""
    sampled = 0
    descriptors: set[bytes] = set()
    r8 = False
    with zipfile.ZipFile(apk_path) as archive:
        dex = [item for item in archive.infolist()
               if re.fullmatch(r"classes(?:[0-9]+)?\.dex", item.filename)]
        for entry in dex[:8]:
            with archive.open(entry) as stream:
                sample = stream.read(2_000_000)
            sampled += len(sample)
            r8 = r8 or b"~~R8" in sample
            descriptors.update(_DEX_DESCRIPTOR.findall(sample)[:3000])
    class_names = [item[1:-1].split(b"/")[-1] for item in descriptors]
    short = sum(len(name) <= 2 for name in class_names)
    ratio = short / len(class_names) if class_names else 0.0
    indicated = len(class_names) >= 30 and short >= 15 and ratio >= 0.3
    signals = []
    if r8:
        signals.append("R8 marker observed in sampled DEX bytes; this does not prove minification")
    if indicated:
        signals.append("High proportion of one or two character class names in sampled DEX descriptors")
    return {
        "state": "INDICATED" if indicated else "UNKNOWN",
        "tool_hint": "R8_MARKER" if r8 else None,
        "signals": signals,
        "confidence": "HEURISTIC_ONLY",
        "dex_files": len(dex),
        "sampled_bytes": sampled,
        "sampled_class_descriptors": len(class_names),
        "short_class_ratio": round(ratio, 3) if class_names else None,
        "limitation": "DEX names and build markers cannot establish whether code is protected or identify a commercial obfuscator",
    }


def _candidates(components: dict, flags: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for provider in components["providers"]:
        if (provider["exported"] is True and provider["permission"] is None and
                provider["read_permission"] is None and provider["write_permission"] is None):
            findings.append({"id": "EXPORTED_PROVIDER", "title": "Exported provider without a declared component permission",
                             "component": provider["name"],
                             "reason": "Review URI access and app-level authorization with a scoped runtime test",
                             "status": "REVIEW_REQUIRED", "source": "MANIFEST_DECLARATION"})
    for item in flags:
        if item.get("attribute") in {"debuggable", "allowBackup", "usesCleartextTraffic"} and item.get("observed") is True:
            findings.append({"id": "FLAG_" + item["attribute"].upper(),
                             "title": item["attribute"] + " explicitly enabled",
                             "reason": "Review effective behavior and the approved build policy before a finding",
                             "status": "REVIEW_REQUIRED", "source": "MANIFEST_DECLARATION"})
    return findings[:50]


def _permission_grants(device: ADBDevice, package_id: str, names: set[str]) -> list[dict]:
    """Parse bounded package-manager grant lines, not arbitrary dumpsys text."""
    if not names:
        return []
    raw = device.command("shell", "dumpsys", "package", package_id,
                         timeout=20, max_output=1_000_000)
    observed: dict[str, bool] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_.]{0,199}):\s+granted=(true|false)\b", line)
        if match and match.group(1) in names:
            observed[match.group(1)] = match.group(2) == "true"
    return [{"name": name, "granted": observed.get(name)} for name in sorted(names)[:MAX_PERMISSIONS]]


def _device_inventory(config: ScopeConfig, artifact: object, permission_names: set[str]) -> dict:
    result: dict = {"state": "UNAVAILABLE", "serial": config.device_serial,
                    "adb_state": "UNAVAILABLE", "reason": "Selected device or installed APK identity could not be verified"}
    try:
        with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
            device = ADBDevice(config.device_serial)
            device.ensure_online()
            result["adb_state"] = "ONLINE"
            installed = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
            if not installed.get("verified"):
                result["installed_identity"] = {"verified": False}
                return result
            snapshot = device.snapshot()
            try:
                grants = _permission_grants(device, config.package_id, permission_names)
            except Exception:
                grants = [{"name": name, "granted": None}
                          for name in sorted(permission_names)[:MAX_PERMISSIONS]]
            return {"state": "VERIFIED", "serial": config.device_serial,
                    "adb_state": "ONLINE",
                    "model": snapshot.model[:80], "api_level": snapshot.api_level[:12],
                    "android_release": snapshot.release[:30], "emulator": snapshot.emulator,
                    "permission_grants": grants,
                    "installed_identity": {"verified": True,
                                           "observed_sha256": installed.get("observed_sha256")}}
    except Exception:
        return result


def collect_inventory(config: ScopeConfig, include_device: bool = True) -> dict:
    """Inspect only the signed APK and explicit device selected by this scope."""
    _scope(config)
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != config.package_id or not artifact.signature_verified:
        raise WorkbenchError("Selected APK does not match the authorized package and signer checks")
    manifest = inspect_manifest_flags(config.artifact_path, expected_package=config.package_id,
                                      include_manifest_dump=True)
    if manifest["artifact_sha256"] != artifact.sha256:
        raise WorkbenchError("Selected APK changed during manifest inspection")
    xmltree = manifest.pop("manifest_dump")
    manifest.pop("network_security_config_dump", None)
    nsc = manifest.get("network_security_config", {"status": "UNAVAILABLE"})
    components, truncation = _manifest_components(xmltree, config.package_id, config.allowed_hosts)
    device = (_device_inventory(config, artifact,
                                {item["name"] for item in components["permissions"]}) if include_device else
              {"state": "SKIPPED", "serial": config.device_serial})
    if device["state"] == "VERIFIED":
        grants = {item["name"]: item["granted"] for item in device["permission_grants"]}
        for item in components["permissions"]:
            item["granted"] = grants.get(item["name"])
            item["runtime_state"] = ("GRANTED" if item["granted"] is True else
                                     "DENIED" if item["granted"] is False else "UNKNOWN")
    obfuscation = _obfuscation(str(config.artifact_path))
    if sha256_file(config.artifact_path) != artifact.sha256:
        raise WorkbenchError("Selected APK changed during inventory collection")
    candidates = _candidates(components, manifest["checks"])
    for item in nsc.get("review_candidates", [])[:20]:
        if item.get("kind") in {"CLEARTEXT_PERMITTED", "USER_CA_TRUST"}:
            candidates.append({
                "id": "NSC_" + item["kind"],
                "title": item["kind"].replace("_", " ").title(),
                "reason": "Review effective networking, target API level, and approved build policy",
                "scope": item.get("scope"), "status": "REVIEW_REQUIRED",
                "source": "COMPILED_NETWORK_SECURITY_CONFIG",
            })
    return {
        "schema_version": 1, "collected_at_utc": _now(), "scope_id": config.scope_id,
        "package_id": config.package_id,
        "artifact": {"sha256": artifact.sha256, "version_name": artifact.version_name,
                     "version_code": artifact.version_code, "min_sdk": artifact.min_sdk,
                     "target_sdk": artifact.target_sdk, "signer_sha256": artifact.signer_sha256,
                     "signature_verified": True},
        "provenance": {"manifest_collector": "aapt2 dump xmltree",
                       "manifest_sha256": manifest["manifest_dump_sha256"],
                       "collector_version": manifest["collector"]["version"],
                       "source_kind": "STATIC_ARTIFACT"},
        "components": components, "truncation": truncation,
        "application_flags": {
            item["attribute"]: {"observed": item["observed"], "explicit": item["explicit"],
                                "interpretation": "COMPILED_DECLARATION_ONLY"}
            for item in manifest["checks"]
        },
        "network_security_config_declared": manifest["network_security_config_declared"],
        "network_security_config": nsc,
        "device": device,
        "obfuscation": obfuscation,
        "candidates": candidates[:50],
        "security_verdict": None,
    }


def _foreground_state(device: ADBDevice, package_id: str) -> str:
    try:
        return "IN_SCOPE" if device.foreground_package() == package_id else "OTHER"
    except Exception:
        return "UNKNOWN"


def _match_deep_link(target: str, links: list[dict], config: ScopeConfig) -> dict:
    if not isinstance(target, str) or len(target) > 500 or any(ord(c) < 33 or ord(c) > 126 for c in target):
        raise WorkbenchError("Deep link must be a bounded printable HTTP(S) URL")
    try:
        parts = urlsplit(target)
    except ValueError as exc:
        raise WorkbenchError("Deep link URL is malformed") from exc
    if (parts.scheme not in {"http", "https"} or not parts.hostname or
            parts.username is not None or parts.password is not None or
            parts.query or parts.fragment or not _PATH.fullmatch(parts.path or "/") or
            not _HOST.fullmatch(parts.hostname) or
            not re.fullmatch(r"[A-Za-z0-9:/._~-]+", target)):
        raise WorkbenchError("Deep link contains unsupported or potentially sensitive URL parts")
    try:
        config.validate_url(target)
        port = parts.port
    except (ConfigError, ValueError) as exc:
        raise WorkbenchError("Deep link host or port is outside approved scope") from exc
    matches = [link for link in links if link["action_allowed"] and
               parts.scheme == link["scheme"] and parts.hostname.lower() == link["host"] and
               port == link["port"] and
               (link["path"] is None or parts.path == link["path"]) and
               (link["path_prefix"] is None or parts.path.startswith(link["path_prefix"]))]
    if len({link["activity"] for link in matches}) != 1:
        raise WorkbenchError("Deep link does not resolve to one declared, exported, allowed app filter")
    return max(matches, key=lambda link: (link["path"] is not None,
                                          len(link["path_prefix"] or "")))


def execute_action(config: ScopeConfig, *, kind: str, target: str,
                   expected_artifact_sha256: str) -> dict:
    """Launch one declared entry point after exact installed-APK verification.

    No shell command, arbitrary component, URL with query secrets, or raw ADB
    output is accepted or returned. A completed launch is not a security finding.
    """
    if type(kind) is not str or kind not in {"activity", "deeplink"}:
        raise WorkbenchError("Action kind must be activity or deeplink")
    if not isinstance(expected_artifact_sha256, str) or not _SHA256.fullmatch(expected_artifact_sha256):
        raise WorkbenchError("Expected artifact SHA-256 is required")
    inventory = collect_inventory(config, include_device=False)
    if inventory["artifact"]["sha256"] != expected_artifact_sha256:
        raise WorkbenchError("Selected APK changed since the action was proposed")
    if kind == "activity":
        if not isinstance(target, str) or not _IDENTIFIER.fullmatch(target):
            raise WorkbenchError("Activity target must be a declared component name")
        matches = [item for item in inventory["components"]["activities"]
                   if item["name"] == target and item["launchable"]]
        if len(matches) != 1:
            raise WorkbenchError("Activity is not one exported component of the selected APK")
        target_display = target
        args = ("shell", "am", "start", "-W", "-n", shlex.quote(f"{config.package_id}/{target}"))
    else:
        link = _match_deep_link(target, inventory["components"]["deep_links"], config)
        target_display = f"{link['scheme']}://{link['host']}/[path redacted]"
        args = ("shell", "am", "start", "-W", "-a", "android.intent.action.VIEW",
                "-c", "android.intent.category.BROWSABLE",
                "-c", "android.intent.category.DEFAULT",
                "-d", target, "-p", config.package_id)
    started = _now()
    action_id = str(uuid4())
    try:
        with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
            device = ADBDevice(config.device_serial)
            device.ensure_online()
            artifact = inspect_apk(config.artifact_path)
            if (artifact.sha256 != expected_artifact_sha256 or
                    artifact.package_id != config.package_id or not artifact.signature_verified):
                raise WorkbenchError("Selected APK identity changed before device execution")
            installed = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
            if not installed.get("verified"):
                raise WorkbenchError("Installed APK bytes do not match the selected signed artifact")
            before = _foreground_state(device, config.package_id)
            output = device.command(*args, timeout=45, max_output=100_000)
            normalized_output = output.lower()
            command_ok = (b"status: ok" in normalized_output and b"error:" not in normalized_output
                          and b"exception" not in normalized_output)
            reported = re.search(rb"(?m)^Activity:\s+([A-Za-z0-9_.$/]+)\s*$", output)
            if reported:
                component = reported.group(1).decode("ascii")
                reported_package, separator, reported_name = component.partition("/")
                observed_activity = (_component_name(reported_name, reported_package)
                                     if separator else None)
                intended_activity = target if kind == "activity" else link["activity"]
                resolution = "MATCHED" if (reported_package == config.package_id and
                                           observed_activity == intended_activity) else "MISMATCHED"
            else:
                resolution = "NOT_REPORTED"
            after = _foreground_state(device, config.package_id)
    except WorkbenchError:
        raise
    except Exception as exc:
        raise WorkbenchError("Selected device action could not complete") from exc
    completed = bool(command_ok and after == "IN_SCOPE" and resolution == "MATCHED")
    return {
        "source_kind": "LIVE_DEVICE_ACTION", "action_id": action_id,
        "kind": kind, "target_display": target_display,
        "target_sha256": hashlib.sha256(target.encode("utf-8")).hexdigest(),
        "execution_state": "COMPLETED" if completed else "BLOCKED",
        "device_serial": config.device_serial, "package_id": config.package_id,
        "artifact_sha256": expected_artifact_sha256,
        "started_at_utc": started, "completed_at_utc": _now(),
        "foreground_before": before, "foreground_after": after,
        "intent_resolution": resolution,
        "postcondition_kind": "PACKAGE_FOREGROUND_AND_ACTIVITY_RESOLUTION",
        "postcondition_observed": completed, "security_verdict": None,
        "limitation": "A foreground app after the intent does not prove that it handled the route or has a security weakness",
    }
