"""Bounded MobSF Android report import and private REST scan client.

Scanner output is untrusted candidate data, never an assessment verdict.
The supported report shape is MobSF v4.6.9 ``report_json``; other fields are
retained as explicit unsupported section names, not silently interpreted.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .artifact import ArtifactError, ArtifactIdentity, inspect_apk
from .config import ScopeConfig
from .tool_observations import MAX_RECORD_BYTES


MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_APK_BYTES = 64 * 1024 * 1024
MAX_CANDIDATES = 5000
MAX_TOP_LEVEL_KEYS = 256
_RULE = re.compile(r"[A-Za-z0-9_.:/-]{1,120}\Z")
_HEX_MD5 = re.compile(r"[0-9a-f]{32}\Z")
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z")
_SEVERITY = frozenset({"high", "warning", "info", "secure", "good", "suppressed"})
_RFC1918 = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))

# Identity/metadata keys are understood but do not constitute test coverage.
_METADATA = frozenset({
    "version", "title", "file_name", "app_name", "app_type", "size",
    "md5", "sha1", "sha256", "package_name", "main_activity",
    "target_sdk", "max_sdk", "min_sdk", "version_name", "version_code",
    "timestamp", "base_url", "dwd_dir", "host_os", "icon_path",
})
_PARSED = frozenset({"manifest_analysis", "code_analysis", "permissions",
                    "network_security", "binary_analysis"})
_NATIVE_CHECKS = ("nx", "pie", "stack_canary", "relocation_readonly",
                  "rpath", "runpath", "fortify", "symbol")
_NATIVE_STATUS_KEYS = {"nx": "is_nx", "pie": "is_pie",
                       "stack_canary": "has_canary", "relocation_readonly": "relro",
                       "rpath": "rpath", "runpath": "runpath",
                       "fortify": "is_fortified", "symbol": "is_stripped"}


class MobSFError(ValueError):
    """Unsafe input, unavailable service, or unsupported report contract."""


@dataclass(frozen=True)
class ScannerCandidate:
    section: str
    rule_id: str
    severity: str
    record_sha256: str


@dataclass(frozen=True)
class MobSFImport:
    validation_kind: str
    verdict: None
    source: str
    imported_at_utc: str
    report_sha256: str
    report_size: int
    artifact_sha256: str
    artifact_md5: str
    artifact_size: int
    reported_version: str | None
    contract_status: str
    reported_package: str | None
    identity_status: str
    section_counts: dict[str, int]
    scanner_candidates: tuple[ScannerCandidate, ...]
    unsupported_sections: tuple[str, ...]
    unparsed_sections: tuple[dict[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MobSFScopedScan:
    """A private scanner import tied to one inspected, authorized APK."""

    scanner_import: MobSFImport
    observation: dict[str, Any]
    observation_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner_import": self.scanner_import.to_dict(),
            "observation": self.observation,
            "observation_path": self.observation_path,
        }


@dataclass(frozen=True)
class MobSFConnection:
    base_url: str
    api_key_env: str
    allow_upload: bool = False
    allow_private_http: bool = False
    timeout_seconds: float = 30.0
    max_report_bytes: int = MAX_REPORT_BYTES
    max_apk_bytes: int = MAX_APK_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.base_url, str) or not isinstance(self.api_key_env, str):
            raise MobSFError("MobSF origin and API key variable must be strings")
        try:
            parsed = urlsplit(self.base_url)
            port = parsed.port
        except ValueError as exc:
            raise MobSFError("MobSF base_url is malformed") from exc
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or parsed.username or parsed.password or port is None or port == 0):
            raise MobSFError("MobSF base_url must be an explicit private origin with port")
        host = parsed.hostname.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise MobSFError("MobSF host must be a loopback or private IP literal") from exc
        loopback = address.is_loopback
        if not loopback and not any(address in net for net in _RFC1918):
            raise MobSFError("MobSF host is outside the private network allowlist")
        if not loopback and parsed.scheme != "https" and not self.allow_private_http:
            raise MobSFError("private-network HTTP needs explicit allow_private_http")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", self.api_key_env):
            raise MobSFError("api_key_env must name one environment variable")
        if not isinstance(self.timeout_seconds, (int, float)) or not (
            0.1 <= self.timeout_seconds <= 300
        ):
            raise MobSFError("timeout_seconds must be between 0.1 and 300")
        if not isinstance(self.max_report_bytes, int) or not (
            1024 <= self.max_report_bytes <= MAX_REPORT_BYTES
        ):
            raise MobSFError("max_report_bytes exceeds the supported bound")
        if not isinstance(self.max_apk_bytes, int) or not (
            1024 <= self.max_apk_bytes <= MAX_APK_BYTES
        ):
            raise MobSFError("max_apk_bytes exceeds the supported bound")


def _is_link(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def _read_confined(path: str | Path, root: str | Path, limit: int, suffix: str) -> bytes:
    root_path = Path(root).expanduser()
    if _is_link(root_path):
        raise MobSFError("allowed root must not be a symlink or junction")
    try:
        lexical_root = root_path.absolute()
        base = root_path.resolve(strict=True)
        requested = Path(path)
        if ".." in requested.parts:
            raise MobSFError("path traversal is not allowed")
        if not requested.is_absolute():
            # Accept both a path written from the current working directory
            # and one written relative to the declared allowed root.
            from_cwd = Path.cwd() / requested
            requested = (from_cwd if from_cwd.is_relative_to(lexical_root)
                         or from_cwd.is_relative_to(base) else lexical_root / requested)
        # macOS may spell one ancestor as /var while its canonical path is
        # /private/var. Compute the lexical relative path before checking the
        # canonical file, so an allowed alias does not look outside its root.
        if requested.is_relative_to(lexical_root):
            relative = requested.relative_to(lexical_root)
        elif requested.is_relative_to(base):
            relative = requested.relative_to(base)
        else:
            raise MobSFError("file escapes the allowed root")
        candidate = base / relative
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(base):
            raise MobSFError("file escapes the allowed root")
        current = base
        for component in relative.parts:
            current = current / component
            if _is_link(current):
                raise MobSFError("symlinked or junction input is not allowed")
        if resolved.suffix.lower() != suffix or not resolved.is_file():
            raise MobSFError(f"expected a regular {suffix} file")
        before = resolved.stat()
        if before.st_size < 1 or before.st_size > limit:
            raise MobSFError("input is empty or exceeds its size limit")
        with resolved.open("rb") as stream:
            content = stream.read(limit + 1)
        after = resolved.stat()
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, MobSFError):
            raise
        raise MobSFError("input path is missing or outside the allowed root") from exc
    if len(content) > limit or len(content) != before.st_size or (
        before.st_size, before.st_mtime_ns, before.st_ino
    ) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise MobSFError("input changed while it was read or exceeds its size limit")
    return content


def _json_object(data: bytes) -> dict[str, Any]:
    def no_duplicate(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise MobSFError("duplicate JSON object key")
            result[key] = value
        return result

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicate,
                           parse_constant=lambda _value: (_ for _ in ()).throw(
                               MobSFError("non-finite JSON number")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise MobSFError("MobSF response is not bounded UTF-8 JSON") from exc
    if not isinstance(value, dict) or len(value) > MAX_TOP_LEVEL_KEYS:
        raise MobSFError("MobSF report must be a bounded JSON object")
    if any(not isinstance(key, str) or len(key) > 120 for key in value):
        raise MobSFError("MobSF report has an oversized section name")
    if "error" in value or value.get("report") == "Report not Found":
        raise MobSFError("MobSF returned an error or an incomplete report")
    return value


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _safe_apk_filename(value: Any) -> bool:
    return (isinstance(value, str) and 5 <= len(value) <= 256
            and value.lower().endswith(".apk")
            and not any(char in value for char in "/\\\r\n\x00"))


def _import_bytes(report: bytes, apk: bytes, *, source: str,
                  expected_package: str | None = None) -> MobSFImport:
    if len(report) > MAX_REPORT_BYTES or len(apk) > MAX_APK_BYTES:
        raise MobSFError("report or APK exceeds the supported size limit")
    data = _json_object(report)
    actual_sha256 = hashlib.sha256(apk).hexdigest()
    actual_md5 = hashlib.md5(apk, usedforsecurity=False).hexdigest()
    reported_sha256 = data.get("sha256")
    reported_md5 = data.get("md5")
    if reported_sha256 is not None and (not isinstance(reported_sha256, str)
                                         or not _HEX_SHA256.fullmatch(reported_sha256.lower())
                                         or reported_sha256.lower() != actual_sha256):
        raise MobSFError("report SHA-256 does not match the supplied APK")
    if reported_md5 is not None and (not isinstance(reported_md5, str)
                                    or not _HEX_MD5.fullmatch(reported_md5.lower())
                                    or reported_md5.lower() != actual_md5):
        raise MobSFError("report scan hash does not match the supplied APK")
    if reported_sha256 is None and reported_md5 is None:
        raise MobSFError("report has no APK digest for identity comparison")
    package = data.get("package_name")
    if package is not None and (not isinstance(package, str) or not _PACKAGE.fullmatch(package)):
        raise MobSFError("report package_name is invalid")
    reported_file_name = data.get("file_name")
    if reported_file_name is not None and not _safe_apk_filename(reported_file_name):
        raise MobSFError("report file_name is not a supported APK")
    if expected_package is not None:
        if not isinstance(expected_package, str) or not _PACKAGE.fullmatch(expected_package):
            raise MobSFError("expected_package is invalid")
        if package != expected_package:
            raise MobSFError("report package_name differs from the configured package")
    version = data.get("version")
    unparsed: list[dict[str, str]] = []
    if version is not None and (not isinstance(version, str)
                                or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,40}", version)):
        unparsed.append({"path": "version", "reason": "expected a short version string"})
        version = None
    candidates: list[ScannerCandidate] = []
    counts: dict[str, int] = {}

    manifest = data.get("manifest_analysis")
    if manifest is not None:
        findings = manifest.get("manifest_findings") if isinstance(manifest, dict) else None
        if not isinstance(findings, list):
            unparsed.append({"path": "manifest_analysis", "reason": "expected manifest_findings list"})
        else:
            counts["manifest_analysis"] = len(findings)
            if len(findings) > MAX_CANDIDATES:
                unparsed.append({"path": "manifest_analysis", "reason": "candidate limit exceeded"})
            else:
                for index, item in enumerate(findings):
                    if (not isinstance(item, dict) or not isinstance(item.get("rule"), str)
                            or not _RULE.fullmatch(item["rule"])
                            or not isinstance(item.get("severity"), str)
                            or item["severity"].lower() not in _SEVERITY
                            or not isinstance(item.get("title"), str)
                            or not isinstance(item.get("description"), str)):
                        unparsed.append({"path": f"manifest_analysis.manifest_findings[{index}]",
                                         "reason": "unrecognized finding shape"})
                        continue
                    candidates.append(ScannerCandidate("manifest_analysis", item["rule"],
                                                       item["severity"].lower(), _digest(item)))

    code = data.get("code_analysis")
    if code is not None:
        findings = code.get("findings") if isinstance(code, dict) else None
        if not isinstance(findings, dict):
            unparsed.append({"path": "code_analysis", "reason": "expected findings object"})
        else:
            counts["code_analysis"] = len(findings)
            if len(findings) > MAX_CANDIDATES:
                unparsed.append({"path": "code_analysis", "reason": "candidate limit exceeded"})
            else:
                for rule, item in findings.items():
                    metadata = item.get("metadata") if isinstance(item, dict) else None
                    severity = metadata.get("severity") if isinstance(metadata, dict) else None
                    if (not isinstance(rule, str) or not _RULE.fullmatch(rule)
                            or not isinstance(severity, str)
                            or severity.lower() not in _SEVERITY
                            or not isinstance(item.get("files"), dict)):
                        unparsed.append({"path": "code_analysis.findings", "reason": "unrecognized rule entry"})
                        continue
                    candidates.append(ScannerCandidate("code_analysis", rule,
                                                       severity.lower(), _digest(item)))

    permissions = data.get("permissions")
    if permissions is not None:
        if isinstance(permissions, dict):
            counts["permissions"] = len(permissions)
        else:
            unparsed.append({"path": "permissions", "reason": "expected permission object"})

    network = data.get("network_security")
    if network is not None:
        findings = network.get("network_findings") if isinstance(network, dict) else None
        if not isinstance(findings, list):
            unparsed.append({"path": "network_security", "reason": "expected network_findings list"})
        else:
            counts["network_security"] = len(findings)
            if len(findings) > MAX_CANDIDATES:
                unparsed.append({"path": "network_security", "reason": "candidate limit exceeded"})
            else:
                for index, item in enumerate(findings):
                    severity = item.get("severity") if isinstance(item, dict) else None
                    scope = item.get("scope") if isinstance(item, dict) else None
                    if (not isinstance(severity, str) or severity.lower() not in _SEVERITY
                            or not isinstance(scope, list)
                            or not all(isinstance(entry, str) for entry in scope)
                            or not isinstance(item.get("description"), str)):
                        unparsed.append({"path": f"network_security.network_findings[{index}]",
                                         "reason": "unrecognized network finding shape"})
                        continue
                    digest = _digest(item)
                    candidates.append(ScannerCandidate("network_security",
                                                       "mobsf-network-" + digest[:16],
                                                       severity.lower(), digest))

    native = data.get("binary_analysis")
    if native is not None:
        if not isinstance(native, list):
            unparsed.append({"path": "binary_analysis", "reason": "expected shared-library list"})
        else:
            counts["binary_analysis"] = len(native)
            if len(native) > MAX_CANDIDATES:
                unparsed.append({"path": "binary_analysis", "reason": "candidate limit exceeded"})
            else:
                for index, library in enumerate(native):
                    if not isinstance(library, dict) or not isinstance(library.get("name"), str):
                        unparsed.append({"path": f"binary_analysis[{index}]",
                                         "reason": "missing shared-library name"})
                        continue
                    for check in _NATIVE_CHECKS:
                        detail = library.get(check)
                        severity = detail.get("severity") if isinstance(detail, dict) else None
                        if (not isinstance(severity, str) or severity.lower() not in _SEVERITY
                                or _NATIVE_STATUS_KEYS[check] not in detail):
                            unparsed.append({"path": f"binary_analysis[{index}].{check}",
                                             "reason": "unrecognized native check shape"})
                            continue
                        digest = _digest({"name": library["name"], "check": check,
                                          "detail": detail})
                        candidates.append(ScannerCandidate("binary_analysis", check,
                                                           severity.lower(), digest))

    if len(candidates) > MAX_CANDIDATES:
        unparsed.append({"path": "scanner_candidates", "reason": "total candidate limit exceeded"})
        candidates = candidates[:MAX_CANDIDATES]

    unsupported_set = {key for key in data if key not in _METADATA and key not in _PARSED}
    if isinstance(manifest, dict):
        unsupported_set.update(f"manifest_analysis.{key}" for key in manifest
                               if key != "manifest_findings")
        if "manifest_findings" in manifest:
            unsupported_set.add("manifest_analysis.finding_details")
    if isinstance(code, dict):
        unsupported_set.update(f"code_analysis.{key}" for key in code
                               if key != "findings")
        if "findings" in code:
            unsupported_set.add("code_analysis.finding_details")
    if isinstance(permissions, dict):
        unsupported_set.add("permissions.details")
    if isinstance(network, dict):
        unsupported_set.update(f"network_security.{key}" for key in network
                               if key != "network_findings")
        if "network_findings" in network:
            unsupported_set.add("network_security.finding_details")
    if isinstance(native, list):
        unsupported_set.add("binary_analysis.library_details")
    unsupported = tuple(sorted(unsupported_set))
    status = ("SHA256_AND_MD5_MATCHED" if reported_sha256 and reported_md5 else
              "SHA256_MATCHED" if reported_sha256 else "MD5_MATCHED_ONLY")
    return MobSFImport(
        validation_kind="IMPORT", verdict=None, source=source,
        imported_at_utc=datetime.now(timezone.utc).isoformat(),
        report_sha256=hashlib.sha256(report).hexdigest(), report_size=len(report),
        artifact_sha256=actual_sha256, artifact_md5=actual_md5, artifact_size=len(apk),
        reported_version=version,
        contract_status="SOURCE_REVIEWED_V4_6_9" if version == "v4.6.9" else "UNVERIFIED_VERSION",
        reported_package=package, identity_status=status,
        section_counts=counts, scanner_candidates=tuple(candidates),
        unsupported_sections=unsupported, unparsed_sections=tuple(unparsed))


def inspect_report_file(report_path: str | Path, artifact_path: str | Path, *,
                        allowed_report_root: str | Path, allowed_artifact_root: str | Path,
                        expected_package: str | None = None,
                        max_report_bytes: int = MAX_REPORT_BYTES,
                        max_apk_bytes: int = MAX_APK_BYTES) -> MobSFImport:
    """Import a local report with file confinement and actual APK byte matching."""
    if not (1024 <= max_report_bytes <= MAX_REPORT_BYTES and
            1024 <= max_apk_bytes <= MAX_APK_BYTES):
        raise MobSFError("file limits exceed the supported bound")
    report = _read_confined(report_path, allowed_report_root, max_report_bytes, ".json")
    apk = _read_confined(artifact_path, allowed_artifact_root, max_apk_bytes, ".apk")
    return _import_bytes(report, apk, source="LOCAL_REPORT", expected_package=expected_package)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request: Request, fp: Any, code: int,
                         msg: str, headers: Any, newurl: str) -> None:
        raise MobSFError("MobSF redirect refused")


class MobSFClient:
    """Upload only to an explicitly approved private MobSF origin."""

    def __init__(self, connection: MobSFConnection):
        self.connection = connection
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _post(self, route: str, body: bytes, content_type: str, *, limit: int) -> bytes:
        key = os.environ.get(self.connection.api_key_env, "")
        if not key or len(key) > 256 or "\r" in key or "\n" in key:
            raise MobSFError("MobSF API key environment variable is missing or invalid")
        request = Request(
            self.connection.base_url.rstrip("/") + route,
            data=body, method="POST",
            headers={"Authorization": key, "Content-Type": content_type,
                     "Accept": "application/json"})
        try:
            with self._opener.open(request, timeout=self.connection.timeout_seconds) as response:
                content = response.read(limit + 1)
                if len(content) > limit:
                    raise MobSFError("MobSF response exceeds its size limit")
                return content
        except MobSFError:
            raise
        except HTTPError as exc:
            raise MobSFError(f"MobSF returned HTTP {exc.code}; report not imported") from exc
        except (URLError, OSError, TimeoutError) as exc:
            raise MobSFError("MobSF private service is unavailable or timed out") from exc

    def scan_apk(self, artifact_path: str | Path, *, allowed_artifact_root: str | Path,
                 expected_package: str | None = None,
                 expected_sha256: str | None = None) -> MobSFImport:
        """Upload, scan, fetch JSON and import; a scan result is never PASS."""
        if not self.connection.allow_upload:
            raise MobSFError("MobSF artifact upload is disabled by policy")
        apk = _read_confined(artifact_path, allowed_artifact_root,
                             self.connection.max_apk_bytes, ".apk")
        if expected_sha256 is not None:
            if (not isinstance(expected_sha256, str)
                    or not _HEX_SHA256.fullmatch(expected_sha256)
                    or hashlib.sha256(apk).hexdigest() != expected_sha256):
                raise MobSFError("APK changed after identity inspection; upload refused")
        actual_md5 = hashlib.md5(apk, usedforsecurity=False).hexdigest()
        boundary = "mobsf-" + secrets.token_hex(16)
        head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"target.apk\"\r\nContent-Type: application/vnd.android.package-archive"
                f"\r\n\r\n").encode("ascii")
        body = head + apk + f"\r\n--{boundary}--\r\n".encode("ascii")
        upload = _json_object(self._post("/api/v1/upload", body,
                                        f"multipart/form-data; boundary={boundary}",
                                        limit=256 * 1024))
        scan_hash = upload.get("hash")
        if not isinstance(scan_hash, str) or scan_hash.lower() != actual_md5:
            raise MobSFError("MobSF upload hash does not match the supplied APK")
        scan_hash = scan_hash.lower()
        if upload.get("scan_type") is not None and upload.get("scan_type") != "apk":
            raise MobSFError("MobSF upload selected a non-APK analyzer")
        file_name = upload.get("file_name", "target.apk")
        if not _safe_apk_filename(file_name):
            raise MobSFError("MobSF upload returned an unsafe file_name")
        form = urlencode({"hash": scan_hash, "scan_type": "apk",
                          "file_name": file_name}).encode("ascii")
        scan = _json_object(self._post("/api/v1/scan", form,
                                      "application/x-www-form-urlencoded",
                                      limit=self.connection.max_report_bytes))
        if scan.get("status") == "error" or scan.get("status") == "failed":
            raise MobSFError("MobSF scan did not complete")
        report_form = urlencode({"hash": scan_hash}).encode("ascii")
        report = self._post("/api/v1/report_json", report_form,
                            "application/x-www-form-urlencoded",
                            limit=self.connection.max_report_bytes)
        return _import_bytes(report, apk, source="PRIVATE_REST",
                             expected_package=expected_package)


def _observation_directory(evidence_root: Path) -> Path:
    """Create a confined directory for sanitized tool observations."""
    if _is_link(evidence_root):
        raise MobSFError("evidence root must not be a symlink or junction")
    try:
        evidence_root.mkdir(parents=True, exist_ok=True)
        current = evidence_root.resolve(strict=True)
        for part in ("tool-observations", "mobsf"):
            child = current / part
            if _is_link(child):
                raise MobSFError("tool observation directory must not be a symlink or junction")
            child.mkdir(mode=0o700, exist_ok=True)
            resolved = child.resolve(strict=True)
            if resolved.parent != current:
                raise MobSFError("tool observation directory escapes evidence root")
            current = resolved
        return current
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, MobSFError):
            raise
        raise MobSFError("could not create confined tool observation directory") from exc


def _save_observation(evidence_root: Path, observation: dict[str, Any]) -> str:
    payload = (json.dumps(observation, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > MAX_RECORD_BYTES:
        raise MobSFError("MobSF observation exceeds the tool metadata size limit")
    folder = _observation_directory(evidence_root)
    observation_id = secrets.token_hex(16)
    destination = folder / f"{observation_id}.json"
    temporary = folder / f".{observation_id}.tmp"
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise MobSFError("could not save MobSF observation") from exc
    return str(destination)


def scan_scoped_apk(scope: ScopeConfig, connection: MobSFConnection) -> MobSFScopedScan:
    """Inspect and scan one scoped APK, retaining only a sanitized import record.

    The service still receives APK bytes, so the caller must explicitly opt in
    through ``connection.allow_upload``. This record is not a security verdict.
    """
    if not isinstance(scope, ScopeConfig):
        raise MobSFError("a validated scope config is required")
    if not all(isinstance(value, str) and value.strip()
               for value in (scope.scope_id, scope.authorization, scope.package_id)):
        raise MobSFError("scope ID, authorization, and package are required")
    if scope.package_id not in scope.allowed_packages:
        raise MobSFError("configured package is outside allowed_packages")
    if not connection.allow_upload:
        raise MobSFError("MobSF artifact upload is disabled by policy")
    try:
        identity: ArtifactIdentity = inspect_apk(scope.artifact_path)
    except ArtifactError as exc:
        raise MobSFError("APK identity or signature inspection failed") from exc
    if identity.package_id != scope.package_id or not identity.signature_verified:
        raise MobSFError("inspected APK identity differs from approved scope")
    imported = MobSFClient(connection).scan_apk(
        scope.artifact_path,
        allowed_artifact_root=scope.artifact_path.parent,
        expected_package=scope.package_id,
        expected_sha256=identity.sha256,
    )
    if imported.artifact_sha256 != identity.sha256:
        raise MobSFError("scanner import differs from inspected APK")
    candidate_counts: dict[str, int] = {}
    for candidate in imported.scanner_candidates:
        candidate_counts[candidate.section] = candidate_counts.get(candidate.section, 0) + 1
    candidate_digests = sorted(candidate.record_sha256
                               for candidate in imported.scanner_candidates)
    candidate_records_sha256 = hashlib.sha256(
        "\n".join(candidate_digests).encode("ascii")
    ).hexdigest()
    observation: dict[str, Any] = {
        "schema_version": 1,
        "tool": "mobsf",
        "scope_id": scope.scope_id,
        "build_variant": scope.build_variant,
        "package_id": identity.package_id,
        "artifact_sha256": identity.sha256,
        "artifact_signer_sha256": identity.signer_sha256,
        "scanner_report_sha256": imported.report_sha256,
        "scanner_version_claim": imported.reported_version,
        "contract_status": imported.contract_status,
        "identity_status": imported.identity_status,
        "source": imported.source,
        "imported_at_utc": imported.imported_at_utc,
        "validation_kind": "IMPORT",
        "security_verdict": None,
        "candidate_count": len(imported.scanner_candidates),
        "candidate_counts": candidate_counts,
        "candidate_records_sha256": candidate_records_sha256,
        "unparsed_section_count": len(imported.unparsed_sections),
    }
    path = _save_observation(scope.evidence_root, observation)
    return MobSFScopedScan(imported, observation, path)
