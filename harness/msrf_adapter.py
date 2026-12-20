"""Run a pinned external MSRF static scan inside a selected private scope.

MSRF remains a separate GPL-licensed installation.  This module exchanges only
CLI JSON and hashes; scanner results are candidates, never security verdicts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any
from uuid import uuid4

from .artifact import ArtifactError, inspect_apk
from .config import ScopeConfig
from .evidence import require_non_git_evidence_root
from .mobsf_adapter import MAX_APK_BYTES, MAX_CANDIDATES, MAX_REPORT_BYTES
from .tool_observations import MAX_RECORD_BYTES


SUPPORTED_MSRF_VERSION = "0.3.10"
MAX_CLI_OUTPUT_BYTES = 256 * 1024
MAX_SCAN_STDOUT_BYTES = 2 * 1024 * 1024
_MD5 = re.compile(r"[0-9a-f]{32}\Z")
_PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z")
_SAFE_TITLE = re.compile(r"[A-Za-z0-9 ()_.,:+#'=\[\]-]{1,120}\Z")
_SAFE_SECTION = re.compile(r"[A-Za-z0-9 _.-]{1,64}\Z")
_SECRET_LIKE = re.compile(
    r"(?:https?://|@|\b[A-Za-z0-9_-]{24,}\b|(?:\d{1,3}\.){3}\d{1,3}|"
    r"\b\d{6,}\b|\b(?:password|passwd|pin|otp|token|secret|api[_ -]?key|"
    r"authorization)\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


class MSRFError(ValueError):
    """The external engine is unavailable or returned an untrusted result."""


@dataclass(frozen=True)
class MSRFScopedScan:
    tool: str
    validation_kind: str
    security_verdict: None
    version: str
    artifact_sha256: str
    artifact_md5: str
    package_id: str
    scan_hash: str
    report_sha256: str
    report_size: int
    candidate_counts: dict[str, int]
    candidate_count: int
    candidates: tuple[dict[str, str], ...]
    candidates_truncated: bool
    contract_status: str
    workspace_path: str
    report_path: str
    observation_path: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_link(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def _artifact_hashes(path: Path) -> tuple[str, str]:
    if not path.is_file() or _is_link(path):
        raise MSRFError("selected APK is missing or linked")
    before = path.stat()
    if not 1 <= before.st_size <= MAX_APK_BYTES:
        raise MSRFError("selected APK exceeds the supported size limit")
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha256.update(block)
            md5.update(block)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (
        after.st_size, after.st_mtime_ns, after.st_ino
    ):
        raise MSRFError("selected APK changed while it was read")
    return sha256.hexdigest(), md5.hexdigest()


def _read_bounded_report(path: Path) -> bytes:
    if not path.is_file() or _is_link(path):
        raise MSRFError("MSRF did not create the expected private report")
    before = path.stat()
    if not 1 <= before.st_size <= MAX_REPORT_BYTES:
        raise MSRFError("MSRF private report exceeds the supported size limit")
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    after = path.stat()
    if len(raw) > MAX_REPORT_BYTES or (
        before.st_size, before.st_mtime_ns, before.st_ino
    ) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise MSRFError("MSRF private report changed while it was read")
    return raw


def _private_workspace(scope: ScopeConfig) -> Path:
    root = scope.evidence_root
    if _is_link(root):
        raise MSRFError("evidence root cannot be a link")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = root / "upstream-msrf"
    if _is_link(parent):
        raise MSRFError("MSRF workspace cannot be a link")
    parent.mkdir(mode=0o700, exist_ok=True)
    workspace = parent / uuid4().hex
    workspace.mkdir(mode=0o700)
    return workspace


def _write_offline_config(workspace: Path) -> Path:
    path = workspace / "config.toml"
    content = (
        "[mobsf]\n"
        "offline_profile = true\n"
        "use_system_jadx = true\n"
        "api_only = true\n"
        "disable_authentication = false\n"
        "async_analysis = false\n"
        "domain_malware_scan = false\n"
        "vt_enabled = false\n"
    ).encode("ascii")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    return path


def _safe_environment(binary: Path) -> dict[str, str]:
    # Avoid forwarding model tokens, app credentials, and user MSRF/MobSF
    # overrides into a third-party scanner process.
    allowed = {
        "PATH", "SYSTEMROOT", "WINDIR", "USERPROFILE", "HOME", "HOMEDRIVE",
        "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TMP", "TEMP",
        "TMPDIR", "LANG", "LC_ALL", "JAVA_HOME", "ANDROID_HOME",
        "ANDROID_SDK_ROOT", "VIRTUAL_ENV", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
    }
    env = {key: value for key, value in os.environ.items() if key in allowed}
    env["PATH"] = str(binary.parent) + os.pathsep + env.get("PATH", "")
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _run_cli(binary: Path, workspace: Path, config: Path, label: str,
             arguments: list[str], timeout: int) -> bytes:
    stdout_path = workspace / f"{label}.stdout"
    stderr_path = workspace / f"{label}.stderr"
    argv = [str(binary), "--config", str(config), "--workspace", str(workspace),
            *arguments]
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    stdout_limit = MAX_SCAN_STDOUT_BYTES if label == "scan" else MAX_CLI_OUTPUT_BYTES
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        try:
            process = subprocess.Popen(
                argv, cwd=workspace, env=_safe_environment(binary),
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                shell=False, creationflags=flags,
            )
        except OSError as exc:
            raise MSRFError("MSRF executable could not start") from exc
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if stdout_path.stat().st_size > stdout_limit or (
                stderr_path.stat().st_size > MAX_CLI_OUTPUT_BYTES
            ):
                process.kill()
                process.wait()
                raise MSRFError(f"MSRF {label} output exceeded its size limit")
            if time.monotonic() >= deadline:
                process.kill()
                process.wait()
                raise MSRFError(f"MSRF {label} timed out")
            time.sleep(0.1)
        if process.returncode != 0:
            raise MSRFError(
                f"MSRF {label} failed with exit {process.returncode}; "
                "restricted stdout/stderr remain in the private workspace"
            )
    if stdout_path.stat().st_size > stdout_limit:
        raise MSRFError(f"MSRF {label} output exceeded its size limit")
    return stdout_path.read_bytes()


def _json_object(raw: bytes, *, limit: int = MAX_CLI_OUTPUT_BYTES,
                 trailing: bool = False) -> dict[str, Any]:
    if len(raw) > limit:
        raise MSRFError("MSRF JSON response exceeds its size limit")
    if trailing:
        # MobSF prints progress on stdout before MSRF emits its small CLI JSON
        # summary, sometimes without a separating newline.
        index = raw.rfind(b"{")
        if index < 0 or len(raw) - index > MAX_CLI_OUTPUT_BYTES:
            raise MSRFError("MSRF scan summary is missing or oversized")
        raw = raw[index:]

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise MSRFError("MSRF JSON response has duplicate keys")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=unique,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                MSRFError("MSRF JSON response has a non-finite number")
            ),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise MSRFError("MSRF returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise MSRFError("MSRF response must be a JSON object")
    return value


def _safe_label(value: Any, *, title: bool) -> str:
    if not isinstance(value, str):
        return "[unavailable]"
    normalized = " ".join(value.split())
    pattern = _SAFE_TITLE if title else _SAFE_SECTION
    if not pattern.fullmatch(normalized) or _SECRET_LIKE.search(normalized):
        return "[redacted]"
    return normalized


def _candidates(appsec: dict[str, Any]) -> tuple[dict[str, int], list[dict[str, str]]]:
    counts: dict[str, int] = {}
    candidates: list[dict[str, str]] = []
    for severity in ("high", "warning", "info"):
        items = appsec.get(severity)
        if not isinstance(items, list) or len(items) > MAX_CANDIDATES:
            raise MSRFError("MSRF report candidate section is unsupported")
        counts[severity] = len(items)
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                raise MSRFError("MSRF candidate is not an object")
            digest = hashlib.sha256(json.dumps(
                item, sort_keys=True, ensure_ascii=True, separators=(",", ":")
            ).encode("utf-8")).hexdigest()
            candidates.append({
                "id": hashlib.sha256(
                    f"{severity}:{index}:{digest}".encode("ascii")
                ).hexdigest()[:20],
                "severity": severity,
                "title": _safe_label(item.get("title"), title=True),
                "section": _safe_label(item.get("section"), title=False),
            })
    if sum(counts.values()) > MAX_CANDIDATES:
        raise MSRFError("MSRF report has too many candidates")
    return counts, candidates


def _save_observation(scope: ScopeConfig, scan: dict[str, Any],
                      candidates: list[dict[str, str]]) -> tuple[Path, tuple[dict[str, str], ...], bool]:
    if _is_link(scope.evidence_root):
        raise MSRFError("evidence root cannot be a link")
    scope.evidence_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = scope.evidence_root / "tool-observations"
    folder = parent / "msrf"
    for path in (parent, folder):
        if _is_link(path):
            raise MSRFError("tool observation directory cannot be a link")
        path.mkdir(mode=0o700, exist_ok=True)
    identifier = uuid4().hex
    record: dict[str, Any] = {
        "schema_version": 1, "tool": "msrf", "scope_id": scope.scope_id,
        "package_id": scope.package_id, "artifact_sha256": scan["artifact_sha256"],
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "validation_kind": "IMPORT", "security_verdict": None,
        "status": "IMPORTED", "candidate_count": scan["candidate_count"],
        "candidate_counts": scan["candidate_counts"],
        "scan_hash": scan["scan_hash"], "report_sha256": scan["report_sha256"],
        "version": SUPPORTED_MSRF_VERSION,
    }
    selected = candidates[:300]
    while True:
        record["candidates"] = selected
        record["candidates_truncated"] = len(selected) < len(candidates)
        payload = (json.dumps(record, ensure_ascii=True, sort_keys=True,
                              separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) <= MAX_RECORD_BYTES:
            break
        if not selected:
            raise MSRFError("MSRF observation exceeds the storage limit")
        selected = selected[:-1]
    temporary = folder / f".{identifier}.tmp"
    destination = folder / f"{identifier}.json"
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise MSRFError("Could not save MSRF observation") from exc
    return destination, tuple(selected), len(selected) < len(candidates)


def run_scoped_msrf_scan(scope: ScopeConfig, executable: str | Path, *,
                         timeout_seconds: int = 600) -> MSRFScopedScan:
    """Scan the selected signed APK with external MSRF 0.3.10.

    This is intentionally a static-only seam.  MSRF's broad runtime commands
    must not bypass our device, package, host, and evidence gates.
    """
    if type(timeout_seconds) is not int or not 30 <= timeout_seconds <= 3600:
        raise MSRFError("timeout_seconds must be 30..3600")
    binary = Path(executable).expanduser()
    if not binary.is_absolute() or not binary.is_file() or _is_link(binary):
        raise MSRFError("MSRF executable must be an explicit regular absolute path")
    if not scope.authorization or scope.package_id not in scope.allowed_packages:
        raise MSRFError("selected scope is incomplete")
    if not _PACKAGE.fullmatch(scope.package_id):
        raise MSRFError("selected package ID is malformed")
    try:
        identity = inspect_apk(scope.artifact_path)
    except ArtifactError as exc:
        raise MSRFError("selected APK identity could not be verified") from exc
    if identity.package_id != scope.package_id or not identity.signature_verified:
        raise MSRFError("selected APK does not match the signed package in scope")
    sha256_before, md5_before = _artifact_hashes(scope.artifact_path)
    if identity.sha256 != sha256_before:
        raise MSRFError("APK identity changed before scanning")

    require_non_git_evidence_root(scope.evidence_root)
    workspace = _private_workspace(scope)
    config = _write_offline_config(workspace)
    version_raw = _run_cli(binary, workspace, config, "version", ["version"], 30)
    if version_raw.decode("utf-8", errors="replace").strip() != (
        f"msrf {SUPPORTED_MSRF_VERSION}"
    ):
        raise MSRFError("MSRF version differs from the reviewed pin")
    preflight = _json_object(_run_cli(
        binary, workspace, config, "preflight", ["preflight", "sast"], 60
    ))
    sast = preflight.get("sast")
    if not isinstance(sast, dict) or sast.get("ready") is not True:
        raise MSRFError("MSRF SAST preflight is not ready")

    summary = _json_object(_run_cli(
        binary, workspace, config, "scan", ["sast", "scan", str(scope.artifact_path)],
        timeout_seconds,
    ), limit=MAX_SCAN_STDOUT_BYTES, trailing=True)
    scan_hash = summary.get("hash")
    if not isinstance(scan_hash, str) or not _MD5.fullmatch(scan_hash):
        raise MSRFError("MSRF scan returned an invalid APK hash")
    if scan_hash != md5_before or summary.get("file_name") != scope.artifact_path.name:
        raise MSRFError("MSRF scan result does not match the selected APK")
    sha256_after, md5_after = _artifact_hashes(scope.artifact_path)
    if (sha256_after, md5_after) != (sha256_before, md5_before):
        raise MSRFError("selected APK changed during scanning")

    report_path = workspace / "reports" / f"{scan_hash}.json"
    report_bytes = _read_bounded_report(report_path)
    report = _json_object(report_bytes, limit=MAX_REPORT_BYTES)
    if report.get("hash") != scan_hash or report.get("file_name") != scope.artifact_path.name:
        raise MSRFError("MSRF cached report identity differs from the selected APK")
    if report.get("package_name") not in (None, scope.package_id):
        raise MSRFError("MSRF cached report package differs from scope")
    appsec = report.get("appsec")
    if not isinstance(appsec, dict):
        raise MSRFError("MSRF report has no appsec candidate section")
    counts, candidates = _candidates(appsec)
    count = sum(counts.values())
    if any(summary.get(severity) != counts[severity] for severity in counts):
        raise MSRFError("MSRF summary counts differ from the cached report")
    report_sha256 = hashlib.sha256(report_bytes).hexdigest()
    observation_path, selected, truncated = _save_observation(scope, {
        "artifact_sha256": sha256_before, "candidate_count": count,
        "candidate_counts": counts, "scan_hash": scan_hash,
        "report_sha256": report_sha256,
    }, candidates)
    return MSRFScopedScan(
        tool="msrf", validation_kind="IMPORT", security_verdict=None,
        version=SUPPORTED_MSRF_VERSION, artifact_sha256=sha256_before,
        artifact_md5=md5_before, package_id=scope.package_id, scan_hash=scan_hash,
        report_sha256=report_sha256,
        report_size=len(report_bytes), candidate_counts=counts,
        candidate_count=count, candidates=selected, candidates_truncated=truncated,
        contract_status="MSRF_0_3_10_APPSEC_ONLY", workspace_path=str(workspace),
        report_path=str(report_path), observation_path=str(observation_path),
    )
