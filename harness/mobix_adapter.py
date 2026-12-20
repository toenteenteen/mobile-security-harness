"""Import scoped traffic candidates from a pinned external Mobix checkout.

Mobix remains a separate MIT-licensed tool. Its live ``mp scan`` command can
capture every host, and its feed matches host substrings. This adapter only
accepts an existing private mitmproxy capture, first copies exact-host flows
with our filter, and then invokes Mobix's offline analyzer. Candidate metadata
never becomes a vulnerability verdict or managed assessment coverage.
"""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
from uuid import uuid4

from .artifact import inspect_apk
from .config import ScopeConfig
from .evidence import require_non_git_evidence_root


MOBIX_COMMIT = "a6eca1241b8356b01aefa8ff5df312fa3001dd55"
MOBIX_FEED_SHA256 = "d677a57820c2bc6134633ae1eb362fb2050d7847f2a04956e1acd871e08823a0"
MAX_CAPTURE_BYTES = 64 * 1024 * 1024
MAX_FEED_BYTES = 16 * 1024 * 1024
MAX_FLOW_COUNT = 5000
MAX_CANDIDATES_IN_OBSERVATION = 100
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_HOST = re.compile(r"[a-z0-9][a-z0-9.:-]{0,252}\Z")
_METHOD = re.compile(r"[A-Z]{3,10}\Z")
_TYPE = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
_HEX_ID = re.compile(r"[0-9a-f]{16,}\Z", re.I)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.I)
_PUBLIC_ROUTE_SEGMENTS = frozenset({
    "api", "v1", "v2", "v3", "users", "user", "accounts", "account",
    "profiles", "profile", "auth", "login", "logout", "sessions", "session",
    "transactions", "transaction", "transfers", "transfer", "otp", "pin",
    "verify", "settings", "balances", "balance", "status", "health", "me",
})


class MobixError(ValueError):
    """The capture, upstream checkout, or candidate output is unsafe."""


def _is_link(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def _under_root(path: str | Path, root: str | Path, suffix: str) -> Path:
    raw_base = Path(root).expanduser()
    if _is_link(raw_base):
        raise MobixError("allowed input root cannot be a link")
    try:
        lexical_base = raw_base.absolute()
        base = raw_base.resolve(strict=True)
        target = Path(path).expanduser()
        if ".." in target.parts:
            raise MobixError("input traversal is not allowed")
        if not target.is_absolute():
            target = lexical_base / target
        target = target.absolute()
        if target.is_relative_to(lexical_base):
            relative = target.relative_to(lexical_base)
        elif target.is_relative_to(base):
            relative = target.relative_to(base)
        else:
            raise MobixError("input is outside the allowed root")
        current = base
        for part in relative.parts:
            current = current / part
            if _is_link(current):
                raise MobixError("linked capture input is not allowed")
        resolved = (base / relative).resolve(strict=True)
        if not resolved.is_relative_to(base) or not resolved.is_file() or resolved.suffix.lower() != suffix:
            raise MobixError("capture input is not a confined regular file")
        return resolved
    except (OSError, RuntimeError) as exc:
        raise MobixError("capture input is missing or outside the allowed root") from exc


def _digest_file(path: Path, max_bytes: int, *, allow_empty: bool = False) -> tuple[str, int]:
    before = path.stat()
    if before.st_size > max_bytes or (before.st_size == 0 and not allow_empty):
        raise MobixError("input or output exceeds its size limit")
    digest = sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise MobixError("input or output exceeds its size limit")
            digest.update(chunk)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise MobixError("input changed while being read")
    return digest.hexdigest(), size


def _safe_path(value: Any) -> str:
    """Keep simple endpoint paths; mask IDs and suppress unusual path data."""
    if (not isinstance(value, str) or not value.startswith("/") or len(value) > 180
            or "?" in value or "#" in value or "%" in value
            or any(ord(char) < 32 or ord(char) > 126 for char in value)):
        return "/_redacted"
    parts: list[str] = []
    for part in value.split("/"):
        if not re.fullmatch(r"[A-Za-z0-9_.~-]*", part):
            return "/_redacted"
        if part and (part.isdigit() or _HEX_ID.fullmatch(part) or _UUID.fullmatch(part)
                     or len(part) > 32 or part.lower() not in _PUBLIC_ROUTE_SEGMENTS):
            parts.append("{id}")
        else:
            parts.append(part)
    return "/".join(parts)


def _limited_output(path: Path) -> tuple[str, int]:
    if _is_link(path) or not path.is_file():
        raise MobixError("Mobix feed output is missing or linked")
    return _digest_file(path, MAX_FEED_BYTES, allow_empty=True)


def _import_feed(path: Path, approved_hosts: frozenset[str]) -> tuple[int, int, bool, list[dict[str, Any]]]:
    flow_count = 0
    candidate_count = 0
    truncated = False
    candidates: list[dict[str, Any]] = []
    with path.open("rb") as source:
        for raw in source:
            if len(raw) > 64 * 1024:
                raise MobixError("Mobix emitted an oversized flow record")
            flow_count += 1
            if flow_count > MAX_FLOW_COUNT:
                raise MobixError("Mobix emitted too many flow records")
            try:
                data = json.loads(raw)
            except (UnicodeError, ValueError, RecursionError) as exc:
                raise MobixError("Mobix emitted invalid flow JSON") from exc
            if not isinstance(data, dict):
                raise MobixError("Mobix flow is not an object")
            host = data.get("host")
            method = data.get("method")
            index = data.get("i")
            if (not isinstance(host, str) or host.lower() not in approved_hosts
                    or not isinstance(method, str) or not _METHOD.fullmatch(method)
                    or type(index) is not int or index < 1):
                raise MobixError("Mobix flow escaped the selected scope or has invalid metadata")
            kinds = data.get("flag_types", [])
            idors = data.get("idor_candidates", [])
            if (not isinstance(kinds, list) or len(kinds) > 40
                    or any(not isinstance(kind, str) or not _TYPE.fullmatch(kind) for kind in kinds)
                    or not isinstance(idors, list) or len(idors) > 8):
                raise MobixError("Mobix candidate metadata is invalid")
            unique_kinds = set(kinds)
            if idors:
                unique_kinds.add("idor_candidate")
            record_digest = sha256(raw).hexdigest()
            safe_path = _safe_path(data.get("path"))
            for kind in sorted(unique_kinds):
                candidate_count += 1
                if len(candidates) < MAX_CANDIDATES_IN_OBSERVATION:
                    candidates.append({
                        "type": kind, "host": host.lower(), "method": method,
                        "path": safe_path, "path_sha256": sha256(str(data.get("path", "")).encode("utf-8", "replace")).hexdigest(),
                        "flow_index": index, "source_record_sha256": record_digest,
                    })
                else:
                    truncated = True
    return flow_count, min(candidate_count, 5000), truncated or candidate_count > 5000, candidates


def _run(args: list[str], *, cwd: Path, timeout_seconds: float) -> str:
    # Never forward assessment credentials or AI provider keys to upstream code.
    permitted = {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "HOME", "USERPROFILE", "LANG", "LC_ALL"}
    env = {key: value for key, value in os.environ.items() if key.upper() in permitted}
    env["MP_MAX_BODY"] = "1000"
    try:
        process = subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                                 text=True, encoding="utf-8", errors="replace",
                                 timeout=timeout_seconds, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MobixError("Mobix worker did not finish within the configured limit") from exc
    if process.returncode != 0:
        raise MobixError(f"Mobix worker failed with exit code {process.returncode}; private output may be incomplete")
    if len(process.stdout) > 8192 or len(process.stderr) > 8192:
        raise MobixError("Mobix worker emitted oversized console output")
    return process.stdout


def _save_observation(config: ScopeConfig, record: dict[str, Any], identifier: str) -> Path:
    root = config.evidence_root
    base = root / "tool-observations"
    folder = base / "mobix"
    for item in (root, base, folder):
        if _is_link(item):
            raise MobixError("observation directory may not be a link")
        item.mkdir(mode=0o700, exist_ok=True)
    if folder.resolve(strict=True).parent != base.resolve(strict=True):
        raise MobixError("observation directory escaped the evidence root")
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > 65_536:
        raise MobixError("Mobix observation exceeds the metadata record limit")
    temporary = folder / f".{identifier}.tmp"
    destination = folder / f"{identifier}.json"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise MobixError("could not retain Mobix observation metadata") from exc
    return destination


def analyze_mobix_capture(
    config: ScopeConfig, *, flow_path: str | Path, input_root: str | Path,
    mobix_root: str | Path, python_executable: str | Path | None = None,
    expected_script_sha256: str | None = None, timeout_seconds: float = 120,
) -> dict[str, Any]:
    """Run pinned Mobix offline feed on an exact-host subset of a private capture."""
    if (not config.scope_id or not config.authorization or not config.allowed_hosts
            or config.package_id not in config.allowed_packages):
        raise MobixError("approved scope, package, and hosts are required")
    approved_hosts = frozenset(host.lower() for host in config.allowed_hosts)
    if any(not _HOST.fullmatch(host) or ".." in host for host in approved_hosts):
        raise MobixError("allowed_hosts must contain exact hostnames or IP literals")
    if not isinstance(timeout_seconds, (int, float)) or not 1 <= timeout_seconds <= 300:
        raise MobixError("timeout_seconds must be between 1 and 300")
    expected_digest = expected_script_sha256 or MOBIX_FEED_SHA256
    if not isinstance(expected_digest, str) or not _SHA.fullmatch(expected_digest):
        raise MobixError("expected Mobix script SHA-256 is invalid")
    require_non_git_evidence_root(config.evidence_root)
    require_non_git_evidence_root(input_root)
    capture = _under_root(flow_path, input_root, ".mitm")
    input_sha256, input_size = _digest_file(capture, MAX_CAPTURE_BYTES)
    checkout = Path(mobix_root).expanduser().resolve(strict=True)
    script = checkout / "scripts" / "mpfeed.py"
    if _is_link(script) or not script.is_file() or script.resolve(strict=True).parent != (checkout / "scripts").resolve(strict=True):
        raise MobixError("Mobix offline feed script is missing or linked")
    script_sha256, _ = _digest_file(script, 2 * 1024 * 1024)
    if script_sha256 != expected_digest:
        raise MobixError("Mobix feed script differs from the reviewed upstream pin")
    # Keep the venv path spelling: resolving bin/python on macOS can bypass its
    # virtual-environment configuration and lose the mitmproxy dependency.
    interpreter = Path(python_executable or sys.executable).expanduser().absolute()
    if not interpreter.is_file():
        raise MobixError("selected Python interpreter is missing")
    artifact = inspect_apk(config.artifact_path)
    if not artifact.signature_verified or artifact.package_id != config.package_id:
        raise MobixError("selected signed APK differs from the approved package")

    identifier = uuid4().hex
    restricted = config.evidence_root / "restricted" / "mobix" / identifier
    if _is_link(config.evidence_root) or _is_link(config.evidence_root / "restricted") or _is_link(restricted.parent):
        raise MobixError("restricted evidence directory may not be a link")
    restricted.mkdir(mode=0o700, parents=True, exist_ok=False)
    scoped_file = restricted / "scoped.mitm"
    filter_script = Path(__file__).with_name("_mobix_filter.py")
    filter_output = _run(
        [str(interpreter), "-B", str(filter_script), str(capture), str(scoped_file),
         "--hosts-json", json.dumps(sorted(approved_hosts)), "--max-flows", str(MAX_FLOW_COUNT)],
        cwd=checkout, timeout_seconds=timeout_seconds,
    )
    try:
        counts = json.loads(filter_output)
    except (ValueError, TypeError) as exc:
        raise MobixError("exact-host prefilter returned invalid counts") from exc
    if (not isinstance(counts, dict) or any(type(counts.get(key)) is not int or counts[key] < 0
                                             for key in ("seen", "kept", "excluded", "non_http"))
            or counts["seen"] != counts["kept"] + counts["excluded"] + counts["non_http"]):
        raise MobixError("exact-host prefilter returned inconsistent counts")
    scoped_sha256, scoped_size = _digest_file(scoped_file, MAX_CAPTURE_BYTES, allow_empty=True)
    feed_dir = restricted / "feed"
    _run([str(interpreter), "-B", str(script), str(scoped_file),
          "--scope", ",".join(sorted(approved_hosts)), "--out", str(feed_dir)],
         cwd=checkout, timeout_seconds=timeout_seconds)
    output_files: dict[str, dict[str, Any]] = {}
    for name in ("flows.jsonl", "flags.jsonl", "index.md", "surface.md"):
        digest, size = _limited_output(feed_dir / name)
        output_files[name] = {"sha256": digest, "bytes": size}
    flow_count, candidate_count, truncated, candidates = _import_feed(
        feed_dir / "flows.jsonl", approved_hosts)
    if flow_count > counts["kept"]:
        raise MobixError("Mobix feed contains more flows than the exact-host subset")
    record = {
        "schema_version": 1, "tool": "mobix", "scope_id": config.scope_id,
        "package_id": config.package_id, "artifact_sha256": artifact.sha256,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "validation_kind": "TRAFFIC_CANDIDATE_IMPORT", "security_verdict": None,
        "status": "IMPORTED", "flow_attribution": "UNVERIFIED_CAPTURE",
        "source_commit": MOBIX_COMMIT, "script_sha256": script_sha256,
        "input_flow_sha256": input_sha256, "input_flow_bytes": input_size,
        "scoped_flow_sha256": scoped_sha256, "scoped_flow_bytes": scoped_size,
        "seen_flow_count": counts["seen"], "scoped_flow_count": counts["kept"],
        "excluded_flow_count": counts["excluded"], "non_http_flow_count": counts["non_http"],
        "feed_flow_count": flow_count, "candidate_count": candidate_count,
        "candidates_truncated": truncated, "candidates": candidates,
        "private_evidence_relative_path": f"restricted/mobix/{identifier}",
        "output_files": output_files,
    }
    observation_path = _save_observation(config, record, identifier)
    return {"observation": record, "observation_path": str(observation_path),
            "private_evidence_path": str(restricted)}
