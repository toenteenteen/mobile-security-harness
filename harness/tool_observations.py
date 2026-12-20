"""Read and retain bounded external-tool metadata without creating verdicts."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

from .config import ScopeConfig
from .evidence import redact_text


KINDS = {"mobsf": "IMPORT", "msrf": "IMPORT",
         "mobix": "TRAFFIC_CANDIDATE_IMPORT", "appium": "UI_OBSERVATION",
         "frida": "INSTRUMENTATION_OBSERVATION"}
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\Z")
_TIME = re.compile(r"[0-9T:.+Z-]{10,40}\Z")
MAX_RECORD_BYTES = 65_536


class ToolObservationError(ValueError):
    pass


def _is_link(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _directory(config: ScopeConfig, tool: str) -> Path:
    if tool not in KINDS:
        raise ToolObservationError("Unknown external tool")
    current = config.evidence_root
    for child_name in (None, "tool-observations", tool):
        if child_name is not None:
            current = current / child_name
        if _is_link(current):
            raise ToolObservationError("Tool observation directory cannot be a link")
        current.mkdir(mode=0o700, parents=child_name is None, exist_ok=True)
    return current


def save_frida_observation(config: ScopeConfig, observation: Any) -> Path:
    """Retain only known Frida lab fields after its bounded attempt completes."""
    if (observation.validation_kind != KINDS["frida"]
            or observation.security_verdict is not None
            or observation.package_id != config.package_id
            or observation.device_serial != config.device_serial
            or observation.status not in {"OBSERVED", "INCONCLUSIVE"}
            or not _HEX.fullmatch(observation.artifact_sha256)):
        raise ToolObservationError("Frida observation does not match the selected scope")
    record = {
        "schema_version": 1, "tool": "frida", "scope_id": config.scope_id,
        "package_id": config.package_id, "device_serial": config.device_serial,
        "artifact_sha256": observation.artifact_sha256,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "validation_kind": KINDS["frida"], "security_verdict": None,
        "status": observation.status, "attempt_id": observation.attempt_id,
        "workflow_complete": observation.workflow_complete,
        "hook_ready": observation.hook_ready,
        "hook_events": list(observation.hook_events),
        "installed_identity_before": observation.installed_identity_before,
        "installed_identity_after": observation.installed_identity_after,
        "process_stable": observation.process_stable,
        "capture_complete": observation.capture_complete,
        "output_sha256": observation.output_sha256,
    }
    folder = _directory(config, "frida")
    identifier = uuid4().hex
    temporary = folder / f".{identifier}.tmp"
    destination = folder / f"{identifier}.json"
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise ToolObservationError("Could not save Frida observation") from exc
    return destination


def _candidate_previews(config: ScopeConfig, tool: str, data: dict[str, Any]) -> tuple[list[dict[str, str]], bool]:
    if tool not in {"msrf", "mobix"}:
        return [], False
    candidates = data.get("candidates", [])
    if not isinstance(candidates, list) or len(candidates) > 300:
        raise ValueError("invalid candidate list")
    preview: list[dict[str, str]] = []
    for item in candidates[:30]:
        if not isinstance(item, dict):
            raise ValueError("invalid candidate")
        if tool == "msrf":
            rule, severity, title, section = (item.get(key) for key in ("id", "severity", "title", "section"))
            if any(not isinstance(value, str) or len(value) > maximum or "\n" in value or "\r" in value
                   for value, maximum in ((rule, 100), (severity, 24), (title, 180), (section, 100))):
                raise ValueError("invalid MSRF candidate")
            preview.append({"kind": severity, "label": redact_text(f"{rule}: {title}")[:220],
                            "location": redact_text(section)})
        else:
            kind, host, path = (item.get(key) for key in ("type", "host", "path"))
            if (not isinstance(kind, str) or len(kind) > 80 or not isinstance(host, str)
                    or host.lower() not in config.allowed_hosts or not isinstance(path, str)
                    or len(path) > 256 or not path.startswith("/") or "?" in path or "#" in path
                    or any(c in value for value in (kind, host, path) for c in "\r\n")):
                raise ValueError("invalid Mobix candidate")
            preview.append({"kind": kind, "label": redact_text(path), "location": host.lower()})
    return preview, bool(data.get("candidates_truncated", False) or len(candidates) > 30)


def list_tool_observations(config: ScopeConfig, *, limit: int = 20) -> dict[str, Any]:
    """Show known metadata from the selected scope, never scanner or UI content."""
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ToolObservationError("limit must be 1..50")
    base = config.evidence_root / "tool-observations"
    if not base.is_dir() or _is_link(base):
        return {"validation_kind": "STORED_TOOL_METADATA", "security_verdict": None,
                "entries": [], "invalid_count": 0, "truncated": False}
    entries: list[tuple[float, dict[str, Any]]] = []
    invalid = 0
    for tool, kind in KINDS.items():
        folder = base / tool
        if not folder.is_dir() or _is_link(folder):
            continue
        for path in folder.glob("*.json"):
            if not path.is_file() or _is_link(path) or not _ID.fullmatch(path.stem):
                invalid += 1
                continue
            try:
                if path.stat().st_size > MAX_RECORD_BYTES:
                    raise ValueError("oversized")
                raw = path.read_bytes()
                data = json.loads(raw)
                if (not isinstance(data, dict) or data.get("schema_version") != 1
                        or data.get("tool") != tool or data.get("validation_kind") != kind
                        or data.get("security_verdict", "missing") is not None
                        or data.get("scope_id") != config.scope_id
                        or data.get("package_id") != config.package_id
                        or not isinstance(data.get("artifact_sha256"), str)
                        or not _HEX.fullmatch(data["artifact_sha256"])):
                    raise ValueError("invalid scope or schema")
                timestamp = data.get("captured_at", data.get("imported_at_utc"))
                if not isinstance(timestamp, str) or not _TIME.fullmatch(timestamp):
                    timestamp = None
                status = data.get("status") if tool != "mobsf" else "IMPORTED"
                if status not in {"IMPORTED", "OBSERVED", "INCONCLUSIVE"}:
                    raise ValueError("invalid status")
                count = data.get("candidate_count", 0) if tool in {"mobsf", "msrf", "mobix"} else 0
                if type(count) is not int or not 0 <= count <= 5000:
                    raise ValueError("invalid candidate count")
                preview, preview_truncated = _candidate_previews(config, tool, data)
                entries.append((path.stat().st_mtime, {
                    "tool": tool, "validation_kind": kind, "status": status,
                    "artifact_sha256": data["artifact_sha256"],
                    "captured_at": timestamp, "candidate_count": count,
                    "candidate_preview": preview, "candidate_preview_truncated": preview_truncated,
                    "record_sha256": hashlib.sha256(raw).hexdigest(),
                    "security_verdict": None,
                }))
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                invalid += 1
    entries.sort(key=lambda pair: pair[0], reverse=True)
    return {"validation_kind": "STORED_TOOL_METADATA", "security_verdict": None,
            "entries": [entry for _, entry in entries[:limit]],
            "invalid_count": invalid, "truncated": len(entries) > limit}
