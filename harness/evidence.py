"""Managed, context-bound evidence capture.

The local digest detects accidental changes, not a malicious host administrator.
Only text captured through this store is eligible for deterministic evaluation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Iterable
from uuid import uuid4


SCHEMA_VERSION = 1
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ATTEMPT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"),
    re.compile(r"(?i)\b(password|token|secret)\s*([=:])\s*([^\s,;]+)"),
)


class EvidenceError(ValueError):
    """Evidence cannot be trusted or read under the configured policy."""


def require_non_git_evidence_root(root: str | Path) -> None:
    """Keep sensitive target captures out of any Git checkout, even ignored paths."""
    resolved = Path(root).resolve()
    if any((parent / ".git").exists() for parent in (resolved, *resolved.parents)):
        raise EvidenceError("Sensitive evidence root must be outside a Git checkout")


@dataclass(frozen=True)
class EvidenceContext:
    run_id: str
    attempt_id: str
    test_id: str
    condition: str
    artifact_sha256: str
    package_id: str
    device_serial: str | None
    workflow: str | None
    checkpoint: str | None
    source_kind: str = "FIXTURE"
    collector: str = "harness.local"
    collector_version: str = "1"
    collection_scope: str = "logcat"
    control_event: str = "SECURE_ACTION_DONE"
    log_tag: str = "HarnessLab"
    capture_started: bool = False
    capture_complete: bool = False
    workflow_complete: bool = False
    identity_verified: bool = False
    artifact_signer_sha256: str | None = None
    artifact_target_sdk: str | None = None
    collector_binary_sha256: str | None = None
    policy_sha256: str | None = None
    policy_scope_id: str | None = None
    signed_apk_verified: bool = False

    def __post_init__(self) -> None:
        required = (
            "run_id", "attempt_id", "test_id", "condition", "package_id",
            "collector",
            "collector_version", "collection_scope",
            "control_event",
            "log_tag",
        )
        for name in required:
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise EvidenceError(f"{name} must be a nonempty string")
        if not _SHA_RE.fullmatch(self.artifact_sha256):
            raise EvidenceError("artifact_sha256 must be a lowercase SHA-256 hex digest")
        if not _ATTEMPT_RE.fullmatch(self.attempt_id):
            raise EvidenceError("attempt_id may contain only letters, digits, dots, dashes, and underscores")
        if self.source_kind not in {
            "FIXTURE", "EMULATOR", "PHYSICAL_DEVICE", "TARGET_APP", "STATIC_ARTIFACT", "BACKEND_API"
        }:
            raise EvidenceError("source_kind is unsupported")
        if self.source_kind == "STATIC_ARTIFACT":
            if any(value is not None for value in (self.device_serial, self.workflow, self.checkpoint)):
                raise EvidenceError("static artifact evidence cannot claim device or workflow context")
            for name in ("artifact_signer_sha256", "collector_binary_sha256", "policy_sha256"):
                if not isinstance(getattr(self, name), str) or not _SHA_RE.fullmatch(getattr(self, name)):
                    raise EvidenceError(f"{name} requires a lowercase SHA-256 digest")
            if not isinstance(self.policy_scope_id, str) or not self.policy_scope_id.strip():
                raise EvidenceError("static artifact evidence requires a policy scope ID")
            if not self.signed_apk_verified:
                raise EvidenceError("static artifact evidence requires verified APK signature provenance")
        elif self.source_kind == "BACKEND_API":
            if any(value is not None for value in (self.device_serial, self.workflow, self.checkpoint)):
                raise EvidenceError("backend API evidence cannot claim device or workflow context")
        elif any(not isinstance(value, str) or not value.strip()
                 for value in (self.device_serial, self.workflow, self.checkpoint)):
            raise EvidenceError("device_serial, workflow and checkpoint are required for non-static evidence")
        for name in (
            "capture_started", "capture_complete", "workflow_complete", "identity_verified",
            "signed_apk_verified",
        ):
            if type(getattr(self, name)) is not bool:
                raise EvidenceError(f"{name} must be boolean")


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    context: EvidenceContext
    captured_at: str
    content_sha256: str
    content_bytes: int
    relative_path: str
    redaction_state: str
    restricted: bool
    derivative_of: str | None = None
    media_type: str = "text/plain"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not _ID_RE.fullmatch(self.evidence_id):
            raise EvidenceError("invalid evidence ID")
        if not _SHA_RE.fullmatch(self.content_sha256):
            raise EvidenceError("invalid content digest")
        if type(self.content_bytes) is not int or self.content_bytes < 0:
            raise EvidenceError("invalid evidence size")
        if type(self.restricted) is not bool:
            raise EvidenceError("restricted must be boolean")
        try:
            captured = datetime.fromisoformat(self.captured_at)
        except (TypeError, ValueError) as error:
            raise EvidenceError("invalid capture timestamp") from error
        if captured.tzinfo is None:
            raise EvidenceError("capture timestamp has no timezone")


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact known literals and common credential forms; never claim completeness."""
    result = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        result = result.replace(secret, "[REDACTED]")
    result = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", result)
    result = _SECRET_PATTERNS[1].sub(r"\1\2[REDACTED]", result)
    return result


class EvidenceStore:
    def __init__(self, root: str | Path, max_bytes: int = 2_000_000):
        if max_bytes < 1:
            raise EvidenceError("max_bytes must be positive")
        self.root = Path(root)
        if self.root.is_symlink():
            raise EvidenceError("evidence root may not be a symlink")
        self.root.mkdir(parents=True, exist_ok=True)
        self.root = self.root.resolve(strict=True)
        self.max_bytes = max_bytes
        for name in ("restricted", "sanitized", "metadata"):
            child = self.root / name
            if child.is_symlink():
                raise EvidenceError(f"{name} may not be a symlink")
            child.mkdir(mode=0o700 if name == "restricted" else 0o755, exist_ok=True)
            if child.resolve(strict=True).parent != self.root:
                raise EvidenceError(f"{name} escapes evidence root")
            if name == "restricted" and os.name != "nt":
                child.chmod(0o700)

    def _path(self, relative_path: str, *, must_exist: bool) -> Path:
        candidate = Path(relative_path)
        if candidate.is_absolute() or candidate.drive or ".." in candidate.parts:
            raise EvidenceError("evidence path escapes managed root")
        path = self.root / candidate
        parent = path.parent.resolve(strict=True)
        if not parent.is_relative_to(self.root):
            raise EvidenceError("evidence path escapes managed root")
        if path.is_symlink():
            raise EvidenceError("evidence symlink is forbidden")
        if must_exist:
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(self.root) or not path.is_file():
                raise EvidenceError("evidence is not a managed regular file")
        return path

    def _write_record(
        self,
        context: EvidenceContext,
        text: str,
        *,
        restricted: bool,
        derivative_of: str | None,
    ) -> EvidenceRecord:
        payload = text.encode("utf-8")
        if len(payload) > self.max_bytes:
            raise EvidenceError("evidence exceeds configured size limit")
        evidence_id = uuid4().hex
        folder = "restricted" if restricted else "sanitized"
        relative_path = f"{folder}/{evidence_id}.txt"
        content_path = self._path(relative_path, must_exist=False)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(content_path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            context=context,
            captured_at=datetime.now(timezone.utc).isoformat(),
            content_sha256=hashlib.sha256(payload).hexdigest(),
            content_bytes=len(payload),
            relative_path=relative_path,
            redaction_state="RESTRICTED_ORIGINAL" if restricted else "SANITIZED_BEST_EFFORT",
            restricted=restricted,
            derivative_of=derivative_of,
        )
        metadata = self._path(f"metadata/{evidence_id}.json", must_exist=False)
        with metadata.open("x", encoding="utf-8") as output:
            json.dump(asdict(record), output, ensure_ascii=False, sort_keys=True)
        return record

    def capture_text(
        self,
        context: EvidenceContext,
        text: str,
        *,
        secrets: Iterable[str] = (),
    ) -> EvidenceRecord:
        """Capture a restricted original and return its sanitized derivative."""
        if not isinstance(text, str):
            raise EvidenceError("text evidence must be a string")
        original = self._write_record(context, text, restricted=True, derivative_of=None)
        return self._write_record(
            context,
            redact_text(text, secrets),
            restricted=False,
            derivative_of=original.evidence_id,
        )

    def capture_restricted_text(self, context: EvidenceContext, text: str) -> EvidenceRecord:
        """Retain sensitive original evidence without a potentially unsafe public derivative."""
        if not isinstance(text, str):
            raise EvidenceError("text evidence must be a string")
        return self._write_record(context, text, restricted=True, derivative_of=None)

    def capture_binary(
        self,
        context: EvidenceContext,
        data: bytes,
        *,
        media_type: str = "image/png",
    ) -> EvidenceRecord:
        """Store a screenshot as restricted original evidence, without claiming redaction."""
        signatures = {
            "image/png": (b"\x89PNG\r\n\x1a\n", ".png"),
            "image/jpeg": (b"\xff\xd8\xff", ".jpg"),
        }
        if media_type not in signatures:
            raise EvidenceError("unsupported binary evidence media type")
        if not isinstance(data, bytes):
            raise EvidenceError("binary evidence must be bytes")
        signature, extension = signatures[media_type]
        if not data.startswith(signature):
            raise EvidenceError("binary evidence does not match media type")
        if len(data) > self.max_bytes:
            raise EvidenceError("evidence exceeds configured size limit")
        evidence_id = uuid4().hex
        relative_path = f"restricted/{evidence_id}{extension}"
        content_path = self._path(relative_path, must_exist=False)
        with content_path.open("xb") as output:
            output.write(data)
        if os.name != "nt":
            content_path.chmod(0o600)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            context=context,
            captured_at=datetime.now(timezone.utc).isoformat(),
            content_sha256=hashlib.sha256(data).hexdigest(),
            content_bytes=len(data),
            relative_path=relative_path,
            redaction_state="UNREDACTED_RESTRICTED",
            restricted=True,
            media_type=media_type,
        )
        metadata = self._path(f"metadata/{evidence_id}.json", must_exist=False)
        with metadata.open("x", encoding="utf-8") as output:
            json.dump(asdict(record), output, ensure_ascii=False, sort_keys=True)
        return record

    def load(self, evidence_id: str) -> EvidenceRecord:
        if not _ID_RE.fullmatch(evidence_id):
            raise EvidenceError("invalid evidence ID")
        metadata = self._path(f"metadata/{evidence_id}.json", must_exist=True)
        if metadata.stat().st_size > 32_000:
            raise EvidenceError("evidence metadata is too large")
        try:
            raw = json.loads(metadata.read_text(encoding="utf-8"))
            raw["context"] = EvidenceContext(**raw["context"])
            record = EvidenceRecord(**raw)
        except (TypeError, KeyError, ValueError, json.JSONDecodeError) as error:
            raise EvidenceError("invalid evidence metadata") from error
        if record.evidence_id != evidence_id or record.schema_version != SCHEMA_VERSION:
            raise EvidenceError("unsupported or mismatched evidence metadata")
        self._validate_record_path(record)
        return record

    @staticmethod
    def _validate_record_path(record: EvidenceRecord) -> None:
        extensions = {"text/plain": ".txt", "image/png": ".png", "image/jpeg": ".jpg"}
        extension = extensions.get(record.media_type)
        if extension is None:
            raise EvidenceError("unsupported evidence media type")
        folder = "restricted" if record.restricted else "sanitized"
        if record.relative_path != f"{folder}/{record.evidence_id}{extension}":
            raise EvidenceError("evidence path does not match its managed ID and media type")

    def _retirement_marker(self, evidence_id: str) -> Path:
        return self._path(f"metadata/{evidence_id}.retired.json", must_exist=False)

    def read_bytes(self, evidence: EvidenceRecord | str) -> bytes:
        record = self.load(evidence) if isinstance(evidence, str) else evidence
        self._validate_record_path(record)
        if self._retirement_marker(record.evidence_id).exists():
            raise EvidenceError("evidence content was retired under the retention policy")
        if record.content_bytes > self.max_bytes:
            raise EvidenceError("evidence exceeds configured size limit")
        path = self._path(record.relative_path, must_exist=True)
        payload = path.read_bytes()
        if len(payload) != record.content_bytes:
            raise EvidenceError("evidence content size changed")
        if hashlib.sha256(payload).hexdigest() != record.content_sha256:
            raise EvidenceError("evidence content digest changed")
        return payload

    def retention_plan(self, *, older_than_days: int, now: datetime | None = None) -> dict:
        """Identify expired managed content; include linked originals and derivatives."""
        if type(older_than_days) is not int or older_than_days < 1:
            raise EvidenceError("older_than_days must be a positive integer")
        reference = now or datetime.now(timezone.utc)
        if reference.tzinfo is None:
            raise EvidenceError("retention reference time must include a timezone")
        cutoff = reference - timedelta(days=older_than_days)
        metadata_dir = self.root / "metadata"
        files = list(metadata_dir.glob("*.json"))
        if len(files) > 100_000:
            raise EvidenceError("too many evidence metadata files for one retention operation")
        records = {
            path.stem: self.load(path.stem)
            for path in files if _ID_RE.fullmatch(path.stem)
        }
        selected = {
            evidence_id for evidence_id, record in records.items()
            if datetime.fromisoformat(record.captured_at) <= cutoff
        }
        # A sanitized derivative and its restricted original form one retention
        # group. Expiry of either member retires both, so no orphaned copy stays.
        changed = True
        while changed:
            before = len(selected)
            for evidence_id, record in records.items():
                parent = record.derivative_of
                if parent and (evidence_id in selected or parent in selected):
                    if parent not in records:
                        raise EvidenceError("retention group has missing original metadata")
                    selected.update((evidence_id, parent))
            changed = len(selected) != before
        entries = []
        for evidence_id in sorted(selected):
            record = records[evidence_id]
            marker = self._retirement_marker(evidence_id)
            if marker.exists() and not marker.is_file():
                raise EvidenceError("retirement marker is not a regular file")
            entries.append({
                "evidence_id": evidence_id,
                "run_id": record.context.run_id,
                "captured_at": record.captured_at,
                "content_bytes": record.content_bytes,
                "media_type": record.media_type,
                "restricted": record.restricted,
                "derivative_of": record.derivative_of,
                "retired": marker.exists(),
            })
        return {
            "older_than_days": older_than_days,
            "cutoff": cutoff.isoformat(),
            "candidate_count": len(entries),
            "candidate_bytes": sum(entry["content_bytes"] for entry in entries),
            "entries": entries,
            "reports_require_regeneration_after_apply": True,
        }

    def apply_retention(self, *, older_than_days: int, now: datetime | None = None) -> dict:
        """Retire only validated managed content, leaving metadata and tombstones."""
        plan = self.retention_plan(older_than_days=older_than_days, now=now)
        retired_now = 0
        for entry in plan["entries"]:
            record = self.load(entry["evidence_id"])
            marker = self._retirement_marker(record.evidence_id)
            if marker.exists() and not marker.is_file():
                raise EvidenceError("retirement marker is not a regular file")
            relative = record.relative_path
            path = self._path(relative, must_exist=not marker.exists())
            if not path.exists():
                continue
            # Verify the exact managed content before removing it. A corrupted
            # file needs review; retirement must not hide that evidence change.
            payload = path.read_bytes()
            if len(payload) != record.content_bytes or hashlib.sha256(payload).hexdigest() != record.content_sha256:
                raise EvidenceError("evidence content changed; retention stopped for review")
            if not marker.exists():
                with marker.open("x", encoding="utf-8") as output:
                    json.dump({
                        "evidence_id": record.evidence_id,
                        "retired_at": datetime.now(timezone.utc).isoformat(),
                        "retention_days": older_than_days,
                        "content_sha256": record.content_sha256,
                    }, output, sort_keys=True)
            path.unlink()
            retired_now += 1
        return {**plan, "retired_now": retired_now}

    def read_text(self, evidence: EvidenceRecord | str) -> str:
        record = self.load(evidence) if isinstance(evidence, str) else evidence
        if record.media_type != "text/plain":
            raise EvidenceError("evidence is not text")
        try:
            return self.read_bytes(record).decode("utf-8")
        except UnicodeDecodeError as error:
            raise EvidenceError("text evidence is not UTF-8") from error
