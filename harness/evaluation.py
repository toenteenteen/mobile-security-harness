"""Narrow deterministic assertions and append-only execution history."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from contextlib import contextmanager, closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Iterator

from .evidence import EvidenceContext, EvidenceError, EvidenceStore
from .static_checks import AAPT2_VERSION, CHECK_IDS, StaticCheckError, evaluate_manifest_attributes, parse_application_attributes


EXECUTION_STATES = {"COMPLETED", "BLOCKED", "ERROR", "CANCELLED"}
VERDICTS = {"PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN", "NOT_APPLICABLE"}


@dataclass(frozen=True)
class Evaluation:
    run_id: str
    attempt_id: str
    test_id: str
    execution_state: str
    verdict: str
    reason: str
    evidence_ids: tuple[str, ...]
    evaluated_at: str
    source_kind: str
    cleanup_error: str | None = None
    auxiliary_evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.execution_state not in EXECUTION_STATES:
            raise ValueError("invalid execution state")
        if self.verdict not in VERDICTS:
            raise ValueError("invalid verdict")
        if self.execution_state != "COMPLETED" and self.verdict in {"PASS", "FAIL"}:
            raise ValueError("incomplete execution cannot pass or fail")
        if self.verdict in {"PASS", "FAIL"} and not self.evidence_ids:
            raise ValueError("PASS and FAIL require captured evidence references")
        if self.verdict == "NOT_APPLICABLE":
            raise ValueError("N/A requires a separate applicability decision")


def _result(
    expected: EvidenceContext,
    execution_state: str,
    verdict: str,
    reason: str,
    evidence_id: str | None,
) -> Evaluation:
    return Evaluation(
        run_id=expected.run_id,
        attempt_id=expected.attempt_id,
        test_id=expected.test_id,
        execution_state=execution_state,
        verdict=verdict,
        reason=reason,
        evidence_ids=(evidence_id,) if evidence_id else (),
        evaluated_at=datetime.now(timezone.utc).isoformat(),
        source_kind=expected.source_kind,
    )


def evaluate_log_absence(
    store: EvidenceStore,
    evidence_id: str | None,
    expected: EvidenceContext,
    marker: str,
    *,
    max_age_seconds: int = 3600,
    reference_time: datetime | None = None,
) -> Evaluation:
    """FAIL on a relevant observed marker; PASS only after healthy complete capture.

    A local file, arbitrary digest, reviewer string, scanner label, or model opinion
    cannot be supplied as evidence. The capture must exist in the managed store.
    """
    if not isinstance(marker, str) or not marker or len(marker) > 256:
        raise ValueError("marker must be a nonempty string of at most 256 characters")
    if max_age_seconds < 1:
        raise ValueError("max_age_seconds must be positive")
    if reference_time is not None and reference_time.tzinfo is None:
        raise ValueError("reference_time must include a timezone")
    if not evidence_id:
        return _result(expected, "BLOCKED", "INCONCLUSIVE", "No captured log evidence", None)
    try:
        record = store.load(evidence_id)
        if record.restricted or not record.derivative_of:
            raise EvidenceError("a sanitized derivative with a captured original is required")
        original = store.load(record.derivative_of)
        if not original.restricted or original.derivative_of is not None:
            raise EvidenceError("invalid original evidence link")
        if original.context != record.context:
            raise EvidenceError("sanitized and original contexts disagree")
        actual = original.context
        for field in (
            "run_id", "attempt_id", "test_id", "condition", "artifact_sha256",
            "package_id", "device_serial", "workflow", "checkpoint", "source_kind",
            "collector", "collector_version", "collection_scope", "control_event", "log_tag",
        ):
            if getattr(actual, field) != getattr(expected, field):
                raise EvidenceError(f"evidence {field} does not match the assessment")
        if actual.collection_scope != "logcat":
            raise EvidenceError("log assertion requires logcat evidence")
        observed_at = datetime.fromisoformat(original.captured_at)
        if observed_at.tzinfo is None:
            raise EvidenceError("capture time has no timezone")
        age = ((reference_time or datetime.now(timezone.utc)) - observed_at).total_seconds()
        if age > max_age_seconds or age < -60:
            raise EvidenceError("evidence is stale or dated in the future")
        if not actual.identity_verified:
            raise EvidenceError("artifact/package/device identity was not verified")
        if not actual.capture_started:
            raise EvidenceError("log capture did not start")
        raw_log = store.read_text(original)
        # A changed public derivative cannot become a trusted report reference.
        store.read_text(record)
    except (EvidenceError, OSError) as error:
        return _result(expected, "BLOCKED", "INCONCLUSIVE", str(error), evidence_id)

    current_marker = False
    unscoped_marker = False
    current_control = False
    tag_pattern = re.compile(
        rf"(?<![A-Za-z0-9_.]){re.escape(actual.log_tag)}(?:\(\s*\d+\s*\))?:"
    )
    for line in raw_log.splitlines():
        match = re.search(r"\battempt_id=([A-Za-z0-9._-]+)", line)
        line_attempt = match.group(1) if match else None
        tagged = tag_pattern.search(line) is not None
        if marker in line:
            if tagged and line_attempt == expected.attempt_id:
                current_marker = True
            elif line_attempt is None or not tagged:
                unscoped_marker = True
        if tagged and actual.control_event in line and line_attempt == expected.attempt_id:
            current_control = True
    if current_marker:
        return _result(
            expected, "COMPLETED", "FAIL",
            "Configured sensitive marker appeared in captured app log interval",
            evidence_id,
        )
    if unscoped_marker:
        return _result(
            expected, "BLOCKED", "INCONCLUSIVE",
            "Sensitive marker has no attempt ID and cannot be attributed safely",
            evidence_id,
        )
    if not actual.capture_complete:
        return _result(
            expected, "BLOCKED", "INCONCLUSIVE", "Log capture interval is incomplete",
            evidence_id,
        )
    if not actual.workflow_complete:
        return _result(
            expected, "BLOCKED", "INCONCLUSIVE", "Required workflow did not complete",
            evidence_id,
        )
    if not current_control:
        return _result(
            expected, "BLOCKED", "INCONCLUSIVE",
            "Current-attempt control event was not observed",
            evidence_id,
        )
    return _result(
        expected, "COMPLETED", "PASS",
        "No configured marker in the complete, healthy observed log interval",
        evidence_id,
    )


def _read_static_text(
    store: EvidenceStore, evidence_id: str, expected: EvidenceContext,
    reference_time: datetime, max_age_seconds: int,
) -> str:
    derivative = store.load(evidence_id)
    if derivative.restricted or not derivative.derivative_of or derivative.context != expected:
        raise EvidenceError("static evidence is not a context-matched sanitized derivative")
    original = store.load(derivative.derivative_of)
    if not original.restricted or original.derivative_of is not None or original.context != expected:
        raise EvidenceError("static original evidence link or context is invalid")
    captured_at = datetime.fromisoformat(original.captured_at)
    age = (reference_time - captured_at).total_seconds()
    if age > max_age_seconds or age < -60:
        raise EvidenceError("static evidence is stale or dated in the future")
    raw = store.read_text(original)
    store.read_text(derivative)
    return raw


def evaluate_manifest_flag(
    store: EvidenceStore,
    manifest_evidence_id: str | None,
    policy_evidence_id: str | None,
    expected: EvidenceContext,
    *,
    max_age_seconds: int = 3600,
    reference_time: datetime | None = None,
) -> Evaluation:
    """Recompute one narrow compiled-manifest assertion from managed originals."""
    ids = tuple(item for item in (manifest_evidence_id, policy_evidence_id) if item)

    def outcome(state: str, verdict: str, reason: str) -> Evaluation:
        return Evaluation(
            run_id=expected.run_id, attempt_id=expected.attempt_id, test_id=expected.test_id,
            execution_state=state, verdict=verdict, reason=reason, evidence_ids=ids,
            evaluated_at=datetime.now(timezone.utc).isoformat(), source_kind=expected.source_kind,
        )

    if max_age_seconds < 1 or (reference_time is not None and reference_time.tzinfo is None):
        raise ValueError("static evaluation requires a positive age and timezone-aware reference")
    if (expected.source_kind != "STATIC_ARTIFACT" or expected.condition not in CHECK_IDS
            or CHECK_IDS[expected.condition] != expected.test_id
            or expected.collection_scope != "manifest_xmltree"
            or expected.collector != "aapt2 dump xmltree"
            or expected.collector_version != AAPT2_VERSION
            or not expected.identity_verified or not expected.signed_apk_verified
            or not expected.capture_started or not expected.capture_complete):
        return outcome("BLOCKED", "INCONCLUSIVE", "Static manifest provenance or collection health is incomplete")
    if not manifest_evidence_id or not policy_evidence_id:
        return outcome("BLOCKED", "INCONCLUSIVE", "Manifest dump and approved policy evidence are both required")
    try:
        now = reference_time or datetime.now(timezone.utc)
        manifest = _read_static_text(store, manifest_evidence_id, expected, now, max_age_seconds)
        policy_context = replace(expected, collection_scope="static_policy")
        policy_text = _read_static_text(store, policy_evidence_id, policy_context, now, max_age_seconds)
        if hashlib.sha256(policy_text.encode("utf-8")).hexdigest() != expected.policy_sha256:
            raise EvidenceError("captured policy bytes do not match frozen policy digest")
        policy = json.loads(policy_text)
        if not isinstance(policy, dict) or policy.get("scope_id") != expected.policy_scope_id:
            raise EvidenceError("captured policy scope does not match the assessment")
        if policy.get("artifact_sha256") != expected.artifact_sha256:
            raise EvidenceError("captured policy artifact does not match the assessed APK")
        checks = evaluate_manifest_attributes(
            parse_application_attributes(manifest), policy.get("expectations"),
            target_sdk=expected.artifact_target_sdk,
        )
        result = next(item for item in checks if item["test_id"] == expected.test_id)
    except (EvidenceError, StaticCheckError, OSError, ValueError, TypeError, StopIteration) as exc:
        return outcome("BLOCKED", "INCONCLUSIVE", f"Static evidence could not be verified: {exc}")
    if result["verdict"] == "INCONCLUSIVE":
        return outcome("BLOCKED", "INCONCLUSIVE", result["reason"])
    return outcome("COMPLETED", result["verdict"], result["reason"])


@dataclass(frozen=True)
class StoredAttempt:
    context: EvidenceContext
    evaluation: Evaluation
    supersedes_attempt_id: str | None


class AttemptStore:
    """Application-level append-only result store; host administrators can alter SQLite."""

    def __init__(self, database_path: str | Path):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS attempts (
                    attempt_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    inserted_at TEXT NOT NULL
                )"""
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.database_path, timeout=15)) as connection:
            connection.row_factory = sqlite3.Row
            with connection:
                yield connection

    def record(
        self,
        context: EvidenceContext,
        evaluation: Evaluation,
        *,
        supersedes_attempt_id: str | None = None,
    ) -> StoredAttempt:
        if (
            context.run_id != evaluation.run_id
            or context.attempt_id != evaluation.attempt_id
            or context.test_id != evaluation.test_id
            or context.source_kind != evaluation.source_kind
        ):
            raise ValueError("attempt context and evaluation disagree")
        attempt = StoredAttempt(context, evaluation, supersedes_attempt_id)
        payload = json.dumps(asdict(attempt), ensure_ascii=False, sort_keys=True)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT payload_json FROM attempts WHERE attempt_id = ?",
                (context.attempt_id,),
            ).fetchone()
            if existing:
                if existing["payload_json"] != payload:
                    raise ValueError("attempt ID already exists with different content")
                return attempt
            if supersedes_attempt_id:
                previous = connection.execute(
                    "SELECT payload_json FROM attempts WHERE attempt_id = ?",
                    (supersedes_attempt_id,),
                ).fetchone()
                if previous is None:
                    raise ValueError("superseded attempt does not exist")
                previous_context = json.loads(previous["payload_json"])["context"]
                comparable = (
                    "test_id", "condition", "artifact_sha256", "package_id",
                    "device_serial", "workflow", "checkpoint", "source_kind",
                )
                if any(previous_context[key] != getattr(context, key) for key in comparable):
                    raise ValueError("superseded attempt is not comparable")
            connection.execute(
                "INSERT INTO attempts (attempt_id, payload_json, inserted_at) VALUES (?, ?, ?)",
                (context.attempt_id, payload, datetime.now(timezone.utc).isoformat()),
            )
        return attempt

    def list_attempts(self, *, run_id: str | None = None) -> list[StoredAttempt]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT payload_json FROM attempts ORDER BY inserted_at, rowid"
            ).fetchall()
        result = []
        for row in rows:
            raw = json.loads(row["payload_json"])
            context = EvidenceContext(**raw["context"])
            evaluation = Evaluation(
                **{**raw["evaluation"],
                   "evidence_ids": tuple(raw["evaluation"]["evidence_ids"]),
                   "auxiliary_evidence_ids": tuple(raw["evaluation"].get("auxiliary_evidence_ids", []))}
            )
            if run_id is None or context.run_id == run_id:
                result.append(StoredAttempt(context, evaluation, raw["supersedes_attempt_id"]))
        return result
