"""Frozen execution units and non-inflating, conservative coverage accounting."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable

from .evaluation import StoredAttempt


DIMENSIONS = {"ARTIFACT", "DEVICE", "WORKFLOW", "ENDPOINT", "MANUAL"}
APPLICABILITY = {"REQUIRED", "UNKNOWN", "NOT_APPLICABLE"}


@dataclass(frozen=True)
class AssessmentUnit:
    unit_id: str
    test_id: str
    condition: str
    artifact_sha256: str
    package_id: str
    source_kind: str
    dimension: str
    requirement_ids: tuple[str, ...]
    device_serial: str | None = None
    workflow: str | None = None
    checkpoint: str | None = None
    endpoint: str | None = None
    applicability: str = "REQUIRED"
    applicability_rationale: str | None = None
    review_id: str | None = None
    review_verified: bool = False

    def __post_init__(self) -> None:
        if not self.unit_id or not self.test_id or not self.condition:
            raise ValueError("unit_id, test_id, and condition are required")
        if self.dimension not in DIMENSIONS:
            raise ValueError("invalid coverage dimension")
        if self.applicability not in APPLICABILITY:
            raise ValueError("invalid applicability")
        if not self.requirement_ids:
            raise ValueError("at least one requirement mapping is required")
        if self.dimension == "ARTIFACT" and any(
            (self.device_serial, self.workflow, self.checkpoint, self.endpoint)
        ):
            raise ValueError("artifact checks cannot be multiplied by device or workflow")
        if self.dimension == "DEVICE" and not self.device_serial:
            raise ValueError("device unit requires an explicit device serial")
        if self.dimension == "WORKFLOW" and not (self.workflow and self.checkpoint):
            raise ValueError("workflow unit requires workflow and checkpoint")
        if self.dimension == "ENDPOINT" and not self.endpoint:
            raise ValueError("endpoint unit requires an endpoint")
        if self.applicability == "NOT_APPLICABLE" and not (
            self.applicability_rationale and self.review_id and self.review_verified
        ):
            raise ValueError("N/A requires rationale and verified review")


@dataclass(frozen=True)
class AssessmentPlan:
    plan_id: str
    version: int
    source_snapshot_id: str
    frozen_at: str
    units: tuple[AssessmentUnit, ...]

    def __post_init__(self) -> None:
        if not self.plan_id or not self.source_snapshot_id or self.version < 1:
            raise ValueError("plan ID, snapshot ID, and positive version are required")
        try:
            frozen = datetime.fromisoformat(self.frozen_at)
        except ValueError as error:
            raise ValueError("invalid frozen_at timestamp") from error
        if frozen.tzinfo is None:
            raise ValueError("frozen_at must include a timezone")
        ids = [unit.unit_id for unit in self.units]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate assessment unit ID")
        keys = [
            (
                unit.test_id, unit.condition, unit.artifact_sha256,
                unit.package_id, unit.source_kind, unit.dimension,
                unit.device_serial, unit.workflow, unit.checkpoint, unit.endpoint,
            )
            for unit in self.units
        ]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate execution unit would inflate coverage")

    @classmethod
    def freeze(
        cls,
        plan_id: str,
        version: int,
        source_snapshot_id: str,
        units: Iterable[AssessmentUnit],
    ) -> "AssessmentPlan":
        return cls(
            plan_id, version, source_snapshot_id,
            datetime.now(timezone.utc).isoformat(), tuple(units),
        )


def _matches(unit: AssessmentUnit, attempt: StoredAttempt) -> bool:
    context = attempt.context
    if any(
        (getattr(context, field) != getattr(unit, field))
        for field in (
            "test_id", "condition", "artifact_sha256", "package_id", "source_kind"
        )
    ):
        return False
    if unit.device_serial is not None and context.device_serial != unit.device_serial:
        return False
    if unit.workflow is not None and context.workflow != unit.workflow:
        return False
    if unit.checkpoint is not None and context.checkpoint != unit.checkpoint:
        return False
    # Endpoint matching is intentionally unavailable until endpoint identity is
    # represented in captured observations; the unit remains open.
    if unit.dimension == "ENDPOINT":
        return False
    return True


def summarize_coverage(
    plan: AssessmentPlan,
    attempts: Iterable[StoredAttempt],
    *,
    historical_attempts: Iterable[StoredAttempt] | None = None,
) -> dict:
    """Count validated units once while preserving raw historical failures."""
    attempt_list = list(attempts)
    historical_list = attempt_list if historical_attempts is None else list(historical_attempts)
    for attempt in attempt_list:
        matches = [
            unit.unit_id for unit in plan.units
            if unit.applicability == "REQUIRED" and _matches(unit, attempt)
        ]
        if len(matches) > 1:
            raise ValueError(
                f"attempt {attempt.context.attempt_id} matches multiple execution units: {matches}"
            )
    rows: list[dict] = []
    for unit in plan.units:
        relevant = [a for a in attempt_list if _matches(unit, a)]
        raw_relevant = [a for a in historical_list if _matches(unit, a)]
        historical_failures = [
            a.context.attempt_id for a in raw_relevant
            if a.evaluation.execution_state == "COMPLETED"
            and a.evaluation.verdict == "FAIL"
        ]
        verified_failures = [
            a.context.attempt_id for a in relevant
            if a.evaluation.execution_state == "COMPLETED"
            and a.evaluation.verdict == "FAIL" and a.evaluation.evidence_ids
        ]
        latest = relevant[-1] if relevant else None
        if unit.applicability == "NOT_APPLICABLE":
            verdict = "NOT_APPLICABLE"
            state = "REVIEWED"
        elif unit.applicability == "UNKNOWN" or unit.dimension == "MANUAL":
            verdict = "INCONCLUSIVE"
            state = "OPEN_APPLICABILITY" if unit.applicability == "UNKNOWN" else "MANUAL_OPEN"
        elif verified_failures:
            # A later PASS is a retest, not automatic finding closure.
            verdict = "FAIL"
            state = "COMPLETED"
        else:
            valid = [
                a for a in relevant
                if a.evaluation.execution_state == "COMPLETED"
                and a.evaluation.verdict == "PASS"
                and a.evaluation.evidence_ids
            ]
            if valid:
                verdict = "PASS"
                state = "COMPLETED"
            elif latest:
                verdict = latest.evaluation.verdict
                state = latest.evaluation.execution_state
            else:
                verdict = "NOT_RUN"
                state = "NOT_RUN"
        rows.append({
            "unit_id": unit.unit_id,
            "requirement_ids": list(unit.requirement_ids),
            "dimension": unit.dimension,
            "applicability": unit.applicability,
            "execution_state": state,
            "verdict": verdict,
            "attempt_count": len(relevant),
            "latest_attempt_id": latest.context.attempt_id if latest else None,
            "historical_fail_attempt_ids": historical_failures,
            "verified_fail_attempt_ids": verified_failures,
            "unresolved_historical_failure": bool(historical_failures),
        })
    executable = [
        row for row in rows
        if row["applicability"] == "REQUIRED" and row["dimension"] != "MANUAL"
    ]
    counts = {
        "required_execution_units": len(executable),
        "verified_outcomes": sum(row["verdict"] in {"PASS", "FAIL"} for row in executable),
        "passing_outcomes": sum(row["verdict"] == "PASS" for row in executable),
        "failing_outcomes": sum(row["verdict"] == "FAIL" for row in executable),
        "blocked_units": sum(row["execution_state"] == "BLOCKED" for row in executable),
        "error_units": sum(row["execution_state"] == "ERROR" for row in executable),
        "cancelled_units": sum(row["execution_state"] == "CANCELLED" for row in executable),
        "inconclusive_units": sum(row["verdict"] == "INCONCLUSIVE" for row in executable),
        "not_run_units": sum(row["verdict"] == "NOT_RUN" for row in executable),
        "unknown_applicability": sum(row["applicability"] == "UNKNOWN" for row in rows),
        "manual_open": sum(row["execution_state"] == "MANUAL_OPEN" for row in rows),
        "unresolved_historical_failures": sum(row["unresolved_historical_failure"] for row in rows),
    }
    denominator = counts["required_execution_units"]
    return {
        "plan": {
            "plan_id": plan.plan_id,
            "version": plan.version,
            "source_snapshot_id": plan.source_snapshot_id,
            "frozen_at": plan.frozen_at,
        },
        "counts": counts,
        "verified_execution_coverage": (
            counts["verified_outcomes"] / denominator if denominator else None
        ),
        "passing_coverage": (
            counts["passing_outcomes"] / denominator if denominator else None
        ),
        "units": rows,
    }
