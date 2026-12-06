"""Portable reports and an explicit CI gate without silent skipped failures."""

from __future__ import annotations

from dataclasses import asdict, replace
from datetime import datetime
from html import escape
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from typing import Iterable

from .coverage import AssessmentPlan, summarize_coverage
from .evaluation import StoredAttempt, evaluate_log_absence, evaluate_manifest_flag
from .evidence import EvidenceContext, EvidenceRecord, EvidenceStore
from .static_checks import CHECK_IDS


# Only registered, deterministic assertions may be revalidated into a
# report-time PASS/FAIL. Unknown test IDs remain open instead of inheriting a
# stored verdict that this reporter cannot reproduce.
_LOG_ABSENCE_MARKERS = {
    "ORG-LAB-LOG-001": "SYNTHETIC_SECRET=LAB_ONLY_42",
    "ORG-LAB-IPC-001": "PROBE_LEAK=LAB_PROVIDER_42",
    "log-leak": "SYNTHETIC_SECRET=LAB_ONLY_42",  # Existing fixture contract.
}
_PROVIDER_TEST_ID = "ORG-LAB-IPC-001"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _check_auxiliary_time(record: EvidenceRecord, reference_time: datetime) -> None:
    captured = datetime.fromisoformat(record.captured_at)
    if captured.tzinfo is None:
        raise ValueError("auxiliary capture time has no timezone")
    age = (reference_time - captured).total_seconds()
    if age > 3600 or age < -60:
        raise ValueError("auxiliary evidence is stale or dated after evaluation")


def _read_managed_auxiliary_text(
    store: EvidenceStore, record: EvidenceRecord,
    expected: EvidenceContext, reference_time: datetime,
) -> str:
    if record.restricted or record.media_type != "text/plain" or not record.derivative_of:
        raise ValueError("auxiliary text needs a sanitized derivative and restricted original")
    original = store.load(record.derivative_of)
    if not original.restricted or original.derivative_of is not None or original.media_type != "text/plain":
        raise ValueError("auxiliary original link is invalid")
    if record.context != expected or original.context != expected:
        raise ValueError("auxiliary evidence context does not match the attempt")
    _check_auxiliary_time(record, reference_time)
    _check_auxiliary_time(original, reference_time)
    raw = store.read_text(original)
    store.read_text(record)  # Validate the sanitized derivative digest as well.
    return raw


def _validate_provider_identity_payload(payload: object, expected_target_sha256: str) -> None:
    if not isinstance(payload, dict):
        raise ValueError("provider identity evidence must be a JSON object")
    target_sha = payload.get("target_apk_sha256")
    helper_sha = payload.get("helper_apk_sha256")
    target_signer = payload.get("target_signer_sha256")
    helper_signer = payload.get("helper_signer_sha256")
    if target_sha != expected_target_sha256 or not isinstance(helper_sha, str) or not _SHA256.fullmatch(helper_sha):
        raise ValueError("provider identity artifact SHA-256 is missing or mismatched")
    if helper_sha == target_sha:
        raise ValueError("helper and target artifact bytes are not distinct")
    if any(not isinstance(value, str) or not _SHA256.fullmatch(value)
           for value in (target_signer, helper_signer)) or target_signer == helper_signer:
        raise ValueError("provider helper and target need distinct verified signer digests")
    observed_uids: list[tuple[int, int]] = []
    for phase in ("before", "after"):
        identity = payload.get(phase)
        if not isinstance(identity, dict) or identity.get("verified") is not True:
            raise ValueError(f"provider {phase} identity was not verified")
        target_uid = identity.get("target_uid")
        helper_uid = identity.get("helper_uid")
        if (type(target_uid) is not int or type(helper_uid) is not int
                or target_uid < 10000 or helper_uid < 10000 or target_uid == helper_uid):
            raise ValueError(f"provider {phase} did not establish distinct ordinary app UIDs")
        if identity.get("distinct_uid") is not True or identity.get("distinct_signer") is not True:
            raise ValueError(f"provider {phase} separation flags are false or missing")
        observed_uids.append((target_uid, helper_uid))
        for role, expected_sha in (("target", target_sha), ("helper", helper_sha)):
            installed = identity.get(f"{role}_installed")
            if (not isinstance(installed, dict) or installed.get("verified") is not True
                    or installed.get("expected_sha256") != expected_sha
                    or installed.get("observed_sha256") != expected_sha):
                raise ValueError(f"provider {phase} {role} installed APK bytes are unverified")
    if observed_uids[0] != observed_uids[1]:
        raise ValueError("provider app UIDs changed during the attempt")


def _validate_provider_auxiliaries(attempt: StoredAttempt, store: EvidenceStore, reference_time: datetime) -> None:
    context = attempt.context
    expected_workflow = {
        "secure": "secure_provider_control",
        "insecure": "insecure_provider_case",
    }.get(context.condition)
    if (context.package_id != "com.example.harnessplatform"
            or context.workflow != expected_workflow
            or context.checkpoint != "after_action"
            or context.collector != "adb.logcat.helper"
            or context.collection_scope != "logcat"
            or context.control_event != "PROBE_DENIED"
            or context.log_tag != "HarnessProbe"
            or context.source_kind not in {"FIXTURE", "EMULATOR", "PHYSICAL_DEVICE"}):
        raise ValueError("provider assertion context is outside the registered synthetic lab case")
    ids = attempt.evaluation.auxiliary_evidence_ids
    if len(ids) not in {2, 3} or len(ids) != len(set(ids)):
        raise ValueError("provider assertion requires unique managed trace and identity evidence IDs")
    records = [store.load(evidence_id) for evidence_id in ids]
    by_scope = {record.context.collection_scope: record for record in records}
    if len(by_scope) != len(records) or set(by_scope) not in (
        {"ui_trace", "installed_identity"},
        {"ui_trace", "installed_identity", "screenshot"},
    ):
        raise ValueError("provider auxiliary evidence scopes are missing or unexpected")
    trace_expected = replace(context, collector="harness.ui.replay", collector_version="0.1.0", collection_scope="ui_trace")
    trace_text = _read_managed_auxiliary_text(store, by_scope["ui_trace"], trace_expected, reference_time)
    trace = json.loads(trace_text)
    if not isinstance(trace, dict) or trace.get("name") != context.workflow:
        raise ValueError("provider UI trace does not match the selected workflow")
    if attempt.evaluation.verdict == "PASS" and trace.get("completed") is not True:
        raise ValueError("provider PASS requires a completed managed UI trace")
    identity_expected = replace(context, collector="harness.identity", collector_version="1", collection_scope="installed_identity")
    identity_text = _read_managed_auxiliary_text(store, by_scope["installed_identity"], identity_expected, reference_time)
    _validate_provider_identity_payload(json.loads(identity_text), context.artifact_sha256)
    if "screenshot" in by_scope:
        screenshot = by_scope["screenshot"]
        screenshot_expected = replace(context, collector="adb.screencap", collector_version=context.collector_version, collection_scope="screenshot")
        if (screenshot.context != screenshot_expected or not screenshot.restricted
                or screenshot.derivative_of is not None or screenshot.media_type != "image/png"):
            raise ValueError("provider screenshot context or restricted format is invalid")
        _check_auxiliary_time(screenshot, reference_time)
        store.read_bytes(screenshot)


def _revalidate_attempt(attempt: StoredAttempt, store: EvidenceStore) -> tuple[StoredAttempt, dict]:
    recorded = attempt.evaluation
    if recorded.verdict not in {"PASS", "FAIL"}:
        return attempt, {"attempt_id": attempt.context.attempt_id, "status": "NOT_REQUIRED",
                         "recorded_verdict": recorded.verdict, "effective_verdict": recorded.verdict}
    reason = None
    try:
        reference_time = datetime.fromisoformat(recorded.evaluated_at)
        if reference_time.tzinfo is None:
            raise ValueError("original evaluation time has no timezone")
        if attempt.context.test_id in CHECK_IDS.values():
            if len(recorded.evidence_ids) != 2:
                reason = "Registered static assertion requires manifest and policy evidence IDs"
            else:
                current = evaluate_manifest_flag(
                    store, recorded.evidence_ids[0], recorded.evidence_ids[1],
                    attempt.context, reference_time=reference_time,
                )
        elif attempt.context.test_id in _LOG_ABSENCE_MARKERS:
            if len(recorded.evidence_ids) != 1:
                reason = "Registered log assertion requires exactly one managed log evidence ID"
            else:
                current = evaluate_log_absence(
                    store, recorded.evidence_ids[0], attempt.context,
                    _LOG_ABSENCE_MARKERS[attempt.context.test_id], reference_time=reference_time,
                )
                if attempt.context.test_id == _PROVIDER_TEST_ID:
                    _validate_provider_auxiliaries(attempt, store, reference_time)
        else:
            reason = "No registered report-time evaluator for this test ID"
        if reason is None:
            if current.execution_state != recorded.execution_state or current.verdict != recorded.verdict:
                reason = f"Recomputed assertion is {current.execution_state}/{current.verdict}: {current.reason}"
    except (ValueError, TypeError, OSError) as error:
        reason = f"Evidence revalidation failed: {error}"
    if reason is None:
        return attempt, {"attempt_id": attempt.context.attempt_id, "status": "VERIFIED",
                         "recorded_verdict": recorded.verdict, "effective_verdict": recorded.verdict}
    effective = replace(recorded, execution_state="BLOCKED", verdict="INCONCLUSIVE",
                        reason=f"Report-time evidence unverified: {reason}")
    return StoredAttempt(attempt.context, effective, attempt.supersedes_attempt_id), {
        "attempt_id": attempt.context.attempt_id,
        "status": "INVALID_OR_UNSUPPORTED",
        "recorded_verdict": recorded.verdict,
        "effective_verdict": effective.verdict,
        "reason": reason,
    }


def build_report(plan: AssessmentPlan, attempts: Iterable[StoredAttempt], *, evidence_store: EvidenceStore) -> dict:
    if not isinstance(evidence_store, EvidenceStore):
        raise TypeError("build_report requires a managed EvidenceStore for verdict revalidation")
    history = list(attempts)
    checked = [_revalidate_attempt(attempt, evidence_store) for attempt in history]
    effective_history = [item[0] for item in checked]
    revalidation = [item[1] for item in checked]
    coverage = summarize_coverage(plan, effective_history, historical_attempts=history)
    static_manifest_only = bool(plan.units) and all(
        unit.dimension == "ARTIFACT" and unit.source_kind == "STATIC_ARTIFACT"
        and unit.test_id in CHECK_IDS.values() for unit in plan.units
    )
    provider_lab_only = bool(plan.units) and plan.source_snapshot_id == "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1" and all(
        unit.dimension == "WORKFLOW" and unit.test_id == "ORG-LAB-IPC-001"
        and unit.package_id == "com.example.harnessplatform" for unit in plan.units
    )
    findings = [
        {
            "unit_id": unit["unit_id"],
            "status": "OPEN_REVIEW" if unit["verified_fail_attempt_ids"] else "EVIDENCE_UNVERIFIED",
            "historical_fail_attempt_ids": unit["historical_fail_attempt_ids"],
            "latest_attempt_id": unit["latest_attempt_id"],
        }
        for unit in coverage["units"]
        if unit["historical_fail_attempt_ids"]
    ]
    return {
        "schema_version": 1,
        "scope_note": (
            "Gate covers only the frozen compiled-manifest attribute plan; it is not a production release or MASVS decision."
            if static_manifest_only else
            "Gate covers only the synthetic ordinary-UID provider lab; it is not a target-app or MASVS decision."
            if provider_lab_only else
            "Outcomes apply only to listed assessment units and observed evidence."
        ),
        "gate_scope": (
            "THREE_COMPILED_MANIFEST_FLAGS_ONLY" if static_manifest_only else
            "SYNTHETIC_PROVIDER_LAB_ONLY" if provider_lab_only else
            "FROZEN_ASSESSMENT_PLAN_ONLY"
        ),
        "coverage": coverage,
        "findings": findings,
        "attempt_selection_policy": (
            "Recorded PASS/FAIL outcomes are revalidated against managed evidence before coverage. "
            "Every raw historical FAIL remains visible; later PASS attempts do not close it. "
            "Each frozen execution unit is counted once."
        ),
        "attempt_history": [asdict(attempt) for attempt in history],
        "evidence_revalidation": revalidation,
        "invalid_evidence_attempts": sum(item["status"] == "INVALID_OR_UNSUPPORTED" for item in revalidation),
        "validation_kinds": sorted({a.context.source_kind for a in history}),
        "compliance_signoff": "NOT_ASSESSED",
        "masvs_control_verdict": None,
    }


def gate_status(report: dict) -> dict:
    counts = report["coverage"]["counts"]
    blockers = {
        key: counts[key]
        for key in (
            "failing_outcomes", "blocked_units", "error_units", "not_run_units",
            "cancelled_units", "inconclusive_units", "unknown_applicability",
            "manual_open", "unresolved_historical_failures",
        )
        if counts[key]
    }
    if counts["required_execution_units"] == 0:
        blockers["no_required_execution_units"] = 1
    if report.get("invalid_evidence_attempts", 0):
        blockers["invalid_evidence_attempts"] = report["invalid_evidence_attempts"]
    return {"ready": not blockers, "exit_code": 0 if not blockers else 2,
            "blockers": blockers, "scope": report.get("gate_scope", "FROZEN_ASSESSMENT_PLAN_ONLY")}


def write_json(report: dict, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


def write_html(report: dict, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    coverage = report["coverage"]
    counts = coverage["counts"]
    rows = []
    for unit in coverage["units"]:
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{escape(str(unit[key]))}</td>"
                for key in ("unit_id", "dimension", "applicability", "execution_state", "verdict")
            )
            + "</tr>"
        )
    finding_rows = []
    for finding in report["findings"]:
        finding_rows.append(
            "<li>" + escape(str(finding["unit_id"])) + ": "
            + escape(", ".join(finding["historical_fail_attempt_ids"])) + "</li>"
        )
    html = (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>Mobile Security Harness Report</title>"
        "<style>body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #bbb;padding:.4rem;text-align:left}"
        "th{background:#eee}</style><body>"
        "<h1>Mobile Security Harness Report</h1>"
        f"<p>Plan: {escape(str(coverage['plan']['plan_id']))} "
        f"v{escape(str(coverage['plan']['version']))}</p>"
        f"<p>Gate scope: {escape(str(report['gate_scope']))}. {escape(str(report['scope_note']))}</p>"
        f"<p>Verified units: {counts['verified_outcomes']}/{counts['required_execution_units']}; "
        f"passing: {counts['passing_outcomes']}; failing: {counts['failing_outcomes']}; "
        f"blocked: {counts['blocked_units']}; not run: {counts['not_run_units']}</p>"
        "<p>Historical failures remain open for review after a later PASS. "
        "This report is not a MASVS certification or regulatory signoff.</p>"
        "<table><thead><tr><th>Unit</th><th>Dimension</th><th>Applicability</th>"
        "<th>Execution</th><th>Verdict</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
        "<h2>Open historical findings</h2><ul>" + "".join(finding_rows) + "</ul>"
        "<h2>Evidence revalidation</h2><ul>" + "".join(
            "<li>" + escape(str(item["attempt_id"])) + ": "
            + escape(str(item["status"])) + "</li>"
            for item in report.get("evidence_revalidation", [])
        ) + "</ul>"
        "</body></html>"
    )
    target.write_text(html, encoding="utf-8")
    return target


def write_junit(report: dict, path: str | Path) -> Path:
    """Represent blocked/inconclusive work as errors so CI cannot pass silently."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    units = report["coverage"]["units"]
    gate = gate_status(report)
    suite = ET.Element(
        "testsuite",
        name="mobile-security-harness",
        tests=str(len(units) + 1),
    )
    failures = errors = skipped = 0
    for unit in units:
        case = ET.SubElement(
            suite, "testcase", name=str(unit["unit_id"]), classname="assessment"
        )
        if unit["verdict"] == "PASS":
            continue
        if unit["verdict"] == "NOT_APPLICABLE":
            ET.SubElement(case, "skipped", message="Reviewed non-applicability")
            skipped += 1
        elif unit["verdict"] == "FAIL":
            ET.SubElement(case, "failure", message="Verified security assertion failed")
            failures += 1
        else:
            ET.SubElement(
                case, "error",
                message=f"{unit['execution_state']}: {unit['verdict']}",
            )
            errors += 1
    gate_name = {
        "THREE_COMPILED_MANIFEST_FLAGS_ONLY": "static_manifest_plan_gate",
        "SYNTHETIC_PROVIDER_LAB_ONLY": "provider_lab_plan_gate",
    }.get(report.get("gate_scope"), "release_gate")
    gate_case = ET.SubElement(suite, "testcase", name=gate_name, classname="assessment")
    if not gate["ready"]:
        ET.SubElement(
            gate_case, "error", message=json.dumps(gate["blockers"], sort_keys=True)
        )
        errors += 1
    suite.set("failures", str(failures))
    suite.set("errors", str(errors))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(target, encoding="utf-8", xml_declaration=True)
    return target
