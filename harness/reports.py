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
    plan = coverage["plan"]
    gate = gate_status(report)

    def h(value: object) -> str:
        return escape(str(value), quote=True)

    def shown(value: object) -> str:
        return "—" if value is None or value == "" else h(value)

    unit_rows = []
    for unit in coverage["units"]:
        verdict = str(unit["verdict"])
        badge = {
            "PASS": "good", "FAIL": "bad", "NOT_APPLICABLE": "quiet",
            "NOT_RUN": "quiet",
        }.get(verdict, "hold")
        unit_rows.append(
            "<tr>"
            f"<th scope='row'><code>{h(unit['unit_id'])}</code></th>"
            f"<td>{h(unit['dimension'])}</td>"
            f"<td>{h(unit['applicability'])}</td>"
            f"<td>{h(unit['execution_state'])}</td>"
            f"<td><span class='badge {badge}'>{h(verdict)}</span></td>"
            "</tr>"
        )
    if not unit_rows:
        unit_rows.append("<tr><td colspan='5' class='empty'>No execution units are in this frozen plan.</td></tr>")

    finding_rows = []
    for finding in report["findings"]:
        finding_rows.append(
            "<li class='ledger-row'>"
            f"<div><code>{h(finding['unit_id'])}</code>"
            f"<span class='subline'>Historical failing attempts: {h(', '.join(map(str, finding['historical_fail_attempt_ids'])))}</span></div>"
            f"<span class='badge {'bad' if finding['status'] == 'OPEN_REVIEW' else 'hold'}'>{h(finding['status'])}</span>"
            "</li>"
        )
    if not finding_rows:
        finding_rows.append("<li class='empty'>No historical failing attempts are recorded for this plan.</li>")

    evidence_rows = []
    for item in report.get("evidence_revalidation", []):
        state = str(item["status"])
        badge = {"VERIFIED": "good", "INVALID_OR_UNSUPPORTED": "bad"}.get(state, "quiet")
        evidence_rows.append(
            "<li class='ledger-row'>"
            f"<div><code>{h(item['attempt_id'])}</code>"
            f"<span class='subline'>Recorded {shown(item.get('recorded_verdict'))} · effective {shown(item.get('effective_verdict'))}</span></div>"
            f"<span class='badge {badge}'>{h(state)}</span>"
            "</li>"
        )
    if not evidence_rows:
        evidence_rows.append("<li class='empty'>No recorded attempts need evidence revalidation.</li>")

    blocker_names = {
        "failing_outcomes": "Failing outcomes",
        "blocked_units": "Blocked units",
        "error_units": "Execution errors",
        "not_run_units": "Not-run units",
        "cancelled_units": "Cancelled units",
        "inconclusive_units": "Inconclusive units",
        "unknown_applicability": "Unknown applicability",
        "manual_open": "Open manual review",
        "unresolved_historical_failures": "Historical failures for review",
        "no_required_execution_units": "No required execution units",
        "invalid_evidence_attempts": "Invalid evidence attempts",
    }
    blocker_rows = "".join(
        f"<li><span>{h(blocker_names.get(key, key))}</span><strong>{h(value)}</strong></li>"
        for key, value in gate["blockers"].items()
    ) or "<li><span>No blockers within this frozen plan</span><strong>0</strong></li>"
    validation_kinds = ", ".join(map(str, report.get("validation_kinds", []))) or "NONE RECORDED"
    synthetic_lab = plan["source_snapshot_id"] in {
        "LOCAL-SYNTHETIC-LAB-v1", "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1",
    } or report["gate_scope"] == "SYNTHETIC_PROVIDER_LAB_ONLY"
    record_label = "Synthetic lab record" if synthetic_lab else "Local assessment record"
    lab_notice = (
        "<div class='lab-notice'><strong>Synthetic lab only.</strong> "
        "These outcomes do not assess a FULL or NO_PROTECTION target app.</div>"
        if synthetic_lab else ""
    )

    css = """
    :root{--paper:#f6f3eb;--ink:#232923;--muted:#536056;--rule:#a9b2a5;--red:#9d4136;--green:#286246;--amber:#78531d;--wash:#ebe6d9}
    *{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 ui-sans-serif,system-ui,sans-serif}
    a{color:var(--ink);text-decoration-thickness:1px;text-underline-offset:3px}a:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--red);outline-offset:3px}
    code,.mono{font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
    .page{max-width:1320px;margin:auto;padding:24px clamp(18px,4vw,58px) 65px}.mast{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:20px;align-items:start;padding-bottom:17px;border-bottom:3px double #536054}
    .mark{font:700 23px Georgia,serif;letter-spacing:-.04em}.mark span{color:var(--red)}.issue{font:700 10px ui-monospace,monospace;letter-spacing:.12em;text-transform:uppercase;text-align:right;color:var(--muted)}
    .issue strong{display:block;color:var(--ink);font-size:12px;letter-spacing:.03em;margin-top:4px;overflow-wrap:anywhere}
    nav{display:flex;gap:19px;flex-wrap:wrap;padding:12px 0 11px;border-bottom:1px solid var(--rule);font:700 11px ui-monospace,monospace;letter-spacing:.05em;text-transform:uppercase}
    nav a{color:var(--muted);text-decoration:none}nav a:hover{text-decoration:underline;color:var(--ink)}
    .hero{display:grid;grid-template-columns:minmax(0,1fr) 230px;gap:30px;padding:40px 0 35px;border-bottom:1px solid var(--rule)}
    .kicker,.rail{font:700 11px ui-monospace,monospace;letter-spacing:.12em;text-transform:uppercase}.kicker{color:var(--red)}
    h1,h2{font-family:Georgia,'Times New Roman',serif;font-weight:500;letter-spacing:-.04em}h1{font-size:clamp(36px,5vw,65px);line-height:1.02;max-width:790px;margin:10px 0 16px}
    h2{font-size:clamp(28px,2.8vw,37px);line-height:1.13;margin:0 0 10px}h3{font-size:16px;margin:0 0 8px}
    .lead{font-size:16px;max-width:700px;color:var(--muted);margin:0}.hero-side{border-left:1px solid var(--rule);padding-left:22px}
    .side-label{font:700 10px ui-monospace,monospace;text-transform:uppercase;color:var(--muted);letter-spacing:.12em}.side-value{font:500 35px Georgia,serif;line-height:1;margin:7px 0 14px}
    .side-value.open{color:var(--red)}.side-value.ready{color:var(--green)}.side-note{font-size:12px;color:var(--muted);margin:0}
    .source-stamp{border-top:1px solid var(--rule);margin-top:17px;padding-top:12px}.source-stamp small{display:block;font:700 10px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
    .source-stamp strong{display:block;margin-top:5px;font:700 12px ui-monospace,monospace;overflow-wrap:anywhere}
    .section{display:grid;grid-template-columns:155px minmax(0,1fr);gap:30px;padding:32px 0;border-bottom:1px solid var(--rule)}
    .rail{color:var(--muted);padding-top:4px}.rail b{display:block;color:var(--red);font-size:14px;letter-spacing:0;margin-bottom:9px}.section-body{min-width:0}
    .section-body>p{max-width:750px;color:var(--muted);margin:0 0 18px}.scope-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-top:2px solid var(--ink);border-bottom:1px solid var(--rule)}
    .scope-grid div{padding:15px 13px 18px 0;border-right:1px solid var(--rule);margin-right:15px;min-width:0}.scope-grid div:last-child{border:0}
    .scope-grid small{display:block;font:700 10px ui-monospace,monospace;text-transform:uppercase;color:var(--muted);letter-spacing:.08em;margin-bottom:8px}
    .scope-grid strong{font-size:12px;overflow-wrap:anywhere}.aside{border-left:3px solid var(--green);background:#e8ede5;padding:12px 14px;margin-top:16px;font-size:13px}
    .lab-notice{border-left:3px solid var(--red);background:#f1e6dc;padding:12px 14px;margin:0 0 18px;font-size:13px}
    .decision{display:grid;grid-template-columns:210px minmax(0,1fr);gap:23px;padding:20px 0;border-top:2px solid var(--ink);border-bottom:1px solid var(--rule)}
    .decision .result{border-right:1px solid var(--rule);padding-right:15px;font:500 29px Georgia,serif;line-height:1.1}
    .decision .result.good{color:var(--green)}.decision .result.bad{color:var(--red)}
    .decision .result small{display:block;font:700 10px ui-monospace,monospace;color:var(--muted);letter-spacing:.1em;text-transform:uppercase;margin-bottom:8px}
    .decision p{font-size:13px;margin:0 0 10px;color:#3f483d}.numbers{display:flex;flex-wrap:wrap;margin-top:15px}
    .numbers span{padding:0 18px;border-right:1px solid var(--rule);font-size:12px}.numbers span:first-child{padding-left:0}.numbers span:last-child{border:0}
    .numbers b{font:700 18px ui-monospace,monospace;display:block}.table-scroll{overflow-x:auto;border-top:2px solid var(--ink)}
    table{border-collapse:collapse;width:100%;min-width:650px;text-align:left}th,td{border-bottom:1px solid var(--rule);padding:13px 10px;vertical-align:top}
    thead th{font:700 10px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);white-space:nowrap}
    tbody th{font-weight:500;text-align:left;max-width:360px}.badge{display:inline-block;font:700 10px ui-monospace,monospace;letter-spacing:.03em;text-transform:uppercase;padding:5px 7px;border-radius:3px;white-space:nowrap}
    .badge.good{color:#22573d;background:#dce9dd}.badge.bad{color:#873428;background:#f1ddd6}.badge.hold{color:#76521c;background:#f0e2c9}.badge.quiet{color:#45544b;background:#e4e6df}
    .ledger{list-style:none;margin:0;padding:0;border-top:2px solid var(--ink)}.ledger-row{display:flex;justify-content:space-between;align-items:flex-start;gap:18px;padding:14px 0;border-bottom:1px solid var(--rule)}
    .ledger-row>div{min-width:0}.subline{display:block;font-size:12px;color:var(--muted);margin-top:4px;overflow-wrap:anywhere}.empty{color:var(--muted);padding:18px 10px}
    .blockers{list-style:none;margin:0;padding:0;border-top:2px solid var(--ink)}.blockers li{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-bottom:1px solid var(--rule);font-size:13px}
    .blockers strong{font:700 14px ui-monospace,monospace}.action{padding:20px 23px;background:var(--wash);border-left:4px solid var(--red)}
    .action.good{border-color:var(--green)}.action p{margin:0;color:var(--muted);font-size:13px}.footer{margin-top:25px;color:var(--muted);font-size:12px}
    @media(max-width:950px){.hero{grid-template-columns:1fr}.hero-side{border-left:0;border-top:1px solid var(--rule);padding:12px 0 0}.section{grid-template-columns:105px minmax(0,1fr);gap:20px}.scope-grid{grid-template-columns:repeat(2,1fr)}.scope-grid div:nth-child(2){border:0}.scope-grid div:nth-child(-n+2){border-bottom:1px solid var(--rule)}}
    @media(max-width:650px){.page{padding:17px 17px 45px}.mast{grid-template-columns:1fr}.issue{text-align:left}.hero{padding:28px 0}.lead{font-size:14px}.section{display:block;padding:27px 0}.rail{margin-bottom:14px}.rail b{display:inline;margin-right:9px}.decision{grid-template-columns:1fr}.decision .result{border-right:0;border-bottom:1px solid var(--rule);padding-bottom:14px}.ledger-row{display:block}.ledger-row .badge{margin-top:8px}.numbers span{padding:0 12px}.scope-grid div{margin-right:8px}}
    @media print{body{background:#fff}.page{max-width:none;padding:0}nav{display:none}.section,.decision,.ledger-row{break-inside:avoid}.table-scroll{overflow:visible}a{color:var(--ink)}}
    """
    decision = "READY" if gate["ready"] else "NOT READY"
    gate_style = "ready" if gate["ready"] else "open"
    next_action = (
        "No gate blockers remain in this frozen plan. Review the stated scope before using this result."
        if gate["ready"] else
        "Review the listed blockers and revalidate affected evidence before treating this plan as ready."
    )
    html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Mobile Security Harness Report</title><style>" + css + "</style></head><body>"
        "<div class='page'><header class='mast'><div class='mark'>Mobile <span>Security</span> Harness</div>"
        "<div class='issue'>Analyst record / frozen plan"
        f"<strong>{h(plan['plan_id'])} · v{h(plan['version'])}</strong></div></header>"
        "<nav aria-label='Report sections'><a href='#scope'>01 Scope</a><a href='#execution'>02 Execution</a>"
        "<a href='#evidence'>03 Evidence</a><a href='#review'>04 Review</a></nav>"
        f"<main><div class='hero'><div><div class='kicker'>{record_label}</div>"
        "<h1>What was observed, and what remains open.</h1>"
        "<p class='lead'>This record follows the frozen plan from scope through execution and evidence. "
        "A planned check is not a verified outcome.</p></div>"
        f"<div class='hero-side'><div class='side-label'>Plan gate</div><div class='side-value {gate_style}'>{decision}</div>"
        f"<p class='side-note'>Applies only to {h(report['gate_scope'])}.</p>"
        f"<div class='source-stamp'><small>Validation kinds</small><strong>{h(validation_kinds)}</strong></div>"
        "</div></div>"
        "<section class='section' id='scope' aria-labelledby='scope-title'><div class='rail'><b>01</b>Scope boundary</div>"
        "<div class='section-body'><h2 id='scope-title'>The stated assessment boundary.</h2>"
        f"<p>{h(report['scope_note'])}</p>{lab_notice}<div class='scope-grid'>"
        f"<div><small>Plan</small><strong><code>{h(plan['plan_id'])}</code></strong></div>"
        f"<div><small>Version</small><strong>{h(plan['version'])}</strong></div>"
        f"<div><small>Source snapshot</small><strong><code>{h(plan['source_snapshot_id'])}</code></strong></div>"
        f"<div><small>Frozen at</small><strong><code>{h(plan['frozen_at'])}</code></strong></div></div>"
        f"<div class='aside'>Gate scope: <code>{h(report['gate_scope'])}</code>. "
        "This report does not certify MASVS coverage or approve a production release.</div></div></section>"
        "<section class='section' id='execution' aria-labelledby='execution-title'><div class='rail'><b>02</b>Execution record</div>"
        "<div class='section-body'><h2 id='execution-title'>Observed outcomes and open work.</h2>"
        "<p>Execution state and verdict are shown separately. Counts apply only to the listed frozen units.</p>"
        "<div class='decision'>"
        f"<div class='result {'good' if gate['ready'] else 'bad'}'><small>Current plan gate</small>{decision}</div>"
        "<div><p>Historical failures remain open for analyst review after a later PASS.</p><div class='numbers'>"
        f"<span><b>{h(counts['verified_outcomes'])}/{h(counts['required_execution_units'])}</b>verified</span>"
        f"<span><b>{h(counts['passing_outcomes'])}</b>passing</span>"
        f"<span><b>{h(counts['failing_outcomes'])}</b>failing</span>"
        f"<span><b>{h(counts['blocked_units'])}</b>blocked</span>"
        f"<span><b>{h(counts['not_run_units'])}</b>not run</span></div></div></div>"
        "<div class='table-scroll' role='region' aria-label='Execution units' tabindex='0'>"
        "<table><thead><tr><th scope='col'>Unit</th><th scope='col'>Dimension</th><th scope='col'>Applicability</th>"
        "<th scope='col'>Execution</th><th scope='col'>Verdict</th></tr></thead><tbody>"
        + "".join(unit_rows) + "</tbody></table></div></div></section>"
        "<section class='section' id='evidence' aria-labelledby='evidence-title'><div class='rail'><b>03</b>Evidence ledger</div>"
        "<div class='section-body'><h2 id='evidence-title'>What supports the record.</h2>"
        "<p>Recorded PASS and FAIL attempts are rechecked against managed evidence before coverage. "
        "Raw captures and sanitized content are not embedded here.</p>"
        "<ul class='ledger'>" + "".join(evidence_rows) + "</ul></div></section>"
        "<section class='section' id='review' aria-labelledby='review-title'><div class='rail'><b>04</b>Analyst review</div>"
        "<div class='section-body'><h2 id='review-title'>Open decisions.</h2>"
        "<p>Historical failure entries are review items, including any followed by a later passing attempt.</p>"
        "<h3>Historical failures for review</h3><ul class='ledger'>" + "".join(finding_rows) + "</ul>"
        "<h3 style='margin-top:24px'>Plan gate blockers</h3><ul class='blockers'>" + blocker_rows + "</ul>"
        f"<div class='action {'good' if gate['ready'] else ''}'><h3>Next action</h3><p>{next_action}</p></div>"
        "</div></section></main>"
        "<footer class='footer'>Read-only report · Frozen assessment plan only · "
        "No MASVS certification or regulatory signoff.</footer></div></body></html>"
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
