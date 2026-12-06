"""Real lab execution path from scope and artifact to UI, log evidence and report."""

from __future__ import annotations

from dataclasses import asdict, replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Callable
from uuid import UUID, uuid4

from .artifact import ArtifactError, ArtifactIdentity, inspect_apk, sha256_file, verify_installed_apk
from .config import ConfigError, ScopeConfig
from .coverage import AssessmentPlan, AssessmentUnit
from .device import ADBDevice, DeviceError, DeviceLease, LogcatCapture
from .evaluation import AttemptStore, Evaluation, evaluate_log_absence
from .evidence import EvidenceContext, EvidenceStore
from .reports import build_report, gate_status, write_html, write_json, write_junit
from .ui import UIError, load_workflow, replay


LAB_PACKAGE = "com.example.harnesslab"
LAB_ACTIVITY = ".MainActivity"
LAB_TEST_ID = "ORG-LAB-LOG-001"
LAB_MARKER = "SYNTHETIC_SECRET=LAB_ONLY_42"
LAB_CASES = {
    "secure": "secure_log_control",
    "insecure": "insecure_log_case",
    "blocked": "blocked_capture_control",
}


class RunError(RuntimeError):
    pass


def _canonical_run_id(run_id: str) -> str:
    try:
        if str(UUID(run_id)) != run_id:
            raise ValueError("noncanonical UUID")
    except (TypeError, ValueError) as exc:
        raise RunError("Run ID must be a canonical UUID") from exc
    return run_id


def _checkpoint_path(config: ScopeConfig, run_id: str) -> Path:
    return _data_root(config) / "runs" / f"{_canonical_run_id(run_id)}.json"


def _write_checkpoint(config: ScopeConfig, checkpoint: dict) -> Path:
    """Atomically persist progress without putting credentials or raw UI data in it."""
    path = _checkpoint_path(config, checkpoint["run_id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {**checkpoint, "updated_at": datetime.now(timezone.utc).isoformat()}
    encoded = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(encoded) > 64_000:
        raise RunError("Run checkpoint exceeds 64 KiB")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".checkpoint-", suffix=".tmp", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    checkpoint["updated_at"] = payload["updated_at"]
    return path


def load_checkpoint(config: ScopeConfig, run_id: str) -> dict:
    path = _checkpoint_path(config, run_id)
    try:
        if path.stat().st_size > 64_000:
            raise RunError("Run checkpoint exceeds 64 KiB")
        checkpoint = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RunError(f"Cannot load run checkpoint {run_id}: {exc}") from exc
    if not isinstance(checkpoint, dict) or checkpoint.get("schema_version") != 1 or checkpoint.get("run_id") != run_id:
        raise RunError("Run checkpoint schema or run ID is invalid")
    selected = checkpoint.get("selected_cases")
    if not isinstance(selected, list) or not selected or any(case not in LAB_CASES for case in selected) or len(selected) != len(set(selected)):
        raise RunError("Run checkpoint has invalid selected cases")
    if checkpoint.get("status") not in {"RUNNING", "COMPLETED", "CANCELLED", "ERROR"}:
        raise RunError("Run checkpoint has invalid status")
    if checkpoint.get("active_case") is not None and checkpoint["active_case"] not in selected:
        raise RunError("Run checkpoint active case is outside the frozen selection")
    active_id = checkpoint.get("active_attempt_id")
    if (checkpoint.get("active_case") is None) != (active_id is None):
        raise RunError("Run checkpoint active case and attempt ID must be paired")
    if active_id is not None:
        _canonical_run_id(active_id)
    completed = checkpoint.get("completed_cases")
    if not isinstance(completed, list) or any(case not in selected for case in completed) or len(completed) != len(set(completed)):
        raise RunError("Run checkpoint has invalid completed cases")
    return checkpoint


def _interrupted_attempt_context(checkpoint: dict) -> EvidenceContext:
    """A crash marker records uncertainty; it cannot become a security verdict."""
    return EvidenceContext(
        run_id=checkpoint["run_id"],
        attempt_id=checkpoint["active_attempt_id"],
        test_id=LAB_TEST_ID,
        condition=checkpoint["active_case"],
        artifact_sha256=checkpoint["artifact_sha256"],
        package_id=checkpoint["package_id"],
        device_serial=checkpoint["device_serial"],
        workflow=LAB_CASES[checkpoint["active_case"]],
        checkpoint="after_action",
        source_kind=checkpoint["source_kind"],
        collector="harness.recovery",
        collector_version="0.1.0",
        capture_started=False,
        capture_complete=False,
        workflow_complete=False,
        identity_verified=False,
    )


def _recover_active_attempt(history: AttemptStore, checkpoint: dict) -> None:
    """Close a started attempt whose database commit cannot be established."""
    attempt_id = checkpoint.get("active_attempt_id")
    if attempt_id is None:
        return
    recorded = {attempt.context.attempt_id for attempt in history.list_attempts(run_id=checkpoint["run_id"])}
    if attempt_id not in recorded:
        context = _interrupted_attempt_context(checkpoint)
        history.record(context, Evaluation(
            run_id=context.run_id, attempt_id=context.attempt_id, test_id=context.test_id,
            execution_state="ERROR", verdict="INCONCLUSIVE",
            reason="Attempt interrupted before evidence and result commit",
            evidence_ids=(), evaluated_at=datetime.now(timezone.utc).isoformat(),
            source_kind=context.source_kind,
        ))
        checkpoint.setdefault("interrupted_attempt_ids", []).append(attempt_id)
    checkpoint["active_case"] = None
    checkpoint["active_attempt_id"] = None


def _synchronize_completed_cases(history: AttemptStore, checkpoint: dict) -> None:
    """Use committed attempts, not a potentially stale checkpoint, for resume."""
    attempts = history.list_attempts(run_id=checkpoint["run_id"])
    checkpoint["completed_cases"] = [
        case for case in checkpoint["selected_cases"]
        if any(attempt.context.condition == case
               and attempt.context.collector != "harness.recovery"
               and attempt.evaluation.execution_state != "CANCELLED"
               for attempt in attempts)
    ]


def _data_root(config: ScopeConfig) -> Path:
    return config.evidence_root.parent


def _plan(config: ScopeConfig, artifact: ArtifactIdentity, source_kind: str) -> AssessmentPlan:
    units = [
        AssessmentUnit(
            unit_id=f"{LAB_TEST_ID}:{case}",
            test_id=LAB_TEST_ID,
            condition=case,
            artifact_sha256=artifact.sha256,
            package_id=artifact.package_id,
            source_kind=source_kind,
            dimension="WORKFLOW",
            requirement_ids=(LAB_TEST_ID,),
            device_serial=config.device_serial,
            workflow=workflow_name,
            checkpoint="after_action",
        )
        for case, workflow_name in LAB_CASES.items()
    ]
    return AssessmentPlan.freeze(
        plan_id=f"lab-{artifact.sha256[:12]}-{config.device_serial}",
        version=1,
        source_snapshot_id="LOCAL-SYNTHETIC-LAB-v1",
        units=units,
    )


def plan_lab(config: ScopeConfig) -> dict:
    _validate_lab_scope(config)
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != config.package_id:
        raise RunError("Configured package differs from observed APK package")
    device = ADBDevice(config.device_serial)
    snapshot = device.snapshot()
    source_kind = "EMULATOR" if snapshot.emulator else "PHYSICAL_DEVICE"
    plan = _plan(config, artifact, source_kind)
    return {
        "dry_run": True,
        "scope": config.as_public_dict(),
        "artifact": artifact.to_dict(),
        "device": snapshot.to_dict(),
        "plan": asdict(plan),
        "steps": [
            "Acquire exclusive selected-device lease",
            "Optional explicit install of selected APK; never uninstall another package",
            "Verify installed package bytes against selected APK",
            "Stop and launch selected lab app with a new attempt ID",
            "Start bounded app-PID logcat capture, observe UIAutomator hierarchy, tap configured selector",
            "Check UI postcondition and current-attempt log event",
            "Capture managed evidence, evaluate, store append-only attempt, write reports",
        ],
    }


def _validate_lab_scope(config: ScopeConfig) -> None:
    if config.package_id != LAB_PACKAGE or config.build_variant != "LAB":
        raise RunError("This runner is limited to the source-controlled synthetic LAB package")
    config.validate_package(LAB_PACKAGE)


def _save_plan(config: ScopeConfig, run_id: str, plan: AssessmentPlan) -> Path:
    directory = _data_root(config) / "plans"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{run_id}.json"
    payload = json.dumps(asdict(plan), indent=2, sort_keys=True) + "\n"
    encoded = payload.encode("utf-8")
    with path.open("xb") as stream:
        stream.write(encoded)
    digest = hashlib.sha256(encoded).hexdigest()
    with (directory / f"{run_id}.sha256").open("x", encoding="utf-8") as stream:
        stream.write(digest + "\n")
    return path


def load_plan(config: ScopeConfig, run_id: str) -> AssessmentPlan:
    if not run_id or any(char not in "0123456789abcdef-" for char in run_id):
        raise RunError("Invalid run ID")
    path = _data_root(config) / "plans" / f"{run_id}.json"
    try:
        payload = path.read_bytes()
        expected_digest = path.with_suffix(".sha256").read_text(encoding="utf-8").strip()
        if hashlib.sha256(payload).hexdigest() != expected_digest:
            raise RunError("Frozen plan digest changed; denominator cannot be trusted")
        raw = json.loads(payload)
    except (OSError, json.JSONDecodeError) as exc:
        raise RunError(f"Cannot load frozen plan for run {run_id}: {exc}") from exc
    units = tuple(AssessmentUnit(**{**unit, "requirement_ids": tuple(unit["requirement_ids"])}) for unit in raw["units"])
    return AssessmentPlan(raw["plan_id"], raw["version"], raw["source_snapshot_id"], raw["frozen_at"], units)


def report_run(config: ScopeConfig, run_id: str, *, output: Path | None = None) -> dict:
    plan = load_plan(config, run_id)
    attempts = AttemptStore(_data_root(config) / "attempts.sqlite").list_attempts(run_id=run_id)
    report = build_report(plan, attempts, evidence_store=EvidenceStore(config.evidence_root))
    target = output or _data_root(config).parent / "reports" / run_id
    target.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": str(write_json(report, target / "report.json")),
        "html": str(write_html(report, target / "report.html")),
        "junit": str(write_junit(report, target / "report.junit.xml")),
    }
    return {"run_id": run_id, "paths": paths, "gate": gate_status(report), "coverage": report["coverage"]["counts"]}


def compare_runs(config: ScopeConfig, baseline_run_id: str, current_run_id: str) -> dict:
    store = AttemptStore(_data_root(config) / "attempts.sqlite")
    evidence = EvidenceStore(config.evidence_root)
    baseline = build_report(load_plan(config, baseline_run_id), store.list_attempts(run_id=baseline_run_id), evidence_store=evidence)
    current = build_report(load_plan(config, current_run_id), store.list_attempts(run_id=current_run_id), evidence_store=evidence)
    return {
        "baseline": baseline_run_id,
        "current": current_run_id,
        "baseline_counts": baseline["coverage"]["counts"],
        "current_counts": current["coverage"]["counts"],
        "baseline_open_findings": baseline["findings"],
        "current_open_findings": current["findings"],
        "warning": "Runs may have different frozen plans and denominators; compare context before generalizing",
    }


def run_lab(
    config: ScopeConfig, *,
    selected_cases: tuple[str, ...] = ("secure", "insecure", "blocked"),
    install: bool = False,
    allow_physical: bool = False,
    cancelled: Callable[[], bool] | None = None,
    resume_run_id: str | None = None,
) -> dict:
    _validate_lab_scope(config)
    if not selected_cases or any(case not in LAB_CASES for case in selected_cases) or len(selected_cases) != len(set(selected_cases)):
        raise RunError(f"Cases must be selected from {list(LAB_CASES)}")
    if resume_run_id and install:
        raise RunError("Resume never installs an APK; verify the existing selected installation")
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != config.package_id or not artifact.signature_verified:
        raise RunError("Observed APK identity or signature does not match the selected scope")
    device = ADBDevice(config.device_serial)
    snapshot = device.snapshot()
    if not snapshot.emulator and not allow_physical:
        raise RunError("Physical-device execution requires --allow-physical")
    source_kind = "EMULATOR" if snapshot.emulator else "PHYSICAL_DEVICE"
    adb_version = device.adb_version()
    run_id = _canonical_run_id(resume_run_id) if resume_run_id else str(uuid4())
    if resume_run_id:
        plan = load_plan(config, run_id)
        checkpoint = load_checkpoint(config, run_id)
        selected_cases = tuple(checkpoint["selected_cases"])
        expected_plan = _plan(config, artifact, source_kind)
        if ((plan.plan_id, plan.version, plan.source_snapshot_id, plan.units) !=
                (expected_plan.plan_id, expected_plan.version, expected_plan.source_snapshot_id, expected_plan.units)):
            raise RunError("Frozen plan does not match selected artifact/device scope")
        for key, observed in (
            ("artifact_sha256", artifact.sha256), ("package_id", config.package_id),
            ("device_serial", config.device_serial), ("source_kind", source_kind),
            ("device_fingerprint", snapshot.fingerprint),
            ("scope_id", config.scope_id),
            ("authorization_record_sha256", hashlib.sha256(config.authorization.encode("utf-8")).hexdigest()),
            ("workflow_sha256", sha256_file(config.workflow_path)),
        ):
            if checkpoint.get(key) != observed:
                raise RunError(f"Cannot resume: checkpoint {key} differs from observed scope")
    else:
        plan = _plan(config, artifact, source_kind)
        _save_plan(config, run_id, plan)
        checkpoint = {
            "schema_version": 1, "run_id": run_id, "status": "RUNNING",
            "selected_cases": list(selected_cases), "completed_cases": [],
            "active_case": None, "active_attempt_id": None,
            "artifact_sha256": artifact.sha256, "package_id": config.package_id,
            "device_serial": config.device_serial, "device_fingerprint": snapshot.fingerprint,
            "source_kind": source_kind, "last_error": None,
            "scope_id": config.scope_id,
            "authorization_record_sha256": hashlib.sha256(config.authorization.encode("utf-8")).hexdigest(),
            "workflow_sha256": sha256_file(config.workflow_path),
            "interrupted_attempt_ids": [],
        }
        _write_checkpoint(config, checkpoint)
    evidence = EvidenceStore(config.evidence_root)
    history = AttemptStore(_data_root(config) / "attempts.sqlite")
    outcomes: list[dict] = []
    run_status = "RUNNING"
    run_error: str | None = None
    installed: dict = {"verified": False, "reason": "installation identity not checked"}
    lease_acquired = False
    try:
        with DeviceLease(config.device_serial, _data_root(config) / ".leases"):
            lease_acquired = True
            if resume_run_id:
                _recover_active_attempt(history, checkpoint)
                _synchronize_completed_cases(history, checkpoint)
                checkpoint["status"] = "RUNNING"
                checkpoint["last_error"] = None
                _write_checkpoint(config, checkpoint)
            if sha256_file(config.artifact_path) != artifact.sha256:
                raise RunError("Selected APK changed after inspection and before execution")
            if install:
                device.install(config.artifact_path)
            installed = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
            for case in selected_cases:
                if case in checkpoint["completed_cases"]:
                    continue
                if cancelled is not None and cancelled():
                    run_status = "CANCELLED"
                    break
                if sha256_file(config.workflow_path) != checkpoint["workflow_sha256"]:
                    raise RunError("Selected workflow changed after run planning")
                attempt_id = str(uuid4())
                checkpoint["active_case"] = case
                checkpoint["active_attempt_id"] = attempt_id
                _write_checkpoint(config, checkpoint)
                workflow_name = LAB_CASES[case]
                capture: LogcatCapture | None = None
                capture_started = False
                capture_complete = False
                log_text = ""
                workflow_result = None
                execution_error = None
                cancel_requested = False
                screenshot_bytes = None
                screenshot_error = None
                try:
                    identity_before = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
                except (ArtifactError, DeviceError) as exc:
                    identity_before = {"verified": False, "reason": str(exc)}
                identity_after = {"verified": False, "reason": "post-attempt identity check not reached"}
                try:
                    workflow = load_workflow(config.workflow_path, workflow_name)
                    device.ensure_online()
                    device.stop(config.package_id)
                    device.launch(config.package_id, LAB_ACTIVITY, attempt_id)
                    pid = device.package_pid(config.package_id)
                    if case != "blocked":
                        capture = LogcatCapture(device, pid=pid)
                        capture.start()
                        capture_started = True
                    workflow_result = replay(device, workflow, allowed_package=config.package_id)
                    if workflow_result.completed:
                        try:
                            screenshot_bytes = device.screenshot()
                        except DeviceError as exc:
                            screenshot_error = str(exc)
                    time.sleep(0.5)
                except (DeviceError, UIError, OSError, ValueError) as exc:
                    execution_error = str(exc)
                except KeyboardInterrupt:
                    cancel_requested = True
                    execution_error = "Operator cancelled during attempt"
                finally:
                    if capture is not None:
                        try:
                            log_text, capture_complete = capture.stop()
                        except (DeviceError, OSError) as exc:
                            execution_error = (execution_error + "; " if execution_error else "") + f"log capture stop: {exc}"
                        except KeyboardInterrupt:
                            cancel_requested = True
                            execution_error = (execution_error + "; " if execution_error else "") + "log capture stop interrupted"
                    try:
                        identity_after = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
                    except (ArtifactError, DeviceError) as exc:
                        identity_after = {"verified": False, "reason": str(exc)}
                    except KeyboardInterrupt:
                        cancel_requested = True
                        identity_after = {"verified": False, "reason": "post-attempt identity check interrupted"}
                    try:
                        device.stop(config.package_id)
                    except DeviceError as exc:
                        execution_error = (execution_error + "; " if execution_error else "") + f"cleanup: {exc}"
                    except KeyboardInterrupt:
                        cancel_requested = True
                        execution_error = (execution_error + "; " if execution_error else "") + "cleanup interrupted"
                context = EvidenceContext(
                    run_id=run_id,
                    attempt_id=attempt_id,
                    test_id=LAB_TEST_ID,
                    condition=case,
                    artifact_sha256=artifact.sha256,
                    package_id=config.package_id,
                    device_serial=config.device_serial,
                    workflow=workflow_name,
                    checkpoint="after_action",
                    source_kind=source_kind,
                    collector="adb.logcat",
                    collector_version=adb_version,
                    capture_started=capture_started,
                    capture_complete=capture_complete,
                    workflow_complete=bool(workflow_result and workflow_result.completed),
                    identity_verified=bool(installed["verified"] and identity_before["verified"] and identity_after["verified"]),
                )
                log_record = evidence.capture_text(context, log_text) if capture_started else None
                trace_context = replace(context, collection_scope="ui_trace", collector="harness.ui.replay", collector_version="0.1.0")
                trace = evidence.capture_text(trace_context, json.dumps(
                    workflow_result.to_dict() if workflow_result else {"error": execution_error}, ensure_ascii=False
                ))
                screenshot_id = None
                if screenshot_bytes is not None:
                    try:
                        screenshot_context = replace(context, collection_scope="screenshot", collector="adb.screencap", collector_version=adb_version)
                        screenshot_id = evidence.capture_binary(screenshot_context, screenshot_bytes).evidence_id
                    except (OSError, ValueError) as exc:
                        screenshot_error = str(exc)
                auxiliary_ids = (trace.evidence_id,) + ((screenshot_id,) if screenshot_id else ())
                evaluation = evaluate_log_absence(evidence, log_record.evidence_id if log_record else None, context, LAB_MARKER)
                if cancel_requested and evaluation.verdict != "FAIL":
                    evaluation = Evaluation(
                        run_id=run_id, attempt_id=attempt_id, test_id=LAB_TEST_ID,
                        execution_state="CANCELLED", verdict="INCONCLUSIVE",
                        reason=execution_error or "Operator cancelled during attempt",
                        evidence_ids=(log_record.evidence_id,) if log_record else (),
                        evaluated_at=datetime.now(timezone.utc).isoformat(), source_kind=source_kind,
                        cleanup_error=execution_error if execution_error and "cleanup" in execution_error else None,
                        auxiliary_evidence_ids=auxiliary_ids,
                    )
                elif execution_error and evaluation.verdict != "FAIL":
                    evaluation = Evaluation(
                        run_id=run_id, attempt_id=attempt_id, test_id=LAB_TEST_ID,
                        execution_state="ERROR", verdict="INCONCLUSIVE", reason=execution_error,
                        evidence_ids=(log_record.evidence_id,) if log_record else (),
                        evaluated_at=datetime.now(timezone.utc).isoformat(), source_kind=source_kind,
                        cleanup_error=execution_error if "cleanup:" in execution_error else None,
                        auxiliary_evidence_ids=auxiliary_ids,
                    )
                elif execution_error and evaluation.verdict == "FAIL":
                    evaluation = replace(evaluation, cleanup_error=execution_error, auxiliary_evidence_ids=auxiliary_ids)
                else:
                    evaluation = replace(evaluation, auxiliary_evidence_ids=auxiliary_ids)
                history.record(context, evaluation)
                checkpoint["active_case"] = None
                checkpoint["active_attempt_id"] = None
                _synchronize_completed_cases(history, checkpoint)
                _write_checkpoint(config, checkpoint)
                outcomes.append({
                    "case": case, "attempt_id": attempt_id,
                    "workflow": workflow_result.to_dict() if workflow_result else None,
                    "trace_evidence_id": trace.evidence_id,
                    "screenshot_evidence_id": screenshot_id,
                    "screenshot_error": screenshot_error,
                    "log_evidence_id": log_record.evidence_id if log_record else None,
                    "installed_identity_before": identity_before,
                    "installed_identity_after": identity_after,
                    "execution_state": evaluation.execution_state,
                    "verdict": evaluation.verdict,
                    "reason": evaluation.reason,
                    "cleanup_or_execution_error": execution_error,
                })
                if cancel_requested:
                    run_status = "CANCELLED"
                    break
    except KeyboardInterrupt:
        if resume_run_id and not lease_acquired:
            raise
        run_status = "CANCELLED"
        run_error = "Operator cancelled before attempt result commit"
        _recover_active_attempt(history, checkpoint)
    except Exception as exc:
        if resume_run_id and not lease_acquired:
            raise
        run_status = "ERROR"
        run_error = f"{type(exc).__name__}: {exc}"
        _recover_active_attempt(history, checkpoint)
    finally:
        if lease_acquired or not resume_run_id:
            _synchronize_completed_cases(history, checkpoint)
            if run_status == "RUNNING":
                if len(checkpoint["completed_cases"]) == len(selected_cases):
                    run_status = "COMPLETED"
                else:
                    run_status = "ERROR"
                    run_error = "Run ended with unexecuted selected cases"
            checkpoint["status"] = run_status
            checkpoint["last_error"] = run_error
            _write_checkpoint(config, checkpoint)
    report = report_run(config, run_id)
    return {
        "run_id": run_id,
        "status": run_status,
        "checkpoint": str(_checkpoint_path(config, run_id)),
        "run_error": run_error,
        "resumed": bool(resume_run_id),
        "source_kind": source_kind,
        "artifact": artifact.to_dict(),
        "device": snapshot.to_dict(),
        "installed_identity": installed,
        "attempts": outcomes,
        "report": report,
    }


def resume_lab(
    config: ScopeConfig, run_id: str, *,
    allow_physical: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> dict:
    """Continue only unfinished cases in a frozen run on the same observed scope."""
    return run_lab(config, allow_physical=allow_physical, cancelled=cancelled, resume_run_id=run_id)


def offline_demo() -> dict:
    """Exercise the evaluator/report contracts with explicitly synthetic fixtures."""
    run_id = str(uuid4())
    # A demo has no configured storage policy, so use the user's local temp
    # directory and return every generated path explicitly.
    data_root = Path(tempfile.gettempdir()) / "mobile-security-harness" / "offline-demo"
    evidence = EvidenceStore(data_root / "evidence")
    history = AttemptStore(data_root / "attempts.sqlite")
    fake_artifact = "0" * 64
    units = tuple(
        AssessmentUnit(
            unit_id=f"{LAB_TEST_ID}:{case}", test_id=LAB_TEST_ID,
            condition=case, artifact_sha256=fake_artifact,
            package_id=LAB_PACKAGE, source_kind="FIXTURE", dimension="WORKFLOW",
            requirement_ids=(LAB_TEST_ID,), device_serial="fixture-device",
            workflow=workflow, checkpoint="after_action",
        ) for case, workflow in LAB_CASES.items()
    )
    plan = AssessmentPlan.freeze(f"offline-fixture-{run_id}", 1, "LOCAL-SYNTHETIC-LAB-v1", units)
    outcomes = []
    for case, workflow in LAB_CASES.items():
        attempt_id = str(uuid4())
        context = EvidenceContext(
            run_id=run_id, attempt_id=attempt_id, test_id=LAB_TEST_ID,
            condition=case, artifact_sha256=fake_artifact,
            package_id=LAB_PACKAGE, device_serial="fixture-device",
            workflow=workflow, checkpoint="after_action", source_kind="FIXTURE",
            collector="synthetic.fixture", collector_version="1",
            capture_started=case != "blocked", capture_complete=case != "blocked",
            workflow_complete=True, identity_verified=True,
        )
        if case == "secure":
            log = f"I HarnessLab: attempt_id={attempt_id} SECURE_ACTION_DONE\n"
        elif case == "insecure":
            log = f"I HarnessLab: attempt_id={attempt_id} {LAB_MARKER}\n"
        else:
            log = None
        record = evidence.capture_text(context, log) if log is not None else None
        evaluation = evaluate_log_absence(evidence, record.evidence_id if record else None, context, LAB_MARKER)
        history.record(context, evaluation)
        outcomes.append({"case": case, "attempt_id": attempt_id, "verdict": evaluation.verdict,
                         "execution_state": evaluation.execution_state,
                         "evidence_id": record.evidence_id if record else None})
    report = build_report(plan, history.list_attempts(run_id=run_id), evidence_store=evidence)
    destination = data_root / "reports" / f"offline-fixture-{run_id}"
    destination.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": str(write_json(report, destination / "report.json")),
        "html": str(write_html(report, destination / "report.html")),
        "junit": str(write_junit(report, destination / "report.junit.xml")),
    }
    return {"source_kind": "FIXTURE", "run_id": run_id, "attempts": outcomes,
            "report_paths": paths, "gate": gate_status(report),
            "warning": "These fixture outcomes are not device or target-app validation"}
