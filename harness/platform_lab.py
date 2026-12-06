"""Ordinary-UID synthetic provider probe on one explicitly selected Android device.

The helper is a separately signed app. Its query happens in its own process;
ADB shell is used only to launch, observe, and collect, never as the IPC caller.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Callable
from uuid import uuid4

from .artifact import ArtifactError, ArtifactIdentity, inspect_apk, sha256_file, verify_installed_apk
from .config import ScopeConfig, load_config
from .coverage import AssessmentPlan, AssessmentUnit
from .device import ADBDevice, DeviceError, DeviceLease, LogcatCapture
from .evaluation import AttemptStore, Evaluation, evaluate_log_absence
from .evidence import EvidenceContext, EvidenceStore
from .runner import (
    _canonical_run_id, _checkpoint_path, _data_root, _save_plan,
    _write_checkpoint, load_plan, report_run,
)
from .ui import UIError, load_workflow, replay


class PlatformLabError(RuntimeError):
    pass


TARGET_PACKAGE = "com.example.harnessplatform"
HELPER_PACKAGE = "com.example.harnessprobe"
PROVIDER_AUTHORITY = "com.example.harnessplatform.provider"
HELPER_ACTIVITY = ".MainActivity"
TEST_ID = "ORG-LAB-IPC-001"
MARKER = "PROBE_LEAK=LAB_PROVIDER_42"
CASES = {
    "secure": "secure_provider_control",
    "insecure": "insecure_provider_case",
    "blocked": "blocked_provider_capture",
}
_UID_LINE = re.compile(r"^package:(?P<package>[A-Za-z0-9_.]+)\s+uid:(?P<uid>[0-9]+)\s*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class PlatformLabConfig:
    scope: ScopeConfig
    helper_artifact_path: Path
    helper_package_id: str
    helper_activity: str
    provider_authority: str


def load_platform_config(path: str | Path) -> PlatformLabConfig:
    scope = load_config(path)
    if scope.build_variant != "LAB" or scope.package_id != TARGET_PACKAGE:
        raise PlatformLabError("Platform runner accepts only the synthetic provider LAB package")
    if not scope.authorization or scope.authorization.upper() in {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}:
        raise PlatformLabError("Approved synthetic lab scope record is required")
    try:
        raw = json.loads(scope.config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlatformLabError(f"Cannot read platform lab configuration: {exc}") from exc
    if not isinstance(raw, dict):
        raise PlatformLabError("Platform lab configuration must be a JSON object")
    helper_value = raw.get("helper_artifact_path")
    if not isinstance(helper_value, str) or not helper_value.strip():
        raise PlatformLabError("helper_artifact_path is required")
    helper_path = (scope.config_path.parent / helper_value).resolve()
    if not helper_path.is_file():
        raise PlatformLabError(f"Helper APK not found: {helper_path}")
    if raw.get("helper_package_id") != HELPER_PACKAGE or HELPER_PACKAGE not in scope.allowed_packages:
        raise PlatformLabError("Ordinary-UID helper package is outside the approved allowlist")
    if raw.get("helper_activity") != HELPER_ACTIVITY:
        raise PlatformLabError("Only the source-controlled helper Activity is supported")
    if raw.get("provider_authority") != PROVIDER_AUTHORITY:
        raise PlatformLabError("Provider authority differs from the source-controlled lab")
    return PlatformLabConfig(scope, helper_path, HELPER_PACKAGE, HELPER_ACTIVITY, PROVIDER_AUTHORITY)


def parse_package_uid(output: str, package_id: str) -> int:
    """Accept one exact package/UID line, never a substring or shell UID claim."""
    matches = []
    for line in output.splitlines():
        found = _UID_LINE.fullmatch(line.strip())
        if found and found.group("package") == package_id:
            matches.append(int(found.group("uid")))
    if len(matches) != 1 or matches[0] < 10000:
        raise PlatformLabError(f"Could not establish one ordinary app UID for {package_id}")
    return matches[0]


def _uid(device: ADBDevice, package_id: str) -> int:
    raw = device.command("shell", "pm", "list", "packages", "-U", package_id, timeout=15)
    return parse_package_uid(raw.decode("utf-8", errors="replace"), package_id)


def _identity(device: ADBDevice, target: ArtifactIdentity, helper: ArtifactIdentity) -> dict:
    result: dict = {"verified": False}
    try:
        target_installed = verify_installed_apk(device.adb, device.serial, TARGET_PACKAGE, target)
        helper_installed = verify_installed_apk(device.adb, device.serial, HELPER_PACKAGE, helper)
        target_uid = _uid(device, TARGET_PACKAGE)
        helper_uid = _uid(device, HELPER_PACKAGE)
        result.update(
            target_installed=target_installed,
            helper_installed=helper_installed,
            target_uid=target_uid,
            helper_uid=helper_uid,
            distinct_uid=target_uid != helper_uid,
            distinct_signer=target.signer_sha256 != helper.signer_sha256,
        )
        result["verified"] = bool(
            target_installed["verified"] and helper_installed["verified"]
            and target_uid != helper_uid and result["distinct_signer"]
        )
        result["reason"] = (
            "Both installed APKs byte-match; helper has a distinct app UID and signer"
            if result["verified"] else
            "APK identity, independent UID, or signer separation is unresolved"
        )
    except (ArtifactError, DeviceError, PlatformLabError) as exc:
        result["reason"] = str(exc)
    return result


def _plan(config: PlatformLabConfig, target: ArtifactIdentity, source_kind: str) -> AssessmentPlan:
    units = (
        AssessmentUnit(
            unit_id=f"{TEST_ID}:{case}:{target.sha256}", test_id=TEST_ID,
            condition=case, artifact_sha256=target.sha256,
            package_id=TARGET_PACKAGE, source_kind=source_kind,
            dimension="WORKFLOW", requirement_ids=(TEST_ID,),
            device_serial=config.scope.device_serial, workflow=workflow,
            checkpoint="after_action",
        )
        for case, workflow in CASES.items()
    )
    return AssessmentPlan.freeze(
        plan_id=f"synthetic-provider-{target.sha256[:12]}-{config.scope.device_serial}",
        version=1, source_snapshot_id="LOCAL-ORDINARY-UID-PROVIDER-LAB-v1",
        units=units,
    )


def load_platform_checkpoint(config: PlatformLabConfig, run_id: str) -> dict:
    """Read only this lane's bounded, previously frozen run checkpoint."""
    run_id = _canonical_run_id(run_id)
    path = _checkpoint_path(config.scope, run_id)
    try:
        if path.stat().st_size > 64_000:
            raise PlatformLabError("Provider checkpoint exceeds 64 KiB")
        checkpoint = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlatformLabError(f"Cannot load provider checkpoint {run_id}: {exc}") from exc
    if (not isinstance(checkpoint, dict) or checkpoint.get("schema_version") != 1
            or checkpoint.get("lane") != "SYNTHETIC_PROVIDER_LAB_ONLY"
            or checkpoint.get("run_id") != run_id):
        raise PlatformLabError("Provider checkpoint schema, lane, or run ID is invalid")
    selected = checkpoint.get("selected_cases")
    if (not isinstance(selected, list) or not selected
            or any(case not in CASES for case in selected) or len(selected) != len(set(selected))):
        raise PlatformLabError("Provider checkpoint has invalid selected cases")
    if checkpoint.get("status") not in {"RUNNING", "COMPLETED", "CANCELLED", "ERROR"}:
        raise PlatformLabError("Provider checkpoint has invalid status")
    active_case = checkpoint.get("active_case")
    active_id = checkpoint.get("active_attempt_id")
    if (active_case is not None and active_case not in selected) or ((active_case is None) != (active_id is None)):
        raise PlatformLabError("Provider checkpoint active attempt is outside the selection")
    if active_id is not None:
        _canonical_run_id(active_id)
    completed = checkpoint.get("completed_cases")
    if (not isinstance(completed, list) or any(case not in selected for case in completed)
            or len(completed) != len(set(completed))):
        raise PlatformLabError("Provider checkpoint has invalid completed cases")
    for name in ("artifact_sha256", "helper_artifact_sha256", "target_signer_sha256",
                 "helper_signer_sha256", "workflow_sha256", "authorization_record_sha256",
                 "config_sha256"):
        value = checkpoint.get(name)
        if not isinstance(value, str) or not _SHA256.fullmatch(value):
            raise PlatformLabError(f"Provider checkpoint {name} is invalid")
    for name in ("target_uid", "helper_uid"):
        uid = checkpoint.get(name)
        if uid is not None and (type(uid) is not int or uid < 10000):
            raise PlatformLabError(f"Provider checkpoint {name} is invalid")
    if (checkpoint.get("target_uid") is None) != (checkpoint.get("helper_uid") is None):
        raise PlatformLabError("Provider checkpoint app UIDs must be paired")
    return checkpoint


def _interrupted_context(checkpoint: dict) -> EvidenceContext:
    return EvidenceContext(
        run_id=checkpoint["run_id"], attempt_id=checkpoint["active_attempt_id"],
        test_id=TEST_ID, condition=checkpoint["active_case"],
        artifact_sha256=checkpoint["artifact_sha256"], package_id=TARGET_PACKAGE,
        device_serial=checkpoint["device_serial"], workflow=CASES[checkpoint["active_case"]],
        checkpoint="after_action", source_kind=checkpoint["source_kind"],
        collector="harness.recovery", collector_version="0.1.0",
        control_event="PROBE_DENIED", log_tag="HarnessProbe",
    )


def _recover_active_attempt(history: AttemptStore, checkpoint: dict) -> None:
    """Retain uncertainty for a started attempt that has no committed result."""
    attempt_id = checkpoint.get("active_attempt_id")
    if attempt_id is None:
        return
    recorded = {item.context.attempt_id for item in history.list_attempts(run_id=checkpoint["run_id"])}
    if attempt_id not in recorded:
        context = _interrupted_context(checkpoint)
        history.record(context, Evaluation(
            run_id=context.run_id, attempt_id=attempt_id, test_id=TEST_ID,
            execution_state="ERROR", verdict="INCONCLUSIVE",
            reason="Provider attempt interrupted before evidence and result commit",
            evidence_ids=(), evaluated_at=datetime.now(timezone.utc).isoformat(),
            source_kind=context.source_kind,
        ))
        checkpoint.setdefault("interrupted_attempt_ids", []).append(attempt_id)
    checkpoint["active_case"] = None
    checkpoint["active_attempt_id"] = None


def _synchronize_completed_cases(history: AttemptStore, checkpoint: dict) -> None:
    attempts = history.list_attempts(run_id=checkpoint["run_id"])
    checkpoint["completed_cases"] = [
        case for case in checkpoint["selected_cases"]
        if any(item.context.condition == case and item.context.test_id == TEST_ID
               and item.context.package_id == TARGET_PACKAGE
               and item.context.collector != "harness.recovery"
               and item.evaluation.execution_state != "CANCELLED"
               for item in attempts)
    ]


def run_platform_lab(
    config: PlatformLabConfig,
    *, selected_cases: tuple[str, ...] = ("secure", "insecure", "blocked"),
    install: bool = False,
    allow_physical: bool = False,
    cancelled: Callable[[], bool] | None = None,
    resume_run_id: str | None = None,
) -> dict:
    """Run or resume only the frozen, explicitly selected synthetic provider cases."""
    if not selected_cases or len(set(selected_cases)) != len(selected_cases) or any(case not in CASES for case in selected_cases):
        raise PlatformLabError("Selected cases must be unique secure, insecure or blocked values")
    if resume_run_id and install:
        raise PlatformLabError("Provider resume never installs APKs; verify the selected installations")
    scope = config.scope
    target = inspect_apk(scope.artifact_path)
    helper = inspect_apk(config.helper_artifact_path)
    if target.package_id != TARGET_PACKAGE or helper.package_id != HELPER_PACKAGE:
        raise PlatformLabError("Observed signed APK package differs from the synthetic lab lane")
    if not target.signature_verified or not helper.signature_verified or target.signer_sha256 == helper.signer_sha256:
        raise PlatformLabError("Target and ordinary-UID helper require verified, distinct signers")
    device = ADBDevice(scope.device_serial)
    snapshot = device.snapshot()
    if not snapshot.emulator and not allow_physical:
        raise PlatformLabError("Physical device requires --allow-physical and explicit approved lab scope")
    source_kind = "EMULATOR" if snapshot.emulator else "PHYSICAL_DEVICE"
    adb_version = device.adb_version()
    run_id = _canonical_run_id(resume_run_id) if resume_run_id else str(uuid4())
    if resume_run_id:
        plan = load_plan(scope, run_id)
        checkpoint = load_platform_checkpoint(config, run_id)
        selected_cases = tuple(checkpoint["selected_cases"])
        expected_plan = _plan(config, target, source_kind)
        if ((plan.plan_id, plan.version, plan.source_snapshot_id, plan.units) !=
                (expected_plan.plan_id, expected_plan.version, expected_plan.source_snapshot_id, expected_plan.units)):
            raise PlatformLabError("Cannot resume: frozen provider plan differs from observed scope")
        for name, observed in (
            ("artifact_sha256", target.sha256),
            ("helper_artifact_sha256", helper.sha256),
            ("target_signer_sha256", target.signer_sha256),
            ("helper_signer_sha256", helper.signer_sha256),
            ("target_artifact_path", str(scope.artifact_path)),
            ("helper_artifact_path", str(config.helper_artifact_path)),
            ("package_id", TARGET_PACKAGE), ("helper_package_id", HELPER_PACKAGE),
            ("device_serial", scope.device_serial), ("source_kind", source_kind),
            ("device_fingerprint", snapshot.fingerprint), ("scope_id", scope.scope_id),
            ("authorization_record_sha256", hashlib.sha256(scope.authorization.encode("utf-8")).hexdigest()),
            ("config_sha256", sha256_file(scope.config_path)),
            ("workflow_sha256", sha256_file(scope.workflow_path)),
        ):
            if checkpoint.get(name) != observed:
                raise PlatformLabError(f"Cannot resume: provider checkpoint {name} differs from observed scope")
    else:
        plan = _plan(config, target, source_kind)
        _save_plan(scope, run_id, plan)
        checkpoint = {
            "schema_version": 1, "lane": "SYNTHETIC_PROVIDER_LAB_ONLY", "run_id": run_id,
            "status": "RUNNING", "selected_cases": list(selected_cases), "completed_cases": [],
            "active_case": None, "active_attempt_id": None, "last_error": None,
            "artifact_sha256": target.sha256, "helper_artifact_sha256": helper.sha256,
            "target_signer_sha256": target.signer_sha256,
            "helper_signer_sha256": helper.signer_sha256,
            "target_artifact_path": str(scope.artifact_path),
            "helper_artifact_path": str(config.helper_artifact_path),
            "package_id": TARGET_PACKAGE, "helper_package_id": HELPER_PACKAGE,
            "device_serial": scope.device_serial, "device_fingerprint": snapshot.fingerprint,
            "source_kind": source_kind, "scope_id": scope.scope_id,
            "authorization_record_sha256": hashlib.sha256(scope.authorization.encode("utf-8")).hexdigest(),
            "config_sha256": sha256_file(scope.config_path),
            "workflow_sha256": sha256_file(scope.workflow_path),
            "target_uid": None, "helper_uid": None, "interrupted_attempt_ids": [],
        }
        _write_checkpoint(scope, checkpoint)

    evidence = EvidenceStore(scope.evidence_root)
    history = AttemptStore(_data_root(scope) / "attempts.sqlite")
    outcomes: list[dict] = []
    run_status = "RUNNING"
    run_error: str | None = None
    installed: dict = {"verified": False, "reason": "installation identity not checked"}
    lease_acquired = False
    try:
        with DeviceLease(scope.device_serial, _data_root(scope) / ".leases"):
            lease_acquired = True
            if resume_run_id:
                _recover_active_attempt(history, checkpoint)
                _synchronize_completed_cases(history, checkpoint)
                checkpoint["status"] = "RUNNING"
                checkpoint["last_error"] = None
                _write_checkpoint(scope, checkpoint)
            if sha256_file(scope.artifact_path) != target.sha256 or sha256_file(config.helper_artifact_path) != helper.sha256:
                raise PlatformLabError("Selected provider or helper APK changed after inspection")
            if install:
                device.install(scope.artifact_path)
                device.install(config.helper_artifact_path)
            installed = _identity(device, target, helper)
            if resume_run_id and checkpoint["target_uid"] is not None:
                if (installed.get("verified") is not True
                        or installed.get("target_uid") != checkpoint["target_uid"]
                        or installed.get("helper_uid") != checkpoint["helper_uid"]):
                    raise PlatformLabError("Cannot resume: installed provider/helper UID or bytes changed")
            if installed.get("verified") is True and checkpoint["target_uid"] is None:
                checkpoint["target_uid"] = installed["target_uid"]
                checkpoint["helper_uid"] = installed["helper_uid"]
                _write_checkpoint(scope, checkpoint)
            for case in selected_cases:
                if case in checkpoint["completed_cases"]:
                    continue
                if cancelled is not None and cancelled():
                    run_status = "CANCELLED"
                    break
                if sha256_file(scope.workflow_path) != checkpoint["workflow_sha256"]:
                    raise PlatformLabError("Selected provider workflow changed after run planning")
                if (sha256_file(scope.artifact_path) != checkpoint["artifact_sha256"]
                        or sha256_file(config.helper_artifact_path) != checkpoint["helper_artifact_sha256"]):
                    raise PlatformLabError("Selected provider or helper APK changed during run")
                attempt_id = str(uuid4())
                checkpoint["active_case"] = case
                checkpoint["active_attempt_id"] = attempt_id
                _write_checkpoint(scope, checkpoint)
                workflow_name = CASES[case]
                capture: LogcatCapture | None = None
                capture_started = False
                capture_complete = False
                log_text = ""
                workflow_result = None
                screenshot_bytes = None
                screenshot_error = None
                execution_error = None
                cancel_requested = False
                before = _identity(device, target, helper)
                after = {"verified": False, "reason": "post-attempt identity check not reached"}
                try:
                    device.ensure_online()
                    workflow = load_workflow(scope.workflow_path, workflow_name)
                    device.stop(HELPER_PACKAGE)
                    device.stop(TARGET_PACKAGE)
                    device.launch(HELPER_PACKAGE, config.helper_activity, attempt_id)
                    pid = device.package_pid(HELPER_PACKAGE)
                    if case != "blocked":
                        capture = LogcatCapture(device, pid=pid, tag="HarnessProbe")
                        capture.start()
                        capture_started = True
                    workflow_result = replay(device, workflow, allowed_package=HELPER_PACKAGE)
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
                    execution_error = "Operator cancelled during provider attempt"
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
                        after = _identity(device, target, helper)
                    except KeyboardInterrupt:
                        cancel_requested = True
                        after = {"verified": False, "reason": "post-attempt provider identity check interrupted"}
                    for package in (HELPER_PACKAGE, TARGET_PACKAGE):
                        try:
                            device.stop(package)
                        except DeviceError as exc:
                            execution_error = (execution_error + "; " if execution_error else "") + f"cleanup {package}: {exc}"
                        except KeyboardInterrupt:
                            cancel_requested = True
                            execution_error = (execution_error + "; " if execution_error else "") + f"cleanup {package} interrupted"
                context = EvidenceContext(
                    run_id=run_id, attempt_id=attempt_id, test_id=TEST_ID, condition=case,
                    artifact_sha256=target.sha256, package_id=TARGET_PACKAGE,
                    device_serial=scope.device_serial, workflow=workflow_name,
                    checkpoint="after_action", source_kind=source_kind,
                    collector="adb.logcat.helper", collector_version=adb_version,
                    collection_scope="logcat", control_event="PROBE_DENIED",
                    log_tag="HarnessProbe", capture_started=capture_started,
                    capture_complete=capture_complete,
                    workflow_complete=bool(workflow_result and workflow_result.completed),
                    identity_verified=bool(installed["verified"] and before["verified"] and after["verified"]),
                )
                log_record = evidence.capture_text(context, log_text) if capture_started else None
                trace_context = replace(context, collector="harness.ui.replay", collector_version="0.1.0", collection_scope="ui_trace")
                trace = evidence.capture_text(trace_context, json.dumps(
                    workflow_result.to_dict() if workflow_result else {"error": execution_error},
                    ensure_ascii=False,
                ))
                identity_context = replace(context, collector="harness.identity", collector_version="1", collection_scope="installed_identity")
                identity_record = evidence.capture_text(identity_context, json.dumps({
                    "target_apk_sha256": target.sha256, "helper_apk_sha256": helper.sha256,
                    "target_signer_sha256": target.signer_sha256,
                    "helper_signer_sha256": helper.signer_sha256,
                    "before": before, "after": after,
                }, ensure_ascii=False))
                screenshot_id = None
                if screenshot_bytes is not None:
                    try:
                        screenshot_context = replace(context, collector="adb.screencap", collector_version=adb_version, collection_scope="screenshot")
                        screenshot_id = evidence.capture_binary(screenshot_context, screenshot_bytes).evidence_id
                    except (OSError, ValueError) as exc:
                        screenshot_error = str(exc)
                auxiliary = (trace.evidence_id, identity_record.evidence_id) + ((screenshot_id,) if screenshot_id else ())
                evaluation = evaluate_log_absence(evidence, log_record.evidence_id if log_record else None, context, MARKER)
                if cancel_requested and evaluation.verdict != "FAIL":
                    evaluation = Evaluation(
                        run_id=run_id, attempt_id=attempt_id, test_id=TEST_ID,
                        execution_state="CANCELLED", verdict="INCONCLUSIVE",
                        reason=execution_error or "Operator cancelled during provider attempt",
                        evidence_ids=(log_record.evidence_id,) if log_record else (),
                        evaluated_at=datetime.now(timezone.utc).isoformat(),
                        source_kind=source_kind, cleanup_error=execution_error if execution_error and "cleanup" in execution_error else None,
                        auxiliary_evidence_ids=auxiliary,
                    )
                elif execution_error and evaluation.verdict != "FAIL":
                    evaluation = Evaluation(
                        run_id=run_id, attempt_id=attempt_id, test_id=TEST_ID,
                        execution_state="ERROR", verdict="INCONCLUSIVE", reason=execution_error,
                        evidence_ids=(log_record.evidence_id,) if log_record else (),
                        evaluated_at=datetime.now(timezone.utc).isoformat(),
                        source_kind=source_kind, cleanup_error=execution_error if "cleanup" in execution_error else None,
                        auxiliary_evidence_ids=auxiliary,
                    )
                else:
                    evaluation = replace(evaluation, cleanup_error=execution_error if execution_error else None,
                                         auxiliary_evidence_ids=auxiliary)
                history.record(context, evaluation)
                checkpoint["active_case"] = None
                checkpoint["active_attempt_id"] = None
                _synchronize_completed_cases(history, checkpoint)
                _write_checkpoint(scope, checkpoint)
                outcomes.append({
                    "case": case, "attempt_id": attempt_id,
                    "workflow": workflow_result.to_dict() if workflow_result else None,
                    "execution_state": evaluation.execution_state, "verdict": evaluation.verdict,
                    "reason": evaluation.reason, "log_evidence_id": log_record.evidence_id if log_record else None,
                    "trace_evidence_id": trace.evidence_id, "identity_evidence_id": identity_record.evidence_id,
                    "screenshot_evidence_id": screenshot_id, "screenshot_error": screenshot_error,
                    "installed_identity_before": before, "installed_identity_after": after,
                    "cleanup_or_execution_error": execution_error,
                })
                if cancel_requested:
                    run_status = "CANCELLED"
                    break
    except KeyboardInterrupt:
        if resume_run_id and not lease_acquired:
            raise
        run_status = "CANCELLED"
        run_error = "Operator cancelled before provider attempt result commit"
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
                    run_error = "Provider run ended with unexecuted selected cases"
            checkpoint["status"] = run_status
            checkpoint["last_error"] = run_error
            _write_checkpoint(scope, checkpoint)
    report = report_run(scope, run_id)
    return {
        "run_id": run_id, "status": run_status,
        "checkpoint": str(_checkpoint_path(scope, run_id)),
        "run_error": run_error, "resumed": bool(resume_run_id),
        "source_kind": source_kind, "gate_scope": "SYNTHETIC_PROVIDER_LAB_ONLY",
        "target_artifact": target.to_dict(), "helper_artifact": helper.to_dict(),
        "device": snapshot.to_dict(), "installed_identity": installed,
        "attempts": outcomes, "report": report,
        "masvs_control_verdict": None, "compliance_signoff": "NOT_ASSESSED",
    }


def resume_platform_lab(
    config: PlatformLabConfig, run_id: str, *, allow_physical: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> dict:
    """Continue pending selected cases from a verified provider checkpoint."""
    return run_platform_lab(config, allow_physical=allow_physical,
                            cancelled=cancelled, resume_run_id=run_id)
