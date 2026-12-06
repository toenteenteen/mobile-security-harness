"""Ordinary-UID provider lab must not turn shell or wrong-identity probes into PASS."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from harness.artifact import ArtifactIdentity
from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.evidence import EvidenceContext, EvidenceStore
from harness.evaluation import AttemptStore, evaluate_log_absence
from harness.platform_lab import (
    HELPER_PACKAGE, MARKER, PlatformLabError, TARGET_PACKAGE,
    _identity, parse_package_uid,
)
from harness.reports import build_report, gate_status


def artifact(package: str, signer: str) -> ArtifactIdentity:
    return ArtifactIdentity(
        path=f"{package}.apk", sha256=hashlib.sha256(package.encode()).hexdigest(),
        package_id=package, version_code="1", version_name="1", min_sdk="26",
        target_sdk="35", signer_sha256=signer, signature_verified=True,
        aapt2_version="fixture", apksigner_version="fixture",
    )


def identity_payload(target: ArtifactIdentity, helper: ArtifactIdentity) -> dict:
    installed_target = {"verified": True, "expected_sha256": target.sha256, "observed_sha256": target.sha256}
    installed_helper = {"verified": True, "expected_sha256": helper.sha256, "observed_sha256": helper.sha256}
    phase = {
        "verified": True, "target_installed": installed_target,
        "helper_installed": installed_helper, "target_uid": 10141,
        "helper_uid": 10142, "distinct_uid": True,
        "distinct_signer": True,
    }
    return {
        "target_apk_sha256": target.sha256, "helper_apk_sha256": helper.sha256,
        "target_signer_sha256": target.signer_sha256,
        "helper_signer_sha256": helper.signer_sha256,
        "before": phase, "after": phase.copy(),
    }


def record_provider_case(
    evidence: EvidenceStore, history: AttemptStore, case: str,
    *, payload: dict | None = None, wrong_identity_context: bool = False,
    include_screenshot: bool = False, context_overrides: dict | None = None,
) -> tuple[AssessmentUnit, object, object, object | None]:
    target = artifact(TARGET_PACKAGE, "a" * 64)
    helper = artifact(HELPER_PACKAGE, "b" * 64)
    workflow = "secure_provider_control" if case == "secure" else "insecure_provider_case"
    context = EvidenceContext(
        run_id="provider-fixture", attempt_id=f"provider-{case}",
        test_id="ORG-LAB-IPC-001", condition=case,
        artifact_sha256=target.sha256, package_id=TARGET_PACKAGE,
        device_serial="emulator-fixture", workflow=workflow,
        checkpoint="after_action", source_kind="FIXTURE",
        collector="adb.logcat.helper", collector_version="fixture",
        collection_scope="logcat", control_event="PROBE_DENIED",
        log_tag="HarnessProbe", capture_started=True,
        capture_complete=True, workflow_complete=True,
        identity_verified=True,
    )
    if context_overrides:
        context = replace(context, **context_overrides)
    workflow = context.workflow
    event = context.control_event if case == "secure" else MARKER
    log = evidence.capture_text(context, f"I {context.log_tag}: attempt_id={context.attempt_id} {event}\n")
    evaluation = evaluate_log_absence(evidence, log.evidence_id, context, MARKER)
    trace_context = replace(context, collector="harness.ui.replay", collector_version="0.1.0", collection_scope="ui_trace")
    trace = evidence.capture_text(trace_context, json.dumps({"name": workflow, "completed": True, "error": None}))
    identity_context = replace(context, collector="harness.identity", collector_version="1", collection_scope="installed_identity")
    if wrong_identity_context:
        identity_context = replace(identity_context, device_serial="wrong-device")
    identity = evidence.capture_text(identity_context, json.dumps(payload if payload is not None else identity_payload(target, helper)))
    screenshot = None
    if include_screenshot:
        screenshot_context = replace(context, collector="adb.screencap", collector_version=context.collector_version, collection_scope="screenshot")
        screenshot = evidence.capture_binary(screenshot_context, b"\x89PNG\r\n\x1a\nfixture")
    auxiliary = (trace.evidence_id, identity.evidence_id) + ((screenshot.evidence_id,) if screenshot else ())
    history.record(context, replace(evaluation, auxiliary_evidence_ids=auxiliary))
    unit = AssessmentUnit(
        unit_id=f"provider-{case}", test_id=context.test_id,
        condition=case, artifact_sha256=target.sha256,
        package_id=context.package_id, source_kind=context.source_kind,
        dimension="WORKFLOW", requirement_ids=(context.test_id,),
        device_serial=context.device_serial, workflow=workflow,
        checkpoint="after_action",
    )
    return unit, trace, identity, screenshot


class FakeDevice:
    adb = "fixture-adb"
    serial = "emulator-fixture"

    def __init__(self, target_uid: int, helper_uid: int):
        self.uids = {TARGET_PACKAGE: target_uid, HELPER_PACKAGE: helper_uid}

    def command(self, *args: str, **kwargs: object) -> bytes:
        package = args[-1]
        return f"package:{package} uid:{self.uids[package]}\n".encode()


class PlatformLabTests(unittest.TestCase):
    def test_exact_package_and_ordinary_uid_required(self):
        self.assertEqual(parse_package_uid("package:com.example.harnessprobe uid:10142\n", HELPER_PACKAGE), 10142)
        for text in (
            "package:com.example.harnessprobe.evil uid:10142\n",
            "package:com.example.harnessprobe uid:2000\n",
            "package:com.example.harnessprobe uid:10142\npackage:com.example.harnessprobe uid:10143\n",
        ):
            with self.subTest(text=text), self.assertRaises(PlatformLabError):
                parse_package_uid(text, HELPER_PACKAGE)

    def test_installed_bytes_distinct_uid_and_signer_are_all_required(self):
        target = artifact(TARGET_PACKAGE, "a" * 64)
        helper = artifact(HELPER_PACKAGE, "b" * 64)
        with patch("harness.platform_lab.verify_installed_apk", return_value={"verified": True}):
            self.assertTrue(_identity(FakeDevice(10141, 10142), target, helper)["verified"])
            self.assertFalse(_identity(FakeDevice(10141, 10141), target, helper)["verified"])
            self.assertFalse(_identity(FakeDevice(10141, 10142), target, artifact(HELPER_PACKAGE, "a" * 64))["verified"])
        with patch("harness.platform_lab.verify_installed_apk", side_effect=[{"verified": True}, {"verified": False}]):
            self.assertFalse(_identity(FakeDevice(10141, 10142), target, helper)["verified"])

    def test_report_revalidates_secure_and_insecure_helper_log(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            evidence = EvidenceStore(root / "evidence")
            history = AttemptStore(root / "attempts.sqlite")
            units = []
            for case in ("secure", "insecure"):
                unit, _, _, _ = record_provider_case(evidence, history, case)
                units.append(unit)
            plan = AssessmentPlan.freeze("provider-fixture", 1, "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", units)
            report = build_report(plan, history.list_attempts(), evidence_store=evidence)
            self.assertEqual([row["verdict"] for row in report["coverage"]["units"]], ["PASS", "FAIL"])
            self.assertEqual([row["status"] for row in report["evidence_revalidation"]], ["VERIFIED", "VERIFIED"])
            self.assertFalse(gate_status(report)["ready"])

    def test_provider_identity_missing_tampered_or_false_revokes_pass_and_fail(self):
        target = artifact(TARGET_PACKAGE, "a" * 64)
        helper = artifact(HELPER_PACKAGE, "b" * 64)
        for case, defect in (
            ("secure", "missing"), ("secure", "tampered"),
            ("secure", "wrong_context"), ("secure", "same_uid"),
            ("secure", "wrong_installed_hash"), ("secure", "same_signer"),
            ("insecure", "unverified_after"),
        ):
            with self.subTest(case=case, defect=defect), TemporaryDirectory() as temporary:
                evidence = EvidenceStore(Path(temporary) / "evidence")
                history = AttemptStore(Path(temporary) / "attempts.sqlite")
                payload = identity_payload(target, helper)
                if defect == "same_uid":
                    payload["after"]["helper_uid"] = payload["after"]["target_uid"]
                elif defect == "wrong_installed_hash":
                    payload["before"]["helper_installed"] = {**payload["before"]["helper_installed"], "observed_sha256": "0" * 64}
                elif defect == "same_signer":
                    payload["helper_signer_sha256"] = payload["target_signer_sha256"]
                elif defect == "unverified_after":
                    payload["after"]["verified"] = False
                unit, _, identity, _ = record_provider_case(
                    evidence, history, case, payload=payload,
                    wrong_identity_context=defect == "wrong_context",
                )
                if defect == "missing":
                    attempt = history.list_attempts()[0]
                    history = [replace(attempt, evaluation=replace(
                        attempt.evaluation, auxiliary_evidence_ids=attempt.evaluation.auxiliary_evidence_ids[:1]
                    ))]
                elif defect == "tampered":
                    original = evidence.load(identity.derivative_of)
                    (evidence.root / original.relative_path).write_text("changed", encoding="utf-8")
                attempts = history if isinstance(history, list) else history.list_attempts()
                plan = AssessmentPlan.freeze("provider-fixture", 1, "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", (unit,))
                report = build_report(plan, attempts, evidence_store=evidence)
                self.assertEqual(report["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
                self.assertEqual(report["evidence_revalidation"][0]["status"], "INVALID_OR_UNSUPPORTED")
                self.assertFalse(gate_status(report)["ready"])
                self.assertEqual(report["attempt_history"][0]["evaluation"]["verdict"], "PASS" if case == "secure" else "FAIL")

    def test_changed_provider_trace_or_screenshot_revokes_pass(self):
        for corrupted in ("trace", "screenshot"):
            with self.subTest(corrupted=corrupted), TemporaryDirectory() as temporary:
                evidence = EvidenceStore(Path(temporary) / "evidence")
                history = AttemptStore(Path(temporary) / "attempts.sqlite")
                unit, trace, _, screenshot = record_provider_case(
                    evidence, history, "secure", include_screenshot=True,
                )
                target = evidence.load(trace.derivative_of) if corrupted == "trace" else screenshot
                (evidence.root / target.relative_path).write_bytes(b"changed")
                plan = AssessmentPlan.freeze("provider-fixture", 1, "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", (unit,))
                report = build_report(plan, history.list_attempts(), evidence_store=evidence)
                self.assertEqual(report["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
                self.assertFalse(gate_status(report)["ready"])

    def test_self_consistent_non_lab_context_cannot_reuse_registered_test_id(self):
        for changes in (
            {"package_id": "com.example.otherapp"},
            {"workflow": "other_provider_workflow"},
            {"log_tag": "OtherTag"},
            {"control_event": "OTHER_DONE"},
        ):
            with self.subTest(changes=changes), TemporaryDirectory() as temporary:
                evidence = EvidenceStore(Path(temporary) / "evidence")
                history = AttemptStore(Path(temporary) / "attempts.sqlite")
                unit, _, _, _ = record_provider_case(
                    evidence, history, "secure", context_overrides=changes,
                )
                self.assertEqual(history.list_attempts()[0].evaluation.verdict, "PASS")
                plan = AssessmentPlan.freeze("provider-fixture", 1, "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", (unit,))
                report = build_report(plan, history.list_attempts(), evidence_store=evidence)
                self.assertEqual(report["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
                self.assertEqual(report["evidence_revalidation"][0]["status"], "INVALID_OR_UNSUPPORTED")


if __name__ == "__main__":
    unittest.main()
