"""A stored verdict cannot outlive the managed evidence that justified it."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.evidence import EvidenceContext, EvidenceStore
from harness.evaluation import AttemptStore, evaluate_log_absence
from harness.reports import build_report, gate_status, write_junit


MARKER = "SYNTHETIC_SECRET=LAB_ONLY_42"


class ReportIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.evidence = EvidenceStore(root / "evidence")
        self.history = AttemptStore(root / "attempts.sqlite")
        self.root = root

    def _record(self, *, leaking: bool) -> tuple[AssessmentPlan, str]:
        attempt_id = str(uuid4())
        context = EvidenceContext(
            run_id=str(uuid4()), attempt_id=attempt_id,
            test_id="ORG-LAB-LOG-001", condition="insecure" if leaking else "secure",
            artifact_sha256="a" * 64, package_id="com.example.harnesslab",
            device_serial="fixture-device", workflow="insecure_log_case" if leaking else "secure_log_control",
            checkpoint="after_action", source_kind="FIXTURE",
            capture_started=True, capture_complete=True,
            workflow_complete=True, identity_verified=True,
        )
        event = MARKER if leaking else "SECURE_ACTION_DONE"
        record = self.evidence.capture_text(context, f"I HarnessLab: attempt_id={attempt_id} {event}\n")
        evaluation = evaluate_log_absence(self.evidence, record.evidence_id, context, MARKER)
        self.history.record(context, evaluation)
        unit = AssessmentUnit(
            unit_id="lab-log", test_id=context.test_id, condition=context.condition,
            artifact_sha256=context.artifact_sha256, package_id=context.package_id,
            source_kind=context.source_kind, dimension="WORKFLOW", requirement_ids=(context.test_id,),
            device_serial=context.device_serial, workflow=context.workflow, checkpoint=context.checkpoint,
        )
        return AssessmentPlan.freeze("fixture-plan", 1, "local", (unit,)), record.evidence_id

    def test_changed_restricted_original_blocks_previously_stored_pass(self) -> None:
        plan, evidence_id = self._record(leaking=False)
        before = build_report(plan, self.history.list_attempts(), evidence_store=self.evidence)
        self.assertEqual(before["coverage"]["units"][0]["verdict"], "PASS")
        record = self.evidence.load(evidence_id)
        original = self.evidence.load(record.derivative_of)
        (self.evidence.root / original.relative_path).write_text("changed bytes", encoding="utf-8")
        after = build_report(plan, self.history.list_attempts(), evidence_store=self.evidence)
        self.assertEqual(after["attempt_history"][0]["evaluation"]["verdict"], "PASS")
        self.assertEqual(after["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
        self.assertEqual(after["coverage"]["units"][0]["execution_state"], "BLOCKED")
        self.assertEqual(after["coverage"]["counts"]["passing_outcomes"], 0)
        self.assertEqual(after["invalid_evidence_attempts"], 1)
        self.assertFalse(gate_status(after)["ready"])
        junit = write_junit(after, self.root / "report.xml").read_text(encoding="utf-8")
        self.assertIn("<error", junit)

    def test_changed_failure_evidence_remains_historical_but_unverified(self) -> None:
        plan, evidence_id = self._record(leaking=True)
        record = self.evidence.load(evidence_id)
        original = self.evidence.load(record.derivative_of)
        (self.evidence.root / original.relative_path).write_text("changed bytes", encoding="utf-8")
        report = build_report(plan, self.history.list_attempts(), evidence_store=self.evidence)
        self.assertEqual(report["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["coverage"]["counts"]["failing_outcomes"], 0)
        self.assertEqual(report["coverage"]["counts"]["unresolved_historical_failures"], 1)
        self.assertEqual(report["findings"][0]["status"], "EVIDENCE_UNVERIFIED")
        self.assertEqual(report["attempt_history"][0]["evaluation"]["verdict"], "FAIL")

    def test_report_requires_managed_store(self) -> None:
        plan, _ = self._record(leaking=False)
        with self.assertRaises(TypeError):
            build_report(plan, self.history.list_attempts())


if __name__ == "__main__":
    unittest.main()
