from dataclasses import replace
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from harness.coverage import AssessmentPlan, AssessmentUnit, summarize_coverage
from harness.evidence import EvidenceContext, EvidenceStore
from harness.evaluation import AttemptStore, Evaluation, evaluate_log_absence
from harness.reports import build_report, gate_status, write_html, write_junit


ARTIFACT = hashlib.sha256(b"lab-apk").hexdigest()
MARKER = "SYNTHETIC_SECRET=LAB_ONLY_42"


def context(attempt_id="attempt-1", device_serial="emulator-5554"):
    return EvidenceContext(
        run_id="run-1", attempt_id=attempt_id, test_id="log-leak",
        condition="sensitive_action", artifact_sha256=ARTIFACT,
        package_id="org.example.harnesslab", device_serial=device_serial,
        workflow="sensitive_action", checkpoint="action_done",
        capture_started=True, capture_complete=True,
        workflow_complete=True, identity_verified=True,
    )


def unit(**changes):
    values = dict(
        unit_id="workflow-log-leak", test_id="log-leak",
        condition="sensitive_action", artifact_sha256=ARTIFACT,
        package_id="org.example.harnesslab", source_kind="FIXTURE",
        dimension="WORKFLOW", requirement_ids=("ORG-LOG-1",),
        device_serial="emulator-5554", workflow="sensitive_action",
        checkpoint="action_done",
    )
    values.update(changes)
    return AssessmentUnit(**values)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = EvidenceStore(self.root / "evidence")
        self.attempts = AttemptStore(self.root / "attempts.sqlite")

    def recorded(self, ctx, log, *, supersedes=None):
        evidence = self.evidence.capture_text(ctx, log)
        result = evaluate_log_absence(self.evidence, evidence.evidence_id, ctx, MARKER)
        return self.attempts.record(ctx, result, supersedes_attempt_id=supersedes)

    def test_history_and_duplicate_import_do_not_close_failure(self):
        first = context("attempt-1")
        failed = self.recorded(
            first, f"I HarnessLab: attempt_id=attempt-1 {MARKER}\n"
        )
        self.assertEqual(self.attempts.record(first, failed.evaluation), failed)
        second = context("attempt-2")
        self.recorded(
            second, "I HarnessLab: attempt_id=attempt-2 SECURE_ACTION_DONE\n",
            supersedes="attempt-1",
        )
        plan = AssessmentPlan.freeze("lab-plan", 1, "local-fixture", (unit(),))
        report = build_report(plan, self.attempts.list_attempts(), evidence_store=self.evidence)
        self.assertEqual(len(report["attempt_history"]), 2)
        self.assertEqual(report["coverage"]["counts"]["required_execution_units"], 1)
        self.assertEqual(report["coverage"]["counts"]["failing_outcomes"], 1)
        self.assertEqual(report["coverage"]["counts"]["passing_outcomes"], 0)
        self.assertEqual(report["findings"][0]["status"], "OPEN_REVIEW")
        self.assertFalse(gate_status(report)["ready"])
        with self.assertRaises(ValueError):
            self.attempts.record(first, replace(failed.evaluation, reason="different"))

    def test_artifact_unit_is_not_multiplied_by_devices_or_retries(self):
        artifact_unit = unit(
            unit_id="artifact-once", dimension="ARTIFACT",
            device_serial=None, workflow=None, checkpoint=None,
        )
        first = self.recorded(
            context("attempt-1", "emulator-5554"),
            "I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n",
        )
        second = self.recorded(
            context("attempt-2", "emulator-5556"),
            "I HarnessLab: attempt_id=attempt-2 SECURE_ACTION_DONE\n",
        )
        plan = AssessmentPlan.freeze("lab-plan", 1, "local-fixture", (artifact_unit,))
        result = summarize_coverage(plan, (first, second))
        self.assertEqual(result["counts"]["required_execution_units"], 1)
        self.assertEqual(result["counts"]["verified_outcomes"], 1)
        self.assertEqual(result["units"][0]["attempt_count"], 2)
        with self.assertRaises(ValueError):
            AssessmentPlan.freeze("duplicate", 1, "local-fixture", (
                artifact_unit, replace(artifact_unit, unit_id="artifact-again")
            ))

    def test_blocked_and_unimplemented_work_are_visible_in_junit(self):
        blocked = self.recorded(context(), "I HarnessLab: attempt_id=attempt-1 opened\n")
        plan = AssessmentPlan.freeze("lab-plan", 1, "local-fixture", (
            unit(),
            unit(
                unit_id="other-workflow", test_id="other-test",
                requirement_ids=("ORG-OTHER",),
            ),
        ))
        report = build_report(plan, (blocked,), evidence_store=self.evidence)
        self.assertEqual(report["coverage"]["counts"]["blocked_units"], 1)
        self.assertEqual(report["coverage"]["counts"]["not_run_units"], 1)
        path = write_junit(report, self.root / "report.xml")
        suite = ET.parse(path).getroot()
        self.assertEqual(suite.attrib["failures"], "0")
        self.assertGreaterEqual(int(suite.attrib["errors"]), 2)
        self.assertFalse(gate_status(report)["ready"])

    def test_completed_inconclusive_cannot_pass_gate(self):
        ctx = context()
        incomplete = Evaluation(
            run_id=ctx.run_id, attempt_id=ctx.attempt_id, test_id=ctx.test_id,
            execution_state="COMPLETED", verdict="INCONCLUSIVE",
            reason="contradictory observations", evidence_ids=(),
            evaluated_at=datetime.now(timezone.utc).isoformat(),
            source_kind=ctx.source_kind,
        )
        attempt = self.attempts.record(ctx, incomplete)
        plan = AssessmentPlan.freeze("lab-plan", 1, "local-fixture", (unit(),))
        report = build_report(plan, (attempt,), evidence_store=self.evidence)
        self.assertEqual(report["coverage"]["counts"]["inconclusive_units"], 1)
        self.assertFalse(gate_status(report)["ready"])

    def test_html_escapes_imported_identifiers_and_na_needs_review(self):
        malicious = unit(unit_id="<img src=x onerror=alert(1)>")
        plan = AssessmentPlan.freeze("<bad>", 1, "local-fixture", (malicious,))
        report = build_report(plan, (), evidence_store=self.evidence)
        html = write_html(report, self.root / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;img src=x", html)
        with self.assertRaises(ValueError):
            unit(applicability="NOT_APPLICABLE", applicability_rationale="not used")
        with self.assertRaises(ValueError):
            unit(applicability="NOT_APPLICABLE", applicability_rationale="not used", review_id="Alice")


if __name__ == "__main__":
    unittest.main()
