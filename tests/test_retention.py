"""Explicit evidence expiry must revoke report-time trust without erasing history."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.evidence import EvidenceContext, EvidenceError, EvidenceStore
from harness.evaluation import AttemptStore, evaluate_log_absence
from harness.reports import build_report, gate_status


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = EvidenceStore(root / "evidence")
        self.history = AttemptStore(root / "attempts.sqlite")
        self.context = EvidenceContext(
            run_id="retention-run", attempt_id="retention-attempt",
            test_id="ORG-LAB-LOG-001", condition="secure",
            artifact_sha256=hashlib.sha256(b"lab").hexdigest(),
            package_id="com.example.harnesslab", device_serial="fixture-device",
            workflow="secure_log_control", checkpoint="after_action",
            capture_started=True, capture_complete=True,
            workflow_complete=True, identity_verified=True,
        )

    def test_retirement_keeps_metadata_and_revokes_prior_pass(self):
        evidence = self.store.capture_text(
            self.context,
            "I HarnessLab: attempt_id=retention-attempt SECURE_ACTION_DONE\n",
        )
        original = self.store.load(evidence.derivative_of)
        evaluation = evaluate_log_absence(
            self.store, evidence.evidence_id, self.context,
            "SYNTHETIC_SECRET=LAB_ONLY_42",
        )
        self.assertEqual(evaluation.verdict, "PASS")
        self.history.record(self.context, evaluation)
        plan = AssessmentPlan.freeze(
            "retention-plan", 1, "local", (
                AssessmentUnit(
                    unit_id="secure", test_id=self.context.test_id,
                    condition=self.context.condition,
                    artifact_sha256=self.context.artifact_sha256,
                    package_id=self.context.package_id, source_kind="FIXTURE",
                    dimension="WORKFLOW", requirement_ids=(self.context.test_id,),
                    device_serial=self.context.device_serial,
                    workflow=self.context.workflow, checkpoint=self.context.checkpoint,
                ),
            ),
        )
        before = build_report(plan, self.history.list_attempts(), evidence_store=self.store)
        self.assertEqual(before["coverage"]["units"][0]["verdict"], "PASS")

        future = datetime.now(timezone.utc) + timedelta(days=2)
        preview = self.store.retention_plan(older_than_days=1, now=future)
        self.assertEqual(preview["candidate_count"], 2)
        self.assertTrue((self.store.root / original.relative_path).exists())
        result = self.store.apply_retention(older_than_days=1, now=future)
        self.assertEqual(result["retired_now"], 2)
        self.assertFalse((self.store.root / original.relative_path).exists())
        self.assertFalse((self.store.root / evidence.relative_path).exists())
        self.assertEqual(self.store.load(evidence.evidence_id).context, self.context)
        with self.assertRaisesRegex(EvidenceError, "retired"):
            self.store.read_text(evidence)
        self.assertEqual(self.store.apply_retention(older_than_days=1, now=future)["retired_now"], 0)

        after = build_report(plan, self.history.list_attempts(), evidence_store=self.store)
        self.assertEqual(after["attempt_history"][0]["evaluation"]["verdict"], "PASS")
        self.assertEqual(after["coverage"]["units"][0]["verdict"], "INCONCLUSIVE")
        self.assertFalse(gate_status(after)["ready"])

    def test_retention_rejects_changed_content_and_forged_path(self):
        binary = self.store.capture_binary(self.context, b"\x89PNG\r\n\x1a\nsynthetic")
        path = self.store.root / binary.relative_path
        path.write_bytes(b"\x89PNG\r\n\x1a\nchanged")
        future = datetime.now(timezone.utc) + timedelta(days=2)
        with self.assertRaisesRegex(EvidenceError, "changed"):
            self.store.apply_retention(older_than_days=1, now=future)
        self.assertTrue(path.exists())

        metadata = self.store.root / "metadata" / f"{binary.evidence_id}.json"
        raw = json.loads(metadata.read_text(encoding="utf-8"))
        raw["relative_path"] = "restricted/another-id.png"
        metadata.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "path does not match"):
            self.store.retention_plan(older_than_days=1, now=future)

    def test_retention_requires_positive_days_and_timezone(self):
        with self.assertRaises(EvidenceError):
            self.store.retention_plan(older_than_days=0)
        with self.assertRaises(EvidenceError):
            self.store.retention_plan(older_than_days=1, now=datetime.now())


if __name__ == "__main__":
    unittest.main()
