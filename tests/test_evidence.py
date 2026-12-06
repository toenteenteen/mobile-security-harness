from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness.evidence import EvidenceContext, EvidenceError, EvidenceStore
from harness.evaluation import evaluate_log_absence


MARKER = "SYNTHETIC_SECRET=LAB_ONLY_42"


def context(**changes):
    base = EvidenceContext(
        run_id="run-1",
        attempt_id="attempt-1",
        test_id="log-leak",
        condition="sensitive_action",
        artifact_sha256=hashlib.sha256(b"lab-apk").hexdigest(),
        package_id="org.example.harnesslab",
        device_serial="emulator-5554",
        workflow="sensitive_action",
        checkpoint="action_done",
        capture_started=True,
        capture_complete=True,
        workflow_complete=True,
        identity_verified=True,
    )
    return replace(base, **changes)


class EvidenceEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = EvidenceStore(Path(self.temp.name) / "evidence")
        self.expected = context()

    def capture(self, text, ctx=None):
        return self.store.capture_text(ctx or self.expected, text)

    def evaluate(self, evidence, expected=None):
        return evaluate_log_absence(
            self.store, evidence.evidence_id if evidence else None,
            expected or self.expected, MARKER,
        )

    def test_secure_and_insecure_controls(self):
        secure = self.capture("I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n")
        self.assertEqual(self.evaluate(secure).verdict, "PASS")
        insecure = self.capture(
            f"I HarnessLab: attempt_id=attempt-1 {MARKER}\n"
        )
        self.assertEqual(self.evaluate(insecure).verdict, "FAIL")

    def test_prior_attempt_marker_does_not_fail_current_attempt(self):
        evidence = self.capture(
            f"I HarnessLab: attempt_id=old-attempt {MARKER}\n"
            "I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n"
        )
        self.assertEqual(self.evaluate(evidence).verdict, "PASS")

    def test_unscoped_marker_and_wrong_tag_cannot_pass(self):
        unscoped = self.capture(
            f"I HarnessLab: {MARKER}\n"
            "I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n"
        )
        self.assertEqual(self.evaluate(unscoped).verdict, "INCONCLUSIVE")
        wrong_tag = self.capture(
            "I OtherApp: attempt_id=attempt-1 SECURE_ACTION_DONE\n"
        )
        self.assertEqual(self.evaluate(wrong_tag).verdict, "INCONCLUSIVE")

    def test_missing_control_or_collection_health_cannot_pass(self):
        no_control = self.capture("I HarnessLab: attempt_id=attempt-1 opened\n")
        self.assertEqual(self.evaluate(no_control).verdict, "INCONCLUSIVE")
        incomplete = self.capture(
            "I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n",
            context(capture_complete=False),
        )
        self.assertEqual(self.evaluate(incomplete).execution_state, "BLOCKED")
        no_identity = self.capture(
            f"I HarnessLab: attempt_id=attempt-1 {MARKER}\n",
            context(identity_verified=False),
        )
        self.assertEqual(self.evaluate(no_identity).verdict, "INCONCLUSIVE")

    def test_unrelated_readme_and_wrong_identity_cannot_pass(self):
        readme = Path(self.temp.name) / "README.md"
        readme.write_text("Reviewer: Alice; SHA-256: valid", encoding="utf-8")
        direct = evaluate_log_absence(self.store, str(readme), self.expected, MARKER)
        self.assertEqual(direct.verdict, "INCONCLUSIVE")
        self.assertEqual(self.evaluate(None).execution_state, "BLOCKED")
        captured = self.capture("I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n")
        for changed in (
            context(artifact_sha256=hashlib.sha256(b"other").hexdigest()),
            context(package_id="other.package"),
            context(device_serial="other-device"),
            context(run_id="other-run"),
            context(attempt_id="other-attempt"),
            context(control_event="OPENED"),
            context(log_tag="OtherTag"),
        ):
            with self.subTest(changed=changed):
                self.assertEqual(self.evaluate(captured, changed).verdict, "INCONCLUSIVE")

    def test_changed_and_stale_content_cannot_pass(self):
        captured = self.capture("I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n")
        content = self.store.root / captured.relative_path
        content.write_text("changed", encoding="utf-8")
        self.assertEqual(self.evaluate(captured).verdict, "INCONCLUSIVE")
        fresh = self.capture("I HarnessLab: attempt_id=attempt-1 SECURE_ACTION_DONE\n")
        original = self.store.load(fresh.derivative_of)
        metadata = self.store.root / "metadata" / f"{original.evidence_id}.json"
        raw = json.loads(metadata.read_text(encoding="utf-8"))
        raw["captured_at"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        metadata.write_text(json.dumps(raw), encoding="utf-8")
        self.assertEqual(self.evaluate(fresh).verdict, "INCONCLUSIVE")

    def test_capture_binary_is_restricted_and_path_is_confined(self):
        png = self.store.capture_binary(self.expected, b"\x89PNG\r\n\x1a\nsynthetic")
        self.assertTrue(png.restricted)
        self.assertEqual(png.redaction_state, "UNREDACTED_RESTRICTED")
        self.assertEqual(self.store.read_bytes(png), b"\x89PNG\r\n\x1a\nsynthetic")
        with self.assertRaises(EvidenceError):
            self.store.capture_binary(self.expected, b"not a png")
        with self.assertRaises(EvidenceError):
            self.store.read_text(png)
        with self.assertRaises(EvidenceError):
            self.store.read_text(replace(png, relative_path="../README.md"))

    def test_redaction_is_best_effort_and_original_remains_restricted(self):
        evidence = self.store.capture_text(
            self.expected,
            "Authorization: Bearer abc123\npassword=demo\nknown-secret\n",
            secrets=("known-secret",),
        )
        sanitized = self.store.read_text(evidence)
        self.assertNotIn("abc123", sanitized)
        self.assertNotIn("demo", sanitized)
        self.assertNotIn("known-secret", sanitized)
        original = self.store.load(evidence.derivative_of)
        self.assertIn("abc123", self.store.read_text(original))


if __name__ == "__main__":
    unittest.main()
