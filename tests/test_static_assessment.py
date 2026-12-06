"""Managed static APK assertion and report-time revalidation contracts."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from harness.config import ScopeConfig
from harness.evaluation import AttemptStore, evaluate_manifest_flag
from harness.evidence import EvidenceStore
from harness.runner import report_run
from harness.static_assessment import StaticAssessmentError, run_static_assessment
from harness.static_checks import AAPT2_VERSION, evaluate_manifest_attributes, parse_application_attributes


def manifest_xml(*, backup: str = "false", cleartext: str | None = "false") -> str:
    lines = [
        "  E: manifest",
        "    E: application",
        "      A: android:debuggable=false",
        f"      A: android:allowBackup={backup}",
    ]
    if cleartext is not None:
        lines.append(f"      A: android:usesCleartextTraffic={cleartext}")
    return "\n".join(lines) + "\n"


class StaticAssessmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        apk = self.root / "synthetic.apk"
        apk.write_bytes(b"synthetic signed APK placeholder for integration mock")
        self.artifact_sha256 = hashlib.sha256(apk.read_bytes()).hexdigest()
        self.config = ScopeConfig(
            scope_id="static-scope", authorization="approved local synthetic test scope",
            artifact_path=apk, package_id="com.example.staticfixture", build_variant="FULL",
            device_serial="unused-static-serial", allowed_packages=("com.example.staticfixture",),
            allowed_hosts=(), workflow_path=self.root / "unused-workflow.json",
            evidence_root=self.root / "data" / "evidence", config_path=self.root / "scope.json",
        )
        self.policy_path = self.root / "policy.json"
        self.expectations = {"debuggable": False, "allowBackup": False, "usesCleartextTraffic": False}
        self.write_policy(self.expectations)

    def write_policy(self, expectations: dict) -> None:
        self.policy_path.write_text(json.dumps({
            "scope_id": self.config.scope_id, "artifact_sha256": self.artifact_sha256,
            "expectations": expectations,
        }), encoding="utf-8")

    def observation(self, xml: str, expectations: dict | None = None) -> dict:
        return {
            "source_kind": "STATIC_ARTIFACT", "dimension": "ARTIFACT",
            "artifact_sha256": self.artifact_sha256, "package_id": self.config.package_id,
            "signature_verified": True, "signer_sha256": "a" * 64,
            "target_sdk": "35",
            "collector": {"name": "aapt2 dump xmltree", "version": AAPT2_VERSION,
                          "build_tools": "36.0.0", "binary_sha256": "b" * 64},
            "manifest_dump_sha256": hashlib.sha256(xml.encode("utf-8")).hexdigest(),
            "manifest_dump": xml,
            "checks": evaluate_manifest_attributes(
                parse_application_attributes(xml), self.expectations if expectations is None else expectations,
                target_sdk="35",
            ),
        }

    def run_mocked(self, xml: str, expectations: dict | None = None) -> dict:
        with patch("harness.static_assessment.inspect_manifest_flags",
                   return_value=self.observation(xml, expectations)) as collector:
            result = run_static_assessment(self.config, self.policy_path)
        self.assertTrue(collector.call_args.kwargs["include_manifest_dump"])
        return result

    def test_three_secure_flags_pass_narrow_artifact_gate_and_retry_counts_once(self):
        xml = manifest_xml()
        result = self.run_mocked(xml)
        self.assertEqual([item["verdict"] for item in result["attempts"]], ["PASS"] * 3)
        self.assertEqual(result["report"]["gate"]["scope"], "THREE_COMPILED_MANIFEST_FLAGS_ONLY")
        self.assertTrue(result["report"]["gate"]["ready"])
        report_path = Path(result["report"]["paths"]["json"])
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["coverage"]["counts"]["required_execution_units"], 3)
        self.assertEqual(report["coverage"]["counts"]["passing_outcomes"], 3)
        self.assertTrue(all(unit["dimension"] == "ARTIFACT" for unit in report["coverage"]["units"]))
        self.assertEqual([item["status"] for item in report["evidence_revalidation"]], ["VERIFIED"] * 3)
        self.assertIsNone(report["masvs_control_verdict"])
        self.assertEqual(report["compliance_signoff"], "NOT_ASSESSED")

        history = AttemptStore(self.root / "data" / "attempts.sqlite")
        previous = history.list_attempts(run_id=result["run_id"])[0]
        retry_context = replace(previous.context, attempt_id=str(uuid4()))
        store = EvidenceStore(self.config.evidence_root)
        manifest_id = store.capture_text(retry_context, xml).evidence_id
        policy_id = store.capture_text(
            replace(retry_context, collection_scope="static_policy"),
            self.policy_path.read_text(encoding="utf-8"),
        ).evidence_id
        history.record(retry_context, evaluate_manifest_flag(store, manifest_id, policy_id, retry_context))
        repeated = report_run(self.config, result["run_id"])
        self.assertEqual(repeated["coverage"]["required_execution_units"], 3)
        self.assertEqual(repeated["coverage"]["passing_outcomes"], 3)

    def test_insecure_explicit_flag_fails_and_stays_open(self):
        result = self.run_mocked(manifest_xml(backup="true"))
        self.assertEqual([item["verdict"] for item in result["attempts"]], ["PASS", "FAIL", "PASS"])
        self.assertEqual(result["report"]["coverage"]["failing_outcomes"], 1)
        self.assertFalse(result["report"]["gate"]["ready"])
        report = json.loads(Path(result["report"]["paths"]["json"]).read_text(encoding="utf-8"))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["status"], "OPEN_REVIEW")

    def test_missing_policy_expectation_is_inconclusive(self):
        expectations = {"debuggable": False, "allowBackup": False}
        self.write_policy(expectations)
        xml = manifest_xml()
        result = self.run_mocked(xml, expectations)
        self.assertEqual([item["verdict"] for item in result["attempts"]],
                         ["PASS", "PASS", "INCONCLUSIVE"])
        self.assertFalse(result["report"]["gate"]["ready"])
        self.assertEqual(result["report"]["coverage"]["inconclusive_units"], 1)

    def test_missing_manifest_attribute_is_inconclusive(self):
        result = self.run_mocked(manifest_xml(cleartext=None))
        self.assertEqual([item["verdict"] for item in result["attempts"]],
                         ["PASS", "PASS", "INCONCLUSIVE"])
        self.assertFalse(result["report"]["gate"]["ready"])
        self.assertEqual(result["report"]["coverage"]["inconclusive_units"], 1)

    def test_changed_restricted_manifest_revokes_stored_pass(self):
        result = self.run_mocked(manifest_xml())
        store = EvidenceStore(self.config.evidence_root)
        derivative = store.load(result["attempts"][0]["manifest_evidence_id"])
        original = store.load(derivative.derivative_of)
        (store.root / original.relative_path).write_text("changed dump", encoding="utf-8")
        updated = report_run(self.config, result["run_id"])
        self.assertFalse(updated["gate"]["ready"])
        self.assertEqual(updated["coverage"]["passing_outcomes"], 2)
        report = json.loads(Path(updated["paths"]["json"]).read_text(encoding="utf-8"))
        self.assertEqual(report["invalid_evidence_attempts"], 1)
        self.assertEqual(report["evidence_revalidation"][0]["status"], "INVALID_OR_UNSUPPORTED")

    def test_wrong_policy_artifact_is_rejected_before_attempts(self):
        self.policy_path.write_text(json.dumps({
            "scope_id": self.config.scope_id, "artifact_sha256": "0" * 64,
            "expectations": self.expectations,
        }), encoding="utf-8")
        with patch("harness.static_assessment.inspect_manifest_flags",
                   return_value=self.observation(manifest_xml())):
            with self.assertRaisesRegex(StaticAssessmentError, "policy or selected APK bytes"):
                run_static_assessment(self.config, self.policy_path)
        self.assertFalse((self.root / "data" / "attempts.sqlite").exists())


if __name__ == "__main__":
    unittest.main()
