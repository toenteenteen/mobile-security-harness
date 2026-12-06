"""Conservative, versioned applicability links over a synthetic lab only."""

import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from harness.applicability import (
    ApplicabilityError, load_applicability_plan, plan_lab_applicability,
    summarize_applicability,
)
from harness.catalog import sync_catalog


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "configs" / "lab-applicability.example.json"
CATALOG = ROOT / "configs" / "catalog.json"


class ApplicabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = sync_catalog(CATALOG)

    def _mutated_plan(self, mutate=None, *, tamper_source=False):
        temporary = TemporaryDirectory()
        root = Path(temporary.name)
        (root / "configs").mkdir()
        data = json.loads(PLAN.read_text(encoding="utf-8"))
        for item in data["evidence"]:
            if item["kind"] == "SOURCE_CONTEXT":
                target = root / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                copyfile(ROOT / item["path"], target)
        if tamper_source:
            source = root / data["evidence"][0]["path"]
            source.write_bytes(source.read_bytes() + b" changed")
        if mutate:
            mutate(data)
        path = root / "configs" / "lab-applicability.example.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return temporary, path

    def test_example_lists_every_obligation_without_assessment_or_applicability_claim(self):
        with patch("harness.artifact.inspect_apk", side_effect=AssertionError("APK must not be opened")):
            result = plan_lab_applicability(PLAN, CATALOG)
        self.assertEqual(result["counts"], {
            "imported_entries": 406, "obligations": 394, "reference_entries": 12,
            "explicit_unverified_obligations": 2, "unmapped_obligations": 392,
            "unknown_applicability": 394, "not_assessed": 394,
            "assessed": 0, "compliant": 0,
            "source_context_refs_verified": 2, "runtime_evidence_attached": 0,
            "catalog_unparsed": 0,
        })
        self.assertTrue(all(x["applicability"] == "UNKNOWN" and
                            x["assessment_state"] == "NOT_ASSESSED" and
                            x["control_verdict"] is None for x in result["obligations"]))
        linked = {x["identifier"] for x in result["obligations"]
                  if x["mapping_status"] == "EXPLICIT_UNVERIFIED"}
        self.assertEqual(linked, {"MASWE-0005", "MASVS-STORAGE-2"})
        self.assertEqual(sum(x["kind"].startswith("mastg_") and
                             x["mapping_status"] == "UNMAPPED"
                             for x in result["obligations"]), 292)
        self.assertEqual(result["plan"]["review_verification"], "NOT_AVAILABLE")

    def test_explicit_question_test_evidence_graph_is_present(self):
        plan = load_applicability_plan(PLAN, self.catalog)
        summary = summarize_applicability(plan, self.catalog)
        self.assertEqual(plan.version, 1)
        self.assertEqual(len(plan.plan_sha256), 64)
        self.assertEqual(summary["questions"][0]["local_test_ids"], ["ORG-LAB-LOG-001"])
        self.assertEqual({x["kind"] for x in summary["evidence_requirements"]},
                         {"SOURCE_CONTEXT", "RUNTIME_EVIDENCE_REQUIRED"})
        self.assertEqual(len(summary["local_tests"][0]["cases"]), 3)
        self.assertEqual({x["relationship"] for x in summary["mappings"]},
                         {"PARTIAL_TOPIC_OVERLAP"})

    def test_stale_catalog_pin_and_source_context_fail_closed(self):
        def stale(data):
            data["catalog_sources"][1]["snapshot_sha256"] = "0" * 64
        temp, path = self._mutated_plan(stale)
        with temp, self.assertRaisesRegex(ApplicabilityError, "source pin"):
            load_applicability_plan(path, self.catalog)
        temp, path = self._mutated_plan(tamper_source=True)
        with temp, self.assertRaisesRegex(ApplicabilityError, "source context SHA-256"):
            load_applicability_plan(path, self.catalog)

    def test_unregistered_test_and_wrong_obligation_version_fail_closed(self):
        def wrong_test(data):
            data["local_tests"][0]["test_id"] = "ORG-UNKNOWN-TEST"
        temp, path = self._mutated_plan(wrong_test)
        with temp, self.assertRaisesRegex(ApplicabilityError, "not a registered lab test"):
            load_applicability_plan(path, self.catalog)
        def wrong_version(data):
            data["mappings"][0]["catalog_version"] = "v0.0.0"
        temp, path = self._mutated_plan(wrong_version)
        with temp, self.assertRaisesRegex(ApplicabilityError, "catalog version"):
            load_applicability_plan(path, self.catalog)

    def test_review_label_cannot_turn_proposal_into_assessment(self):
        def declared_accepted(data):
            data["mappings"][0]["review_state"] = "ACCEPTED"
        temp, path = self._mutated_plan(declared_accepted)
        with temp:
            summary = summarize_applicability(
                load_applicability_plan(path, self.catalog), self.catalog,
            )
        self.assertEqual(summary["counts"]["unknown_applicability"], 394)
        self.assertEqual(summary["counts"]["assessed"], 0)
        self.assertEqual(summary["counts"]["compliant"], 0)
        def fake_na(data):
            data["mappings"][0]["applicability"] = "NOT_APPLICABLE"
        temp, path = self._mutated_plan(fake_na)
        with temp, self.assertRaisesRegex(ApplicabilityError, "unknown"):
            load_applicability_plan(path, self.catalog)

    def test_unknown_reference_or_equivalence_claim_is_rejected(self):
        def unknown_obligation(data):
            data["mappings"][0]["obligation_id"] = "MASWE-9999"
        temp, path = self._mutated_plan(unknown_obligation)
        with temp, self.assertRaisesRegex(ApplicabilityError, "imported obligation"):
            load_applicability_plan(path, self.catalog)
        def false_equivalence(data):
            data["mappings"][0]["relationship"] = "EXACT_TEST_MATCH"
        temp, path = self._mutated_plan(false_equivalence)
        with temp, self.assertRaisesRegex(ApplicabilityError, "cannot claim test equivalence"):
            load_applicability_plan(path, self.catalog)


if __name__ == "__main__":
    unittest.main()
