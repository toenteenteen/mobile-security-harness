"""The Codex dynamic smoke must reject receipts for a different Activity."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "codex_dynamic_smoke", ROOT / "integrations" / "codex" / "dynamic-smoke.py"
)
assert SPEC and SPEC.loader
SMOKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SMOKE)


class DynamicSmokeReceiptTests(unittest.TestCase):
    def test_exact_declared_activity_receipt_is_accepted(self):
        SMOKE._verified_action(self._receipt(), "a" * 64, "emulator-5554")

    def test_completed_receipt_for_different_activity_is_rejected(self):
        receipt = self._receipt()
        receipt["target_display"] = "com.example.harnesslab.OtherActivity"
        receipt["target_sha256"] = hashlib.sha256(
            receipt["target_display"].encode("utf-8")
        ).hexdigest()
        with self.assertRaisesRegex(RuntimeError, "Declared lab activity"):
            SMOKE._verified_action(receipt, "a" * 64, "emulator-5554")

    def test_missing_target_hash_is_rejected(self):
        receipt = self._receipt()
        receipt.pop("target_sha256")
        with self.assertRaisesRegex(RuntimeError, "Declared lab activity"):
            SMOKE._verified_action(receipt, "a" * 64, "emulator-5554")

    @staticmethod
    def _receipt() -> dict:
        return {
            "source_kind": "LIVE_DEVICE_ACTION",
            "kind": "activity",
            "target_display": SMOKE.LAB_ACTIVITY,
            "target_sha256": hashlib.sha256(SMOKE.LAB_ACTIVITY.encode("utf-8")).hexdigest(),
            "execution_state": "COMPLETED",
            "postcondition_kind": "PACKAGE_FOREGROUND_AND_ACTIVITY_RESOLUTION",
            "postcondition_observed": True,
            "foreground_after": "IN_SCOPE",
            "intent_resolution": "MATCHED",
            "package_id": SMOKE.LAB_PACKAGE,
            "device_serial": "emulator-5554",
            "artifact_sha256": "a" * 64,
            "security_verdict": None,
        }


if __name__ == "__main__":
    unittest.main()
