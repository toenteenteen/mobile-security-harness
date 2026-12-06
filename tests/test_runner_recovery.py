"""Durable runner progress and cancellation contracts without an Android device."""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from harness.artifact import ArtifactIdentity
from harness.config import ScopeConfig
from harness.device import DeviceError, DeviceLease, DeviceSnapshot
from harness.evaluation import AttemptStore
from harness.runner import (
    LAB_MARKER, LAB_PACKAGE, RunError, _write_checkpoint, load_checkpoint,
    resume_lab, run_lab,
)
from harness.ui import WorkflowResult


class FakeDevice:
    def __init__(self, serial: str):
        self.serial = serial
        self.adb = "fake-adb"
        self.fingerprint = "synthetic/emulator/fingerprint"
        self.attempt_id = None
        self.case = None
        self.stop_calls = 0
        self.fail_cleanup = False

    def snapshot(self) -> DeviceSnapshot:
        return DeviceSnapshot(self.serial, "Synthetic", "35", "15", self.fingerprint, True, "1")

    def adb_version(self) -> str:
        return "fake-adb-1"

    def ensure_online(self) -> None:
        return None

    def stop(self, package: str) -> None:
        self.stop_calls += 1
        if self.fail_cleanup and self.stop_calls % 2 == 0:
            raise DeviceError("synthetic cleanup failure")

    def launch(self, package: str, activity: str, attempt_id: str) -> None:
        self.attempt_id = attempt_id

    def package_pid(self, package: str) -> int:
        return 123

    def screenshot(self) -> bytes:
        return b"\x89PNG\r\n\x1a\nsynthetic"


class FakeCapture:
    def __init__(self, device: FakeDevice, *, pid: int):
        self.device = device

    def start(self) -> None:
        return None

    def stop(self) -> tuple[str, bool]:
        event = LAB_MARKER if self.device.case == "insecure" else "SECURE_ACTION_DONE"
        return f"I HarnessLab: attempt_id={self.device.attempt_id} {event}\n", True


class RunnerRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        apk = self.root / "synthetic.apk"
        apk.write_bytes(b"synthetic artifact")
        workflows = self.root / "workflows.json"
        workflows.write_text(json.dumps({"workflows": [
            {"name": name, "package_id": LAB_PACKAGE, "steps": [{"action": "assert_text", "text": "done"}]}
            for name in ("secure_log_control", "insecure_log_case", "blocked_capture_control")
        ]}), encoding="utf-8")
        self.config = ScopeConfig(
            scope_id="synthetic-test", authorization="test fixture", artifact_path=apk,
            package_id=LAB_PACKAGE, build_variant="LAB", device_serial="emulator-test",
            allowed_packages=(LAB_PACKAGE,), allowed_hosts=(), workflow_path=workflows,
            evidence_root=self.root / "data" / "evidence", config_path=self.root / "scope.json",
        )
        self.artifact = ArtifactIdentity(
            path=str(apk), sha256=hashlib.sha256(apk.read_bytes()).hexdigest(),
            package_id=LAB_PACKAGE, version_code="1", version_name="1", min_sdk="24",
            target_sdk="35", signer_sha256="a" * 64, signature_verified=True,
            aapt2_version="fake-aapt", apksigner_version="fake-signer",
        )
        self.device = FakeDevice(self.config.device_serial)
        self.interrupt_replay_once = False

    def _replay(self, device, workflow, *, allowed_package):
        device.case = {"secure_log_control": "secure", "insecure_log_case": "insecure",
                       "blocked_capture_control": "blocked"}[workflow.name]
        if self.interrupt_replay_once:
            self.interrupt_replay_once = False
            raise KeyboardInterrupt
        return WorkflowResult(workflow.name, True, ("synthetic-screen",), ())

    def _patched(self) -> ExitStack:
        stack = ExitStack()
        stack.enter_context(patch("harness.runner.inspect_apk", return_value=self.artifact))
        stack.enter_context(patch("harness.runner.ADBDevice", return_value=self.device))
        stack.enter_context(patch("harness.runner.verify_installed_apk", return_value={"verified": True}))
        stack.enter_context(patch("harness.runner.LogcatCapture", FakeCapture))
        stack.enter_context(patch("harness.runner.replay", side_effect=self._replay))
        stack.enter_context(patch("harness.runner.time.sleep"))
        return stack

    def _history(self, run_id: str):
        return AttemptStore(self.root / "data" / "attempts.sqlite").list_attempts(run_id=run_id)

    def test_cancel_between_cases_then_resume_only_pending_case(self):
        checks = 0

        def cancelled():
            nonlocal checks
            checks += 1
            return checks == 2

        with self._patched():
            first = run_lab(self.config, selected_cases=("secure", "insecure"), cancelled=cancelled)
            self.assertEqual(first["status"], "CANCELLED")
            checkpoint = load_checkpoint(self.config, first["run_id"])
            self.assertEqual(checkpoint["completed_cases"], ["secure"])
            self.assertIsNone(checkpoint["active_attempt_id"])
            self.assertEqual([item.context.condition for item in self._history(first["run_id"])], ["secure"])
            second = resume_lab(self.config, first["run_id"])

        self.assertEqual(second["status"], "COMPLETED")
        self.assertEqual([item["case"] for item in second["attempts"]], ["insecure"])
        history = self._history(first["run_id"])
        self.assertEqual([item.evaluation.verdict for item in history], ["PASS", "FAIL"])
        report = json.loads(Path(second["report"]["paths"]["json"]).read_text(encoding="utf-8"))
        self.assertEqual(report["coverage"]["counts"]["failing_outcomes"], 1)
        self.assertEqual(report["coverage"]["counts"]["not_run_units"], 1)
        self.assertFalse(second["report"]["gate"]["ready"])

    def test_interrupted_active_attempt_is_recorded_then_retried_once(self):
        with self._patched():
            first = run_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            checkpoint = load_checkpoint(self.config, first["run_id"])
            interrupted_id = str(uuid4())
            checkpoint.update(active_case="secure", active_attempt_id=interrupted_id, status="RUNNING")
            _write_checkpoint(self.config, checkpoint)
            resumed = resume_lab(self.config, first["run_id"])
            again = resume_lab(self.config, first["run_id"])

        self.assertEqual(resumed["status"], "COMPLETED")
        self.assertEqual(again["attempts"], [])
        history = self._history(first["run_id"])
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0].context.attempt_id, interrupted_id)
        self.assertEqual(history[0].context.collector, "harness.recovery")
        self.assertEqual((history[0].evaluation.execution_state, history[0].evaluation.verdict),
                         ("ERROR", "INCONCLUSIVE"))
        self.assertEqual(history[1].evaluation.verdict, "PASS")
        self.assertIn(interrupted_id, load_checkpoint(self.config, first["run_id"])["interrupted_attempt_ids"])

    def test_mid_case_interrupt_is_cancelled_and_resume_retries(self):
        self.interrupt_replay_once = True
        with self._patched():
            first = run_lab(self.config, selected_cases=("secure",))
            self.assertEqual(first["status"], "CANCELLED")
            self.assertEqual(first["attempts"][0]["verdict"], "INCONCLUSIVE")
            self.assertEqual(first["attempts"][0]["execution_state"], "CANCELLED")
            self.assertEqual(load_checkpoint(self.config, first["run_id"])["completed_cases"], [])
            second = resume_lab(self.config, first["run_id"])

        self.assertEqual(second["status"], "COMPLETED")
        self.assertEqual([a.evaluation.execution_state for a in self._history(first["run_id"])],
                         ["CANCELLED", "COMPLETED"])

    def test_confirmed_failure_survives_cleanup_error(self):
        self.device.fail_cleanup = True
        with self._patched():
            result = run_lab(self.config, selected_cases=("insecure",))
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["attempts"][0]["verdict"], "FAIL")
        attempt = self._history(result["run_id"])[0]
        self.assertIn("cleanup", attempt.evaluation.cleanup_error)
        report = json.loads(Path(result["report"]["paths"]["json"]).read_text(encoding="utf-8"))
        self.assertEqual(report["coverage"]["counts"]["failing_outcomes"], 1)
        self.assertFalse(result["report"]["gate"]["ready"])

    def test_resume_rejects_changed_device_fingerprint(self):
        with self._patched():
            first = run_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            self.device.fingerprint = "different/fingerprint"
            with self.assertRaisesRegex(RunError, "device_fingerprint"):
                resume_lab(self.config, first["run_id"])
        self.assertEqual(self._history(first["run_id"]), [])

    def test_resume_rejects_changed_workflow_bytes(self):
        with self._patched():
            first = run_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            with self.config.workflow_path.open("a", encoding="utf-8") as stream:
                stream.write("\n")
            with self.assertRaisesRegex(RunError, "workflow_sha256"):
                resume_lab(self.config, first["run_id"])
        self.assertEqual(self._history(first["run_id"]), [])

    def test_result_write_error_records_uncertain_attempt_and_can_resume(self):
        with self._patched():
            with patch("harness.runner.EvidenceStore.capture_text", side_effect=OSError("synthetic disk interruption")):
                first = run_lab(self.config, selected_cases=("secure",))
            self.assertEqual(first["status"], "ERROR")
            self.assertIn("synthetic disk interruption", first["run_error"])
            interrupted = self._history(first["run_id"])
            self.assertEqual(len(interrupted), 1)
            self.assertEqual((interrupted[0].evaluation.execution_state, interrupted[0].evaluation.verdict),
                             ("ERROR", "INCONCLUSIVE"))
            self.assertEqual(interrupted[0].context.collector, "harness.recovery")
            resumed = resume_lab(self.config, first["run_id"])
        self.assertEqual(resumed["status"], "COMPLETED")
        self.assertEqual([a.evaluation.verdict for a in self._history(first["run_id"])],
                         ["INCONCLUSIVE", "PASS"])

    def test_resume_does_not_recover_active_attempt_while_lease_is_held(self):
        with self._patched():
            first = run_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            checkpoint = load_checkpoint(self.config, first["run_id"])
            interrupted_id = str(uuid4())
            checkpoint.update(active_case="secure", active_attempt_id=interrupted_id, status="RUNNING")
            _write_checkpoint(self.config, checkpoint)
            with DeviceLease(self.config.device_serial, self.root / "data" / ".leases"):
                with self.assertRaisesRegex(DeviceError, "is leased"):
                    resume_lab(self.config, first["run_id"])
        self.assertEqual(self._history(first["run_id"]), [])
        self.assertEqual(load_checkpoint(self.config, first["run_id"])["active_attempt_id"], interrupted_id)


if __name__ == "__main__":
    unittest.main()
