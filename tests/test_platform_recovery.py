"""Provider-run recovery contracts without changing an Android device."""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from harness.artifact import ArtifactIdentity
from harness.config import ScopeConfig
from harness.device import DeviceError, DeviceLease, DeviceSnapshot
from harness.evaluation import AttemptStore
from harness.platform_lab import (
    CASES, HELPER_PACKAGE, MARKER, PROVIDER_AUTHORITY, TARGET_PACKAGE,
    PlatformLabConfig, PlatformLabError, _plan, load_platform_checkpoint,
    resume_platform_lab, run_platform_lab,
)
from harness.runner import _save_plan, _write_checkpoint
from harness.ui import WorkflowResult


class FakeDevice:
    def __init__(self, serial: str):
        self.serial = serial
        self.adb = "fake-adb"
        self.fingerprint = "synthetic/provider/emulator"
        self.attempt_id = None
        self.case = None
        self.interrupt_replay_once = False
        self.install_calls: list[str] = []

    def snapshot(self) -> DeviceSnapshot:
        return DeviceSnapshot(self.serial, "Synthetic", "35", "15", self.fingerprint, True, "1")

    def adb_version(self) -> str:
        return "fake-adb-1"

    def ensure_online(self) -> None:
        return None

    def stop(self, package: str) -> None:
        return None

    def install(self, path: Path) -> None:
        self.install_calls.append(str(path))

    def launch(self, package: str, activity: str, attempt_id: str) -> None:
        self.attempt_id = attempt_id

    def package_pid(self, package: str) -> int:
        return 123

    def screenshot(self) -> bytes:
        return b"\x89PNG\r\n\x1a\nsynthetic"


class FakeCapture:
    def __init__(self, device: FakeDevice, *, pid: int, tag: str):
        self.device = device

    def start(self) -> None:
        return None

    def stop(self) -> tuple[str, bool]:
        event = MARKER if self.device.case == "insecure" else "PROBE_DENIED"
        return f"I HarnessProbe: attempt_id={self.device.attempt_id} {event}\n", True


class ProviderRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        target = self.root / "provider.apk"
        helper = self.root / "helper.apk"
        target.write_bytes(b"synthetic provider artifact")
        helper.write_bytes(b"synthetic helper artifact")
        workflow = self.root / "workflows.json"
        workflow.write_text(json.dumps({"workflows": [
            {"name": name, "package_id": HELPER_PACKAGE,
             "steps": [{"action": "assert_text", "text": "done"}]}
            for name in CASES.values()
        ]}), encoding="utf-8")
        config_path = self.root / "scope.json"
        config_path.write_text('{"fixture": true}\n', encoding="utf-8")
        scope = ScopeConfig(
            scope_id="synthetic-provider-test", authorization="test fixture",
            artifact_path=target, package_id=TARGET_PACKAGE, build_variant="LAB",
            device_serial="emulator-provider-test",
            allowed_packages=(TARGET_PACKAGE, HELPER_PACKAGE), allowed_hosts=(),
            workflow_path=workflow, evidence_root=self.root / "data" / "evidence",
            config_path=config_path,
        )
        self.config = PlatformLabConfig(scope, helper, HELPER_PACKAGE, ".MainActivity", PROVIDER_AUTHORITY)
        self.device = FakeDevice(scope.device_serial)
        self.helper_uid = 10142

    def _artifact(self, path: Path) -> ArtifactIdentity:
        package = TARGET_PACKAGE if path == self.config.scope.artifact_path else HELPER_PACKAGE
        signer = "a" * 64 if package == TARGET_PACKAGE else "b" * 64
        return ArtifactIdentity(
            path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            package_id=package, version_code="1", version_name="1", min_sdk="26",
            target_sdk="35", signer_sha256=signer, signature_verified=True,
            aapt2_version="fixture", apksigner_version="fixture",
        )

    def _identity(self, device, target, helper):
        def installed(artifact):
            return {"verified": True, "expected_sha256": artifact.sha256,
                    "observed_sha256": artifact.sha256}
        return {
            "verified": True,
            "target_installed": installed(target), "helper_installed": installed(helper),
            "target_uid": 10141, "helper_uid": self.helper_uid,
            "distinct_uid": True, "distinct_signer": True,
        }

    def _replay(self, device, workflow, *, allowed_package):
        device.case = {name: case for case, name in CASES.items()}[workflow.name]
        if device.interrupt_replay_once:
            device.interrupt_replay_once = False
            raise KeyboardInterrupt
        return WorkflowResult(workflow.name, True, ("synthetic-screen",), ())

    def _patched(self) -> ExitStack:
        stack = ExitStack()
        stack.enter_context(patch("harness.platform_lab.inspect_apk", side_effect=self._artifact))
        stack.enter_context(patch("harness.platform_lab.ADBDevice", return_value=self.device))
        stack.enter_context(patch("harness.platform_lab._identity", side_effect=self._identity))
        stack.enter_context(patch("harness.platform_lab.LogcatCapture", FakeCapture))
        stack.enter_context(patch("harness.platform_lab.replay", side_effect=self._replay))
        stack.enter_context(patch("harness.platform_lab.time.sleep"))
        return stack

    def _history(self, run_id: str):
        return AttemptStore(self.root / "data" / "attempts.sqlite").list_attempts(run_id=run_id)

    def test_cancel_between_cases_then_resume_only_pending(self):
        calls = 0

        def cancelled():
            nonlocal calls
            calls += 1
            return calls == 2

        with self._patched():
            first = run_platform_lab(self.config, selected_cases=("secure", "insecure"), cancelled=cancelled)
            self.assertEqual(first["status"], "CANCELLED")
            self.assertEqual([a.evaluation.verdict for a in self._history(first["run_id"])], ["PASS"])
            checkpoint = load_platform_checkpoint(self.config, first["run_id"])
            self.assertEqual(checkpoint["completed_cases"], ["secure"])
            self.assertEqual(checkpoint["helper_artifact_sha256"], self._artifact(self.config.helper_artifact_path).sha256)
            second = resume_platform_lab(self.config, first["run_id"])
            third = resume_platform_lab(self.config, first["run_id"])
        self.assertEqual(second["status"], "COMPLETED")
        self.assertTrue(second["resumed"])
        self.assertEqual([a.evaluation.verdict for a in self._history(first["run_id"])], ["PASS", "FAIL"])
        self.assertEqual(third["attempts"], [])
        self.assertEqual(self.device.install_calls, [])

    def test_interrupted_active_attempt_is_recorded_once_and_retried(self):
        with self._patched():
            first = run_platform_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            checkpoint = load_platform_checkpoint(self.config, first["run_id"])
            interrupted_id = str(uuid4())
            checkpoint.update(active_case="secure", active_attempt_id=interrupted_id, status="RUNNING")
            _write_checkpoint(self.config.scope, checkpoint)
            resumed = resume_platform_lab(self.config, first["run_id"])
            again = resume_platform_lab(self.config, first["run_id"])
        attempts = self._history(first["run_id"])
        self.assertEqual(resumed["status"], "COMPLETED")
        self.assertEqual(again["attempts"], [])
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0].context.attempt_id, interrupted_id)
        self.assertEqual(attempts[0].context.collector, "harness.recovery")
        self.assertEqual((attempts[0].evaluation.execution_state, attempts[0].evaluation.verdict),
                         ("ERROR", "INCONCLUSIVE"))
        self.assertEqual(attempts[1].evaluation.verdict, "PASS")
        self.assertEqual(load_platform_checkpoint(self.config, first["run_id"])["interrupted_attempt_ids"], [interrupted_id])

    def test_mid_attempt_interrupt_is_cancelled_then_retried(self):
        self.device.interrupt_replay_once = True
        with self._patched():
            first = run_platform_lab(self.config, selected_cases=("secure",))
            self.assertEqual(first["status"], "CANCELLED")
            self.assertEqual(load_platform_checkpoint(self.config, first["run_id"])["completed_cases"], [])
            second = resume_platform_lab(self.config, first["run_id"])
        self.assertEqual(second["status"], "COMPLETED")
        self.assertEqual([a.evaluation.execution_state for a in self._history(first["run_id"])],
                         ["CANCELLED", "COMPLETED"])

    def test_resume_rejects_helper_artifact_workflow_and_device_drift(self):
        for change, expected in (
            ("helper", "helper_artifact_sha256"),
            ("workflow", "workflow_sha256"),
            ("device", "device_fingerprint"),
            ("config", "config_sha256"),
        ):
            with self.subTest(change=change), self._patched():
                first = run_platform_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
                if change == "helper":
                    self.config.helper_artifact_path.write_bytes(b"changed helper")
                elif change == "workflow":
                    self.config.scope.workflow_path.write_text("changed", encoding="utf-8")
                elif change == "device":
                    self.device.fingerprint = "changed/fingerprint"
                else:
                    self.config.scope.config_path.write_text("changed", encoding="utf-8")
                with self.assertRaisesRegex(PlatformLabError, expected):
                    resume_platform_lab(self.config, first["run_id"])
                self.assertEqual(self._history(first["run_id"]), [])
                self._restore_drift(change)

    def _restore_drift(self, change: str) -> None:
        if change == "helper":
            self.config.helper_artifact_path.write_bytes(b"synthetic helper artifact")
        elif change == "workflow":
            self.config.scope.workflow_path.write_text(json.dumps({"workflows": [
                {"name": name, "package_id": HELPER_PACKAGE,
                 "steps": [{"action": "assert_text", "text": "done"}]}
                for name in CASES.values()
            ]}), encoding="utf-8")
        elif change == "device":
            self.device.fingerprint = "synthetic/provider/emulator"
        else:
            self.config.scope.config_path.write_text('{"fixture": true}\n', encoding="utf-8")

    def test_resume_does_not_touch_active_checkpoint_while_lease_held(self):
        with self._patched():
            first = run_platform_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            checkpoint = load_platform_checkpoint(self.config, first["run_id"])
            interrupted_id = str(uuid4())
            checkpoint.update(active_case="secure", active_attempt_id=interrupted_id, status="RUNNING")
            _write_checkpoint(self.config.scope, checkpoint)
            with DeviceLease(self.config.scope.device_serial, self.root / "data" / ".leases"):
                with self.assertRaisesRegex(DeviceError, "is leased"):
                    resume_platform_lab(self.config, first["run_id"])
        self.assertEqual(self._history(first["run_id"]), [])
        self.assertEqual(load_platform_checkpoint(self.config, first["run_id"])["active_attempt_id"], interrupted_id)

    def test_resume_rejects_changed_installed_helper_uid_without_running_case(self):
        with self._patched():
            first = run_platform_lab(self.config, selected_cases=("secure",), cancelled=lambda: True)
            self.helper_uid = 10143
            resumed = resume_platform_lab(self.config, first["run_id"])
        self.assertEqual(resumed["status"], "ERROR")
        self.assertIn("UID or bytes changed", resumed["run_error"])
        self.assertEqual(resumed["attempts"], [])
        self.assertEqual(self._history(first["run_id"]), [])

    def test_evidence_write_error_records_uncertain_attempt_then_resumes(self):
        with self._patched():
            with patch("harness.platform_lab.EvidenceStore.capture_text", side_effect=OSError("synthetic disk interruption")):
                first = run_platform_lab(self.config, selected_cases=("secure",))
            self.assertEqual(first["status"], "ERROR")
            self.assertIn("synthetic disk interruption", first["run_error"])
            second = resume_platform_lab(self.config, first["run_id"])
        self.assertEqual(second["status"], "COMPLETED")
        attempts = self._history(first["run_id"])
        self.assertEqual([a.evaluation.verdict for a in attempts], ["INCONCLUSIVE", "PASS"])
        self.assertEqual(attempts[0].context.collector, "harness.recovery")

    def test_old_provider_run_without_checkpoint_is_not_resumable(self):
        old_id = str(uuid4())
        with self._patched():
            _save_plan(self.config.scope, old_id, _plan(self.config, self._artifact(self.config.scope.artifact_path), "EMULATOR"))
            with self.assertRaisesRegex(PlatformLabError, "Cannot load provider checkpoint"):
                resume_platform_lab(self.config, old_id)
        self.assertEqual(self._history(old_id), [])


if __name__ == "__main__":
    unittest.main()
