from __future__ import annotations

import hashlib
import json
from pathlib import Path
import queue
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest.mock import patch

from harness.client_observe import (
    ClientObservationError, _AppPidLogCapture, _MAX_CAPTURE_BYTES, _match_count, _pattern_fragments,
    observe_client,
)
from harness.config import ScopeConfig
from harness.evidence import EvidenceStore


def fixture(root: Path) -> tuple[ScopeConfig, str, SimpleNamespace]:
    apk = root / "app.apk"
    apk.write_bytes(b"synthetic signed APK identity fixture")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    workflow = root / "workflows.json"
    workflow.write_text(json.dumps({"workflows": [{
        "name": "observe_home", "package_id": "com.example.bank", "role": "test",
        "steps": [{"action": "assert_text", "text": "HOME"}],
    }]}), encoding="utf-8")
    config = ScopeConfig("authorized-lab", "recorded test scope", apk,
                         "com.example.bank", "FULL", "emulator-5554",
                         ("com.example.bank",), (), workflow, root / "evidence",
                         root / "config.json")
    artifact = SimpleNamespace(sha256=digest, package_id=config.package_id,
                               signature_verified=True, signer_sha256="a" * 64)
    return config, digest, artifact


class ClientObservationTests(unittest.TestCase):
    def test_log_pattern_is_bounded_literal_wildcard_subset(self) -> None:
        parts = _pattern_fragments("accesstoken.*eyJ")
        self.assertEqual(_match_count("x\nAccessToken=eyJ.private\n", parts), 1)
        self.assertEqual(_match_count("AccessToken=other\n", parts), 0)
        for bad in ("", "(.+)+", "(?i)token", "foo|bar", ".*", "a.*b.*c.*d.*e.*f"):
            with self.subTest(bad=bad), self.assertRaises(ClientObservationError):
                _pattern_fragments(bad)

    def test_app_pid_capture_excludes_startup_log_and_removes_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            process_holder = {}

            class FakeStream:
                def __init__(self):
                    self.items = queue.Queue()
                    self.read_count = 0
                    self.read_event = threading.Event()

                def read1(self, size):
                    item = self.items.get(timeout=2)
                    if item is None:
                        return b""
                    self.read_count += 1
                    self.read_event.set()
                    return item

                def close(self):
                    pass

            class FakeProcess:
                def __init__(self, args, stdout, stderr):
                    self.args = args
                    self.stdout = FakeStream()
                    self.exited = False
                    self.stdout.items.put(b"old token=STILL_PRIVATE\n")
                    process_holder["process"] = self

                def poll(self):
                    return 0 if self.exited else None

                def terminate(self):
                    self.exited = True
                    self.stdout.items.put(None)

                def wait(self, timeout):
                    return 0

            device = SimpleNamespace(adb="adb", serial="emulator-5554")
            with patch("harness.client_observe.subprocess.Popen", FakeProcess), \
                 patch("harness.client_observe.time.sleep",
                       side_effect=lambda seconds: process_holder["process"].stdout.read_event.wait(1)):
                capture = _AppPidLogCapture(device, 123)
                capture.start()
                process_holder["process"].stdout.read_event.clear()
                process_holder["process"].stdout.items.put(b"new token=REDACT-ME\n")
                self.assertTrue(process_holder["process"].stdout.read_event.wait(1))
                content, complete = capture.stop()
            self.assertEqual(content, "new token=REDACT-ME\n")
            self.assertTrue(complete)
            self.assertEqual(process_holder["process"].args,
                             ["adb", "-s", "emulator-5554", "logcat", "--pid", "123",
                              "-v", "epoch", "-T", "1"])
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_app_pid_capture_drains_overflow_without_unbounded_buffer(self) -> None:
        chunks = iter((b"x" * (_MAX_CAPTURE_BYTES + 1), b"later discarded", b""))
        reads = []

        def read1(size):
            reads.append(size)
            return next(chunks)

        capture = _AppPidLogCapture(SimpleNamespace(adb="adb", serial="emulator-5554"), 123)
        capture.process = SimpleNamespace(stdout=SimpleNamespace(read1=read1))
        capture._drain()
        self.assertEqual(len(capture._buffer), _MAX_CAPTURE_BYTES)
        self.assertTrue(capture._overflow)
        self.assertEqual(len(reads), 3)

    def test_app_pid_reader_error_cannot_validate_absence(self) -> None:
        def fail_read(size):
            raise OSError("synthetic pipe failure")

        capture = _AppPidLogCapture(SimpleNamespace(adb="adb", serial="emulator-5554"), 123)
        capture.process = SimpleNamespace(stdout=SimpleNamespace(read1=fail_read))
        capture._drain()
        self.assertTrue(capture._read_error)

    def test_observation_verifies_identity_and_keeps_raw_log_restricted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, digest, artifact = fixture(Path(tmp))
            device = SimpleNamespace(adb="adb", serial=config.device_serial,
                                     ensure_online=lambda: None,
                                     foreground_package=lambda: config.package_id,
                                     package_pid=lambda package: 123)
            capture = SimpleNamespace(start=lambda: None,
                                      stop=lambda: ("I Demo: token=REDACT-ME\n", True))
            workflow_result = SimpleNamespace(completed=True, trace=({"result": "completed"},))
            with patch("harness.client_observe.inspect_apk", return_value=artifact), \
                 patch("harness.client_observe.ADBDevice", return_value=device), \
                 patch("harness.client_observe.verify_installed_apk", return_value={"verified": True}) as installed, \
                 patch("harness.client_observe._AppPidLogCapture", return_value=capture), \
                 patch("harness.client_observe.replay", return_value=workflow_result), \
                 patch("harness.client_observe.time.sleep"):
                result = observe_client(config, workflow_name="observe_home",
                                        expected_artifact_sha256=digest,
                                        log_pattern="token.*", expect="present")
            self.assertEqual(installed.call_count, 2)
            self.assertEqual(result["execution_state"], "COMPLETED")
            self.assertTrue(result["assertion_met"])
            self.assertEqual(result["log_match_count"], 1)
            self.assertIsNone(result["security_verdict"])
            self.assertNotIn("REDACT-ME", str(result))
            record = EvidenceStore(config.evidence_root).load(result["restricted_evidence_id"])
            self.assertTrue(record.restricted)
            summary_path = config.evidence_root / "client-runs" / (result["run_id"] + ".json")
            self.assertEqual(json.loads(summary_path.read_text(encoding="utf-8")), result)
            self.assertNotIn("REDACT-ME", summary_path.read_text(encoding="utf-8"))

    def test_manual_window_captures_without_replay_or_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, digest, artifact = fixture(Path(tmp))
            device = SimpleNamespace(adb="adb", serial=config.device_serial,
                                     ensure_online=lambda: None,
                                     foreground_package=lambda: config.package_id,
                                     package_pid=lambda package: 123)
            capture = SimpleNamespace(start=lambda: None,
                                      stop=lambda: ("I Demo: accessToken=REDACT-ME\n", True))
            started = []
            with patch("harness.client_observe.inspect_apk", return_value=artifact), \
                 patch("harness.client_observe.ADBDevice", return_value=device), \
                 patch("harness.client_observe.verify_installed_apk", return_value={"verified": True}), \
                 patch("harness.client_observe._AppPidLogCapture", return_value=capture), \
                 patch("harness.client_observe.load_workflow") as load_workflow, \
                 patch("harness.client_observe.replay") as replay, \
                 patch("harness.client_observe.time.sleep") as sleep:
                result = observe_client(config, workflow_name=None,
                                        expected_artifact_sha256=digest,
                                        log_pattern="accesstoken", expect="present",
                                        manual_seconds=5,
                                        on_capture_started=lambda: started.append(True))
            load_workflow.assert_not_called()
            replay.assert_not_called()
            sleep.assert_called_once_with(5)
            self.assertEqual(started, [True])
            self.assertEqual(result["observation_mode"], "MANUAL_WINDOW")
            self.assertEqual(result["execution_state"], "COMPLETED")
            self.assertIsNone(result["workflow_completed"])
            self.assertTrue(result["manual_window_completed"])
            self.assertTrue(result["assertion_met"])
            self.assertNotIn("REDACT-ME", str(result))

    def test_manual_window_rejects_unbounded_duration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, digest, _ = fixture(Path(tmp))
            for duration in (True, 0, 61):
                with self.subTest(duration=duration), self.assertRaisesRegex(
                        ClientObservationError, "5..60 second window"):
                    observe_client(config, workflow_name=None,
                                   expected_artifact_sha256=digest,
                                   log_pattern="token", manual_seconds=duration)

    def test_unstable_process_blocks_absence_claim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, digest, artifact = fixture(Path(tmp))
            pids = iter((123, 456))
            device = SimpleNamespace(adb="adb", serial=config.device_serial,
                                     ensure_online=lambda: None,
                                     foreground_package=lambda: config.package_id,
                                     package_pid=lambda package: next(pids))
            capture = SimpleNamespace(start=lambda: None, stop=lambda: ("", True))
            workflow_result = SimpleNamespace(completed=True, trace=())
            with patch("harness.client_observe.inspect_apk", return_value=artifact), \
                 patch("harness.client_observe.ADBDevice", return_value=device), \
                 patch("harness.client_observe.verify_installed_apk", return_value={"verified": True}), \
                 patch("harness.client_observe._AppPidLogCapture", return_value=capture), \
                 patch("harness.client_observe.replay", return_value=workflow_result), \
                 patch("harness.client_observe.time.sleep"):
                result = observe_client(config, workflow_name="observe_home",
                                        expected_artifact_sha256=digest,
                                        log_pattern="token", expect="absent")
            self.assertEqual(result["execution_state"], "BLOCKED")
            self.assertIsNone(result["assertion_met"])

    def test_wrong_signed_artifact_blocks_before_device_access(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, _, artifact = fixture(Path(tmp))
            with patch("harness.client_observe.inspect_apk", return_value=artifact), \
                 patch("harness.client_observe.ADBDevice") as adb:
                with self.assertRaisesRegex(ClientObservationError, "signed APK differs"):
                    observe_client(config, workflow_name="observe_home",
                                   expected_artifact_sha256="b" * 64, log_pattern="token")
                adb.assert_not_called()

    def test_installed_byte_mismatch_blocks_before_log_capture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config, digest, artifact = fixture(Path(tmp))
            device = SimpleNamespace(adb="adb", serial=config.device_serial,
                                     ensure_online=lambda: None)
            with patch("harness.client_observe.inspect_apk", return_value=artifact), \
                 patch("harness.client_observe.ADBDevice", return_value=device), \
                 patch("harness.client_observe.verify_installed_apk", return_value={"verified": False}), \
                 patch("harness.client_observe._AppPidLogCapture") as capture:
                with self.assertRaisesRegex(ClientObservationError, "identity could not be verified"):
                    observe_client(config, workflow_name="observe_home",
                                   expected_artifact_sha256=digest, log_pattern="token")
                capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
