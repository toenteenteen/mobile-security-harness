"""Frida lab observer contracts; no live instrumentation in this test module."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from harness.config import ScopeConfig
from harness.frida_adapter import (
    FridaLabError, _failure_diagnostic, _parse_output, _script, _validate_scope,
    observe_synthetic_log,
)


ATTEMPT = "a14a9e52-0d55-4d23-b645-3ae9500d579c"


def scope() -> ScopeConfig:
    return ScopeConfig(
        scope_id="synthetic-frida-test", authorization="selected lab emulator",
        artifact_path=Path("synthetic.apk"), package_id="com.example.harnesslab",
        build_variant="LAB", device_serial="emulator-5582",
        allowed_packages=("com.example.harnesslab",), allowed_hosts=(),
        workflow_path=Path("lab.json"), evidence_root=Path("lab-evidence"),
        config_path=Path("lab.example.json"),
    )


class FakeDevice:
    adb = "adb-fixture"
    serial = "emulator-5582"

    def __init__(self, _serial: str):
        self.pid = 10241
        self.stopped = False

    def snapshot(self):
        return SimpleNamespace(emulator=True)

    def stop(self, _package: str):
        self.stopped = True

    def launch(self, _package: str, _activity: str, _attempt: str):
        pass

    def package_pid(self, _package: str) -> int:
        return self.pid


class FakeLease:
    def __init__(self, *_args):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass


class FakeCapture:
    event = "SECURE_CONTROL"

    def __init__(self, *_args, **_kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        return {"ready": True, "events": (self.event,), "error": False,
                "complete": True, "output_sha256": "f" * 64,
                "output_truncated": False}


class FridaAdapterTests(unittest.TestCase):
    def test_scope_is_limited_to_one_synthetic_emulator_and_registered_workflow(self):
        valid = scope()
        _validate_scope(valid, "secure_log_control")
        for changed, workflow in (
            ({"package_id": "com.example.target"}, "secure_log_control"),
            ({"allowed_packages": ("com.example.harnesslab", "com.example.other")}, "secure_log_control"),
            ({"device_serial": "physical-123"}, "secure_log_control"),
            ({"build_variant": "NO_PROTECTION"}, "secure_log_control"),
            ({}, "blocked_capture_control"),
        ):
            with self.subTest(changed=changed, workflow=workflow), self.assertRaises(FridaLabError):
                _validate_scope(replace(valid, **changed), workflow)

    def test_script_and_parser_bind_one_attempt_and_ignore_stale_events(self):
        script = _script(ATTEMPT)
        self.assertIn("return method.call(this, tag, message)", script)
        self.assertIn("Java.perform", script)
        self.assertNotIn("com.example.target", script)
        with self.assertRaises(FridaLabError):
            _script("x'; console.log('injected')")
        raw = (f"HARNESS_FRIDA_READY|{ATTEMPT}\n"
               "HARNESS_FRIDA_EVENT|other-attempt|MARKER\n"
               f"HARNESS_FRIDA_EVENT|{ATTEMPT}|SECURE_CONTROL\n").encode()
        self.assertEqual(_parse_output(raw, ATTEMPT), (True, ("SECURE_CONTROL",), False))
        self.assertEqual(_parse_output(f"HARNESS_FRIDA_ERROR|{ATTEMPT}|JAVA_BRIDGE_UNAVAILABLE".encode(), ATTEMPT),
                         (False, (), True))
        self.assertEqual(_failure_diagnostic(b"Failed to attach: unable to connect to remote frida-server: closed"),
                         "FRIDA_SERVER_CONNECTION_CLOSED")
        self.assertEqual(_failure_diagnostic(b"unknown secret=private value"), "CLI_ERROR_REDACTED")

    def test_unverified_installed_apk_blocks_before_instrumentation(self):
        selected = scope()
        artifact = SimpleNamespace(package_id=selected.package_id,
                                   signature_verified=True, sha256="a" * 64)
        with (patch("harness.frida_adapter.inspect_apk", return_value=artifact),
              patch("harness.frida_adapter.ADBDevice", FakeDevice),
              patch("harness.frida_adapter.DeviceLease", FakeLease),
              patch("harness.frida_adapter.load_workflow",
                    return_value=SimpleNamespace(package_id=selected.package_id)),
              patch("harness.frida_adapter.verify_installed_apk",
                    return_value={"verified": False}),
              patch("harness.frida_adapter._FridaCapture") as capture):
            with self.assertRaisesRegex(FridaLabError, "does not byte-match"):
                observe_synthetic_log(selected, "secure_log_control")
            capture.assert_not_called()

    def test_observation_never_becomes_a_security_verdict(self):
        selected = scope()
        artifact = SimpleNamespace(package_id=selected.package_id,
                                   signature_verified=True, sha256="a" * 64)
        with (patch("harness.frida_adapter.inspect_apk", return_value=artifact),
              patch("harness.frida_adapter.ADBDevice", FakeDevice),
              patch("harness.frida_adapter.DeviceLease", FakeLease),
              patch("harness.frida_adapter.load_workflow",
                    return_value=SimpleNamespace(package_id=selected.package_id)),
              patch("harness.frida_adapter.verify_installed_apk",
                    return_value={"verified": True}),
              patch("harness.frida_adapter._FridaCapture", FakeCapture),
              patch("harness.frida_adapter.replay", return_value=SimpleNamespace(completed=True))):
            observed = observe_synthetic_log(selected, "secure_log_control")
            self.assertEqual(observed.status, "OBSERVED")
            self.assertIsNone(observed.security_verdict)
            self.assertEqual(observed.validation_kind, "INSTRUMENTATION_OBSERVATION")
            FakeCapture.event = "MARKER"
            try:
                unverified = observe_synthetic_log(selected, "secure_log_control")
                self.assertEqual(unverified.status, "INCONCLUSIVE")
                self.assertIsNone(unverified.security_verdict)
            finally:
                FakeCapture.event = "SECURE_CONTROL"


if __name__ == "__main__":
    unittest.main()
