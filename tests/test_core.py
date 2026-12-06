"""Contract checks for scope boundaries, UI actions and frozen plan integrity."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from harness.appium_adapter import AppiumAdapter, AppiumError
from harness.artifact import ArtifactIdentity, compare_artifacts
from harness.config import ConfigError, load_config
from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.device import DeviceError, DeviceLease
from harness.runner import RunError, _save_plan, load_plan
from harness.ui import Workflow, replay


def hierarchy(package: str, status: str = "READY") -> str:
    return ("<hierarchy><node package='" + package + "' resource-id='com.example.harnesslab:id/secure_button' "
            "text='Secure' content-desc='' class='android.widget.Button' clickable='true' bounds='[0,0][100,100]'/>"
            "<node package='" + package + "' resource-id='com.example.harnesslab:id/status_text' text='" + status +
            "' content-desc='' class='android.widget.TextView' clickable='false' bounds='[0,100][100,200]'/></hierarchy>")


class FakeDevice:
    def __init__(self, package: str):
        self.package = package
        self.status = "READY"
        self.taps = []

    def hierarchy(self) -> str:
        return hierarchy(self.package, self.status)

    def tap(self, x: int, y: int) -> None:
        self.taps.append((x, y))
        self.status = "SECURE_DONE"

    def foreground_package(self) -> str:
        return self.package


class CoreTests(unittest.TestCase):
    def test_ui_refuses_matching_resource_id_from_other_package(self) -> None:
        device = FakeDevice("com.personal.wallet")
        workflow = Workflow("secure", "com.example.harnesslab", (
            {"action": "tap", "selector": {"resource_id": "com.example.harnesslab:id/secure_button"}},
        ), 2, "synthetic")
        result = replay(device, workflow, allowed_package="com.example.harnesslab")
        self.assertFalse(result.completed)
        self.assertEqual(device.taps, [])

    def test_ui_replays_target_button_with_postcondition(self) -> None:
        device = FakeDevice("com.example.harnesslab")
        workflow = Workflow("secure", "com.example.harnesslab", (
            {"action": "tap", "selector": {"resource_id": "com.example.harnesslab:id/secure_button"},
             "postcondition": "SECURE_DONE", "timeout_seconds": 1},
        ), 2, "synthetic")
        result = replay(device, workflow, allowed_package="com.example.harnesslab")
        self.assertTrue(result.completed)
        self.assertEqual(device.taps, [(50, 50)])

    def test_foreign_clickable_overlay_blocks_tap(self) -> None:
        class Overlay(FakeDevice):
            def hierarchy(self) -> str:
                base = hierarchy("com.example.harnesslab", self.status)
                foreign = ("<node package='com.other.overlay' resource-id='com.other.overlay:id/cover' "
                           "text='' content-desc='' class='android.view.View' clickable='true' bounds='[0,0][100,100]'/>")
                return base.replace("</hierarchy>", foreign + "</hierarchy>")
        device = Overlay("com.example.harnesslab")
        workflow = Workflow("secure", "com.example.harnesslab", (
            {"action": "tap", "selector": {"resource_id": "com.example.harnesslab:id/secure_button"}},
        ), 2, "synthetic")
        result = replay(device, workflow, allowed_package="com.example.harnesslab")
        self.assertFalse(result.completed)
        self.assertIn("foreign clickable", result.error)
        self.assertEqual(device.taps, [])

    def test_keyguard_reports_missing_operator_step(self) -> None:
        class Locked:
            def hierarchy(self) -> str:
                return hierarchy("com.android.systemui").replace("secure_button", "keyguard_clock")
            def foreground_package(self) -> str:
                return "com.example.harnesslab"
        workflow = Workflow("secure", "com.example.harnesslab", (
            {"action": "tap", "selector": {"resource_id": "com.example.harnesslab:id/secure_button"}},
        ), 2, "synthetic")
        result = replay(Locked(), workflow, allowed_package="com.example.harnesslab")
        self.assertFalse(result.completed)
        self.assertIn("keyguard", result.error)

    def test_public_scope_does_not_print_authorization_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "workflow.json").write_text("{}", encoding="utf-8")
            config_file = root / "config.json"
            config_file.write_text(json.dumps({
                "scope_id": "lab", "authorization": "private authorization text",
                "artifact_path": "missing.apk", "package_id": "com.example.harnesslab",
                "build_variant": "LAB", "device_serial": "emulator-5580",
                "allowed_packages": ["com.example.harnesslab"], "allowed_hosts": [],
                "workflow_path": "workflow.json", "evidence_root": "evidence",
            }), encoding="utf-8")
            config = load_config(config_file, require_artifact=False)
            self.assertNotIn("private authorization text", json.dumps(config.as_public_dict()))
            raw = json.loads(config_file.read_text(encoding="utf-8"))
            raw["authorization"] = "env:SECRET_AUTH"
            config_file.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_file, require_artifact=False)
            raw["authorization"] = "REVIEW_REQUIRED"
            config_file.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_file, require_artifact=False)

    def test_device_lease_is_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with DeviceLease("emulator-5580", Path(tmp)):
                with self.assertRaises(DeviceError):
                    with DeviceLease("emulator-5580", Path(tmp)):
                        pass

    def test_artifact_diff_never_asserts_code_equivalence(self) -> None:
        base = ArtifactIdentity("a.apk", "a" * 64, "com.example", "1", "1", "26", "35", "b" * 64,
                                True, "aapt", "signer")
        other = replace(base, path="b.apk", sha256="c" * 64)
        diff = compare_artifacts(base, other, {"sha256": {"full": "a" * 64, "no_protection": "c" * 64}})
        self.assertTrue(diff["generalization_blocked"])

    def test_frozen_plan_detects_changed_denominator(self) -> None:
        from harness.config import ScopeConfig
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = ScopeConfig("lab", "record", root / "a.apk", "com.example", "LAB", "emulator-5580",
                                 ("com.example",), (), root / "workflow.json", root / "evidence", root / "config.json")
            unit = AssessmentUnit("u1", "test", "secure", "a" * 64, "com.example", "FIXTURE", "WORKFLOW",
                                  ("ORG-TEST",), device_serial="emulator-5580", workflow="w", checkpoint="after")
            plan = AssessmentPlan.freeze("plan", 1, "local", (unit,))
            path = _save_plan(config, "a" * 36, plan)
            loaded = load_plan(config, "a" * 36)
            self.assertEqual(len(loaded.units), 1)
            path.write_text(path.read_text(encoding="utf-8").replace("u1", "u2"), encoding="utf-8")
            with self.assertRaises(RunError):
                load_plan(config, "a" * 36)

    def test_appium_requires_loopback(self) -> None:
        with self.assertRaises(AppiumError):
            AppiumAdapter("http://example.org:4723")


if __name__ == "__main__":
    unittest.main()
