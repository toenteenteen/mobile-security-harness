"""Scoped Appium observation contracts; no live server or device is used."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from harness.appium_adapter import AppiumError
from harness.appium_lab import (
    AppiumLabError, BUTTON, LAB_PACKAGE, POSTCONDITION, _validate_scope,
    observe_synthetic_ui,
)
from harness.config import ScopeConfig
from harness.tool_observations import list_tool_observations


def scope(root: Path) -> ScopeConfig:
    return ScopeConfig(
        scope_id="authorized-synthetic-lab", authorization="dedicated lab emulator",
        artifact_path=root / "synthetic.apk", package_id=LAB_PACKAGE,
        build_variant="LAB", device_serial="emulator-5582",
        allowed_packages=(LAB_PACKAGE,), allowed_hosts=(),
        workflow_path=root / "lab.json", evidence_root=root / "evidence",
        config_path=root / "config.json",
    )


def page(*, done: bool = False, overlay: bool = False) -> str:
    foreign = ('<android.widget.Button package="com.example.other" '
               'resource-id="com.example.other:id/overlay" clickable="true" '
               'bounds="[0,0][100,100]" text="overlay" />') if overlay else ""
    status = POSTCONDITION if done else "READY"
    return (f'<hierarchy><android.widget.Button package="{LAB_PACKAGE}" '
            f'resource-id="{BUTTON}" clickable="true" bounds="[0,0][100,100]" '
            f'text="Tap" />{foreign}<android.widget.TextView package="{LAB_PACKAGE}" '
            f'resource-id="{LAB_PACKAGE}:id/status" clickable="false" '
            f'bounds="[0,100][200,200]" text="{status}" /></hierarchy>')


class FakeDevice:
    adb = "adb-fixture"
    serial = "emulator-5582"

    def __init__(self, serial: str):
        assert serial == self.serial

    def snapshot(self):
        return SimpleNamespace(emulator=True, fingerprint="lab-fingerprint")

    def foreground_package(self):
        return LAB_PACKAGE


class FakeLease:
    def __init__(self, *_args):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass


class FakeAppium:
    def __init__(self, *, overlay: bool = False, error: bool = False, stale: bool = False):
        self.overlay = overlay
        self.error = error
        self.stale = stale
        self.opened = False
        self.tapped = False
        self.closed = False

    def open(self, *, serial: str, package_id: str, activity: str):
        assert (serial, package_id, activity) == ("emulator-5582", LAB_PACKAGE, ".MainActivity")
        if self.error:
            raise AppiumError("private token=never-retain")
        self.opened = True
        return "fixture-session"

    def page_source(self):
        return page(done=self.tapped or self.stale, overlay=self.overlay)

    def tap_resource_id(self, resource_id: str):
        assert resource_id == BUTTON
        self.tapped = True

    def close(self):
        self.closed = True


def workflow():
    return SimpleNamespace(
        package_id=LAB_PACKAGE, role="synthetic", max_steps=3,
        steps=({"action": "tap", "selector": {"resource_id": BUTTON},
                "postcondition": POSTCONDITION, "timeout_seconds": 8},),
    )


class AppiumLabTests(unittest.TestCase):
    def _observe(self, config: ScopeConfig, client: FakeAppium, *, verified: list[bool] | None = None):
        identity = SimpleNamespace(package_id=LAB_PACKAGE, signature_verified=True, sha256="a" * 64)
        verifications = iter(verified if verified is not None else [True, True])
        with (patch("harness.appium_lab.inspect_apk", return_value=identity),
              patch("harness.appium_lab.verify_installed_apk",
                    side_effect=lambda *_args: {"verified": next(verifications)}),
              patch("harness.appium_lab.ADBDevice", FakeDevice),
              patch("harness.appium_lab.DeviceLease", FakeLease),
              patch("harness.appium_lab.AppiumAdapter", return_value=client),
              patch("harness.appium_lab.load_workflow", return_value=workflow())):
            return observe_synthetic_ui(config, server_url="http://127.0.0.1:4723")

    def test_scope_rejects_non_lab_package_and_physical_device(self):
        with tempfile.TemporaryDirectory() as directory:
            valid = scope(Path(directory))
            _validate_scope(valid)
            for changed in (
                {"package_id": "com.example.target"},
                {"build_variant": "FULL"},
                {"allowed_packages": (LAB_PACKAGE, "com.example.other")},
                {"device_serial": "R1234"},
            ):
                with self.subTest(changed=changed), self.assertRaises(AppiumLabError):
                    _validate_scope(replace(valid, **changed))

    def test_success_persists_metadata_only_and_null_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FakeAppium()
            result = self._observe(scope(Path(directory)), client)
            self.assertEqual(result.status, "OBSERVED")
            self.assertEqual(result.validation_kind, "UI_OBSERVATION")
            self.assertIsNone(result.security_verdict)
            self.assertTrue(client.tapped)
            self.assertTrue(client.closed)
            self.assertTrue(result.installed_identity_before)
            self.assertTrue(result.installed_identity_after)
            self.assertTrue(result.postcondition_observed)
            stored = Path(result.metadata_path).read_text(encoding="utf-8")
            self.assertEqual(json.loads(stored), result.to_dict())
            inventory = list_tool_observations(scope(Path(directory)))
            self.assertEqual(inventory["invalid_count"], 0)
            self.assertEqual(len(inventory["entries"]), 1)
            self.assertEqual(inventory["entries"][0]["tool"], "appium")
            self.assertNotIn("<hierarchy", stored)
            self.assertNotIn("SECURE_DONE", stored)
            self.assertNotIn("fixture-session", stored)
            self.assertEqual(len(result.page_before_sha256 or ""), 64)

    def test_unverified_installed_apk_blocks_appium_session(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FakeAppium()
            result = self._observe(scope(Path(directory)), client, verified=[False, False])
            self.assertEqual(result.status, "INCONCLUSIVE")
            self.assertEqual(result.reason_code, "INSTALLED_APK_UNVERIFIED")
            self.assertFalse(client.opened)
            self.assertFalse(client.tapped)
            self.assertIsNone(result.security_verdict)

    def test_foreign_clickable_overlay_blocks_tap(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FakeAppium(overlay=True)
            result = self._observe(scope(Path(directory)), client)
            self.assertEqual(result.status, "INCONCLUSIVE")
            self.assertFalse(client.tapped)
            self.assertTrue(client.closed)

    def test_stale_postcondition_blocks_ineffective_tap(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FakeAppium(stale=True)
            result = self._observe(scope(Path(directory)), client)
            self.assertEqual(result.status, "INCONCLUSIVE")
            self.assertFalse(client.tapped)
            self.assertFalse(result.postcondition_observed)

    def test_linked_metadata_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            config = scope(Path(directory))
            linked = (config.evidence_root / "tool-observations").resolve()
            with patch("harness.appium_lab._is_link", side_effect=lambda path: path.resolve() == linked):
                with self.assertRaises(AppiumLabError):
                    self._observe(config, FakeAppium())

    def test_server_error_is_redacted_from_record(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FakeAppium(error=True)
            result = self._observe(scope(Path(directory)), client)
            self.assertEqual(result.status, "INCONCLUSIVE")
            self.assertEqual(result.reason_code, "APPIUM_OR_UI_ERROR_REDACTED")
            self.assertTrue(client.closed)
            self.assertNotIn("never-retain", Path(result.metadata_path).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
