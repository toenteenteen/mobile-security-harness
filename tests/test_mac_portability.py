"""Host-local Android SDK discovery must work with macOS and Windows SDK layouts."""

from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from harness.device import DeviceError, adb_path
from harness.doctor import diagnose
from harness.mobsf_adapter import MobSFError, _read_confined


class AndroidToolDiscoveryTests(unittest.TestCase):
    def test_explicit_sdk_platform_tools_adb_is_used_without_path_entry(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            tool = root / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
            tool.parent.mkdir()
            tool.write_bytes(b"fixture")
            with (patch.dict(os.environ, {"ANDROID_SDK_ROOT": str(root)}, clear=True),
                  patch("harness.device.os.access", return_value=True),
                  patch("harness.device.shutil.which") as which):
                self.assertEqual(adb_path(), str(tool.resolve()))
                which.assert_not_called()

    def test_invalid_explicit_sdk_does_not_silently_use_another_adb(self) -> None:
        with TemporaryDirectory() as temporary:
            with (patch.dict(os.environ, {"ANDROID_SDK_ROOT": temporary}, clear=True),
                  patch("harness.device.shutil.which", return_value="/some/other/adb") as which):
                with self.assertRaisesRegex(DeviceError, "platform-tools adb is missing"):
                    adb_path()
                which.assert_not_called()

    def test_path_adb_works_when_no_sdk_root_is_configured(self) -> None:
        with (patch.dict(os.environ, {}, clear=True),
              patch("harness.device.shutil.which", return_value="/opt/android/platform-tools/adb")):
            self.assertEqual(adb_path(), "/opt/android/platform-tools/adb")

    def test_doctor_reports_local_availability_without_claiming_validation(self) -> None:
        def version(executable: str, _arguments: tuple[str, ...]) -> dict:
            return {"available": True, "path": executable, "version": "fixture"}

        with (patch("harness.doctor.adb_path", return_value="/opt/android/platform-tools/adb"),
              patch("harness.doctor._version", side_effect=version),
              patch("harness.doctor.sdk_root", side_effect=RuntimeError("SDK not configured")),
              patch("harness.doctor.discover_devices", return_value=[
                  {"serial": "emulator-5554", "state": "device", "details": []},
              ])):
            report = diagnose()
        self.assertEqual(report["tools"]["adb"]["path"], "/opt/android/platform-tools/adb")
        self.assertTrue(report["capabilities"]["adb_ui"])
        self.assertEqual(report["maturity"]["adb_ui"], "DEVICE_AVAILABLE_NOT_VALIDATED")

    def test_mobsf_accepts_canonical_ancestor_alias_but_rejects_leaf_link(self) -> None:
        with TemporaryDirectory() as temporary:
            base = Path(temporary)
            canonical_parent = base / "private" / "var"
            canonical_root = canonical_parent / "reports"
            canonical_root.mkdir(parents=True)
            alias = base / "var"
            try:
                os.symlink(canonical_parent, alias, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Host does not permit directory symlink creation")
            report = alias / "reports" / "scan.json"
            report.write_bytes(b"{\"synthetic\": true}")
            self.assertEqual(_read_confined(report, alias / "reports", 1024, ".json"),
                             b"{\"synthetic\": true}")
            outside = base / "outside.json"
            outside.write_bytes(b"outside")
            leaf = alias / "reports" / "linked.json"
            os.symlink(outside, leaf)
            with self.assertRaises(MobSFError):
                _read_confined(leaf, alias / "reports", 1024, ".json")


if __name__ == "__main__":
    unittest.main()
