"""Manifest parsing and scope gates for the local mobile workbench."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from harness.config import ScopeConfig
from harness.device import ADBDevice, DeviceError
from harness.mobile_workbench import (
    WorkbenchError, _manifest_components, _match_deep_link, _permission_grants,
    execute_action, collect_inventory,
)


XMLTREE = """
  E: manifest (line=1)
    A: package="com.example.bank" (Raw: "com.example.bank")
      E: uses-permission (line=2)
        A: android:name="android.permission.CAMERA" (Raw: "android.permission.CAMERA")
      E: application (line=3)
          E: activity (line=4)
            A: android:name=".EntryActivity" (Raw: ".EntryActivity")
            A: android:exported=true
              E: intent-filter (line=5)
                  E: action (line=6)
                    A: android:name="android.intent.action.VIEW" (Raw: "android.intent.action.VIEW")
                  E: category (line=7)
                    A: android:name="android.intent.category.BROWSABLE" (Raw: "android.intent.category.BROWSABLE")
                  E: category (line=7)
                    A: android:name="android.intent.category.DEFAULT" (Raw: "android.intent.category.DEFAULT")
                  E: data (line=8)
                    A: android:scheme="https" (Raw: "https")
                    A: android:host="uat.example" (Raw: "uat.example")
                    A: android:pathPrefix="/pay" (Raw: "/pay")
          E: activity (line=9)
            A: android:name=".PrivateActivity" (Raw: ".PrivateActivity")
            A: android:exported=false
          E: provider (line=10)
            A: android:name=".DataProvider" (Raw: ".DataProvider")
            A: android:exported=true
"""


def config_for(root: Path) -> ScopeConfig:
    return ScopeConfig(
        "authorized-uat", "recorded authorization", root / "app.apk", "com.example.bank",
        "FULL", "emulator-5554", ("com.example.bank",), ("uat.example",),
        root / "workflow.json", root / "evidence", root / "config.json",
    )


class MobileWorkbenchTests(unittest.TestCase):
    def test_inventory_exposes_compiled_network_config_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            artifact = SimpleNamespace(
                sha256="a" * 64, package_id=config.package_id, signature_verified=True,
                version_name="1", version_code="1", min_sdk="26", target_sdk="29",
                signer_sha256="b" * 64,
            )
            manifest = {
                "artifact_sha256": artifact.sha256, "manifest_dump": XMLTREE,
                "manifest_dump_sha256": "c" * 64, "collector": {"version": "test"},
                "network_security_config_declared": True,
                "network_security_config": {
                    "status": "PARSED", "review_candidates": [
                        {"kind": "CLEARTEXT_PERMITTED", "scope": "base-config"},
                        {"kind": "USER_CA_TRUST", "scope": "base-config"},
                    ], "security_verdict": None,
                },
                "checks": [],
            }
            with patch("harness.mobile_workbench.inspect_apk", return_value=artifact), \
                 patch("harness.mobile_workbench.inspect_manifest_flags", return_value=manifest), \
                 patch("harness.mobile_workbench.sha256_file", return_value=artifact.sha256), \
                 patch("harness.mobile_workbench._obfuscation", return_value={"state": "UNKNOWN"}):
                result = collect_inventory(config, include_device=False)
            self.assertEqual(result["network_security_config"]["status"], "PARSED")
            self.assertTrue({"NSC_CLEARTEXT_PERMITTED", "NSC_USER_CA_TRUST"}
                            <= {item["id"] for item in result["candidates"]})
            self.assertIsNone(result["security_verdict"])

    def test_foreground_parser_accepts_android_activity_colon_and_equals(self) -> None:
        for separator in (": ", "="):
            with self.subTest(separator=separator):
                state = (f"mResumedActivity{separator}ActivityRecord{{dd85af3 u0 "
                         "com.example.bank/.EntryActivity t7}")
                device = SimpleNamespace(command=lambda *args, **kwargs: state.encode())
                self.assertEqual(ADBDevice.foreground_package(device), "com.example.bank")
        ambiguous = ("mResumedActivity: ActivityRecord{a u0 com.example.bank/.EntryActivity t7}\n"
                     "mResumedActivity: ActivityRecord{b u0 com.other/.Home t8}")
        device = SimpleNamespace(command=lambda *args, **kwargs: ambiguous.encode())
        with self.assertRaisesRegex(DeviceError, "Ambiguous foreground package"):
            ADBDevice.foreground_package(device)

    def test_component_action_recognizes_colon_resumed_activity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            components = _manifest_components(XMLTREE, config.package_id, config.allowed_hosts)[0]
            inventory = {"artifact": {"sha256": "a" * 64}, "components": components}
            phase = {"started": False}

            def command(*args, **kwargs):
                if args[:3] == ("shell", "dumpsys", "activity"):
                    package = config.package_id if phase["started"] else "com.android.launcher3"
                    return (f"mResumedActivity: ActivityRecord{{dd85af3 u0 "
                            f"{package}/.EntryActivity t7}}").encode()
                if args[:3] == ("shell", "am", "start"):
                    phase["started"] = True
                    return b"Status: ok\nActivity: com.example.bank/.EntryActivity\n"
                raise AssertionError(args)

            device = SimpleNamespace(adb="adb", serial=config.device_serial,
                                     ensure_online=lambda: None, command=command)
            device.foreground_package = lambda: ADBDevice.foreground_package(device)
            artifact = SimpleNamespace(sha256="a" * 64, package_id=config.package_id,
                                       signature_verified=True)
            with patch("harness.mobile_workbench.collect_inventory", return_value=inventory), \
                 patch("harness.mobile_workbench.ADBDevice", return_value=device), \
                 patch("harness.mobile_workbench.inspect_apk", return_value=artifact), \
                 patch("harness.mobile_workbench.verify_installed_apk", return_value={"verified": True}):
                result = execute_action(config, kind="activity",
                                        target="com.example.bank.EntryActivity",
                                        expected_artifact_sha256="a" * 64)
            self.assertEqual(result["foreground_before"], "OTHER")
            self.assertEqual(result["foreground_after"], "IN_SCOPE")
            self.assertEqual(result["intent_resolution"], "MATCHED")
            self.assertEqual(result["execution_state"], "COMPLETED")
            self.assertTrue(result["postcondition_observed"])

    def test_action_and_category_limits_are_visible_per_filter(self) -> None:
        extras = "".join(
            f'                  E: action (line=60)\n'
            f'                    A: android:name="com.example.EXTRA{i}" (Raw: "com.example.EXTRA{i}")\n'
            for i in range(30)
        ) + "".join(
            f'                  E: category (line=61)\n'
            f'                    A: android:name="com.example.CATEGORY{i}" (Raw: "com.example.CATEGORY{i}")\n'
            for i in range(30)
        )
        expanded = XMLTREE.replace("                  E: data (line=8)",
                                   extras + "                  E: data (line=8)")
        components, truncation = _manifest_components(expanded, "com.example.bank",
                                                      ("uat.example",))
        intent_filter = components["activities"][0]["intent_filters"][0]
        self.assertEqual(intent_filter["actions_truncated"], 1)
        self.assertEqual(intent_filter["categories_truncated"], 2)
        self.assertEqual(len(intent_filter["actions"]), 30)
        self.assertEqual(len(intent_filter["categories"]), 30)
        self.assertTrue(truncation["deep_links_incomplete"])
        self.assertIsNone(truncation["deep_links"])

    def test_unique_link_enumeration_is_capped_with_unknown_exact_omissions(self) -> None:
        combined = (
            '                  E: data (line=8)\n'
            '                    A: android:scheme="https" (Raw: "https")\n'
            '                    A: android:host="uat.example" (Raw: "uat.example")\n'
            '                    A: android:pathPrefix="/pay" (Raw: "/pay")'
        )
        entries = []
        for scheme in ("http", "https"):
            entries.append(f'                  E: data (line=8)\n'
                           f'                    A: android:scheme="{scheme}" (Raw: "{scheme}")\n')
        for index in range(14):
            host = f"h{index}.uat.example"
            entries.append(f'                  E: data (line=8)\n'
                           f'                    A: android:host="{host}" (Raw: "{host}")\n')
            path = f"/p{index}"
            entries.append(f'                  E: data (line=8)\n'
                           f'                    A: android:pathPrefix="{path}" (Raw: "{path}")\n')
        manifest = XMLTREE.replace(combined, "".join(entries).rstrip("\n"))
        components, truncation = _manifest_components(manifest, "com.example.bank",
                                                      ("uat.example",))
        self.assertEqual(len(components["deep_links"]), 200)
        self.assertIsNone(truncation["deep_links"])
        self.assertEqual(truncation["deep_links_omitted_at_least"], 1)
        self.assertTrue(truncation["deep_links_incomplete"])
        self.assertEqual(truncation["deep_link_combinations_checked"], 392)

    def test_duplicate_filter_can_enable_link_without_false_truncation(self) -> None:
        pattern_only = XMLTREE.replace(
            'A: android:pathPrefix="/pay" (Raw: "/pay")',
            'A: android:pathPattern=".*" (Raw: ".*")',
        )
        first, first_truncation = _manifest_components(pattern_only, "com.example.bank",
                                                       ("uat.example",))
        self.assertFalse(first["deep_links"][0]["action_allowed"])
        self.assertEqual(first_truncation["deep_links"], 0)
        complete_filter = (
            '              E: intent-filter (line=50)\n'
            '                  E: action (line=51)\n'
            '                    A: android:name="android.intent.action.VIEW" (Raw: "android.intent.action.VIEW")\n'
            '                  E: category (line=52)\n'
            '                    A: android:name="android.intent.category.BROWSABLE" (Raw: "android.intent.category.BROWSABLE")\n'
            '                  E: category (line=53)\n'
            '                    A: android:name="android.intent.category.DEFAULT" (Raw: "android.intent.category.DEFAULT")\n'
            '                  E: data (line=54)\n'
            '                    A: android:scheme="https" (Raw: "https")\n'
            '                    A: android:host="uat.example" (Raw: "uat.example")\n'
        )
        manifest = pattern_only.replace("          E: activity (line=9)",
                                        complete_filter + "          E: activity (line=9)")
        components, truncation = _manifest_components(manifest, "com.example.bank",
                                                      ("uat.example",))
        self.assertEqual(len(components["deep_links"]), 1)
        self.assertTrue(components["deep_links"][0]["action_allowed"])
        self.assertEqual(truncation["deep_links"], 0)
        self.assertEqual(truncation["deep_links_omitted_at_least"], 0)
        self.assertFalse(truncation["deep_links_incomplete"])

    def test_truncated_activity_filters_mark_deep_link_inventory_incomplete(self) -> None:
        extra_filters = "              E: intent-filter (line=42)\n" * 30
        expanded = XMLTREE.replace("          E: activity (line=9)",
                                   extra_filters + "          E: activity (line=9)")
        self.assertNotEqual(expanded, XMLTREE)
        components, truncation = _manifest_components(expanded, "com.example.bank",
                                                      ("uat.example",))
        self.assertEqual(len(components["activities"][0]["intent_filters"]), 30)
        self.assertEqual(components["activities"][0]["intent_filters_truncated"], 1)
        self.assertTrue(truncation["deep_links_incomplete"])

    def test_data_siblings_merge_into_one_intent_filter(self) -> None:
        combined = (
            '                  E: data (line=8)\n'
            '                    A: android:scheme="https" (Raw: "https")\n'
            '                    A: android:host="uat.example" (Raw: "uat.example")\n'
            '                    A: android:pathPrefix="/pay" (Raw: "/pay")'
        )
        split = (
            '                  E: data (line=8)\n'
            '                    A: android:scheme="https" (Raw: "https")\n'
            '                  E: data (line=8)\n'
            '                    A: android:host="uat.example" (Raw: "uat.example")\n'
            '                  E: data (line=8)\n'
            '                    A: android:pathPrefix="/pay" (Raw: "/pay")'
        )
        self.assertIn(combined, XMLTREE)
        links = _manifest_components(XMLTREE.replace(combined, split), "com.example.bank",
                                     ("uat.example",))[0]["deep_links"]
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["uri_pattern"], "https://uat.example/pay")
        self.assertTrue(links[0]["action_allowed"])

    def test_runtime_permission_parser_limits_output_to_declared_names(self) -> None:
        device = SimpleNamespace(command=lambda *args, **kwargs:
                                 b"runtime permissions:\n"
                                 b"  android.permission.CAMERA: granted=false, flags=[ USER_SET ]\n"
                                 b"  android.permission.SECRET: granted=true, flags=[ confidential ]\n")
        self.assertEqual(
            _permission_grants(device, "com.example.bank",
                               {"android.permission.CAMERA", "android.permission.LOCATION"}),
            [{"name": "android.permission.CAMERA", "granted": False},
             {"name": "android.permission.LOCATION", "granted": None}],
        )

    def test_compiled_manifest_inventory_and_declared_link(self) -> None:
        components, truncated = _manifest_components(
            XMLTREE, "com.example.bank", ("uat.example",)
        )
        self.assertEqual(components["permissions"],
                         [{"name": "android.permission.CAMERA", "max_sdk_version": None,
                           "granted": None, "runtime_state": "UNKNOWN"}])
        self.assertEqual([item["launchable"] for item in components["activities"]],
                         [True, False])
        self.assertEqual(components["deep_links"][0]["uri_pattern"],
                         "https://uat.example/pay")
        self.assertTrue(components["deep_links"][0]["action_allowed"])
        self.assertEqual(components["providers"][0]["exported"], True)
        self.assertEqual(truncated["activities"], 0)
        self.assertFalse(_manifest_components(XMLTREE, "com.example.bank", ())[0]
                         ["deep_links"][0]["action_allowed"])
        with self.assertRaisesRegex(WorkbenchError, "package differs"):
            _manifest_components(XMLTREE, "com.other", ("uat.example",))

    def test_deep_link_requires_declared_host_path_and_no_secret_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            links = _manifest_components(XMLTREE, config.package_id, config.allowed_hosts)[0]["deep_links"]
            self.assertEqual(_match_deep_link("https://uat.example/pay/start", links, config)["activity"],
                             "com.example.bank.EntryActivity")
            for candidate in (
                "https://outside.example/pay/start", "https://uat.example/other",
                "https://uat.example/pay?token=secret", "https://uat.example/pay;reboot",
                "https://user:password@uat.example/pay", "https://uat.example/pay#token",
            ):
                with self.subTest(candidate=candidate), self.assertRaises(WorkbenchError):
                    _match_deep_link(candidate, links, config)

    def test_action_rejects_undeclared_component_before_adb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            components = _manifest_components(XMLTREE, config.package_id, config.allowed_hosts)[0]
            inventory = {"artifact": {"sha256": "a" * 64}, "components": components}
            with patch("harness.mobile_workbench.collect_inventory", return_value=inventory), \
                 patch("harness.mobile_workbench.ADBDevice") as adb:
                with self.assertRaisesRegex(WorkbenchError, "not one exported"):
                    execute_action(config, kind="activity", target="com.example.bank.PrivateActivity",
                                   expected_artifact_sha256="a" * 64)
                with self.assertRaisesRegex(WorkbenchError, "changed"):
                    execute_action(config, kind="activity", target="com.example.bank.EntryActivity",
                                   expected_artifact_sha256="b" * 64)
                adb.assert_not_called()

    def test_action_rechecks_installed_bytes_and_sanitizes_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            components = _manifest_components(XMLTREE, config.package_id, config.allowed_hosts)[0]
            inventory = {"artifact": {"sha256": "a" * 64}, "components": components}
            device = SimpleNamespace(adb="adb", serial=config.device_serial)
            commands: list[tuple[str, ...]] = []
            device.ensure_online = lambda: None
            device.foreground_package = lambda: config.package_id
            device.command = lambda *args, **kwargs: commands.append(args) or (
                b"Status: ok\nActivity: com.example.bank/.EntryActivity\nprivate token=never return"
            )
            artifact = SimpleNamespace(sha256="a" * 64, package_id=config.package_id,
                                       signature_verified=True)
            with patch("harness.mobile_workbench.collect_inventory", return_value=inventory), \
                 patch("harness.mobile_workbench.ADBDevice", return_value=device), \
                 patch("harness.mobile_workbench.inspect_apk", return_value=artifact), \
                 patch("harness.mobile_workbench.verify_installed_apk", return_value={"verified": False}):
                with self.assertRaisesRegex(WorkbenchError, "Installed APK bytes"):
                    execute_action(config, kind="activity", target="com.example.bank.EntryActivity",
                                   expected_artifact_sha256="a" * 64)
                self.assertEqual(commands, [])
            with patch("harness.mobile_workbench.collect_inventory", return_value=inventory), \
                 patch("harness.mobile_workbench.ADBDevice", return_value=device), \
                 patch("harness.mobile_workbench.inspect_apk", return_value=artifact), \
                 patch("harness.mobile_workbench.verify_installed_apk", return_value={"verified": True}):
                result = execute_action(config, kind="deeplink", target="https://uat.example/pay/start",
                                        expected_artifact_sha256="a" * 64)
                device.command = lambda *args, **kwargs: b"Status: ok\n"
                no_resolution = execute_action(config, kind="deeplink",
                                               target="https://uat.example/pay/start",
                                               expected_artifact_sha256="a" * 64)
            self.assertEqual(result["execution_state"], "COMPLETED")
            self.assertEqual(result["intent_resolution"], "MATCHED")
            self.assertEqual(result["postcondition_kind"],
                             "PACKAGE_FOREGROUND_AND_ACTIVITY_RESOLUTION")
            self.assertEqual(no_resolution["intent_resolution"], "NOT_REPORTED")
            self.assertEqual(no_resolution["execution_state"], "BLOCKED")
            self.assertIsNone(result["security_verdict"])
            self.assertEqual(result["target_display"], "https://uat.example/[path redacted]")
            self.assertNotIn("private token", str(result))
            self.assertEqual(commands[0][-2:], ("-p", "com.example.bank"))
            self.assertNotIn("-n", commands[0])

    def test_nested_activity_name_is_quoted_for_remote_adb_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            nested = "com.example.bank.Outer$Inner"
            inventory = {"artifact": {"sha256": "a" * 64},
                         "components": {"activities": [{"name": nested, "launchable": True}]}}
            device = SimpleNamespace(adb="adb", serial=config.device_serial)
            calls: list[tuple[str, ...]] = []
            device.ensure_online = lambda: None
            device.foreground_package = lambda: config.package_id
            device.command = lambda *args, **kwargs: calls.append(args) or (
                b"Status: ok\nActivity: com.example.bank/.Outer$Inner\n"
            )
            artifact = SimpleNamespace(sha256="a" * 64, package_id=config.package_id,
                                       signature_verified=True)
            with patch("harness.mobile_workbench.collect_inventory", return_value=inventory), \
                 patch("harness.mobile_workbench.ADBDevice", return_value=device), \
                 patch("harness.mobile_workbench.inspect_apk", return_value=artifact), \
                 patch("harness.mobile_workbench.verify_installed_apk", return_value={"verified": True}):
                result = execute_action(config, kind="activity", target=nested,
                                        expected_artifact_sha256="a" * 64)
            self.assertEqual(calls[0][-2:],
                             ("-n", "'com.example.bank/com.example.bank.Outer$Inner'"))
            self.assertEqual(result["intent_resolution"], "MATCHED")
            self.assertEqual(result["execution_state"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
