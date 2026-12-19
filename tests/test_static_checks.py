"""Compiled-manifest parsing and narrow policy verdict tests."""

import os
from pathlib import Path
import unittest

from harness.static_checks import (
    StaticCheckError, _network_config_resource_path, evaluate_manifest_attributes,
    inspect_manifest_flags, parse_application_attributes, parse_network_security_config,
)


ROOT = Path(__file__).resolve().parents[1]
LAB_APK = ROOT / "lab" / "artifacts" / "harness-lab.apk"
XMLTREE = """N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
      E: application (line=6)
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=false
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=true
        A: http://schemas.android.com/apk/res/android:usesCleartextTraffic(0x010104ec)=(type 0x12)0x0
          E: activity (line=8)
            A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=true
"""


class StaticChecksTests(unittest.TestCase):
    def test_secure_insecure_and_nested_component_is_ignored(self):
        attributes = parse_application_attributes(XMLTREE)
        self.assertEqual(attributes["debuggable"], ["false"])
        checks = evaluate_manifest_attributes(attributes, {
            "debuggable": False, "allowBackup": False, "usesCleartextTraffic": False,
        }, target_sdk="35")
        self.assertEqual({item["attribute"]: item["verdict"] for item in checks}, {
            "debuggable": "PASS", "allowBackup": "FAIL", "usesCleartextTraffic": "PASS",
        })
        self.assertTrue(all(item["masvs_control_verdict"] is None for item in checks))
        self.assertTrue(all(item["dimension"] == "ARTIFACT" for item in checks))

    def test_missing_policy_and_missing_attributes_remain_inconclusive(self):
        attributes = parse_application_attributes("  E: manifest\n    E: application\n      A: android:debuggable=false\n")
        without_policy = evaluate_manifest_attributes(attributes, None, target_sdk="35")
        self.assertTrue(all(item["verdict"] == "INCONCLUSIVE" for item in without_policy))
        with_policy = evaluate_manifest_attributes(attributes, {
            "debuggable": False, "allowBackup": False, "usesCleartextTraffic": False,
        }, target_sdk="35")
        self.assertEqual([item["verdict"] for item in with_policy], ["PASS", "INCONCLUSIVE", "INCONCLUSIVE"])

    def test_network_config_and_target_api_38_block_cleartext_conclusion(self):
        attributes = parse_application_attributes(
            "  E: manifest\n    E: application\n"
            "      A: android:usesCleartextTraffic=false\n"
            "      A: android:networkSecurityConfig=@0x7f010001\n"
        )
        checks = evaluate_manifest_attributes(attributes, {"usesCleartextTraffic": False}, target_sdk="35")
        self.assertEqual(checks[2]["verdict"], "INCONCLUSIVE")
        checks = evaluate_manifest_attributes(attributes, {"usesCleartextTraffic": False}, target_sdk="23")
        self.assertEqual(checks[2]["verdict"], "INCONCLUSIVE")
        checks = evaluate_manifest_attributes({"usesCleartextTraffic": ["false"]},
                                               {"usesCleartextTraffic": False}, target_sdk="38")
        self.assertEqual(checks[2]["verdict"], "INCONCLUSIVE")

    def test_duplicate_and_malformed_values_do_not_pass(self):
        checks = evaluate_manifest_attributes({"debuggable": ["false", "true"],
                                               "allowBackup": ["@0x7f000001"]},
                                              {"debuggable": False, "allowBackup": False}, target_sdk="35")
        self.assertEqual(checks[0]["verdict"], "INCONCLUSIVE")
        self.assertEqual(checks[1]["verdict"], "INCONCLUSIVE")
        with self.assertRaisesRegex(StaticCheckError, "Expected one"):
            parse_application_attributes("  E: manifest\n")
        with self.assertRaisesRegex(StaticCheckError, "Expectations"):
            evaluate_manifest_attributes({}, {"debuggable": 0}, target_sdk="35")
        with self.assertRaisesRegex(StaticCheckError, "Expectations"):
            evaluate_manifest_attributes({}, [], target_sdk="35")

    def test_compiled_network_config_lists_review_candidates_without_security_verdict(self):
        compiled = (
            "E: network-security-config (line=2)\n"
            "    E: base-config (line=3)\n"
            "      A: cleartextTrafficPermitted=true\n"
            "        E: trust-anchors (line=4)\n"
            "            E: certificates (line=5)\n"
            '              A: src="user" (Raw: "user")\n'
            "    E: debug-overrides (line=7)\n"
            "      E: trust-anchors (line=8)\n"
            "        E: certificates (line=9)\n"
            '          A: src="user" (Raw: "user")\n'
        )
        result = parse_network_security_config(compiled)
        self.assertEqual(result["cleartext_declarations"], [{"scope": "base-config", "value": True}])
        self.assertEqual(result["user_trust_anchor_declarations"],
                         [{"scope": "base-config"}, {"scope": "debug-overrides"}])
        self.assertEqual(result["review_candidates"], [
            {"kind": "CLEARTEXT_PERMITTED", "scope": "base-config"},
            {"kind": "USER_CA_TRUST", "scope": "base-config"},
        ])
        self.assertIsNone(result["security_verdict"])

    def test_network_config_false_and_debug_only_user_ca_are_not_candidates(self):
        compiled = (
            "E: network-security-config\n"
            "  E: base-config\n"
            "    A: cleartextTrafficPermitted=false\n"
            "  E: debug-overrides\n"
            "    E: trust-anchors\n"
            "      E: certificates\n"
            '        A: src="user" (Raw: "user")\n'
        )
        result = parse_network_security_config(compiled)
        self.assertEqual(result["review_candidates"], [])

    def test_network_config_resource_must_resolve_to_one_xml_file(self):
        resource_dump = (
            "resource 0x7f130000 xml/security\n"
            "  () (file) res/xml/security.xml type=XML\n"
            "resource 0x7f130001 string/other\n"
            "  () (file) res/xml/other.xml type=XML\n"
        )
        self.assertEqual(_network_config_resource_path(resource_dump, "0x7f130000"),
                         "res/xml/security.xml")
        with self.assertRaisesRegex(StaticCheckError, "no unique XML"):
            _network_config_resource_path(resource_dump.replace(
                "resource 0x7f130001 string/other", "resource 0x7f130000 xml/other"
            ), "0x7f130000")
        with self.assertRaisesRegex(StaticCheckError, "not a Network"):
            parse_network_security_config("E: wrong-root\n")
        with self.assertRaisesRegex(StaticCheckError, "not a boolean"):
            parse_network_security_config(
                "E: network-security-config\n  E: base-config\n    A: cleartextTrafficPermitted=@0x7f000000\n"
            )

    @unittest.skipUnless(LAB_APK.is_file() and os.environ.get("ANDROID_SDK_ROOT"),
                         "Built signed lab APK and Android SDK are required")
    def test_actual_signed_lab_apk_with_pinned_aapt2(self):
        report = inspect_manifest_flags(
            LAB_APK,
            expectations={"debuggable": False, "allowBackup": False,
                          "usesCleartextTraffic": False},
            expected_package="com.example.harnesslab",
        )
        self.assertEqual(report["source_kind"], "STATIC_ARTIFACT")
        self.assertTrue(report["signature_verified"])
        self.assertEqual(report["collector"]["build_tools"], "36.0.0")
        self.assertEqual([item["verdict"] for item in report["checks"]], ["PASS"] * 3)
        self.assertIsNone(report["masvs_control_verdict"])
        with self.assertRaisesRegex(StaticCheckError, "package differs"):
            inspect_manifest_flags(LAB_APK, expected_package="com.example.other")


if __name__ == "__main__":
    unittest.main()
