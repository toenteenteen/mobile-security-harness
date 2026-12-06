"""CLI integration dispatch keeps the selected scope and observation status."""

from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from harness.__main__ import main


class ToolCLITests(unittest.TestCase):
    def test_scoped_mobsf_path_uses_selected_config(self) -> None:
        output = StringIO()
        imported = SimpleNamespace(to_dict=lambda: {"observation": {
            "validation_kind": "IMPORT", "security_verdict": None}})
        with patch("harness.config.load_config", return_value="approved-scope") as load, \
             patch("harness.mobsf_adapter.scan_scoped_apk", return_value=imported) as scan, \
             redirect_stdout(output):
            code = main(["tools", "mobsf", "--config", "scope.json", "--url",
                         "http://127.0.0.1:8000", "--key-env", "MOBSF_API_KEY",
                         "--allow-upload"])
        self.assertEqual(code, 0)
        load.assert_called_once_with(Path("scope.json"))
        self.assertEqual(scan.call_args.args[0], "approved-scope")
        self.assertTrue(scan.call_args.args[1].allow_upload)
        self.assertIsNone(json.loads(output.getvalue())["observation"]["security_verdict"])

    def test_appium_observation_dispatches_lab_scope_and_loopback(self) -> None:
        output = StringIO()
        observation = SimpleNamespace(status="OBSERVED", to_dict=lambda: {
            "status": "OBSERVED", "security_verdict": None})
        with patch("harness.config.load_config", return_value="approved-scope") as load, \
             patch("harness.appium_lab.observe_synthetic_ui", return_value=observation) as observe, \
             redirect_stdout(output):
            code = main(["tools", "appium", "--config", "scope.json",
                         "--url", "http://127.0.0.1:4725"])
        self.assertEqual(code, 0)
        load.assert_called_once_with(Path("scope.json"))
        observe.assert_called_once_with("approved-scope", server_url="http://127.0.0.1:4725")
        self.assertIsNone(json.loads(output.getvalue())["security_verdict"])

    def test_frida_inconclusive_returns_two_and_records_metadata(self) -> None:
        output = StringIO()
        observation = SimpleNamespace(status="INCONCLUSIVE", to_dict=lambda: {
            "status": "INCONCLUSIVE", "security_verdict": None,
            "cleanup_error": "raw adb output must not reach CLI"})
        with patch("harness.config.load_config", return_value="approved-scope"), \
             patch("harness.frida_adapter.observe_synthetic_log", return_value=observation) as observe, \
             patch("harness.tool_observations.save_frida_observation", return_value=Path("record.json")) as save, \
             redirect_stdout(output):
            code = main(["tools", "frida", "--config", "scope.json",
                         "--workflow", "secure_log_control", "--seconds", "10"])
        self.assertEqual(code, 2)
        observe.assert_called_once_with("approved-scope", "secure_log_control", seconds=10)
        save.assert_called_once_with("approved-scope", observation)
        self.assertEqual(json.loads(output.getvalue())["observation_path"], "record.json")
        self.assertNotIn("raw adb output", output.getvalue())


if __name__ == "__main__":
    unittest.main()
