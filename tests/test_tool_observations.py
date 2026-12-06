"""External metadata inventory keeps scope boundaries and null verdicts."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from harness.config import ScopeConfig
from harness.tool_observations import list_tool_observations, save_frida_observation


def _config(root: Path) -> ScopeConfig:
    return ScopeConfig("synthetic-scope", "authorized lab", root / "app.apk",
                       "com.example.harnesslab", "LAB", "emulator-5554",
                       ("com.example.harnesslab",), (), root / "workflows.json",
                       root / "evidence", root / "scope.json")


class ToolObservationTests(unittest.TestCase):
    def test_frida_record_contains_only_bounded_metadata(self) -> None:
        with TemporaryDirectory() as directory:
            config = _config(Path(directory))
            observation = SimpleNamespace(
                validation_kind="INSTRUMENTATION_OBSERVATION", security_verdict=None,
                package_id=config.package_id, device_serial=config.device_serial,
                artifact_sha256="a" * 64, status="INCONCLUSIVE",
                attempt_id="attempt", workflow_complete=False, hook_ready=False,
                hook_events=(), installed_identity_before=True,
                installed_identity_after=True, process_stable=True,
                capture_complete=False, output_sha256="b" * 64,
                reason="untrusted secret text must stay out of metadata",
            )
            path = save_frida_observation(config, observation)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("untrusted secret", raw)
            self.assertIsNone(json.loads(raw)["security_verdict"])
            listed = list_tool_observations(config)
            self.assertEqual(len(listed["entries"]), 1)
            self.assertEqual(listed["entries"][0]["status"], "INCONCLUSIVE")
            self.assertIsNone(listed["security_verdict"])

    def test_cross_scope_and_malformed_records_are_not_exposed(self) -> None:
        with TemporaryDirectory() as directory:
            config = _config(Path(directory))
            folder = config.evidence_root / "tool-observations" / "mobsf"
            folder.mkdir(parents=True)
            record = {"schema_version": 1, "tool": "mobsf", "scope_id": "other",
                      "package_id": config.package_id, "artifact_sha256": "a" * 64,
                      "validation_kind": "IMPORT", "security_verdict": None,
                      "candidate_count": 1, "imported_at_utc": "2026-12-06T00:00:00+00:00"}
            (folder / ("a" * 32 + ".json")).write_text(json.dumps(record), encoding="utf-8")
            (folder / ("b" * 32 + ".json")).write_text("not json", encoding="utf-8")
            listed = list_tool_observations(config)
            self.assertEqual(listed["entries"], [])
            self.assertEqual(listed["invalid_count"], 2)
            record["scope_id"] = config.scope_id
            (folder / ("a" * 32 + ".json")).write_text(json.dumps(record), encoding="utf-8")
            listed = list_tool_observations(config)
            self.assertEqual(len(listed["entries"]), 1)
            self.assertEqual(listed["entries"][0]["candidate_count"], 1)
            self.assertNotIn("scope_id", listed["entries"][0])


if __name__ == "__main__":
    unittest.main()
