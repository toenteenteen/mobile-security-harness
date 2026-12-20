"""Scope and presentation checks for the pinned upstream observation layer."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness.agent import AgentError, HarnessTools
from harness.config import ScopeConfig
from harness.dashboard import _tool_observations_panel
from harness.tool_observations import list_tool_observations


def scope(root: Path) -> ScopeConfig:
    return ScopeConfig(
        "upstream-lab", "authorized test", root / "app.apk", "com.example.lab", "LAB",
        "emulator-5554", ("com.example.lab",), ("api.lab.test",),
        root / "workflow.json", root / "evidence", root / "scope.json",
    )


def save_record(config: ScopeConfig, tool: str, candidates: list[dict], **overrides: object) -> None:
    folder = config.evidence_root / "tool-observations" / tool
    folder.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": 1, "tool": tool, "scope_id": config.scope_id,
        "package_id": config.package_id, "artifact_sha256": "a" * 64,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "validation_kind": "IMPORT" if tool == "msrf" else "TRAFFIC_CANDIDATE_IMPORT",
        "security_verdict": None, "status": "IMPORTED",
        "candidate_count": len(candidates), "candidates": candidates,
        **overrides,
    }
    (folder / ("a" * 32 + ".json")).write_text(json.dumps(record), encoding="utf-8")


class UpstreamPresentationTests(unittest.TestCase):
    def test_candidate_previews_are_scoped_and_rendered_without_verdict(self) -> None:
        with TemporaryDirectory() as directory:
            config = scope(Path(directory))
            save_record(config, "msrf", [{
                "id": "rule-1", "severity": "warning", "title": "WebView setting",
                "section": "code",
            }])
            save_record(config, "mobix", [{
                "type": "idor_candidate", "host": "api.lab.test", "path": "/v1/{id}",
            }])
            listed = list_tool_observations(config)
            self.assertEqual({item["tool"] for item in listed["entries"]}, {"msrf", "mobix"})
            self.assertTrue(all(item["security_verdict"] is None for item in listed["entries"]))
            html = _tool_observations_panel(config)
            self.assertIn("MSRF", html)
            self.assertIn("Mobix", html)
            self.assertIn("Review 1 candidates", html)
            self.assertIn("independent verification and PoC", html)

    def test_suffix_host_trap_excludes_record(self) -> None:
        with TemporaryDirectory() as directory:
            config = scope(Path(directory))
            save_record(config, "mobix", [{
                "type": "idor_candidate", "host": "api.lab.test.evil.example", "path": "/v1",
            }])
            listed = list_tool_observations(config)
            self.assertEqual(listed["entries"], [])
            self.assertEqual(listed["invalid_count"], 1)

    def test_mcp_upstream_actions_require_startup_binding(self) -> None:
        server = HarnessTools()
        names = {entry["name"] for entry in server.list_tools()}
        self.assertTrue({"msrf_scan", "mobix_import"}.issubset(names))
        with self.assertRaises(AgentError):
            server.call("msrf_scan", {})
        with self.assertRaises(AgentError):
            server.call("mobix_import", {})


if __name__ == "__main__":
    unittest.main()
