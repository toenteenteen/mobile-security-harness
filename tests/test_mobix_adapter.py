"""Mobix traffic imports keep exact host scope and discard secret values."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness.config import ScopeConfig
from harness.mobix_adapter import MobixError, _import_feed, _safe_path, analyze_mobix_capture


class MobixImportTests(unittest.TestCase):
    def test_candidate_import_keeps_types_without_values(self) -> None:
        with TemporaryDirectory() as directory:
            feed = Path(directory) / "flows.jsonl"
            feed.write_text(json.dumps({
                "i": 1, "host": "api.lab.test", "method": "GET",
                "path": "/v1/users/7654321", "flag_types": ["apikey_field"],
                "idor_candidates": ["path:7654321"],
                "req_headers": {"authorization": "Bearer sensitive-token"},
                "req_body": '{"pin":"secret-pin"}',
            }) + "\n", encoding="utf-8")
            flows, count, truncated, candidates = _import_feed(
                feed, frozenset({"api.lab.test"}))
            self.assertEqual((flows, count, truncated), (1, 2, False))
            self.assertEqual({item["type"] for item in candidates},
                             {"apikey_field", "idor_candidate"})
            self.assertTrue(all(item["path"] == "/v1/users/{id}" for item in candidates))
            public = json.dumps(candidates)
            self.assertNotIn("sensitive-token", public)
            self.assertNotIn("secret-pin", public)
            self.assertNotIn("7654321", public)

    def test_suffix_host_cannot_enter_scope(self) -> None:
        with TemporaryDirectory() as directory:
            feed = Path(directory) / "flows.jsonl"
            feed.write_text(json.dumps({
                "i": 1, "host": "api.lab.test.attacker.example", "method": "GET",
                "path": "/v1", "flag_types": [], "idor_candidates": [],
            }) + "\n", encoding="utf-8")
            with self.assertRaises(MobixError):
                _import_feed(feed, frozenset({"api.lab.test"}))

    def test_unusual_paths_are_redacted(self) -> None:
        self.assertEqual(_safe_path("/v1/%2fprivate"), "/_redacted")
        self.assertEqual(_safe_path("/v1/user@example.com"), "/_redacted")
        self.assertEqual(_safe_path("/v1/users/alice"), "/v1/users/{id}")
        self.assertEqual(_safe_path("/api/v1/custom-endpoint"), "/api/v1/{id}")

    def test_unreviewed_upstream_script_is_rejected_before_execution(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            flow = root / "capture.mitm"
            flow.write_bytes(b"synthetic capture placeholder")
            scripts = root / "mobix" / "scripts"
            scripts.mkdir(parents=True)
            (scripts / "mpfeed.py").write_text("print('unreviewed')\n", encoding="utf-8")
            package = "com.example.harnesslab"
            scope = ScopeConfig("mobix-pin-test", "authorized lab", root / "app.apk",
                                package, "LAB", "offline", (package,), ("api.lab.test",),
                                root / "workflow.json", root / "evidence", root / "scope.json")
            with self.assertRaisesRegex(MobixError, "differs from the reviewed upstream pin"):
                analyze_mobix_capture(scope, flow_path=flow, input_root=root,
                                      mobix_root=root / "mobix")


if __name__ == "__main__":
    unittest.main()
