"""Security boundaries for the optional external MSRF process."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness.config import ScopeConfig
from harness.msrf_adapter import (
    MAX_SCAN_STDOUT_BYTES, MSRFError, _candidates, _json_object,
    _save_observation, run_scoped_msrf_scan,
)


class MSRFAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.scope = ScopeConfig(
            scope_id="synthetic-msrf-scope", authorization="source-controlled lab",
            artifact_path=root / "app.apk", package_id="com.example.lab",
            build_variant="LAB", device_serial="emulator-1",
            allowed_packages=("com.example.lab",), allowed_hosts=(),
            workflow_path=root / "workflow.json", evidence_root=root / "evidence",
            config_path=root / "scope.json",
        )

    def test_candidate_view_redacts_secret_like_titles(self) -> None:
        counts, candidates = _candidates({
            "high": [
                {"title": "Exported Activity", "section": "Manifest Analysis"},
                {"title": "https://example.test/token/7654321", "section": "Code"},
            ],
            "warning": [{"title": "9876543210", "section": "Network"}],
            "info": [],
        })
        self.assertEqual(counts, {"high": 2, "warning": 1, "info": 0})
        self.assertEqual(candidates[0]["title"], "Exported Activity")
        self.assertEqual(candidates[1]["title"], "[redacted]")
        self.assertEqual(candidates[2]["title"], "[redacted]")
        self.assertEqual(len({candidate["id"] for candidate in candidates}), 3)

    def test_persisted_candidate_view_has_null_verdict_and_scope(self) -> None:
        finding = {"id": "a" * 20, "severity": "high",
                   "title": "Exported Activity", "section": "Manifest Analysis"}
        path, selected, truncated = _save_observation(self.scope, {
            "artifact_sha256": "b" * 64, "candidate_count": 1,
            "candidate_counts": {"high": 1, "warning": 0, "info": 0},
            "scan_hash": "c" * 32, "report_sha256": "d" * 64,
        }, [finding])
        data = json.loads(path.read_text())
        self.assertEqual(path.parent.name, "msrf")
        self.assertEqual(data["scope_id"], self.scope.scope_id)
        self.assertEqual(data["candidates"], [finding])
        self.assertEqual(selected, (finding,))
        self.assertFalse(truncated)
        self.assertIsNone(data["security_verdict"])

    def test_progress_output_before_summary_is_bounded_and_parsed(self) -> None:
        progress = b"." * 300_000 + b"100.00%"
        summary = b'{"hash":"' + b"a" * 32 + b'","high":1}'
        parsed = _json_object(progress + summary,
                              limit=MAX_SCAN_STDOUT_BYTES, trailing=True)
        self.assertEqual(parsed["high"], 1)
        with self.assertRaisesRegex(MSRFError, "size limit"):
            _json_object(progress + summary, trailing=True)

    def test_explicit_absolute_executable_required_before_apk_access(self) -> None:
        with self.assertRaisesRegex(MSRFError, "explicit regular absolute path"):
            run_scoped_msrf_scan(self.scope, "msrf")


if __name__ == "__main__":
    unittest.main()
