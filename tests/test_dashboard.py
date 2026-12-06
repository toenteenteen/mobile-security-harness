"""Read-only dashboard scope and output-escaping checks."""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from uuid import uuid4

from harness.config import ScopeConfig
from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.dashboard import DashboardError, list_run_ids, load_current_report, make_server, render_evidence_metadata, render_index, render_run
from harness.evaluation import AttemptStore, evaluate_log_absence
from harness.evidence import EvidenceContext, EvidenceStore
from harness.runner import _save_plan


def config_for(root: Path) -> ScopeConfig:
    return ScopeConfig("fixture", "recorded", root / "not-used.apk", "com.example.harnesslab", "LAB",
                       "fixture-device", ("com.example.harnesslab",), (), root / "not-used.json",
                       root / "evidence", root / "not-used-config.json")


def one_plan(config: ScopeConfig, run_id: str, *, unit_id: str = "ORG-LAB-LOG-001:secure") -> None:
    unit = AssessmentUnit(unit_id, "ORG-LAB-LOG-001", "secure", "a" * 64,
                          "com.example.harnesslab", "FIXTURE", "WORKFLOW", ("ORG-LAB-LOG-001",),
                          device_serial="fixture-device", workflow="secure_log_control", checkpoint="after_action")
    _save_plan(config, run_id, AssessmentPlan.freeze("fixture-plan", 1, "LOCAL-SYNTHETIC-LAB-v1", (unit,)))


class DashboardTests(unittest.TestCase):
    def test_external_tool_metadata_is_separate_from_gate_and_raw_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            folder = config.evidence_root / "tool-observations" / "mobsf"
            folder.mkdir(parents=True)
            record = {
                "schema_version": 1, "tool": "mobsf", "scope_id": config.scope_id,
                "package_id": config.package_id, "artifact_sha256": "a" * 64,
                "validation_kind": "IMPORT", "security_verdict": None,
                "candidate_count": 2, "imported_at_utc": "2026-12-06T00:00:00+00:00",
                "untrusted_detail": "<script>secret</script>",
            }
            (folder / ("c" * 32 + ".json")).write_text(json.dumps(record), encoding="utf-8")
            html = render_index(config).decode("utf-8")
            self.assertIn("External tool observations", html)
            self.assertIn("Stored scanner and instrumentation metadata", html)
            self.assertIn("MobSF", html)
            self.assertNotIn("<script>secret</script>", html)
            self.assertNotIn("&lt;script&gt;secret&lt;/script&gt;", html)

    def test_run_scope_comes_from_its_frozen_plan_not_viewer_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            run_id = str(uuid4())
            provider_unit = AssessmentUnit(
                "ORG-LAB-IPC-001:secure", "ORG-LAB-IPC-001", "secure", "b" * 64,
                "com.example.harnessplatform", "EMULATOR", "WORKFLOW", ("ORG-LAB-IPC-001",),
                device_serial="provider-emulator", workflow="secure_provider_control",
                checkpoint="after_action",
            )
            _save_plan(config, run_id, AssessmentPlan.freeze(
                "provider-plan", 1, "LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", (provider_unit,)
            ))
            AttemptStore(config.evidence_root.parent / "attempts.sqlite")

            run_html = render_run(config, run_id).decode("utf-8")
            self.assertIn("Frozen plan context", run_html)
            self.assertIn("com.example.harnessplatform", run_html)
            self.assertIn("provider-emulator", run_html)
            self.assertNotIn("com.example.harnesslab", run_html)
            self.assertNotIn("fixture-device", run_html)
            index_html = render_index(config).decode("utf-8")
            self.assertIn("Viewer configuration", index_html)
            self.assertIn("Latest available run gate", index_html)

    def test_run_id_path_and_imported_html_are_confined(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            run_id = str(uuid4())
            one_plan(config, run_id, unit_id="<script>alert(1)</script>")
            AttemptStore(config.evidence_root.parent / "attempts.sqlite")
            html = render_run(config, run_id).decode("utf-8")
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertEqual(list_run_ids(config), [run_id])
            with self.assertRaises(DashboardError):
                load_current_report(config, "../..")
            plan_path = config.evidence_root.parent / "plans" / f"{run_id}.json"
            plan_path.write_text(plan_path.read_text(encoding="utf-8").replace("fixture-plan", "changed-plan"), encoding="utf-8")
            self.assertIn("Unavailable runs", render_index(config).decode("utf-8"))

    def test_evidence_link_shows_metadata_without_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            run_id, attempt_id = str(uuid4()), str(uuid4())
            one_plan(config, run_id)
            context = EvidenceContext(run_id, attempt_id, "ORG-LAB-LOG-001", "secure", "a" * 64,
                                      "com.example.harnesslab", "fixture-device", "secure_log_control", "after_action",
                                      capture_started=True, capture_complete=True, workflow_complete=True,
                                      identity_verified=True)
            store = EvidenceStore(config.evidence_root)
            record = store.capture_text(context, f"I HarnessLab: attempt_id={attempt_id} SECURE_ACTION_DONE\n")
            evaluation = evaluate_log_absence(store, record.evidence_id, context, "SYNTHETIC_SECRET=LAB_ONLY_42")
            AttemptStore(config.evidence_root.parent / "attempts.sqlite").record(context, evaluation)
            run_html = render_run(config, run_id).decode("utf-8")
            self.assertIn(record.evidence_id, run_html)
            metadata = render_evidence_metadata(config, run_id, record.evidence_id).decode("utf-8")
            self.assertIn(record.content_sha256, metadata)
            self.assertNotIn("SECURE_ACTION_DONE", metadata)
            self.assertNotIn("I HarnessLab", metadata)
            with self.assertRaises(DashboardError):
                render_evidence_metadata(config, run_id, "b" * 32)

    def test_http_rejects_foreign_host_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = make_server(config_for(Path(tmp)), 0)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                conn.putrequest("GET", "/", skip_host=True)
                conn.putheader("Host", "evil.example")
                conn.endheaders()
                response = conn.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                conn.close()

                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                conn.putrequest("GET", "/run/../../etc/passwd", skip_host=True)
                conn.putheader("Host", f"127.0.0.1:{server.server_port}")
                conn.endheaders()
                response = conn.getresponse()
                self.assertEqual(response.status, 404)
                response.read()
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
