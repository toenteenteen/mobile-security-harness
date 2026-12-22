"""Read-only dashboard scope and output-escaping checks."""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

from harness.config import ScopeConfig
from harness.coverage import AssessmentPlan, AssessmentUnit
from harness.dashboard import DashboardError, list_run_ids, load_current_report, make_server, render_device, render_evidence_metadata, render_index, render_run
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


def inventory_for(config: ScopeConfig) -> dict:
    return {
        "schema_version": 1, "scope_id": config.scope_id, "package_id": config.package_id,
        "collected_at_utc": "2026-12-06T00:00:00+00:00",
        "artifact": {"sha256": "a" * 64, "version_name": "1", "version_code": 1,
                     "min_sdk": 23, "target_sdk": 36, "signer_sha256": "b" * 64,
                     "signature_verified": True},
        "device": {"state": "VERIFIED", "serial": config.device_serial,
                   "model": "Synthetic emulator", "api_level": "34",
                   "installed_identity": {"verified": True},
                   "permission_grants": [{"name": "android.permission.CAMERA", "granted": False}]},
        "components": {
            "activities": [{"name": "com.example.harnesslab.MainActivity", "exported": True,
                            "launchable": True, "permission": None, "intent_filters": []}],
            "deep_links": [{"uri_pattern": "https://lab.example.invalid/harness",
                            "activity": "com.example.harnesslab.MainActivity", "scheme": "https",
                            "host": "lab.example.invalid", "port": None, "path": "/harness",
                            "path_prefix": None, "action_allowed": True}],
            "permissions": [{"name": "android.permission.CAMERA", "max_sdk_version": None}],
            "services": [], "receivers": [], "providers": [],
        },
        "obfuscation": {"state": "UNKNOWN", "tool_hint": None, "signals": [],
                        "confidence": "HEURISTIC_ONLY"},
        "candidates": [{"id": "FLAG_DEBUGGABLE", "title": "Debuggable enabled",
                        "reason": "Review runtime behavior", "status": "REVIEW_REQUIRED",
                        "source": "MANIFEST_DECLARATION"}],
        "truncation": {}, "security_verdict": None,
    }


class DashboardTests(unittest.TestCase):
    def test_loopback_server_bind_skips_reverse_dns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
             patch("socket.getfqdn", side_effect=AssertionError("reverse DNS must not run")):
            with make_server(config_for(Path(tmp)), 0) as server:
                self.assertEqual(server.server_name, "127.0.0.1")
                self.assertGreater(server.server_port, 0)

    def test_api_and_client_panels_validate_evidence_without_exposing_secrets(self) -> None:
        from base64 import b64encode
        from dataclasses import replace
        from hashlib import sha256
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            config = replace(config_for(Path(tmp)), allowed_hosts=("127.0.0.1",))
            store = EvidenceStore(config.evidence_root)
            artifact = SimpleNamespace(signature_verified=True, package_id=config.package_id,
                                       sha256="a" * 64, signer_sha256="b" * 64)

            api_run = str(uuid4())
            response_body = b'{"private":"hidden-response"}'
            exchange = {
                "request": {"method": "GET", "path": "/v1/profile",
                            "headers": {"Authorization": "Bearer hidden-token"},
                            "body_base64": ""},
                "response": {"status": 401, "headers": {},
                             "body_base64": b64encode(response_body).decode("ascii"),
                             "body_sha256": sha256(response_body).hexdigest(),
                             "decoded_body_base64": None},
                "error_code": None,
            }
            api_context = EvidenceContext(
                api_run, "anonymous_denied", "anonymous_denied", "DECLARED_RESPONSE_ASSERTION",
                "a" * 64, config.package_id, None, None, None, source_kind="BACKEND_API",
                collector="urllib.request", collector_version="1", collection_scope="http_exchange",
                control_event="HTTP_RESPONSE", log_tag="HTTP", capture_started=True,
                capture_complete=True, workflow_complete=True, signed_apk_verified=True,
                policy_sha256="c" * 64, policy_scope_id=config.scope_id,
            )
            api_evidence = store.capture_restricted_text(api_context, json.dumps(exchange))
            api_summary = {
                "schema_version": 1, "source_kind": "BACKEND_API", "run_id": api_run,
                "scope_id": config.scope_id, "package_id": config.package_id,
                "artifact_sha256": "a" * 64, "plan_sha256": "c" * 64,
                "base_origin": "http://127.0.0.1:3000",
                "counts": {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 0},
                "cases": [{"case_id": "anonymous_denied", "method": "GET",
                           "path": "/v1/profile", "expected_status": 401,
                           "observed_status": 401, "status_assertion_met": True,
                           "json_assertions": [{"pointer": "/private", "matched": False}],
                           "response_decode_kind": None, "assertion_result": "FAIL",
                           "error_code": None,
                           "response_body_bytes": len(response_body),
                           "restricted_evidence_id": api_evidence.evidence_id,
                           "security_verdict": None}],
                "gate_scope": "DECLARED_API_RESPONSE_ASSERTIONS_ONLY",
                "security_verdict": None,
            }
            api_dir = config.evidence_root / "api-runs"
            api_dir.mkdir()
            api_file = api_dir / f"{api_run}.json"
            api_file.write_text(json.dumps(api_summary), encoding="utf-8")

            client_run, attempt = uuid4().hex, uuid4().hex
            client_context = EvidenceContext(
                client_run, attempt, "CLIENT-LOG-OBS", "present", "a" * 64,
                config.package_id, config.device_serial, "operator_manual",
                "after_observation_window", source_kind="TARGET_APP",
                collector="adb.logcat.app_pid", collector_version="1",
                collection_scope="app_pid_logcat", control_event="MANUAL_WINDOW",
                log_tag="ALL_APP_PID", capture_started=True, capture_complete=True,
                workflow_complete=True, identity_verified=True,
                artifact_signer_sha256="b" * 64, signed_apk_verified=True,
            )
            client_evidence = store.capture_restricted_text(
                client_context, "I Client: hidden-log-token" + chr(10))
            client_summary = {
                "source_kind": "LIVE_CLIENT_OBSERVATION", "scope_id": config.scope_id,
                "observation_mode": "MANUAL_WINDOW", "manual_seconds": 5,
                "run_id": client_run, "attempt_id": attempt,
                "package_id": config.package_id, "device_serial": config.device_serial,
                "artifact_sha256": "a" * 64, "workflow": None, "workflow_sha256": None,
                "workflow_completed": None, "manual_window_completed": True,
                "installed_identity_verified": True, "capture_complete": True,
                "execution_state": "COMPLETED", "log_pattern_sha256": "d" * 64,
                "log_match_count": 1, "expected_log_observation": "present",
                "assertion_met": True, "restricted_evidence_id": client_evidence.evidence_id,
                "security_verdict": None,
            }
            client_dir = config.evidence_root / "client-runs"
            client_dir.mkdir()
            (client_dir / f"{client_run}.json").write_text(json.dumps(client_summary), encoding="utf-8")

            with patch("harness.dashboard.inspect_apk", return_value=artifact):
                html = render_index(config).decode("utf-8")
                self.assertIn("Backend API response checks", html)
                self.assertIn("Client observations", html)
                self.assertIn(api_evidence.evidence_id, html)
                self.assertIn(client_evidence.evidence_id, html)
                self.assertIn("0 pass / 1 fail / 0 inconclusive", html)
                self.assertIn("0 / 1", html)
                self.assertNotIn("hidden-token", html)
                self.assertNotIn("hidden-response", html)
                self.assertNotIn(sha256(response_body).hexdigest(), html)
                self.assertNotIn("hidden-log-token", html)
                self.assertNotIn("Authorization", html)

                api_summary["scope_id"] = "another-scope"
                api_file.write_text(json.dumps(api_summary), encoding="utf-8")
                scoped = render_index(config).decode("utf-8")
                self.assertNotIn(api_evidence.evidence_id, scoped)
                self.assertIn(client_evidence.evidence_id, scoped)
                api_summary["scope_id"] = config.scope_id
                api_file.write_text(json.dumps(api_summary), encoding="utf-8")

                client_raw = config.evidence_root / "restricted" / f"{client_evidence.evidence_id}.txt"
                client_raw.write_text("changed log", encoding="utf-8")
                changed = render_index(config).decode("utf-8")
                self.assertNotIn(client_evidence.evidence_id, changed)
                self.assertIn(api_evidence.evidence_id, changed)

            wrong = SimpleNamespace(signature_verified=True, package_id=config.package_id,
                                    sha256="e" * 64, signer_sha256="b" * 64)
            with patch("harness.dashboard.inspect_apk", return_value=wrong):
                rejected = render_index(config).decode("utf-8")
                self.assertNotIn(api_evidence.evidence_id, rejected)
                self.assertNotIn(client_evidence.evidence_id, rejected)

    def test_api_panel_revalidates_legacy_response_digest_without_exposing_it(self) -> None:
        from base64 import b64encode
        from dataclasses import replace
        from hashlib import sha256
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            config = replace(config_for(Path(tmp)), allowed_hosts=("127.0.0.1",))
            store = EvidenceStore(config.evidence_root)
            artifact = SimpleNamespace(signature_verified=True, package_id=config.package_id,
                                       sha256="a" * 64, signer_sha256="b" * 64)
            body = b'{"secret":"private-api-value"}'
            digest = sha256(body).hexdigest()
            api_dir = config.evidence_root / "api-runs"
            api_dir.mkdir()

            def save_run(*, exchange_digest: str | None = None,
                         summary_digest: str | None = None,
                         summary_path: str = "/v1/probe",
                         status_only: bool = False, legacy_json: bool = False) -> str:
                run_id = str(uuid4())
                case_id = "probe"
                response = {"status": 200, "headers": {},
                            "body_base64": b64encode(body).decode("ascii")}
                if exchange_digest is not None:
                    response["body_sha256"] = exchange_digest
                exchange = {"request": {"method": "GET", "path": "/v1/probe",
                                        "headers": {"Authorization": "Bearer private-api-token"},
                                        "body_base64": ""},
                            "response": response, "error_code": None}
                context = EvidenceContext(
                    run_id, case_id, case_id,
                    "DECLARED_HTTP_STATUS" if status_only else "DECLARED_RESPONSE_ASSERTION",
                    "a" * 64, config.package_id, None, None, None,
                    source_kind="BACKEND_API", collector="urllib.request",
                    collector_version="1", collection_scope="http_exchange",
                    control_event="HTTP_RESPONSE", log_tag="HTTP",
                    capture_started=True, capture_complete=True, workflow_complete=True,
                    signed_apk_verified=True, policy_sha256="c" * 64,
                    policy_scope_id=config.scope_id,
                )
                evidence = store.capture_restricted_text(context, json.dumps(exchange))
                case = {"case_id": case_id, "method": "GET", "path": summary_path,
                        "expected_status": 200, "observed_status": 200,
                        "status_assertion_met": True, "json_assertions": [],
                        "response_decode_kind": None, "assertion_result": "PASS",
                        "error_code": None, "response_body_bytes": len(body),
                        "restricted_evidence_id": evidence.evidence_id,
                        "security_verdict": None}
                if status_only:
                    for key in ("status_assertion_met", "json_assertions", "response_decode_kind"):
                        del case[key]
                    if legacy_json:
                        case["json_assertions"] = [{"pointer": "/secret", "matched": True}]
                if summary_digest is not None:
                    case["response_body_sha256"] = summary_digest
                summary = {
                    "schema_version": 1, "source_kind": "BACKEND_API", "run_id": run_id,
                    "scope_id": config.scope_id, "package_id": config.package_id,
                    "artifact_sha256": artifact.sha256, "plan_sha256": "c" * 64,
                    "base_origin": "http://127.0.0.1:3000",
                    "counts": {"PASS": 1, "FAIL": 0, "INCONCLUSIVE": 0},
                    "cases": [case],
                    "gate_scope": ("DECLARED_API_STATUS_ASSERTIONS_ONLY" if status_only
                                   else "DECLARED_API_RESPONSE_ASSERTIONS_ONLY"),
                    "security_verdict": None,
                }
                (api_dir / f"{run_id}.json").write_text(json.dumps(summary), encoding="utf-8")
                return evidence.evidence_id

            legacy_id = save_run(summary_digest=digest)
            wrong_exchange_id = save_run(exchange_digest="0" * 64, summary_digest=digest)
            missing_id = save_run()
            mismatched_path_id = save_run(summary_digest=digest, summary_path="/v1/other")
            status_only_id = save_run(summary_digest=digest, status_only=True)
            invalid_status_json_id = save_run(summary_digest=digest, status_only=True,
                                              legacy_json=True)
            with patch("harness.dashboard.inspect_apk", return_value=artifact):
                html = render_index(config).decode("utf-8")
            self.assertIn(legacy_id, html)
            self.assertNotIn(wrong_exchange_id, html)
            self.assertNotIn(missing_id, html)
            self.assertNotIn(mismatched_path_id, html)
            self.assertIn(status_only_id, html)
            self.assertNotIn(invalid_status_json_id, html)
            self.assertIn("Status only (legacy)", html)
            self.assertIn("4 invalid or out-of-scope run(s) excluded", html)
            self.assertNotIn(digest, html)
            self.assertNotIn("private-api-value", html)
            self.assertNotIn("private-api-token", html)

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
            self.assertIn("Evidence-backed test ledger", run_html)
            self.assertIn("Reproduction context &amp; evidence", run_html)
            self.assertIn("com.example.harnessplatform", run_html)
            self.assertIn("provider-emulator", run_html)
            self.assertNotIn("com.example.harnesslab", run_html)
            self.assertNotIn("fixture-device", run_html)
            index_html = render_index(config).decode("utf-8")
            self.assertIn("Viewer configuration", index_html)
            self.assertIn("Latest available run gate", index_html)
            self.assertIn("Recorded package: com.example.harnessplatform", index_html)
            self.assertIn("Source snapshot: LOCAL-ORDINARY-UID-PROVIDER-LAB-v1", index_html)
            self.assertIn("Its gate does not describe the selected app", index_html)

    def test_issues_filter_retains_unverified_historical_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            run_id, attempt_id = str(uuid4()), str(uuid4())
            one_plan(config, run_id)
            context = EvidenceContext(
                run_id, attempt_id, "ORG-LAB-LOG-001", "secure", "a" * 64,
                config.package_id, config.device_serial, "secure_log_control", "after_action",
                capture_started=True, capture_complete=True, workflow_complete=True,
                identity_verified=True,
            )
            store = EvidenceStore(config.evidence_root)
            marker = "SYNTHETIC_SECRET=LAB_ONLY_42"
            record = store.capture_text(context, f"I HarnessLab: attempt_id={attempt_id} {marker}\n")
            evaluation = evaluate_log_absence(store, record.evidence_id, context, marker)
            AttemptStore(config.evidence_root.parent / "attempts.sqlite").record(context, evaluation)
            original = store.load(record.derivative_of)
            (store.root / original.relative_path).write_text("changed bytes", encoding="utf-8")

            report = load_current_report(config, run_id)
            self.assertEqual(report["coverage"]["counts"]["failing_outcomes"], 0)
            self.assertEqual(report["coverage"]["counts"]["unresolved_historical_failures"], 1)
            issues = render_index(config, status="failed").decode("utf-8")
            self.assertIn(f"/run/{run_id}", issues)
            self.assertIn("Historical review 1", issues)
            self.assertIn("?status=failed", issues)
            self.assertIn("Issues</a>", issues)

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

    def test_device_page_separates_inventory_candidates_and_read_only_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            with patch("harness.dashboard.collect_inventory", return_value=inventory_for(config)):
                html = render_device(config).decode("utf-8")
                self.assertIn("Device &amp; app inventory", html)
                self.assertIn("com.example.harnesslab.MainActivity", html)
                self.assertIn("https://lab.example.invalid/harness", html)
                self.assertIn("Runtime grant: Denied", html)
                self.assertIn("Review candidate", html)
                self.assertIn("Candidates are prompts for testing, not confirmed findings", html)
                self.assertNotIn("action='/device/action'", html)
                active = render_device(config, allow_actions=True, csrf_token="test-token").decode("utf-8")
                self.assertEqual(active.count("action='/device/action'"), 2)
                self.assertIn("name='kind' value='deeplink'", active)

    def test_implicit_export_state_is_unknown_and_never_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            inventory["components"]["activities"][0]["exported"] = None
            inventory["components"]["deep_links"] = []
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config, allow_actions=True, csrf_token="test-token").decode("utf-8")
            self.assertIn("Unknown/implicit — review effective OS state", page)
            self.assertNotIn("Not exported", page)
            self.assertNotIn("Launch activity</button>", page)
            self.assertNotIn("action='/device/action'", page)

    def test_component_displays_every_collected_filter_and_omission_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            activity = inventory["components"]["activities"][0]
            activity["intent_filters"] = [
                {"actions": [f"android.intent.action.TEST_{index:02d}"],
                 "categories": ["android.intent.category.DEFAULT"], "data": []}
                for index in range(30)
            ]
            activity["intent_filters_truncated"] = 3
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("30 intent filter(s)", page)
            self.assertIn("android.intent.action.TEST_00", page)
            self.assertIn("android.intent.action.TEST_29", page)
            self.assertEqual(page.count("android.intent.action.TEST_"), 30)
            self.assertIn("3 additional intent filter(s) omitted by collector", page)

    def test_intent_filter_shows_omitted_action_category_and_data_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            inventory["components"]["activities"][0]["intent_filters"] = [{
                "actions": ["android.intent.action.VIEW"],
                "categories": ["android.intent.category.BROWSABLE"],
                "data": [{"scheme": "https", "host": "lab.example.invalid"}],
                "actions_truncated": 2, "categories_truncated": 3,
                "data_truncated": True,
            }]
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("2 additional action(s) omitted", page)
            self.assertIn("3 additional category(s) omitted", page)
            self.assertIn("Data declarations truncated", page)

    def test_incomplete_deep_link_inventory_warns_without_exact_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            inventory["truncation"] = {"deep_links": None, "deep_links_incomplete": True,
                                       "deep_links_omitted_at_least": 1}
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("Deep-link inventory incomplete", page)
            self.assertIn("At least 1 additional deep link(s) omitted", page)
            self.assertIn("This inventory is partial", page)
            self.assertNotIn("deep_links_omitted_at_least:", page)

    def test_deep_link_diagnostic_count_does_not_claim_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            inventory["truncation"] = {"deep_links": 0, "deep_links_incomplete": False,
                                       "deep_links_omitted_at_least": 0,
                                       "deep_link_combinations_checked": 1}
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("https://lab.example.invalid/harness", page)
            self.assertNotIn("This inventory is partial", page)
            self.assertNotIn("Collector limits omitted", page)

    def test_all_collected_permissions_and_runtime_grants_are_visible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            names = [f"com.example.permission.TEST_{index:03d}" for index in range(250)]
            inventory["components"]["permissions"] = [
                {"name": name, "max_sdk_version": None} for name in names
            ]
            inventory["device"]["permission_grants"] = [
                {"name": name, "granted": index == 249}
                for index, name in enumerate(names)
            ]
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("250 manifest entries", page)
            self.assertEqual(page.count("com.example.permission.TEST_"), 250)
            self.assertIn("com.example.permission.TEST_249</code></strong><small>Runtime grant: Granted", page)

    def test_manifest_flags_and_provider_metadata_are_bounded_and_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            inventory = inventory_for(config)
            inventory["application_flags"] = {
                "debuggable": {"observed": True, "explicit": True,
                               "interpretation": "COMPILED_DECLARATION_ONLY"},
            }
            inventory["network_security_config_declared"] = False
            inventory["components"]["providers"] = [{
                "name": "com.example.harnesslab.LabProvider", "exported": True,
                "permission": None, "read_permission": "android.permission.READ",
                "write_permission": "android.permission.WRITE", "authorities": "evil<script>",
                "intent_filters": [],
            }]
            with patch("harness.dashboard.collect_inventory", return_value=inventory):
                page = render_device(config).decode("utf-8")
            self.assertIn("Manifest security declarations", page)
            self.assertIn("Network security config declared", page)
            self.assertIn("observed=True; explicit=True", page)
            self.assertIn("Authorities: <code>evil&lt;script&gt;", page)
            self.assertIn("Read permission: <code>android.permission.READ", page)
            self.assertIn("Write permission: <code>android.permission.WRITE", page)
            self.assertNotIn("evil<script>", page)

    def test_device_status_uses_matching_frozen_apk_and_device_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            matching_run = str(uuid4())
            one_plan(config, matching_run)
            AttemptStore(config.evidence_root.parent / "attempts.sqlite")
            with patch("harness.dashboard.collect_inventory", return_value=inventory_for(config)):
                page = render_device(config).decode("utf-8")
                self.assertIn("Harness status", page)
                self.assertIn(f"/run/{matching_run}", page)
                other_run = str(uuid4())
                other = AssessmentUnit("other", "OTHER", "secure", "b" * 64,
                                       config.package_id, "FIXTURE", "WORKFLOW", ("OTHER",),
                                       device_serial=config.device_serial, workflow="other",
                                       checkpoint="after_action")
                _save_plan(config, other_run, AssessmentPlan.freeze(
                    "other-plan", 1, "LOCAL-SYNTHETIC-LAB-v1", (other,)
                ))
                page = render_device(config).decode("utf-8")
                self.assertIn(f"/run/{matching_run}", page)
                self.assertNotIn(f"/run/{other_run}", page)

    def test_read_only_server_rejects_device_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            with patch("harness.dashboard.execute_action") as execute:
                server = make_server(config, 0)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    conn.request("POST", "/device/action", "kind=activity",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Origin": f"http://127.0.0.1:{server.server_port}"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, 403)
                    response.read()
                    conn.close()
                    execute.assert_not_called()
                finally:
                    server.shutdown()
                    server.server_close()
                    worker.join(timeout=2)

    def test_device_post_requires_opt_in_origin_and_csrf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_for(Path(tmp))
            action_result = {"kind": "activity", "target_display": "com.example.harnesslab.MainActivity",
                             "execution_state": "COMPLETED", "postcondition_observed": True,
                             "action_id": str(uuid4())}
            with patch("harness.dashboard.collect_inventory", return_value=inventory_for(config)), \
                    patch("harness.dashboard.execute_action", return_value=action_result) as execute:
                server = make_server(config, 0, allow_actions=True)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    conn.request("GET", "/device")
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    page = response.read().decode("utf-8")
                    conn.close()
                    csrf = re.search(r"name='csrf' value='([^']+)'", page)
                    self.assertIsNotNone(csrf)
                    fields = {"kind": "activity", "target": "com.example.harnesslab.MainActivity",
                              "artifact_sha256": "a" * 64, "csrf": csrf.group(1)}

                    def post(origin: str, token: str, fetch_site: str | None = None) -> tuple[int, str | None]:
                        fields["csrf"] = token
                        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                        headers = {
                            "Content-Type": "application/x-www-form-urlencoded", "Origin": origin,
                        }
                        if fetch_site:
                            headers["Sec-Fetch-Site"] = fetch_site
                        conn.request("POST", "/device/action", urlencode(fields), headers=headers)
                        response = conn.getresponse()
                        result = response.status, response.getheader("Location")
                        response.read()
                        conn.close()
                        return result

                    origin = f"http://127.0.0.1:{server.server_port}"
                    self.assertEqual(post("http://evil.example", csrf.group(1))[0], 403)
                    self.assertEqual(post("null", csrf.group(1), "cross-site")[0], 403)
                    self.assertEqual(post(origin, "invalid")[0], 400)
                    status, receipt_path = post(origin, csrf.group(1))
                    self.assertEqual(status, 303)
                    self.assertRegex(receipt_path or "", r"^/device\?receipt=[A-Za-z0-9_-]{24}$")
                    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    conn.request("GET", receipt_path)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    page = response.read().decode("utf-8")
                    conn.close()
                    self.assertIn("Last action result", page)
                    self.assertIn("COMPLETED", page)
                    status, second_receipt = post("null", csrf.group(1), "same-origin")
                    self.assertEqual(status, 303)
                    self.assertNotEqual(second_receipt, receipt_path)
                    self.assertEqual(execute.call_count, 2)
                    execute.assert_called_with(config, kind="activity",
                                               target="com.example.harnesslab.MainActivity",
                                               expected_artifact_sha256="a" * 64)
                finally:
                    server.shutdown()
                    server.server_close()
                    worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
