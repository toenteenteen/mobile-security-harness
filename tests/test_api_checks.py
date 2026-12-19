"""Contract tests for the bound backend assertion lane."""

from __future__ import annotations

from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest.mock import patch

from harness.api_checks import APICheckError, _decoded_document, _json_document, load_api_plan, run_api_plan
from harness.config import ScopeConfig


class _API(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.server.request_count += 1
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        token = self.headers.get("Authorization")
        status = 401 if not token else 403 if token == "Bearer wrong-key" else 200
        payload = {"private_value": "do-not-print", "case": status}
        if self.path == "/wrapped":
            decoded = json.dumps({"status": {"code": status}, **payload})
            encrypted = "".join(chr(ord(char) ^ ord("k")) for char in decoded)
            body = json.dumps({"enc_data": b64encode(encrypted.encode()).decode()}).encode()
            wire_status = 200
        else:
            body = json.dumps(payload).encode()
            wire_status = status
        self.send_response(wire_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/big-headers":
            self.send_response(200)
            self.send_header("X-Large", "A" * 17000)
            self.end_headers()
            self.wfile.write(b"{}")
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/profile")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"unexpected-follow")

    def log_message(self, format: str, *args: object) -> None:
        return


class APICheckTests(unittest.TestCase):
    def test_independent_fixed_xor_wrapper_fixture(self) -> None:
        raw = b'{"enc_data":"EEkYHwofHhhJURBJCAQPDklRX1taFhY="}'
        document, decoded = _decoded_document(
            raw, {"response_decode": {"field": "/enc_data"}}, "k")
        self.assertEqual(document, {"status": {"code": 401}})
        self.assertEqual(decoded, b'{"status":{"code":401}}')

    def test_ambiguous_or_nonfinite_json_is_rejected(self) -> None:
        for raw in (b'{"status":1,"status":2}', b'{"status":NaN}', b'{"status":1e999}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                _json_document(raw)

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _API)
        self.server.request_count = 0
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.artifact = self.root / "selected.apk"
        self.artifact.write_bytes(b"test fixture; identity is mocked")
        self.scope = ScopeConfig(
            "approved-lab", "local controlled API lab", self.artifact, "com.example.lab",
            "LAB", "emulator-5554", ("com.example.lab",), ("127.0.0.1",),
            self.root / "workflow.json", self.root / "evidence", self.root / "scope.json",
        )
        self.digest = "a" * 64
        self.plan = {
            "schema_version": 1, "scope_id": self.scope.scope_id,
            "artifact_sha256": self.digest,
            "base_url": f"http://127.0.0.1:{self.server.server_port}",
            "cases": [
                {"id": "no_token", "method": "POST", "path": "/profile", "json_body": {"account": 1}, "expect_status": 401},
                {"id": "wrong_key", "method": "POST", "path": "/profile",
                 "headers": {"Authorization": {"env": "HARNESS_API_WRONG", "prefix": "Bearer "}},
                 "expect_status": 403},
                {"id": "forged_key", "method": "POST", "path": "/profile",
                 "headers": {"Authorization": {"env": "HARNESS_API_FORGED", "prefix": "Bearer "}},
                 "expect_status": 403},
                {"id": "no_redirect", "method": "GET", "path": "/redirect", "expect_status": 302},
            ],
        }

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def _write(self) -> Path:
        path = self.root / "api-plan.json"
        path.write_text(json.dumps(self.plan), encoding="utf-8")
        return path

    def test_control_and_bypass_assertions_save_restricted_evidence(self) -> None:
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256=self.digest)
        with patch("harness.api_checks.inspect_apk", return_value=identity), patch.dict(
                os.environ, {"HARNESS_API_WRONG": "wrong-key", "HARNESS_API_FORGED": "forged-token"}):
            result = run_api_plan(self.scope, self._write())
        self.assertEqual(result["counts"], {"PASS": 3, "FAIL": 1, "INCONCLUSIVE": 0})
        self.assertEqual([item["observed_status"] for item in result["cases"]], [401, 403, 200, 302])
        self.assertTrue(all(item["security_verdict"] is None for item in result["cases"]))
        public = json.dumps(result)
        self.assertNotIn("forged-token", public)
        self.assertNotIn("do-not-print", public)
        evidence_id = result["cases"][2]["restricted_evidence_id"]
        restricted = self.scope.evidence_root / "restricted" / f"{evidence_id}.txt"
        self.assertIn("forged-token", restricted.read_text(encoding="utf-8"))
        self.assertTrue(Path(result["summary_path"]).is_file())

    def test_wrapped_application_status_distinguishes_denials_from_bypass(self) -> None:
        self.plan["cases"] = [
            {"id": "anonymous_denied", "method": "POST", "path": "/wrapped",
             "expect_status": 200, "expect_json": {"/status/code": 401}},
            {"id": "wrong_key_denied", "method": "POST", "path": "/wrapped",
             "headers": {"Authorization": {"env": "HARNESS_API_WRONG", "prefix": "Bearer "}},
             "expect_status": 200, "expect_json": {"/status/code": 403}},
            {"id": "forged_key_denied", "method": "POST", "path": "/wrapped",
             "headers": {"Authorization": {"env": "HARNESS_API_FORGED", "prefix": "Bearer "}},
             "expect_status": 200, "expect_json": {"/status/code": 403}},
        ]
        for case in self.plan["cases"]:
            case["response_decode"] = {"kind": "base64_utf8_xor_json", "field": "/enc_data",
                                       "key_env": "HARNESS_API_DECODE_KEY"}
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256=self.digest)
        secrets = {"HARNESS_API_WRONG": "wrong-key", "HARNESS_API_FORGED": "forged-token",
                   "HARNESS_API_DECODE_KEY": "k"}
        with patch("harness.api_checks.inspect_apk", return_value=identity), patch.dict(os.environ, secrets):
            result = run_api_plan(self.scope, self._write())
        self.assertEqual(result["counts"], {"PASS": 2, "FAIL": 1, "INCONCLUSIVE": 0})
        self.assertEqual([item["observed_status"] for item in result["cases"]], [200, 200, 200])
        self.assertEqual([item["json_assertions"][0]["matched"] for item in result["cases"]],
                         [True, True, False])
        self.assertNotIn("forged-token", json.dumps(result))
        self.assertNotIn("do-not-print", json.dumps(result))

    def test_plan_rejects_unsafe_origin_path_and_literal_secret(self) -> None:
        self.plan["base_url"] = "http://example.invalid:8080"
        with self.assertRaisesRegex(APICheckError, "outside allowed_hosts"):
            load_api_plan(self.scope, self._write())
        self.plan["base_url"] = f"http://127.0.0.1:{self.server.server_port}"
        self.plan["cases"][0]["path"] = "//example.invalid/profile"
        with self.assertRaisesRegex(APICheckError, "bounded absolute path"):
            load_api_plan(self.scope, self._write())
        self.plan["cases"][0]["path"] = "/profile"
        self.plan["cases"][0]["json_body"] = {"password": "hard-coded"}
        with self.assertRaisesRegex(APICheckError, "environment reference"):
            load_api_plan(self.scope, self._write())
        self.plan["cases"][0]["json_body"] = {"password": {"value": "hard-coded"}}
        with self.assertRaisesRegex(APICheckError, "environment reference"):
            load_api_plan(self.scope, self._write())

    def test_plan_rejects_duplicate_keys_and_nonfinite_expectation(self) -> None:
        path = self._write()
        raw = path.read_text(encoding="utf-8").replace('"scope_id":', '"scope_id":"shadow","scope_id":', 1)
        path.write_text(raw, encoding="utf-8")
        with self.assertRaisesRegex(APICheckError, "valid UTF-8 JSON"):
            load_api_plan(self.scope, path)
        self.plan["cases"][0]["expect_json"] = {"/code": float("inf")}
        with self.assertRaisesRegex(APICheckError, "valid UTF-8 JSON"):
            load_api_plan(self.scope, self._write())

    def test_large_response_headers_are_inconclusive_and_no_public_body_hash(self) -> None:
        self.plan["cases"] = [{"id": "large_headers", "method": "GET", "path": "/big-headers",
                               "expect_status": 200}]
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256=self.digest)
        with patch("harness.api_checks.inspect_apk", return_value=identity):
            result = run_api_plan(self.scope, self._write())
        case = result["cases"][0]
        self.assertEqual(case["assertion_result"], "INCONCLUSIVE")
        self.assertEqual(case["error_code"], "RESPONSE_HEADER_LIMIT")
        self.assertNotIn("response_body_sha256", json.dumps(result))
        self.assertTrue((self.scope.evidence_root / "restricted" /
                         f'{case["restricted_evidence_id"]}.txt').is_file())

    def test_observed_artifact_must_match_plan(self) -> None:
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256="b" * 64)
        with patch("harness.api_checks.inspect_apk", return_value=identity):
            with self.assertRaisesRegex(APICheckError, "identity differs"):
                run_api_plan(self.scope, self._write())

    def test_later_missing_secret_is_rejected_before_any_request(self) -> None:
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256=self.digest)
        with patch("harness.api_checks.inspect_apk", return_value=identity), patch.dict(
                os.environ, {"HARNESS_API_WRONG": "wrong-key"}, clear=True):
            with self.assertRaisesRegex(APICheckError, "HARNESS_API_FORGED"):
                run_api_plan(self.scope, self._write())
        self.assertEqual(self.server.request_count, 0)

    def test_mcp_frozen_plan_digest_rejects_change_before_request(self) -> None:
        identity = SimpleNamespace(signature_verified=True, package_id="com.example.lab", sha256=self.digest)
        with patch("harness.api_checks.inspect_apk", return_value=identity):
            with self.assertRaisesRegex(APICheckError, "changed since MCP startup"):
                run_api_plan(self.scope, self._write(), expected_plan_sha256="f" * 64)
        self.assertEqual(self.server.request_count, 0)

    def test_sensitive_evidence_cannot_be_created_inside_git_checkout(self) -> None:
        (self.root / ".git").mkdir()
        with self.assertRaisesRegex(ValueError, "outside a Git checkout"):
            run_api_plan(self.scope, self._write())
        self.assertEqual(self.server.request_count, 0)


if __name__ == "__main__":
    unittest.main()
