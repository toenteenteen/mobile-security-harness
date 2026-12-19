"""MobSF import and private REST contract tests; no real MobSF service is used."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from harness.artifact import ArtifactIdentity
from harness.config import ScopeConfig
from harness.mobsf_adapter import (
    MAX_CANDIDATES, MobSFClient, MobSFConnection, MobSFError,
    inspect_report_file, scan_scoped_apk,
)
from harness.tool_observations import MAX_RECORD_BYTES, list_tool_observations


def _report(apk: bytes, **changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "version": "v4.6.9",
        "file_name": "Synthetic Lab.apk",
        "md5": hashlib.md5(apk, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(apk).hexdigest(),
        "package_name": "com.example.lab",
        "manifest_analysis": {
            "manifest_findings": [
                {"rule": "exported_service", "severity": "warning",
                 "title": "Exported service", "description": "synthetic"}],
            "manifest_summary": {"warning": 1},
        },
        "code_analysis": {
            "findings": {
                "android_logging": {"metadata": {"severity": "high"},
                                    "files": {"Main.java": "synthetic"}}
            },
            "summary": {"high": 1},
        },
        "permissions": {"android.permission.INTERNET": {"status": "normal"}},
        "secrets": [{"untrusted": "must not be returned"}],
    }
    value.update(changes)
    return value


def _scope(root: Path, apk: Path) -> ScopeConfig:
    return ScopeConfig(
        scope_id="synthetic-mobsf-test", authorization="source-controlled lab",
        artifact_path=apk, package_id="com.example.lab", build_variant="LAB",
        device_serial="emulator-test", allowed_packages=("com.example.lab",),
        allowed_hosts=(), workflow_path=root / "workflow.json",
        evidence_root=root / "evidence", config_path=root / "scope.json",
    )


def _identity(apk: Path, content: bytes, *, package_id: str = "com.example.lab",
              sha256: str | None = None) -> ArtifactIdentity:
    return ArtifactIdentity(
        path=str(apk), sha256=sha256 or hashlib.sha256(content).hexdigest(),
        package_id=package_id, version_code="1", version_name="1.0",
        min_sdk="23", target_sdk="34", signer_sha256="a" * 64,
        signature_verified=True, aapt2_version="aapt2 test",
        apksigner_version="apksigner test",
    )


class LocalImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.apk = self.root / "lab.apk"
        self.apk_bytes = b"PK\x03\x04synthetic-lab-only"
        self.apk.write_bytes(self.apk_bytes)
        self.report = self.root / "mobsf.json"

    def _inspect(self, value: dict[str, object]):
        self.report.write_text(json.dumps(value), encoding="utf-8")
        return inspect_report_file(self.report, self.apk,
                                   allowed_report_root=self.root,
                                   allowed_artifact_root=self.root,
                                   expected_package="com.example.lab")

    def test_candidates_are_imports_without_security_verdict(self) -> None:
        result = self._inspect(_report(self.apk_bytes))
        output = result.to_dict()
        self.assertEqual(output["validation_kind"], "IMPORT")
        self.assertIsNone(output["verdict"])
        self.assertEqual(output["identity_status"], "SHA256_AND_MD5_MATCHED")
        self.assertEqual(output["contract_status"], "SOURCE_REVIEWED_V4_6_9")
        self.assertEqual(output["section_counts"], {
            "manifest_analysis": 1, "code_analysis": 1, "permissions": 1})
        self.assertEqual(len(output["scanner_candidates"]), 2)
        self.assertIn("secrets", output["unsupported_sections"])
        self.assertNotIn("must not be returned", json.dumps(output))

    def test_silent_scan_stays_without_verdict(self) -> None:
        result = self._inspect(_report(
            self.apk_bytes,
            manifest_analysis={"manifest_findings": [], "manifest_summary": {}},
            code_analysis={"findings": {}, "summary": {}}, permissions={}))
        self.assertEqual(result.scanner_candidates, ())
        self.assertIsNone(result.verdict)
        self.assertEqual(result.section_counts["code_analysis"], 0)

    def test_network_and_native_entries_are_candidates_only(self) -> None:
        native_status = {
            "nx": "is_nx", "pie": "is_pie", "stack_canary": "has_canary",
            "relocation_readonly": "relro", "rpath": "rpath",
            "runpath": "runpath", "fortify": "is_fortified",
            "symbol": "is_stripped",
        }
        library = {"name": "lib/x86_64/libsample.so"}
        library.update({key: {"severity": "info", status: True}
                        for key, status in native_status.items()})
        result = self._inspect(_report(
            self.apk_bytes,
            network_security={
                "network_findings": [
                    {"scope": ["*"], "description": "synthetic cleartext setting",
                     "severity": "high"}],
                "network_summary": {"high": 1}},
            binary_analysis=[library],
            sbom={"components": [{"name": "synthetic-sdk"}]}))
        self.assertEqual(result.section_counts["network_security"], 1)
        self.assertEqual(result.section_counts["binary_analysis"], 1)
        self.assertEqual(len(result.scanner_candidates), 11)
        self.assertEqual(len([c for c in result.scanner_candidates
                              if c.section == "binary_analysis"]), 8)
        self.assertIn("sbom", result.unsupported_sections)
        self.assertIn("network_security.network_summary", result.unsupported_sections)
        self.assertIsNone(result.verdict)

    def test_malformed_network_and_native_shapes_remain_unparsed(self) -> None:
        result = self._inspect(_report(
            self.apk_bytes,
            network_security={"network_findings": [{"severity": "high"}]},
            binary_analysis=[{"name": "libsynthetic.so", "nx": {"severity": "high"}}]))
        paths = [item["path"] for item in result.unparsed_sections]
        self.assertIn("network_security.network_findings[0]", paths)
        self.assertIn("binary_analysis[0].nx", paths)
        self.assertEqual(result.section_counts["network_security"], 1)
        self.assertIsNone(result.verdict)

    def test_wrong_artifact_and_package_are_rejected(self) -> None:
        wrong_hash = _report(self.apk_bytes, sha256="0" * 64)
        with self.assertRaisesRegex(MobSFError, "SHA-256"):
            self._inspect(wrong_hash)
        with self.assertRaisesRegex(MobSFError, "package_name differs"):
            self._inspect(_report(self.apk_bytes, package_name="com.other.app"))
        with self.assertRaisesRegex(MobSFError, "supported APK"):
            self._inspect(_report(self.apk_bytes, file_name="source.zip"))

    def test_missing_hash_and_malformed_sections_are_visible(self) -> None:
        no_hash = _report(self.apk_bytes)
        del no_hash["md5"]
        del no_hash["sha256"]
        with self.assertRaisesRegex(MobSFError, "no APK digest"):
            self._inspect(no_hash)
        result = self._inspect(_report(
            self.apk_bytes,
            manifest_analysis={"manifest_findings": "not-list"},
            code_analysis={"findings": {"bad": {"metadata": {}}}},
            permissions=[]))
        self.assertEqual(len(result.unparsed_sections), 3)
        self.assertEqual(result.scanner_candidates, ())
        self.assertIsNone(result.verdict)

    def test_paths_sizes_and_duplicate_json_keys_are_rejected(self) -> None:
        self.report.write_text('{"md5":"x","md5":"y"}', encoding="utf-8")
        with self.assertRaisesRegex(MobSFError, "duplicate"):
            inspect_report_file(self.report, self.apk,
                                allowed_report_root=self.root,
                                allowed_artifact_root=self.root)
        oversized = _report(self.apk_bytes, extra_payload="x" * 2000)
        self.report.write_text(json.dumps(oversized), encoding="utf-8")
        with self.assertRaisesRegex(MobSFError, "allowed root"):
            inspect_report_file(self.report, self.apk,
                                allowed_report_root=self.root / "missing",
                                allowed_artifact_root=self.root)
        with self.assertRaisesRegex(MobSFError, "size limit"):
            inspect_report_file(self.report, self.apk,
                                allowed_report_root=self.root,
                                allowed_artifact_root=self.root,
                                max_report_bytes=1024)
        outside = self.root.parent / (self.root.name + "-outside.json")
        outside.write_text("{}", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        with self.assertRaisesRegex(MobSFError, "allowed root"):
            inspect_report_file(outside, self.apk,
                                allowed_report_root=self.root,
                                allowed_artifact_root=self.root)

    def test_cwd_relative_and_root_relative_paths_are_both_supported(self) -> None:
        nested = self.root / "reports-and-apks"
        nested.mkdir()
        (nested / "lab.apk").write_bytes(self.apk_bytes)
        (nested / "mobsf.json").write_text(json.dumps(_report(self.apk_bytes)), encoding="utf-8")
        previous = Path.cwd()
        try:
            os.chdir(self.root)
            root_relative = inspect_report_file(
                "mobsf.json", "lab.apk",
                allowed_report_root=nested, allowed_artifact_root=nested)
            cwd_relative = inspect_report_file(
                "reports-and-apks/mobsf.json", "reports-and-apks/lab.apk",
                allowed_report_root=nested, allowed_artifact_root=nested)
        finally:
            os.chdir(previous)
        self.assertEqual(root_relative.report_sha256, cwd_relative.report_sha256)


class EndpointPolicyTests(unittest.TestCase):
    def test_public_hosts_and_private_http_are_rejected(self) -> None:
        for url in ("https://8.8.8.8:8000", "https://mobsf.example:8000",
                    "http://127.0.0.1:8000@evil.example:8000"):
            with self.subTest(url=url), self.assertRaises(MobSFError):
                MobSFConnection(url, "MOBSF_TEST_KEY")
        with self.assertRaisesRegex(MobSFError, "private-network HTTP"):
            MobSFConnection("http://192.168.1.5:8000", "MOBSF_TEST_KEY")
        self.assertTrue(MobSFConnection("https://192.168.1.5:8000",
                                        "MOBSF_TEST_KEY").base_url)
        self.assertTrue(MobSFConnection("http://192.168.1.5:8000",
                                        "MOBSF_TEST_KEY",
                                        allow_private_http=True).base_url)

    def test_upload_requires_explicit_policy_and_key(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            apk.write_bytes(b"synthetic")
            client = MobSFClient(MobSFConnection("http://127.0.0.1:8000", "MOBSF_TEST_KEY"))
            with self.assertRaisesRegex(MobSFError, "disabled"):
                client.scan_apk(apk, allowed_artifact_root=root)
            enabled = MobSFClient(MobSFConnection(
                "http://127.0.0.1:8000", "MOBSF_TEST_KEY", allow_upload=True,
                timeout_seconds=0.2))
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(MobSFError, "environment variable"):
                    enabled.scan_apk(apk, allowed_artifact_root=root)

    def test_scoped_scan_rejects_mismatched_identity_before_upload(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            content = b"PK\x03\x04synthetic-lab"
            apk.write_bytes(content)
            connection = MobSFConnection("http://127.0.0.1:8000", "MOBSF_TEST_KEY",
                                         allow_upload=True)
            with patch("harness.mobsf_adapter.inspect_apk",
                       return_value=_identity(apk, content, package_id="com.other.app")):
                with self.assertRaisesRegex(MobSFError, "approved scope"):
                    scan_scoped_apk(_scope(root, apk), connection)
            with patch("harness.mobsf_adapter.inspect_apk",
                       return_value=_identity(apk, content, sha256="0" * 64)):
                with self.assertRaisesRegex(MobSFError, "changed after identity inspection"):
                    scan_scoped_apk(_scope(root, apk), connection)
            self.assertFalse((root / "evidence" / "tool-observations").exists())

    def test_max_candidates_stay_within_tool_inventory_limit(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            content = b"PK\x03\x04synthetic-lab"
            apk.write_bytes(content)
            report = root / "mobsf.json"
            findings = [
                {"rule": f"synthetic_rule_{index}", "severity": "warning",
                 "title": "Synthetic", "description": "bounded candidate"}
                for index in range(MAX_CANDIDATES)
            ]
            report.write_text(json.dumps(_report(
                content, manifest_analysis={"manifest_findings": findings},
                code_analysis={"findings": {}}, permissions={})), encoding="utf-8")
            imported = inspect_report_file(
                report, apk, allowed_report_root=root, allowed_artifact_root=root,
                expected_package="com.example.lab")
            self.assertEqual(len(imported.scanner_candidates), MAX_CANDIDATES)
            digests = sorted(item.record_sha256 for item in imported.scanner_candidates)
            expected_digest = hashlib.sha256("\n".join(digests).encode("ascii")).hexdigest()
            scope = _scope(root, apk)
            connection = MobSFConnection("http://127.0.0.1:8000", "MOBSF_TEST_KEY",
                                         allow_upload=True)
            with patch("harness.mobsf_adapter.inspect_apk",
                       return_value=_identity(apk, content)), patch(
                           "harness.mobsf_adapter.MobSFClient.scan_apk",
                           return_value=replace(imported, source="PRIVATE_REST")):
                scoped = scan_scoped_apk(scope, connection)
            saved = Path(scoped.observation_path).read_bytes()
            self.assertLessEqual(len(saved), MAX_RECORD_BYTES)
            self.assertEqual(scoped.observation["candidate_count"], MAX_CANDIDATES)
            self.assertEqual(scoped.observation["candidate_records_sha256"],
                             expected_digest)
            self.assertNotIn("candidate_record_sha256", scoped.observation)
            inventory = list_tool_observations(scope)
            self.assertEqual(inventory["invalid_count"], 0)
            self.assertEqual(inventory["entries"][0]["candidate_count"], MAX_CANDIDATES)


class FakeRESTContractTests(unittest.TestCase):
    def test_scan_response_uses_configured_report_bound(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            apk_bytes = b"PK\x03\x04synthetic-large-scan-response"
            apk.write_bytes(apk_bytes)
            expected_md5 = hashlib.md5(apk_bytes, usedforsecurity=False).hexdigest()
            report = json.dumps(_report(apk_bytes)).encode("utf-8")
            for padding, cap, accepted in ((300_000, 400_000, True),
                                           (3_000, 1024, False)):
                with self.subTest(padding=padding, cap=cap):
                    scan_payload = json.dumps(
                        {"status": "ok", "details": "x" * padding}).encode("utf-8")
                    seen: list[str] = []

                    class Handler(BaseHTTPRequestHandler):
                        def do_POST(self):  # type: ignore[override]
                            length = int(self.headers.get("Content-Length", "0"))
                            self.rfile.read(length)
                            seen.append(self.path)
                            if self.path == "/api/v1/upload":
                                payload = json.dumps(
                                    {"hash": expected_md5, "scan_type": "apk",
                                     "file_name": "target.apk"}).encode("utf-8")
                            elif self.path == "/api/v1/scan":
                                payload = scan_payload
                            elif self.path == "/api/v1/report_json":
                                payload = report
                            else:
                                self.send_error(404)
                                return
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(payload)))
                            self.end_headers()
                            try:
                                self.wfile.write(payload)
                            except BrokenPipeError:
                                pass

                        def log_message(self, *_args):  # type: ignore[override]
                            pass

                    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    try:
                        connection = MobSFConnection(
                            f"http://127.0.0.1:{server.server_port}",
                            "MOBSF_TEST_KEY", allow_upload=True,
                            timeout_seconds=5, max_report_bytes=cap)
                        with patch.dict(os.environ, {"MOBSF_TEST_KEY": "synthetic-key"}):
                            if accepted:
                                result = MobSFClient(connection).scan_apk(
                                    apk, allowed_artifact_root=root,
                                    expected_package="com.example.lab")
                                self.assertEqual(result.validation_kind, "IMPORT")
                                self.assertIsNone(result.verdict)
                            else:
                                with self.assertRaisesRegex(MobSFError, "size limit"):
                                    MobSFClient(connection).scan_apk(
                                        apk, allowed_artifact_root=root,
                                        expected_package="com.example.lab")
                        expected_paths = ["/api/v1/upload", "/api/v1/scan"]
                        if accepted:
                            expected_paths.append("/api/v1/report_json")
                        self.assertEqual(seen, expected_paths)
                    finally:
                        server.shutdown()
                        server.server_close()
                        thread.join(timeout=2)

    def test_upload_scan_report_sequence_and_no_verdict(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            apk_bytes = b"PK\x03\x04synthetic-private-contract"
            apk.write_bytes(apk_bytes)
            report = json.dumps(_report(apk_bytes)).encode("utf-8")
            seen: list[tuple[str, str]] = []
            expected_md5 = hashlib.md5(apk_bytes, usedforsecurity=False).hexdigest()

            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):  # type: ignore[override]
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length)
                    seen.append((self.path, self.headers.get("Authorization", "")))
                    if self.path == "/api/v1/upload":
                        assert apk_bytes in body
                        response = {"hash": expected_md5, "scan_type": "apk",
                                    "file_name": "target.apk"}
                    elif self.path == "/api/v1/scan":
                        assert expected_md5.encode() in body
                        response = {"status": "ok"}
                    elif self.path == "/api/v1/report_json":
                        assert expected_md5.encode() in body
                        response = None
                    else:
                        self.send_error(404)
                        return
                    payload = report if response is None else json.dumps(response).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *_args):  # type: ignore[override]
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                connection = MobSFConnection(
                    f"http://127.0.0.1:{server.server_port}", "MOBSF_TEST_KEY",
                    allow_upload=True, timeout_seconds=2)
                with patch.dict(os.environ, {"MOBSF_TEST_KEY": "synthetic-key"}):
                    result = MobSFClient(connection).scan_apk(
                        apk, allowed_artifact_root=root, expected_package="com.example.lab")
                    with patch("harness.mobsf_adapter.inspect_apk",
                               return_value=_identity(apk, apk_bytes)):
                        scoped = scan_scoped_apk(_scope(root, apk), connection)
                self.assertEqual(result.source, "PRIVATE_REST")
                self.assertIsNone(result.verdict)
                self.assertEqual([path for path, _ in seen], [
                    "/api/v1/upload", "/api/v1/scan", "/api/v1/report_json",
                    "/api/v1/upload", "/api/v1/scan", "/api/v1/report_json"])
                self.assertTrue(all(auth == "synthetic-key" for _, auth in seen))
                self.assertEqual(scoped.observation["scope_id"], "synthetic-mobsf-test")
                self.assertEqual(scoped.observation["validation_kind"], "IMPORT")
                self.assertIsNone(scoped.observation["security_verdict"])
                self.assertEqual(scoped.observation["artifact_sha256"],
                                 hashlib.sha256(apk_bytes).hexdigest())
                self.assertEqual(scoped.observation["candidate_counts"],
                                 {"manifest_analysis": 1, "code_analysis": 1})
                observation_file = Path(scoped.observation_path)
                self.assertEqual(observation_file.parent.resolve(),
                                 (root / "evidence" / "tool-observations" / "mobsf").resolve())
                self.assertEqual(json.loads(observation_file.read_text(encoding="utf-8")),
                                 scoped.observation)
                saved = observation_file.read_text(encoding="utf-8")
                self.assertNotIn("synthetic-key", saved)
                self.assertNotIn("must not be returned", saved)
                self.assertNotIn("Exported service", saved)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
