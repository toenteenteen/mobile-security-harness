"""W3C transport contract test; this does not claim a live Appium server."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from harness.appium_adapter import AppiumAdapter, AppiumError


class Handler(BaseHTTPRequestHandler):
    requests: list[tuple[str, str, dict | None]] = []
    session_response_nested = False

    def log_message(self, *_: object) -> None:
        pass

    def _reply(self, value: object, session_id: str | None = None) -> None:
        result = {"value": value}
        if session_id:
            result["sessionId"] = session_id
        body = json.dumps(result).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read(self) -> dict | None:
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length)) if length else None

    def do_GET(self) -> None:
        self.requests.append(("GET", self.path, None))
        if self.path == "/status":
            self._reply({"ready": True})
        elif self.path.endswith("/source"):
            self._reply("<hierarchy/>")
        elif self.path.endswith("/screenshot"):
            self._reply(base64.b64encode(b"\x89PNG\r\n\x1a\nfixture").decode())
        else:
            self._reply({"error": "unknown command"})

    def do_POST(self) -> None:
        payload = self._read()
        self.requests.append(("POST", self.path, payload))
        if self.path == "/session":
            if self.session_response_nested:
                self._reply({"sessionId": "fixture-session", "capabilities": {}})
            else:
                self._reply({"capabilities": {}}, "fixture-session")
        elif self.path.endswith("/element"):
            self._reply({"element-6066-11e4-a52e-4f735466cecf": "fixture-element"})
        else:
            self._reply(None)

    def do_DELETE(self) -> None:
        self.requests.append(("DELETE", self.path, None))
        self._reply(None)


class AppiumContractTests(unittest.TestCase):
    def test_only_explicit_loopback_origin_is_accepted(self) -> None:
        for url in ("http://127.0.0.1", "http://127.0.0.1:4723/other",
                    "http://user:pass@127.0.0.1:4723", "http://127.0.0.1:4723/?x=1",
                    "http://192.168.1.10:4723", "https://127.0.0.1:4723"):
            with self.subTest(url=url), self.assertRaises(AppiumError):
                AppiumAdapter(url)

    def test_local_w3c_session_and_semantic_tap(self) -> None:
        Handler.requests = []
        Handler.session_response_nested = False
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client = AppiumAdapter(f"http://127.0.0.1:{server.server_port}")
            self.assertTrue(client.status()["value"]["ready"])
            self.assertEqual(client.open(serial="emulator-1234", package_id="com.example.harnesslab",
                                         activity=".MainActivity"), "fixture-session")
            self.assertEqual(client.page_source(), "<hierarchy/>")
            client.tap_resource_id("com.example.harnesslab:id/secure_button")
            self.assertTrue(client.screenshot().startswith(b"\x89PNG"))
            client.close()
            session = next(payload for method, path, payload in Handler.requests if path == "/session")
            caps = session["capabilities"]["alwaysMatch"]
            self.assertEqual(caps["appium:udid"], "emulator-1234")
            self.assertEqual(caps["appium:appPackage"], "com.example.harnesslab")
            self.assertTrue(caps["appium:noReset"])
            self.assertFalse(caps["appium:autoGrantPermissions"])
            self.assertIn(("POST", "/session/fixture-session/element/fixture-element/click", {}), Handler.requests)
            self.assertIn(("DELETE", "/session/fixture-session", None), Handler.requests)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_nested_w3c_session_id_used_by_appium_four(self) -> None:
        Handler.requests = []
        Handler.session_response_nested = True
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client = AppiumAdapter(f"http://127.0.0.1:{server.server_port}")
            self.assertEqual(client.open(serial="emulator-1234", package_id="com.example.harnesslab",
                                         activity=".MainActivity"), "fixture-session")
            client.close()
            self.assertIn(("DELETE", "/session/fixture-session", None), Handler.requests)
        finally:
            Handler.session_response_nested = False
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
