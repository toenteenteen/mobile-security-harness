"""Optional W3C WebDriver client for a locally hosted Appium UiAutomator2 server."""

from __future__ import annotations

import base64
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class AppiumError(RuntimeError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise AppiumError("Appium server redirect is forbidden")


class AppiumAdapter:
    def __init__(self, server_url: str = "http://127.0.0.1:4723", *, timeout: int = 30):
        parsed = urlsplit(server_url)
        try:
            port = parsed.port
        except ValueError as exc:
            raise AppiumError("Appium endpoint has an invalid port") from exc
        if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
                or port is None or port == 0 or parsed.username or parsed.password
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
            raise AppiumError("Appium endpoint must be a loopback HTTP origin with an explicit port")
        if not 1 <= timeout <= 120:
            raise AppiumError("Appium timeout must be 1..120 seconds")
        self.url = server_url.rstrip("/")
        self.timeout = timeout
        self.session_id: str | None = None
        self._opener = build_opener(ProxyHandler({}), _NoRedirect)

    def _request(self, method: str, path: str, payload: dict | None = None) -> object:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = Request(self.url + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                body = response.read(2_000_001)
        except (HTTPError, URLError, TimeoutError) as exc:
            raise AppiumError(f"Appium {method} {path} failed: {exc}") from exc
        if len(body) > 2_000_000:
            raise AppiumError("Appium response exceeded 2 MiB")
        try:
            result = json.loads(body)
        except json.JSONDecodeError as exc:
            raise AppiumError("Appium returned non-JSON response") from exc
        if not isinstance(result, dict) or "value" not in result:
            raise AppiumError("Appium returned an invalid W3C response")
        value = result["value"]
        if isinstance(value, dict) and "error" in value:
            raise AppiumError(f"Appium error: {value['error']}: {value.get('message', '')[:500]}")
        return result

    def status(self) -> dict:
        result = self._request("GET", "/status")
        assert isinstance(result, dict)
        return result

    def open(self, *, serial: str, package_id: str, activity: str) -> str:
        if self.session_id:
            raise AppiumError("Session already open")
        if not serial or not package_id or not activity:
            raise AppiumError("Explicit serial, package and activity are required")
        capabilities = {
            "platformName": "Android",
            "appium:automationName": "UiAutomator2",
            "appium:udid": serial,
            "appium:appPackage": package_id,
            "appium:appActivity": activity,
            "appium:noReset": True,
            "appium:autoGrantPermissions": False,
        }
        response = self._request("POST", "/session", {"capabilities": {"alwaysMatch": capabilities, "firstMatch": [{}]}})
        assert isinstance(response, dict)
        value = response.get("value")
        nested_session = value.get("sessionId") if isinstance(value, dict) else None
        top_session = response.get("sessionId")
        if top_session and nested_session and top_session != nested_session:
            raise AppiumError("Appium returned conflicting session IDs")
        session = nested_session or top_session
        if not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,100}", session):
            raise AppiumError("Appium created no session ID")
        self.session_id = session
        return session

    def _session_path(self, tail: str) -> str:
        if not self.session_id:
            raise AppiumError("No open Appium session")
        return f"/session/{self.session_id}{tail}"

    def page_source(self) -> str:
        result = self._request("GET", self._session_path("/source"))
        assert isinstance(result, dict)
        value = result["value"]
        if not isinstance(value, str):
            raise AppiumError("Appium page source was not text")
        return value

    def tap_resource_id(self, resource_id: str) -> None:
        if not resource_id or len(resource_id) > 200:
            raise AppiumError("Invalid resource ID")
        result = self._request("POST", self._session_path("/element"), {"using": "id", "value": resource_id})
        assert isinstance(result, dict)
        value = result["value"]
        element_id = value.get("element-6066-11e4-a52e-4f735466cecf") if isinstance(value, dict) else None
        if not isinstance(element_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,100}", element_id):
            raise AppiumError("Appium returned no W3C element ID")
        self._request("POST", self._session_path(f"/element/{element_id}/click"), {})

    def screenshot(self) -> bytes:
        result = self._request("GET", self._session_path("/screenshot"))
        assert isinstance(result, dict)
        value = result["value"]
        if not isinstance(value, str):
            raise AppiumError("Appium screenshot was not base64 text")
        try:
            image = base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise AppiumError("Appium screenshot was invalid base64") from exc
        if not image.startswith(b"\x89PNG\r\n\x1a\n"):
            raise AppiumError("Appium screenshot was not PNG")
        return image

    def close(self) -> None:
        if self.session_id:
            try:
                self._request("DELETE", self._session_path(""))
            finally:
                self.session_id = None
