"""Small, operator-authored HTTP assertion lane for an explicitly scoped backend.

An assertion mismatch is a review candidate, not an automatic vulnerability.
The model cannot supply a URL, path, token, or request body at call time.
"""

from __future__ import annotations

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPMessage
import ipaddress
import json
import math
import os
from pathlib import Path
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from .artifact import inspect_apk
from .config import ConfigError, ScopeConfig
from .evidence import EvidenceContext, EvidenceStore, require_non_git_evidence_root


class APICheckError(ValueError):
    pass


_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_ENV = re.compile(r"[A-Z][A-Z0-9_]{0,79}\Z")
_HEADER = re.compile(r"[A-Za-z0-9-]{1,80}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_SENSITIVE = re.compile(r"password|passwd|pin|otp|token|secret|authorization|cookie|api.?key", re.I)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_MAX_PLAN = 64 * 1024
_MAX_REQUEST = 16 * 1024
_MAX_RESPONSE = 128 * 1024
_MAX_RESPONSE_HEADERS = 64
_MAX_RESPONSE_HEADER_BYTES = 16 * 1024
_POINTER = re.compile(r"/(?:[A-Za-z0-9_-]{1,40})(?:/[A-Za-z0-9_-]{1,40}){0,7}\Z")
_MISSING = object()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request: Request, fp: Any, code: int, msg: str,
                         headers: HTTPMessage, newurl: str) -> None:
        return None


def _keys(value: Any, allowed: set[str], where: str) -> dict:
    if not isinstance(value, dict) or set(value) - allowed:
        raise APICheckError(f"{where} has an invalid shape")
    return value


def _origin(config: ScopeConfig, value: Any) -> str:
    if not isinstance(value, str):
        raise APICheckError("base_url must be a literal origin")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise APICheckError("base_url is malformed") from exc
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise APICheckError("base_url must be an HTTP(S) origin without credentials or path")
    try:
        config.validate_url(value)
    except ConfigError as exc:
        raise APICheckError("base_url host is outside allowed_hosts") from exc
    host = parsed.hostname.lower()
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme == "http" and not loopback:
        raise APICheckError("non-loopback API checks require HTTPS")
    if port == 0:
        raise APICheckError("base_url port is invalid")
    return value.rstrip("/")


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//") or len(value) > 1024:
        raise APICheckError("case path must be a bounded absolute path")
    parsed = urlsplit(value)
    decoded = unquote(value)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or any(
            segment in {".", ".."} for segment in decoded.split("/")) or "\\" in decoded:
        raise APICheckError("case path cannot contain a query, fragment, or traversal")
    return value


def _env_ref(value: Any) -> bool:
    return isinstance(value, dict) and set(value) == {"env"} and isinstance(value.get("env"), str) and bool(_ENV.fullmatch(value["env"]))


def _validate_body(value: Any, *, key: str = "", depth: int = 0) -> None:
    if depth > 8:
        raise APICheckError("JSON body nesting exceeds limit")
    if _SENSITIVE.search(key) and not _env_ref(value):
        raise APICheckError("sensitive JSON body fields require an environment reference")
    if _env_ref(value):
        return
    if isinstance(value, dict):
        if set(value) == {"env"}:
            raise APICheckError("invalid environment reference")
        for name, item in value.items():
            if not isinstance(name, str) or len(name) > 80:
                raise APICheckError("JSON body key is invalid")
            _validate_body(item, key=name, depth=depth + 1)
        return
    if isinstance(value, list):
        if len(value) > 100:
            raise APICheckError("JSON body list exceeds limit")
        for item in value:
            _validate_body(item, depth=depth + 1)
        return
    if value is not None and type(value) not in {str, int, float, bool}:
        raise APICheckError("JSON body contains an unsupported value")
    if type(value) is float and not math.isfinite(value):
        raise APICheckError("JSON body number must be finite")
    if isinstance(value, str) and len(value) > 2048:
        raise APICheckError("JSON body value exceeds limit")


def _resolve_body(value: Any) -> Any:
    if _env_ref(value):
        name = value["env"]
        secret = os.environ.get(name)
        if not secret:
            raise APICheckError(f"environment variable {name} is missing")
        return secret
    if isinstance(value, dict):
        return {key: _resolve_body(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve_body(item) for item in value]
    return value


def _headers(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or len(value) > 20:
        raise APICheckError("headers must be an object with at most 20 entries")
    result: dict[str, Any] = {}
    for name, item in value.items():
        if not isinstance(name, str) or not _HEADER.fullmatch(name) or name.lower() in {
                "host", "content-length", "transfer-encoding", "connection", "proxy-authorization"}:
            raise APICheckError("header name is invalid or transport-controlled")
        if isinstance(item, dict):
            _keys(item, {"env", "prefix"}, "header value")
            if not isinstance(item.get("env"), str) or not _ENV.fullmatch(item["env"]):
                raise APICheckError("header environment reference is invalid")
            prefix = item.get("prefix", "")
            if not isinstance(prefix, str) or len(prefix) > 40 or "\r" in prefix or "\n" in prefix:
                raise APICheckError("header prefix is invalid")
        elif not isinstance(item, str) or len(item) > 1000 or "\r" in item or "\n" in item or _SENSITIVE.search(name):
            raise APICheckError("sensitive headers require an environment reference")
        result[name] = item
    return result


def load_api_plan(config: ScopeConfig, path: str | Path) -> tuple[dict, str]:
    source = Path(path).resolve()
    if not source.is_file() or source.stat().st_size > _MAX_PLAN:
        raise APICheckError("API plan is missing or exceeds 64 KiB")
    raw = source.read_bytes()
    try:
        plan = _json_document(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise APICheckError("API plan is not valid UTF-8 JSON") from exc
    plan = _keys(plan, {"schema_version", "scope_id", "artifact_sha256", "base_url", "cases"}, "API plan")
    if plan.get("schema_version") != 1 or plan.get("scope_id") != config.scope_id:
        raise APICheckError("API plan schema or scope differs from selected scope")
    if not isinstance(plan.get("artifact_sha256"), str) or not _SHA.fullmatch(plan["artifact_sha256"]):
        raise APICheckError("API plan requires an APK SHA-256")
    _origin(config, plan.get("base_url"))
    cases = plan.get("cases")
    if not isinstance(cases, list) or not 1 <= len(cases) <= 20:
        raise APICheckError("API plan needs 1 to 20 cases")
    seen: set[str] = set()
    for case in cases:
        _keys(case, {"id", "method", "path", "headers", "json_body", "expect_status",
                     "expect_json", "response_decode", "timeout_seconds"}, "API case")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not _ID.fullmatch(case_id) or case_id in seen:
            raise APICheckError("API case ID is invalid or duplicated")
        seen.add(case_id)
        if case.get("method") not in _METHODS:
            raise APICheckError("API method is unsupported")
        _path(case.get("path"))
        _headers(case.get("headers", {}))
        if "json_body" in case:
            _validate_body(case["json_body"])
            if len(json.dumps(case["json_body"], ensure_ascii=False).encode("utf-8")) > _MAX_REQUEST:
                raise APICheckError("JSON body exceeds request limit")
        if type(case.get("expect_status")) is not int or not 100 <= case["expect_status"] <= 599:
            raise APICheckError("expect_status must be an HTTP status code")
        expected_json = case.get("expect_json", {})
        if not isinstance(expected_json, dict) or len(expected_json) > 8:
            raise APICheckError("expect_json must be an object with at most eight pointers")
        for pointer, expected in expected_json.items():
            if not isinstance(pointer, str) or not _POINTER.fullmatch(pointer):
                raise APICheckError("expect_json pointer is unsupported")
            if expected is not None and type(expected) not in {str, int, float, bool}:
                raise APICheckError("expect_json values must be JSON scalars")
            if type(expected) is float and not math.isfinite(expected):
                raise APICheckError("expect_json number must be finite")
            if isinstance(expected, str) and len(expected) > 120:
                raise APICheckError("expect_json string value exceeds limit")
        if "response_decode" in case:
            transform = _keys(case["response_decode"], {"kind", "field", "key_env"}, "response_decode")
            if (transform.get("kind") != "base64_utf8_xor_json" or
                    not isinstance(transform.get("field"), str) or not _POINTER.fullmatch(transform["field"]) or
                    not isinstance(transform.get("key_env"), str) or not _ENV.fullmatch(transform["key_env"]) or
                    not expected_json):
                raise APICheckError("response_decode requires a supported kind, field, key_env, and expect_json")
        timeout = case.get("timeout_seconds", 5)
        if type(timeout) is not int or not 1 <= timeout <= 15:
            raise APICheckError("timeout_seconds must be 1..15")
    return plan, sha256(raw).hexdigest()


def _resolved_headers(raw: dict[str, Any]) -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": "MobileHarness-APICheck/1"}
    for name, value in raw.items():
        if isinstance(value, dict):
            secret = os.environ.get(value["env"])
            if not secret:
                raise APICheckError(f"environment variable {value['env']} is missing")
            value = value.get("prefix", "") + secret
        if len(value) > 4096 or "\r" in value or "\n" in value:
            raise APICheckError("resolved header value is invalid")
        headers[name] = value
    return headers


def _pointer_get(document: Any, pointer: str) -> Any:
    current = document
    for part in pointer.split("/")[1:]:
        if isinstance(current, dict):
            current = current.get(part, _MISSING)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _MISSING
        if current is _MISSING:
            return _MISSING
    return current


def _json_document(raw: bytes) -> Any:
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("duplicate JSON key")
            result[name] = value
        return result
    def finite_float(value: str) -> float:
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("nonfinite JSON number")
        return result
    def reject_constant(value: str) -> None:
        raise ValueError("nonstandard JSON constant")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                      parse_float=finite_float, parse_constant=reject_constant)


def _decoded_document(raw: bytes, case: dict, decoder_key: str | None) -> tuple[Any, bytes | None]:
    outer = _json_document(raw)
    transform = case.get("response_decode")
    if transform is None:
        return outer, None
    encoded = _pointer_get(outer, transform["field"])
    if not isinstance(encoded, str) or decoder_key is None:
        raise ValueError("encoded response field is missing")
    ciphertext = b64decode(encoded, validate=True).decode("utf-8")
    plaintext = "".join(chr(ord(char) ^ ord(decoder_key[index % len(decoder_key)]))
                        for index, char in enumerate(ciphertext))
    decoded = plaintext.encode("utf-8")
    if len(decoded) > _MAX_RESPONSE:
        raise ValueError("decoded response exceeds limit")
    return _json_document(decoded), decoded


def run_api_plan(config: ScopeConfig, plan_path: str | Path, *,
                 expected_plan_sha256: str | None = None) -> dict[str, Any]:
    require_non_git_evidence_root(config.evidence_root)
    plan, plan_digest = load_api_plan(config, plan_path)
    if expected_plan_sha256 is not None and plan_digest != expected_plan_sha256:
        raise APICheckError("API plan changed since MCP startup")
    artifact = inspect_apk(config.artifact_path)
    if (not artifact.signature_verified or artifact.package_id != config.package_id
            or artifact.sha256 != plan["artifact_sha256"]):
        raise APICheckError("observed signed APK identity differs from the API plan")
    origin = _origin(config, plan["base_url"])
    prepared: list[tuple[dict, dict[str, str], bytes | None, str | None]] = []
    for case in plan["cases"]:
        headers = _resolved_headers(case.get("headers", {}))
        body = None
        if "json_body" in case:
            body = json.dumps(_resolve_body(case["json_body"]), ensure_ascii=False, allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
            if len(body) > _MAX_REQUEST:
                raise APICheckError("resolved JSON body exceeds request limit")
            headers.setdefault("Content-Type", "application/json")
        decoder_key = None
        if "response_decode" in case:
            name = case["response_decode"]["key_env"]
            decoder_key = os.environ.get(name)
            if not decoder_key or len(decoder_key) > 256:
                raise APICheckError(f"response decoder environment variable {name} is missing or too long")
        prepared.append((case, headers, body, decoder_key))
    store = EvidenceStore(config.evidence_root)
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    run_id = str(uuid4())
    results: list[dict[str, Any]] = []
    for case, headers, body, decoder_key in prepared:
        case_id = case["id"]
        url = origin + case["path"]
        request = Request(url, data=body, headers=headers, method=case["method"])
        status: int | None = None
        response_headers: list[tuple[str, str]] = []
        response_headers_truncated = False
        response_body = b""
        error_code: str | None = None
        try:
            try:
                response = opener.open(request, timeout=case.get("timeout_seconds", 5))
            except HTTPError as exc:
                response = exc
            with response:
                status = response.status
                header_bytes = 0
                for name, value in response.headers.items():
                    item_bytes = len(name.encode("utf-8")) + len(value.encode("utf-8"))
                    if (len(response_headers) >= _MAX_RESPONSE_HEADERS or
                            header_bytes + item_bytes > _MAX_RESPONSE_HEADER_BYTES):
                        response_headers_truncated = True
                        error_code = "RESPONSE_HEADER_LIMIT"
                        break
                    response_headers.append((name, value))
                    header_bytes += item_bytes
                response_body = response.read(_MAX_RESPONSE + 1)
                if len(response_body) > _MAX_RESPONSE:
                    error_code = "RESPONSE_LIMIT"
        except (URLError, OSError, TimeoutError):
            error_code = "TRANSPORT_ERROR"
        decoded_body: bytes | None = None
        json_assertions: list[dict[str, Any]] = []
        if case.get("expect_json") and error_code is None:
            try:
                document, decoded_body = _decoded_document(response_body, case, decoder_key)
                json_assertions = [
                    {"pointer": pointer, "matched": type(_pointer_get(document, pointer)) is type(expected)
                     and _pointer_get(document, pointer) == expected}
                    for pointer, expected in case["expect_json"].items()
                ]
            except (ValueError, UnicodeDecodeError, Base64Error, RecursionError):
                error_code = "RESPONSE_DECODE_ERROR"
        if case.get("expect_json") and not json_assertions:
            json_assertions = [{"pointer": pointer, "matched": None}
                               for pointer in case["expect_json"]]
        raw_exchange = json.dumps({
            "request": {"method": case["method"], "path": case["path"], "headers": headers,
                        "body_base64": b64encode(body or b"").decode("ascii")},
            "response": {"status": status, "headers": response_headers,
                         "headers_truncated": response_headers_truncated,
                         "body_sha256": sha256(response_body).hexdigest(),
                         "body_base64": b64encode(response_body).decode("ascii"),
                         "decoded_body_base64": b64encode(decoded_body).decode("ascii") if decoded_body is not None else None},
            "error_code": error_code,
        }, ensure_ascii=False, sort_keys=True)
        context = EvidenceContext(
            run_id=run_id, attempt_id=case_id, test_id=case_id, condition="DECLARED_RESPONSE_ASSERTION",
            artifact_sha256=artifact.sha256, package_id=artifact.package_id,
            device_serial=None, workflow=None, checkpoint=None, source_kind="BACKEND_API",
            collector="urllib.request", collector_version="1", collection_scope="http_exchange",
            control_event="HTTP_RESPONSE", log_tag="HTTP", capture_started=True,
            capture_complete=error_code is None, workflow_complete=error_code is None,
            identity_verified=False, signed_apk_verified=True,
            policy_sha256=plan_digest, policy_scope_id=config.scope_id,
        )
        evidence = store.capture_restricted_text(context, raw_exchange)
        status_met = status == case["expect_status"]
        result = ("INCONCLUSIVE" if error_code else
                  "PASS" if status_met and all(item["matched"] for item in json_assertions) else "FAIL")
        results.append({
            "case_id": case_id, "method": case["method"], "path": case["path"],
            "expected_status": case["expect_status"], "observed_status": status,
            "status_assertion_met": status_met if status is not None else None,
            "json_assertions": json_assertions,
            "response_decode_kind": case.get("response_decode", {}).get("kind"),
            "assertion_result": result, "error_code": error_code,
            "response_body_bytes": len(response_body), "restricted_evidence_id": evidence.evidence_id,
            "security_verdict": None,
        })
    counts = {kind: sum(item["assertion_result"] == kind for item in results)
              for kind in ("PASS", "FAIL", "INCONCLUSIVE")}
    summary = {
        "schema_version": 1, "source_kind": "BACKEND_API", "run_id": run_id,
        "scope_id": config.scope_id, "package_id": config.package_id,
        "artifact_sha256": artifact.sha256, "plan_sha256": plan_digest,
        "base_origin": origin, "counts": counts, "cases": results,
        "gate_scope": "DECLARED_API_RESPONSE_ASSERTIONS_ONLY", "security_verdict": None,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    folder = config.evidence_root / "api-runs"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{run_id}.json"
    with path.open("x", encoding="utf-8") as output:
        json.dump(summary, output, ensure_ascii=False, indent=2)
    return {**summary, "summary_path": str(path)}
