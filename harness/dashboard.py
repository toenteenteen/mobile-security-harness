"""Read-only loopback dashboard over revalidated, stored assessment runs.

The server renders fresh report data from frozen plans and managed evidence on
each request. It never serves raw captures or trusts a previously written HTML
or JSON report as a current security verdict.
"""

from __future__ import annotations

from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import sqlite3
from urllib.parse import parse_qs, urlsplit

from .config import ScopeConfig
from .evaluation import AttemptStore
from .evidence import EvidenceStore
from .reports import build_report, gate_status
from .runner import RunError, load_plan


RUN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
EVIDENCE_ID = re.compile(r"^[0-9a-f]{32}$")
MAX_RUNS = 50


class DashboardError(ValueError):
    pass


def _h(value: object) -> str:
    return escape(str(value), quote=True)


def _data_root(config: ScopeConfig) -> Path:
    return config.evidence_root.parent


def list_run_ids(config: ScopeConfig) -> list[str]:
    """Only UUID-named local plan files are eligible dashboard entries."""
    root = _data_root(config) / "plans"
    if not root.is_dir() or root.is_symlink():
        return []
    plans = [path for path in root.glob("*.json")
             if path.is_file() and not path.is_symlink() and RUN_ID.fullmatch(path.stem)]
    plans.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    return [path.stem for path in plans[:MAX_RUNS]]


def load_current_report(config: ScopeConfig, run_id: str) -> dict:
    """Recompute the verdicts from managed evidence; written reports may be stale."""
    if not RUN_ID.fullmatch(run_id):
        raise DashboardError("Invalid run ID")
    plan = load_plan(config, run_id)
    database = _data_root(config) / "attempts.sqlite"
    if not database.is_file() or database.is_symlink():
        raise DashboardError("Attempt database is missing")
    attempts = AttemptStore(database).list_attempts(run_id=run_id)
    return build_report(plan, attempts, evidence_store=EvidenceStore(config.evidence_root))


def _layout(title: str, body: str) -> bytes:
    html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_h(title)}</title>"
        "<style>body{font:15px system-ui,sans-serif;color:#1e293b;background:#f8fafc;"
        "max-width:1100px;margin:0 auto;padding:2rem 1rem}h1{font-size:1.7rem}"
        "a{color:#0f4c81}table{border-collapse:collapse;width:100%;background:white}"
        "th,td{padding:.65rem;border-bottom:1px solid #cbd5e1;text-align:left}"
        "th{background:#e2e8f0}.card{background:white;padding:1rem;margin:1rem 0;"
        "border:1px solid #cbd5e1;border-radius:.4rem}.fail{color:#991b1b}"
        ".blocked{color:#92400e}.pass{color:#166534}.muted{color:#475569}"
        "nav a{margin-right:1rem}code{overflow-wrap:anywhere}</style></head><body>"
        "<nav><a href='/'>Runs</a></nav>" + body + "</body></html>"
    )
    return html.encode("utf-8")


def render_index(config: ScopeConfig, *, status: str = "all") -> bytes:
    if status not in {"all", "ready", "failed", "blocked"}:
        raise DashboardError("Invalid status filter")
    rows: list[str] = []
    errors: list[str] = []
    for run_id in list_run_ids(config):
        try:
            report = load_current_report(config, run_id)
            counts = report["coverage"]["counts"]
            gate = gate_status(report)
        except (OSError, ValueError, KeyError, TypeError, RunError, sqlite3.Error) as exc:
            errors.append(f"<li><code>{_h(run_id)}</code>: {_h(type(exc).__name__)} (report unavailable)</li>")
            continue
        if status == "ready" and not gate["ready"]:
            continue
        if status == "failed" and not counts["failing_outcomes"]:
            continue
        if status == "blocked" and not (counts["blocked_units"] or counts["error_units"] or counts["inconclusive_units"]):
            continue
        label = "READY" if gate["ready"] else "NOT READY"
        rows.append(
            "<tr>"
            f"<td><a href='/run/{run_id}'><code>{_h(run_id)}</code></a></td>"
            f"<td>{_h(label)}</td>"
            f"<td>{_h(counts['verified_outcomes'])}/{_h(counts['required_execution_units'])}</td>"
            f"<td class='pass'>{_h(counts['passing_outcomes'])}</td>"
            f"<td class='fail'>{_h(counts['failing_outcomes'])}</td>"
            f"<td class='blocked'>{_h(counts['blocked_units'])} / {_h(counts['error_units'])} / {_h(counts['inconclusive_units'])}</td>"
            "</tr>"
        )
    filter_links = " ".join(f"<a href='/?status={name}'>{_h(name.title())}</a>" for name in ("all", "ready", "failed", "blocked"))
    body = (
        "<h1>Mobile security runs</h1>"
        "<p class='muted'>Local read-only view. Verdicts are rechecked against managed evidence on each request. "
        "No raw evidence or compliance signoff is served.</p>"
        f"<p>Filter: {filter_links}</p>"
        "<table><thead><tr><th>Run</th><th>Gate</th><th>Verified</th><th>Pass</th><th>Fail</th><th>Blocked / error / inconclusive</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
        + ("<p>No runs match this filter.</p>" if not rows else "")
        + ("<div class='card'><h2>Unavailable runs</h2><ul>" + "".join(errors) + "</ul></div>" if errors else "")
    )
    return _layout("Mobile security runs", body)


def render_run(config: ScopeConfig, run_id: str) -> bytes:
    report = load_current_report(config, run_id)
    coverage = report["coverage"]
    counts = coverage["counts"]
    gate = gate_status(report)
    rows = []
    for unit in coverage["units"]:
        verdict = str(unit["verdict"])
        color = "pass" if verdict == "PASS" else "fail" if verdict == "FAIL" else "blocked"
        rows.append(
            "<tr>"
            f"<td><code>{_h(unit['unit_id'])}</code></td>"
            f"<td>{_h(unit['dimension'])}</td>"
            f"<td>{_h(unit['execution_state'])}</td>"
            f"<td class='{color}'>{_h(verdict)}</td>"
            f"<td>{_h(unit['attempt_count'])}</td>"
            "</tr>"
        )
    evidence_links = []
    for attempt in report["attempt_history"]:
        attempt_id = attempt["context"]["attempt_id"]
        for kind, key in (("verdict", "evidence_ids"), ("supporting", "auxiliary_evidence_ids")):
            for evidence_id in attempt["evaluation"].get(key, []):
                if EVIDENCE_ID.fullmatch(evidence_id):
                    evidence_links.append(
                        f"<li><code>{_h(attempt_id)}</code> ({kind}): "
                        f"<a href='/run/{run_id}/evidence/{evidence_id}'><code>{_h(evidence_id)}</code></a></li>"
                    )
    body = (
        f"<h1>Run <code>{_h(run_id)}</code></h1>"
        f"<div class='card'><p>Gate: <strong>{_h('READY' if gate['ready'] else 'NOT READY')}</strong></p>"
        f"<p>Verified {counts['verified_outcomes']}/{counts['required_execution_units']} · "
        f"Pass {counts['passing_outcomes']} · Fail {counts['failing_outcomes']} · "
        f"Blocked {counts['blocked_units']} · Error {counts['error_units']} · "
        f"Inconclusive {counts['inconclusive_units']}</p>"
        f"<p>Validation kinds: {_h(', '.join(report['validation_kinds']) or 'none')}</p>"
        f"<p>Open historical failures: {_h(counts['unresolved_historical_failures'])}; "
        f"invalid evidence attempts: {_h(report['invalid_evidence_attempts'])}</p></div>"
        "<table><thead><tr><th>Unit</th><th>Dimension</th><th>Execution</th><th>Verdict</th><th>Attempts</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
        + "<div class='card'><h2>Evidence metadata</h2><p>Links expose metadata only.</p><ul>"
        + ("".join(evidence_links) if evidence_links else "<li>No managed evidence IDs</li>")
        + "</ul></div>"
    )
    return _layout("Run " + run_id, body)


def render_evidence_metadata(config: ScopeConfig, run_id: str, evidence_id: str) -> bytes:
    if not RUN_ID.fullmatch(run_id) or not EVIDENCE_ID.fullmatch(evidence_id):
        raise DashboardError("Invalid run or evidence ID")
    report = load_current_report(config, run_id)
    allowed = {item for attempt in report["attempt_history"]
               for key in ("evidence_ids", "auxiliary_evidence_ids")
               for item in attempt["evaluation"].get(key, [])}
    if evidence_id not in allowed:
        raise DashboardError("Evidence ID is not attached to this run")
    record = EvidenceStore(config.evidence_root).load(evidence_id)
    if record.context.run_id != run_id:
        raise DashboardError("Evidence context does not match run")
    fields = {
        "evidence_id": record.evidence_id,
        "captured_at": record.captured_at,
        "content_sha256": record.content_sha256,
        "content_bytes": record.content_bytes,
        "redaction_state": record.redaction_state,
        "media_type": record.media_type,
        "collector": record.context.collector,
        "collector_version": record.context.collector_version,
        "attempt_id": record.context.attempt_id,
        "artifact_sha256": record.context.artifact_sha256,
        "device_serial": record.context.device_serial,
    }
    rows = "".join(f"<tr><th>{_h(key)}</th><td><code>{_h(value)}</code></td></tr>" for key, value in fields.items())
    body = f"<h1>Evidence metadata</h1><p><a href='/run/{run_id}'>Back to run</a></p><table>{rows}</table>"
    body += "<p class='muted'>Raw and sanitized content are not served by this dashboard.</p>"
    return _layout("Evidence metadata", body)


def make_server(config: ScopeConfig, port: int = 8765) -> ThreadingHTTPServer:
    if type(port) is not int or not 0 <= port <= 65535:
        raise DashboardError("port must be an integer from 0 to 65535")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _send(self, status: int, content: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            expected_hosts = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            if self.headers.get("Host") not in expected_hosts:
                self._send(403, _layout("Forbidden", "<h1>Forbidden host</h1>"))
                return
            parsed = urlsplit(self.path)
            try:
                if parsed.path == "/":
                    query = parse_qs(parsed.query, max_num_fields=4)
                    if set(query) - {"status"} or len(query.get("status", [])) > 1:
                        raise DashboardError("Invalid filter")
                    content = render_index(config, status=query.get("status", ["all"])[0])
                else:
                    parts = parsed.path.strip("/").split("/")
                    if len(parts) == 2 and parts[0] == "run":
                        content = render_run(config, parts[1])
                    elif len(parts) == 4 and parts[0] == "run" and parts[2] == "evidence":
                        content = render_evidence_metadata(config, parts[1], parts[3])
                    else:
                        self._send(404, _layout("Not found", "<h1>Not found</h1>"))
                        return
                self._send(200, content)
            except (DashboardError, OSError, ValueError, KeyError, TypeError, RunError, sqlite3.Error) as exc:
                self._send(400, _layout("Unavailable", f"<h1>Unavailable</h1><p>{_h(type(exc).__name__)}</p>"))

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve_dashboard(config: ScopeConfig, port: int = 8765) -> None:
    """Block while serving local read-only views until Ctrl+C."""
    with make_server(config, port) as server:
        print(f"Dashboard: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever(poll_interval=0.5)
