"""Loopback workbench over revalidated runs and scoped device inspection.

The server renders fresh report data from frozen plans and managed evidence on
each request. Device actions require an explicit startup option and per-request
scope and origin checks. Raw captures are never served.
"""

from __future__ import annotations

from base64 import b64decode
from binascii import Error as Base64Error
from hashlib import sha256
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import sqlite3
from socketserver import TCPServer
from threading import Lock
from urllib.parse import parse_qs, urlsplit

from .artifact import inspect_apk
from .config import ConfigError, ScopeConfig
from .coverage import AssessmentPlan
from .evaluation import AttemptStore
from .evidence import EvidenceStore, redact_text
from .mobile_workbench import collect_inventory, execute_action
from .reports import build_report, gate_status
from .runner import RunError, load_plan
from .tool_observations import list_tool_observations


RUN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
EVIDENCE_ID = re.compile(r"^[0-9a-f]{32}$")
MAX_RUNS = 50
MAX_FORM_BYTES = 4096
MAX_VISIBLE_PERMISSIONS = 300
MAX_API_RUNS = 20
MAX_API_SUMMARY_BYTES = 128_000
MAX_CLIENT_RUNS = 20
MAX_CLIENT_SUMMARY_BYTES = 32_000
API_CASE_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
API_POINTER = re.compile(r"/(?:[A-Za-z0-9_-]{1,40})(?:/[A-Za-z0-9_-]{1,40}){0,7}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class DashboardError(ValueError):
    pass


class _LoopbackHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        # HTTPServer.server_bind does a reverse-DNS lookup of 127.0.0.1.
        # That lookup can stall on hosted Macs even though the bind succeeds.
        TCPServer.server_bind(self)
        self.server_name = self.server_address[0]
        self.server_port = self.server_address[1]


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


def _load_report_and_plan(config: ScopeConfig, run_id: str) -> tuple[dict, AssessmentPlan]:
    """Return one revalidated report with the exact frozen plan used to build it."""
    if not RUN_ID.fullmatch(run_id):
        raise DashboardError("Invalid run ID")
    plan = load_plan(config, run_id)
    database = _data_root(config) / "attempts.sqlite"
    if not database.is_file() or database.is_symlink():
        raise DashboardError("Attempt database is missing")
    attempts = AttemptStore(database).list_attempts(run_id=run_id)
    return build_report(plan, attempts, evidence_store=EvidenceStore(config.evidence_root)), plan


def load_current_report(config: ScopeConfig, run_id: str) -> dict:
    """Recompute the verdicts from managed evidence; written reports may be stale."""
    return _load_report_and_plan(config, run_id)[0]


_CSS = """
:root{color-scheme:dark;--bg:#0b121a;--panel:#111d27;--panel2:#15242e;
  --line:#2b404c;--text:#e8f1ee;--muted:#a5bac1;--aqua:#79ded0;
  --green:#9ce4bd;--amber:#edc37c;--red:#ff9b91}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
a{color:var(--aqua);text-underline-offset:3px}
a:hover{color:#b2f4e9}
a:focus-visible{outline:3px solid var(--amber);outline-offset:4px;border-radius:2px}
button:focus-visible{outline:3px solid var(--amber);outline-offset:3px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;overflow-wrap:anywhere}
code{font-size:.9em}
.skip{position:absolute;left:16px;top:-60px;z-index:5;background:var(--aqua);color:#08201e;padding:8px 12px}
.skip:focus{top:8px}
.shell{max-width:1500px;margin:0 auto;padding:0 clamp(16px,3.5vw,52px) 44px}
.masthead{min-height:76px;display:flex;align-items:center;gap:24px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px;color:var(--text);text-decoration:none;font:800 .82rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.045em}
.brand-mark{font-size:1.6rem;color:var(--aqua);line-height:1}.brand small{display:block;font-size:.63rem;letter-spacing:.13em;color:var(--muted);margin-top:2px}
.masthead nav{display:flex;gap:4px;margin-left:auto}.masthead nav a{padding:8px 12px;border-radius:4px;text-decoration:none;color:#c5d5d8;font-weight:700}
.masthead nav a:hover,.masthead nav a[aria-current=page]{background:#203944;color:#e9fffa}
.mode{border:1px solid #5a5b49;color:var(--amber);padding:7px 10px;border-radius:4px;white-space:nowrap;font:700 .67rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.07em}
main{min-width:0}.intro{display:flex;justify-content:space-between;align-items:end;gap:24px;padding:32px 0 23px}
.eyebrow{font:700 .7rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--aqua)}
h1{font-size:clamp(2rem,3.8vw,3.2rem);letter-spacing:-.05em;line-height:1.1;margin:8px 0 10px}
h2{font-size:1.18rem;letter-spacing:-.025em;margin:0}h3{font-size:1rem;margin:0}
p{margin:0}.lede{max-width:730px;color:var(--muted)}.context{font:700 .68rem ui-monospace,SFMono-Regular,monospace;color:var(--muted);text-align:right;line-height:1.6;white-space:nowrap}
.crumb{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:.83rem}.crumb a{color:var(--muted)}
.flow{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:1px solid var(--line);background:var(--panel);margin:0 0 20px}
.flow-step{padding:15px 18px;border-right:1px solid var(--line);min-width:0}.flow-step:last-child{border-right:0}
.flow-step small{display:block;color:var(--muted);font:700 .66rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.1em;text-transform:uppercase}
.flow-step strong{display:block;margin-top:5px;font-size:.89rem;overflow-wrap:anywhere}
.flow-step .good{color:var(--green)}.flow-step .warn{color:var(--amber)}.flow-step .bad{color:var(--red)}
.lead-grid{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(280px,.82fr);gap:16px;margin-bottom:20px}
.panel{background:var(--panel);border:1px solid var(--line);min-width:0}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:16px 19px;border-bottom:1px solid var(--line)}
.panel-head small{color:var(--muted);font-size:.76rem}.panel-body{padding:19px}.panel-body>*+*{margin-top:14px}
.label{font:700 .68rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--aqua)}
.scope-name{font-size:1.2rem;font-weight:750;letter-spacing:-.02em;overflow-wrap:anywhere}.hint,.muted{color:var(--muted)}.hint{font-size:.83rem}
.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:13px 20px;margin:20px 0 0}
.facts div{padding-top:10px;border-top:1px solid var(--line);min-width:0}.facts dt{color:var(--muted);font-size:.73rem}.facts dd{margin:3px 0 0;font-size:.87rem;overflow-wrap:anywhere}
.note{border-left:3px solid var(--aqua);padding:10px 13px;background:#19332f;color:#d3eee6;font-size:.82rem}
.gate{background:#291f20;border-color:#654344}.gate .panel-head{border-color:#654344}.gate.ready{background:#162b27;border-color:#426b57}.gate.ready .panel-head{border-color:#426b57}
.gate-state{font-size:clamp(2rem,3vw,2.7rem);font-weight:800;line-height:1.1;letter-spacing:-.05em;color:#ffc2b7;margin:7px 0}.gate.ready .gate-state{color:var(--green)}
.gate-copy{font-size:.84rem;color:#dfc4c1}.gate.ready .gate-copy{color:#bddbca}.gate-link{font-size:.85rem;font-weight:700}
.gate-list{list-style:none;margin:15px 0 0;padding:0}.gate-list li{display:flex;justify-content:space-between;gap:16px;border-top:1px solid #654344;padding:8px 0;font-size:.82rem}.gate.ready .gate-list li{border-color:#426b57}
.gate-list strong{color:#ffc2b7}.gate.ready .gate-list strong{color:var(--green)}
.section{margin-top:18px}.section-head{display:flex;justify-content:space-between;align-items:end;gap:16px;margin-bottom:12px}.section-head p{color:var(--muted);font-size:.82rem;margin-top:3px}
.filter{display:flex;flex-wrap:wrap;gap:4px;border:1px solid var(--line);padding:4px;background:#182630;border-radius:5px}
.filter a{display:inline-block;text-decoration:none;color:#c4d4d7;padding:6px 11px;border-radius:3px;font-size:.8rem;font-weight:700}
.filter a:hover,.filter a[aria-current=page]{background:#31505a;color:white}
.table-scroll{overflow-x:auto;border:1px solid var(--line);background:var(--panel)}
table{width:100%;border-collapse:collapse;text-align:left}caption.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}
th,td{padding:14px 16px;border-bottom:1px solid var(--line);vertical-align:top}th{background:#162630;color:#b3cbd0;font:700 .69rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.1em;text-transform:uppercase;white-space:nowrap}
tr:last-child td{border-bottom:0}tbody tr:hover{background:#172933}.run-table{min-width:760px}.unit-table{min-width:710px}
.run-cell{min-width:290px}.run-cell a{font-weight:700}.run-cell small,.subline{display:block;margin-top:4px;color:var(--muted);font-size:.73rem}
.unit-table{min-width:1050px}.unit-table details{min-width:260px}.unit-table summary{cursor:pointer;color:var(--aqua);font-weight:700}
.unit-cell{min-width:300px;max-width:620px}.number{font:700 .95rem ui-monospace,SFMono-Regular,monospace;font-variant-numeric:tabular-nums}
.pill{display:inline-block;white-space:nowrap;border-radius:3px;padding:4px 7px;font:700 .68rem ui-monospace,SFMono-Regular,monospace;letter-spacing:.035em;text-transform:uppercase}
.pill--pass{color:#c6f7d9;background:#214537}.pill--fail{color:#ffd0ca;background:#4b2b30}.pill--hold{color:#f7d8a2;background:#493b2a}.pill--neutral{color:#d1dfe2;background:#2b3a43}
.pass-text{color:var(--green)}.fail-text{color:var(--red)}.hold-text{color:var(--amber)}
.empty{padding:24px 19px;color:var(--muted);background:var(--panel);border:1px solid var(--line);font-size:.9rem}
.warning{border-color:#705242}.warning .panel-head{border-color:#705242}.warning ul{list-style:none;padding:0;margin:0}.warning li{padding:9px 0;border-top:1px solid var(--line);font-size:.82rem;overflow-wrap:anywhere}.warning li:first-child{border-top:0}
.warning code{margin-right:8px}.warning span{color:var(--muted)}
.record-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;margin:0}.record-grid div{padding:13px 15px;border:1px solid var(--line);margin:-1px 0 0 -1px;min-width:0}.record-grid dt{color:var(--muted);font-size:.72rem}.record-grid dd{margin:5px 0 0;font-size:.95rem;overflow-wrap:anywhere}
.triage-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(275px,.75fr);gap:16px;margin-top:18px}
.finding-list,.evidence-list{list-style:none;margin:0;padding:0}.finding-list li,.evidence-list li{padding:13px 0;border-top:1px solid var(--line);min-width:0}.finding-list li:first-child,.evidence-list li:first-child{border-top:0}
.finding-list strong,.evidence-list strong{display:block;font-size:.88rem;overflow-wrap:anywhere}.finding-list small,.evidence-list small{display:block;color:var(--muted);margin-top:4px;font-size:.75rem;overflow-wrap:anywhere}
.evidence-list a{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
.metadata{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0;margin:0}.metadata div{padding:14px 18px;border-top:1px solid var(--line);min-width:0}.metadata dt{font:.7rem ui-monospace,SFMono-Regular,monospace;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}.metadata dd{margin:5px 0 0;overflow-wrap:anywhere}
.footer{border-top:1px solid var(--line);margin-top:36px;padding-top:15px;color:var(--muted);font-size:.76rem}
.inventory-grid{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(280px,.8fr);gap:16px}
.inventory-stack{display:grid;gap:16px;align-content:start}.inventory-list{list-style:none;margin:0;padding:0}
.inventory-list li{padding:13px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}.inventory-list li:first-child{border-top:0}
.inventory-list strong{display:block;font-size:.88rem}.inventory-list small{display:block;color:var(--muted);margin-top:4px;font-size:.75rem}
.inventory-item{display:flex;gap:12px;justify-content:space-between;align-items:start}.inventory-item>div{min-width:0}
.action-form{flex:none;margin:0}.action-form input{display:none}
.action-button{border:1px solid #69b9aa;background:#244941;color:#e7fff7;padding:7px 10px;border-radius:4px;font:700 .75rem system-ui,sans-serif;cursor:pointer}
.action-button:hover{background:#306354}.action-button:disabled{opacity:.5;cursor:not-allowed}
.inventory-meta{font:.72rem ui-monospace,SFMono-Regular,monospace;color:var(--muted);overflow-wrap:anywhere}
.status-strip{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:#162630;border:1px solid var(--line);padding:12px 16px;margin-bottom:16px}
.status-strip strong{font-size:.85rem}.status-strip .spacer{flex:1}
.signal{border-left:3px solid var(--amber);background:#2d281e;padding:10px 12px;color:#f2dfb9;font-size:.82rem}
.action-result{border-color:#4d7466}.action-result .panel-head{border-color:#4d7466}
.section-jump{display:flex;gap:10px;flex-wrap:wrap;font-size:.8rem;margin:0 0 18px}
.section-jump a{padding:5px 9px;border:1px solid var(--line);border-radius:4px;text-decoration:none}
@media(max-width:900px){.lead-grid,.triage-grid{grid-template-columns:1fr}.flow{grid-template-columns:repeat(2,minmax(0,1fr))}.flow-step:nth-child(2){border-right:0}.flow-step:nth-child(-n+2){border-bottom:1px solid var(--line)}}
@media(max-width:900px){.inventory-grid{grid-template-columns:1fr}}
@media(max-width:600px){.shell{padding:0 14px 30px}.masthead{min-height:65px;gap:9px;flex-wrap:wrap;padding:10px 0}.brand{font-size:.72rem}.brand small{font-size:.55rem}.mode{font-size:.55rem;padding:5px;margin-left:auto}.masthead nav{order:3;width:100%;margin-left:0}.masthead nav a{padding:5px 9px}.intro{display:block;padding:26px 0 18px}.context{text-align:left;margin-top:10px}.flow{grid-template-columns:1fr}.flow-step{border-right:0;border-bottom:1px solid var(--line)}.flow-step:last-child{border-bottom:0}.flow-step:nth-child(2){border-bottom:1px solid var(--line)}.facts,.metadata,.record-grid{grid-template-columns:1fr}.section-head{align-items:start;flex-direction:column}.filter{width:100%;justify-content:space-between}.filter a{padding:6px 8px}.panel-body{padding:16px}.inventory-item{display:block}.action-form{margin-top:9px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""


def _layout(title: str, body: str, *, active: str = "runs", allow_actions: bool = False) -> bytes:
    nav = (
        f"<a href='/'{' aria-current=page' if active == 'runs' else ''}>Runs</a>"
        f"<a href='/device'{' aria-current=page' if active == 'device' else ''}>Device &amp; app</a>"
    )
    mode = "LOCAL · SCOPED ACTIONS" if allow_actions else "LOCAL · READ ONLY"
    html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_h(title)}</title><style>{_CSS}</style></head><body>"
        "<a class='skip' href='#main'>Skip to content</a><div class='shell'>"
        "<header class='masthead'><a class='brand' href='/' aria-label='Mobile Security Harness runs'>"
        "<span class='brand-mark' aria-hidden='true'>◇</span><span>MOBILE HARNESS<small>SECURITY WORKBENCH</small></span></a>"
        f"<nav aria-label='Primary'>{nav}</nav>"
        f"<span class='mode'>{mode}</span></header><main id='main'>"
        + body +
        "</main><footer class='footer'>Current views are rebuilt from managed evidence. "
        "This local workbench is not a MASVS signoff.</footer></div></body></html>"
    )
    return html.encode("utf-8")


def _pill(label: object, kind: str) -> str:
    """Only callers' fixed status classes enter markup; labels are escaped."""
    return f"<span class='pill pill--{kind}'>{_h(label)}</span>"


def _verdict_pill(verdict: object) -> str:
    kind = {"PASS": "pass", "FAIL": "fail", "INCONCLUSIVE": "hold",
            "BLOCKED": "hold", "NOT_RUN": "neutral"}.get(str(verdict), "neutral")
    return _pill(verdict, kind)


def _scope_panel(config: ScopeConfig) -> str:
    descriptor = "Synthetic lab viewer" if config.build_variant == "LAB" else "Current viewer configuration"
    fields = (
        ("Scope ID", config.scope_id), ("Package", config.package_id),
        ("Build variant", config.build_variant), ("Selected device", config.device_serial),
    )
    facts = "".join(f"<div><dt>{name}</dt><dd><code>{_h(value)}</code></dd></div>" for name, value in fields)
    return (
        "<section class='panel' aria-labelledby='scope-title'><div class='panel-head'>"
        "<h2 id='scope-title'>Viewer configuration</h2><small>Selected source</small></div>"
        f"<div class='panel-body'><div class='label'>{descriptor}</div>"
        f"<div class='scope-name'>{_h(config.scope_id)}</div>"
        "<p class='hint'>This is the configuration used to locate local run data. "
        "Runs may have different frozen plans; open one to see its recorded context.</p>"
        f"<dl class='facts'>{facts}</dl>"
        "<p class='note'>Configuration alone is not proof of observed app or device identity.</p>"
        "</div></section>"
    )


def _frozen_plan_panel(plan: AssessmentPlan) -> str:
    """Show identity from the digest-checked plan, never from the viewer config."""
    units = plan.units
    fields = (
        ("Plan ID", plan.plan_id),
        ("Source snapshot", plan.source_snapshot_id),
        ("Packages", ", ".join(sorted({unit.package_id for unit in units})) or "None"),
        ("Source kinds", ", ".join(sorted({unit.source_kind for unit in units})) or "None"),
        ("Devices", ", ".join(sorted({unit.device_serial for unit in units if unit.device_serial})) or "None"),
        ("Artifact digests", ", ".join(sorted({unit.artifact_sha256 for unit in units})) or "None"),
    )
    facts = "".join(f"<div><dt>{name}</dt><dd><code>{_h(value)}</code></dd></div>" for name, value in fields)
    return (
        "<section class='panel' aria-labelledby='scope-title'><div class='panel-head'>"
        "<h2 id='scope-title'>Frozen plan context</h2><small>Digest checked</small></div>"
        "<div class='panel-body'><div class='label'>Recorded for this run</div>"
        f"<div class='scope-name'>{_h(plan.plan_id)}</div>"
        "<p class='hint'>These values come from the stored plan used to recompute this run's verdicts.</p>"
        f"<dl class='facts'>{facts}</dl>"
        "<p class='note'>Only listed plan units and matched observations can support a verdict.</p>"
        "</div></section>"
    )


_BLOCKER_LABELS = {
    "failing_outcomes": "Failing outcomes", "blocked_units": "Blocked units",
    "error_units": "Execution errors", "not_run_units": "Not run",
    "cancelled_units": "Cancelled", "inconclusive_units": "Inconclusive",
    "unknown_applicability": "Unknown applicability", "manual_open": "Manual checks open",
    "unresolved_historical_failures": "Historical failures for review",
    "no_required_execution_units": "No required execution units",
    "invalid_evidence_attempts": "Invalid evidence attempts",
}


def _gate_panel(report: dict | None, *, run_id: str | None = None,
                plan: AssessmentPlan | None = None,
                viewer_config: ScopeConfig | None = None) -> str:
    if report is None:
        return (
            "<section class='panel gate' aria-labelledby='gate-title'><div class='panel-head'>"
            "<h2 id='gate-title'>Latest gate</h2><small>No available run</small></div>"
            "<div class='panel-body'><div class='label'>Current decision</div>"
            "<div class='gate-state'>AWAITING RUN</div>"
            "<p class='gate-copy'>Create a scoped run to populate verified outcomes and open work.</p></div></section>"
        )
    gate = gate_status(report)
    counts = report["coverage"]["counts"]
    state = "READY" if gate["ready"] else "NOT READY"
    blocker_items = "".join(
        f"<li><span>{_h(_BLOCKER_LABELS.get(key, key.replace('_', ' ').title()))}</span><strong>{_h(value)}</strong></li>"
        for key, value in gate["blockers"].items()
    )
    if not blocker_items:
        blocker_items = "<li><span>No open gate blockers for this plan</span><strong>0</strong></li>"
    link = f"<p class='gate-link'><a href='/run/{run_id}'>Open run detail →</a></p>" if run_id else ""
    heading = "Latest available run gate" if run_id else "Release gate"
    source = (
        f"<p class='hint'>Run <code>{_h(run_id)}</code> · frozen plan "
        f"<code>{_h(report['coverage']['plan']['plan_id'])}</code></p>"
        if run_id else ""
    )
    if plan is not None and run_id is not None:
        packages = sorted({unit.package_id for unit in plan.units})
        devices = sorted({unit.device_serial for unit in plan.units if unit.device_serial})
        source += (
            "<p class='hint'>Recorded package: <code>" + _h(", ".join(packages) or "none")
            + "</code> · source snapshot: <code>" + _h(plan.source_snapshot_id)
            + "</code> · device: <code>" + _h(", ".join(devices) or "not specified")
            + "</code>. Open the run for full APK hashes.</p>"
        )
        if viewer_config is not None and (not packages or any(
            unit.package_id != viewer_config.package_id or
            unit.device_serial not in {None, viewer_config.device_serial}
            for unit in plan.units
        )):
            source += (
                "<p class='signal'>This run records a different package or device than the "
                "selected viewer configuration. Its gate does not describe the selected app.</p>"
            )
    return (
        f"<section class='panel gate{' ready' if gate['ready'] else ''}' aria-labelledby='gate-title'>"
        f"<div class='panel-head'><h2 id='gate-title'>{heading}</h2><small>Plan limited</small></div>"
        f"<div class='panel-body'><div class='label'>Current decision</div><div class='gate-state'>{state}</div>"
        f"<p class='gate-copy'>Verified {_h(counts['verified_outcomes'])} / {_h(counts['required_execution_units'])} required units. "
        "This is a decision for the displayed plan only.</p>"
        f"<ul class='gate-list'>{blocker_items}</ul>{source}{link}</div></section>"
    )


def _tool_observations_panel(config: ScopeConfig) -> str:
    """Display only scope-matched metadata, separate from assessment verdicts."""
    inventory = list_tool_observations(config, limit=20)

    def candidate_details(item: dict) -> str:
        preview = item.get("candidate_preview", [])
        if not preview:
            return ""
        items = "".join(
            f"<li><strong>{_h(candidate['kind'])}</strong> {_h(candidate['label'])}"
            f" <small class='subline'>{_h(candidate['location'])}</small></li>"
            for candidate in preview
        )
        more = " (preview; more retained privately)" if item.get("candidate_preview_truncated") else ""
        return (f"<details><summary>Review {_h(len(preview))} candidates{_h(more)}</summary>"
                f"<ul>{items}</ul><small>Scanner candidates need independent verification and PoC.</small>"
                "</details>")

    rows = "".join(
        "<tr>"
        f"<td><strong>{_h({'mobsf': 'MobSF', 'msrf': 'MSRF', 'mobix': 'Mobix', 'appium': 'Appium', 'frida': 'Frida'}[item['tool']])}</strong>"
        f"<small class='subline'>{_h(item['validation_kind'])}</small>{candidate_details(item)}</td>"
        f"<td>{_pill(item['status'], 'neutral')}</td>"
        f"<td class='number'>{_h(item['candidate_count']) if item['tool'] in {'mobsf', 'msrf', 'mobix'} else '—'}</td>"
        f"<td><code>{_h(item['artifact_sha256'])}</code></td>"
        f"<td><small>{_h(item['captured_at'] or 'Time unavailable')}</small></td>"
        "</tr>"
        for item in inventory["entries"]
    )
    content = (
        "<div class='table-scroll'><table><caption class='sr-only'>Stored external tool metadata</caption>"
        "<thead><tr><th scope='col'>Tool</th><th scope='col'>Observation</th>"
        "<th scope='col'>Candidates</th><th scope='col'>APK SHA-256</th><th scope='col'>Recorded</th>"
        "</tr></thead><tbody>" + rows + "</tbody></table></div>"
        if rows else "<div class='empty'>No external tool observations for this scope yet.</div>"
    )
    invalid = (f" {_h(inventory['invalid_count'])} invalid or out-of-scope record(s) were excluded."
               if inventory["invalid_count"] else "")
    return (
        "<section class='section' aria-labelledby='tools-title'><div class='section-head'><div>"
        "<h2 id='tools-title'>External tool observations</h2>"
        "<p>Stored scanner and instrumentation metadata; these do not change a run gate."
        + invalid + "</p></div></div>" + content + "</section>"
    )


def _checked_api_origin(config: ScopeConfig, value: object) -> None:
    if not isinstance(value, str):
        raise DashboardError("Invalid API origin")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        config.validate_url(value)
        host = parsed.hostname or ""
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if (parsed.scheme not in {"http", "https"} or parsed.username or parsed.password
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or port == 0 or (parsed.scheme == "http" and not loopback)):
            raise DashboardError("Invalid API origin")
    except (ConfigError, ValueError) as exc:
        raise DashboardError("API origin is outside the selected scope") from exc


def _checked_api_summary(config: ScopeConfig, path: Path, artifact: object,
                         store: EvidenceStore) -> dict:
    """Recheck response metadata against selected APK and restricted exchange evidence."""
    if (not path.is_file() or path.is_symlink() or not RUN_ID.fullmatch(path.stem)
            or path.stat().st_size > MAX_API_SUMMARY_BYTES):
        raise DashboardError("Invalid API run file")
    summary = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(summary, dict) or any((
            type(summary.get("schema_version")) is not int or summary["schema_version"] != 1,
            summary.get("source_kind") != "BACKEND_API",
            summary.get("run_id") != path.stem,
            summary.get("scope_id") != config.scope_id,
            summary.get("package_id") != config.package_id,
            summary.get("artifact_sha256") != artifact.sha256,
            summary.get("gate_scope") not in {"DECLARED_API_RESPONSE_ASSERTIONS_ONLY",
                                              "DECLARED_API_STATUS_ASSERTIONS_ONLY"},
            summary.get("security_verdict") is not None,
    )):
        raise DashboardError("API run differs from selected scope or APK")
    status_only = summary["gate_scope"] == "DECLARED_API_STATUS_ASSERTIONS_ONLY"
    plan_sha = summary.get("plan_sha256")
    if not isinstance(plan_sha, str) or not SHA256.fullmatch(plan_sha):
        raise DashboardError("Invalid API plan hash")
    _checked_api_origin(config, summary.get("base_origin"))
    raw_cases = summary.get("cases")
    if not isinstance(raw_cases, list) or not 1 <= len(raw_cases) <= 20:
        raise DashboardError("Invalid API cases")
    cases: list[dict] = []
    seen: set[str] = set()
    for case in raw_cases:
        if not isinstance(case, dict):
            raise DashboardError("Invalid API case")
        case_id = case.get("case_id")
        method = case.get("method")
        case_path = case.get("path")
        expected = case.get("expected_status")
        observed = case.get("observed_status")
        error = case.get("error_code")
        evidence_id = case.get("restricted_evidence_id")
        json_assertions = case.get("json_assertions", [] if status_only else None)
        if (not isinstance(case_id, str) or not API_CASE_ID.fullmatch(case_id)
                or case_id in seen or method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
                or not isinstance(case_path, str) or not case_path.startswith("/")
                or len(case_path) > 1024 or type(expected) is not int
                or not 100 <= expected <= 599
                or (observed is not None and (type(observed) is not int or not 100 <= observed <= 599))
                or error not in {None, "RESPONSE_LIMIT", "RESPONSE_HEADER_LIMIT", "TRANSPORT_ERROR", "RESPONSE_DECODE_ERROR"}
                or not isinstance(evidence_id, str) or not EVIDENCE_ID.fullmatch(evidence_id)
                or type(case.get("response_body_bytes")) is not int
                or not isinstance(json_assertions, list) or len(json_assertions) > 8
                or case.get("response_decode_kind") not in {None, "base64_utf8_xor_json"}
                or case.get("security_verdict") is not None):
            raise DashboardError("Invalid API case metadata")
        if status_only and (json_assertions or case.get("response_decode_kind") is not None):
            raise DashboardError("Status-only API run contains JSON assertions")
        seen.add(case_id)
        pointers: set[str] = set()
        for assertion in json_assertions:
            if not isinstance(assertion, dict):
                raise DashboardError("Invalid API JSON assertion")
            pointer = assertion.get("pointer")
            matched = assertion.get("matched")
            if (not isinstance(pointer, str) or not API_POINTER.fullmatch(pointer)
                    or pointer in pointers or matched not in {True, False, None}
                    or (error is None and type(matched) is not bool)
                    or (error is not None and matched is not None)):
                raise DashboardError("Invalid API JSON assertion")
            pointers.add(pointer)
        record = store.load(evidence_id)
        context = record.context
        if (not record.restricted or context.run_id != path.stem
                or context.attempt_id != case_id or context.test_id != case_id
                or context.source_kind != "BACKEND_API"
                or context.condition != ("DECLARED_HTTP_STATUS" if status_only
                                         else "DECLARED_RESPONSE_ASSERTION")
                or context.package_id != config.package_id
                or context.artifact_sha256 != artifact.sha256
                or context.policy_scope_id != config.scope_id
                or context.policy_sha256 != plan_sha or not context.signed_apk_verified
                or context.collection_scope != "http_exchange"
                or context.capture_complete != (error is None)):
            raise DashboardError("API evidence differs from selected scope or run")
        exchange = json.loads(store.read_bytes(record))
        if not isinstance(exchange, dict):
            raise DashboardError("Invalid API exchange")
        request, response = exchange.get("request"), exchange.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise DashboardError("Invalid API exchange")
        try:
            response_body = b64decode(response.get("body_base64"), validate=True)
        except (TypeError, ValueError, Base64Error) as exc:
            raise DashboardError("Invalid API response encoding") from exc
        # Older API runs put the response digest in the summary case; current
        # runs put it inside restricted exchange evidence. Verify either layout
        # against the bytes, and reject conflicting or missing digests.
        if "body_sha256" in response:
            body_digest = response["body_sha256"]
            if ("response_body_sha256" in case
                    and case["response_body_sha256"] != body_digest):
                raise DashboardError("API response digests disagree")
        elif "response_body_sha256" in case:
            body_digest = case["response_body_sha256"]
        else:
            raise DashboardError("API response digest is missing")
        if (not isinstance(body_digest, str) or not SHA256.fullmatch(body_digest)
                or body_digest != sha256(response_body).hexdigest()):
            raise DashboardError("API response digest differs from restricted evidence")
        status_met = observed == expected if observed is not None else None
        result = ("INCONCLUSIVE" if error else "PASS" if status_met and
                  all(item["matched"] for item in json_assertions) else "FAIL")
        status_flag_valid = (case.get("status_assertion_met") == status_met
                             if not status_only else
                             "status_assertion_met" not in case or case["status_assertion_met"] == status_met)
        if (request.get("method") != method or request.get("path") != case_path
                or response.get("status") != observed or exchange.get("error_code") != error
                or not status_flag_valid
                or case.get("response_body_bytes") != len(response_body)
                or case.get("assertion_result") != result):
            raise DashboardError("API result differs from restricted evidence")
        cases.append({"id": case_id, "expected": expected, "observed": observed,
                      "result": result, "json_matched": sum(item["matched"] is True for item in json_assertions),
                      "json_total": len(json_assertions), "evidence_id": evidence_id})
    counts = {kind: sum(item["result"] == kind for item in cases)
              for kind in ("PASS", "FAIL", "INCONCLUSIVE")}
    if (not isinstance(summary.get("counts"), dict)
            or any(type(summary["counts"].get(kind)) is not int for kind in counts)
            or summary["counts"] != counts):
        raise DashboardError("API run counts differ from cases")
    return {"run_id": path.stem, "counts": counts, "cases": cases,
            "gate_scope": summary["gate_scope"]}


def _api_runs_panel(config: ScopeConfig) -> str:
    root = config.evidence_root / "api-runs"
    runs: list[dict] = []
    excluded = 0
    notice = ""
    if root.is_dir() and not root.is_symlink():
        paths = [path for path in root.glob("*.json") if path.is_file() and not path.is_symlink()
                 and RUN_ID.fullmatch(path.stem)]
        paths.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        paths = paths[:MAX_API_RUNS]
        if paths:
            try:
                artifact = inspect_apk(config.artifact_path)
                if not artifact.signature_verified or artifact.package_id != config.package_id:
                    raise DashboardError("Selected APK identity is invalid")
                store = EvidenceStore(config.evidence_root)
                for path in paths:
                    try:
                        runs.append(_checked_api_summary(config, path, artifact, store))
                    except (OSError, ValueError, KeyError, TypeError):
                        excluded += 1
            except (OSError, ValueError, RuntimeError):
                notice = "Selected signed APK unavailable; API summaries are hidden."
    entries = []
    for run in runs:
        status_only = run["gate_scope"] == "DECLARED_API_STATUS_ASSERTIONS_ONLY"
        cases = "".join(
            "<tr>"
            f"<td><code>{_h(case['id'])}</code></td>"
            f"<td>{_verdict_pill(case['result'])}</td>"
            f"<td>{_h(case['expected'])}</td><td>{_h(case['observed'] if case['observed'] is not None else '—')}</td>"
            f"<td>{'Status only' if status_only else _h(case['json_matched']) + ' / ' + _h(case['json_total'])}</td>"
            f"<td><code>{_h(case['evidence_id'])}</code></td>"
            "</tr>"
            for case in run["cases"]
        )
        counts = run["counts"]
        entries.append(
            "<details class='panel'><summary class='panel-body'>"
            f"<code>{_h(run['run_id'])}</code> · {_h(counts['PASS'])} pass / "
            f"{_h(counts['FAIL'])} fail / {_h(counts['INCONCLUSIVE'])} inconclusive"
            f" · {'Status only (legacy)' if status_only else 'Response and JSON assertions'}"
            "</summary><div class='table-scroll'><table><caption class='sr-only'>API response cases</caption>"
            "<thead><tr><th>Case</th><th>Assertion</th><th>Expected HTTP</th>"
            "<th>Observed HTTP</th><th>Assertion mode / JSON checks</th><th>Restricted evidence ID</th></tr></thead>"
            f"<tbody>{cases}</tbody></table></div></details>"
        )
    content = "".join(entries) if entries else (
        f"<div class='empty'>{_h(notice or 'No validated API response runs for this scope yet.')}</div>"
    )
    omitted = f" {_h(excluded)} invalid or out-of-scope run(s) excluded." if excluded else ""
    return (
        "<section class='section' aria-labelledby='api-runs-title'><div class='section-head'><div>"
        "<h2 id='api-runs-title'>Backend API response checks</h2>"
        "<p>APK and HTTP status evidence rechecked. Status-only legacy runs are labeled; "
        "JSON match flags in response-assertion runs are recorded results. "
        "Response assertions do not change the mobile run gate or establish a security verdict."
        + omitted + "</p></div></div>" + content + "</section>"
    )


def _checked_client_summary(config: ScopeConfig, path: Path, artifact: object,
                            store: EvidenceStore) -> dict:
    """Check stored client observation context and raw-log integrity without rendering log text."""
    if (not path.is_file() or path.is_symlink() or not EVIDENCE_ID.fullmatch(path.stem)
            or path.stat().st_size > MAX_CLIENT_SUMMARY_BYTES):
        raise DashboardError("Invalid client observation file")
    summary = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(summary, dict) or any((
            summary.get("source_kind") != "LIVE_CLIENT_OBSERVATION",
            summary.get("run_id") != path.stem,
            summary.get("scope_id") != config.scope_id,
            summary.get("package_id") != config.package_id,
            summary.get("device_serial") != config.device_serial,
            summary.get("artifact_sha256") != artifact.sha256,
            summary.get("security_verdict") is not None,
    )):
        raise DashboardError("Client observation differs from selected scope or APK")
    attempt_id = summary.get("attempt_id")
    evidence_id = summary.get("restricted_evidence_id")
    mode = summary.get("observation_mode")
    expected = summary.get("expected_log_observation")
    matches = summary.get("log_match_count")
    capture_complete = summary.get("capture_complete")
    identity_verified = summary.get("installed_identity_verified")
    execution_state = summary.get("execution_state")
    pattern_sha = summary.get("log_pattern_sha256")
    if (not isinstance(attempt_id, str) or not EVIDENCE_ID.fullmatch(attempt_id)
            or not isinstance(evidence_id, str) or not EVIDENCE_ID.fullmatch(evidence_id)
            or mode not in {"MANUAL_WINDOW", "REGISTERED_WORKFLOW"}
            or expected not in {"present", "absent"}
            or type(matches) is not int or matches < 0
            or type(capture_complete) is not bool or type(identity_verified) is not bool
            or execution_state not in {"COMPLETED", "BLOCKED"}
            or not isinstance(pattern_sha, str) or not SHA256.fullmatch(pattern_sha)):
        raise DashboardError("Invalid client observation metadata")
    manual = mode == "MANUAL_WINDOW"
    if manual:
        duration = summary.get("manual_seconds")
        workflow_complete = summary.get("manual_window_completed")
        workflow_label = "operator_manual"
        if (type(duration) is not int or not 5 <= duration <= 60
                or summary.get("workflow") is not None
                or summary.get("workflow_sha256") is not None
                or summary.get("workflow_completed") is not None
                or type(workflow_complete) is not bool):
            raise DashboardError("Invalid client manual window")
    else:
        workflow_label = summary.get("workflow")
        workflow_complete = summary.get("workflow_completed")
        workflow_sha = summary.get("workflow_sha256")
        if (summary.get("manual_seconds") is not None
                or summary.get("manual_window_completed") is not None
                or not isinstance(workflow_label, str) or not workflow_label
                or not isinstance(workflow_sha, str) or not SHA256.fullmatch(workflow_sha)
                or type(workflow_complete) is not bool):
            raise DashboardError("Invalid client workflow")
    complete = bool(workflow_complete and capture_complete and identity_verified)
    assertion_met = ((matches > 0 if expected == "present" else matches == 0)
                     if complete else None)
    if (summary.get("execution_state") != ("COMPLETED" if complete else "BLOCKED")
            or summary.get("assertion_met") is not assertion_met):
        raise DashboardError("Client observation status differs from its metadata")
    record = store.load(evidence_id)
    context = record.context
    if (not record.restricted or context.run_id != path.stem
            or context.attempt_id != attempt_id or context.test_id != "CLIENT-LOG-OBS"
            or context.source_kind != "TARGET_APP" or context.condition != expected
            or context.artifact_sha256 != artifact.sha256
            or context.artifact_signer_sha256 != artifact.signer_sha256
            or context.package_id != config.package_id
            or context.device_serial != config.device_serial
            or context.workflow != workflow_label
            or context.checkpoint != "after_observation_window"
            or context.control_event != mode or not context.capture_started
            or context.capture_complete != capture_complete
            or context.workflow_complete != workflow_complete
            or context.identity_verified != identity_verified
            or not context.signed_apk_verified):
        raise DashboardError("Client evidence differs from selected scope or run")
    store.read_bytes(record)
    return {"run_id": path.stem, "mode": mode, "state": execution_state,
            "expected": expected, "matches": matches,
            "assertion": assertion_met, "evidence_id": evidence_id}


def _client_runs_panel(config: ScopeConfig) -> str:
    root = config.evidence_root / "client-runs"
    runs: list[dict] = []
    excluded = 0
    notice = ""
    if root.is_dir() and not root.is_symlink():
        paths = [path for path in root.glob("*.json") if path.is_file() and not path.is_symlink()
                 and EVIDENCE_ID.fullmatch(path.stem)]
        paths.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        paths = paths[:MAX_CLIENT_RUNS]
        if paths:
            try:
                artifact = inspect_apk(config.artifact_path)
                if not artifact.signature_verified or artifact.package_id != config.package_id:
                    raise DashboardError("Selected APK identity is invalid")
                store = EvidenceStore(config.evidence_root)
                for path in paths:
                    try:
                        runs.append(_checked_client_summary(config, path, artifact, store))
                    except (OSError, ValueError, KeyError, TypeError):
                        excluded += 1
            except (OSError, ValueError, RuntimeError):
                notice = "Selected signed APK unavailable; client summaries are hidden."
    rows = "".join(
        "<tr>"
        f"<td><code>{_h(run['run_id'])}</code></td>"
        f"<td>{_h(run['mode'])}</td><td>{_pill(run['state'], 'pass' if run['state'] == 'COMPLETED' else 'hold')}</td>"
        f"<td>{_h(run['expected'])}</td><td>{_h(run['matches'])}</td>"
        f"<td>{_h('Met' if run['assertion'] is True else 'Not met' if run['assertion'] is False else 'Unknown')}</td>"
        f"<td><code>{_h(run['evidence_id'])}</code></td>"
        "</tr>"
        for run in runs
    )
    content = (
        "<div class='table-scroll'><table><caption class='sr-only'>Scoped client observations</caption>"
        "<thead><tr><th>Run</th><th>Mode</th><th>Execution</th><th>Expected log</th>"
        "<th>Recorded matches</th><th>Assertion</th><th>Restricted evidence ID</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
        if rows else f"<div class='empty'>{_h(notice or 'No validated client observations for this scope yet.')}</div>"
    )
    omitted = f" {_h(excluded)} invalid or out-of-scope run(s) excluded." if excluded else ""
    return (
        "<section class='section' aria-labelledby='client-runs-title'><div class='section-head'><div>"
        "<h2 id='client-runs-title'>Client observations</h2>"
        "<p>Selected APK and restricted log integrity checked. Match counts are stored observations, "
        "not re-evaluated log searches or security verdicts."
        + omitted + "</p></div></div>" + content + "</section>"
    )


def _display(value: object, *, limit: int = 240) -> str:
    """Bound and escape collector text before rendering it in the workbench."""
    result = redact_text(str(value))
    return _h(result[:limit] + ("…" if len(result) > limit else ""))


def _entries(value: object, *, limit: int = 200) -> list[dict]:
    return [item for item in value[:limit] if isinstance(item, dict)] if isinstance(value, list) else []


def _facts(fields: tuple[tuple[str, object], ...]) -> str:
    return "<dl class='facts'>" + "".join(
        f"<div><dt>{_h(label)}</dt><dd><code>{_display(value)}</code></dd></div>"
        for label, value in fields
    ) + "</dl>"


def _action_form(kind: str, target: str, digest: str, csrf_token: str | None,
                 *, enabled: bool, label: str) -> str:
    if not enabled or not csrf_token:
        return "<span class='inventory-meta'>Action unavailable</span>"
    return (
        "<form class='action-form' method='post' action='/device/action'>"
        f"<input type='hidden' name='kind' value='{_h(kind)}'>"
        f"<input type='hidden' name='target' value='{_h(target)}'>"
        f"<input type='hidden' name='artifact_sha256' value='{_h(digest)}'>"
        f"<input type='hidden' name='csrf' value='{_h(csrf_token)}'>"
        f"<button class='action-button' type='submit'>{_h(label)}</button></form>"
    )


def _intent_filter_omissions(intent: dict) -> str:
    notes: list[str] = []
    for key, label in (("actions_truncated", "action"),
                       ("categories_truncated", "category")):
        count = intent.get(key)
        if type(count) is int and count > 0:
            notes.append(f"{count} additional {label}(s) omitted")
    if intent.get("data_truncated") is True:
        notes.append("Data declarations truncated")
    return "<small class='hold-text'>" + _h(" · ".join(notes)) + "</small>" if notes else ""


def _device_connection(inventory: dict, *, allow_actions: bool) -> str:
    device = inventory.get("device") if isinstance(inventory.get("device"), dict) else {}
    state = str(device.get("state", "UNAVAILABLE"))
    kind = "pass" if state == "VERIFIED" else "hold"
    identity = device.get("installed_identity")
    identity_note = ("Installed app identity verified" if isinstance(identity, dict)
                     and identity.get("verified") is True else "Installed app identity unavailable")
    return (
        "<div class='status-strip' aria-label='Device connection'>"
        f"{_pill(state, kind)}<strong>{_display(device.get('serial', inventory.get('package_id', 'No device')))}</strong>"
        f"<span class='hint'>{_h(identity_note)}</span><span class='spacer'></span>"
        f"{_pill('ACTIONS ENABLED' if allow_actions else 'ACTIONS OFF', 'hold' if allow_actions else 'neutral')}"
        "</div>"
    )


def _component_panel(title: str, anchor: str, rows: list[dict], *, kind: str,
                     digest: str, csrf_token: str | None, actions_enabled: bool) -> str:
    items: list[str] = []
    for item in rows:
        name = str(item.get("name", ""))
        if not name:
            continue
        export_state = item.get("exported")
        exported = export_state is True
        export_label = ("Exported" if export_state is True else "Not exported"
                        if export_state is False else "Unknown/implicit — review effective OS state")
        permission = item.get("permission") or "No component permission declared"
        filters = item.get("intent_filters")
        filter_count = len(filters) if isinstance(filters, list) else 0
        omitted = item.get("intent_filters_truncated")
        omitted_count = omitted if type(omitted) is int and omitted > 0 else 0
        filter_items = "".join(
            "<li><small>Actions: " + _display(", ".join(map(str, intent.get("actions", []))) or "—")
            + " · Categories: " + _display(", ".join(map(str, intent.get("categories", []))) or "—")
            + "</small><small>Data: "
            + _display(", ".join(", ".join(f"{key}={value}" for key, value in data.items())
                                   for data in intent.get("data", []) if isinstance(data, dict)) or "—")
            + "</small>" + _intent_filter_omissions(intent) + "</li>"
            for intent in filters if isinstance(intent, dict)
        ) if isinstance(filters, list) else ""
        launchable = item.get("launchable") is True
        meta = f"{export_label} · {permission}"
        if kind == "activity":
            meta += f" · {filter_count} intent filter(s)"
        omitted_note = (f"<p class='signal'>{omitted_count} additional intent filter(s) "
                        "omitted by collector.</p>" if omitted_count else "")
        action = (_action_form("activity", name, digest, csrf_token,
                               enabled=actions_enabled and exported and launchable,
                               label="Launch activity") if kind == "activity" else "")
        provider_metadata = (
            "<small>Authorities: <code>" + _display(item.get("authorities") or "Not declared")
            + "</code> · Read permission: <code>" + _display(item.get("read_permission") or "Not declared")
            + "</code> · Write permission: <code>" + _display(item.get("write_permission") or "Not declared")
            + "</code></small>"
            if kind == "providers" else ""
        )
        items.append(
            "<li class='inventory-item'><div>"
            f"<strong><code>{_display(name)}</code></strong>"
            f"<small>{_display(meta)}</small>"
            + provider_metadata
            + (f"<details><summary>Intent filters</summary><ul class='inventory-list'>{filter_items}</ul>"
               f"{omitted_note}</details>" if filter_items or omitted_note else "")
            + f"</div>{action}</li>"
        )
    content = "<ul class='inventory-list'>" + "".join(items) + "</ul>" if items else "<p class='hint'>None declared in the APK manifest.</p>"
    return (
        f"<section class='panel' id='{anchor}' aria-labelledby='{anchor}-title'>"
        f"<div class='panel-head'><h2 id='{anchor}-title'>{_h(title)}</h2>"
        f"<small>{len(items)} declared</small></div><div class='panel-body'>{content}</div></section>"
    )


def _concrete_deep_link(item: dict) -> str | None:
    if item.get("action_allowed") is not True:
        return None
    scheme, host = str(item.get("scheme", "")), str(item.get("host", ""))
    path = str(item.get("path") or item.get("path_prefix") or "/")
    if scheme not in {"http", "https"} or not host or not path.startswith("/"):
        return None
    if any(char in scheme + host + path for char in "*{}?# "):
        return None
    port = item.get("port")
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        return None
    target = f"{scheme}://{host}{':' + str(port) if port else ''}{path}"
    parts = urlsplit(target)
    if parts.hostname != host or parts.username or parts.password or parts.port != port:
        return None
    return target


def _deep_links_panel(rows: list[dict], digest: str, csrf_token: str | None,
                      *, actions_enabled: bool) -> str:
    items: list[str] = []
    for item in rows:
        target = _concrete_deep_link(item)
        pattern = item.get("uri_pattern") or target or "No concrete URL"
        activity = item.get("activity") or "Activity unavailable"
        action = _action_form("deeplink", target or "", digest, csrf_token,
                              enabled=actions_enabled and target is not None,
                              label="Open deep link")
        items.append(
            "<li class='inventory-item'><div>"
            f"<strong><code>{_display(pattern)}</code></strong>"
            f"<small>Activity <code>{_display(activity)}</code> · "
            f"{'Concrete scoped URL' if target else 'Review declaration before use'}</small>"
            f"</div>{action}</li>"
        )
    content = "<ul class='inventory-list'>" + "".join(items) + "</ul>" if items else "<p class='hint'>No HTTP(S) deep links declared.</p>"
    return (
        "<section class='panel' id='deep-links' aria-labelledby='deep-links-title'>"
        "<div class='panel-head'><h2 id='deep-links-title'>Deep links</h2>"
        f"<small>{len(items)} declared</small></div><div class='panel-body'>{content}</div></section>"
    )


def _permissions_panel(rows: list[dict], grants: object) -> str:
    grant_map = {item["name"]: item.get("granted")
                 for item in _entries(grants, limit=MAX_VISIBLE_PERMISSIONS)
                 if isinstance(item.get("name"), str)}
    items = "".join(
        "<li><strong><code>" + _display(item.get("name", "")) + "</code></strong>"
        + (f"<small>Maximum SDK {_display(item['max_sdk_version'])}</small>" if item.get("max_sdk_version") is not None else "")
        + ("<small>Runtime grant: " + ("Granted" if grant_map[item["name"]] is True else
            "Denied" if grant_map[item["name"]] is False else "Unavailable") + "</small>"
           if item["name"] in grant_map else "<small>Runtime grant: Unavailable</small>")
        + "</li>"
        for item in rows if item.get("name")
    )
    return (
        "<section class='panel' id='permissions' aria-labelledby='permissions-title'>"
        "<div class='panel-head'><h2 id='permissions-title'>Requested permissions</h2>"
        f"<small>{len(rows)} manifest entries</small></div><div class='panel-body'>"
        "<p class='hint'>Declared by the APK; a declaration does not prove runtime grant or use.</p>"
        + (f"<ul class='inventory-list'>{items}</ul>" if items else "<p class='hint'>No requested permissions found.</p>")
        + "</div></section>"
    )


def _manifest_security_panel(inventory: dict) -> str:
    flags = inventory.get("application_flags")
    truncation = inventory.get("truncation")
    flag_rows: list[tuple[str, object]] = []
    if isinstance(flags, dict):
        for name, value in sorted(flags.items())[:30]:
            if not isinstance(value, dict):
                continue
            observed = value.get("observed")
            explicit = value.get("explicit")
            flag_rows.append((str(name),
                              f"observed={observed if observed is not None else 'Unknown'}; "
                              f"explicit={explicit if explicit is not None else 'Unknown'}"))
    fields = (("Network security config declared",
               inventory.get("network_security_config_declared", "Unknown")), *flag_rows)
    if isinstance(truncation, dict) and type(truncation.get("deep_link_combinations_checked")) is int:
        fields += (("Deep-link combinations checked",
                    truncation["deep_link_combinations_checked"]),)
    return (
        "<section class='panel' id='manifest-security' aria-labelledby='manifest-security-title'>"
        "<div class='panel-head'><h2 id='manifest-security-title'>Manifest security declarations</h2>"
        "<small>Compiled APK only</small></div><div class='panel-body'>"
        "<p class='hint'>These are compiled declarations, not effective runtime behavior or a verdict. "
        "Network security config presence does not describe its contents.</p>"
        f"{_facts(fields)}</div></section>"
    )


def _action_result_panel(result: dict | None) -> str:
    if not isinstance(result, dict):
        return ""
    state = str(result.get("execution_state", "UNKNOWN"))
    fields = (
        ("Action", result.get("kind", "—")),
        ("Target", result.get("target_display", "—")),
        ("Execution", state),
        ("Package", result.get("package_id", "—")),
        ("Device", result.get("device_serial", "—")),
        ("APK SHA-256", result.get("artifact_sha256", "—")),
        ("Foreground before", result.get("foreground_before", "—")),
        ("Foreground after", result.get("foreground_after", "—")),
        ("Android-reported activity", result.get("intent_resolution", "—")),
        ("Dispatch and app foreground observed", result.get("postcondition_observed", "—")),
        ("Started", result.get("started_at_utc", "—")),
        ("Finished", result.get("completed_at_utc", "—")),
        ("Action ID", result.get("action_id", "—")),
    )
    return (
        "<section class='section panel action-result' aria-labelledby='action-result-title'>"
        "<div class='panel-head'><h2 id='action-result-title'>Last action result</h2>"
        f"<small>{_display(state)}</small></div><div class='panel-body'>"
        "<p class='hint'>This is an ADB observation, not a vulnerability verdict. Refreshing this receipt does not repeat the action.</p>"
        f"{_facts(fields)}</div></section>"
    )


def _latest_harness_panel(config: ScopeConfig, artifact_sha256: str) -> str:
    for run_id in list_run_ids(config):
        try:
            report, plan = _load_report_and_plan(config, run_id)
        except (OSError, ValueError, KeyError, TypeError, RunError, sqlite3.Error):
            continue
        if not plan.units or any(
            unit.package_id != config.package_id or
            unit.artifact_sha256 != artifact_sha256 or
            unit.device_serial not in {None, config.device_serial}
            for unit in plan.units
        ):
            continue
        gate = gate_status(report)
        counts = report["coverage"]["counts"]
        return (
            "<section class='panel' id='harness-status' aria-labelledby='harness-status-title'>"
            "<div class='panel-head'><h2 id='harness-status-title'>Harness status</h2>"
            f"<small>Latest available run</small></div><div class='panel-body'>"
            f"{_pill('READY' if gate['ready'] else 'NOT READY', 'pass' if gate['ready'] else 'fail')}"
            f"<p class='hint'>{_h(counts['verified_outcomes'])} / {_h(counts['required_execution_units'])} outcomes verified; "
            f"{_h(counts['failing_outcomes'])} failing, {_h(counts['blocked_units'])} blocked, "
            f"{_h(counts['not_run_units'])} not run.</p>"
            f"<p><a href='/run/{run_id}'>Open findings and reproduction context →</a></p>"
            "</div></section>"
        )
    return (
        "<section class='panel' id='harness-status' aria-labelledby='harness-status-title'>"
        "<div class='panel-head'><h2 id='harness-status-title'>Harness status</h2>"
        "<small>No available run</small></div><div class='panel-body'>"
        "<p class='hint'>No revalidated run matches this package, APK digest, and selected device.</p>"
        "</div></section>"
    )


def render_device(config: ScopeConfig, *, allow_actions: bool = False,
                  csrf_token: str | None = None, action_result: dict | None = None) -> bytes:
    """Render live, bounded inventory and optional scope-gated ADB controls."""
    try:
        inventory = collect_inventory(config, include_device=True)
    except (OSError, ValueError, RuntimeError):
        body = (
            "<div class='intro'><div><div class='eyebrow'>Scoped app / live inspection</div>"
            "<h1>Device &amp; app inventory</h1>"
            "<p class='lede'>Inventory is unavailable for this configuration.</p></div></div>"
            "<section class='panel warning'><div class='panel-head'><h2>Inventory unavailable</h2></div>"
            "<div class='panel-body'><p>Build or select the authorized signed APK, check Android SDK tools, "
            "and verify the configured package before refreshing.</p></div></section>"
        )
        return _layout("Device & app inventory", body, active="device", allow_actions=allow_actions)
    artifact = inventory.get("artifact") if isinstance(inventory.get("artifact"), dict) else {}
    device = inventory.get("device") if isinstance(inventory.get("device"), dict) else {}
    components = inventory.get("components") if isinstance(inventory.get("components"), dict) else {}
    provenance = inventory.get("provenance") if isinstance(inventory.get("provenance"), dict) else {}
    truncation = inventory.get("truncation") if isinstance(inventory.get("truncation"), dict) else {}
    obfuscation = inventory.get("obfuscation") if isinstance(inventory.get("obfuscation"), dict) else {}
    digest = str(artifact.get("sha256", ""))
    actions_enabled = allow_actions and device.get("state") == "VERIFIED" and bool(csrf_token)
    artifact_facts = (
        ("Package", inventory.get("package_id", config.package_id)),
        ("APK SHA-256", digest or "Unavailable"),
        ("Version", artifact.get("version_name", "Unavailable")),
        ("Version code", artifact.get("version_code", "Unavailable")),
        ("Min / target SDK", f"{artifact.get('min_sdk', '—')} / {artifact.get('target_sdk', '—')}"),
        ("Signer SHA-256", artifact.get("signer_sha256", "Unavailable")),
        ("Signature verified", artifact.get("signature_verified", False)),
        ("Manifest collector", provenance.get("manifest_collector", "Unavailable")),
        ("Manifest SHA-256", provenance.get("manifest_sha256", "Unavailable")),
    )
    device_facts = (
        ("Serial", device.get("serial", config.device_serial)),
        ("State", device.get("state", "UNAVAILABLE")),
        ("Model", device.get("model", "Unavailable")),
        ("API level", device.get("api_level", "Unavailable")),
        ("Installed APK SHA-256", device.get("installed_identity", {}).get("observed_sha256", "Unavailable")
         if isinstance(device.get("installed_identity"), dict) else "Unavailable"),
        ("Reason", device.get("reason", "—")),
    )
    obf_state = str(obfuscation.get("state", "UNKNOWN"))
    signals = obfuscation.get("signals") if isinstance(obfuscation.get("signals"), list) else []
    signals_html = "".join(f"<li>{_display(item)}</li>" for item in signals[:20])
    candidates = _entries(inventory.get("candidates"))
    candidate_html = "".join(
        "<li><span class='label'>Review candidate · " + _display(item.get("source", "inventory")) + "</span>"
        + f"<strong>{_display(item.get('title', 'Untitled'))}</strong>"
        + (f"<small>Component: <code>{_display(item['component'])}</code></small>"
           if item.get("component") else "")
        + f"<small>{_display(item.get('reason', 'No rationale'))}</small></li>"
        for item in candidates
    )
    omitted_categories = {"activities", "services", "receivers", "providers",
                          "permissions", "deep_links"}
    clipped = [(key, value) for key, value in truncation.items()
               if key in omitted_categories and type(value) is int and value > 0]
    incomplete_deep_links = truncation.get("deep_links_incomplete") is True
    deep_link_lower_bound = truncation.get("deep_links_omitted_at_least")
    truncation_notice = (
        "<p class='signal'>"
        + ("Deep-link inventory incomplete. " if incomplete_deep_links else "")
        + (f"At least {deep_link_lower_bound} additional deep link(s) omitted. "
           if type(deep_link_lower_bound) is int and deep_link_lower_bound > 0 else "")
        + ("Collector limits omitted " + _display(", ".join(f"{key}: {value}" for key, value in clipped))
           + " additional entries. " if clipped else "")
        + "This inventory is partial.</p>"
        if clipped or incomplete_deep_links or type(deep_link_lower_bound) is int and deep_link_lower_bound > 0 else ""
    )
    body = (
        "<div class='intro'><div><div class='eyebrow'>Scoped app / live inspection</div>"
        "<h1>Device &amp; app inventory</h1>"
        "<p class='lede'>Manifest facts, selected ADB identity, and bounded review candidates. "
        "Only harness runs can establish PASS or FAIL.</p></div>"
        f"<div class='context'>{_display(config.scope_id)}<br>{_display(inventory.get('collected_at_utc', 'Time unavailable'))}</div></div>"
        + _device_connection(inventory, allow_actions=allow_actions)
        + truncation_notice
        + "<nav class='section-jump' aria-label='Inventory sections'>"
        "<a href='#activities'>Activities</a><a href='#deep-links'>Deep links</a>"
        "<a href='#permissions'>Permissions</a><a href='#other-components'>Components</a>"
        "<a href='#manifest-security'>Manifest security</a><a href='#signals'>Signals</a>"
        "<a href='#harness-status'>Harness status</a></nav>"
        + _action_result_panel(action_result)
        + "<div class='lead-grid'>"
        "<section class='panel' aria-labelledby='artifact-title'><div class='panel-head'>"
        "<h2 id='artifact-title'>APK provenance</h2><small>Selected local artifact</small></div>"
        f"<div class='panel-body'>{_facts(artifact_facts)}</div></section>"
        "<section class='panel' aria-labelledby='device-title'><div class='panel-head'>"
        "<h2 id='device-title'>ADB device</h2><small>Observed now</small></div>"
        f"<div class='panel-body'>{_facts(device_facts)}</div></section></div>"
        "<div class='inventory-grid'><div class='inventory-stack'>"
        + _component_panel("Activities", "activities", _entries(components.get("activities")),
                           kind="activity", digest=digest, csrf_token=csrf_token,
                           actions_enabled=actions_enabled)
        + _deep_links_panel(_entries(components.get("deep_links")), digest, csrf_token,
                            actions_enabled=actions_enabled)
        + _permissions_panel(_entries(components.get("permissions"), limit=MAX_VISIBLE_PERMISSIONS),
                             device.get("permission_grants"))
        + "<div id='other-components' class='inventory-stack'>"
        + "".join(_component_panel(label, anchor, _entries(components.get(key)), kind=key,
                                  digest=digest, csrf_token=None, actions_enabled=False)
                  for label, anchor, key in (("Services", "services", "services"),
                                              ("Receivers", "receivers", "receivers"),
                                              ("Providers", "providers", "providers")))
        + "</div></div><div class='inventory-stack'>"
        + _latest_harness_panel(config, digest)
        + _manifest_security_panel(inventory)
        + "<section class='panel' id='signals' aria-labelledby='signals-title'>"
        "<div class='panel-head'><h2 id='signals-title'>Static signals</h2><small>Heuristic only</small></div>"
        f"<div class='panel-body'>{_pill(obf_state, 'hold')}"
        f"<p class='hint'>Obfuscation tool hint: {_display(obfuscation.get('tool_hint', 'Unknown'))}. "
        "This is not a protection verdict.</p>"
        f"<p class='inventory-meta'>Confidence: {_display(obfuscation.get('confidence', 'UNKNOWN'))} · "
        f"DEX files: {_display(obfuscation.get('dex_files', '—'))} · "
        f"Sampled descriptors: {_display(obfuscation.get('sampled_class_descriptors', '—'))} · "
        f"Short class ratio: {_display(obfuscation.get('short_class_ratio', '—'))}</p>"
        + (f"<ul class='inventory-list'>{signals_html}</ul>" if signals_html else "<p class='hint'>No class-name signal available.</p>")
        + "</div></section>"
        "<section class='panel' aria-labelledby='candidate-title'><div class='panel-head'>"
        "<h2 id='candidate-title'>Review candidates</h2>"
        f"<small>{len(candidates)} to triage</small></div><div class='panel-body'>"
        + (f"<ul class='finding-list'>{candidate_html}</ul>" if candidate_html else "<p class='hint'>No manifest review candidates emitted.</p>")
        + "<p class='signal'>Candidates are prompts for testing, not confirmed findings.</p></div></section>"
        "<section class='panel' aria-labelledby='cred-title'><div class='panel-head'>"
        "<h2 id='cred-title'>Test credentials</h2><small>Manual entry on device</small></div>"
        "<div class='panel-body'><p class='hint'>Enter authorized test credentials in the app on the selected device. "
        "This workbench does not accept, display, or persist passwords.</p></div></section>"
        "</div></div>"
    )
    return _layout("Device & app inventory", body, active="device", allow_actions=allow_actions)


def render_index(config: ScopeConfig, *, status: str = "all") -> bytes:
    if status not in {"all", "ready", "failed", "blocked"}:
        raise DashboardError("Invalid status filter")
    available: list[tuple[str, dict, dict, AssessmentPlan]] = []
    errors: list[str] = []
    for run_id in list_run_ids(config):
        try:
            report, plan = _load_report_and_plan(config, run_id)
            gate = gate_status(report)
        except (OSError, ValueError, KeyError, TypeError, RunError, sqlite3.Error) as exc:
            errors.append(f"<li><code>{_h(run_id)}</code><span>{_h(type(exc).__name__)} · report unavailable</span></li>")
            continue
        available.append((run_id, report, gate, plan))

    rows: list[str] = []
    for run_id, report, gate, plan in available:
        counts = report["coverage"]["counts"]
        if status == "ready" and not gate["ready"]:
            continue
        if status == "failed" and not (counts["failing_outcomes"] or
                                       counts["unresolved_historical_failures"]):
            continue
        if status == "blocked" and not (counts["blocked_units"] or counts["error_units"] or counts["inconclusive_units"]):
            continue
        label = "READY" if gate["ready"] else "NOT READY"
        kind = "pass" if gate["ready"] else "fail"
        validation = ", ".join(report["validation_kinds"]) or "No observation yet"
        historical_review = (
            f"<small class='subline'>Historical review {_h(counts['unresolved_historical_failures'])}</small>"
            if counts["unresolved_historical_failures"] else ""
        )
        rows.append(
            "<tr>"
            f"<td class='run-cell'><a href='/run/{run_id}'><code>{_h(run_id)}</code></a>"
            f"<small>Recorded package: {_h(', '.join(sorted({unit.package_id for unit in plan.units})) or 'none')}</small>"
            f"<small>Source snapshot: {_h(plan.source_snapshot_id)}</small>"
            f"<small>{_h(validation)}</small></td>"
            f"<td>{_pill(label, kind)}</td>"
            f"<td class='number'>{_h(counts['verified_outcomes'])} / {_h(counts['required_execution_units'])}</td>"
            f"<td class='number pass-text'>{_h(counts['passing_outcomes'])}</td>"
            f"<td class='number fail-text'>{_h(counts['failing_outcomes'])}{historical_review}</td>"
            f"<td class='number hold-text'>{_h(counts['blocked_units'])} / {_h(counts['error_units'])} / {_h(counts['inconclusive_units'])}"
            f"<small class='subline'>Not run {_h(counts['not_run_units'])}</small></td>"
            "</tr>"
        )
    filter_links = "".join(
        f"<a href='/?status={name}'{' aria-current=page' if status == name else ''}>"
        f"{'Issues' if name == 'failed' else name.title()}</a>"
        for name in ("all", "ready", "failed", "blocked")
    )
    latest = available[0] if available else None
    if latest:
        latest_id, latest_report, latest_gate, latest_plan = latest
        latest_counts = latest_report["coverage"]["counts"]
        run_step = f"{_h(latest_counts['verified_outcomes'])} / {_h(latest_counts['required_execution_units'])} outcomes verified"
        gate_step = "Ready" if latest_gate["ready"] else "Not ready"
        gate_step_class = "good" if latest_gate["ready"] else "bad"
    else:
        latest_id = None
        latest_report = None
        latest_plan = None
        run_step = "No available run"
        gate_step = "Awaiting run"
        gate_step_class = "warn"
    flow = (
        "<div class='flow' aria-label='Assessment path'>"
        "<div class='flow-step'><small>01 / Viewer</small><strong class='good'>Configuration selected</strong></div>"
        f"<div class='flow-step'><small>02 / Latest available run</small><strong>{run_step}</strong></div>"
        f"<div class='flow-step'><small>03 / Its gate</small><strong class='{gate_step_class}'>{gate_step}</strong></div>"
        "<div class='flow-step'><small>04 / Evidence</small><strong>Rechecked on each view</strong></div></div>"
    )
    table = (
        "<div class='table-scroll'><table class='run-table'><caption class='sr-only'>Revalidated assessment runs</caption>"
        "<thead><tr><th scope='col'>Run</th><th scope='col'>Gate</th><th scope='col'>Verified</th>"
        "<th scope='col'>Pass</th><th scope='col'>Fail</th><th scope='col'>Blocked / error / inconclusive</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        if rows else
        "<div class='empty'>No runs match this filter. Check another status or create a scoped run.</div>"
    )
    unavailable = (
        "<section class='section panel warning' aria-labelledby='unavailable-title'>"
        "<div class='panel-head'><h2 id='unavailable-title'>Unavailable runs</h2>"
        "<small>Excluded from current verdicts</small></div>"
        "<div class='panel-body'><ul>" + "".join(errors) + "</ul></div></section>"
        if errors else ""
    )
    body = (
        "<div class='intro'><div><div class='eyebrow'>Operator workspace / assessment overview</div>"
        "<h1>Mobile security runs</h1><p class='lede'>Open a run to follow its frozen plan through "
        "observations, open work, and evidence-backed gate decisions.</p></div>"
        f"<div class='context'>{'SYNTHETIC LAB' if config.build_variant == 'LAB' else 'SCOPED ASSESSMENT'}<br>LOCAL RUN DATA</div></div>"
        + flow + "<div class='lead-grid'>" + _scope_panel(config) + _gate_panel(
            latest_report, run_id=latest_id, plan=latest_plan, viewer_config=config
        ) + "</div>"
        + "<section class='section' aria-labelledby='runs-title'><div class='section-head'><div>"
        "<h2 id='runs-title'>Recent activity</h2>"
        f"<p>Showing {_h(len(rows))} of {_h(len(available))} available runs. "
        "PASS and FAIL are revalidated from managed evidence on request.</p></div>"
        f"<nav class='filter' aria-label='Filter run status'>{filter_links}</nav></div>"
        + table + "</section>" + _client_runs_panel(config) + _api_runs_panel(config)
        + _tool_observations_panel(config) + unavailable
    )
    return _layout("Mobile security runs", body)


def render_run(config: ScopeConfig, run_id: str) -> bytes:
    report, frozen_plan = _load_report_and_plan(config, run_id)
    coverage = report["coverage"]
    counts = coverage["counts"]
    gate = gate_status(report)
    plan_units = {unit.unit_id: unit for unit in frozen_plan.units}
    attempts_by_id = {
        attempt["context"]["attempt_id"]: attempt
        for attempt in report["attempt_history"]
        if isinstance(attempt, dict) and isinstance(attempt.get("context"), dict)
        and isinstance(attempt["context"].get("attempt_id"), str)
    }
    rows: list[str] = []
    for unit in coverage["units"]:
        planned = plan_units.get(unit["unit_id"])
        if planned is None:
            raise DashboardError("Coverage unit is absent from frozen plan")
        how = (
            f"Run workflow {planned.workflow} to checkpoint {planned.checkpoint}."
            if planned.workflow else
            f"Inspect compiled APK assertion {planned.test_id}."
            if planned.dimension == "ARTIFACT" else
            f"Inspect scoped {planned.dimension.lower()} condition."
        )
        relevant_ids = set(unit["verified_fail_attempt_ids"])
        if unit["latest_attempt_id"]:
            relevant_ids.add(unit["latest_attempt_id"])
        relevant_attempts = [attempts_by_id[attempt_id] for attempt_id in relevant_ids
                             if attempt_id in attempts_by_id]
        relevant_attempts.sort(key=lambda item: item["evaluation"].get("evaluated_at", ""))
        detail_items: list[str] = []
        for attempt in relevant_attempts[:12]:
            attempt_id = attempt["context"]["attempt_id"]
            evaluation = attempt["evaluation"]
            evidence = " ".join(
                f"<a href='/run/{run_id}/evidence/{evidence_id}'><code>{_h(evidence_id)}</code></a>"
                for evidence_id in evaluation.get("evidence_ids", [])
                if isinstance(evidence_id, str) and EVIDENCE_ID.fullmatch(evidence_id)
            )
            detail_items.append(
                "<li><strong>" + _display(evaluation.get("verdict", "UNVERIFIED"))
                + " · attempt <code>" + _display(attempt_id) + "</code></strong>"
                + "<small>" + _display(evaluation.get("reason", "No reason recorded"), limit=360) + "</small>"
                + (f"<small>Evidence metadata: {evidence}</small>" if evidence else
                   "<small>No linked verdict evidence.</small>")
                + "</li>"
            )
        detail = (
            "<details><summary>Reproduction context &amp; evidence</summary>"
            f"<p class='hint'>{_display(how)} Condition: {_display(planned.condition)}</p>"
            + (f"<ul class='inventory-list'>{''.join(detail_items)}</ul>" if detail_items else
               "<p class='hint'>No attempt recorded for this unit.</p>")
            + "</details>"
        )
        rows.append(
            "<tr>"
            f"<td class='unit-cell'><code>{_display(unit['unit_id'])}</code>"
            f"<small class='subline'>{_display(planned.test_id)}</small></td>"
            f"<td>{_display(planned.condition)}<small class='subline'>{_display(unit['dimension'])}</small></td>"
            f"<td>{_display(how)}</td>"
            f"<td>{_display(unit['execution_state'])}</td>"
            f"<td>{_verdict_pill(unit['verdict'])}</td>"
            f"<td>{detail}</td>"
            "</tr>"
        )
    evidence_links: list[str] = []
    for attempt in report["attempt_history"]:
        attempt_id = attempt["context"]["attempt_id"]
        for kind, key in (("verdict", "evidence_ids"), ("supporting", "auxiliary_evidence_ids")):
            for evidence_id in attempt["evaluation"].get(key, []):
                if EVIDENCE_ID.fullmatch(evidence_id):
                    evidence_links.append(
                        f"<li><span class='label'>{kind} evidence</span>"
                        f"<strong><a href='/run/{run_id}/evidence/{evidence_id}'>{_h(evidence_id)} →</a></strong>"
                        f"<small>Attempt <code>{_h(attempt_id)}</code> · metadata only</small></li>"
                    )
    findings: list[str] = []
    for finding in report["findings"]:
        status = {"OPEN_REVIEW": "Open review", "EVIDENCE_UNVERIFIED": "Evidence unverified"}.get(
            finding["status"], str(finding["status"])
        )
        findings.append(
            f"<li><span class='label'>{_h(status)}</span>"
            f"<strong><code>{_h(finding['unit_id'])}</code></strong>"
            f"<small>{_h(len(finding['historical_fail_attempt_ids']))} historical failing attempt(s). "
            "A later PASS does not close this review automatically.</small></li>"
        )
    kinds = ", ".join(report["validation_kinds"]) or "No observations"
    flow = (
        "<div class='flow' aria-label='Assessment path'>"
        "<div class='flow-step'><small>01 / Scope</small><strong class='good'>Frozen plan loaded</strong></div>"
        f"<div class='flow-step'><small>02 / Execution</small><strong>{_h(counts['verified_outcomes'])} / {_h(counts['required_execution_units'])} outcomes verified</strong></div>"
        f"<div class='flow-step'><small>03 / Gate</small><strong class='{'good' if gate['ready'] else 'bad'}'>{'Ready' if gate['ready'] else 'Not ready'}</strong></div>"
        f"<div class='flow-step'><small>04 / Evidence</small><strong>{_h(len(evidence_links))} linked metadata IDs</strong></div></div>"
    )
    stats = (
        ("Passing", counts["passing_outcomes"]), ("Failing", counts["failing_outcomes"]),
        ("Blocked", counts["blocked_units"]), ("Errors", counts["error_units"]),
        ("Inconclusive", counts["inconclusive_units"]), ("Not run", counts["not_run_units"]),
    )
    stat_html = "".join(
        f"<div><dt>{name}</dt><dd class='number'>{_h(value)}</dd></div>" for name, value in stats
    )
    execution = (
        "<section class='section' aria-labelledby='units-title'><div class='section-head'><div>"
        "<h2 id='units-title'>Evidence-backed test ledger</h2>"
        "<p>Only frozen plan units are counted. Execution state, result, and reproduction context stay separate.</p></div>"
        f"<span class='context'>{_h(kinds)}</span></div>"
        f"<dl class='record-grid'>{stat_html}</dl>"
        "<div class='table-scroll'><table class='unit-table'><caption class='sr-only'>Frozen execution units and verdicts</caption>"
        "<thead><tr><th scope='col'>ID</th><th scope='col'>Test case</th><th scope='col'>How to test</th>"
        "<th scope='col'>Harness status</th><th scope='col'>Result</th><th scope='col'>PoC &amp; evidence</th>"
        "</tr></thead><tbody>"
        + "".join(rows) + "</tbody></table></div></section>"
        if rows else "<section class='section empty'>This plan has no execution units.</section>"
    )
    findings_body = (
        "<ul class='finding-list'>" + "".join(findings) + "</ul>" if findings else
        "<p class='hint'>No historical failing attempts are recorded for this run.</p>"
    )
    evidence_body = (
        "<ul class='evidence-list'>" + "".join(evidence_links) + "</ul>" if evidence_links else
        "<p class='hint'>No managed evidence IDs are linked to this run.</p>"
    )
    body = (
        f"<div class='intro'><div><div class='crumb'><a href='/'>Runs</a><span>/</span>Run detail</div>"
        "<h1>Run detail</h1>"
        f"<p class='lede'>Frozen run <code>{_h(run_id)}</code>. Review what was observed, "
        "what remains open, and the metadata behind each conclusion.</p></div>"
        f"<div class='context'>{_h(report['gate_scope'])}<br>REVALIDATED ON REQUEST</div></div>"
        + flow + "<div class='lead-grid'>" + _frozen_plan_panel(frozen_plan)
        + _gate_panel(report) + "</div>" + execution
        + "<div class='triage-grid'>"
        "<section class='panel' aria-labelledby='findings-title'><div class='panel-head'>"
        "<h2 id='findings-title'>Historical failures for review</h2>"
        f"<small>{_h(counts['unresolved_historical_failures'])} open</small></div>"
        f"<div class='panel-body'><p class='hint'>Recorded failures need analyst review; this list is not a target-app finding report.</p>{findings_body}</div></section>"
        "<section class='panel' aria-labelledby='integrity-title'><div class='panel-head'>"
        "<h2 id='integrity-title'>Record integrity</h2><small>Plan-limited</small></div>"
        f"<div class='panel-body'><p class='label'>Validation kind</p><p>{_h(kinds)}</p>"
        f"<p class='label'>Invalid evidence attempts</p><p class='number'>{_h(report['invalid_evidence_attempts'])}</p>"
        f"<p class='hint'>{_h(report['scope_note'])}</p></div></section></div>"
        "<section class='section panel' id='evidence' aria-labelledby='evidence-title'>"
        "<div class='panel-head'><h2 id='evidence-title'>Evidence metadata</h2><small>Content stays private</small></div>"
        f"<div class='panel-body'><p class='hint'>Links expose metadata only. Raw logs and screenshots are never served here.</p>{evidence_body}</div></section>"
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
    rows = "".join(
        f"<div><dt>{_h(key.replace('_', ' '))}</dt><dd><code>{_h(value)}</code></dd></div>"
        for key, value in fields.items()
    )
    body = (
        f"<div class='intro'><div><div class='crumb'><a href='/'>Runs</a><span>/</span>"
        f"<a href='/run/{run_id}'>Run detail</a><span>/</span>Evidence</div>"
        "<h1>Evidence metadata</h1><p class='lede'>Trace the record to its collector and "
        "artifact context without exposing the captured content.</p></div>"
        "<div class='context'>MANAGED RECORD<br>METADATA ONLY</div></div>"
        "<section class='panel' aria-labelledby='record-title'><div class='panel-head'>"
        "<h2 id='record-title'>Record fields</h2><small>Read only</small></div>"
        f"<dl class='metadata'>{rows}</dl></section>"
        "<section class='section note' aria-label='Content boundary'>Raw and sanitized content are not served by this dashboard. "
        "<a href='/run/" + run_id + "'>Return to run detail →</a></section>"
    )
    return _layout("Evidence metadata", body)


def make_server(config: ScopeConfig, port: int = 8765, *,
                allow_actions: bool = False) -> ThreadingHTTPServer:
    if type(port) is not int or not 0 <= port <= 65535:
        raise DashboardError("port must be an integer from 0 to 65535")
    if type(allow_actions) is not bool:
        raise DashboardError("allow_actions must be a boolean")
    csrf_token = secrets.token_urlsafe(32)
    receipts: dict[str, dict] = {}
    receipt_lock = Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _send(self, status: int, content: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(content)

        def _allowed_host(self) -> bool:
            return self.headers.get("Host") in {
                f"127.0.0.1:{self.server.server_port}",
                f"localhost:{self.server.server_port}",
            }

        def _reject_post(self, status: int, title: str, message: str) -> None:
            """Drain only a small submitted form before a rejection on Windows."""
            raw_length = self.headers.get("Content-Length", "")
            if raw_length.isdecimal() and len(raw_length) <= 8 and 0 < int(raw_length) <= MAX_FORM_BYTES:
                previous_timeout = self.connection.gettimeout()
                try:
                    self.connection.settimeout(1.0)
                    self.rfile.read(int(raw_length))
                except (TimeoutError, OSError):
                    pass
                finally:
                    self.connection.settimeout(previous_timeout)
            self.close_connection = True
            self._send(status, _layout(title, f"<h1>{_h(message)}</h1>"))

        def _redirect(self, location: str) -> None:
            self.send_response(303)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def do_GET(self) -> None:
            if not self._allowed_host():
                self._send(403, _layout("Forbidden", "<h1>Forbidden host</h1>"))
                return
            parsed = urlsplit(self.path)
            try:
                if parsed.path == "/":
                    query = parse_qs(parsed.query, max_num_fields=4)
                    if set(query) - {"status"} or len(query.get("status", [])) > 1:
                        raise DashboardError("Invalid filter")
                    content = render_index(config, status=query.get("status", ["all"])[0])
                elif parsed.path == "/device":
                    action_result = None
                    if parsed.query:
                        query = parse_qs(parsed.query, max_num_fields=1)
                        receipt = query.get("receipt", [])
                        if set(query) != {"receipt"} or len(receipt) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{24}", receipt[0]):
                            raise DashboardError("Invalid action receipt")
                        with receipt_lock:
                            action_result = receipts.get(receipt[0])
                        if action_result is None:
                            raise DashboardError("Unknown or expired action receipt")
                    content = render_device(config, allow_actions=allow_actions,
                                            csrf_token=csrf_token if allow_actions else None,
                                            action_result=action_result)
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

        def do_POST(self) -> None:
            if not self._allowed_host() or not allow_actions:
                self._reject_post(403, "Forbidden", "Action unavailable")
                return
            expected_origin = f"http://{self.headers['Host']}"
            origin = self.headers.get("Origin")
            same_origin_opaque = (origin == "null" and
                                  self.headers.get("Sec-Fetch-Site") == "same-origin")
            if origin != expected_origin and not same_origin_opaque:
                self._reject_post(403, "Forbidden", "Invalid action origin")
                return
            if self.path != "/device/action":
                self._reject_post(404, "Not found", "Not found")
                return
            if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
                self._reject_post(400, "Invalid action", "Invalid action form")
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
                if not 0 < length <= MAX_FORM_BYTES:
                    raise DashboardError("Invalid action size")
                body = self.rfile.read(length).decode("utf-8", "strict")
                fields = parse_qs(body, keep_blank_values=True, strict_parsing=True,
                                  max_num_fields=4, encoding="utf-8", errors="strict")
                if set(fields) != {"kind", "target", "artifact_sha256", "csrf"} or any(len(values) != 1 for values in fields.values()):
                    raise DashboardError("Invalid action fields")
                kind = fields["kind"][0]
                target = fields["target"][0]
                digest = fields["artifact_sha256"][0]
                if (kind not in {"activity", "deeplink"} or not 0 < len(target) <= 512
                        or "\x00" in target or not re.fullmatch(r"[0-9a-f]{64}", digest)
                        or not hmac.compare_digest(fields["csrf"][0], csrf_token)):
                    raise DashboardError("Invalid action values")
            except (UnicodeError, ValueError, OverflowError):
                self._send(400, _layout("Invalid action", "<h1>Invalid action form</h1>"))
                return
            try:
                result = execute_action(config, kind=kind, target=target,
                                        expected_artifact_sha256=digest)
                receipt = secrets.token_urlsafe(18)
                with receipt_lock:
                    receipts[receipt] = result
                    if len(receipts) > 20:
                        receipts.pop(next(iter(receipts)))
            except (OSError, ValueError, RuntimeError, KeyError, TypeError):
                self._send(409, _layout("Action blocked",
                                        "<h1>Action blocked</h1><p>Scope, artifact, or device validation prevented this action. No verdict was recorded.</p>",
                                        active="device", allow_actions=True))
                return
            self._redirect(f"/device?receipt={receipt}")

    return _LoopbackHTTPServer(("127.0.0.1", port), Handler)


def serve_dashboard(config: ScopeConfig, port: int = 8765, *,
                    allow_actions: bool = False) -> None:
    """Block while serving local views until Ctrl+C."""
    with make_server(config, port, allow_actions=allow_actions) as server:
        print(f"Dashboard: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever(poll_interval=0.5)
