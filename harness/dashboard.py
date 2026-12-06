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
from .coverage import AssessmentPlan
from .evaluation import AttemptStore
from .evidence import EvidenceStore
from .reports import build_report, gate_status
from .runner import RunError, load_plan
from .tool_observations import list_tool_observations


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
@media(max-width:900px){.lead-grid,.triage-grid{grid-template-columns:1fr}.flow{grid-template-columns:repeat(2,minmax(0,1fr))}.flow-step:nth-child(2){border-right:0}.flow-step:nth-child(-n+2){border-bottom:1px solid var(--line)}}
@media(max-width:600px){.shell{padding:0 14px 30px}.masthead{min-height:65px;gap:9px;flex-wrap:wrap;padding:10px 0}.brand{font-size:.72rem}.brand small{font-size:.55rem}.mode{font-size:.55rem;padding:5px;margin-left:auto}.masthead nav{order:3;width:100%;margin-left:0}.masthead nav a{padding:5px 9px}.intro{display:block;padding:26px 0 18px}.context{text-align:left;margin-top:10px}.flow{grid-template-columns:1fr}.flow-step{border-right:0;border-bottom:1px solid var(--line)}.flow-step:last-child{border-bottom:0}.flow-step:nth-child(2){border-bottom:1px solid var(--line)}.facts,.metadata,.record-grid{grid-template-columns:1fr}.section-head{align-items:start;flex-direction:column}.filter{width:100%;justify-content:space-between}.filter a{padding:6px 8px}.panel-body{padding:16px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""


def _layout(title: str, body: str) -> bytes:
    html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_h(title)}</title><style>{_CSS}</style></head><body>"
        "<a class='skip' href='#main'>Skip to content</a><div class='shell'>"
        "<header class='masthead'><a class='brand' href='/' aria-label='Mobile Security Harness runs'>"
        "<span class='brand-mark' aria-hidden='true'>◇</span><span>MOBILE HARNESS<small>SECURITY WORKBENCH</small></span></a>"
        "<nav aria-label='Primary'><a href='/' aria-current='page'>Runs</a></nav>"
        "<span class='mode'>LOCAL · READ ONLY</span></header><main id='main'>"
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


def _gate_panel(report: dict | None, *, run_id: str | None = None) -> str:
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
    rows = "".join(
        "<tr>"
        f"<td><strong>{_h({'mobsf': 'MobSF', 'appium': 'Appium', 'frida': 'Frida'}[item['tool']])}</strong>"
        f"<small class='subline'>{_h(item['validation_kind'])}</small></td>"
        f"<td>{_pill(item['status'], 'neutral')}</td>"
        f"<td class='number'>{_h(item['candidate_count']) if item['tool'] == 'mobsf' else '—'}</td>"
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


def render_index(config: ScopeConfig, *, status: str = "all") -> bytes:
    if status not in {"all", "ready", "failed", "blocked"}:
        raise DashboardError("Invalid status filter")
    available: list[tuple[str, dict, dict]] = []
    errors: list[str] = []
    for run_id in list_run_ids(config):
        try:
            report = load_current_report(config, run_id)
            gate = gate_status(report)
        except (OSError, ValueError, KeyError, TypeError, RunError, sqlite3.Error) as exc:
            errors.append(f"<li><code>{_h(run_id)}</code><span>{_h(type(exc).__name__)} · report unavailable</span></li>")
            continue
        available.append((run_id, report, gate))

    rows: list[str] = []
    for run_id, report, gate in available:
        counts = report["coverage"]["counts"]
        if status == "ready" and not gate["ready"]:
            continue
        if status == "failed" and not counts["failing_outcomes"]:
            continue
        if status == "blocked" and not (counts["blocked_units"] or counts["error_units"] or counts["inconclusive_units"]):
            continue
        label = "READY" if gate["ready"] else "NOT READY"
        kind = "pass" if gate["ready"] else "fail"
        validation = ", ".join(report["validation_kinds"]) or "No observation yet"
        rows.append(
            "<tr>"
            f"<td class='run-cell'><a href='/run/{run_id}'><code>{_h(run_id)}</code></a>"
            f"<small>{_h(validation)}</small></td>"
            f"<td>{_pill(label, kind)}</td>"
            f"<td class='number'>{_h(counts['verified_outcomes'])} / {_h(counts['required_execution_units'])}</td>"
            f"<td class='number pass-text'>{_h(counts['passing_outcomes'])}</td>"
            f"<td class='number fail-text'>{_h(counts['failing_outcomes'])}</td>"
            f"<td class='number hold-text'>{_h(counts['blocked_units'])} / {_h(counts['error_units'])} / {_h(counts['inconclusive_units'])}"
            f"<small class='subline'>Not run {_h(counts['not_run_units'])}</small></td>"
            "</tr>"
        )
    filter_links = "".join(
        f"<a href='/?status={name}'{' aria-current=page' if status == name else ''}>{name.title()}</a>"
        for name in ("all", "ready", "failed", "blocked")
    )
    latest = available[0] if available else None
    if latest:
        latest_id, latest_report, latest_gate = latest
        latest_counts = latest_report["coverage"]["counts"]
        run_step = f"{_h(latest_counts['verified_outcomes'])} / {_h(latest_counts['required_execution_units'])} outcomes verified"
        gate_step = "Ready" if latest_gate["ready"] else "Not ready"
        gate_step_class = "good" if latest_gate["ready"] else "bad"
    else:
        latest_id = None
        latest_report = None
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
        + flow + "<div class='lead-grid'>" + _scope_panel(config) + _gate_panel(latest_report, run_id=latest_id) + "</div>"
        + "<section class='section' aria-labelledby='runs-title'><div class='section-head'><div>"
        "<h2 id='runs-title'>Recent activity</h2>"
        f"<p>Showing {_h(len(rows))} of {_h(len(available))} available runs. "
        "PASS and FAIL are revalidated from managed evidence on request.</p></div>"
        f"<nav class='filter' aria-label='Filter run status'>{filter_links}</nav></div>"
        + table + "</section>" + _tool_observations_panel(config) + unavailable
    )
    return _layout("Mobile security runs", body)


def render_run(config: ScopeConfig, run_id: str) -> bytes:
    report, frozen_plan = _load_report_and_plan(config, run_id)
    coverage = report["coverage"]
    counts = coverage["counts"]
    gate = gate_status(report)
    rows: list[str] = []
    for unit in coverage["units"]:
        rows.append(
            "<tr>"
            f"<td class='unit-cell'><code>{_h(unit['unit_id'])}</code></td>"
            f"<td>{_h(unit['dimension'])}</td><td>{_h(unit['execution_state'])}</td>"
            f"<td>{_verdict_pill(unit['verdict'])}</td>"
            f"<td class='number'>{_h(unit['attempt_count'])}</td>"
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
        "<h2 id='units-title'>Execution units</h2>"
        "<p>Execution state and evidence-backed verdict remain separate.</p></div>"
        f"<span class='context'>{_h(kinds)}</span></div>"
        f"<dl class='record-grid'>{stat_html}</dl>"
        "<div class='table-scroll'><table class='unit-table'><caption class='sr-only'>Frozen execution units and verdicts</caption>"
        "<thead><tr><th scope='col'>Unit</th><th scope='col'>Dimension</th><th scope='col'>Execution</th>"
        "<th scope='col'>Verdict</th><th scope='col'>Attempts</th></tr></thead><tbody>"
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
