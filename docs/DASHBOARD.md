# Local run dashboard

`harness.dashboard.serve_dashboard(config, port=8765)` serves the local pentest workbench on `127.0.0.1` only. Its run pages show viewer configuration, frozen run context, execution outcomes, gate blockers, historical failures for review, and evidence metadata. The root page lists up to 50 UUID-named frozen plans and filters available runs by ready, issues, or blocked status. Issues includes current failures and unresolved historical failures. Its prominent gate belongs to the **latest available run**; newer unreadable plans appear under **Unavailable runs** instead of contributing a verdict.

The root page's **Viewer configuration** shows which config located the local data. A shared data root may contain runs from different lab plans. The latest gate and run list show recorded package and source snapshot from each frozen plan; a warning appears if the latest run names a different package or device than the viewer. Open a run for its package, device, source kind, and artifact digest. A configured package or device alone does not prove observed identity. The workbench uses a responsive operator-console layout; the standalone HTML report uses a readable, print-friendly record layout. Both distinguish verified outcomes from blocked or not-run units and label synthetic lab limits.

The dashboard **rebuilds each view** from the frozen plan, append-only attempts, and managed evidence. It revalidates stored PASS/FAIL claims before displaying them. A changed or missing evidence file cannot leave a stale PASS visible merely because an older `report.json` exists. A broken plan or run appears as unavailable.

## Device inventory and actions

The **Device** page reads the selected signed APK's compiled manifest and displays identity, SDK levels, declared permissions, activities, deep links, and other components. Obfuscation labels and manifest risk hints are heuristic **review candidates**, not confirmed findings. Each section shows its source and collection limits. It also checks the selected ADB serial and reports whether the installed single APK matches the selected signed artifact byte for byte. An unavailable device is shown as unavailable, not as a passing test.

The dashboard starts without action buttons enabled. To allow activity and deep-link launches on the scoped test device, start it explicitly with:

```bash
python -B -m harness dashboard --config configs/lab.example.json --port 8765 --allow-actions
```

Activity launches are limited to exported manifest-declared components. Deep links require a concrete HTTP(S) URL matching a declared BROWSABLE VIEW filter and an approved host from the scope config. The service rechecks APK and device identity at action time, takes a device lease, and reports a sanitized execution state with no PASS/FAIL verdict. The synthetic log lab includes one harmless `https://lab.example.invalid/harness` route for trying the button; it does not make a network request. These actions do not install an APK or run a full test case.

A successful action redirects to a local receipt view. Refreshing that view
rebuilds the inventory and displays the same sanitized action result without
sending another ADB command. The receipt is held only in the running dashboard
process and disappears when it stops.

For a target app login, enter test credentials directly into the app on the dedicated device or use an approved local secret-store workflow. Do not put credentials in a Claude prompt, MCP tool argument, dashboard URL, committed config, or report. The dashboard does not accept account passwords.

The root page also lists bounded metadata from `tools mobsf`, `tools appium`,
and `tools frida` under **External tool observations**. It reads only records
matching the viewer's scope and package, excludes invalid records, and never
shows raw MobSF reports, UI source, screenshots, or Frida output. These
records are local metadata, not independently revalidated assessment attempts;
they cannot change a run gate. See [external tools](TOOLS.md).

The root page shows up to 20 recent **Client observations** from
`evidence_root/client-runs/`. It accepts a summary only when the selected
signed APK, scope, device, and restricted log evidence context match. It checks
the raw log file's managed hash without displaying log lines. The visible
match count and assertion flag are stored observations; the original pattern
is represented only by its hash, so the dashboard cannot rerun that search.
Invalid or out-of-scope records are excluded. A completed observation is not
an automatic security verdict.

The root page also shows up to 20 recent **Backend API response checks** from
`evidence_root/api-runs/`. It accepts a summary only when the selected signed
APK's package and SHA-256 match, the stored scope and API origin remain in
scope, and each case's restricted exchange and evidence context validate. It
rechecks HTTP status, response body digest and length, and result/count
consistency. Expand a run to see case IDs, PASS/FAIL/INCONCLUSIVE response
assertions, expected and observed HTTP statuses, the number of recorded JSON
pointer matches, and restricted evidence IDs. JSON match flags cannot be
independently reevaluated from this summary because expected JSON values are
in the operator's private plan. Verified historical status-only API runs are labeled
Status only (legacy). Both the legacy summary-held response digest and the
current restricted-exchange digest are checked against stored response bytes;
the digest is not rendered in the page. Neither section displays request/response
headers, bodies, decoded content, credentials, tokens, or raw logs. These
observations are separate from the mobile run gate and have no automatic
security verdict. See [API checks](API_CHECKS.md) for plan and evidence
handling.

The run detail uses a checklist-style test ledger: ID, test case, how to test,
harness status, result, and PoC/evidence context. Its rows come from the frozen
run plan and revalidated attempts. It does not fill in the operator's private
banking checklist or mark unexecuted BOT, API, web, Android, or iOS cases as
passed. A real assessment needs separately scoped tests and evidence for those
rows. When transferring reviewed results to a checklist, a verified PASS can
be recorded as Pass and a verified FAIL as Issue; BLOCKED, INCONCLUSIVE, and
NOT_RUN remain unassessed. N/A needs an explicit applicability decision.

Evidence pages expose opaque ID, digest, size, capture time, collector, attempt, artifact hash, and device serial. They do not serve screenshot bytes, restricted originals, sanitized log content, or portable report files. The server checks the Host header, validates UUID run IDs and hex evidence IDs, and escapes imported text before HTML output. Action POSTs additionally require the server opt-in, a same-origin request and a per-process CSRF token. Responses use `no-store`, a restrictive Content Security Policy, and `nosniff`.

Example from the project root, after setting the same `HARNESS_DEVICE_SERIAL` and `HARNESS_EVIDENCE_ROOT` used for the run:

```powershell
python -B -m harness dashboard --config configs/lab.example.json --port 8765
```

Open `http://127.0.0.1:8765/` locally. This is a small development dashboard, not a multi-user web service or evidence vault. The local host administrator can alter the underlying data. A dashboard view is not MASVS certification or regulatory approval.
