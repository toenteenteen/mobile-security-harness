# Local run dashboard

`harness.dashboard.serve_dashboard(config, port=8765)` renders stored runs on `127.0.0.1` only. The pentest workbench follows viewer configuration, frozen run context, execution outcomes, gate blockers, historical failures for review, and evidence metadata. The root page lists up to 50 UUID-named frozen plans and filters available runs by ready, failed, or blocked status. Its prominent gate belongs to the **latest available run**; newer unreadable plans appear under **Unavailable runs** instead of contributing a verdict.

The root page's **Viewer configuration** shows which config located the local data. A shared data root may contain runs from different lab plans. Each run page gets package, device, source kind, and artifact digest from that run's own frozen plan. A configured package or device alone does not prove observed identity. The workbench uses a responsive operator-console layout; the standalone HTML report uses a readable, print-friendly record layout. Both distinguish verified outcomes from blocked or not-run units and label synthetic lab limits.

The dashboard **rebuilds each view** from the frozen plan, append-only attempts, and managed evidence. It revalidates stored PASS/FAIL claims before displaying them. A changed or missing evidence file cannot leave a stale PASS visible merely because an older `report.json` exists. A broken plan or run appears as unavailable.

The root page also lists bounded metadata from `tools mobsf`, `tools appium`,
and `tools frida` under **External tool observations**. It reads only records
matching the viewer's scope and package, excludes invalid records, and never
shows raw MobSF reports, UI source, screenshots, or Frida output. These
records are local metadata, not independently revalidated assessment attempts;
they cannot change a run gate. See [external tools](TOOLS.md).

Evidence pages expose opaque ID, digest, size, capture time, collector, attempt, artifact hash, and device serial. They do not serve screenshot bytes, restricted originals, sanitized log content, or portable report files. The server accepts GET only, checks the Host header, validates UUID run IDs and hex evidence IDs, and escapes imported text before HTML output. Responses use `no-store`, a restrictive Content Security Policy, and `nosniff`.

Example from the project root, after setting the same `HARNESS_DEVICE_SERIAL` and `HARNESS_EVIDENCE_ROOT` used for the run:

```powershell
python -B -m harness dashboard --config configs/lab.example.json --port 8765
```

Open `http://127.0.0.1:8765/` locally. This is a small development dashboard, not a multi-user web service or evidence vault. The local host administrator can alter the underlying data. A dashboard view is not MASVS certification or regulatory approval.
