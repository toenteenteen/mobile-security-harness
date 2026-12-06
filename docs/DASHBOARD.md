# Local run dashboard

`harness.dashboard.serve_dashboard(config, port=8765)` renders stored runs on `127.0.0.1` only. The root page lists the latest 50 UUID-named frozen plans, current release-gate status, verified outcomes, and PASS/FAIL/BLOCKED counts. Filters show ready, failed, or blocked runs. A run page shows each unit and links to metadata for verdict evidence IDs.

The dashboard **rebuilds each view** from the frozen plan, append-only attempts, and managed evidence. It revalidates stored PASS/FAIL claims before displaying them. A changed or missing evidence file cannot leave a stale PASS visible merely because an older `report.json` exists. A broken plan or run appears as unavailable.

Evidence pages expose opaque ID, digest, size, capture time, collector, attempt, artifact hash, and device serial. They do not serve screenshot bytes, restricted originals, sanitized log content, or portable report files. The server accepts GET only, checks the Host header, validates UUID run IDs and hex evidence IDs, and escapes imported text before HTML output. Responses use `no-store`, a restrictive Content Security Policy, and `nosniff`.

Example from the project root, after setting the same `HARNESS_DEVICE_SERIAL` and `HARNESS_EVIDENCE_ROOT` used for the run:

```powershell
python -B -m harness dashboard --config configs/lab.example.json --port 8765
```

Open `http://127.0.0.1:8765/` locally. This is a small development dashboard, not a multi-user web service or evidence vault. The local host administrator can alter the underlying data. A dashboard view is not MASVS certification or regulatory approval.
