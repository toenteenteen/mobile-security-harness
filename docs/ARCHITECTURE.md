# Architecture

The implemented lab path is `scope configuration → observed APK identity → explicit device lease/install → installed-byte identity check → UIAutomator hierarchy and resource-ID tap → app-PID log capture → managed evidence → narrow evaluator → append-only attempt → frozen execution-unit report`.

| Module | Current responsibility |
| --- | --- |
| `config.py` | Validate JSON scope, allowlisted packages and hosts, selected device, artifact, workflow, and evidence root. |
| `artifact.py` | Bounded APK ZIP inspection, SHA-256, `aapt2` metadata, `apksigner` verification, installed base-APK byte comparison. |
| `device.py` | Explicit-serial ADB, device snapshot, exclusive file lease, install/launch/stop, UI hierarchy, screenshot, tap, bounded PID logcat. |
| `ui.py` | Parse bounded hierarchy XML, scope-bound resource-ID selection, workflow replay, postconditions, and state IDs. UIAutomator is a test observation channel, not a user-installed AccessibilityService. |
| `evidence.py` and `evaluation.py` | Managed original/sanitized evidence, context checks, attempt-scoped log evaluation, append-only SQLite attempts. |
| `coverage.py` and `reports.py` | Frozen execution units, conservative history selection, coverage counts, JSON/escaped HTML/JUnit and explicit gate. |
| `catalog.py` and `applicability.py` | Pinned official MASVS/MASWE/MASTG/profile import, explicit unresolved cross-release relations, and a conservative lab applicability plan. |
| `static_checks.py` and `static_assessment.py` | Signed-APK compiled-manifest inspection, policy-bound managed evidence, three artifact-level attempts and report-time revalidation. |
| `platform_lab.py` and `lab/platform/` | Two separately signed synthetic APKs: an exported ContentProvider and an ordinary-UID helper. The helper performs the IPC query from its own app UID while ADB handles launch/observation. Managed attempts and a separate three-unit provider report record secure, insecure, and blocked cases. |
| `mobsf_adapter.py` | Confined MobSF v4.6.9 JSON import and opt-in private REST client. The scoped path checks signed APK identity and saves sanitized scanner candidate metadata; only fixture/fake-server validation exists. |
| `frida_adapter.py` | Bounded, emulator-only synthetic log observer with a pass-through `Log.i` hook, attempt-bound typed events, and no security verdict. Fixture contracts passed; live attach has not succeeded. |
| `appium_adapter.py` and `appium_lab.py` | Loopback W3C UiAutomator2 client plus signed-APK and selected-emulator lab UI observation. Core transport passed one real emulator session; the scoped wrapper has fixture tests only. |
| `tool_observations.py` | Sanitized Frida metadata retention and bounded, scope-matched inventory of MobSF/Appium/Frida observations. These records are separate from assessment attempts. |
| `dashboard.py` | Read-only loopback display of revalidated run data, evidence metadata, and separate external-tool observation metadata; no raw evidence endpoint. |
| `agent.py` and `mcp_server.py` | Bounded typed-action planner, deterministic replay provider, explicit external JSON provider policy, and 14 local stdio MCP tools, including startup-gated MobSF and synthetic Appium/Frida actions. |

The log lab configuration is `configs/lab.example.json`; steps are data in `workflows/lab.json`. The separate provider lane uses `configs/platform-lab.example.json` and `workflows/platform-lab.json`, with both target and helper packages allowlisted. Their markers and expected postconditions are synthetic. Both live runners are restricted to their known lab packages. Target FULL/NO_PROTECTION execution needs additional adapters, identity inputs, workflows, and evaluation definitions.

Evidence context binds run, attempt, test, condition, artifact digest, package, device, workflow/checkpoint, collector, source kind, capture health, and installed identity. A file hash detects changed bytes; it does not prove collection truth or make the host tamper-proof. A positive observed marker may FAIL its narrow assertion; absence may PASS only with a completed workflow, complete healthy capture, verified identity, and current-attempt control event. Unknown capture or wrong context is INCONCLUSIVE/BLOCKED.

The report counts a required execution unit once despite retries or repeated artifact checks. Prior FAIL attempts remain visible after a PASS. Application-level SQLite history and mutable local files are not an authenticated audit ledger; see [security model](SECURITY_MODEL.md).

The provider runner verifies both installed APK bytes, distinct signers, and distinct ordinary app UIDs before and after each workflow. Report generation revalidates provider/helper identity and managed trace/screenshot evidence. Atomic provider checkpoints freeze target/helper artifacts and signers, config and workflow bytes, device identity, and app UIDs. `platform-resume` runs pending cases only, records interrupted attempts, and refuses scope drift. A cancellation/resume path completed on emulator-5582; an older provider run without a checkpoint cannot be resumed. Forced termination can still leave a stale lease requiring review. MobSF, Appium, and Frida tool observations do not enter managed attempt or coverage calculations.
