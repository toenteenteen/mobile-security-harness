# Mobile security tool fit assessment

Originally reviewed 2026-12-06 (Asia/Bangkok) against commit `bc72684` as a
**capability and integration-fit assessment**. The 2026-12-19 update adds a
measured run against the deliberately vulnerable DVBA local lab below. It is
not a comparative detection-rate study or a claim of complete client/server
coverage. Upstream capabilities come from the maintainers' documentation
linked below; project status comes from the local implementation and
[validation record](VALIDATION.md). An upstream feature is not a validated
feature of this harness merely because an adapter or CLI command exists.

## Decision rubric

For each tool, ask three separate questions:

1. **Additional coverage:** Does it exercise a security surface that the
   current synthetic Android lab does not?
2. **Controlled integration:** Can the tool run on one explicitly selected
   artifact/device, with bounded output and no silent scope expansion or
   persistent device change?
3. **Evidence maturity:** Has the project run the integration against the
   synthetic lab, or only checked a parser/protocol contract?

`High`, `Medium`, and `Low` in the table are documented-fit judgments against
those questions, **not measured effectiveness scores**. They cannot be added
into an overall ranking. At the 2026-12-06 baseline, no authorized
FULL/NO_PROTECTION target APK, UAT backend, or side-by-side tool run was
supplied. The later DVBA lab run was a single-app acceptance check, not a
side-by-side benchmark of these tools.

| Tool | Documented advantage over the baseline | Additional coverage | Controlled integration fit | Project evidence at baseline | Decision |
| --- | --- | --- | --- | --- | --- |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Broad Android/iOS static and dynamic analysis with [REST upload, scan, and JSON report endpoints](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/MobSF/views/api/api_static_analysis.py) | High | High for a private static service; dynamic requires separate device controls | Local report importer and fake private-server contract only; no real MobSF service scan | Integrate static scanner output as an APK-bound candidate. Keep its verdict null pending independent validation. |
| [Appium UiAutomator2](https://appium.github.io/appium-uiautomator2-driver/latest/overview/) | Black-box Android UI automation across many flows and devices | Medium | High when restricted to one selected lab device and package | Real Windows emulator session for source, tap, and screenshot; adapter is optional, separate from assertions | Keep as optional UI transport for registered workflows; preserve independent security observations. |
| [Frida](https://frida.re/docs/android/) | General Android runtime instrumentation and tracing | High | Medium: channel/device setup and instrumentation can change behavior | Enumeration worked; two bounded attach attempts failed before hook readiness | Fix and validate the synthetic observer before treating a hook as available; never turn hook presence into a security verdict. |
| [Objection](https://github.com/sensepost/objection) | Frida-backed Android/iOS runtime exploration, filesystem, memory, and keychain functions | High | Low for unattended runs; [patching](https://github.com/sensepost/objection/wiki/Using-objection) creates a different APK identity | No project adapter or live validation | Offer a scoped manual handoff only after Frida works. Record any patched APK as a separate artifact. |
| [drozer](https://github.com/ReversecLabs/drozer) | Acts as an Android app UID and explores IPC endpoints; directly relevant to ContentProvider and component checks | High | Medium after an approved agent and explicit device session; its [agent server and port forwarding](https://github.com/ReversecLabs/drozer#usage) need operator setup | No project adapter or live validation | Candidate for the next bounded Android IPC integration. Start with source-controlled provider/helper lab; do not auto-enumerate unrelated packages. |
| [RMS](https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security) | Web UI for Android/iOS runtime exploration and custom Frida scripts | Medium beyond Frida/Objection | Low for automated multi-device runs: its README documents a running Frida server, one-device detection limitation, and a persistent system-process attachment | No project adapter or live validation | Defer automatic integration; it can remain an operator-controlled exploration tool. |
| This harness | Explicit scope, APK/device/attempt binding, managed evidence, report-time revalidation, and a gate for registered synthetic cases | Narrow by design | High for its registered lab cases | Windows emulator log and ordinary-UID provider cases; hosted Mac builds/offline checks; no Mac emulator or target-app run | Use as the coordinator and evidence ledger, not as a replacement for the specialized tools. |

The current implementation and validation are documented in
[architecture](ARCHITECTURE.md), [coverage](COVERAGE.md),
[tool compatibility](TOOL_COMPATIBILITY.md), [MobSF](MOBSF.md), and
[Frida](FRIDA.md). [OWASP MASTG's tool guidance](https://mas.owasp.org/MASTG/tools/)
warns that tool output can contain both false positives and false negatives;
an imported finding is a candidate until the scoped test supplies independent
evidence.

## Current upstream-base decision (19 December 2026)

Following the operator's direction, MSRF and Mobix are now pinned external execution bases. The harness invokes MSRF for a selected signed-APK scan and Mobix for offline analysis of an exact-host subset of a private mitmproxy flow. Our own code supplies the scope and artifact checks, private evidence, BOT review, dashboard, and bounded Claude MCP actions. See the [upstream base guide](UPSTREAM_BASE.md) for commits, setup, commands, and limits. Neither upstream source tree is copied into this repository.

The full MSRF MobSF dependency group passed SAST preflight and scanned the signed DVBA lab APK on Windows. The result is an 18-row appsec subset, not a side-by-side detection score against the 81 candidates imported from a separate full MobSF report. The scoped MSRF adapter scanned the signed Windows lab APK and displayed 18 candidates; Hosted Apple Silicon and Intel jobs now pass the pinned install and synthetic signed-APK scan; local user Mac/device execution remains unvalidated. Mobix's pinned offline analyzer is integrated behind an exact-host filter; live capture and MuMu device automation remain unvalidated here. The source BOT workbook is not completed by scanner counts.

## Historical base decision after the DVBA lab run

Keep this repository as the coordinator for scope, artifact/device identity,
execution, evidence, and reporting. Add specialized tools behind bounded
adapters; do not adopt any one scanner as the assessment ledger. This decision
is based on the different jobs the tools perform: [MobSF](https://mobsf.github.io/Mobile-Security-Framework-MobSF/)
offers static and dynamic analysis and REST integration;
[Appium drivers](https://appium.io/docs/en/latest/ecosystem/drivers/) automate
Android and iOS UI flows; [Frida](https://frida.re/docs/home/) instruments
runtime behavior; and [OWASP MASVS/MASTG](https://mas.owasp.org/MASTG/0x04b-Mobile-App-Security-Testing/)
provides a test baseline that includes mobile and backend/API analysis. For
Android IPC, [drozer](https://github.com/ReversecLabs/drozer) is a candidate
because it interacts with app components from another app's UID. For network
observation, [mitmproxy](https://docs.mitmproxy.org/stable/) is a candidate;
neither supplies the scope and evidence checks by itself. Backend assertions
should be explicit and map authentication/authorization cases to the
[OWASP API Security Top 10](https://api-security.owasp.org/editions/2023/en/0x11-t10/).

The DVBA run demonstrated these limits of the pre-upgrade implementation at
commit `15aedc6`:

| Surface | Measured result | Upgrade criterion |
| --- | --- | --- |
| External APK execution | Signed, scoped DVBA APK passed inventory, but `harness plan` rejected it because the runner accepts only the source-controlled synthetic package. | A separate authorized-APK lane must bind the signed artifact, installed bytes, device, workflow, and assertion before execution. |
| Android manifest/network policy | Three compiled-manifest flags ran; the network security config was not resolved, so the cleartext check was inconclusive despite independently observed local-lab HTTP use. | Parse the compiled network policy and distinguish declaration, effective policy, and observed traffic. |
| Exported component action | MCP matched a declared exported activity but reported `BLOCKED` and unknown foreground state; Android subsequently showed that activity resumed. | Repair foreground observation and timing, then retest with positive and negative controls. Do not infer authorization bypass from launch alone. |
| Client runtime | An independent, process-scoped log observation found a sensitive authentication token after a seeded lab login. The synthetic-only harness log runner could not execute this flow. | Run registered external-APK workflows with bounded collection and an independently defined assertion. Keep raw secrets private. |
| Backend/API | A separate local-lab exchange reproduced an authentication-token forgery; the harness has no backend assertion runner. A changed account identifier on one tested route did not change the returned account. | Add host-bound API cases with positive/negative controls and private evidence. Do not generalize one route's result to other endpoints. |
| Tool adapters | No real MobSF service scan or successful Frida hook was part of this run. | Validate each live adapter before advertising operational coverage; imported candidates must retain a null security verdict until corroborated. |

These are **three independently observed DVBA issue topics** and several
harness gaps, not an exhaustive assessment or a six-vulnerability count.

## Upgrade state after the DVBA acceptance check

The new `client-observe` command provides a narrow external signed-APK lane:
it checks installed bytes before and after a registered UI workflow, captures
bounded app-PID logs, and returns observation metadata with no security
verdict. The Network Security Config parser now resolves compiled XML and
reports cleartext and user CA declarations as review candidates; the
three-flag manifest gate still remains inconclusive when a config can
override the manifest flag. The foreground parser now accepts Android's
colon and equals resumed-activity formats. The `api run` command and optional
startup-bound MCP `api_run` tool execute operator-authored response assertions
against an allowlisted origin and retain exchanges as restricted evidence.

These changes passed local contract tests and bounded DVBA smoke checks. The
signed DVBA APK's compiled Network Security Config was parsed; the exported
activity retest moved from unknown foreground to a confirmed in-scope launch;
and the client observer verified installed bytes around an unauthenticated
screen workflow and an idle manual window. Neither client smoke repeated the
previous login token leak because no credentials were entered. The API lane
ran four declared response assertions against the local backend: the three
controls matched, while the forged-token denial assertion failed. The decoded
response was independently reviewed in restricted evidence. These narrow
lanes do not make the synthetic suite a general target-app assessment or
automatically convert a mismatch into a confirmed issue. The workbench
inventory now surfaces parsed Network Security Config candidates. See
[client observation](CLIENT_OBSERVE.md) and [backend API checks](API_CHECKS.md).

## Integration implemented after the baseline

The [external tools guide](TOOLS.md) now gives one `tools` CLI namespace for a
scope-bound MobSF static scan, a selected-emulator Appium lab UI observation,
and a Frida synthetic log observation. MobSF, Appium, and Frida save bounded
metadata that the dashboard and MCP `tool_observations` tool can list. The
scope-bound MCP server also exposes typed actions for all three; MobSF upload
requires an explicit private origin and opt-in at server startup. None of
these outputs enters PASS/FAIL coverage. The new contracts pass local tests;
the private v4.6.9 MobSF service subsequently scanned the signed DVBA lab APK
and imported 81 candidates with a null verdict. There has been no new scoped
Appium live session, successful Frida hook, or Mac emulator run. The original DVBA client login
finding was reproduced separately where the synthetic-only runner could not
execute the app; the new client observation lane has only an unauthenticated
and idle-window live smoke so far.

## Earlier integration order and acceptance checks

1. **MobSF static:** keep its service private and upload explicitly. Confirm
   the returned report hash against the actual APK, retain bounded scanner
   metadata, and show candidates separately from test verdicts. Accept
   live-service maturity only after a real private MobSF service runs a
   synthetic APK and the report can be reconstructed without claiming a PASS from an
   empty scan. The [MobSF adapter](MOBSF.md) has a private live DVBA lab scan
   as well as fake-server contract tests.
2. **Appium UI:** add only as a selectable transport for registered lab flows.
   Accept after selected-device/package checks, cleanup, and the independent
   log or IPC security assertion still produce the same result with and
   without Appium. Appium session startup may change device settings; review
   those effects for protection-sensitive work.
3. **Frida runtime:** establish a working approved device-side channel and
   observe the synthetic hook event. Accept only when the selected APK,
   attempt, and device are bound and an uninstrumented control shows the
   hook did not create the claimed effect. An instrumentation observation
   remains distinct from the security verdict.
4. **drozer IPC:** after the source-controlled provider lab works, use a
   separately approved agent on one device and restrict modules to the
   selected package/authority. Preserve the ordinary app UID and record any
   agent/network state that needs cleanup. Accept only after a secure denial
   and intentional exposure are independently reproduced.

Objection and RMS add useful manual exploration, but neither solves the
current evidence-gate gap. Integrate bounded outputs only when a registered
test and selected scope give them a clear meaning. Do not copy upstream code
into this repository merely to present a single interface; call reviewed
external tools through narrow adapters and record their versions and inputs.
