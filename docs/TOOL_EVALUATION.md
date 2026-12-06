# Mobile security tool fit assessment

Reviewed 2026-12-06 (Asia/Bangkok). This is a **capability and integration-fit
assessment**, not a speed, detection-rate, false-positive, or target-app
benchmark. The project baseline is commit `bc72684`. Upstream capabilities
come from the maintainers' documentation linked below; project status comes
from the local implementation and [validation record](VALIDATION.md). An
upstream feature is not a validated feature of this harness merely because an
adapter or CLI command exists.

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
into an overall ranking. No authorized FULL/NO_PROTECTION target APK, UAT
backend, or side-by-side tool run was supplied.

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

## Integration implemented after the baseline

The [external tools guide](TOOLS.md) now gives one `tools` CLI namespace for a
scope-bound MobSF static scan, a selected-emulator Appium lab UI observation,
and a Frida synthetic log observation. MobSF, Appium, and Frida save bounded
metadata that the dashboard and MCP `tool_observations` tool can list. The
scope-bound MCP server also exposes typed actions for all three; MobSF upload
requires an explicit private origin and opt-in at server startup. None of
these outputs enters PASS/FAIL coverage. The new contracts pass local tests;
there is still no real MobSF service scan, new scoped Appium live session,
successful Frida hook, Mac emulator run, or target-app assessment.

## Integration order and acceptance checks

1. **MobSF static:** keep its service private and upload explicitly. Confirm
   the returned report hash against the actual APK, retain bounded scanner
   metadata, and show candidates separately from test verdicts. Accept
   live-service maturity only after a real private MobSF service runs a
   synthetic APK and the report can be reconstructed without claiming a PASS from an
   empty scan. The existing [MobSF adapter](MOBSF.md) has only fake-server
   contract validation.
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
