# Validation record

## Z.ai and Claude Code checkpoint (23 December 2026)

At code commit [`78665ac`](https://github.com/toenteenteen/mobile-security-harness/commit/78665ac2a5fcd31a8a0e18b8eaae4bb169b290df), the Mac Claude Code setup added a local MCP registration that rechecks the approved scope and signed APK hashes at startup. Optional credential-free API plans and the `jadx` executable are also pinned when selected; MSRF, Mobix, and Appium bindings pass only reviewed paths or a loopback URL. The Z.ai launcher routes Claude Code to Z.ai's Anthropic-compatible endpoint and keeps the provider key out of MCP arguments and its child environment. See the [Z.ai guide](ZAI_CLAUDE_CODE.md) for the exact setup and data boundary.

The full local suite passed **224 tests** on Windows (**6 skipped**) and in a Linux/POSIX environment (**1 skipped**). The focused Claude setup mocks passed 11/11; the Z.ai launcher POSIX mocks passed 5/5. A locally installed Claude Code CLI v2.1.357 registered an offline harness MCP server in an isolated Windows config and reported `Connected` from both `claude mcp get` and `claude mcp list`. That check exercised the real CLI and MCP protocol without a model key, APK, or Android device.

The new hosted [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51404062613) and [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51404066306) Mac runs were dispatched at this commit and remain **queued** at this checkpoint. They have not yet validated this release on macOS. No live Z.ai model response, Claude Code agent tool call on a Mac, user Mac run, or target-app test was performed for this integration.

## Current checkpoint (22 December 2026)

At commit `1ccef35`, hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083875880) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083869974) Mac jobs each built signed synthetic APKs, completed 208 offline tests (one skipped), verified 19-tool scoped MCP read-only inspection, and served the loopback dashboard over HTTP. The Intel job then started Android API 31 as `emulator-5554`. The revised Mac synthetic setup preflight completed with `scope_valid=true device_state=VERIFIED` and correctly skipped Codex registration under `--check-only`. The installed wheel-built APK hash was `aeabef017dc22e4c2225064f866e59d2dcaa8b18be879922a42e20b5ba053972`; the secure case was `COMPLETED/PASS`, insecure case `COMPLETED/FAIL`, and blocked case `BLOCKED/INCONCLUSIVE`. The managed report had two of three verified outcomes and the expected `NOT_READY` gate. Direct scoped MCP stdio launched the exact declared lab Activity, returned `COMPLETED` with `security_verdict: null`, and verified device/APK identity before and after. These hosted runs do not establish a run on the user's Mac, Apple Silicon emulator execution, actual Codex registration on Mac, a Codex agent's active tool call, or target-app coverage.

The preceding commit `37aee4c` passed the earlier hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50864552406) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50864547950) Mac checks with 203 offline tests (one skipped) and the first hosted Intel emulator dynamic and direct MCP action results. The new run above adds setup preflight and stricter Activity receipt validation.

On a dedicated Windows synthetic emulator, `integrations/codex/dynamic-smoke.py` called the scoped MCP `component_action` tool for the declared lab Activity. The selected signed APK and installed base APK matched before and after; Android reported the expected Activity, the lab package remained foreground, and the action returned `COMPLETED` with `security_verdict: null`. This validates direct MCP action transport, not a model agent's willingness to call an active tool or a security finding. The dedicated emulator was stopped after the check.

The separate DVBA benchmark used a signed intentionally vulnerable Android APK and isolated local backend. It observed one compiled-manifest policy FAIL (`allowBackup=true`), backend response assertions PASS 3 / FAIL 1 for a forged lab JWT, and one app-PID JWT log match after the UI reached `DASHBOARD`. The private BOT workbook accounts for 500 checklist rows but most were not executed; these observations do not constitute full client/server or BOT coverage.

The dated sections below describe prior checkpoints and may show smaller tool and test counts.

Historical validation dates: 2026-12-05 and 2026-12-06, Asia/Bangkok; later updates are dated in their headings. Commands below ran in `F:\Agents\mobile-security-harness` unless stated otherwise.

## Later upstream lab check (19 December 2026)

The private MobSF v4.6.9 service scanned a signed DVBA lab APK and imported
81 scanner candidates with a null security verdict. A pinned MSRF 0.3.10
installation with MobSF 4.7.1 passed SAST preflight and the scoped adapter
scanned the same signed APK on Windows. It imported 18 appsec candidates
(6 high, 10 warning, 2 info), retained a private 688,701-byte report, and
showed one valid observation and 18 candidates in the dashboard. These
counts cover different report sections and are not a detection comparison.
See the [upstream base guide](UPSTREAM_BASE.md). The manual pinned-upstream workflow at commit `cbeb1bc` passed on hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584463380) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584461066) Macs: both installed the pinned engines, built a source-controlled signed APK, scanned it through the scoped MSRF adapter, and ran the offline test suite. The hosted runs used no emulator, DVBA APK, or user Mac.

## Fixture checks

The complete suite after provider recovery and Frida fixture additions, `T:\UserTemp\mobile-security-harness\.venv\Scripts\python.exe -X pycache_prefix=T:\UserTemp\mobile-security-harness\pycache -m unittest discover -s tests -q`, passed **110/110 tests in 6.330 seconds** with the scoped low-memory `JAVA_TOOL_OPTIONS` shown in [README](../README.md). It covers pinned standards import, applicability, evidence/recovery, coverage/reports, Appium contracts, static checks, agent/MCP, dashboard safety, provider report revalidation/recovery, MobSF contracts, and Frida fixture contracts. These checks are not target execution.

After the macOS portability, pentest UI, and signer-output changes, the Windows suite completed **121 tests, OK (skipped=1)**. The skipped test needs directory symlink creation that this Windows host did not permit. The wheel was built and installed on an isolated Windows copy, where both installed CLI build commands produced synthetic APKs outside the checkout.

On 2026-12-06 the manual workflow passed on hosted [macOS 15 Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47611261933) and [macOS 15 Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47611408376), both at commit `9a6997f`. Each run installed the wheel outside the checkout, built and inspected all three signed synthetic APKs, completed **121 tests, OK (skipped=1)**, and completed the fixture demo. The Mac skip is the test that expects a built APK inside the checkout; CI deliberately builds APKs under the runner's temporary directory and inspects them there. Two earlier Apple Silicon attempts exposed an `apksigner` signer-label format difference; the passing runs include the corrected strict parser. These runs do not exercise an Android emulator, a local user Mac, or any FULL/NO_PROTECTION target app.

After the external-tool and Claude MCP integration, the Windows local suite
completed **137 tests, OK (skipped=1)**. The new tests cover scoped MobSF
identity and fake-server behavior, Appium lab scope/cleanup/error redaction,
Frida metadata inventory, dashboard separation, MCP registration, and
loopback-only Appium origin validation. The expanded suite then passed on
hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616590651)
and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616592607)
at commit `c82f4e1`: each installed the wheel, built/inspected all three
signed synthetic APKs, ran **137 tests, OK (skipped=1)**, and completed the
fixture demo. Initial runs at commit `ba75a3d` exposed two Mac-only test path
assumptions (`/var` versus `/private/var`); corrected assertions passed in
the linked reruns. No real MobSF service, new scoped Appium live session,
successful Frida hook, Mac emulator, or target APK was tested in this pass.

`python -B -m harness demo --offline`: fixture secure **PASS**, insecure **FAIL**, and disabled capture **INCONCLUSIVE/BLOCKED**. The report gate correctly returned `ready=false`, `exit_code=2`; the demo command itself returned 0 because all expected fixture behaviors were produced. Output is under the user's OS temp directory and is labeled `FIXTURE`.

## Android lab build and scope

`python lab/build.py --sdk-root E:\Android\sdk` produced the source-controlled synthetic lab APK. `apksigner verify --verbose` passed with v2/v3 signatures. Observed SHA-256: `56aa17f2f0a11c7099f9616f5e017a62a1893042a86dad410e78ae1e6e035915`; package `com.example.harnesslab`; versionCode 1, versionName 1.0, target SDK 35. `python -B -m harness artifact inspect --path lab/artifacts/harness-lab.apk` and `scope validate --config configs/lab.example.json` succeeded. `plan --config ...` observed emulator-5562 (Android 16/API 36) and produced three lab execution units.

## Emulator attempts

The original selected emulator `emulator-5562` (Android 16/API 36) had the lab APK installed and byte-matched. Run `99e600d6-c6bf-4f17-8749-3fe037c55b23` failed before UI because `pidof` raced app startup; the runner now retries PID lookup. Run `ea94ecdb-873b-4621-b325-29027e0e36ca` reached UIAutomator hierarchy collection but found a PIN keyguard, so all three attempts were BLOCKED/INCONCLUSIVE. The harness did not alter or bypass that lock.

**Primary corrected live lab run:** `7ecf72f1-b59e-4492-ba9e-363fe939f14e` on a fresh, isolated `emulator-5582` (Android 14/API 34), after strict report revalidation, foreground/overlay checks, and collector metadata checks were added. The installed APK hash `56aa17f2…` matched the selected signed APK byte for byte before and after execution. UI workflows completed for the secure and insecure buttons. Scoped log capture and the evaluator returned secure **PASS**, insecure synthetic marker **FAIL**, and deliberate missing-capture **BLOCKED/INCONCLUSIVE** after its UI workflow. The report shows **2/3 verified outcomes**, one pass, one fail, and one blocked unit. The gate is `ready=false` because the insecure case is a real synthetic weakness and the blocked case remains open. This is **emulator validation of the lab app**, not physical-device or target-app evidence.

Run outputs include workflow traces, screenshots, log evidence, and JSON/HTML/JUnit reports under `T:\UserTemp\mobile-security-harness\reports\7ecf72f1-b59e-4492-ba9e-363fe939f14e`. Preserve these IDs when reviewing the result; the report and originals live outside Git. Earlier blocked runs and the successful first lab run `3abf5bbe-899f-4931-9160-b56250015a39` remain historical and were not overwritten.

## Static artifact check

`python -B -m harness static inspect --config configs/lab.example.json --policy configs/lab-static-policy.json` inspected the signed lab APK's compiled manifest and reported three narrow flag **PASS** results under the supplied policy. The later `static run` command stored separate manifest and policy evidence for each check in the managed store. Signed APK run `08437241-d1b1-4c14-9cc1-a0bbdbc28e19` reported three `ARTIFACT` units, 3/3 verified PASS, and report-time revalidation marked all three `VERIFIED`. Its ready gate is explicitly scoped to `THREE_COMPILED_MANIFEST_FLAGS_ONLY`; `masvs_control_verdict` remains `null` and `compliance_signoff` is `NOT_ASSESSED`. These artifact units are separate from the three workflow units above. The command used the scoped small Java heap setting in [README](../README.md).

## Ordinary-UID provider lab

The source-controlled [provider and helper APKs](../lab/platform/README.md) are separately signed and installed as distinct app UIDs. The helper, rather than the ADB shell UID, made ContentProvider queries from its own process. The `platform-lab --config configs/platform-lab.example.json --install` lane was observed on isolated emulator-5582 (Android 14/API 34) as run `ad904ef6-c8a5-4376-b91b-f6b674ecbf59`: secure denial **PASS**, insecure synthetic provider read **FAIL**, deliberate missing-capture **BLOCKED/INCONCLUSIVE**. Rebuilt reporting revalidated provider/helper identity and managed trace/screenshot evidence; six focused tests passed. The rebuilt report retained **2/3 verified outcomes**, one pass, one fail, one blocked unit, `gate_scope: SYNTHETIC_PROVIDER_LAB_ONLY`, `masvs_control_verdict: null`, and `compliance_signoff: NOT_ASSESSED`; gate exit code was **2**. The report is under `T:\UserTemp\mobile-security-harness\reports\ad904ef6-c8a5-4376-b91b-f6b674ecbf59`. This is an emulator test of the synthetic provider/helper pair, not target-app IPC evidence. As a pre-checkpoint run, it cannot be resumed.

The later checkpoint run `8448e001-c7dd-4d95-8ec8-619db3d22ccd` selected secure and insecure cases. It recorded secure **PASS**, was cancelled, then `platform-resume` executed only pending insecure and recorded **FAIL**. The checkpoint ended `COMPLETED`, with both selected cases completed, no active attempt, and distinct provider/helper UIDs 10197/10198. Rebuilt reporting marked both attempts' evidence **VERIFIED**; the third frozen plan unit is **NOT_RUN**, so coverage is **2/3 verified** and the gate remains non-ready. Its report is under `T:\UserTemp\mobile-security-harness\reports\8448e001-c7dd-4d95-8ec8-619db3d22ccd`. Eight focused provider recovery tests passed, including drift rejection and interrupted-attempt recording. Resume freezes target/helper artifacts and signers, config, workflow, device identity, and app UIDs; an old provider run without a checkpoint is not resumable. A read-only cleanup check found no lab or Frida PID or device lease. Forced termination can still leave a stale lease requiring review.

## MobSF adapter

`mobsf inspect` imports a confined local Android JSON report as scanner candidates. `mobsf scan` has an explicitly enabled private-origin REST client using the reviewed MobSF v4.6.9 upload → scan → report contract. Eleven focused tests passed for malformed/empty sections, APK association, path and size limits, private-endpoint policy, and a synthetic loopback fake server. A local CLI import of a synthetic report with relative paths succeeded; private upload was denied without `--allow-upload`. **At this 6 December checkpoint, no real MobSF service or authorized target APK was scanned.** The later DVBA lab service scan is recorded above. Imported results have `validation_kind: IMPORT`, `verdict: null`, and no managed coverage unit. See [MobSF adapter details](MOBSF.md).

## Frida synthetic observer

Four fixture tests passed for the attempt-bound, pass-through synthetic `Log.i` observer and its null-verdict contract. Two bounded live attach attempts on emulator-5582 failed before script readiness; the final diagnostic was `unable to connect to remote frida-server: closed`. No live hook event, successful instrumentation observation, or security verdict was validated. Cleanup left no lab app PID, host Frida process, or device lease. Device-side Frida setup requires explicit device authorization. See [Frida details](FRIDA.md).

## Local dashboard

`python -B -m harness dashboard --config configs/lab.example.json --port 8765` is a loopback-only, read-only run viewer. Three targeted dashboard tests passed for report revalidation, HTML escaping, run/evidence ID confinement, foreign Host rejection, and metadata-only evidence links. This is local contract validation; no remote deployment or user authentication was tested.

The later interactive Device workbench checkpoint (2026-12-06) used the rebuilt signed synthetic APK on the previously selected dedicated `emulator-5582`. The compiled manifest inventory observed one exported activity and one exact `https://lab.example.invalid/harness` VIEW/BROWSABLE deep link; selected-device inventory verified installed APK bytes against SHA-256 `770818d01e9853d3532c408fa0eb8442f7d438da7e08ad089317a291c3507870`. `component_action` launched the activity and deep link with `COMPLETED` execution states and `security_verdict: null`; UIAutomator showed `DEEPLINK_OPENED` in the lab app. The loopback browser button also launched the deep link and displayed the sanitized action receipt. Refreshing its redirected GET view retained the same receipt without another POST. The action endpoint rejected foreign Origin and invalid CSRF in tests, and accepted the in-app browser's opaque Origin only with `Sec-Fetch-Site: same-origin` plus the CSRF token.

Fresh synthetic run `42ceeef9-8058-4be8-b30d-eb328568268f` completed on that emulator after the new APK was installed. Managed report revalidation showed secure **PASS**, insecure **FAIL**, and deliberate missing-capture **BLOCKED/INCONCLUSIVE**; coverage is **2/3 verified units** and the plan-limited gate is **NOT READY** as designed. The Device page linked to that run, and its test ledger displayed execution state, verdict, workflow/checkpoint, attempt reason, and evidence metadata links without raw capture content. A follow-up live check after intent-filter parsing fixes again verified the selected installed APK and observed exact Android-reported Activity resolution for both the activity and deep-link actions; both returned `COMPLETED` with `security_verdict: null`. The current full offline suite passed **159 tests (1 skipped)**. No target APK, target account, local Mac emulator, or live MobSF/Frida result was assessed by this checkpoint.

The same `159 tests, OK (skipped=1)` suite passed at commit `75f91a6` on hosted [macOS 15 Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47628694185) and [macOS 15 Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47628696140). Both jobs built and inspected the synthetic signed APKs from the installed wheel, then completed the fixture demo. Their runner logs identify `macos-15-arm64` and `macos-15` respectively. These are hosted build/offline checks; neither job started an Android emulator or tested a target APK.

## Packaging

Direct `pip install --no-deps -e .` from the mounted `F:` workspace stalled during setuptools `get_requires_for_build_editable` and was interrupted. An identical copy of `harness/` and `pyproject.toml` at `T:\UserTemp\mobile-security-harness\harness-package-0dxzlywj` successfully built and installed an editable wheel in the project-dedicated venv. `mobile-harness.exe --help` worked from `T:`. This verifies packaging metadata and the console entry point on a local filesystem; it does not make direct `F:` editable installation a validated command.

## CI example

`bitbucket-pipelines.yml` was parsed locally with PyYAML and contains `default` offline and `custom` self-hosted Windows device jobs. **No Bitbucket pipeline or device job was executed.** See [CI setup](CI.md) for runner prerequisites and evidence retention policy.

## macOS hosted CI passed; local emulator pending

The [Mac guide](MACOS.md) and manual-only [macOS GitHub Actions workflow](../.github/workflows/macos-smoke.yml)
were added on 2026-12-06. The workflow offers GitHub-hosted `macos-15` Apple
Silicon and `macos-15-intel` choices, checks JDK 17 and Android SDK Platform
36/Build-Tools 36.0.0, installs a wheel, builds and inspects the synthetic
APKs from that wheel outside the checkout, then runs the offline suite and
fixture demo. It publishes no APK, keystore, or evidence artifact. Local
PyYAML parsing confirmed the workflow has only a manual trigger, the two
permitted runner choices, and eight steps.
The workflow later passed the expanded 137-test suite on both hosted Mac
architectures, as recorded at the top of this document. No local user Mac
emulator or target-app run has executed. The hosted CI check does not run an
Android emulator.

## Standards and compatibility checks

`sync_catalog('configs/catalog.json', verify_online=True)` rechecked the pinned official MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0 sources at their documented verification levels. Import counts are 8 categories, 24 controls, 78 weaknesses, 200 current MASTG tests, 92 legacy tests, and four profiles. Four cross-release relations are ambiguous and four unmapped; 1,333 upstream fields are retained but not interpreted. This is catalog provenance, not app control assessment. [Catalog details](CATALOG.md).

## Auxiliary evidence link check

After adding UI trace and screenshot IDs to persisted evaluations, secure-only emulator run `154e5177-5f49-4f4b-8570-74c64b9dfd9a` returned secure **PASS** and left the other two frozen units NOT_RUN, so its gate stayed non-ready. Its report `attempt_history` contains trace evidence `30cc…` and screenshot evidence `d1a…`; the dashboard resolved the screenshot's metadata-only link without serving raw image bytes. This verifies the narrow auxiliary evidence path, not a complete retest of all three lab cases. The primary full run remains `7ecf72f1-b59e-4492-ba9e-363fe939f14e`.

## Agent and MCP checks

`python -B -m harness explore --config configs/lab.example.json --replay-plan configs/agent-live-lab.example.json --budget-steps 4` completed one real typed `workflow_replay` action on emulator-5582, with selected installed APK verification, UI tap, and postcondition. Checkpoint: `T:\UserTemp\mobile-security-harness\agent\40c90998-7651-4442-a0b1-c05c1b450b97.json`. The planner produced **no security verdict**. An offline catalog replay also completed. The official Python MCP SDK 1.28.0 independently initialized the earlier ten-tool stdio server and called `catalog_query`; the expanded 14-tool registry passed local protocol tests and an isolated Claude Code connection check. These validate local protocol interoperability, not a Mac Claude Desktop session or target-app result. See [Agent/MCP integration](AGENT_MCP.md) and [Claude guide](CLAUDE.md).

## Independent CLI acceptance check

On 2026-12-05, `python -X pycache_prefix=<local-temp>\harness-pycache -m harness ... --help` returned exit 0 and actual usage text for every advertised command and subcommand: `doctor`, `demo`, `lab-build`, `onboard`, `scope validate`, `artifact inspect/compare`, `catalog sync`, `static inspect`, `plan`, `replay`, `run`, `resume`, `report`, `compare`, `evidence inspect/retention`, `explore`, `mcp serve`, and `dashboard`. This checks CLI registration and argument parsing, not the runtime behavior of device commands.

The independent read-only command pass succeeded for `doctor --json`, `onboard --artifacts lab/artifacts`, `artifact inspect`, `artifact compare` using the same APK on both sides (generalization remained blocked), `scope validate`, `catalog sync` from the pinned local snapshot, `static inspect` under the explicit policy, `plan`, `evidence inspect`, `evidence retention` preview, `compare`, and offline `explore`. `plan` observed emulator-5582 and three frozen lab units. The compiled-manifest command returned three narrow artifact flag PASS results with no MASVS control verdict. MCP stdio and dashboard contract suites passed separately without serving a new live session. The device-changing `replay`, `run`, `resume`, and `lab-build` were not repeated in this pass.

On 2026-12-06, `catalog sync --config configs/catalog.json --details-file T:\UserTemp\mobile-security-harness\catalog-acceptance-details.json` returned a concise JSON summary and wrote a parseable 1,087,226-byte details file. The summary reported 8 MASVS categories, 24 controls, 78 MASWE weaknesses, 200 MASTG tests, 92 legacy tests, 603 relationships, 4 ambiguous and 4 unmapped relationships, 0 rejected/unparsed entries, and 1,333 retained unsupported fields. The unsupported count and relationship gaps remain visible; this is catalog import validation, not assessment coverage.

### Fresh emulator run and report revalidation

After checkpoint support was added, run `28155814-832c-4ad4-89c5-e85be1162418` used emulator-5582 and the byte-matched synthetic APK. Its checkpoint at `T:\UserTemp\mobile-security-harness\live\runs\28155814-832c-4ad4-89c5-e85be1162418.json` records `COMPLETED` and all three selected cases. I independently rebuilt its report with `HARNESS_DEVICE_SERIAL=emulator-5582`, `HARNESS_EVIDENCE_ROOT=T:\UserTemp\mobile-security-harness\live\evidence`, and `python -m harness report --config configs/lab.example.json --run 28155814-832c-4ad4-89c5-e85be1162418`. The stored secure PASS and insecure FAIL were revalidated against managed evidence; deliberate absent capture stayed BLOCKED/INCONCLUSIVE. Coverage was **2/3 verified units**, one PASS, one FAIL, one blocked; native report exit code was **2** as required by the gate. This is emulator lab evidence, not physical-device or target-app evidence.

### Evidence retention check

`evidence retention --config configs/lab.example.json --older-than-days 30` against that live evidence root returned `candidate_count=0` and `applied=false`; no live evidence was deleted. A new isolated CLI test, `test_retention_cli.py`, captured linked restricted/sanitized fixture files, verified that preview preserved both, then used explicit `--apply` to retire both while keeping metadata and tombstones. The existing report-integrity tests verify that regenerated reports revoke an earlier PASS or FAIL when its content is retired or changed, while retaining the recorded attempt in history. These retirement checks use fixtures only.

## Appium transport and applicability planning

Project-local Node 24.15.0, Appium 4.0.2, and UiAutomator2 10.4.2 opened and closed a real W3C session on emulator-5582. The adapter read a 7,342-character hierarchy, tapped the secure button by resource ID, observed `SECURE_DONE`, and captured a 17,168-byte PNG. The Appium server lock under `integrations/appium` passed `npm ci --dry-run` for 234 packages. This validates UI transport only; the live security assertion used ADB logcat and its separate evaluator. [Reproduction steps](TOOL_COMPATIBILITY.md).

`catalog applicability --plan configs/lab-applicability.example.json --details-file T:\UserTemp\mobile-security-harness\lab-applicability-final.json` returned a concise plan and wrote the complete obligations to JSON. Of 394 imported control/weakness/test obligations, two have proposed unverified partial-topic links and 392 are unmapped. All 394 remain `UNKNOWN` and `NOT_ASSESSED`; there is no compliance result or attached runtime evidence in this planning view. This is a synthetic-lab example, not target-app assessment.
