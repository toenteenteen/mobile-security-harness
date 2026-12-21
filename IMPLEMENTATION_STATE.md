# Implementation checkpoint

Started: 2026-12-05; last updated: 2026-12-22 (Asia/Bangkok). This project was created because the referenced prior MVP source/ZIP was not supplied locally. Preserve existing lab source and data; inspect the latest Git diff and validation before continuing.

## Current acceptance checkpoint (22 December 2026)

- The MCP registry has 19 tools. A Codex client completed read-only scope and APK inventory calls against the signed DVBA lab APK. A separate direct MCP stdio smoke launched a declared Activity on a dedicated synthetic Android emulator, with installed APK bytes verified before and after. The Codex agent itself declined the earlier active tool requests before calling them; the direct smoke does not change that result.
- Hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50864552406) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50864547950) Mac runs at commit `37aee4c` passed 203 offline tests (one skipped), signed APK builds, scoped MCP inspection, and loopback dashboard HTTP. The Intel job also passed the synthetic Android emulator client suite and direct MCP Activity action. Hosted Apple Silicon emulator execution and a run on the user's Mac remain unverified.
- The DVBA local lab reproduced one narrow static flag failure, one backend assertion mismatch involving a forged lab JWT, and one JWT log observation after login. Those results do not establish a complete client/server assessment or BOT compliance. The private BOT workbook accounts for 500 checklist rows: 6 previously verified issues, 27 partial, 212 not tested, and 255 out of scope; these counts do not mean 500 tests were run.

The sections below retain historical checkpoints and test counts from their stated dates; use this section and [validation](docs/VALIDATION.md) for current acceptance status.

Current external-tool checkpoint: `tools` CLI now exposes scope-bound MobSF
static scan, synthetic Appium UI observation, and synthetic Frida log
observation. Their bounded metadata is listed separately from assessment
verdicts in the dashboard and via the MCP `tool_observations` action. The
14-tool MCP registry supports Claude Code/Desktop; MobSF upload through MCP
requires an explicit private origin, key-variable name, and startup opt-in.
Claude Code connected in an isolated Windows config. The local Windows and
hosted Mac Apple Silicon/Intel suites each passed **137 tests (one skipped)**.
A real MobSF service, new scoped Appium
session, successful Frida hook, Mac emulator, Claude Desktop on Mac, and
target-app execution remain unvalidated. See [external tools](docs/TOOLS.md),
[Claude setup](docs/CLAUDE.md), and [fit assessment](docs/TOOL_EVALUATION.md).

Implemented and observed: signed synthetic log and provider/helper APKs; APK package/signature/SHA inspection; explicit device discovery and lease; installed base-APK byte comparison; UIAutomator hierarchy and resource-ID replay; bounded app-PID log capture; screenshot and trace evidence; context-bound deterministic evaluation; append-only attempts; conservative coverage/reports; pinned official MASVS v2.1.0, MASWE v1.0.0 and MASTG v2.0.0 imports. Bounded typed agent replay completed one emulator UI action; MCP stdio interoperation was checked with the official Python SDK. The full suite passed **110/110 tests in 6.330 seconds** using the project-dedicated venv at `T:\UserTemp\mobile-security-harness\.venv`. Original MVP baseline was unavailable.

Primary corrected live lab run `7ecf72f1-b59e-4492-ba9e-363fe939f14e` on isolated emulator-5582 (Android 14/API 34), after strict report revalidation and foreground/collector checks: selected signed APK and installed base APK matched byte for byte before/after; secure UI/log case PASS, insecure synthetic log case FAIL, deliberate missing-capture case BLOCKED/INCONCLUSIVE after UI completion. Coverage: 2/3 verified outcomes, one pass, one fail, one blocked. Gate remains non-ready. Reports are at `T:\UserTemp\mobile-security-harness\reports\7ecf72f1-b59e-4492-ba9e-363fe939f14e`. The first lab run `3abf5bbe-899f-4931-9160-b56250015a39` and earlier emulator-5562 PIN-keyguard/PID-race runs remain historical. This is emulator lab evidence only, not a production target assessment.

Post-checkpoint live lab run `28155814-832c-4ad4-89c5-e85be1162418` completed all three cases on the same isolated emulator with the same byte-matched APK: secure PASS, insecure FAIL, deliberate missing-capture BLOCKED/INCONCLUSIVE. Its persisted checkpoint is under `T:\UserTemp\mobile-security-harness\live\runs`; report gate remains non-ready with 2/3 verified outcomes. Reports are at `T:\UserTemp\mobile-security-harness\reports\28155814-832c-4ad4-89c5-e85be1162418`. Runner recovery has eight fixture contract tests. Resume verifies frozen plan, scope record digest, APK/package, workflow bytes, serial/fingerprint, and source kind. Forced process termination may leave a stale lease requiring operator review.

Ordinary-UID platform run `ad904ef6-c8a5-4376-b91b-f6b674ecbf59` on emulator-5582 used a separately signed provider APK and helper APK with distinct observed app UIDs. The helper performed the IPC query, not ADB shell. Secure denial PASS, insecure synthetic read FAIL, deliberate missing-capture BLOCKED/INCONCLUSIVE; 2/3 verified outcomes and a non-ready gate scoped to `SYNTHETIC_PROVIDER_LAB_ONLY`. `masvs_control_verdict` is null and compliance signoff is NOT_ASSESSED. Report-time provider/helper identity and managed trace/screenshot revalidation passed six focused tests; rebuilding this emulator report preserved the outcomes and gate exit code 2. See [validation](docs/VALIDATION.md).

Provider checkpoint run `8448e001-c7dd-4d95-8ec8-619db3d22ccd` on emulator-5582 recorded secure PASS, cancelled, then resumed only pending insecure FAIL. The checkpoint is `COMPLETED`, both selected cases are complete, no active attempt remains, and provider/helper UIDs were 10197/10198. The rebuilt report marked both attempts VERIFIED; the third frozen unit is NOT_RUN, leaving 2/3 verified and a non-ready gate. Eight focused recovery tests passed. Resume checks frozen target/helper artifacts and signers, config/workflow, device identity, and app UIDs; old runs without checkpoints cannot resume. Forced termination may still leave a stale lease.

`mobsf inspect` imports confined local MobSF v4.6.9 Android report candidates; `mobsf scan` calls an explicitly authorized private REST origin. Eleven focused tests, local CLI synthetic report import with relative paths, and fake-server checks validated the adapter contract; upload without `--allow-upload` was denied. No real MobSF service or target artifact was scanned; imports have no PASS/FAIL or managed coverage. See [MobSF details](docs/MOBSF.md).

The optional Frida adapter passed four fixture contracts for a pass-through synthetic `Log.i` observation with no security verdict. Two bounded live attach attempts on emulator-5582 failed before hook readiness; the final CLI diagnostic was `unable to connect to remote frida-server: closed`. No live hook was validated. Cleanup showed no lab/Frida PID or device lease. Device-side Frida setup requires explicit authorization. See [Frida details](docs/FRIDA.md).

Project-local Appium 4.0.2 with UiAutomator2 10.4.2 and Node 24.15.0 passed a real W3C session on emulator-5582: read hierarchy, tapped the secure resource ID, observed `SECURE_DONE`, captured PNG, and closed the session. This validates UI transport, separate from the ADB logcat security evaluator. The Appium server `package-lock.json` is now at `integrations/appium/package-lock.json`; repo-local `npm ci --dry-run` passed (234 packages). See [tool compatibility](docs/TOOL_COMPATIBILITY.md).

Managed evidence retirement now has an explicit preview and `--apply`. It preserves metadata/tombstones, retires linked originals and sanitized derivatives together, and makes refreshed reports downgrade historical PASS/FAIL whose content has expired. Three focused tests passed; a 30-day preview of current emulator evidence selected zero items. Already exported reports require regeneration after retirement.

`python -B -m harness static run --config configs/lab.example.json --policy configs/lab-static-policy.json` produced run `08437241-d1b1-4c14-9cc1-a0bbdbc28e19` on the signed lab APK. It stored separate managed manifest/policy evidence for each of three narrow artifact units; all three passed and report-time revalidation marked them VERIFIED. Gate ready=true is explicitly scoped to `THREE_COMPILED_MANIFEST_FLAGS_ONLY`; `masvs_control_verdict: null` and compliance signoff NOT_ASSESSED. The artifact denominator is separate from workflow coverage.

`catalog applicability --plan configs/lab-applicability.example.json --details-file T:\UserTemp\mobile-security-harness\lab-applicability-final.json` validated a read-only, versioned synthetic-lab plan. Of 394 imported obligations, two have proposed partial-topic links and 392 are unmapped; all 394 remain UNKNOWN/NOT_ASSESSED. This is not a target-app mapping or a completed MASVS control assessment.

Auxiliary evidence retest `154e5177-5f49-4f4b-8570-74c64b9dfd9a` ran only the secure emulator case: PASS, with the other two frozen units still NOT_RUN and gate false. Its persisted report history links UI trace `30cc…` and screenshot `d1a…` metadata, and the dashboard resolves those metadata-only links. The primary complete three-case run remains `7ecf72f1-b59e-4492-ba9e-363fe939f14e`.

Remaining reliability gaps: a forced process termination can leave a stale device lease that needs operator review; automatic disconnect recovery and restoration of every changed environment setting are not validated. Frozen-plan and checkpoint integrity have passing contract tests. See [TASKS](TASKS.md) and [limitations](docs/KNOWN_LIMITATIONS.md).

Latest local check: `python -B -m unittest discover -s tests -q` passed 137 tests with one skip, and `python -B -m harness tools status` returned the three registered integrations. Earlier validated commands include `python -m harness demo --offline`, `python -m harness catalog sync --details-file ...`, `python -m harness catalog applicability --details-file ...`, `python -m harness static run --config configs/lab.example.json --policy configs/lab-static-policy.json`, and `python -m harness report --run 08437241-d1b1-4c14-9cc1-a0bbdbc28e19`. The post-checkpoint emulator lab run `28155814-832c-4ad4-89c5-e85be1162418` completed secure/insecure/blocked cases with the expected non-ready gate. Set the scoped environment variables shown in [README](README.md) for live commands.

Next executable validation: run the scoped MobSF adapter against a private local service with a synthetic APK, and run the Appium wrapper on the selected lab emulator. A matching Frida device-side channel is still needed for a live hook. FULL/NO_PROTECTION target work needs approved inputs; [UAT onboarding](docs/UAT_ONBOARDING.md) lists them. Continue the highest-priority unchecked item in [TASKS](TASKS.md).

An unexecuted Bitbucket Pipelines example separates generic offline tests from a manually triggered self-hosted Windows device job; its YAML was parsed locally, but Bitbucket acceptance and runner behavior were not tested.

Editable packaging and `mobile-harness.exe --help` succeeded from an identical source copy in `T:\UserTemp\mobile-security-harness\harness-package-0dxzlywj`. Direct editable installation from mounted `F:` stalled in setuptools and was interrupted; source module entry points remain validated.

`python -B -m harness dashboard --config configs/lab.example.json --port 8765` serves a read-only loopback view of revalidated runs, metadata-only evidence links, and separate scope-matched external-tool metadata. No remote deployment or user authentication was tested.
