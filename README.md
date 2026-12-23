# Mobile Client-Side Security Harness

This is a scoped Android security test harness under development. It builds synthetic lab APKs, verifies observed package/signature/hash and installed bytes, leases one named device, replays resource-ID UI steps, captures app-PID logs, evaluates attempt-scoped assertions, and writes JSON, HTML, and JUnit reports. The current runnable security cases are synthetic log leakage and an ordinary-app ContentProvider read probe. **Working lab cases are not an assessment of a target app or complete OWASP MASVS coverage.**

The earlier MVP source and ZIP referenced in the supplied specification were unavailable in this workspace. This repository was created from that specification; there is no original baseline to compare or migrate.

## Upstream execution bases

The harness now has scoped entry points for [MSRF](https://github.com/keyuraghao/Mobile-Security-Research-Framework) static APK analysis and [Mobix](https://github.com/blackfoxxx/Mobix) offline HTTP flow analysis. Both upstream projects are pinned and installed outside this repository. Our scope, signed-APK identity, evidence, BOT review, dashboard, and MCP layer sit around their output. The [upstream base guide](docs/UPSTREAM_BASE.md) has the exact commits, Mac installer, commands, and verified limitations.

~~~bash
bash integrations/upstream/install-macos.sh
~~~

The installer requires Python 3.12 for MSRF and exits nonzero unless its SAST preflight reports ready. The Mobix integration processes an already captured private flow after exact-host filtering; it does not start Mobix live capture or claim that all app traffic was observed. A direct MSRF scan of the signed DVBA lab APK worked on Windows with the full MobSF dependency group; the scoped adapter also imported 18 candidates and displayed them in the Windows lab dashboard; Hosted Apple Silicon and Intel Mac jobs now pass the pinned upstream install, synthetic signed-APK scan, and offline harness tests; a local user Mac/device run remains untested.

## Quick start on macOS

Use the [macOS setup and run guide](docs/MACOS.md) from a source checkout. It
covers Python 3.11+, JDK 17, Android SDK Platform 36/Build-Tools 36.0.0,
offline tests, synthetic APK builds, and a selected Android emulator. A
manual-only [GitHub Actions macOS check](.github/workflows/macos-smoke.yml)
passed on hosted macOS 15 Apple Silicon and Intel at commit `1ccef35`.
Both jobs built signed synthetic APKs, checked the scoped MCP connection and
dashboard, and ran 208 offline tests (one skipped). The Intel job also ran
synthetic setup preflight, the client suite, and a direct MCP Activity action
on an Android API 31 emulator. The user's own Mac remains untested. See the
[validation record](docs/VALIDATION.md).

After completing the guide's setup, build both synthetic labs with the
installed CLI:

```bash
mobile-harness lab-build --sdk-root "$ANDROID_SDK_ROOT" --output-dir lab/artifacts
mobile-harness platform-build --sdk-root "$ANDROID_SDK_ROOT" --output-dir lab/platform/artifacts
```

For a scoped Codex MCP connection, follow [Codex on Mac](docs/CODEX.md).
Its first run builds and installs only the synthetic APK on the emulator
serial you select, checks the installed bytes, and registers the local MCP
server. The lab intentionally produces a failing and an inconclusive case;
the resulting report gate is `NOT READY` by design.

To run Claude Code with Z.ai as its model provider and this harness as a
local MCP server, follow [Z.ai + Claude Code on Mac](docs/ZAI_CLAUDE_CODE.md).
The provider key is entered locally after the synthetic scope is prepared.

## Quick start on Windows

Run from this repository root. The lab build needs JDK 17 and Android SDK platform/build-tools 36.0.0. The core Python package has no third-party runtime dependencies; the build-only `setuptools==80.9.0` pin is in `requirements-build.lock` and `pyproject.toml`.

```powershell
$venv = Join-Path $env:TEMP 'mobile-security-harness\.venv' # project-dedicated workaround for this host
python -m venv $venv
$python = Join-Path $venv 'Scripts\python.exe'
$env:ANDROID_SDK_ROOT = 'E:\Android\sdk'   # replace with your installed SDK
$env:HARNESS_DEVICE_SERIAL = 'emulator-5582' # replace with an unlocked lab serial from adb devices -l
$env:HARNESS_EVIDENCE_ROOT = Join-Path $env:TEMP 'mobile-security-harness\live\evidence'
$env:JAVA_TOOL_OPTIONS = '-Xms16m -Xmx64m -XX:MaxMetaspaceSize=64m -XX:CompressedClassSpaceSize=32m -XX:ReservedCodeCacheSize=16m -XX:ActiveProcessorCount=2' # only on this memory-constrained host
& $python -B -m unittest discover -s tests -v
& $python -B -m harness doctor --json
& $python -B -m harness lab-build --sdk-root $env:ANDROID_SDK_ROOT
& $python -B -m harness scope validate --config configs/lab.example.json
& $python -B -m harness plan --config configs/lab.example.json
& $python -B -m harness run --config configs/lab.example.json --suite client_side --install
```

The separate provider lab builds two differently signed APKs. Its helper makes the provider query from its own ordinary app UID. Build and run it only on the selected lab emulator:

```powershell
& $python -B -m harness platform-build --sdk-root $env:ANDROID_SDK_ROOT
& $python -B -m harness platform-lab --config configs/platform-lab.example.json --install
```

The provider suite has a secure denial, an intentionally exposed synthetic value, and a deliberately unavailable log collector. Its frozen plan and report are separate from the log-leakage and static-manifest plans; the expected full-suite gate is non-ready. It writes an atomic run checkpoint. To continue selected cases after a cancelled or interrupted provider run, use `python -B -m harness platform-resume --config configs/platform-lab.example.json --run RUN_ID`. Resume verifies the frozen plan, scope, both signed APKs, workflow, selected device fingerprint, and installed app UIDs before executing pending cases. [Provider lab validation](lab/platform/VALIDATION.md).

`--install` explicitly installs only the selected lab APK on the selected device; it does not uninstall another app or clear global logs. A physical lab device requires `--allow-physical`. Ensure the device is unlocked before replay. The lab suite intentionally includes an insecure case and a blocked-capture case, so its **release gate exits 2** even when execution is correct. The command prints the run ID and report paths. Rebuild a report with `python -B -m harness report --config configs/lab.example.json --run RUN_ID`.

For a hardware-free evaluator demonstration, run `python -B -m harness demo --offline`. Its results are labeled `FIXTURE`, use synthetic evidence, and are never reported as emulator execution. On this host `-B` usually avoids stalls involving Python bytecode writes on the mounted `F:` workspace. If imports still stall, use `python -X pycache_prefix=T:\UserTemp\mobile-security-harness\pycache -m harness ...` to move both bytecode reads and writes off that mount.

All documented source entry points work as `python -B -m harness` from the repository root. An editable `pip install --no-deps -e .` directly from this mounted `F:` workspace stalled, but an identical copy of `harness/` and `pyproject.toml` under local temp storage built an editable wheel and installed successfully; `mobile-harness.exe --help` worked from that venv. Packaging and entry-point metadata are validated on the isolated copy, while direct editable installation from `F:` remains a host filesystem limitation. On a normal local filesystem, a `.venv` inside the repository is also appropriate.

On a Windows host near its memory commit limit, Java tooling may need a small **process-scoped** heap setting before build/inspection: `$env:JAVA_TOOL_OPTIONS='-Xms16m -Xmx64m -XX:MaxMetaspaceSize=64m -XX:CompressedClassSpaceSize=32m -XX:ReservedCodeCacheSize=16m -XX:ActiveProcessorCount=2'`. This was a local workaround, not an Android or security-test requirement.

## Other current commands

```powershell
python -B -m harness onboard --artifacts lab/artifacts
python -B -m harness artifact inspect --path lab/artifacts/harness-lab.apk
python -B -m harness catalog sync --config configs/catalog.json
python -B -m harness catalog sync --config configs/catalog.json --verify-online
python -B -m harness catalog sync --config configs/catalog.json --details-file "$env:TEMP\catalog-details.json"
python -B -m harness catalog applicability --plan configs/lab-applicability.example.json --details-file "$env:TEMP\lab-applicability.json"
python -B -m harness static inspect --config configs/lab.example.json --policy configs/lab-static-policy.json
python -B -m harness static run --config configs/lab.example.json --policy configs/lab-static-policy.json
python -B -m harness mobsf inspect --report PATH_TO_MOBSF_JSON --report-root REPORT_DIRECTORY --apk PATH_TO_APK --apk-root APK_DIRECTORY --expected-package com.example.authorizedapp
python -B -m harness tools status --config configs/lab.example.json
python -B -m harness tools mobsf --config configs/lab.example.json --url http://127.0.0.1:8000 --key-env MOBSF_API_KEY --allow-upload
python -B -m harness tools appium --config configs/lab.example.json --url http://127.0.0.1:4725
python -B -m harness tools frida --config configs/lab.example.json --workflow secure_log_control
python -B -m harness platform-resume --config configs/platform-lab.example.json --run RUN_ID
python -B -m harness replay --config configs/lab.example.json --workflow secure_log_control
python -B -m harness resume --config configs/lab.example.json --run RUN_ID
python -B -m harness evidence inspect --config configs/lab.example.json --id EVIDENCE_ID
python -B -m harness evidence retention --config configs/lab.example.json --older-than-days 30
python -B -m harness compare --config configs/lab.example.json --baseline RUN_A --current RUN_B
python -B -m harness dashboard --config configs/lab.example.json --port 8765
python -B -m harness explore --replay-plan configs/agent-replay.example.json --budget-steps 10
python -B -m harness mcp serve --config configs/lab.example.json
```

`onboard` produces a review-required proposal; it does not authorize new packages or hosts. `artifact compare` reports observed APK metadata differences and keeps cross-build generalizations blocked without verified build provenance. `catalog sync` imports pinned official MASVS, MASWE, MASTG, and profile references; it does not execute tests. The default catalog response is concise, while `--details-file` preserves the complete imported and unparsed records.

`resume` checks the frozen plan, approved scope record, APK, selected workflow bytes, and device fingerprint before running pending lab cases. It keeps previous attempts and partial reports. It cannot automatically recover a stale device lease after a forced process termination; inspect the selected device and lease before resuming.

`static run` stores three narrow compiled-manifest checks as managed artifact evidence and separate artifact-level execution units. The static inspector also parses a declared compiled Network Security Config and emits review candidates for cleartext and user CA trust; its three-flag gate does not infer effective runtime networking. A ready gate from that run means only those three approved flags matched; it does not assess a full MASVS control or the target app. `catalog applicability` is a read-only synthetic-lab plan: its two proposed partial links do not change the 394 obligations' `UNKNOWN`/`NOT_ASSESSED` states.

`mobsf inspect` checks a local report against the actual APK hash and returns scanner candidates with `validation_kind=IMPORT` and no security verdict. A private REST scan is also available through `mobsf scan --apk PATH --apk-root DIRECTORY --expected-package PACKAGE --url https://PRIVATE_IP:PORT --key-env MOBSF_API_KEY --allow-upload`; the API key must already be in that environment variable. `tools mobsf` additionally binds the scan to the approved scope, independently checks the signed APK, and saves sanitized candidate metadata. `tools appium` and `tools frida` are bounded synthetic-lab observations with null verdicts. Their records appear in the dashboard separately from run gates. A private v4.6.9 MobSF service scanned the signed DVBA lab APK and imported 81 candidates with a null verdict; this does not establish full coverage. See the [external tools guide](docs/TOOLS.md) and [MobSF adapter](docs/MOBSF.md).

The optional [Frida lab observer](docs/FRIDA.md) has a bounded, synthetic-app-only CLI/API and fixture tests. Live attach on this emulator failed because the remote Frida connection closed before hook readiness; it produced no runtime hook observation or security verdict.

`client-observe` replays one registered workflow or captures a bounded manual window against a signed, byte-verified installed APK, with app-PID logs held as restricted evidence. `api run` executes an operator-authored, APK-bound plan against an allowed backend origin and stores restricted HTTP exchanges; response assertion mismatches are review candidates, not automatic vulnerability verdicts. See [client observation](docs/CLIENT_OBSERVE.md) and [API checks](docs/API_CHECKS.md). `explore` executes bounded, typed proposals in deterministic replay or an explicitly configured HTTPS provider mode. Its offline replay tests validate dispatch, budgets, and prompt-injection resistance; they do not establish target-app security. `mcp serve` binds scoped typed tools to one startup scope over local stdio, including signed-APK/ADB inventory, scope-gated component actions, startup-gated MobSF upload, synthetic Appium/Frida observations, and startup-bound API checks. See [agent/MCP notes](docs/AGENT_MCP.md) and the [Claude Code/Desktop guide](docs/CLAUDE.md).

`dashboard` serves a local pentest workbench on `127.0.0.1`. Its run pages revalidate outcomes from stored attempts and managed evidence and link to metadata without serving raw logs or screenshots. The Device page inventories the selected signed APK and reports whether the selected ADB device is byte-for-byte verified. `--allow-actions` explicitly enables launch buttons for declared exported activities and in-scope deep links; these actions are observations, never security verdicts. External-tool candidates remain separate from gate outcomes. See [dashboard guide](docs/DASHBOARD.md).

`evidence retention` previews expired managed content without reading or printing it. Add `--apply` only after reviewing the IDs and run IDs: it retires linked originals and sanitized derivatives, preserves metadata and a retirement marker, and requires regenerating affected reports. A retired artifact can no longer support report-time PASS/FAIL verification; the historical recorded result remains visible. The local marker is not tamper-proof against a host administrator.

Exit codes: `0` means the command succeeded (and a report gate, if applicable, passed); `2` means invalid input, an execution error, or a report gate that is not ready. `demo --offline` returns `0` for a correctly executed demonstration and prints its separate gate result.

## Read next

- [Architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md), and [coverage rules](docs/COVERAGE.md)
- [macOS setup and manual CI check](docs/MACOS.md)
- [Codex on Mac](docs/CODEX.md), [Z.ai + Claude Code on Mac](docs/ZAI_CLAUDE_CODE.md), [pinned MSRF/Mobix bases](docs/UPSTREAM_BASE.md), [external tools](docs/TOOLS.md), [Claude MCP connection](docs/CLAUDE.md), [copy-paste Claude Code installation prompt](docs/CLAUDE_INSTALL_PROMPT.md), and [tool-fit assessment](docs/TOOL_EVALUATION.md)
- [Target UAT onboarding inputs](docs/UAT_ONBOARDING.md)
- [Validation evidence](docs/VALIDATION.md), [known limitations](docs/KNOWN_LIMITATIONS.md), and [tool compatibility](docs/TOOL_COMPATIBILITY.md)
- [Local lab operations and retained artifacts](docs/LAB_OPERATIONS.md)
- [Standards snapshot](docs/CATALOG.md), [synthetic Android lab](lab/README.md), and [provider lab](lab/platform/README.md)
- [Bitbucket runner example](docs/CI.md) (not executed in Bitbucket)
- [Implementation checkpoint](IMPLEMENTATION_STATE.md) and [remaining tasks](TASKS.md)
