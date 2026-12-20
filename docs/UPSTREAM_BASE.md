# Pinned upstream bases

This project invokes two existing tools as external execution engines. [MSRF](https://github.com/keyuraghao/Mobile-Security-Research-Framework) supplies its MobSF-backed APK scan. [Mobix](https://github.com/blackfoxxx/Mobix) supplies its offline HTTP flow analysis. The harness binds each invocation to the selected package, signed APK, allowed hosts, and private evidence root, then exposes sanitized status through its CLI, dashboard, and scoped MCP. The separate backend API plan and BOT checklist remain in the harness.

This arrangement uses the upstream projects' code at pinned commits. Their source is cloned outside this repository; it is not copied into this tree. The current integration does not run Mobix's live capture or device automation.

| Upstream engine | Pinned commit | License | Harness entry point |
| --- | --- | --- | --- |
| [MSRF](https://github.com/keyuraghao/Mobile-Security-Research-Framework/tree/main) | [c7f039da9017c9be9cee869fb39a673ba0fe8de3](https://github.com/keyuraghao/Mobile-Security-Research-Framework/commit/c7f039da9017c9be9cee869fb39a673ba0fe8de3) | [GPL-3.0-only](https://github.com/keyuraghao/Mobile-Security-Research-Framework/blob/c7f039da9017c9be9cee869fb39a673ba0fe8de3/LICENSE) | Scoped static scan of the selected APK |
| [Mobix](https://github.com/blackfoxxx/Mobix/tree/master) | [a6eca1241b8356b01aefa8ff5df312fa3001dd55](https://github.com/blackfoxxx/Mobix/commit/a6eca1241b8356b01aefa8ff5df312fa3001dd55) | [MIT](https://github.com/blackfoxxx/Mobix/blob/a6eca1241b8356b01aefa8ff5df312fa3001dd55/LICENSE) | Offline analysis of a selected private mitmproxy flow file |

## What was verified

On 19 December 2026, MSRF 0.3.10 installed from the pinned source in an isolated Windows virtual environment. A minimal install reported SAST unavailable; scanning the signed DVBA lab APK stopped at a missing Django import. The pinned [project configuration](https://github.com/keyuraghao/Mobile-Security-Research-Framework/blob/c7f039da9017c9be9cee869fb39a673ba0fe8de3/pyproject.toml) places MobSF in the optional mobsf dependency group. Installing that group in an isolated Python 3.12 environment with uv succeeded and brought in MobSF 4.7.1. SAST preflight then reported ready: true. The scoped adapter scanned the signed DVBA lab APK, retained a private 688,701-byte report, imported 18 appsec candidates (6 high, 10 warning, 2 info), and exposed one valid tool observation and an 18-candidate dashboard summary. The report's APK MD5 matched the selected APK. The 18 appsec rows and the separate direct MobSF adapter's 81 candidates cover different report sections, so their counts are not a detection ranking. The [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584463380) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584461066) hosted Mac jobs at commit `cbeb1bc` also passed pinned upstream installation, MSRF scanning of the source-controlled signed lab APK, and offline harness tests. These hosted jobs did not run an emulator or the DVBA app.

Mobix's pinned source contains the [mpfeed offline analyzer](https://github.com/blackfoxxx/Mobix/blob/a6eca1241b8356b01aefa8ff5df312fa3001dd55/scripts/mpfeed.py). Its documented live workflow is centered on macOS with MuMu Player Pro. The live Mobix flow has not been run on a Mac or on the selected Pixel device in this project. A saved flow may contain credentials and unrelated hosts; the harness must filter it before invoking the analyzer, and the original remains private.

Neither engine's scanner candidates establish a security finding by themselves. Imported results retain a null security verdict until a defined test and evidence review support a conclusion. A client-side scan also does not establish server-side coverage.

## Install on a Mac

Install Git, Python 3.12, JDK 17, and the [jadx command-line bundle](https://github.com/skylot/jadx/releases) first. Confirm that java and jadx are on PATH and run successfully. MSRF's pinned SAST preflight checks whether MobSF imports and reports paths for java and jadx; ready: true alone does not prove those tools work or that an APK scan will finish. The helper checks all three before accepting the installation. It reports missing tools and does not install host packages silently. Keep assessment APKs, flow files, and evidence outside the Git checkout. From this repository, run:

~~~bash
bash integrations/upstream/install-macos.sh
~~~

The helper clones both repositories to a directory under your user Library, checks out the exact commits above, creates an isolated MSRF Python 3.12 environment, and installs the declared mobsf and proxy extras. It uses uv if installed and pip otherwise. It prints the actual paths and MSRF SAST preflight, then exits nonzero unless SAST reports ready: true and locates java and jadx. It does not start a server, scan an APK, install Mobix's host packages, configure a device, or capture traffic.

The default paths are:

~~~bash
UPSTREAM_ROOT="$HOME/Library/Application Support/mobile-security-harness/upstream"
MSRF_BIN="$UPSTREAM_ROOT/msrf-venv/bin/msrf"
MOBIX_ROOT="$UPSTREAM_ROOT/mobix"
UPSTREAM_PYTHON="$UPSTREAM_ROOT/msrf-venv/bin/python"
~~~

A custom upstream root can be passed as the helper's single argument. Existing checkouts must have the expected origin and no local changes; the helper refuses to overwrite them. Re-running it does not fetch a newer upstream version.

## Run through the scoped harness

Prepare a scope JSON with the exact package, signed APK, allowed hosts, selected device serial, and evidence root. Review the selected APK and authorization before invoking an upstream engine.

~~~bash
python -B -m harness tools msrf \
  --config /path/to/scope.json \
  --executable "$MSRF_BIN"
~~~

The MSRF adapter executes only the selected APK scan. It checks the APK signature, package, and digest before invoking the external program, then records bounded scanner metadata. A missing MobSF runtime, process error, timeout, or unrecognized output is an inconclusive/blocked integration result, not a clean security result.

For a previously captured, private mitmproxy flow file:

~~~bash
python -B -m harness tools mobix \
  --config /path/to/scope.json \
  --flow /path/to/private/flows/session.mitm \
  --input-root /path/to/private/flows \
  --mobix-root "$MOBIX_ROOT" \
  --python "$UPSTREAM_PYTHON"
~~~

The Mobix adapter analyzes only a file inside the declared input root. It uses the scope's exact allowed hosts to select flows before upstream processing. The source flow can still contain other traffic, so store it in the restricted evidence area and never commit it. This is offline HTTP analysis; it does not prove that a particular request originated from the target app or that a proxy captured all traffic.

Use the harness's own scoped MCP for Claude Code or Claude Desktop. Bind both upstream engines when the server starts:

~~~bash
python -B -m harness mcp serve \
  --config /path/to/scope.json \
  --msrf-executable "$MSRF_BIN" \
  --mobix-root "$MOBIX_ROOT" \
  --mobix-flow /path/to/private/flows/session.mitm \
  --mobix-input-root /path/to/private/flows \
  --mobix-python "$UPSTREAM_PYTHON"
~~~

Claude receives the bounded msrf_scan and mobix_import actions. The upstream MCP servers are not passed through. Connecting Claude directly to upstream MSRF or Mobix MCP exposes actions outside this wrapper's package, host, and evidence checks. The dashboard displays validated external-tool status separately from verified assessment attempts.

## Remaining validation

- Repeat the pinned MSRF scan on the user's Mac with the selected authorized APK, and compare equivalent report sections. Hosted Mac CI has validated the source-controlled synthetic APK only.
- Run the Mobix offline adapter on the user's Mac with a private synthetic flow. The Windows trial kept one exact-host flow, excluded one lookalike host, and retained no token in the observation.
- Validate any proposed Mobix live capture on a dedicated Mac/MuMu lab before enabling it through the harness. The upstream [installation notes](https://github.com/blackfoxxx/Mobix#installing) describe MuMu as the fully tested setup; its capture can observe device-wide traffic.
- Map independently confirmed issues to BOT checklist rows with evidence and a reproducible PoC. Candidate counts alone must not change BOT statuses or the report gate.

Review both upstream licenses before redistributing a combined derivative or copying their source into this public repository.
