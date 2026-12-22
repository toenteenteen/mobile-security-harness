# Use the mobile harness with Codex on a Mac

Codex can read a scope-bound signed Android APK through the harness MCP server. The harness CLI runs registered client tests, API response assertions, and the local dashboard. Keep assessment APKs, scope JSON, traffic flows, credentials, and evidence outside this Git checkout. Scanner imports and observations remain candidates with `security_verdict: null` until a separate evidence review supports a finding.

The setup below is for **Android**. A successful connection does not mean that the entire app, backend, BOT checklist, or MASVS is assessed. A [hosted Intel Mac emulator run](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083869974) passed the synthetic setup preflight, client suite, and a direct MCP Activity action; the [Apple Silicon run](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083875880) passed its build and offline checks. The preflight used `--check-only`, so actual Codex registration and the user's Mac remain untested. On a Windows DVBA lab, a separate `codex exec` session completed read-only `capabilities`, `scope_validate`, `artifact_inventory`, and `audit_inventory` MCP calls. That agent declined active `component_action` and `msrf_scan` calls before invoking the tools. Use the documented CLI path for registered lab execution and do not count declined MCP actions as completed tests.

## First run: synthetic vulnerable lab

Follow [Mac prerequisites](MACOS.md): install Python 3.11+, JDK 17, Android SDK Platform 36, Build-Tools 36.0.0, and Platform-Tools. Install Node/npm and the [Codex CLI](https://developers.openai.com/cookbook/examples/codex/using_goals_in_codex) if needed, sign in once, and create and unlock a dedicated Android emulator. Then run from Terminal:

```bash
npm install -g @openai/codex@latest
codex --version
codex login
git clone https://github.com/toenteenteen/mobile-security-harness.git
cd mobile-security-harness
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH"
bash integrations/codex/setup-macos.sh --offline-smoke
adb devices -l
bash integrations/codex/setup-macos.sh \
  --synthetic-lab --device-serial emulator-5554 --install-synthetic
codex mcp get mobile_harness
codex mcp list
```

Replace `emulator-5554` with the exact unlocked emulator serial from `adb devices -l`. The offline smoke needs no APK, SDK, emulator, or Codex account and should report `mcp_protocol: PASS`, `tool_count: 19`, `scope_bound: false`. The second command builds and signs the source-controlled test APK, writes a scope under `~/Library/Application Support/mobile-security-harness/codex-lab/`, installs **only** that APK on the named emulator, verifies the installed bytes, then registers one scoped local MCP server. It does not uninstall another package. If a different signer owns the synthetic package on that emulator, installation fails for review.

The registered launcher checks the scope file and APK SHA-256 at each MCP startup. The MCP server also freezes the parsed scope for its session and rejects later scope-file changes. It passes `ANDROID_SDK_ROOT`, `JAVA_HOME`, `HARNESS_DEVICE_SERIAL`, `HARNESS_EVIDENCE_ROOT`, and `PYTHONPATH` into the Codex MCP process explicitly; Codex does not need to inherit those values from a future Terminal session. Keep the scope file unchanged during an open MCP session. If the scope or APK changes, review it, remove the old registration with `codex mcp remove mobile_harness`, and rerun setup with a new scope. `--synthetic-artifact-dir` can place the lab APK and test signing key outside the checkout; the directory must be outside Git. Never put tokens, passwords, or a MobSF API key in the registration command or scope JSON.

Open Codex in this checkout and paste:

> Use the `mobile_harness` MCP server. Call `capabilities`, `scope_validate`, `artifact_inventory`, and `audit_inventory` with `{}`. Report the selected package, signed APK hash, installed-device identity state, and review candidates. Distinguish declarations and scanner candidates from verified security findings. Do not perform an app action or backend request in this connection check.

To run the synthetic security cases after that connection check, use the harness CLI in the same checkout:

```bash
LAB_SCOPE="$HOME/Library/Application Support/mobile-security-harness/codex-lab/scope.json"
./.venv/bin/python -B integrations/codex/dynamic-smoke.py --scope "$LAB_SCOPE"
./.venv/bin/python -B -m harness run --config "$LAB_SCOPE" --suite client_side
./.venv/bin/python -B -m harness dashboard --config "$LAB_SCOPE" --port 8765
```

The direct MCP smoke launches one declared lab Activity and checks the installed APK before and after. It reports an action observation with `security_verdict: null`. This exercises MCP action transport directly; it does not say whether a model client will choose to call an active tool. Open <http://127.0.0.1:8765/> on the Mac. Stop the dashboard with Ctrl+C. The lab intentionally has an insecure case and a blocked case, so `harness run` can exit 2 with a **NOT READY** report gate even when the tool executes correctly. Read its run ID, JSON/HTML report, and evidence status. The dashboard serves metadata, not raw restricted logs.

If the named emulator is still available and its installed APK remains byte-verified, you can restart the dashboard with `--allow-actions` to show buttons for declared exported Activities and exact-scope deep links:

```bash
./.venv/bin/python -B -m harness dashboard --config "$LAB_SCOPE" --port 8765 --allow-actions
```

These buttons record a launch observation only; they do not prove an authorization bypass and never set a security verdict. The default dashboard command above remains read only.

## Use a signed app that you are authorized to assess

Prepare one private JSON scope with the exact signed APK path, package ID, selected ADB serial, allowed hosts, registered workflow path, and one evidence root outside Git. See [target onboarding](UAT_ONBOARDING.md) and [scope rules](AGENT_MCP.md). Use the **same scope and evidence root** for client observation, API checks, and the dashboard so those runs appear together. Put test credentials in a private runtime environment or secret manager, never in scope JSON or prompts.

```bash
bash integrations/codex/setup-macos.sh \
  --scope "$HOME/mobile-harness-private/scope.json" --check-only
bash integrations/codex/setup-macos.sh \
  --scope "$HOME/mobile-harness-private/scope.json" --name mobile_harness_target
codex mcp get mobile_harness_target
```

The default preflight requires the selected ADB device to be online and its installed base APK to match the selected signed file byte-for-byte. Add `--static-only` if you want to register for APK inspection before the device is available; runtime actions will still require the device. `--check-only` performs the offline and scoped MCP checks without requiring the Codex CLI or changing its configuration. In synthetic-lab mode, `--install-synthetic` still builds and installs the source-controlled APK on the selected emulator. Existing registrations are never silently replaced. For a target APK, the setup script does not install it; review and install that exact APK on the selected test device first.

Optional startup bindings are passed after `--`. For example, after installing the [pinned upstream engines](UPSTREAM_BASE.md):

```bash
bash integrations/codex/setup-macos.sh \
  --scope "$HOME/mobile-harness-private/scope.json" \
  --name mobile_harness_msrf \
  -- --msrf-executable "$HOME/Library/Application Support/mobile-security-harness/upstream/msrf-venv/bin/msrf"
```

This enables the bounded `msrf_scan` tool for the selected signed APK only. It imports scanner candidates; it does not issue a vulnerability verdict. `mobix_import` similarly needs startup-bound `--mobix-root`, `--mobix-flow`, and `--mobix-input-root` values. MobSF upload stays disabled unless an operator supplies its private service URL, API-key **variable name**, and explicit upload opt-in at MCP startup. Do not write the key value into Codex config. See [upstream bases](UPSTREAM_BASE.md), [tool adapters](TOOLS.md), and [backend API plan](API_CHECKS.md) for those separate lanes.

If Codex declines an active MCP action, record that action as **NOT RUN**. The harness CLI and dashboard remain the supported execution and review path for registered, approved lab workflows. An active tool refusal is different from a scanner result, a security PASS, or an APK identity failure.

Codex's [MCP configuration guide](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) documents local stdio registration and environment forwarding. The setup script uses `codex mcp add --env ... -- /bin/bash ...`, then verifies the named registration with `codex mcp get` and `codex mcp list`. The server is scope-bound at startup and cannot select another APK, package, host, or device through an MCP tool argument.
