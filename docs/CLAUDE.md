# Connect Claude to the local harness

For Z.ai as the model provider, follow the [Mac Z.ai + Claude Code guide](ZAI_CLAUDE_CODE.md)
to prepare the lab before entering a key. The broader
[installation prompt](CLAUDE_INSTALL_PROMPT.md) covers optional external tools.
This page remains the detailed MCP configuration reference.

The harness runs a local MCP server over stdio. Claude Code and Claude Desktop
can start that process on the same Mac. The server is bound to one assessment
configuration path at startup; Claude cannot pass a different config, package,
device, host file, shell command, or URL in an MCP tool call. It does not make
an Android or MASVS security verdict merely because a tool connects.

Follow the [macOS setup](MACOS.md) first: clone the repository, create the
`.venv`, build the signed synthetic APKs, create and unlock a dedicated Android
emulator, and record its serial with `adb devices -l`. The examples below assume
the repository is at `/Users/YOU/mobile-security-harness`. Replace `YOU`, the
emulator serial, and any different checkout path with your actual values.

## Recommended Claude Code registration on macOS

Run the scoped setup from this checkout after installing the Mac prerequisites
and selecting one dedicated, unlocked Android emulator. The command prepares
a signed synthetic APK, keeps scope/evidence/signing artifacts outside Git,
checks the installed bytes, and registers a **local** MCP server. It pins the
scope and APK SHA-256 at every MCP startup. No model provider key is needed
for this step.

```bash
bash integrations/claude/setup-macos.sh --offline-smoke
adb devices -l
bash integrations/claude/setup-macos.sh \
  --synthetic-lab --device-serial emulator-5554 --install-synthetic
claude mcp get mobile-harness
claude mcp list
```

Replace the serial with the exact selected emulator from `adb devices -l`.
Use `--scope /absolute/private/scope.json` instead of `--synthetic-lab` to
register an existing approved signed APK scope. `--check-only` validates
without changing Claude configuration. In synthetic mode,
`--install-synthetic` still installs the lab APK. See [Z.ai setup](ZAI_CLAUDE_CODE.md)
for provider routing and credential handling.

## Manual Claude Code registration on macOS

The following direct command is an advanced reference for an already prepared
scope. It uses the sample config and does not pin the scope/APK bytes at each
MCP startup. Use the recommended setup above for the default lab path. The
local MCP scope keeps registration in your own Claude configuration for this
project rather than committing a machine-specific `.mcp.json` file.

```bash
cd /Users/YOU/mobile-security-harness
HARNESS_DIR="$PWD"
claude mcp add --scope local \
  --env "PYTHONPATH=$HARNESS_DIR" \
  --env "ANDROID_SDK_ROOT=$HOME/Library/Android/sdk" \
  --env "HARNESS_DEVICE_SERIAL=emulator-5554" \
  --env "HARNESS_EVIDENCE_ROOT=$HOME/Library/Application Support/mobile-security-harness/evidence" \
  --transport stdio mobile-harness -- \
  "$HARNESS_DIR/.venv/bin/python" -B -m harness mcp serve \
  --config "$HARNESS_DIR/configs/lab.example.json"
claude mcp get mobile-harness
claude mcp list
```

Use the serial printed by `adb devices -l`, not necessarily `emulator-5554`.
In Claude Code, open `/mcp` to inspect the connection and ask it to call
`capabilities` and `scope_validate`. The latter needs the signed lab APK built
at the configured path. [Claude Code's MCP guide](https://code.claude.com/docs/en/mcp)
documents the `--transport stdio`, `--scope local`, `--env`, and `--` syntax,
server status commands, and local-scope storage.

By default, the MobSF MCP action is disabled because it uploads APK bytes.
To enable it for an authorized lab APK, first start Claude Code from a Terminal
where `MOBSF_API_KEY` is already exported by your secret manager. Keep the key
out of Claude prompts and `--env` flags, which would write the value into
Claude's configuration. This manual option depends on inherited environment
and is not enabled by the Z.ai launcher, which restricts MCP child environment.
Replace the registration with a private local MobSF
origin and an explicit startup opt-in:

```bash
claude mcp remove mobile-harness --scope local
claude mcp add --scope local \
  --env "PYTHONPATH=$HARNESS_DIR" \
  --env "ANDROID_SDK_ROOT=$HOME/Library/Android/sdk" \
  --env "HARNESS_DEVICE_SERIAL=emulator-5554" \
  --env "HARNESS_EVIDENCE_ROOT=$HOME/Library/Application Support/mobile-security-harness/evidence" \
  --transport stdio mobile-harness -- \
  "$HARNESS_DIR/.venv/bin/python" -B -m harness mcp serve \
  --config "$HARNESS_DIR/configs/lab.example.json" \
  --mobsf-url http://127.0.0.1:8000 \
  --mobsf-key-env MOBSF_API_KEY --allow-mobsf-upload
```

Set `HARNESS_DIR` again if this is a new Terminal session. A nonloopback
private HTTP origin also requires `--allow-private-http`; prefer HTTPS when
the service is not on loopback. The MCP `mobsf_scan` tool accepts no URL, path,
or key argument, so a Claude tool call cannot redirect the upload. Its result
is a scanner import with a null security verdict. Claude Code's separate shell
tools can access its own environment, so use a dedicated lab key and keep
MobSF disabled when that exposure is unacceptable. If Appium uses another
loopback port, append `--appium-url http://127.0.0.1:PORT` to the server
command; the default is `http://127.0.0.1:4723`. The recommended pinned
Claude Code setup also accepts `--appium-url` directly.

## Enable the pinned MSRF and Mobix engines

Install the reviewed upstream commits with `bash integrations/upstream/install-macos.sh`
and read the [upstream base guide](UPSTREAM_BASE.md). The recommended pinned
Claude Code setup accepts `--msrf-executable` with the absolute path printed
by that helper. To import an approved saved mitmproxy flow, pass
`--mobix-root`, `--mobix-flow`, `--mobix-input-root`, and optionally
`--mobix-python` to `integrations/claude/setup-macos.sh`. The flow and input
root must be private paths outside Git, and the scope must list exact allowed
hosts. The setup also accepts a credential-free private `--api-plan`; it pins
the plan SHA-256 and rejects environment secret references. Use the local CLI
for authenticated API checks. See the [Z.ai Mac guide](ZAI_CLAUDE_CODE.md)
for the registration flow and credential boundary.

The resulting `msrf_scan` and `mobix_import` tools accept no artifact, flow,
host, or executable argument from Claude. MSRF scans only the selected signed
APK; Mobix processes only an exact-host subset of the startup-bound saved
flow. Both return candidate observations with a null security verdict.
Mobix live capture and MuMu automation are not exposed through this MCP
server. Do not register the upstream MCP servers directly for this scope;
their broader actions bypass the harness checks.

## Claude Desktop on macOS

The [MCP local-server guide](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers)
documents the macOS file `~/Library/Application Support/Claude/claude_desktop_config.json`
and its `mcpServers` format. In Claude Desktop, open **Settings → Developer →
Edit Config** if that menu is available. Add this entry to the existing
`mcpServers` object, preserving any other servers:

```json
{
  "mcpServers": {
    "mobile-harness": {
      "command": "/Users/YOU/mobile-security-harness/.venv/bin/python",
      "args": [
        "-B", "-m", "harness", "mcp", "serve", "--config",
        "/Users/YOU/mobile-security-harness/configs/lab.example.json"
      ],
      "env": {
        "PYTHONPATH": "/Users/YOU/mobile-security-harness",
        "ANDROID_SDK_ROOT": "/Users/YOU/Library/Android/sdk",
        "HARNESS_DEVICE_SERIAL": "emulator-5554",
        "HARNESS_EVIDENCE_ROOT": "/Users/YOU/Library/Application Support/mobile-security-harness/evidence"
      }
    }
  }
}
```

Completely quit and reopen Claude Desktop. Find `mobile-harness` under the
local MCP servers/connectors list and check its tools. If it fails to start,
review `~/Library/Logs/Claude/mcp*.log` and verify the absolute Python and
config paths. Anthropic's [Desktop local-MCP guidance](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)
also explains the newer Extensions settings UI. The manual JSON route does
not require publishing this stdio server as a remote connector.

You may append `"--appium-url", "http://127.0.0.1:PORT"` to the `args` array
if Appium uses another loopback port. The `appium_observe` action remains
limited to the registered synthetic lab package. Keep MobSF upload disabled
in this Desktop example unless you have arranged secure API-key delivery to
the local process and deliberately added the same startup opt-in flags.

## What Claude can do

The scoped MCP registry exposes 19 typed tools: capability and scope checks,
catalog queries, signed APK and ADB inventory, bounded component and lab UI
actions, workflow replay, registered synthetic tests, evidence metadata, run
comparison, `tool_observations`, `mobsf_scan`, `msrf_scan`, `mobix_import`,
`frida_observe`, `appium_observe`, and `api_run`. `audit_inventory` returns observed manifest,
Network Security Config, and device facts;
`component_action` launches only a declared exported activity or an approved
deep link on the verified selected device, without issuing a security verdict.
`tool_observations` reads sanitized metadata only. The
MobSF action needs the explicit startup opt-in above; Frida and Appium actions
remain synthetic-lab-only observations with null security verdicts. `api_run`
requires an operator-authored `--api-plan` at MCP startup and returns status
assertion metadata while keeping raw HTTP exchanges local and restricted. Live
actions require the selected signed APK, installed-app identity, unlocked
emulator, and a recorded scope. The registered live suite does not install an
APK automatically. See [agent and MCP details](AGENT_MCP.md) for the exact
tool contracts.

The same MobSF, MSRF, Mobix, Appium, and Frida integrations are also available through the
`tools` CLI with their own scope and validation rules. A scanner candidate,
UI observation, or hook event has a null security verdict until a registered
assessment confirms it. Keep a private MobSF API key in an environment
variable; do not place it in a prompt, Claude tool arguments, or a committed
config. An APK upload requires an explicit server-side opt-in.

The local browser dashboard is the visual workbench; MCP stdio itself does not
provide a screen. Open the dashboard's Device page for the same scoped inventory
and use `--allow-actions` only for the dedicated test device. Enter target test
account credentials directly in the app on that device, or use a separately
approved local secret-store workflow. Claude receives only sanitized result
metadata; do not place account credentials in `component_action` URLs or tool
arguments.

This local stdio server is available to Claude running on the same computer.
It is not a remote connector for claude.ai or a mobile Claude session.

## Validation level

On the Windows development host, Claude Code 2.1.201 reported this harness as
`Connected` using an isolated temporary Claude configuration and the
scope-bound stdio command. Four MCP protocol tests passed, covering
initialization, the 19-tool listing, a typed call, and subprocess transport.
No Claude Desktop connection, Mac Claude runtime, or upstream action through
Claude has been observed. Private MobSF and MSRF lab scans were exercised
separately.
