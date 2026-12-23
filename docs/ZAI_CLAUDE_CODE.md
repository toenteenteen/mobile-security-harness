# Use Z.ai with Claude Code and the local harness on macOS

Claude Code makes model requests to Z.ai's Anthropic-compatible endpoint. The
mobile harness remains a separate local MCP stdio server bound to one signed
APK, scope file, and selected Android device. This guide is for **Claude Code
CLI** on a Mac; it does not configure Claude Desktop's model provider.

The route and model aliases below follow [Z.ai's Claude Code guide](https://docs.z.ai/devpack/tool/claude)
and [model-switching guide](https://docs.z.ai/devpack/latest-model). Use a
**Coding Plan key** if you intend to consume a Coding Plan quota. Z.ai
[separates Coding Plan and Standard keys](https://docs.z.ai/devpack/notice/api-key-management);
the key type determines billing. Do not put the key in this repository, a
prompt, an MCP argument, or a Claude settings file.

## 1. Prepare the synthetic lab without a provider key

Follow [Mac prerequisites](MACOS.md) for Python 3.11+, JDK 17, Android SDK
Platform 36 and Build-Tools 36.0.0, Platform-Tools, and a dedicated unlocked
Android emulator. Install Claude Code from its [official setup guide](https://code.claude.com/docs/en/quickstart).
In a Terminal checkout:

```bash
git clone https://github.com/toenteenteen/mobile-security-harness.git
cd mobile-security-harness
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH"
bash integrations/claude/setup-macos.sh --offline-smoke
adb devices -l
bash integrations/claude/setup-macos.sh \
  --synthetic-lab --device-serial emulator-5554 --install-synthetic
claude mcp get mobile-harness
claude mcp list
```

Replace `emulator-5554` with the **exact** serial of the dedicated unlocked
emulator. The setup builds and installs only the source-controlled lab APK,
writes its scope and signing artifacts outside Git, verifies the installed APK
bytes, then registers the harness in Claude Code's private **local** MCP scope.
It refuses to overwrite an existing `mobile-harness` registration. To check
the full lab preflight without changing Claude's configuration, append
`--check-only` to the setup command. `--install-synthetic` still installs the
lab APK when combined with `--check-only`.

If you already prepared the same signed lab scope for Codex on this Mac, use
that exact scope instead of rebuilding or reinstalling the package:

```bash
bash integrations/claude/setup-macos.sh \
  --scope "$HOME/Library/Application Support/mobile-security-harness/codex-lab/scope.json"
```

The MCP registration launches a wrapper that checks the scope file and APK
SHA-256 at every start. It gives the harness only the nonsecret SDK, JDK,
device, and evidence paths it needs. A changed scope or APK stops the server
until you review and register again. The server cannot select another package,
device, or host through an MCP argument.

### Add optional scoped tools

The setup accepts `--msrf-executable PATH` for the pinned MSRF installation,
`--mobix-root PATH --mobix-flow PATH --mobix-input-root PATH` (plus optional
`--mobix-python PATH`) for a private saved flow, and `--appium-url` for a
loopback Appium service. Install and check those engines as described in the
[upstream guide](UPSTREAM_BASE.md) and [tool guide](TOOLS.md) first. MSRF also
requires a working `jadx` on `PATH` during setup; its resolved executable and
SHA-256 are bound to the MCP registration. The harness still validates the
selected APK and exact allowed hosts when a tool runs. These tools return
scanner or UI observations, not automatic security findings.

You can bind `--api-plan PATH` for a reviewed private API plan without
credential environment references. Setup checks the selected APK and allowed
origin, then pins the plan SHA-256 at MCP startup. Authenticated API checks
that need environment secrets belong in the local [CLI lane](API_CHECKS.md),
because this Claude MCP process has a clean environment. MobSF upload also
needs a separate, explicit credential setup and is not enabled by this Z.ai
path. Frida has no startup binding; its live channel still needs a separately
prepared lab device.

Pass optional flags when first registering the MCP server. To change an
existing registration, inspect it with `claude mcp get mobile-harness`, remove
that local entry with `claude mcp remove mobile-harness --scope local`, then
rerun `setup-macos.sh --scope /private/scope.json` with the reviewed flags.
The setup refuses to overwrite a registration silently.

## 2. Launch Claude Code with Z.ai

Run the launcher from this checkout. `--check-only` checks local routing and
settings without a key or network request. The actual launch reads
`ZAI_API_KEY` from an existing secret-manager environment, or asks for a
Coding Plan key at a masked Terminal prompt. It does not save the key.

```bash
bash integrations/claude/run-zai-macos.sh --check-only
bash integrations/claude/run-zai-macos.sh
```

The launcher sends model requests to `https://api.z.ai/api/anthropic` with
`ANTHROPIC_AUTH_TOKEN`. Its default Claude aliases are Sonnet/Opus
`glm-5.4[1m]` and Haiku `glm-5.3-flash[1m]`; override locally with
`ZAI_SONNET_MODEL`, `ZAI_OPUS_MODEL`, or `ZAI_HAIKU_MODEL` if your plan and
Claude Code version support another model. The session starts on the `opus`
alias so the first turn uses the configured GLM-5.4 model. Z.ai's [model guide](https://docs.z.ai/devpack/latest-model)
explains the `[1m]` suffix. The launcher rejects conflicting provider values
in user/project Claude settings rather than silently allowing those settings
to override its shell variables. Managed settings may still apply, so inspect
Claude's actual routing in the next step.

The launcher sets `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1`, which [limits the
environment inherited by stdio MCP servers](https://code.claude.com/docs/en/env-vars).
The harness launcher also starts its MCP process from an explicit environment
allowlist. The Z.ai key is never stored in MCP registration. Other MCP servers
that depend on inherited shell credentials may need their own explicit setup.

## 3. Verify the two connections separately

Inside the Z.ai-backed Claude Code session:

1. Run `/status`. Confirm the Anthropic base URL is
   `https://api.z.ai/api/anthropic`, the active credential source is
   `ANTHROPIC_AUTH_TOKEN`, and the model is a GLM model. Send one harmless
   prompt to verify a model response. Claude Code's [gateway guide](https://code.claude.com/docs/en/llm-gateway-connect)
   describes these status fields.
2. Run `/mcp`. Confirm `mobile-harness` is connected and offers the expected
   19 scoped tools. A registration entry alone does not prove connection.
3. Ask Claude Code:

   > Use the `mobile-harness` MCP server. Call `capabilities`,
   > `scope_validate`, `artifact_inventory`, and `audit_inventory` with `{}`.
   > Report the selected package, signed APK hash, device identity state, and
   > review candidates. Do not launch an app action, make a backend request,
   > or read private evidence in this connection check.

For the synthetic dynamic cases, use the registered harness CLI and
[Codex/Mac lab procedure](CODEX.md) in a separate Terminal. The lab includes an
intentional FAIL and an INCONCLUSIVE case, so its full report gate is
`NOT READY` even when execution is correct. The local dashboard shows run
status, Device inventory, and evidence metadata; MCP itself has no screen.

## Data boundary and validation level

Claude Code sends your prompts and any file excerpts or MCP result text that
it uses to Z.ai. The harness MCP does not automatically upload raw APKs,
screenshots, credentials, or restricted evidence, but Claude Code has its own
file and shell tools. Its shell commands can read the provider token from the
Claude Code process environment. Do not paste `env`, debug output, or secrets
into a prompt or report. Keep assessment data private, use a dedicated lab
session, and avoid asking the model to read restricted evidence. Claude Code
also stores local session history; see its [workings guide](https://code.claude.com/docs/en/how-claude-code-works).

Hosted Mac CI validates the harness's synthetic build, scope, dashboard, and
dynamic path. The Z.ai launcher and Claude registration can be checked
offline, but a real Z.ai model response and Claude Code MCP call on **your Mac**
require your locally entered key and device. A connected model or MCP server
does not establish a target-app finding or BOT checklist completion.
