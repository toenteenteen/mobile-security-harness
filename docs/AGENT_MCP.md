# Agent and MCP integration

The planner uses a bounded `observe → propose typed tool call → validate → execute → inspect result` loop. It does not issue PASS or FAIL itself. Only registered test evaluators can produce narrow security verdicts from evidence. The deterministic replay provider runs without model credentials and stores a checkpoint after each step. A registered offline lab run produces clearly labeled `FIXTURE` outcomes.

## Try deterministic mode

From the project root on Windows:

```powershell
python -B -m harness explore --replay-plan configs/agent-replay.example.json --budget-steps 10
```

The supplied example queries the pinned catalog and finishes. For a fixture evaluator action, a replay proposal can contain:

```json
[
  {"tool":"run_registered_tests","arguments":{"mode":"offline_fixture"},"rationale":"Run the synthetic controls"},
  {"tool":"finish","arguments":{}}
]
```

`run_agent` enforces step, elapsed time, reported token, and reported cost budgets, plus cancellation and repeated action detection. Checkpoints contain selected typed arguments, short rationale, tool output, usage, and status. They are local data files, not tamper-proof audit logs. The provider's private reasoning is neither requested nor stored. If a provider does not report tokens or cost, those quantities remain unmeasured; the step and time limits still apply.

For live UI observation, bind a reviewed scope with `--config` and use `--observe-live` only after the selected package is installed and foreground. The UI tools verify the selected APK and installed package, acquire a device lease, confirm foreground package, and restrict nodes and postconditions to the target package. A changed UI state, ambiguous foreground, unrelated overlay, missing postcondition, or unresolved identity blocks the action. The planner's live UI tools still use ADB UIAutomator hierarchy. The separate `appium_observe` MCP action runs one registered synthetic lab workflow; OCR/vision, iOS, and generic target activity discovery remain unsupported.

## Standalone HTTP planner contract

`HTTPJSONProvider` is optional and text only. It posts a bounded JSON object with `instruction`, `observation`, `history`, and `allowed_tools` to an explicitly supplied HTTPS endpoint. The endpoint should return one JSON object such as:

```json
{"tool":"catalog_query","arguments":{"query":"MASVS-STORAGE-1"},"rationale":"inspect obligation","usage":{"tokens":128,"cost":0.001}}
```

No endpoint or model is hardcoded. The bearer token is read from an operator-named environment variable. External transfer requires `--allow-external-transfer`; target UI data, including data retained in history, also requires `--allow-target-ui-transfer`. UI redaction is best effort and cannot prove that every secret is removed. Invalid JSON, unregistered tools, extra arguments, or exhausted budgets cannot dispatch an action.

## Local MCP server

Run directly to test the protocol:

```powershell
python -B -m harness mcp serve
python -B -m harness mcp serve --config configs/lab.example.json
```

The server exposes 19 typed tools: `capabilities`, `scope_validate`, `catalog_query`, `artifact_inventory`, `audit_inventory`, `component_action`, `ui_observe`, `ui_action`, `workflow_replay`, `run_registered_tests`, `evidence_summary`, `compare_runs`, `tool_observations`, `mobsf_scan`, `msrf_scan`, `mobix_import`, `frida_observe`, `appium_observe`, and `api_run`. Scope is bound at server startup. Tool arguments cannot choose a new config, package, device, host file, or shell command. `audit_inventory` reads compiled manifest and Network Security Config declarations and verifies the selected installed APK when the device is available. `component_action` accepts only a declared exported activity or a concrete deep link matching a declared filter and approved host; the installed APK must match the scoped signed artifact byte for byte. Neither action produces a security verdict. The registered live suite is limited to the synthetic lab app and never installs automatically through MCP. Evidence and external-tool summaries return metadata, not raw restricted evidence. `mobsf_scan` requires a private origin, API-key variable name, and `--allow-mobsf-upload` at server startup; its call accepts no URL or file argument. Appium and Frida actions are synthetic-lab observations with null security verdicts. `api_run` requires `--api-plan` at server startup, accepts no URL or token argument, runs once per MCP session, and returns only assertion metadata; restricted exchanges stay local.

The stdio adapter implements the [MCP 2025-11-25 initialize and tools protocol](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) over [newline-delimited UTF-8 JSON-RPC](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). It returns a method-not-found response to a modern `server/discover` probe so a client that supports the legacy handshake can fall back. Independent validation used the installed official Python MCP SDK 1.28.0 as a client for the original 10-tool registry; the current 19-tool registry passes local protocol tests. The isolated Claude Code connection test predates the latest tools. The current Codex CLI reports `codex-cli 0.169.0`; its `codex mcp add --help` accepts `codex mcp add <NAME> -- <COMMAND>...`.

To register a local server with Codex after the project environment is prepared, run a command like:

```powershell
codex mcp add mobile_harness -- F:\Agents\mobile-security-harness\.venv\Scripts\python.exe -B -m harness mcp serve --config F:\Agents\mobile-security-harness\configs\lab.example.json
codex mcp list
```

This registration changes the user's Codex configuration, so it is an operator setup step. An equivalent project-scoped `.codex/config.toml` entry uses `[mcp_servers.mobile_harness]` with `command`, `args`, and `cwd` per the [Codex MCP configuration reference](https://learn.chatgpt.com/docs/extend/mcp?surface=cli). The example scope must first be completed with an authorized APK, device serial, and authorization record. Codex account access does not provide a standalone model API credential.

For Claude Code and Claude Desktop on macOS, see the [Claude MCP guide](CLAUDE.md). It includes the scope-bound stdio registration and optional startup-gated MobSF upload.

## Pinned upstream actions

The `msrf_scan` action is enabled only when the MCP server starts with
`--msrf-executable` pointing to the reviewed MSRF installation. It scans the
server-bound signed APK and returns bounded candidate metadata. The
`mobix_import` action needs startup-bound `--mobix-root`, `--mobix-flow`,
and `--mobix-input-root`; `--mobix-python` selects the isolated Python
interpreter. It first filters a saved private mitmproxy flow to the scope's
exact allowed hosts, then invokes Mobix's pinned offline analyzer. The
upstream projects' broad MCP servers are not passed through. Both actions
carry a null security verdict and cannot change the assessment gate or BOT
checklist on their own. The [upstream base guide](UPSTREAM_BASE.md) records
the pinned commits, Mac setup, and verified limitations.

## Validation level

`ReplayProvider`, typed dispatch, schema rejection, prompt injection rejection, fixture evaluator calling, checkpointing, and the stdio MCP handshake are fixture or local contract validated. The agent CLI also completed a real emulator workflow using `python -B -m harness explore --config configs/lab.example.json --replay-plan configs/agent-live-lab.example.json --budget-steps 4`: checkpoint `40c90998-7651-4442-a0b1-c05c1b450b97` records `LIVE_DEVICE`, `EMULATOR`, installed identity verified, one successful UI tap, and a completed workflow postcondition. This is synthetic lab app UI evidence, with no security verdict from the agent. No physical device, target app, external model, or Codex-hosted tool action has been validated by this module in the current environment.
