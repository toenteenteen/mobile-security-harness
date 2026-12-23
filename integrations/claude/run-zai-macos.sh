#!/usr/bin/env bash
# Launch Claude Code against Z.ai's Anthropic-compatible Coding Plan endpoint.
# The model credential stays in this process environment; it is never written
# to the checkout or to Claude's MCP server configuration.
set +x
set -euo pipefail

# Keep an optionally exported key in a Bash-only variable while preflight
# subprocesses inspect paths and settings. The parent shell is unaffected.
unset zai_secret
zai_secret="${ZAI_API_KEY:-}"
unset ZAI_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
unset CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CODE_OAUTH_REFRESH_TOKEN
unset CLAUDE_CODE_OAUTH_SCOPES

usage() {
  cat <<'EOF'
Usage: bash integrations/claude/run-zai-macos.sh [--check-only]

Launch Claude Code in this checkout with Z.ai's Anthropic Messages endpoint.
Set ZAI_API_KEY in the current shell, or enter it at the masked terminal prompt.
--check-only validates local configuration without a key or network request.

Optional model overrides: ZAI_HAIKU_MODEL, ZAI_SONNET_MODEL, ZAI_OPUS_MODEL.
EOF
}

fail() {
  printf 'Z.ai Claude launcher: %s\n' "$*" >&2
  exit 2
}

check_only=false
case "${1:-}" in
  "") ;;
  --check-only) check_only=true ;;
  --help|-h) usage; exit 0 ;;
  *) usage >&2; fail "unsupported option" ;;
esac
[[ "$#" -le 1 ]] || fail "expected at most one option"

repo_dir="$(cd "${BASH_SOURCE[0]%/*}/../.." && pwd -P)"
cd "$repo_dir"
[[ -f "$repo_dir/docs/CLAUDE.md" && -d "$repo_dir/harness" ]] ||
  fail "the harness checkout is incomplete"

base_url="https://api.z.ai/api/anthropic"
haiku_model="${ZAI_HAIKU_MODEL:-glm-5.3-flash[1m]}"
sonnet_model="${ZAI_SONNET_MODEL:-glm-5.4[1m]}"
opus_model="${ZAI_OPUS_MODEL:-glm-5.4[1m]}"
plain_model_pattern='^[A-Za-z0-9][A-Za-z0-9._-]*$'
context_model_pattern='^[A-Za-z0-9][A-Za-z0-9._-]*\[[A-Za-z0-9]+\]$'
for model in "$haiku_model" "$sonnet_model" "$opus_model"; do
  [[ "$model" =~ $plain_model_pattern || "$model" =~ $context_model_pattern ]] ||
    fail "model overrides must be plain model identifiers"
done

python_exec="${HARNESS_PYTHON:-}"
if [[ -z "$python_exec" ]]; then
  for candidate in python3 python3.13 python3.12 python3.11; do
    if command -v "$candidate" >/dev/null 2>&1; then
      python_exec="$candidate"
      break
    fi
  done
fi
[[ -n "$python_exec" ]] && command -v "$python_exec" >/dev/null 2>&1 ||
  fail "Python is required to inspect Claude settings safely"

# Claude settings env values can override shell exports. Reject only routing,
# auth, and model keys here; report names and file paths, never their values.
"$python_exec" - "$repo_dir" <<'PY' || fail "Claude settings preflight failed; resolve the named settings keys"
import json
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
paths = [
    Path(os.environ["HOME"]) / ".claude" / "settings.json",
    Path(os.environ["HOME"]) / ".claude" / "settings.local.json",
    root / ".claude" / "settings.json",
    root / ".claude" / "settings.local.json",
]
if os.environ.get("CLAUDE_CONFIG_DIR"):
    paths.append(Path(os.environ["CLAUDE_CONFIG_DIR"]) / "settings.json")
    paths.append(Path(os.environ["CLAUDE_CONFIG_DIR"]) / "settings.local.json")
names = {
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_MCP_ALLOWLIST_ENV",
    "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_OAUTH_SCOPES",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_MANTLE",
    "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_AWS_BASE_URL",
}
for path in dict.fromkeys(paths):
    if not path.is_file():
        continue
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("expected a JSON object")
        env = payload.get("env", {})
        if not isinstance(env, dict):
            raise ValueError("env must be a JSON object")
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"Claude settings could not be parsed: {path} ({type(exc).__name__})",
              file=sys.stderr)
        raise SystemExit(2)
    conflicts = sorted(names.intersection(env))
    if payload.get("model"):
        conflicts.append("model")
    if conflicts:
        print(f"Claude settings override launcher values: {path}: "
              + ", ".join(conflicts), file=sys.stderr)
        raise SystemExit(2)
PY

if command -v claude >/dev/null 2>&1; then
  claude_cli="FOUND"
else
  claude_cli="MISSING"
fi
if [[ "$check_only" == true ]]; then
  printf 'zai_launcher=CHECK_OK base_url=%s\n' "$base_url"
  printf 'haiku=%s sonnet=%s opus=%s\n' "$haiku_model" "$sonnet_model" "$opus_model"
  printf 'claude_cli=%s key=NOT_CHECKED network=NOT_USED\n' "$claude_cli"
  exit 0
fi
[[ "$claude_cli" == "FOUND" ]] ||
  fail "Claude Code CLI is missing; install it before launching"

if [[ -z "$zai_secret" ]]; then
  [[ -r /dev/tty && -w /dev/tty ]] ||
    fail "set ZAI_API_KEY or run interactively to enter the key"
  printf 'Z.ai Coding Plan API key: ' > /dev/tty
  IFS= read -r -s zai_secret < /dev/tty ||
    fail "could not read the key from the terminal"
  printf '\n' > /dev/tty
fi
[[ -n "$zai_secret" ]] || fail "the Z.ai API key is empty"
if [[ "$zai_secret" =~ [[:space:]] ]]; then
  fail "the Z.ai API key contains whitespace"
fi

# Prevent a prior Anthropic login or another provider route from taking over
# this single local Claude session. The key never enters MCP's configured env.
unset ZAI_API_KEY ANTHROPIC_API_KEY ANTHROPIC_MODEL CLAUDE_CODE_OAUTH_TOKEN
unset CLAUDE_CODE_OAUTH_REFRESH_TOKEN CLAUDE_CODE_OAUTH_SCOPES
unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX
unset CLAUDE_CODE_USE_FOUNDRY CLAUDE_CODE_USE_MANTLE
unset ANTHROPIC_BEDROCK_BASE_URL ANTHROPIC_VERTEX_BASE_URL
unset ANTHROPIC_FOUNDRY_BASE_URL ANTHROPIC_AWS_BASE_URL
export ANTHROPIC_BASE_URL="$base_url"
claude_bin="$(command -v claude)"
export ANTHROPIC_AUTH_TOKEN="$zai_secret"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="$haiku_model"
export ANTHROPIC_DEFAULT_SONNET_MODEL="$sonnet_model"
export ANTHROPIC_DEFAULT_OPUS_MODEL="$opus_model"
export CLAUDE_CODE_MCP_ALLOWLIST_ENV="1"
unset zai_secret

# Select the mapped main model explicitly; a saved account default must not
# silently route the first turn to a different model family.
exec "$claude_bin" --model opus
