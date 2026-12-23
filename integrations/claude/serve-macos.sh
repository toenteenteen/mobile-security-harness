#!/usr/bin/env bash
# Launch the pinned harness MCP server without inheriting the model provider key.
# Stdout belongs to MCP JSON-RPC; diagnostics go to stderr.
set -eo pipefail

repo_dir="$(cd "${BASH_SOURCE[0]%/*}/../.." && pwd -P)"
launcher="$repo_dir/integrations/codex/serve-macos.sh"
if [[ ! -f "$launcher" ]]; then
  printf 'Missing pinned harness MCP launcher.\n' >&2
  exit 2
fi
if [[ -z "${HOME:-}" ]]; then
  printf 'HOME is required for the local Android and Python tools.\n' >&2
  exit 2
fi

base_args=()
extra_path=""
if [[ "$#" -ge 7 ]]; then
  base_args=("${@:1:7}")
  shift 7
  if [[ "${1:-}" == "--claude-api-plan-path" ]]; then
    if [[ "$#" -lt 4 || "${3:-}" != "--claude-api-plan-sha256" ]]; then
      printf 'Invalid pinned API plan binding.\n' >&2
      exit 2
    fi
    plan_path="$2"
    expected_plan_sha="$4"
    shift 4
    if [[ "$plan_path" != /* || ! -f "$plan_path" ||
          ! "$expected_plan_sha" =~ ^[a-f0-9]{64}$ ]]; then
      printf 'Invalid pinned API plan path or digest.\n' >&2
      exit 2
    fi
    observed_plan_sha="$(/usr/bin/env -i "HOME=$HOME" "PATH=/usr/bin:/bin" \
      "$repo_dir/.venv/bin/python" -B -c \
      'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' \
      "$plan_path")" || exit 2
    if [[ "$observed_plan_sha" != "$expected_plan_sha" ]]; then
      printf 'API plan changed after MCP registration; review and rerun local setup.\n' >&2
      exit 2
    fi
  fi
  if [[ "${1:-}" == "--claude-jadx-path" ]]; then
    if [[ "$#" -lt 4 || "${3:-}" != "--claude-jadx-sha256" ]]; then
      printf 'Invalid pinned jadx binding.\n' >&2
      exit 2
    fi
    jadx_path="$2"
    expected_jadx_sha="$4"
    shift 4
    if [[ "$jadx_path" != /* || "$jadx_path" != */jadx ||
          ! -f "$jadx_path" || ! -x "$jadx_path" ||
          ! "$expected_jadx_sha" =~ ^[a-f0-9]{64}$ ]]; then
      printf 'Invalid pinned jadx path or digest.\n' >&2
      exit 2
    fi
    observed_jadx_sha="$(/usr/bin/env -i "HOME=$HOME" "PATH=/usr/bin:/bin" \
      "$repo_dir/.venv/bin/python" -B -c \
      'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' \
      "$jadx_path")" || exit 2
    if [[ "$observed_jadx_sha" != "$expected_jadx_sha" ]]; then
      printf 'jadx changed after MCP registration; review and rerun local setup.\n' >&2
      exit 2
    fi
    extra_path="${jadx_path%/*}:"
  fi
  set -- "${base_args[@]}" "$@"
fi

# Claude Code may hold ANTHROPIC_AUTH_TOKEN, ANTHROPIC_API_KEY, ZAI_API_KEY,
# or other provider secrets in its environment. The MCP process needs only
# these host basics; the pinned launcher sets SDK, JDK, device and scope vars.
exec /usr/bin/env -i \
  "HOME=$HOME" "USER=${USER:-}" "LOGNAME=${LOGNAME:-}" \
  "LANG=${LANG:-en_US.UTF-8}" "LC_ALL=${LC_ALL:-}" \
  "TMPDIR=${TMPDIR:-/tmp}" \
  "PATH=${extra_path}$repo_dir/.venv/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  /bin/bash "$launcher" "$@"
