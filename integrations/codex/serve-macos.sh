#!/usr/bin/env bash
# Start the scope-bound MCP server from any local client working directory.
# Keep stdout reserved for MCP JSON-RPC messages.
set -eo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
python_bin="$repo_dir/.venv/bin/python"

if [[ ! -x "$python_bin" ]]; then
  printf 'Missing harness Python environment: %s\n' "$python_bin" >&2
  exit 2
fi

export PYTHONPATH="$repo_dir"

if [[ "${1:-}" == "--offline" ]]; then
  if [[ "$#" -ne 1 ]]; then
    printf 'Offline MCP mode accepts no other arguments.\n' >&2
    exit 2
  fi
  exec "$python_bin" -B -m harness mcp serve
fi

if [[ "$#" -lt 7 ]]; then
  printf 'Usage: serve-macos.sh SCOPE_JSON SDK_ROOT JDK_HOME DEVICE_SERIAL EVIDENCE_ROOT SCOPE_SHA256 APK_SHA256 [MCP_SERVER_OPTIONS...]\n' >&2
  exit 2
fi

scope_file="$1"
sdk_root="$2"
java_home="$3"
device_serial="$4"
evidence_root="$5"
expected_scope_sha="$6"
expected_apk_sha="$7"
shift 7

for selected_path in "$scope_file" "$sdk_root" "$java_home" "$evidence_root"; do
  if [[ "$selected_path" != /* ]]; then
    printf 'Scope, SDK, and evidence paths must be absolute.\n' >&2
    exit 2
  fi
done

export ANDROID_SDK_ROOT="$sdk_root"
export ANDROID_HOME="$sdk_root"
export JAVA_HOME="$java_home"
export HARNESS_DEVICE_SERIAL="$device_serial"
export HARNESS_EVIDENCE_ROOT="$evidence_root"
export PATH="$java_home/bin:$sdk_root/platform-tools:$sdk_root/build-tools/36.0.0:$PATH"

if [[ ! "$expected_scope_sha" =~ ^[a-f0-9]{64}$ || ! "$expected_apk_sha" =~ ^[a-f0-9]{64}$ ]]; then
  printf 'Invalid pinned scope or APK SHA-256.\n' >&2
  exit 2
fi

observed_scope_sha="$("$python_bin" -B -c 'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' "$scope_file")"
if [[ "$observed_scope_sha" != "$expected_scope_sha" ]]; then
  printf 'Scope file changed after registration; review it and rerun local MCP setup.\n' >&2
  exit 2
fi

if ! scope_report="$("$python_bin" -B -m harness scope validate --config "$scope_file")"; then
  printf 'The selected scope or signed APK failed validation.\n' >&2
  exit 2
fi
observed_apk_sha="$(printf '%s' "$scope_report" | "$python_bin" -c 'import json,sys; print(json.load(sys.stdin)["observed_artifact"]["sha256"])')"
if [[ "$observed_apk_sha" != "$expected_apk_sha" ]]; then
  printf 'Selected APK changed after registration; review it and rerun local MCP setup.\n' >&2
  exit 2
fi

exec "$python_bin" -B -m harness mcp serve --config "$scope_file" "$@"
