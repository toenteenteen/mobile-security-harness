#!/usr/bin/env bash
# Prepare a local Codex MCP registration for one signed, authorized APK scope.
# No APK, evidence, or test credential is copied into the Git checkout.
set -eo pipefail

usage() {
  cat <<'EOF'
Usage:
  bash integrations/codex/setup-macos.sh --offline-smoke
  bash integrations/codex/setup-macos.sh --synthetic-lab --device-serial emulator-5554 --install-synthetic
  bash integrations/codex/setup-macos.sh --scope /private/scope.json [options] [-- MCP_SERVER_OPTIONS...]

Options:
  --synthetic-lab  Build the source-controlled test APK and write a private scope
  --device-serial  Selected emulator serial for --synthetic-lab
  --install-synthetic  Install only that synthetic APK on the named emulator
  --private-root PATH  Private scope/evidence directory for --synthetic-lab
  --synthetic-artifact-dir PATH  Synthetic APK/key output (default: lab/artifacts)
  --sdk-root PATH    Android SDK directory (default: ANDROID_SDK_ROOT or ~/Library/Android/sdk)
  --name NAME        Codex MCP server name (default: mobile_harness)
  --static-only      Register while the selected Android device is unavailable
  --check-only       Validate the setup without Codex CLI or configuration changes
  --offline-smoke    Test MCP protocol without an APK, SDK, device, or Codex account

MCP_SERVER_OPTIONS are explicit startup bindings such as
  --msrf-executable /private/msrf-venv/bin/msrf
  --api-plan /private/api-plan.json
Do not pass token values, passwords, or MobSF API keys in arguments.
EOF
}

fail() {
  printf 'Codex setup: %s\n' "$*" >&2
  exit 2
}

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
scope_file=""
sdk_root="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
server_name="mobile_harness"
synthetic_lab=false
selected_serial=""
install_synthetic=false
private_root="${HARNESS_PRIVATE_ROOT:-$HOME/Library/Application Support/mobile-security-harness/codex-lab}"
synthetic_artifact_dir=""
static_only=false
check_only=false
offline_smoke=false
server_args=()

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --scope|--sdk-root|--name|--device-serial|--private-root|--synthetic-artifact-dir)
      [[ "$#" -ge 2 ]] || fail "$1 needs a value"
      case "$1" in
        --scope) scope_file="$2" ;;
        --sdk-root) sdk_root="$2" ;;
        --name) server_name="$2" ;;
        --device-serial) selected_serial="$2" ;;
        --private-root) private_root="$2" ;;
        --synthetic-artifact-dir) synthetic_artifact_dir="$2" ;;
      esac
      shift 2
      ;;
    --static-only) static_only=true; shift ;;
    --synthetic-lab) synthetic_lab=true; shift ;;
    --install-synthetic) install_synthetic=true; shift ;;
    --check-only) check_only=true; shift ;;
    --offline-smoke) offline_smoke=true; shift ;;
    --) shift; server_args=("$@"); break ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; fail "unknown option: $1" ;;
  esac
done

if [[ "$offline_smoke" == true ]]; then
  [[ -z "$scope_file" && "$synthetic_lab" == false && "$install_synthetic" == false && -z "$selected_serial" && -z "$synthetic_artifact_dir" && "${#server_args[@]}" -eq 0 ]] || fail "--offline-smoke cannot bind a scope, synthetic device, or extra server arguments"
fi

base_python="${HARNESS_PYTHON:-}"
if [[ -z "$base_python" ]]; then
  for candidate in python3.12 python3.13 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
      base_python="$candidate"
      break
    fi
  done
fi
[[ -n "$base_python" ]] && command -v "$base_python" >/dev/null 2>&1 || fail "Python 3.11+ is required; set HARNESS_PYTHON to its executable"
"$base_python" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' || fail "Python 3.11+ is required"

venv_python="$repo_dir/.venv/bin/python"
if [[ ! -x "$venv_python" ]]; then
  if [[ -e "$repo_dir/.venv" ]]; then
    fail "an unusable .venv already exists; inspect it before rerunning"
  fi
  "$base_python" -m venv "$repo_dir/.venv" || fail "could not create the project Python environment"
fi
"$venv_python" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' || fail "project .venv needs Python 3.11+"

export PYTHONPATH="$repo_dir"
"$venv_python" -B "$repo_dir/integrations/codex/smoke.py" || fail "offline MCP smoke failed"
if [[ "$offline_smoke" == true ]]; then
  exit 0
fi

if [[ "$synthetic_lab" == true ]]; then
  [[ -z "$scope_file" ]] || fail "--synthetic-lab and --scope are mutually exclusive"
  [[ "$selected_serial" =~ ^[A-Za-z0-9._:-]+$ ]] || fail "--device-serial is required for --synthetic-lab"
else
  [[ -n "$scope_file" ]] || { usage >&2; fail "--scope or --synthetic-lab is required"; }
  [[ "$install_synthetic" == false ]] || fail "--install-synthetic requires --synthetic-lab"
  [[ -z "$synthetic_artifact_dir" ]] || fail "--synthetic-artifact-dir requires --synthetic-lab"
fi
[[ "$server_name" =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || fail "server name must start with a letter and contain only letters, digits, _ or -"
sdk_root="$("$venv_python" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$sdk_root")"
[[ -x "$sdk_root/platform-tools/adb" ]] || fail "Android SDK platform-tools/adb is missing under $sdk_root"
[[ -x "$sdk_root/build-tools/36.0.0/aapt2" ]] || fail "Android SDK Build-Tools 36.0.0/aapt2 is missing"
[[ -x "$sdk_root/build-tools/36.0.0/apksigner" ]] || fail "Android SDK Build-Tools 36.0.0/apksigner is missing"
if [[ -z "${JAVA_HOME:-}" ]]; then
  [[ -x /usr/libexec/java_home ]] || fail "JAVA_HOME is unset; on macOS set it with /usr/libexec/java_home -v 17"
  JAVA_HOME="$(/usr/libexec/java_home -v 17 2>/dev/null)" || fail "JDK 17 is missing; install it or set JAVA_HOME"
fi
java_home="$("$venv_python" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$JAVA_HOME")"
[[ -x "$java_home/bin/java" && -x "$java_home/bin/javac" ]] || fail "JAVA_HOME must contain JDK 17 bin/java and bin/javac"
export JAVA_HOME="$java_home"
export PATH="$java_home/bin:$PATH"
java_version="$("$java_home/bin/java" -version 2>&1)"
javac_version="$("$java_home/bin/javac" -version 2>&1)"
"$venv_python" -B - "$java_version" "$javac_version" <<'PY' || fail "java and javac must both be JDK 17; set JAVA_HOME with /usr/libexec/java_home -v 17"
import re
import sys
runtime = re.search(r'version "(?:1\.)?(\d+)', sys.argv[1])
compiler = re.search(r'javac (\d+)', sys.argv[2])
if not runtime or not compiler or runtime.group(1) != '17' or compiler.group(1) != '17':
    raise SystemExit(1)
PY

export ANDROID_SDK_ROOT="$sdk_root"
export ANDROID_HOME="$sdk_root"
export PATH="$sdk_root/platform-tools:$sdk_root/build-tools/36.0.0:$PATH"

if [[ "$synthetic_lab" == true ]]; then
  private_root="$("$venv_python" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$private_root")"
  if [[ -n "$synthetic_artifact_dir" ]]; then
    synthetic_artifact_dir="$("$venv_python" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$synthetic_artifact_dir")"
    "$venv_python" -B - "$synthetic_artifact_dir" <<'PY' || fail "explicit synthetic artifact directory must be outside every Git checkout"
from pathlib import Path
import sys
root = Path(sys.argv[1]).resolve()
if any((parent / '.git').exists() for parent in (root, *root.parents)):
    raise SystemExit('Explicit synthetic artifact directory is inside a Git checkout')
PY
  else
    synthetic_artifact_dir="$repo_dir/lab/artifacts"
  fi
  scope_file="$private_root/scope.json"
  "$venv_python" -B - "$private_root" <<'PY' || fail "private scope directory must be outside every Git checkout"
from pathlib import Path
import sys
root = Path(sys.argv[1]).resolve()
if any((parent / '.git').exists() for parent in (root, *root.parents)):
    raise SystemExit('Private scope directory is inside a Git checkout')
PY
  "$venv_python" -B -m harness lab-build --sdk-root "$sdk_root" --output-dir "$synthetic_artifact_dir" >/dev/null || fail "synthetic APK build failed"
  lab_apk="$synthetic_artifact_dir/harness-lab.apk"
  [[ -f "$lab_apk" ]] || fail "synthetic APK build returned without an APK"
  umask 077
  mkdir -p "$private_root"
  if [[ -e "$scope_file" ]]; then
    "$venv_python" -B - "$scope_file" "$lab_apk" "$repo_dir/workflows/lab.json" "$private_root/evidence" "$selected_serial" <<'PY' || fail "existing synthetic scope differs; review it and use --scope explicitly"
from harness.config import load_config
from pathlib import Path
import sys
scope, artifact, workflow, evidence, serial = sys.argv[1:]
config = load_config(scope)
if not (
    config.scope_id == 'codex-synthetic-lab'
    and config.package_id == 'com.example.harnesslab'
    and config.allowed_packages == ('com.example.harnesslab',)
    and config.allowed_hosts == ('lab.example.invalid',)
    and config.device_serial == serial
    and config.artifact_path == Path(artifact).resolve()
    and config.workflow_path == Path(workflow).resolve()
    and config.evidence_root == Path(evidence).resolve()
):
    raise SystemExit(1)
PY
  else
    "$venv_python" -B - "$scope_file" "$lab_apk" "$repo_dir/workflows/lab.json" "$private_root/evidence" "$selected_serial" <<'PY'
import json
from pathlib import Path
import sys
scope, artifact, workflow, evidence, serial = sys.argv[1:]
payload = {
    "scope_id": "codex-synthetic-lab",
    "authorization": "Operator-selected source-controlled synthetic lab on the named emulator",
    "artifact_path": artifact,
    "package_id": "com.example.harnesslab",
    "build_variant": "LAB",
    "device_serial": serial,
    "allowed_packages": ["com.example.harnesslab"],
    "allowed_hosts": ["lab.example.invalid"],
    "workflow_path": workflow,
    "evidence_root": evidence,
}
Path(scope).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY
  fi
  "$venv_python" -B -m harness scope validate --config "$scope_file" >/dev/null || fail "new synthetic scope failed validation"
  if [[ "$install_synthetic" == true ]]; then
    [[ "$("$sdk_root/platform-tools/adb" -s "$selected_serial" get-state 2>/dev/null)" == "device" ]] || fail "selected emulator is not online"
    emulator_flag="$("$sdk_root/platform-tools/adb" -s "$selected_serial" shell getprop ro.kernel.qemu | tr -d '\r')"
    [[ "$emulator_flag" == "1" ]] || fail "--install-synthetic requires the named Android emulator"
    "$sdk_root/platform-tools/adb" -s "$selected_serial" install -r "$lab_apk" >/dev/null || fail "selected synthetic APK install failed; no other package was removed"
  fi
else
  scope_file="$("$venv_python" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$scope_file")"
  [[ -f "$scope_file" ]] || fail "scope file is missing: $scope_file"
fi

scope_json="$("$venv_python" -B -m harness scope validate --config "$scope_file")" || fail "signed APK or scope validation failed"
scope_serial="$(printf '%s' "$scope_json" | "$venv_python" -c 'import json,sys; print(json.load(sys.stdin)["scope"]["device_serial"])')"
evidence_root="$(printf '%s' "$scope_json" | "$venv_python" -c 'import json,sys; print(json.load(sys.stdin)["scope"]["evidence_root"])')"
apk_sha="$(printf '%s' "$scope_json" | "$venv_python" -c 'import json,sys; print(json.load(sys.stdin)["observed_artifact"]["sha256"])')"
scope_sha="$("$venv_python" -B -c 'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' "$scope_file")"

"$venv_python" -B - "$scope_file" <<'PY' || fail "scope and evidence files must be outside every Git checkout"
from harness.config import load_config
from harness.evidence import require_non_git_evidence_root
from pathlib import Path
import sys
scope = Path(sys.argv[1]).resolve()
if any((parent / '.git').exists() for parent in (scope.parent, *scope.parents)):
    raise SystemExit('Selected scope file must live outside a Git checkout')
require_non_git_evidence_root(load_config(sys.argv[1]).evidence_root)
PY

scoped_smoke="$("$venv_python" -B "$repo_dir/integrations/codex/smoke.py" --scope "$scope_file")" || fail "scoped MCP read-only smoke failed"
device_state="$(printf '%s' "$scoped_smoke" | "$venv_python" -c 'import json,sys; print(json.load(sys.stdin)["device_state"])')"

if [[ "$device_state" != "VERIFIED" && "$static_only" != true ]]; then
  fail "selected device or installed APK is not byte-verified (state=$device_state); start/unlock the named device, install the selected signed APK, or use --static-only"
fi
printf 'scope_valid=true device_state=%s evidence_root=%s\n' "$device_state" "$evidence_root"

if [[ "$check_only" == true ]]; then
  printf 'Codex registration skipped (--check-only).\n'
  exit 0
fi

command -v codex >/dev/null 2>&1 || fail "Codex CLI is missing; install and sign in before registration"

if codex mcp get "$server_name" >/dev/null 2>&1; then
  fail "MCP server '$server_name' already exists; review it with 'codex mcp get $server_name' before replacing"
fi

# Only nonsecret scope/SDK/device/evidence paths are persisted in Codex config.
# serve-macos.sh exports ANDROID_SDK_ROOT and the resolved scope variables to
# the MCP process even if Codex does not inherit this Terminal's environment.
codex mcp add \
  --env "PYTHONPATH=$repo_dir" \
  --env "ANDROID_SDK_ROOT=$sdk_root" \
  --env "ANDROID_HOME=$sdk_root" \
  --env "JAVA_HOME=$java_home" \
  --env "HARNESS_DEVICE_SERIAL=$scope_serial" \
  --env "HARNESS_EVIDENCE_ROOT=$evidence_root" \
  "$server_name" -- /bin/bash \
  "$repo_dir/integrations/codex/serve-macos.sh" \
  "$scope_file" "$sdk_root" "$java_home" "$scope_serial" "$evidence_root" "$scope_sha" "$apk_sha" "${server_args[@]}"
codex mcp get "$server_name" >/dev/null || fail "Codex did not retain the MCP registration"
codex mcp list >/dev/null || fail "Codex MCP configuration could not be listed"
printf 'codex_mcp_registered=%s\n' "$server_name"
printf 'In Codex, call capabilities, scope_validate, artifact_inventory, then audit_inventory.\n'
