#!/usr/bin/env bash
# Register a scope-pinned local harness MCP server in Claude Code on macOS.
# Z.ai or other model credentials belong to Claude, never this registration.
set -eo pipefail

usage() {
  cat <<'EOF'
Usage:
  bash integrations/claude/setup-macos.sh --offline-smoke
  bash integrations/claude/setup-macos.sh --synthetic-lab --device-serial emulator-5554 --install-synthetic
  bash integrations/claude/setup-macos.sh --scope /private/scope.json [--static-only]

Options:
  --synthetic-lab                Build and scope the source-controlled Android lab
  --device-serial SERIAL         Exact selected emulator for --synthetic-lab
  --install-synthetic            Install only that lab APK on the named emulator
  --private-root PATH            Private lab scope/evidence root, outside Git
  --synthetic-artifact-dir PATH  Lab APK/key output, outside Git
  --scope PATH                   Existing approved private scope JSON
  --sdk-root PATH                Android SDK (default: ANDROID_SDK_ROOT or ~/Library/Android/sdk)
  --static-only                  Accept an offline device for APK-only inspection
  --name NAME                    Claude MCP name (default: mobile-harness)
  --api-plan PATH                Private, credential-free scoped API assertion plan
  --msrf-executable PATH         Explicit local MSRF executable (requires jadx)
  --mobix-root PATH              Reviewed local Mobix checkout
  --mobix-flow PATH              Existing private .mitm capture
  --mobix-input-root PATH        Private root containing the Mobix capture
  --mobix-python PATH            Python with mitmproxy for the Mobix feed
  --appium-url ORIGIN            Loopback HTTP Appium origin with explicit port
  --check-only                   Run preflight without Claude CLI or config changes
  --offline-smoke                Exercise MCP protocol without SDK, APK or device

The synthetic lab defaults to
  ~/Library/Application Support/mobile-security-harness/claude-lab
for scope, evidence, APK and test signing key. No model key is read or saved.
EOF
}

fail() {
  printf 'Claude setup: %s\n' "$*" >&2
  exit 2
}

[[ -n "${HOME:-}" ]] || fail "HOME is required for private scope storage"
# Neither preflight nor MCP registration needs model-provider credentials.
unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY ZAI_API_KEY
repo_dir="$(cd "$(/usr/bin/dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
export PYTHONPATH="$repo_dir"
preflight="$repo_dir/integrations/codex/setup-macos.sh"
serve="$repo_dir/integrations/claude/serve-macos.sh"
[[ -f "$preflight" && -f "$serve" ]] || fail "the scoped Mac setup or MCP launcher is missing"

scope_file=""
synthetic_lab=false
selected_serial=""
install_synthetic=false
private_root="${HARNESS_CLAUDE_PRIVATE_ROOT:-$HOME/Library/Application Support/mobile-security-harness/claude-lab}"
synthetic_artifact_dir=""
sdk_root="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
static_only=false
check_only=false
offline_smoke=false
server_name="mobile-harness"
private_root_supplied=false
sdk_root_supplied=false
api_plan=""
msrf_executable=""
mobix_root=""
mobix_flow=""
mobix_input_root=""
mobix_python=""
appium_url=""

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --scope|--device-serial|--private-root|--synthetic-artifact-dir|--sdk-root|--name|\
    --api-plan|--msrf-executable|--mobix-root|--mobix-flow|--mobix-input-root|\
    --mobix-python|--appium-url)
      [[ "$#" -ge 2 && -n "$2" ]] || fail "$1 needs a value"
      case "$1" in
        --scope) scope_file="$2" ;;
        --device-serial) selected_serial="$2" ;;
        --private-root) private_root="$2"; private_root_supplied=true ;;
        --synthetic-artifact-dir) synthetic_artifact_dir="$2" ;;
        --sdk-root) sdk_root="$2"; sdk_root_supplied=true ;;
        --name) server_name="$2" ;;
        --api-plan) api_plan="$2" ;;
        --msrf-executable) msrf_executable="$2" ;;
        --mobix-root) mobix_root="$2" ;;
        --mobix-flow) mobix_flow="$2" ;;
        --mobix-input-root) mobix_input_root="$2" ;;
        --mobix-python) mobix_python="$2" ;;
        --appium-url) appium_url="$2" ;;
      esac
      shift 2
      ;;
    --synthetic-lab) synthetic_lab=true; shift ;;
    --install-synthetic) install_synthetic=true; shift ;;
    --static-only) static_only=true; shift ;;
    --check-only) check_only=true; shift ;;
    --offline-smoke) offline_smoke=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; fail "unknown option: $1" ;;
  esac
done

if [[ "$offline_smoke" == true ]]; then
  [[ -z "$scope_file" && "$synthetic_lab" == false && -z "$selected_serial" &&
     "$install_synthetic" == false && "$static_only" == false &&
     "$check_only" == false && "$private_root_supplied" == false &&
     "$sdk_root_supplied" == false && -z "$synthetic_artifact_dir" &&
     -z "$api_plan" && -z "$msrf_executable" && -z "$mobix_root" &&
     -z "$mobix_flow" && -z "$mobix_input_root" && -z "$mobix_python" &&
     -z "$appium_url" &&
     "$server_name" == "mobile-harness" ]] ||
    fail "--offline-smoke cannot be combined with a scope or registration option"
  bash "$preflight" --offline-smoke
  exit 0
fi

[[ "$server_name" =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] ||
  fail "server name must start with a letter and contain only letters, digits, _ or -"
if [[ -n "$mobix_root" || -n "$mobix_flow" || -n "$mobix_input_root" || -n "$mobix_python" ]]; then
  [[ -n "$mobix_root" && -n "$mobix_flow" && -n "$mobix_input_root" ]] ||
    fail "Mobix needs --mobix-root, --mobix-flow and --mobix-input-root together"
fi
if [[ "$synthetic_lab" == true ]]; then
  [[ -z "$scope_file" ]] || fail "--scope and --synthetic-lab are mutually exclusive"
  [[ "$selected_serial" =~ ^[A-Za-z0-9._:-]+$ ]] ||
    fail "--device-serial is required for --synthetic-lab"
  if [[ -z "$synthetic_artifact_dir" ]]; then
    synthetic_artifact_dir="$private_root/artifacts"
  fi
  scope_file="$private_root/scope.json"
  preflight_args=(--synthetic-lab --device-serial "$selected_serial"
                  --private-root "$private_root"
                  --synthetic-artifact-dir "$synthetic_artifact_dir")
  [[ "$install_synthetic" == false ]] || preflight_args+=(--install-synthetic)
else
  [[ -n "$scope_file" ]] || fail "--scope or --synthetic-lab is required"
  [[ -z "$selected_serial" && "$install_synthetic" == false &&
     -z "$synthetic_artifact_dir" && "$private_root_supplied" == false ]] ||
    fail "synthetic device, install, artifact and private-root options require --synthetic-lab"
  preflight_args=(--scope "$scope_file")
fi
preflight_args+=(--sdk-root "$sdk_root" --check-only)
[[ "$static_only" == false ]] || preflight_args+=(--static-only)

# The preflight validates signed APK, scope, and optional device identity.
# Only explicit --install-synthetic changes the selected emulator.
bash "$preflight" "${preflight_args[@]}" || fail "scoped APK/device preflight failed"
python_bin="$repo_dir/.venv/bin/python"
[[ -x "$python_bin" ]] || fail "the preflight did not create the harness Python environment"

scope_file="$("$python_bin" -B -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$scope_file")"
sdk_root="$("$python_bin" -B -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$sdk_root")"
if [[ -n "${JAVA_HOME:-}" ]]; then
  java_home="$JAVA_HOME"
else
  [[ -x /usr/libexec/java_home ]] ||
    fail "JAVA_HOME is unset; set it to the installed JDK 17"
  java_home="$(/usr/libexec/java_home -v 17)" ||
    fail "JDK 17 is missing; set JAVA_HOME"
fi
java_home="$("$python_bin" -B -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$java_home")"

# load_config applies the same path and env: resolution as the MCP server.
# The launcher rechecks these digests at every Claude MCP startup.
binding_json="$("$python_bin" -B - "$scope_file" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
from harness.config import load_config

scope = Path(sys.argv[1]).resolve()
raw = json.loads(scope.read_text(encoding="utf-8"))
allowed_env = {"device_serial": "HARNESS_DEVICE_SERIAL",
               "evidence_root": "HARNESS_EVIDENCE_ROOT"}
for field in ("scope_id", "package_id", "build_variant", "artifact_path",
              "workflow_path", "device_serial", "evidence_root"):
    value = raw.get(field)
    if isinstance(value, str) and value.startswith("env:"):
        if value[4:] != allowed_env.get(field):
            raise SystemExit(f"{field} uses an environment reference unavailable to the clean MCP launcher")
config = load_config(scope)
with config.artifact_path.open("rb") as artifact:
    artifact_sha = hashlib.file_digest(artifact, "sha256").hexdigest()
print(json.dumps({
    "scope_sha256": hashlib.sha256(scope.read_bytes()).hexdigest(),
    "artifact_sha256": artifact_sha,
    "device_serial": config.device_serial,
    "evidence_root": str(config.evidence_root),
}))
PY
)" || fail "could not pin the validated scope and APK"
scope_sha="$(printf '%s' "$binding_json" | "$python_bin" -c 'import json,sys; print(json.load(sys.stdin)["scope_sha256"])')"
apk_sha="$(printf '%s' "$binding_json" | "$python_bin" -c 'import json,sys; print(json.load(sys.stdin)["artifact_sha256"])')"
scope_serial="$(printf '%s' "$binding_json" | "$python_bin" -c 'import json,sys; print(json.load(sys.stdin)["device_serial"])')"
evidence_root="$(printf '%s' "$binding_json" | "$python_bin" -c 'import json,sys; print(json.load(sys.stdin)["evidence_root"])')"
[[ "$scope_sha" =~ ^[a-f0-9]{64}$ && "$apk_sha" =~ ^[a-f0-9]{64}$ ]] ||
  fail "invalid scope or APK digest"
[[ "$evidence_root" == /* && "$java_home" == /* && "$sdk_root" == /* ]] ||
  fail "scope, SDK and JDK paths must be absolute"

# Validate optional tool bindings without starting external services or making
# network requests. The clean MCP environment cannot supply API credentials.
optional_json="$("$python_bin" -B - "$scope_file" "$apk_sha" \
  "$api_plan" "$msrf_executable" "$mobix_root" "$mobix_flow" \
  "$mobix_input_root" "$mobix_python" "$appium_url" <<'PY'
import json
import os
from pathlib import Path
import sys

from harness.api_checks import load_api_plan
from harness.appium_adapter import AppiumAdapter
from harness.config import load_config
from harness.evidence import require_non_git_evidence_root
from harness.mobix_adapter import _under_root

scope_file, apk_sha, *values = sys.argv[1:]
names = ("api_plan", "msrf_executable", "mobix_root", "mobix_flow",
         "mobix_input_root", "mobix_python", "appium_url")
raw = dict(zip(names, values, strict=True))
config = load_config(Path(scope_file))
result = dict.fromkeys(names, "")
result["api_plan_sha256"] = ""

def selected_path(name, *, file=False, directory=False, executable=False):
    value = raw[name]
    if not value:
        return None
    if any(ord(char) < 32 for char in value):
        raise SystemExit(f"{name} contains a control character")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise SystemExit(f"{name} must be an explicit absolute path")
    if path.is_symlink() and name == "msrf_executable":
        raise SystemExit("msrf_executable cannot be a linked executable")
    if name == "mobix_python":
        # A venv's bin/python is commonly a symlink; keep its venv path spelling.
        if ".." in path.parts:
            raise SystemExit("mobix_python cannot contain traversal")
        path = path.absolute()
    else:
        path = path.resolve(strict=True)
    if file and not path.is_file():
        raise SystemExit(f"{name} must be an existing file")
    if directory and not path.is_dir():
        raise SystemExit(f"{name} must be an existing directory")
    if executable and not os.access(path, os.X_OK):
        raise SystemExit(f"{name} must be executable")
    result[name] = str(path)
    return path

api = selected_path("api_plan", file=True)
if api:
    require_non_git_evidence_root(api.parent)
    plan, plan_sha = load_api_plan(config, api)
    if plan["artifact_sha256"] != apk_sha:
        raise SystemExit("API plan APK SHA-256 differs from selected APK")
    def has_env_ref(value):
        if isinstance(value, dict):
            return "env" in value or any(has_env_ref(item) for item in value.values())
        if isinstance(value, list):
            return any(has_env_ref(item) for item in value)
        return False
    for case in plan["cases"]:
        if (has_env_ref(case.get("headers", {})) or
                has_env_ref(case.get("json_body", {})) or
                "response_decode" in case):
            raise SystemExit("Claude API plans must be credential-free; use the CLI for secret-backed checks")
    result["api_plan_sha256"] = plan_sha

selected_path("msrf_executable", file=True, executable=True)
root = selected_path("mobix_root", directory=True)
input_root = selected_path("mobix_input_root", directory=True)
if input_root:
    require_non_git_evidence_root(input_root)
if root:
    script = root / "scripts" / "mpfeed.py"
    if not script.is_file() or script.is_symlink():
        raise SystemExit("Mobix checkout needs an unlinked scripts/mpfeed.py")
if raw["mobix_flow"]:
    # The adapter repeats this confinement check when the operator runs it.
    result["mobix_flow"] = str(_under_root(raw["mobix_flow"], input_root, ".mitm"))
selected_path("mobix_python", file=True, executable=True)
if raw["appium_url"]:
    if any(ord(char) < 32 for char in raw["appium_url"]):
        raise SystemExit("appium_url contains a control character")
    result["appium_url"] = AppiumAdapter(raw["appium_url"]).url
print(json.dumps(result))
PY
)" || fail "optional MCP binding validation failed"

mcp_options=()
for option in api_plan msrf_executable mobix_root mobix_flow mobix_input_root mobix_python appium_url; do
  value="$(printf '%s' "$optional_json" | "$python_bin" -c \
    'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$option")"
  [[ -z "$value" ]] || mcp_options+=("--${option//_/-}" "$value")
done

plan_binding=()
if [[ -n "$api_plan" ]]; then
  plan_path="$(printf '%s' "$optional_json" | "$python_bin" -c \
    'import json,sys; print(json.load(sys.stdin)["api_plan"])')"
  plan_sha="$(printf '%s' "$optional_json" | "$python_bin" -c \
    'import json,sys; print(json.load(sys.stdin)["api_plan_sha256"])')"
  [[ "$plan_sha" =~ ^[a-f0-9]{64}$ ]] || fail "invalid API plan digest"
  plan_binding=(--claude-api-plan-path "$plan_path" --claude-api-plan-sha256 "$plan_sha")
fi

jadx_binding=()
if [[ -n "$msrf_executable" ]]; then
  jadx_path="$(type -P jadx || true)"
  [[ "$jadx_path" == /* && "$jadx_path" == */jadx && -f "$jadx_path" && -x "$jadx_path" ]] ||
    fail "MSRF needs an executable jadx on PATH at setup time"
  jadx_sha="$("$python_bin" -B -c \
    'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' \
    "$jadx_path")" || fail "could not pin jadx"
  [[ "$jadx_sha" =~ ^[a-f0-9]{64}$ ]] || fail "invalid jadx digest"
  jadx_binding=(--claude-jadx-path "$jadx_path" --claude-jadx-sha256 "$jadx_sha")
fi

printf 'claude_scope_valid=true scope=%s\n' "$scope_file"
if [[ "$check_only" == true ]]; then
  printf 'Claude registration skipped (--check-only).\n'
  exit 0
fi

command -v claude >/dev/null 2>&1 ||
  fail "Claude Code CLI is missing; install it before registration"
cd "$repo_dir"
if claude mcp get "$server_name" >/dev/null 2>&1; then
  fail "MCP server '$server_name' already exists; inspect it before changing registration"
fi

# Claude local scope is private to this checkout in ~/.claude.json. Provider
# credentials are deliberately absent from this command and from MCP args.
claude mcp add --scope local --transport stdio "$server_name" -- \
  /bin/bash "$serve" "$scope_file" "$sdk_root" "$java_home" \
  "$scope_serial" "$evidence_root" "$scope_sha" "$apk_sha" \
  "${plan_binding[@]}" "${jadx_binding[@]}" "${mcp_options[@]}" ||
  fail "Claude Code did not save the MCP registration"
claude mcp get "$server_name" >/dev/null ||
  fail "Claude Code did not retain the MCP registration"
claude mcp list >/dev/null ||
  fail "Claude MCP configuration could not be listed"
printf 'claude_mcp_registered=%s\n' "$server_name"
