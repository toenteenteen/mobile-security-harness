#!/usr/bin/env bash
# Install pinned upstream engines outside the harness Git checkout on macOS.
# No target APK, traffic capture, API key, or credential is read by this script.
set -euo pipefail

MSRF_REPO="https://github.com/keyuraghao/Mobile-Security-Research-Framework.git"
MSRF_COMMIT="c7f039da9017c9be9cee869fb39a673ba0fe8de3"
MOBIX_REPO="https://github.com/blackfoxxx/Mobix.git"
MOBIX_COMMIT="a6eca1241b8356b01aefa8ff5df312fa3001dd55"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This installer is for macOS. The upstream engines were not validated on this host." >&2
  exit 2
fi
if [ "$#" -gt 1 ]; then
  echo "Usage: bash integrations/upstream/install-macos.sh [upstream-root]" >&2
  exit 2
fi
if ! command -v git >/dev/null 2>&1; then
  echo "git is required." >&2
  exit 2
fi
if ! command -v python3.12 >/dev/null 2>&1; then
  echo "Python 3.12 is required by MSRF; install it and retry." >&2
  exit 2
fi
if ! python3.12 -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)'; then
  echo "The python3.12 command must run Python 3.12." >&2
  exit 2
fi
if ! command -v java >/dev/null 2>&1 || ! command -v javac >/dev/null 2>&1; then
  echo "JDK 17 java and javac commands are required; install JDK 17 and retry." >&2
  exit 2
fi
if ! JAVA_VERSION_LINE="$(java -version 2>&1 | sed -n '1p')" ||
   ! JAVAC_VERSION_LINE="$(javac -version 2>&1 | sed -n '1p')"; then
  echo "Working JDK 17 java and javac commands are required; check JAVA_HOME and retry." >&2
  exit 2
fi
if [[ ! "$JAVA_VERSION_LINE" =~ version[[:space:]]\"17([.+-]|\"|$) ]] ||
   [[ ! "$JAVAC_VERSION_LINE" =~ ^javac[[:space:]]17([.+-]|$) ]]; then
  echo "JDK 17 is required for both java and javac; set JAVA_HOME to JDK 17 and retry." >&2
  exit 2
fi
if ! command -v jadx >/dev/null 2>&1 || ! jadx --version >/dev/null 2>&1; then
  echo "A working jadx command is required on PATH for the MSRF offline scan; install it and retry." >&2
  exit 2
fi

UPSTREAM_ROOT="$HOME/Library/Application Support/mobile-security-harness/upstream"
if [ "$#" -eq 1 ]; then
  UPSTREAM_ROOT="$1"
fi
if [ -L "$UPSTREAM_ROOT" ]; then
  echo "Upstream root must not be a symlink." >&2
  exit 2
fi
HARNESS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
UPSTREAM_ROOT="$(python3.12 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$UPSTREAM_ROOT")"
case "$UPSTREAM_ROOT" in
  "$HARNESS_ROOT"|"$HARNESS_ROOT"/*)
    echo "Upstream root must be outside the harness Git checkout." >&2
    exit 2
    ;;
esac
mkdir -p "$UPSTREAM_ROOT"
UPSTREAM_ROOT="$(cd "$UPSTREAM_ROOT" && pwd -P)"
MSRF_DIR="$UPSTREAM_ROOT/msrf"
MOBIX_DIR="$UPSTREAM_ROOT/mobix"
VENV_DIR="$UPSTREAM_ROOT/msrf-venv"

clone_pin() {
  local repo="$1"
  local commit="$2"
  local destination="$3"
  local origin
  local observed

  if [ -L "$destination" ]; then
    echo "Refusing a symlinked upstream checkout: $destination" >&2
    return 2
  fi
  if [ -e "$destination" ]; then
    if [ ! -d "$destination/.git" ]; then
      echo "Existing upstream path is not a Git checkout: $destination" >&2
      return 2
    fi
    if [ -n "$(git -C "$destination" status --porcelain)" ]; then
      echo "Upstream checkout has local changes; review them before retrying: $destination" >&2
      return 2
    fi
  else
    git clone "$repo" "$destination"
  fi

  origin="$(git -C "$destination" remote get-url origin)"
  if [ "$origin" != "$repo" ]; then
    echo "Upstream checkout origin differs from the pinned source: $destination" >&2
    return 2
  fi
  if ! git -C "$destination" cat-file -e "$commit^{commit}" 2>/dev/null; then
    git -C "$destination" fetch --no-tags origin "$commit"
  fi
  git -C "$destination" checkout --detach "$commit"
  observed="$(git -C "$destination" rev-parse HEAD)"
  if [ "$observed" != "$commit" ]; then
    echo "Upstream checkout did not resolve to its pinned commit: $destination" >&2
    return 2
  fi
  printf 'Pinned %s at %s\n' "$destination" "$observed"
}

clone_pin "$MSRF_REPO" "$MSRF_COMMIT" "$MSRF_DIR"
clone_pin "$MOBIX_REPO" "$MOBIX_COMMIT" "$MOBIX_DIR"

if [ -L "$VENV_DIR" ]; then
  echo "Refusing a symlinked MSRF environment: $VENV_DIR" >&2
  exit 2
fi
if [ -e "$VENV_DIR" ] && [ ! -x "$VENV_DIR/bin/python" ]; then
  echo "Existing MSRF environment is incomplete; review it before retrying: $VENV_DIR" >&2
  exit 2
fi
python3.12 -m venv "$VENV_DIR"
if command -v uv >/dev/null 2>&1; then
  uv pip install --python "$VENV_DIR/bin/python" -e "$MSRF_DIR"'[mobsf,proxy]'
else
  PIP_NO_INPUT=1 "$VENV_DIR/bin/python" -m pip install -e "$MSRF_DIR"'[mobsf,proxy]'
fi

printf '\nMSRF version:\n'
"$VENV_DIR/bin/msrf" version
printf '\nUse these paths with the scoped harness commands:\n'
printf '  MSRF executable: %s\n' "$VENV_DIR/bin/msrf"
printf '  Mobix source:     %s\n' "$MOBIX_DIR"
printf '  Upstream Python:  %s\n' "$VENV_DIR/bin/python"
printf '\nMobix live mp scan and its host installer were not started.\n'

printf '\nMSRF SAST preflight (this is not an APK scan):\n'
if ! PREFLIGHT_OUTPUT="$("$VENV_DIR/bin/msrf" preflight sast)"; then
  echo "MSRF SAST preflight command failed. Check its MobSF runtime before scanning." >&2
  exit 2
fi
printf '%s\n' "$PREFLIGHT_OUTPUT"
if ! printf '%s\n' "$PREFLIGHT_OUTPUT" | "$VENV_DIR/bin/python" -c 'import json, sys; value = json.load(sys.stdin); status = value.get("sast", {}) if isinstance(value, dict) else {}; details = status.get("details", {}) if isinstance(status, dict) else {}; sys.exit(0 if status.get("ready") is True and details.get("java") and details.get("jadx") else 1)'; then
  echo "MSRF SAST preflight lacks MobSF, java, or jadx; the upstream install is incomplete." >&2
  exit 2
fi
printf 'MSRF SAST preflight is ready.\n'
