# Run the harness on macOS

This is an Android lab harness packaged as a Python CLI for macOS. It is not
an iOS tester. The manual GitHub Actions workflow passed on hosted macOS 15
Apple Silicon and Intel, including installed-wheel synthetic APK builds and
208 offline tests (one skipped). The hosted [Intel emulator run](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083869974)
also passed synthetic setup preflight, produced the expected
PASS/FAIL/INCONCLUSIVE outcomes, and verified one direct scoped MCP Activity
observation. The commands below are the local Mac
setup path; a run on the user's Mac has not been observed yet.

## Prerequisites

Install Python 3.11 or newer, JDK 17, and Android Studio with Android SDK
Command-line Tools. In Android Studio's SDK Manager, install Android SDK
Platform 36, Build-Tools 36.0.0, and Platform-Tools. The repository build
scripts use the SDK's `aapt2`, `d8`, `zipalign`, and `apksigner`; no Gradle
project or production signing key is required. Choose the macOS installer for
your Mac's Apple Silicon or Intel architecture from the
[Android Studio downloads](https://developer.android.com/studio). Android's
[`sdkmanager` documentation](https://developer.android.com/tools/sdkmanager)
shows the package identifiers used below. Install Python from
[python.org](https://www.python.org/downloads/macos/) and JDK 17 from
[Eclipse Temurin](https://adoptium.net/temurin/releases/?version=17) if these
versions are not already present. Choose Python 3.12 if you also plan to run
the pinned MSRF engine; its isolated environment requires that exact minor
version.

Clone the repository, then run
these commands in Terminal. Set
`ANDROID_SDK_ROOT` to the SDK path shown in Android Studio if yours differs
from the usual macOS location:

```bash
git clone https://github.com/toenteenteen/mobile-security-harness.git
cd mobile-security-harness
python3 --version                   # requires 3.11+
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
export ANDROID_HOME="$ANDROID_SDK_ROOT"
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$PATH"
javac -version
sdkmanager --sdk_root="$ANDROID_SDK_ROOT" "platform-tools" "platforms;android-36" "build-tools;36.0.0"
python3 -m venv .venv
source .venv/bin/activate
python -m pip wheel --no-deps --wheel-dir dist .
python -m pip install --no-deps dist/mobile_security_harness-*.whl
mobile-harness --help
mobile-harness lab-build --sdk-root "$ANDROID_SDK_ROOT" --output-dir lab/artifacts
mobile-harness platform-build --sdk-root "$ANDROID_SDK_ROOT" --output-dir lab/platform/artifacts
python -B -m unittest discover -s tests -q
python -B -m harness demo --offline
```

If `sdkmanager` is missing, install **Android SDK Command-line Tools (latest)**
in Android Studio's SDK Manager and repeat the command. Accept Android SDK
licenses through the SDK Manager before building. The wheel build obtains
the pinned build requirement `setuptools==80.9.0` from `pyproject.toml`;
network access to your Python package index may be needed for that step. The
Python runtime itself has no third-party package dependencies. The generated
APK files and synthetic test keystores are ignored by Git. Do not use the
lab keys for a real app.

The wheel bundles the two synthetic lab apps' source and the `lab-build` /
`platform-build` commands accept an output directory, so those two build
commands also work from outside the Git checkout. The example above writes
the APKs into the checkout's ignored `lab/artifacts` directories because the
sample assessment configurations point there. The offline tests and example
configurations still run from the checkout.

The offline demo uses fixture evidence. Its command returns success when the
expected demonstration completes, while its **separate release gate remains
non-ready** because the demo includes an insecure case and a blocked case.

## Run on your own Android emulator

Create and unlock a dedicated Android Virtual Device in Android Studio. The
hosted Intel dynamic validation used an Android 12 / API 31 image. Use
`adb devices -l` to identify its **actual** serial and set that one serial
explicitly. Keep evidence outside the Git checkout:

```bash
adb devices -l
export HARNESS_DEVICE_SERIAL='emulator-5554' # replace with the listed serial
export HARNESS_EVIDENCE_ROOT="$HOME/Library/Application Support/mobile-security-harness/evidence"
python -B -m harness scope validate --config configs/lab.example.json
python -B -m harness run --config configs/lab.example.json --suite client_side --install
python -B -m harness platform-lab --config configs/platform-lab.example.json --install
```

After a run, open the local pentest workbench from the same Terminal session:

```bash
python -B -m harness dashboard --config configs/lab.example.json --port 8765
```

Open `http://127.0.0.1:8765/` on that Mac. The workbench shows run results and
the Device inventory, and links to evidence metadata and scope-matched
external-tool observations, not capture content. To enable scoped Activity and
Deep link buttons, restart it with `--allow-actions` after verifying the
selected lab APK and ADB device. Press Ctrl+C to stop it.
Use the matching configuration and evidence root for the run you want to view.

After the synthetic lab works, the [external tools guide](TOOLS.md) gives
Mac commands for a private MobSF static scan, a locally hosted Appium
UiAutomator2 observation, and an optional Frida lab observer. The [Claude
Code/Desktop guide](CLAUDE.md) registers the same scope-bound harness over
local MCP stdio. These optional integrations are not required for the core
ADB lab and do not turn scanner or UI observations into PASS/FAIL verdicts.
For a Codex-first MCP setup with a private scope, see [Codex on Mac](CODEX.md).

## Add the pinned upstream engines

After the core lab works, install MSRF and Mobix from the reviewed commits with
the [upstream Mac helper](../integrations/upstream/install-macos.sh):

~~~bash
bash integrations/upstream/install-macos.sh
~~~

This separate step requires Python 3.12, working JDK 17 java, and jadx on PATH
for MSRF. Install the [jadx CLI bundle](https://github.com/skylot/jadx/releases)
before running the helper. It clones upstream source
outside Git, installs MSRF's MobSF and proxy dependency groups into its own
virtual environment, and checks SAST preflight. A failed preflight exits
nonzero; inspect its printed status before scanning. The helper does not run
Mobix's host installer or start traffic capture. Follow the
[upstream base guide](UPSTREAM_BASE.md) for the scoped MSRF APK command and
Mobix offline flow command. Both engines return candidate observations, not
automatic security verdicts. Their pinned install and synthetic MSRF scan passed on hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584463380) and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/50584461066) Macs. The user's local Mac and Mobix live device paths remain unvalidated.

Each full lab suite deliberately contains a secure negative control, an
insecure synthetic case, and a blocked case. **Exit code 2 is expected** from
the report gate; inspect the printed run ID and JSON/HTML/JUnit report paths
instead of treating that exit code alone as an installation failure.
`--install` installs only the chosen lab APKs on the chosen emulator. If an
existing installation has a conflicting signer, the command reports the
error; use a dedicated AVD or review the package state rather than removing
another app automatically.

To rebuild a report or continue only unfinished cases after a cancelled run:

```bash
python -B -m harness report --config configs/lab.example.json --run RUN_ID
python -B -m harness resume --config configs/lab.example.json --run RUN_ID
python -B -m harness platform-resume --config configs/platform-lab.example.json --run RUN_ID
```

Use the matching run ID and configuration for each lane. Resume checks the
frozen scope, APK bytes, workflow, and selected device identity. A forced
termination can leave a device lease that needs manual review before retry.

## Mac CI check

The [macOS smoke workflow](../.github/workflows/macos-smoke.yml) is **manual
only** (`workflow_dispatch`) to avoid consuming hosted macOS minutes when
the repository is pushed. The workflow file must be on the repository's
default branch for GitHub to show its manual trigger. From GitHub's **Actions**
page, choose **macOS
smoke and synthetic APK build**, select `macos-15` for Apple Silicon or
`macos-15-intel` for Intel, then run it. It installs the Python package,
checks the CLI, builds and inspects the three synthetic signed APKs **from
the installed wheel outside the checkout**, runs offline unit tests, and runs
the fixture demo. The Intel option also starts a dedicated API 31 emulator to
verify the synthetic client suite and one direct scoped MCP action. The Apple
Silicon option runs build and offline checks without an emulator. Neither
option scans a real app or produces a target security verdict. A successful
run verifies the selected hosted Mac architecture and workflow, not every
local Mac/Android device configuration.

GitHub documents the [runner labels](https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/choose-the-runner-for-a-job)
and [manual workflow inputs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow).
The current [Apple Silicon](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-arm64-Readme.md)
and [Intel](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-Readme.md)
images list Android Platform 36 and Build-Tools 36.0.0; the workflow verifies
their presence because hosted images can change. Review your account's Actions
usage before manually starting the job.

## Current limits

The current hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083875880)
and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/51083869974)
runs completed 208 offline tests (one skipped) at commit `1ccef35`; the Intel
run also completed the synthetic setup preflight and Android emulator path.
The Windows-hosted
Android emulator run and the earlier 137-test suites (one skipped)
on Windows and hosted [Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616590651)
and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616592607)
are documented in [validation](VALIDATION.md). The expanded 159-test suite
(one skipped) passed locally on Windows and on hosted
[Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47628694185)
and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47628696140)
at commit `75f91a6`. The user's Mac and hosted Apple Silicon emulator have not
been exercised.
Appium's optional UI transport was tested on Windows only. The Frida live
hook was blocked on the Windows-hosted emulator and remains unvalidated on
Mac. The synthetic lab is not a FULL/NO_PROTECTION target assessment, and
iOS remains unsupported.
