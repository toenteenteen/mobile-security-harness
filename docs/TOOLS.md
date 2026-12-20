# External tools in the harness

The `tools` CLI keeps MobSF, MSRF, Mobix, Appium, and Frida behind the same selected scope
and records bounded metadata under `<evidence_root>/tool-observations/`.
The dashboard shows those records separately from assessment runs. Its optional
device-action mode does not turn tool observations into verdicts.
Scanner findings and runtime observations have `security_verdict: null`; they
do not change a report gate. Claude Code and Claude Desktop can use the same
integrations through the [scope-bound MCP server](CLAUDE.md).

Start with the [macOS setup](MACOS.md), build the synthetic APKs, create and
unlock a dedicated Android emulator, and set the real device serial and an
evidence root outside Git. Then inspect the registered integrations:

```bash
export HARNESS_DEVICE_SERIAL='emulator-5554' # replace with `adb devices -l` output
export HARNESS_EVIDENCE_ROOT="$HOME/Library/Application Support/mobile-security-harness/evidence"
python -B -m harness tools status --config configs/lab.example.json
```

`status` reports host discovery and integration maturity. It does not connect
to MobSF or Appium or prove an instrumentation channel. All three actions below
use the APK/device in `configs/lab.example.json`; no supplied tool-call path
may expand that scope.

## MSRF and Mobix: pinned upstream bases

The [upstream base guide](UPSTREAM_BASE.md) records the exact source commits,
licenses, Mac installer, and current validation. The helper clones both engines
outside Git and installs MSRF with its MobSF and proxy dependency groups:

~~~bash
bash integrations/upstream/install-macos.sh
UPSTREAM_ROOT="$HOME/Library/Application Support/mobile-security-harness/upstream"
~~~

With a signed APK and reviewed scope, run MSRF's static engine through the
harness. The MSRF binary must be from the isolated pinned installation:

~~~bash
python -B -m harness tools msrf --config /path/to/scope.json \
  --executable "$UPSTREAM_ROOT/msrf-venv/bin/msrf"
~~~

Mobix currently runs on a previously captured private mitmproxy flow. The
harness first selects exact allowed hosts, then calls the pinned offline
analyzer. A nonempty allowed-host list and a flow file outside Git are required:

~~~bash
python -B -m harness tools mobix --config /path/to/scope.json \
  --flow /path/to/private/flows/session.mitm \
  --input-root /path/to/private/flows \
  --mobix-root "$UPSTREAM_ROOT/mobix" \
  --python "$UPSTREAM_ROOT/msrf-venv/bin/python"
~~~

Only sanitized candidate metadata enters the dashboard and scoped MCP.
MSRF's full dependency group scanned a signed lab APK on Windows; the scoped
adapter imported 18 candidates in the Windows lab. Hosted Apple Silicon and Intel Mac synthetic signed-APK scans pass; a local user Mac/device run remains untested. Mobix live capture and
MuMu automation are not enabled through this wrapper. Neither engine changes
the report gate or BOT checklist from candidate counts alone.

## MobSF: scoped static scan

The adapter contract was reviewed against [MobSF v4.6.9](https://github.com/MobSF/Mobile-Security-Framework-MobSF/tree/v4.6.9).
On Apple Silicon and Intel, the `v4.6.9` image is listed for both Linux
architectures in the [official image tags](https://hub.docker.com/r/opensecurity/mobile-security-framework-mobsf/tags/).
With Docker installed, run a private local service in another Terminal:

```bash
docker pull opensecurity/mobile-security-framework-mobsf:v4.6.9
docker run --rm -p 127.0.0.1:8000:8000 opensecurity/mobile-security-framework-mobsf:v4.6.9
```

The host-loopback binding is deliberate: [Docker documents](https://docs.docker.com/engine/network/port-publishing/)
that an unspecified host IP publishes a container port on all interfaces.
Obtain the API key from your local MobSF API Docs as an authorized operator;
keep it in a client environment variable or secret store, never in Git or a
Claude prompt. The [MobSF API and configuration docs](https://github.com/MobSF/docs/blob/master/configurations.md)
describe the key. In the Terminal holding the harness scope, run:

```bash
python -B -m harness tools mobsf --config configs/lab.example.json \
  --url http://127.0.0.1:8000 --key-env MOBSF_API_KEY --allow-upload
```

This path independently checks package, signature, and APK hash before upload,
then binds the returned report to those bytes. It saves only candidate counts,
an aggregate candidate digest, and identity metadata; the API key and raw MobSF report are not
retained. The REST contract has fake-server tests. A private live scan of the signed
DVBA benchmark APK through the v4.6.9 service completed on WSL Docker:
identity and report digest matched, and 81 scanner candidates were imported
with security_verdict null. Thirty-nine report sections remain unsupported by
the adapter; candidate counts do not establish findings or complete coverage. See [MobSF details](MOBSF.md).

## Appium: synthetic UI observation

Use Node and npm versions meeting [Appium's current requirements](https://appium.io/docs/en/latest/quickstart/requirements/).
The checked-in lock pins Appium 4.0.2, while the UiAutomator2 driver is
installed separately at 10.4.2. These commands keep installation local to
the checkout and a task-specific Appium home:

```bash
export APPIUM_HOME="$HOME/Library/Application Support/mobile-security-harness/appium-home"
npm ci --prefix integrations/appium --no-audit --no-fund
integrations/appium/node_modules/.bin/appium driver install --source=npm appium-uiautomator2-driver@10.4.2
integrations/appium/node_modules/.bin/appium driver doctor uiautomator2
integrations/appium/node_modules/.bin/appium --address 127.0.0.1 --port 4725
```

Run the observation in another Terminal with the same scope environment:

```bash
python -B -m harness tools appium --config configs/lab.example.json \
  --url http://127.0.0.1:4725
```

The observation performs the registered secure-button workflow only after
checking the selected emulator, signed APK, installed APK bytes, foreground
package, and overlays. It closes its Appium session and retains page hashes
and status, not page source or screenshots. A real Appium transport session
worked on the Windows lab emulator; this new scoped observation has contract
tests but no new live session or Mac emulator run. Appium's [UiAutomator2
driver documentation](https://appium.github.io/appium-uiautomator2-driver/latest/overview/)
describes the underlying automation channel.

## Frida: synthetic log observation

Install the [Frida host tools](https://frida.re/docs/installation/) in the
active environment and confirm `frida --version` reports the adapter's pinned
version, 17.9.11. A matching, approved Android device-side Frida channel is
also required; follow the [official Android setup](https://frida.re/docs/android/)
on a dedicated emulator. The earlier Windows lab attach failed before hook
readiness, so tool discovery alone is insufficient. Once that channel works:

```bash
python -B -m harness tools frida --config configs/lab.example.json \
  --workflow secure_log_control --seconds 20
```

Only typed hook events and hashes are retained. The result is an
instrumentation observation, never a PASS/FAIL security result. See
[Frida details](FRIDA.md).

## Review results

```bash
python -B -m harness dashboard --config configs/lab.example.json --port 8765
```

Open `http://127.0.0.1:8765/` on that computer. The **External tool
observations** section shows scope-matched, known metadata only. Invalid or
out-of-scope records are excluded. For a machine-readable inventory, use the
MCP `tool_observations` tool; its output also carries a null verdict. The
direct `mobsf scan` command remains available for an operator-supplied APK,
but `tools mobsf` is the scoped path that saves observation metadata.

The [tool-fit assessment](TOOL_EVALUATION.md) explains why drozer is the next
candidate for Android IPC coverage and why Objection/RMS are currently manual
exploration options. That assessment is based on documented capability and
integration fit, not a detection-rate benchmark.
