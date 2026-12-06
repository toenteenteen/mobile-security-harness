# Synthetic Frida log observer

`harness.frida_adapter.observe_synthetic_log` is a narrow, optional observer for
the source-controlled `com.example.harnesslab` APK on one explicitly selected
Android emulator. It attaches to the running app PID, installs a pass-through
hook on `android.util.Log.i(String, String)`, and records only typed event names
for the current synthetic attempt. It never returns a security PASS/FAIL or
adds an assessment unit. The ADB logcat evaluator remains the registered lab
security assertion.

The observer accepts only `secure_log_control` and `insecure_log_case` from the
lab workflow. It requires the selected signed APK and installed base APK to
match byte for byte before and after the action, one exclusive device lease,
an emulator serial, a stable app PID, a completed UI workflow, and an observed
Frida hook event before it labels the **instrumentation observation**
`OBSERVED`. Any missing event or broken health check is `INCONCLUSIVE` with
`security_verdict: null`. A missing Frida CLI, version mismatch, attach failure,
or wrong scope raises an actionable error; it cannot become a security pass.

## Local capability and contract validation

The Windows host has Frida CLI **17.9.11**. `frida-ps -D emulator-5582 -a -j`
listed applications on the selected synthetic emulator without installing a
server or changing device settings. `adb shell pidof frida-server` returned no
PID; the process name alone is not an attach capability test. The project venv
does not contain the Python `frida` package, so this adapter uses the pinned
Frida CLI with an argument-array subprocess and a short-lived script in the
operating system's temporary directory. `frida-ls-devices` failed in this
headless Windows shell because its prompt toolkit requires a console; the
noninteractive `frida-ps` command succeeded.

The four fixture tests in `tests/test_frida_adapter.py` validate scope gating,
attempt binding, stale-event rejection, installed-APK blocking before
instrumentation, and the null-verdict contract. **A live attach and hook event
have not been observed.** Two bounded attempts on the selected synthetic lab
app failed before script readiness with the CLI diagnostic `Failed to attach:
unable to connect to remote frida-server: closed`. The adapter now converts
that message to `FRIDA_SERVER_CONNECTION_CLOSED` without returning raw CLI
output. `frida-ps` enumeration therefore did not establish an attach channel.
Both attempts left no emulator lease, lab app PID, or host `frida.exe` process.
No device-side server was installed or started and no device settings changed.
Do not report this as a validated runtime hook or use its output as a MASVS
result until a selected lab run confirms the hook.

## Run after an approved device-side Frida channel is available

From the repository root, with the signed lab APK already installed on an
unlocked emulator:

```powershell
$env:ANDROID_SDK_ROOT = 'E:\Android\sdk'
$env:HARNESS_DEVICE_SERIAL = 'emulator-5582'
$env:HARNESS_EVIDENCE_ROOT = 'T:\UserTemp\mobile-security-harness\live\evidence'
@'
from harness.config import load_config
from harness.frida_adapter import observe_synthetic_log
result = observe_synthetic_log(load_config('configs/lab.example.json'),
                               'secure_log_control')
print(result.to_dict())
'@ | & 'T:\UserTemp\mobile-security-harness\.venv\Scripts\python.exe' -X pycache_prefix=T:\UserTemp\mobile-security-harness\pycache -
```

The observer force-stops only its selected synthetic lab package to establish
one attempt, launches it with that attempt ID, and stops it in `finally`. It
does not install an APK, root a device, change permissions, or add a persistent
agent. It writes only typed event names and an output digest to the returned
object; the temporary script and raw CLI output are removed after collection.
Keep any approved output outside Git if a later run needs audit retention.

Frida documents the [Android Java bridge and `Java.perform`](https://frida.re/docs/javascript-api/#java),
the [Python attach/create-script/message pattern](https://frida.re/docs/examples/android/),
and [Android server setup](https://frida.re/docs/android/). In Frida 17, scripts
loaded outside the Frida REPL need an explicit Java bridge import. This adapter
uses the Frida CLI REPL's `-l` script path, where its built-in bridge is
available; the exact behavior still needs the live lab check above.

## Limits

This observes only `Log.i` calls for the synthetic `HarnessLab` tag and one
attempt. It does not inspect storage, cryptography, pinning, authentication,
native calls, RASP, or target apps. The observed event reflects the hooked
method invocation; it is not independent proof of what logcat stored or what a
backend received. Frida can change process behavior, so compare with an
uninstrumented control before using instrumentation evidence for an actual
assessment. No physical-device, target-app, or protected-build validation has
been performed.
