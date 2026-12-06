# Tool compatibility and observed validation

Validation dates: 2026-12-05 and 2026-12-06 (Asia/Bangkok). Tool versions
below are observations on the Windows development host except for the macOS
row, which records hosted CI. They do not establish compatibility with every
target app, device, or Mac.

| Component | Observed version | Status |
| --- | --- | --- |
| Python | 3.13.3 | Harness CLI and tests ran locally |
| Java / javac | Temurin 17.0.17 | Android lab APK built locally |
| Android SDK build tools | 36.0.0 | `aapt2`, `d8`, `zipalign`, `apksigner` used |
| ADB | platform tools 36.0.1 | Lab run on `emulator-5582` |
| Node.js | 24.15.0, local ZIP | SHA-256 verified against official release |
| npm | 11.12.1 in Node ZIP | Local Appium installation |
| Appium server | 4.0.2 | Local loopback session validated |
| UiAutomator2 driver | 10.4.2 | Session, source, tap, screenshot validated |
| UiAutomator2 server APK | 11.6.3 | Installed by driver on isolated lab emulator |
| MobSF Android REST/report contract | v4.6.9 source reviewed | Local report import and fake private-server contract passed; no real service scanned |
| Frida CLI | 17.9.11 | App enumeration worked; two bounded lab attaches failed with remote connection closed; runtime hook not validated |
| macOS 15 Apple Silicon / Intel | GitHub-hosted runners, Python 3.13, JDK 17, Android SDK 36 | Wheel install, three signed synthetic APK builds/inspections, offline tests and fixture demo passed on both; no Mac emulator run |
| iOS adapter | None | Unsupported |

## macOS portability check

The manual-only [GitHub Actions workflow](../.github/workflows/macos-smoke.yml)
selects `macos-15` (Apple Silicon) or `macos-15-intel`. Its official actions
are pinned to full commit SHAs from the reviewed releases:
[checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1),
[setup-python v7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0),
and [setup-java v6.3.0](https://github.com/actions/setup-java/releases/tag/v6.3.0).
The [Apple Silicon](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-arm64-Readme.md)
and [Intel](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-Readme.md)
runner image manifests currently list Android SDK Platform 36 and Build-Tools
36.0.0. The workflow asserts those components are present, installs a wheel,
builds and inspects the signed synthetic APKs from that wheel outside the
checkout, then runs offline tests and the fixture demo. It does not run an
Android emulator or upload build products. See the [Mac setup guide](MACOS.md)
for local commands. The expanded 137-test suite passed on
[Apple Silicon](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616590651)
and [Intel](https://github.com/toenteenteen/mobile-security-harness/actions/runs/47616592607)
on 2026-12-06. This checks hosted macOS build and offline
behavior, not an Android emulator or a target app on a user's Mac.

The host's default Node.js 20.13.1 is below [Appium 4's requirement](https://appium.io/docs/en/4.0/quickstart/requirements/): `^22.22.2 || ^24.15.0 || >=26.0.0`, with npm 10 or newer. The local Node ZIP came from the [official Node 24.15.0 release](https://nodejs.org/en/blog/release/v24.15.0). Its Windows x64 ZIP SHA-256 is `cc5149eabd53779ce1e7bdc5401643622d0c7e6800ade18928a767e940bb0e62`. The [UiAutomator2 10.4.2 release](https://github.com/appium/appium-uiautomator2-driver/releases/tag/v10.4.2) was pinned with Appium 4.0.2.

## Reproduce the local Appium setup on Windows

These commands install no global npm package and do not change the system Node
installation. They require the Android SDK and Java JDK already present. Use a
dedicated lab emulator, not an unapproved personal device. Run from the
repository root so the checked-in Appium lock can be copied into task-local
storage.

```powershell
$base = Join-Path $env:TEMP 'mobile-security-harness'
$toolchain = Join-Path $base 'toolchain'
New-Item -ItemType Directory -Path $toolchain -Force | Out-Null
$archive = Join-Path $toolchain 'node-v24.15.0-win-x64.zip'
Invoke-WebRequest 'https://nodejs.org/download/release/v24.15.0/node-v24.15.0-win-x64.zip' -OutFile $archive
$expected = 'cc5149eabd53779ce1e7bdc5401643622d0c7e6800ade18928a767e940bb0e62'
if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'Node ZIP checksum mismatch' }
Expand-Archive $archive -DestinationPath $toolchain
$nodeDir = Join-Path $toolchain 'node-v24.15.0-win-x64'
$appiumDir = Join-Path $base 'appium'
New-Item -ItemType Directory -Path $appiumDir -Force | Out-Null
Copy-Item -LiteralPath 'integrations\appium\package.json' -Destination (Join-Path $appiumDir 'package.json')
Copy-Item -LiteralPath 'integrations\appium\package-lock.json' -Destination (Join-Path $appiumDir 'package-lock.json')
$env:PATH = "$nodeDir;$env:PATH"
$env:npm_config_cache = Join-Path $base 'npm-cache'
$env:APPIUM_HOME = Join-Path $base 'appium-home'
$env:ANDROID_HOME = $env:ANDROID_SDK_ROOT
& (Join-Path $nodeDir 'npm.cmd') ci --prefix $appiumDir --no-audit --no-fund
$entry = Join-Path $appiumDir 'node_modules\appium\build\lib\main.js'
& (Join-Path $nodeDir 'node.exe') $entry driver install --source=npm 'appium-uiautomator2-driver@10.4.2'
& (Join-Path $nodeDir 'node.exe') $entry driver doctor uiautomator2
```

The checked-in `integrations/appium/package-lock.json` pins Appium server
dependencies; the UiAutomator2 driver is separately version-pinned in the
explicit `driver install` command above. The local install's `npm ci --dry-run`
passed for 234 packages. Appium's
doctor reported **zero required fixes** after both `ANDROID_HOME` and
`ANDROID_SDK_ROOT` pointed to the SDK. Missing `bundletool.jar` and GStreamer
were optional for this APK-only UI test. Check `driver doctor` on each host.

Start the server on loopback, with explicit local tool paths:

```powershell
$server = Start-Process -FilePath (Join-Path $nodeDir 'node.exe') `
  -ArgumentList @($entry, '--address', '127.0.0.1', '--port', '4725') `
  -WindowStyle Hidden -PassThru `
  -RedirectStandardOutput (Join-Path $base 'appium-server.stdout.log') `
  -RedirectStandardError (Join-Path $base 'appium-server.stderr.log')
Invoke-RestMethod 'http://127.0.0.1:4725/status'
```

With the source-controlled lab APK installed on the explicit emulator, the
following probe exercises the project adapter. The selected test app must be
in the configured assessment scope. Here `emulator-5582` is the isolated AVD
created for this validation.

```powershell
@'
from harness.appium_adapter import AppiumAdapter
adapter = AppiumAdapter('http://127.0.0.1:4725', timeout=120)
try:
    session_id = adapter.open(
        serial='emulator-5582',
        package_id='com.example.harnesslab',
        activity='.MainActivity',
    )
    before = adapter.page_source()
    assert 'com.example.harnesslab:id/secure_button' in before
    adapter.tap_resource_id('com.example.harnesslab:id/secure_button')
    assert 'SECURE_DONE' in adapter.page_source()
    png = adapter.screenshot()
    assert png.startswith(b'\x89PNG\r\n\x1a\n')
    print(session_id, len(before), len(png))
finally:
    adapter.close()
'@ | python -X pycache_prefix="$base\pycache" -
Stop-Process -Id $server.Id
```

The observed session returned 7,342 source characters, found the secure button,
changed the UI to `SECURE_DONE` after a resource ID tap, and returned a 17,168
byte PNG. The session was deleted normally. This validates **Appium UI
transport**. The separate lab security assertion uses ADB logcat, managed
evidence, and its deterministic evaluator; an Appium tap alone is not a
security verdict.

UiAutomator2 is test instrumentation. It is not a separately user-enabled
AccessibilityService. During session startup Appium installed its settings and
UiAutomator2 helper packages, adjusted Doze whitelisting, and temporarily
relaxed hidden API policy; the server log shows restoration of hidden API
policy at session close. Those environmental effects must be considered in
protection-sensitive tests. The adapter currently supports a local loopback
server only.

On this Windows workspace, Python imports sometimes stalled while using
`F:\Agents\mobile-security-harness\harness\__pycache__`. The verified command
above routes bytecode to a task-local temp directory. This is a host storage
workaround, not an Appium requirement.
