# Local lab operations and residual state

Observed on 2026-12-06 (Asia/Bangkok). This ledger covers only the synthetic
Android lab on the explicitly selected `emulator-5582`; other attached devices
were not selected for these tests.

| Change or observation | Current checked state | Evidence / follow-up |
| --- | --- | --- |
| Installed synthetic log app | `com.example.harnesslab`, UID 10193 | `adb -s emulator-5582 shell pm list packages -U com.example.harness` |
| Updated synthetic log app and deep-link check | Rebuilt lab APK installed with `adb -s emulator-5582 install -r`; the declared `https://lab.example.invalid/harness` action showed `DEEPLINK_OPENED` in UIAutomator. No network request or credential was involved. | Exact installed APK digest `770818d01e9853d3532c408fa0eb8442f7d438da7e08ad089317a291c3507870` matched the scoped signed artifact. |
| Interactive workbench and fresh log suite | Run `42ceeef9-8058-4be8-b30d-eb328568268f` completed with one lab PASS, one intentional FAIL, one BLOCKED/INCONCLUSIVE; gate NOT READY. Local dashboard was started on loopback port 8766 with `--allow-actions`. | Device and run pages showed revalidated metadata; no device lease remained after the run. Stop the local dashboard with Ctrl+C when finished. |
| Installed provider and helper | `com.example.harnessplatform` UID 10197; `com.example.harnessprobe` UID 10198 | Both installed base APKs matched the signed local lab artifacts during the provider run. See [provider validation](../lab/platform/VALIDATION.md). |
| Provider cancel/resume run | `8448e001-c7dd-4d95-8ec8-619db3d22ccd` checkpoint `COMPLETED`, no active attempt | Secure PASS was recorded before cancellation; resume ran only pending insecure FAIL. Both report-time evidence checks were `VERIFIED`; no device lease remained. |
| Provider temporarily disabled for a manual blocked control | Restored: `pm path` returned the provider base APK; `dumpsys package` showed `installed=true`, `enabled=1` | The manual probe used `pm enable` in a `finally` block. |
| Synthetic app processes after test | `pidof` returned no running PID for the three `com.example.harness*` packages | Apps remain installed for repeatable lab runs. |
| Appium UI transport session | Session closed; no listener observed on local port 4725 | Appium's `io.appium.settings` and UiAutomator2 server/test helper packages remain installed on the lab emulator. |
| Frida observer attempts | Two bounded attaches failed before hook readiness: remote frida-server connection closed | No hook event or security verdict. Final read-only check showed no device `frida-server` PID, host `frida` process, lab app PID, or device lease. Device settings were not changed. |
| Local lab evidence and reports | Retained under `T:\UserTemp\mobile-security-harness\live` and `T:\UserTemp\mobile-security-harness\reports` | The 30-day retention preview selected zero live evidence items; no live evidence was deleted. |
| Local MobSF smoke fixture | `T:\UserTemp\mobile-security-harness\mobsf-cli-fixture.json` | Synthetic JSON tied to the lab APK hash; not a real MobSF scan. |
| Incomplete source ZIP attempt | `T:\UserTemp\mobile-security-harness\mobile-security-harness-source.zip` (partial, not a deliverable) | An automatic approval review rejected cleanup with `blocked by policy`; leave the file for operator review. |

Do not treat installed lab apps, Appium helper packages, local files, or the
synthetic insecure marker as target-app findings. If the lab emulator is being
retired, review its state and the retained evidence before removing packages
or files. No uninstall or global log clearing was performed in this lab run.
