# Platform lab validation — 2026-12-06

## Build and identity

Command: `python lab/platform/build.py --sdk-root E:\Android\sdk`.

| APK | Package | SHA-256 | Signer certificate SHA-256 | Installed UID |
| --- | --- | --- | --- | --- |
| `provider-lab.apk` | `com.example.harnessplatform` | `4C1B3B09EBC344C3AA73815F78564D06AA1878345FE2B34EFAF89C1504CEC020` | `0bfcf45bc49dccefa4de88729e7d27f640b5af2a530b339955adbda510c2b5b9` | 10197 |
| `helper-probe.apk` | `com.example.harnessprobe` | `4C1D38ED901A63FE8643191579ADFE4F064E4369E60673FFD603E6D96172E58B` | `69cb521c9512140fc73c8a5007bed110ee385e01fb56a5c394bd88b952dc28db` | 10198 |

Both APKs passed Android SDK 36 `apksigner verify --verbose --print-certs`
with v2/v3 signatures. Before installation, `pm path` and `cmd package list
packages -U` showed neither package installed on `emulator-5582`. After
installation, `adb pull` of each installed `base.apk` produced the same SHA-256
as its local build. The emulator reported API 34. The helper's different
signer and UID establish an ordinary-app caller, rather than an ADB shell
query standing in for one.

## Real UI and provider behavior

Each run used `am start` with a unique `harness_attempt`, UIAutomator hierarchy
to locate a button by resource ID, an `input tap` within its bounds, a second
hierarchy for the visible status, and attempt-filtered `logcat` output. Global
logs were not cleared.

| Case | Attempt ID | UI status | Observed log events |
| --- | --- | --- | --- |
| Secure denied | `8b1ce501-1c3d-4ff7-ac3e-cd311d9230b3` | `SECURE_DONE` | Provider: `path=secure caller_uid=10198 outcome=denied`; helper: `PROBE_DENIED` |
| Insecure read | `701403fc-bba1-4eaa-a9d5-f0f7f5e4b7b6` | `INSECURE_DONE` | Provider: `path=insecure caller_uid=10198 outcome=served`; helper: `PROBE_LEAK=LAB_PROVIDER_42` |
| Provider unavailable | `6f3866fe-16a0-42f9-b64f-bd96514a7d62` | `ERROR` | Helper: `PROBE_ERROR=SECURE_NULL_CURSOR`; no `PROBE_DENIED` |

For the unavailable case, only `com.example.harnessplatform` was temporarily
disabled with `pm disable-user --user 0`. It was re-enabled in a `finally`
block, and `pm path` confirmed it remained installed. This is a deliberate
blocked control: a null cursor must not be interpreted as successful denial.

These are manual Android emulator observations on a synthetic lab, not
evidence for a target application. The harness integration separately captures
its own run context, collection health, device/package identity, managed
evidence, evaluator verdict, and report. This lab checks one ContentProvider
read boundary; it does not cover arbitrary exported components, URI grants,
provider writes, or target-app exploitability.

## Harness checkpoint and resume validation

After checkpoint support, `run_platform_lab` on the same isolated
`emulator-5582` created run `8448e001-c7dd-4d95-8ec8-619db3d22ccd` with
`secure` and `insecure` selected and a cancellation callback before the second
case. The first invocation stored secure PASS, returned `CANCELLED`, and left
insecure pending. `platform-resume` with `configs/platform-lab.example.json`
and run ID `8448e001-c7dd-4d95-8ec8-619db3d22ccd`
ran only the pending insecure case, recorded FAIL, and returned `COMPLETED`.
Its native CLI exit was 2 because the deliberately insecure case failed and
the third frozen blocked case was not selected/NOT_RUN. The report has two
managed attempts and marks both evidence revalidations `VERIFIED`. The
checkpoint records selected/completed `secure,insecure`, no active attempt,
target UID 10197, helper UID 10198, and helper APK SHA-256
`4c1d38ed901a63fe8643191579adfe4f064e4369e60673ffd603e6d96172e58b`.
No device lease remained; both synthetic packages were still installed.

`tests/test_platform_recovery.py` passed eight fixture recovery tests for
cancel/resume, started-attempt recovery without duplicate history, mid-case
interrupt, helper APK/workflow/config/device/UID drift, held lease, evidence-write
failure, and refusal to resume a pre-checkpoint run. This does not claim a
forced-process-kill recovery or target-device validation.
