# Synthetic Android lab

`lab/build.py` builds a small, source-controlled Android app with Java 8 and
Android SDK build-tools 36.0.0/platform 36. It needs no Gradle or downloaded
dependencies. Build from the project root:

```powershell
python lab/build.py --sdk-root E:\Android\sdk
```

The output is `lab/artifacts/harness-lab.apk`. The generated APK and local
test signing key are ignored by Git. Intermediate files are built in a
temporary directory and removed after the build.

The package is `com.example.harnesslab`, activity
`com.example.harnesslab.MainActivity`. The **Insecure log** button emits
`SYNTHETIC_SECRET=LAB_ONLY_42` with Android log tag `HarnessLab` and updates
the visible status to `INSECURE_DONE`. The **Secure no log** button emits a
non-secret `SECURE_ACTION_DONE` control event and updates status to
`SECURE_DONE`. These fixed markers are synthetic test data and must never be
used as real credentials. The button's resource IDs are `insecure_button` and
`secure_button` for stable UI selection.

The same activity declares one lab-only HTTPS deep link:
`https://lab.example.invalid/harness`. Opening that exact URI with a VIEW
intent shows `DEEPLINK_OPENED` in the visible status. The `.invalid` host is
synthetic; the activity does not make a network request or read credentials.
The example scope allows this host only so the workbench can demonstrate a
scope-gated deep-link launch on a dedicated lab emulator. The ordinary launcher
intent still shows `READY` and both log buttons continue to work.

The harness launches the activity with a unique `harness_attempt` string. Each
log event includes `attempt_id=<harness_attempt>`, so an old event cannot
satisfy the current attempt's evaluator. The accepted attempt ID contains only
letters, digits, underscore, or hyphen and is at most 80 characters. Missing
or invalid IDs become `unbound` and must never count as a current attempt.

This is a deliberately narrow log leakage fixture. Its secure and insecure
behaviors are independent ground truth for evaluating the harness. It does
not represent a production app or a complete MASVS assessment.
