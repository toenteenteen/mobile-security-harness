# Ordinary-UID ContentProvider lab

This lab creates two separately signed APKs:

* `provider-lab.apk`: package `com.example.harnessplatform`, authority
  `com.example.harnessplatform.provider`. It deliberately exports a provider
  without a manifest read permission. `/insecure` returns the synthetic value
  `LAB_PROVIDER_42`; `/secure` rejects a caller whose Binder UID differs from
  the provider's UID.
* `helper-probe.apk`: package `com.example.harnessprobe`, activity
  `com.example.harnessprobe.MainActivity`. It is an ordinary application with
  no special permission. Its buttons query the provider from its own UID.

Build with installed SDK build-tools 36.0.0, Android platform 36, and JDK 17:

```powershell
python lab/platform/build.py --sdk-root E:\Android\sdk
```

Run the provider/helper suite on one selected lab device after setting
`HARNESS_DEVICE_SERIAL` and `HARNESS_EVIDENCE_ROOT` as shown in the root
README:

```powershell
python -B -m harness platform-lab --config configs/platform-lab.example.json --install
python -B -m harness platform-resume --config configs/platform-lab.example.json --run RUN_ID
```

`platform-lab` freezes a three-case plan and writes an atomic checkpoint under
the configured evidence root's parent `runs/` directory. Resume uses only the
original selected cases and does not install APKs. Before continuing it checks
the frozen plan, both signed APK digests and signer digests, scope/config and
workflow digests, device fingerprint, and observed package UIDs. A started
attempt without a committed result becomes an append-only ERROR/INCONCLUSIVE
recovery record, then the pending case may be retried. Existing runs created
before checkpoint support have no checkpoint and cannot be resumed. Forced
termination can leave a device lease that needs manual device/process review;
resume never removes a held lease automatically.

The output files and separate local test keystores are under
`lab/platform/artifacts/` and ignored by Git. Build intermediates are created
under the operating system's temporary directory and then removed. The
debug-only keystore password is fixed in this synthetic lab script; it is not
a production signing key.

The helper accepts the `harness_attempt` activity intent extra. Its resource
IDs are `com.example.harnessprobe:id/insecure_button`,
`com.example.harnessprobe:id/secure_button`, and
`com.example.harnessprobe:id/status_text`. After an actual insecure read, the
visible status is `INSECURE_DONE` and log tag `HarnessProbe` records exactly
`attempt_id=<id> PROBE_LEAK=LAB_PROVIDER_42`. After an actual secure denial,
the status is `SECURE_DONE` and the log records `attempt_id=<id> PROBE_DENIED`.
Unavailable providers, null cursors, and unexpected reads become `ERROR` with
`PROBE_ERROR=<reason>`; they do not count as a secure denial.

The provider independently logs the caller UID and path under tag
`HarnessProvider`. To demonstrate ordinary-app access, compare the installed
package UIDs and APK signing certificates before interpreting results. The
ADB shell UID has elevated testing capabilities and is not a substitute for
this helper app. The marker is synthetic only, and this fixture does not
establish a target application's platform security.

The explicit `android:exported` behavior and Binder caller UID check follow
the [Android provider manifest](https://developer.android.com/guide/topics/manifest/provider-element)
and [Binder API](https://developer.android.com/reference/android/os/Binder)
documentation.
