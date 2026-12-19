# Compiled AndroidManifest checks

`harness.static_checks.inspect_manifest_flags()` inspects a **signed APK artifact**, not a decoded source manifest or an installed app. It uses the project-pinned Android SDK build-tools **36.0.0** `aapt2` binary, verifies its reported version (`Android Asset Packaging Tool (aapt) 2.20-13193326`), then runs `aapt2 dump xmltree <apk> --file AndroidManifest.xml` with an argument array and timeout. [Android's AAPT2 documentation](https://developer.android.com/tools/aapt2) identifies `xmltree` as the compiled XML dump operation.

The three registered organization checks are `ORG-APK-MANIFEST-DEBUGGABLE`, `ORG-APK-MANIFEST-ALLOW-BACKUP`, and `ORG-APK-MANIFEST-CLEARTEXT`. They read only direct `<application>` attributes; similarly named attributes under a child activity cannot affect the result. Each result is an artifact-level comparison with an **explicit approved expectation**:

- `PASS`: the compiled manifest explicitly matches that expectation.
- `FAIL`: the compiled manifest explicitly contradicts it.
- `INCONCLUSIVE`: no approved expectation, absent/duplicate/unparsed flag, or a known override makes the flag's meaning uncertain.

An import or tool failure raises `StaticCheckError`, which an execution runner must record as blocked/error rather than PASS. The API checks the APK's actual SHA-256, package ID, signer verification, and pinned `aapt2` version; it checks that the APK bytes did not change during collection. It reports the manifest dump digest and tool binary digest. It does **not** create a managed EvidenceRecord yet.

Example from the project root:

```powershell
python -B -c 'from harness.static_checks import inspect_manifest_flags; r=inspect_manifest_flags("lab/artifacts/harness-lab.apk", expectations={"debuggable":False,"allowBackup":False,"usesCleartextTraffic":False}, expected_package="com.example.harnesslab"); print([(x["attribute"],x["verdict"]) for x in r["checks"]])'
```

The signed synthetic lab APK with SHA-256 `56aa17f2f0a11c7099f9616f5e017a62a1893042a86dad410e78ae1e6e035915` produced three narrow PASS results under the lab's stated policy on this machine. This is **local lab artifact** validation; it is not a device, production target, or MASVS control result. Fixture tests also cover a contradictory `allowBackup`, missing policy, missing attributes, malformed and duplicate flags, and a nested activity attribute.

[Android's `<application>` reference](https://developer.android.com/guide/topics/manifest/application-element) explains that `allowBackup` can be true with carefully configured data extraction rules and that `false` may not disable every device-to-device transfer on some Android 12+ vendor devices. It also says `usesCleartextTraffic` is best effort, is ignored when Network Security Config is present on Android API 24+, and is deprecated/ignored for target API 38+. The checker returns INCONCLUSIVE for the known Network Security Config and target API 38 override cases. Runtime network and backup behavior require separate controlled tests. An explicit `debuggable=false` likewise says nothing about other release hardening.

When the compiled manifest references Network Security Config, the collector now resolves the exact resource ID through `aapt2 dump resources` and reads that compiled XML with `aapt2 dump xmltree`. The `network_security_config` result records the resource path and dump hashes, explicit cleartext settings, user CA trust declarations, and review candidates. User CAs under `debug-overrides` are listed but are not flagged as a release review candidate. An ambiguous or unsupported resource returns `UNRESOLVED`; it never becomes a passing check. The original `usesCleartextTraffic` policy verdict stays `INCONCLUSIVE`, because this separate observation does not prove the app made a cleartext request or determine all domain inheritance and device behavior. See [Android's Network Security Configuration guide](https://developer.android.com/privacy-and-security/security-config) for the `base-config`, `domain-config`, and debug override semantics.

These checks use the organization's `ORG-` ID namespace. They do not mark broad MASVS requirements assessed, and repeating one APK result across several devices must not increase coverage. A runner should add each check once per artifact hash and retain any missing or blocked work separately.
