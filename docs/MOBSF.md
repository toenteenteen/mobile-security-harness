# MobSF static report adapter

`harness.mobsf_adapter` imports Android APK static reports as **scanner
candidates**. An imported report has `validation_kind: IMPORT` and `verdict:
null`. A report with no findings, or one whose MobSF sections are empty, does
not establish a PASS. A security evaluator still needs a scoped test,
independent observations, and managed evidence.

## Reviewed upstream contract

The adapter was checked on 2026-12-06 against the official immutable
[MobSF v4.6.9 release](https://github.com/MobSF/Mobile-Security-Framework-MobSF/releases/tag/v4.6.9),
its [static REST handlers](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/MobSF/views/api/api_static_analysis.py),
[API-key middleware](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/MobSF/views/api/api_middleware.py),
[Android report fields](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/StaticAnalyzer/views/android/db_interaction.py),
the [network security analyzer](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/StaticAnalyzer/views/android/network_security.py),
the [native analysis template](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/templates/pdf/android_report.html),
and [suppression output](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/v4.6.9/mobsf/StaticAnalyzer/views/common/suppression.py).
The local client sends the API key in `Authorization`, then calls `POST
/api/v1/upload`, `POST /api/v1/scan`, and `POST /api/v1/report_json`. The report
contract uses `md5`, `sha256`, `package_name`, `manifest_analysis` with a
`manifest_findings` list, `code_analysis` with a `findings` object,
`network_security` with a `network_findings` list, and `binary_analysis` with
per-library native hardening checks.

`contract_status: SOURCE_REVIEWED_V4_6_9` means that the report's own `version`
field says `v4.6.9` and its parsed shape matches the reviewed source. The field
is a scanner claim, not independent server attestation. Other or absent version
strings receive `UNVERIFIED_VERSION`; the report remains an import only.

## Import an existing local report

The CLI exposes the same bounded importer:

```powershell
python -B -m harness mobsf inspect --report reports/mobsf.json --report-root reports --apk artifacts/uat.apk --apk-root artifacts --expected-package com.example.authorizedapp
```

The input roots are explicit. The output remains `IMPORT` with a null verdict.

```python
import json
from harness.mobsf_adapter import inspect_report_file

result = inspect_report_file(
    "reports/mobsf.json", "artifacts/uat.apk",
    allowed_report_root="reports",
    allowed_artifact_root="artifacts",
    expected_package="com.example.authorizedapp",
)
print(json.dumps(result.to_dict(), indent=2))
```

Both files must be regular files inside the named roots, without a symlink or
junction in the selected path. The importer reads at most 16 MiB of JSON and
64 MiB of APK bytes. It hashes the actual APK and rejects any reported MD5 or
SHA-256 that conflicts. `MD5_MATCHED_ONLY` is weaker provenance than a matching
SHA-256. The package ID is only a MobSF report claim checked against the
configured value; use the harness artifact inspector for an independent APK
package/signature check. A matching hash protects association and integrity,
not the truth of scanner observations or the origin of a report file.

The parser extracts rule ID, severity, and a digest for MobSF manifest/code
finding records. For network and native checks, it derives local candidate
IDs from the record or check name and hashes the original record; it does not
claim an official rule ID or a runtime transport result. It counts permission
entries and native libraries. It lists other top-level sections and unmodeled
finding details in `unsupported_sections`; malformed known sections appear
in `unparsed_sections`. In particular, `sbom` is an inventory object whose
component identities, versions, and vulnerability status are not yet parsed
or independently checked. Its presence or absence is not a dependency
security conclusion. The raw report remains with the
operator and may contain secrets or personal data. This adapter does not
import MobSF dynamic, iOS, or Windows results, and it does not interpret
suppression summaries as absence of weaknesses.

## Scan through an approved private MobSF server

For a scan that joins the harness's authorized scope and local tool inventory,
use the `tools mobsf` command (or `scan_scoped_apk` from Python):

```bash
# Set MOBSF_API_KEY from your local secret store first.
python -B -m harness tools mobsf --config configs/lab.example.json \
  --url http://127.0.0.1:8000 --key-env MOBSF_API_KEY --allow-upload
```

The command loads the configured APK and checks its package and signature
independently with Android SDK `aapt2` and `apksigner`. It then compares
the inspected SHA-256 with the exact bytes immediately before upload. The
MobSF report must match that APK and the configured package. The API key and
raw report are not saved by this path.

```python
from harness.config import load_config
from harness.mobsf_adapter import MobSFConnection, scan_scoped_apk

scope = load_config("configs/lab.example.json")
connection = MobSFConnection(
    base_url="http://127.0.0.1:8000",
    api_key_env="MOBSF_API_KEY",
    allow_upload=True,
)
result = scan_scoped_apk(scope, connection)
print(result.observation_path)
```

Set the API key in the named environment variable. The scope config also
requires its normal device-serial and evidence-root variables even though this
particular scan does not operate on the device. The saved JSON is at
`<evidence_root>/tool-observations/mobsf/<id>.json`. It contains scope and APK
identity, a hash of the MobSF report, candidate counts, and one aggregate
SHA-256 over newline-joined, sorted candidate-record digests (including
duplicates), and
`validation_kind: IMPORT` with `security_verdict: null`. It contains neither
the raw report nor the key; it does not enter the PASS/FAIL evidence gate.
The aggregate keeps the saved record within the 64 KiB tool-inventory limit
even when the parser returns its maximum 5,000 candidates. The in-memory
result retains individual candidates for immediate review.
The function returns the parsed candidate summary in memory for immediate
review. This path imports MobSF's static APK report, not a dynamic MobSF
session. The reviewed MobSF REST contract is v4.6.9; other report versions
are marked `UNVERIFIED_VERSION`.

The older `mobsf scan` command below is a direct private REST adapter and
does not write this scoped tool-observation record.

The CLI requires an explicit upload flag for each call:

```powershell
python -B -m harness mobsf scan --apk artifacts/uat.apk --apk-root artifacts --expected-package com.example.authorizedapp --url http://127.0.0.1:8000 --key-env MOBSF_API_KEY --allow-upload
```

A private v4.6.9 service scan of the signed DVBA benchmark APK completed on 2026-12-19 through the scoped scan_scoped_apk adapter. The report identity matched the signed APK by SHA-256 and MD5; the adapter imported 81 scanner candidates, reported zero malformed modeled fields and 39 unsupported sections observed in the ephemeral importer result, and kept security_verdict null. This validates static scan integration for that local benchmark only; no candidate is a confirmed security finding.

```python
from harness.mobsf_adapter import MobSFClient, MobSFConnection

# Set MOBSF_API_KEY in the operator's environment or secret store first.
connection = MobSFConnection(
    base_url="http://127.0.0.1:8000",
    api_key_env="MOBSF_API_KEY",
    allow_upload=True,
    timeout_seconds=30,
)
result = MobSFClient(connection).scan_apk(
    "artifacts/uat.apk",
    allowed_artifact_root="artifacts",
    expected_package="com.example.authorizedapp",
)
print(result.to_dict()["identity_status"])
```

`allow_upload` defaults to false. Endpoints must be literal loopback, RFC 1918,
or IPv6 ULA addresses with explicit ports; public hosts, DNS names, redirects,
and ambient HTTP proxies are refused. Non-loopback private hosts require HTTPS
with certificate verification by default. `allow_private_http=True` is an
explicit isolated-lab exception. No public upload path exists. API keys come
from a named environment variable, are never included in adapter results, and
are not printed in errors. Upload and response sizes and per-request timeouts
are bounded. The client does not change MobSF's own settings, suppression
rules, scan history, or external integrations: the operator must configure
the private MobSF instance's data-sharing policy separately before using it.

## Validation and remaining work

Run the focused contract tests:

```text
python -B -m unittest discover -s tests -p test_mobsf_adapter.py -v
```

These tests cover matching/wrong APK identity, empty and malformed sections,
path and size confinement, endpoint/upload policy, identity-change rejection,
5,000-candidate observation size and tool-inventory readability, sanitized
observation persistence, and a synthetic loopback server executing
upload → scan → report. They are **fixture and fake-server contract
validation**. No real MobSF endpoint or API key was configured, and no
service was listening on the default loopback port 8000 during this work.
No authorized UAT APK was supplied. A real MobSF scan and target-artifact
comparison therefore remain unvalidated. Scanner candidates are not yet
registered as managed evidence or mapped to MASVS assessment units.
