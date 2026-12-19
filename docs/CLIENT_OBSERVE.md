# Scoped client observation

`client-observe` runs one registered UI workflow or a bounded manual observation
window against an already installed, already foreground Android app. It checks
the selected APK signature, package,
expected SHA-256, and the installed base APK bytes before running. It verifies
the installed bytes, APK, workflow file, and app process again afterward.

The workflow file uses the existing `workflows` format. It supports `tap`,
`assert_text`, and `wait_text`; all taps are limited to UI nodes belonging to the
selected package. It does not enter credentials, install an APK, launch arbitrary
activities, or make backend requests.

Example on macOS, after `scope validate` and `artifact inspect` identify the
approved APK and device:

```sh
python3 -m harness client-observe \
  --config /private/lab/scope.json \
  --workflow observe_home \
  --expected-artifact-sha256 APPROVED_64_CHARACTER_SHA256 \
  --log-pattern 'accesstoken.*eyJ' \
  --expect present
```

Replace the digest with the actual lowercase SHA-256 from `artifact inspect`.
The pattern is a deliberately restricted, case-insensitive regex subset:
literal tokens separated by up to four `.*` wildcards. It cannot contain
groups, backreferences, or arbitrary regex operators. Use `--expect absent`
to check that the selected pattern was not observed during **this completed
workflow capture**. An absent match does not prove that the app never logs the
data in other flows. Use non-secret labels in `--log-pattern`; command arguments
may be saved in shell history.

For an approved login flow that needs operator input, use a bounded manual
window. Start the command, wait for its “capture active” message, and enter the
test credentials in the selected app on the device. Credentials are never put
in the scope file or command arguments:

```sh
python3 -m harness client-observe \
  --config /private/lab/scope.json \
  --manual-seconds 30 \
  --expected-artifact-sha256 APPROVED_64_CHARACTER_SHA256 \
  --log-pattern 'accesstoken.*eyJ' \
  --expect present
```

The manual window must be 5–60 seconds. It confirms log observations for the
same app process during that window; it cannot prove which manual gesture
caused a line. Use a registered workflow when an action needs replayable steps.

The command captures logcat only for the selected app process ID, across its
tags, from just before replay until just after replay. The capture is limited
to 500 KB. Raw log text can contain credentials and is stored only as a
restricted local evidence record under the configured `evidence_root`. The
JSON output contains the evidence ID, hashes, completion flags, match count,
and whether the requested observation matched. It does not print matching log
lines. The same sanitized JSON summary is saved under
`evidence_root/client-runs/<run_id>.json` for the local dashboard. The harness
rejects an `evidence_root` inside any Git checkout. Keep the private evidence
directory access controlled.

`execution_state=BLOCKED` and `assertion_met=null` mean the workflow, capture,
identity, or process continuity was incomplete. `security_verdict` is always
`null`; a matched log pattern is a review candidate that needs human validation
and a separate security finding. The command does not claim backend coverage.
