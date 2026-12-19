# Scoped backend API checks

The `api run` lane executes a short, operator-authored HTTP response plan against
one allowed origin. It binds the plan to the selected scope and signed APK
hash, stores full exchanges as restricted local evidence, and returns bounded
result metadata. It does not discover API routes or declare a vulnerability.
An assertion mismatch is a candidate for manual review.

## Prepare the scope and plan

Start with [the example plan](../configs/api-plan.example.json) as a template
and keep your filled plan outside the public checkout. The example is not
runnable as written: replace the all-zero `artifact_sha256` with the SHA-256
of the approved signed APK, `scope_id` with the exact ID in your scope JSON,
`base_url` and paths with the authorized test API, and expected statuses with
the intended behavior. The scope JSON must identify the same signed APK and
package, include the API hostname in `allowed_hosts`, and set an `evidence_root`
outside every Git checkout. The sample's `127.0.0.1` refers to the **Mac running the
harness**, not the Android emulator. The API lane verifies the APK file but
does not need a running Android device; the current shared scope schema still
requires `device_serial` and a valid `workflow_path`.

The plan has `schema_version: 1`, `scope_id`, `artifact_sha256`, `base_url`, and
1 to 20 `cases`. Each case has a unique lowercase `id`, one of `GET`, `POST`,
`PUT`, `PATCH`, `DELETE`, a bounded absolute `path` without a query string or
fragment, and `expect_status` from 100 to 599. Optional fields are `headers`,
`json_body`, `expect_json`, `response_decode`, and `timeout_seconds` (1 to 15,
default 5). `expect_json` maps up to eight fixed JSON pointers to scalar values.
Both HTTP status and every declared JSON assertion must match for `PASS`.
Put test credentials
and tokens in environment variables, never in the plan, path, prompt, or MCP
arguments. A sensitive header uses an `env` reference and optional prefix;
for example, `"Authorization": {"env": "HARNESS_TEST_API_TOKEN", "prefix":
"Bearer "}`. Sensitive JSON body fields also require `{"env": "NAME"}`.
The plan is capped at 64 KiB, resolved JSON request bodies at 16 KiB, and
responses at 128 KiB, and recorded response headers at 64 entries/16 KiB.

For an API that wraps an inner JSON response in a Base64 encoded, UTF-8 XOR
string, a case may specify a bounded decoder before evaluating `expect_json`:

```json
{
  "expect_status": 200,
  "expect_json": {"/status/code": 403},
  "response_decode": {
    "kind": "base64_utf8_xor_json",
    "field": "/enc_data",
    "key_env": "HARNESS_TEST_RESPONSE_KEY"
  }
}
```

The key is read from the named environment variable and is never returned in
CLI/MCP results. This transform handles only that exact envelope; other
encodings need separately reviewed adapters. Invalid or ambiguous JSON, a
missing encoded field, or an undecodable response yields `INCONCLUSIVE`.

The origin must exactly use a host in the scope's `allowed_hosts`. Plain HTTP
is allowed only on loopback; other hosts require HTTPS. Redirects are not
followed, and environment/system HTTP proxies are disabled. A redirect status
can itself be asserted. The plan cannot add a new destination through a query,
fragment, or path traversal. Restrict DNS and local networking separately if
the approved host resolves outside the intended environment.

## Run on macOS

Follow [macOS setup](MACOS.md) for Python, the Android SDK tools needed to
inspect the APK, and the project virtual environment. Set the environment
variables referenced by your scope or plan in the local process, using a
dedicated test credential from your secret manager. The following paths are
examples; use your private scope and plan files:

```bash
cd "$HOME/mobile-security-harness"
export HARNESS_DEVICE_SERIAL="emulator-5554"
export HARNESS_EVIDENCE_ROOT="$HOME/Library/Application Support/mobile-security-harness/evidence"
# Export HARNESS_TEST_API_TOKEN from your secret manager into this shell.
.venv/bin/python -B -m harness api run \
  --config "$HOME/mobile-harness-private/scope.json" \
  --plan "$HOME/mobile-harness-private/api-plan.json"
```

The CLI validates and resolves every case before sending the first request.
It prints a JSON summary and exits `0` only if all declared response
assertions pass, and `2` if any assertion fails or is inconclusive. An invalid
plan, mismatched APK, or missing environment variable stops before requests.
An evidence write failure during execution can still leave a partial run;
inspect restricted evidence before retrying a plan with state-changing methods.

## Claude Code or Claude Desktop MCP

Bind the same private plan when starting the local MCP server. Claude's
`api_run` tool takes **no arguments**, so it cannot choose a different URL,
request body, or token at call time. It can be called once per MCP server
session; restart the server for another run. The scope values and plan digest
are frozen at server startup; a changed plan file is rejected before requests.
For Claude Code on Mac, register
a separate local server from Terminal:

```bash
cd "$HOME/mobile-security-harness"
HARNESS_DIR="$PWD"
claude mcp add --scope local \
  --env "PYTHONPATH=$HARNESS_DIR" \
  --env "ANDROID_SDK_ROOT=$HOME/Library/Android/sdk" \
  --env "HARNESS_DEVICE_SERIAL=emulator-5554" \
  --env "HARNESS_EVIDENCE_ROOT=$HOME/Library/Application Support/mobile-security-harness/evidence" \
  --transport stdio mobile-harness-api -- \
  "$HARNESS_DIR/.venv/bin/python" -B -m harness mcp serve \
  --config "$HOME/mobile-harness-private/scope.json" \
  --api-plan "$HOME/mobile-harness-private/api-plan.json"
claude mcp get mobile-harness-api
```

Launch Claude Code from a shell that already has the test token in its
environment. Do not put the token value in `--env` flags; those values are
saved in Claude's local MCP configuration. In Claude Desktop, add the same
`"--api-plan", "/Users/YOU/mobile-harness-private/api-plan.json"` pair to
the server's `args` array in the [Desktop configuration](CLAUDE.md), and
arrange private environment delivery to that process before calling
`api_run`. The startup `--config` is required in both clients. Use `capabilities`
to confirm `api_run` is enabled, then call `api_run` with `{}`.

## Read results and protect evidence

`PASS` means the observed HTTP status and any declared JSON fields match the
plan. `FAIL` means an assertion differs; it is a review candidate, not proof
of unauthorized access without checking the account context. `INCONCLUSIVE`
covers transport failure, response decode failure, or a response above the
capture limit. Every result has `security_verdict: null`. The lane
does not automatically mark BOT/MASVS controls or merge its results into the
mobile app gate.

The returned summary includes status codes, JSON pointer match flags, and
response body sizes,
evidence IDs, the plan hash, and a local summary path under
`evidence_root/api-runs/`. Bounded request/response headers and bodies, including
resolved test tokens, are stored **without redaction** under
`evidence_root/restricted/`. Successfully decoded bodies and raw response body hashes are stored there too.
On macOS/Linux, restricted files are created with
owner-only permissions; this is not encryption at rest. The command rejects
evidence roots inside Git checkouts. Keep that root outside shared folders, restrict
host access, and use the harness retention workflow after review. The API
lane does not verify installed APK bytes, discover routes, run a
browser or app flow, or perform an exhaustive server-side assessment.
