# Remaining implementation tasks

Current status (22 December 2026): hosted Mac build/MCP/dashboard and 203 offline tests (one skipped) passed on both architectures at commit `37aee4c`. Direct MCP action transport passed on dedicated Windows and hosted Intel Mac synthetic emulators; the Intel Mac client suite also produced its expected secure PASS, insecure FAIL, and blocked INCONCLUSIVE outcomes. The user's Mac, Apple Silicon emulator, and active Codex-agent tool calls remain unverified. See [validation](docs/VALIDATION.md).

- [x] Create source-controlled synthetic Android lab app and build it with local SDK tools.
- [x] Implement scoped APK identity, explicit ADB serial/lease, UI hierarchy replay, attempt-scoped log evaluation, managed evidence, coverage and reports.
- [x] Import and checksum-pin official MASVS v2.1.0 release asset with online verification option.
- [x] Add narrow signed-APK compiled-manifest flag checks with a policy file; three lab flag assertions passed.
- [x] Validate fixture secure/insecure/blocked cases, core evidence/coverage contracts, bounded typed agent replay, and MCP stdio contract.
- [x] Complete live UI/log/evaluator/report path on an isolated unlocked lab emulator; record secure PASS, insecure FAIL, deliberate BLOCKED, screenshots, and run ID.
- [x] Build separately signed synthetic provider/helper APKs and validate an ordinary-UID ContentProvider probe on emulator-5582: secure PASS, insecure FAIL, blocked INCONCLUSIVE under a separate 2/3 verified plan.
- [x] Revalidate provider/helper identity and managed trace/screenshot evidence at report time; six focused tests and a rebuilt emulator report passed.
- [x] Add provider checkpoints, `platform-resume`, cancellation, and interrupted-attempt recording; eight focused tests and an emulator cancel/resume path passed. Resume rejects frozen scope/identity drift and runs pending cases only.
- [ ] Add automatic provider disconnect recovery and safe stale-lease review after forced termination; pre-checkpoint provider runs cannot be resumed.
- [x] Add atomic run checkpoints, explicit resume of pending lab cases, cancellation and interrupted-attempt history, and cleanup-error recording; eight recovery tests and one post-change full emulator run passed.
- [ ] Add automatic disconnect recovery and safe stale-lease review after forced termination.
- [x] Validate Appium 4/UiAutomator2 locally with project-local pinned Node packages and an emulator UI session. The W3C client has both fake-server contract and emulator transport validation; Appium is not yet the security assertion runner.
- [ ] Complete active MCP action through a real Codex agent session and evaluate an external provider only with permitted data transfer. Codex read-only MCP calls and a separate direct MCP synthetic Activity action were validated; neither creates a model-result PASS.
- [x] Add MobSF v4.6.9 local JSON candidate import and opt-in private REST client; validate the contract with fixtures and a fake server, without assigning PASS.
- [x] Add `tools` CLI and 19-tool MCP registry for scoped MobSF/MSRF static scans, Mobix traffic import, synthetic Appium/Frida observation, API assertions, and sanitized external-tool metadata. Claude Code connected to the local stdio server in an isolated Windows test; Mac Claude Desktop remains untested.
- [x] Assess MobSF, Appium, Frida, Objection, drozer, and RMS by documented coverage and integration fit; record an evidence-based adoption order without claiming a detection benchmark.
- [ ] Run the scoped MobSF path against a real private service with the signed synthetic APK; a separate signed DVBA lab APK service scan completed, with scanner candidates retaining a null verdict.
- [ ] Run the scoped Appium wrapper against the synthetic lab on a selected emulator and verify its observation inventory; current live validation covers only the lower-level W3C transport.
- [ ] Validate the MobSF client against a real approved private service/authorized APK and integrate independently validated candidates into managed evidence and assessment tasks.
- [x] Add a bounded Frida observer contract for the synthetic log app; four fixture tests passed, with no security verdict.
- [ ] Establish a device-authorized Frida server channel and validate a live hook before using instrumentation observations; two bounded emulator attach attempts failed before hook readiness.
- [ ] Expand registered storage/crypto/auth/network/platform/code/resilience/privacy tests with secure/insecure/blocked lab ground truth, starting with another controlled lab family.
- [x] Integrate three narrow static checks into managed evidence, artifact-level execution units, append-only attempts, and report-time revalidation. Signed lab APK run `08437241-d1b1-4c14-9cc1-a0bbdbc28e19` gave 3/3 verified PASS under a three-flag-only gate.
- [x] Import pinned MASTG/MASWE/profile metadata with explicit cross-release relationship status and full unparsed detail export. Add a conservative lab applicability plan that leaves all 394 obligations UNKNOWN/NOT_ASSESSED.
- [ ] Build reviewed app-specific assessment questions, evidence obligations, and applicability decisions for a real target.
- [ ] Build separate FULL/NO_PROTECTION target lanes with actual APKs, build-difference manifest, CI provenance if available, equivalent workflows, and unresolved-generalization rules.
- [ ] Add backend/manual/architecture/specialist review paths and optional official BOT module only when a real assessment requires it.
- [x] Add an unexecuted Bitbucket example separating offline tests from a manual self-hosted Windows device job.
- [x] Add a read-only loopback dashboard with revalidated run summaries and metadata-only evidence links; targeted tests passed.
- [x] Add explicit, preview-first managed evidence retention with paired original/derivative retirement and report-time verdict revocation; focused API and CLI tests passed.
- [ ] Complete independent runtime acceptance of device-changing commands and every advertised integration on the target app; CLI help/read-only checks and lab emulator run were independently reviewed.
- [x] Verify editable packaging and `mobile-harness.exe` from an identical source copy on a local filesystem; direct F: editable install remains host-stalled.
