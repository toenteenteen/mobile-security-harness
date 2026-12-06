# First authorized target assessment: required inputs

The runnable security suite currently accepts only the source-controlled synthetic Android lab app. Supplying target files does not turn the lab assertions into target tests. The following inputs are the minimum needed to build and validate a first target-specific lane.

1. **Scope and authorization:** a scope record naming the organization-owned Android package IDs, authorized build variants, permitted test devices and helpers, UAT hosts, allowed operations, and evidence-retention owner. An authorization label is a record pointer, not a credential.
2. **Artifacts and provenance:** the actual FULL and NO_PROTECTION APKs (or a defined split set for a new adapter), CI/source attestations if available, signer expectations, and a reviewed build-difference manifest. Document package aliases, endpoints, dependencies, logging, debug options, pinning, cryptography wrappers, obfuscation, RASP, and attestation changes. Matching version strings alone do not establish equivalence.
3. **Safe UAT journeys:** synthetic accounts for each relevant role, secret-store or environment references, approved backend endpoints, test data, expected login/logout/sensitive-screen states, and cleanup rules. Do not place credentials in JSON or the repository.
4. **Device and policy:** an explicit unlocked dedicated Android serial, OS/API/security state, any approved instrumentable profile, and the app's threat model and assessment policy. Specify which controls and test conditions apply; unknown applicability remains open.

Optional inputs depend on selected tests: a private MobSF endpoint, a compatible Frida environment, controlled TLS/proxy certificates and hosts, or a model provider with explicit data-transfer policy. Deterministic lab testing needs none of these. A physical device, root state, credential, endpoint, or model key cannot be inferred from the presence of a local tool.

Start intake with `python -B -m harness onboard --artifacts PATH --output PATH_TO_PROPOSAL.json`, inspect each APK with `artifact inspect`, compare the two observed identities with `artifact compare`, and validate a reviewed scope file with `scope validate`. These commands do not execute a target security suite. The target lane needs registered workflows, narrow evaluators, managed evidence contracts, and a frozen applicability plan before a target PASS/FAIL can be reported.

The first target report must distinguish underlying weakness, reproduction on each build, mitigation, remediation, and production applicability. Any unresolved provenance, build difference, backend condition, or missing observation must remain explicit rather than becoming a PASS or N/A.
