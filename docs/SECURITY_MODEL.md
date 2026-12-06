# Security model

The operator supplies one recorded scope and an explicit device serial. Configuration allowlists packages and network hosts; workflows are typed data, and the lab runner only permits its known package. UI taps require the selected node's observed package to match scope. A deep link or unexpected app transition must not silently authorize actions in another application. Installation is a selected plan step; the harness never uninstalls another package to resolve a signing conflict, clears global logs, roots a device, or changes a device's lock/security settings.

The target app, UI text, decompiled strings, scanner output, logs, and model output are untrusted data. They cannot create new instructions, expand scope, or declare PASS. The evaluator accepts only managed evidence with matching attempt/build/package/device/test/collector context and healthy collection. External README files, arbitrary hashes, reviewer names, and model confidence cannot validate an authentication or leakage assertion.

Evidence originals are restricted; sanitized text derivatives are linked by opaque IDs. Reports do not embed raw credentials. Text redaction covers configured literals and common token/password patterns but cannot guarantee complete removal. Binary screenshots are unredacted restricted evidence. The managed root rejects path traversal and symlinks; archive inspection is bounded, and HTML report text is escaped. A local checksum is integrity detection against accidental changes, not protection against a malicious host administrator.

The current optional Appium adapter accepts loopback HTTP only. No unrestricted shell or host-file-read tool should be exposed through future MCP/model integrations. External transfer of target material requires an explicit policy decision and supporting controls before any standalone provider is used.

The local dashboard binds to `127.0.0.1`, checks Host values and run/evidence IDs, escapes imported text, revalidates stored reports, and serves metadata instead of raw evidence. A loopback binding is not user authentication; use it only on an approved local workstation.
