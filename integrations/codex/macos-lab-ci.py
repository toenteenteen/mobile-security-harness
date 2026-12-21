"""Run and verify the source-controlled Android lab on a selected CI emulator.

This script is used only after the pinned emulator action boots a fresh AVD.
It installs the selected synthetic APK, keeps all evidence under RUNNER_TEMP,
and prints bounded result metadata rather than raw app logs.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from harness.artifact import inspect_apk, verify_installed_apk
from harness.config import load_config
from harness.device import ADBDevice
from harness.evidence import require_non_git_evidence_root


EXPECTED = {
    "secure": ("COMPLETED", "PASS"),
    "insecure": ("COMPLETED", "FAIL"),
    "blocked": ("BLOCKED", "INCONCLUSIVE"),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def main() -> int:
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    sdk = Path(os.environ["ANDROID_SDK_ROOT"]).resolve()
    serial = os.environ["ANDROID_SERIAL"]
    require(bool(re.fullmatch(r"emulator-[0-9]{4,5}", serial)),
            "The emulator action did not select one exact emulator serial")
    require((sdk / "platform-tools" / "adb").is_file(), "Android SDK adb is unavailable")
    os.environ["ANDROID_HOME"] = str(sdk)

    device = ADBDevice(serial)
    snapshot = device.snapshot()
    qemu = device.command("shell", "getprop", "ro.kernel.qemu").decode().strip()
    require(snapshot.emulator and qemu == "1" and snapshot.api_level == "31",
            "Selected device is not the expected API 31 Android emulator")

    apk = (temp / "harness-built-apks" / "log" / "harness-lab.apk").resolve()
    workflow = (workspace / "workflows" / "lab.json").resolve()
    scope_path = temp / "codex-dynamic-scope.json"
    evidence = temp / "codex-dynamic-evidence"
    require_non_git_evidence_root(evidence)
    scope = {
        "scope_id": "codex-synthetic-dynamic-ci",
        "authorization": "Source-controlled synthetic APK on the CI-selected emulator",
        "artifact_path": str(apk),
        "package_id": "com.example.harnesslab",
        "build_variant": "LAB",
        "device_serial": serial,
        "allowed_packages": ["com.example.harnesslab"],
        "allowed_hosts": ["lab.example.invalid"],
        "workflow_path": str(workflow),
        "evidence_root": str(evidence),
    }
    scope_path.write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")
    config = load_config(scope_path)
    artifact = inspect_apk(config.artifact_path)
    require(artifact.signature_verified and artifact.package_id == config.package_id,
            "Synthetic APK signature or package does not match the CI scope")

    command = [sys.executable, "-B", "-m", "harness", "run", "--config",
               str(scope_path), "--suite", "client_side", "--install"]
    try:
        run = subprocess.run(command, cwd=workspace, capture_output=True,
                             text=True, timeout=420, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Synthetic client suite exceeded seven minutes") from exc
    require(run.returncode == 2,
            f"Synthetic client suite returned {run.returncode}; stderr={run.stderr[-700:]}")
    try:
        result = json.loads(run.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Synthetic client suite returned invalid JSON: {run.stdout[-300:]}") from exc

    require(result.get("status") == "COMPLETED" and result.get("run_error") is None,
            "Synthetic client suite did not complete every selected case")
    require(result.get("source_kind") == "EMULATOR"
            and result.get("device", {}).get("serial") == serial,
            "Synthetic client suite observed a different device")
    require(result.get("artifact", {}).get("sha256") == artifact.sha256,
            "Synthetic client suite observed a different APK")
    require(result.get("installed_identity", {}).get("verified") is True,
            "Installed APK identity was not verified")

    attempts = result.get("attempts", [])
    require([item.get("case") for item in attempts] == list(EXPECTED),
            "Synthetic client suite omitted or reordered a case")
    observed = {}
    for item in attempts:
        case = item["case"]
        pair = (item.get("execution_state"), item.get("verdict"))
        require(pair == EXPECTED[case], f"Unexpected {case} execution state or verdict: {pair}")
        require(item.get("installed_identity_before", {}).get("verified") is True
                and item.get("installed_identity_after", {}).get("verified") is True,
                f"Installed APK identity was not verified around {case}")
        require(item.get("workflow", {}).get("completed") is True
                and item.get("trace_evidence_id"),
                f"Selected UI workflow or trace did not complete for {case}")
        if case != "blocked":
            require(bool(item.get("log_evidence_id")), f"Missing {case} log evidence")
        observed[case] = {"execution_state": pair[0], "verdict": pair[1]}

    report = result.get("report", {})
    counts = report.get("coverage", {})
    for key, expected in (("passing_outcomes", 1), ("failing_outcomes", 1),
                          ("blocked_units", 1), ("verified_outcomes", 2)):
        require(counts.get(key) == expected, f"Unexpected report count {key}")
    gate = report.get("gate", {})
    require(gate.get("ready") is False and gate.get("exit_code") == 2,
            "Synthetic insecure/blocked controls must keep the report gate NOT READY")

    post = verify_installed_apk(device.adb, serial, config.package_id, artifact)
    require(post.get("verified") is True
            and post.get("observed_sha256") == artifact.sha256,
            "Installed synthetic APK changed after the suite")
    print(json.dumps({"macos_dynamic_lab": "PASS", "run_id": result["run_id"],
                      "device_serial": serial, "api_level": snapshot.api_level,
                      "artifact_sha256": artifact.sha256, "cases": observed,
                      "verified_outcomes": counts["verified_outcomes"],
                      "report_gate": "NOT_READY_EXPECTED"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
