"""Exercise one declared synthetic-lab activity through scoped MCP stdio.

The selected emulator must already contain the exact signed lab APK. This
smoke proves bounded action transport and installed identity, not a security
finding or coverage of another app.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
LAB_PACKAGE = "com.example.harnesslab"
LAB_ACTIVITY = f"{LAB_PACKAGE}.MainActivity"


def _exchange(scope: Path, calls: list[tuple[str, dict[str, Any]]]) -> dict[str, dict]:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "synthetic-mcp-action-smoke", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    messages.extend(
        {"jsonrpc": "2.0", "id": index, "method": "tools/call",
         "params": {"name": name, "arguments": arguments}}
        for index, (name, arguments) in enumerate(calls, 3)
    )
    payload = b"".join(json.dumps(item).encode("utf-8") + b"\n" for item in messages)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    run = subprocess.run(
        [sys.executable, "-B", "-m", "harness", "mcp", "serve", "--config", str(scope)],
        input=payload, capture_output=True, cwd=ROOT, env=env,
        timeout=180, check=False,
    )
    if run.returncode:
        raise RuntimeError("Scoped MCP server exited before the action smoke completed")
    try:
        replies = [json.loads(line) for line in run.stdout.splitlines()]
        by_id = {item["id"]: item for item in replies}
        if len(by_id) != len(replies) or set(by_id) != set(range(1, len(calls) + 3)):
            raise ValueError("Unexpected or duplicate MCP response")
        if by_id[1]["result"]["protocolVersion"] != "2025-11-25":
            raise ValueError("MCP protocol negotiation failed")
        names = {item["name"] for item in by_id[2]["result"]["tools"]}
        if not {"scope_validate", "audit_inventory", "component_action"} <= names:
            raise ValueError("Required scoped MCP tools are missing")
        output: dict[str, dict] = {}
        for index, (name, _) in enumerate(calls, 3):
            response = by_id[index]["result"]
            if response["isError"]:
                raise ValueError(f"MCP {name} returned an error")
            content = response["content"]
            if len(content) != 1 or content[0]["type"] != "text":
                raise ValueError(f"MCP {name} returned an invalid content shape")
            value = json.loads(content[0]["text"])
            if not isinstance(value, dict):
                raise ValueError(f"MCP {name} returned a non-object")
            output[name] = value
        return output
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Scoped MCP response was invalid: {exc}") from exc


def _verified_inventory(inventory: dict, digest: str, serial: str) -> None:
    artifact = inventory.get("artifact") or {}
    device = inventory.get("device") or {}
    installed = device.get("installed_identity") or {}
    activities = (inventory.get("components") or {}).get("activities") or []
    declared = [item for item in activities if isinstance(item, dict)
                and item.get("name") == LAB_ACTIVITY and item.get("exported") is True
                and item.get("launchable") is True]
    if (inventory.get("package_id") != LAB_PACKAGE
            or artifact.get("sha256") != digest
            or artifact.get("signature_verified") is not True
            or device.get("state") != "VERIFIED"
            or device.get("serial") != serial
            or device.get("emulator") is not True
            or installed.get("verified") is not True
            or installed.get("observed_sha256") != digest
            or len(declared) != 1
            or inventory.get("security_verdict", "missing") is not None):
        raise RuntimeError("Signed lab APK, selected emulator, or declared activity is not verified")


def _verified_action(action: dict, digest: str, serial: str) -> None:
    """Reject a completed receipt for any action other than this exact lab Activity."""
    expected_target_hash = hashlib.sha256(LAB_ACTIVITY.encode("utf-8")).hexdigest()
    if (action.get("source_kind") != "LIVE_DEVICE_ACTION"
            or action.get("kind") != "activity"
            or action.get("target_display") != LAB_ACTIVITY
            or action.get("target_sha256") != expected_target_hash
            or action.get("execution_state") != "COMPLETED"
            or action.get("postcondition_kind") != "PACKAGE_FOREGROUND_AND_ACTIVITY_RESOLUTION"
            or action.get("postcondition_observed") is not True
            or action.get("foreground_after") != "IN_SCOPE"
            or action.get("intent_resolution") != "MATCHED"
            or action.get("package_id") != LAB_PACKAGE
            or action.get("device_serial") != serial
            or action.get("artifact_sha256") != digest
            or action.get("security_verdict", "missing") is not None):
        raise RuntimeError("Declared lab activity action did not meet the bounded postcondition")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True, type=Path,
                        help="Private scope for an installed source-controlled synthetic lab APK")
    args = parser.parse_args()

    from harness.artifact import inspect_apk
    from harness.config import load_config

    scope_path = args.scope.resolve(strict=True)
    scope_bytes = scope_path.read_bytes()
    config = load_config(scope_path)
    if (config.package_id != LAB_PACKAGE or config.build_variant != "LAB"
            or config.allowed_packages != (LAB_PACKAGE,)
            or config.workflow_path != (ROOT / "workflows" / "lab.json").resolve()):
        raise RuntimeError("Dynamic MCP smoke accepts only the source-controlled synthetic lab scope")
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != LAB_PACKAGE or not artifact.signature_verified:
        raise RuntimeError("Selected synthetic APK identity is invalid")
    digest = artifact.sha256

    before = _exchange(scope_path, [("scope_validate", {}), ("audit_inventory", {})])
    scope = before["scope_validate"]
    if (scope.get("valid") is not True or scope.get("package_id") != LAB_PACKAGE
            or scope.get("artifact_sha256") != digest
            or scope.get("device_serial") != config.device_serial
            or scope.get("security_verdict", "missing") is not None):
        raise RuntimeError("MCP scope did not match the selected signed lab APK")
    _verified_inventory(before["audit_inventory"], digest, config.device_serial)
    if scope_path.read_bytes() != scope_bytes:
        raise RuntimeError("Scope changed before the active MCP call")

    after = _exchange(scope_path, [
        ("component_action", {"kind": "activity", "target": LAB_ACTIVITY,
                              "expected_artifact_sha256": digest}),
        ("audit_inventory", {}),
    ])
    action = after["component_action"]
    _verified_action(action, digest, config.device_serial)
    _verified_inventory(after["audit_inventory"], digest, config.device_serial)
    if hashlib.sha256(scope_path.read_bytes()).digest() != hashlib.sha256(scope_bytes).digest():
        raise RuntimeError("Scope changed during the MCP dynamic smoke")
    print(json.dumps({"mcp_dynamic": "PASS", "scope_valid": True,
                      "device_identity": "VERIFIED_BEFORE_AND_AFTER",
                      "action": "DECLARED_LAB_ACTIVITY", "execution_state": "COMPLETED",
                      "artifact_sha256": digest, "security_verdict": None}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
