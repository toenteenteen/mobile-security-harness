"""Offline stdio MCP smoke: no APK, SDK, ADB device, or model account required."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", type=Path, help="Optional signed APK scope for read-only inventory")
    args = parser.parse_args()
    scope = args.scope.resolve() if args.scope else None
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "codex-setup-smoke", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "capabilities", "arguments": {}}},
    ]
    if scope:
        for request_id, name in enumerate(("scope_validate", "artifact_inventory", "audit_inventory"), 4):
            messages.append({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                             "params": {"name": name, "arguments": {}}})
    payload = b"".join(json.dumps(message).encode("utf-8") + b"\n" for message in messages)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    command = [sys.executable, "-B", "-m", "harness", "mcp", "serve"]
    if scope:
        command.extend(("--config", str(scope)))
    run = subprocess.run(
        command, input=payload, capture_output=True, cwd=ROOT, env=env,
        timeout=60 if scope else 20, check=False,
    )
    if run.returncode:
        raise RuntimeError(f"MCP server exited {run.returncode}: "
                           f"{run.stderr.decode('utf-8', 'replace')[:300]}")
    replies = [json.loads(line) for line in run.stdout.splitlines()]
    by_id = {item.get("id"): item for item in replies if "id" in item}
    expected_ids = {1, 2, 3, 4, 5, 6} if scope else {1, 2, 3}
    if set(by_id) != expected_ids:
        raise RuntimeError("Unexpected MCP response IDs or extra stdout output")
    if by_id[1].get("result", {}).get("protocolVersion") != "2025-11-25":
        raise RuntimeError("MCP initialize failed")
    tools = by_id[2].get("result", {}).get("tools", [])
    if len(tools) != 19:
        raise RuntimeError(f"Expected 19 registered MCP tools, got {len(tools)}")
    called = by_id[3].get("result", {})
    if called.get("isError"):
        raise RuntimeError("MCP capabilities call failed")
    capability = json.loads(called["content"][0]["text"])
    if capability.get("scope_bound") is not bool(scope) or capability.get("security_verdict") is not None:
        raise RuntimeError("MCP capability response disagrees with the selected scope")
    result = {"mcp_protocol": "PASS", "tool_count": len(tools),
              "scope_bound": bool(scope), "security_verdict": None}
    if scope:
        checked = []
        for request_id in (4, 5, 6):
            response = by_id[request_id].get("result", {})
            if response.get("isError"):
                raise RuntimeError(f"Scoped read-only MCP call {request_id} failed")
            checked.append(json.loads(response["content"][0]["text"]))
        scope_result, artifact_result, audit_result = checked
        digest = scope_result.get("artifact_sha256")
        if (scope_result.get("valid") is not True
                or not artifact_result.get("artifact", {}).get("signature_verified")
                or artifact_result["artifact"].get("sha256") != digest
                or audit_result.get("artifact", {}).get("sha256") != digest
                or audit_result.get("security_verdict") is not None):
            raise RuntimeError("Scoped APK identity or audit result did not agree")
        result.update({"scope_valid": True, "artifact_sha256": digest,
                       "device_state": audit_result.get("device", {}).get("state")})
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
