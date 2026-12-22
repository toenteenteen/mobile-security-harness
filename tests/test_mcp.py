"""MCP handshake, typed tool listing, and stdio wire-format tests."""

from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import unittest

from harness.mcp_server import MCPServer, serve_stdio


ROOT = Path(__file__).resolve().parents[1]


def request(request_id, method, params=None):
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}


class MCPTests(unittest.TestCase):
    def test_handshake_lists_scoped_typed_tools(self):
        server = MCPServer()
        premature = server.handle(request(1, "tools/list"))
        self.assertEqual(premature["error"]["code"], -32000)
        hello = server.handle(request(2, "initialize", {"protocolVersion": "2025-11-25",
                                                        "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}))
        self.assertEqual(hello["result"]["protocolVersion"], "2025-11-25")
        self.assertIsNone(server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        listed = server.handle(request(3, "tools/list"))["result"]["tools"]
        self.assertEqual(len(listed), 19)
        self.assertTrue({"tool_observations", "mobsf_scan", "frida_observe", "appium_observe", "api_run"}
                        <= {tool["name"] for tool in listed})
        self.assertTrue(all(tool["inputSchema"]["additionalProperties"] is False for tool in listed))

    def test_registered_catalog_query_and_unregistered_call(self):
        server = MCPServer()
        server.handle(request(1, "initialize", {"protocolVersion": "2025-11-25"}))
        server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"})
        good = server.handle(request(2, "tools/call", {"name": "catalog_query", "arguments": {"query": "MASVS-STORAGE-1"}}))
        self.assertFalse(good["result"]["isError"])
        content = json.loads(good["result"]["content"][0]["text"])
        self.assertEqual(content["entries"][0]["identifier"], "MASVS-STORAGE-1")
        denied = server.handle(request(3, "tools/call", {"name": "shell", "arguments": {"cmd": "whoami"}}))
        self.assertTrue(denied["result"]["isError"])

    def test_malformed_list_cursor_returns_protocol_error_and_server_continues(self):
        messages = [
            request(1, "initialize", {"protocolVersion": "2025-11-25"}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request(2, "tools/list", {"cursor": []}),
            request(3, "tools/list"),
        ]
        output = BytesIO()
        serve_stdio(stdin=BytesIO(b"".join(json.dumps(item).encode() + b"\n" for item in messages)),
                    stdout=output)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(replies), 3)
        self.assertEqual(replies[1]["id"], 2)
        self.assertEqual(replies[1]["error"]["code"], -32602)
        self.assertEqual(replies[2]["id"], 3)
        self.assertEqual(len(replies[2]["result"]["tools"]), 19)

    def test_stdio_json_lines_are_protocol_only(self):
        messages = [
            request(1, "server/discover"),
            request(2, "initialize", {"protocolVersion": "2025-11-25"}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request(3, "tools/call", {"name": "capabilities", "arguments": {}}),
        ]
        raw = b"".join(json.dumps(message).encode() + b"\n" for message in messages)
        output = BytesIO()
        serve_stdio(stdin=BytesIO(raw), stdout=output)
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 3)
        parsed = [json.loads(line) for line in lines]
        self.assertEqual(parsed[0]["error"]["code"], -32601)
        self.assertEqual(parsed[1]["result"]["serverInfo"]["name"], "mobile-security-harness")
        self.assertFalse(parsed[2]["result"]["isError"])

    def test_subprocess_implements_real_stdio_transport(self):
        messages = [request(1, "initialize", {"protocolVersion": "2025-11-25"}),
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    request(2, "tools/list")]
        payload = b"".join(json.dumps(message).encode() + b"\n" for message in messages)
        process = subprocess.run([sys.executable, "-B", "-m", "harness.mcp_server"],
                                 input=payload, capture_output=True, cwd=ROOT, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        responses = [json.loads(line) for line in process.stdout.splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertEqual(len(responses[1]["result"]["tools"]), 19)


if __name__ == "__main__":
    unittest.main()
