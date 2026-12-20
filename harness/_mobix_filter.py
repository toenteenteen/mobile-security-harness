"""Exact-host prefilter for a saved mitmproxy capture.

This runs under the Python interpreter that has mitmproxy installed.  It is a
separate process so the core harness does not acquire a runtime dependency on
mitmproxy.  The resulting file contains only flows for the approved hosts.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--hosts-json", required=True)
    parser.add_argument("--max-flows", type=int, default=5000)
    args = parser.parse_args(argv)
    try:
        hosts = json.loads(args.hosts_json)
        if (not isinstance(hosts, list) or not hosts
                or any(not isinstance(host, str) or not host for host in hosts)
                or not 1 <= args.max_flows <= 5000):
            raise ValueError("invalid approved hosts or flow limit")
        allowed = frozenset(hosts)
        from mitmproxy import http
        from mitmproxy.io import FlowReader, FlowWriter

        seen = kept = excluded = non_http = 0
        with args.source.open("rb") as source, args.destination.open("xb") as output:
            writer = FlowWriter(output)
            for flow in FlowReader(source).stream():
                seen += 1
                if seen > args.max_flows:
                    raise ValueError("capture exceeds the 5000-flow limit")
                if not isinstance(flow, http.HTTPFlow) or flow.response is None:
                    non_http += 1
                    continue
                host = flow.request.pretty_host.lower().rstrip(".")
                if host not in allowed:
                    excluded += 1
                    continue
                writer.add(flow)
                kept += 1
        print(json.dumps({"seen": seen, "kept": kept,
                          "excluded": excluded, "non_http": non_http}))
        return 0
    except Exception as exc:
        print(f"Mobix prefilter failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
