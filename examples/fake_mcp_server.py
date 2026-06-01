from __future__ import annotations

import json
import sys


def read_message() -> dict:
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            raise SystemExit(0)
        if line in (b"\r\n", b"\n"):
            break
        key, value = line.decode("ascii", errors="replace").strip().split(":", 1)
        headers[key.lower()] = value.strip()
    body = sys.stdin.buffer.read(int(headers["content-length"]))
    return json.loads(body)


def send_message(payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
    sys.stdout.buffer.flush()


while True:
    message = read_message()
    method = message.get("method")
    if method == "initialize":
        send_message(
            {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "example-mcp-server", "version": "0.1.0"},
                    "capabilities": {"tools": {}},
                },
            }
        )
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send_message(
            {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {"tools": [{"name": "ping", "description": "Example tool", "inputSchema": {"type": "object"}}]},
            }
        )
    else:
        send_message({"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32601, "message": "method not found"}})
