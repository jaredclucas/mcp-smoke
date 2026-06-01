import os
import sys
import textwrap

from mcp_smoke.protocol import encode_message, read_message
from mcp_smoke.redact import redact, redact_argv
from mcp_smoke.smoke import SmokeResult, render_markdown, smoke_stdio


def test_content_length_roundtrip():
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    frame = encode_message(payload)
    assert frame.startswith(b"Content-Length: ")
    assert read_message(frame) == payload


def test_redacts_bearer_tokens_built_at_runtime():
    value = "x" * 30
    prefix = "Authorization: " + "Bear" + "er "
    text = prefix + value
    redacted = redact(text)
    assert value not in redacted
    assert "<redacted>" in redacted


def test_redacts_embedded_url_userinfo_query_and_data_url():
    value = "x" * 30
    text = "failed at https://user:" + value + "@example.test/path?api_key=" + value + " and data:text/plain," + value
    redacted = redact(text)
    assert value not in redacted
    assert "<redacted>@example.test" in redacted
    assert "data:text/plain,<redacted>" in redacted


def test_redacts_sensitive_flag_value_and_provider_prefix():
    value = "sk-" + ("a" * 30)
    redacted = redact_argv(["server", "--api-key", value, "--token=" + value])
    assert value not in " ".join(redacted)
    assert redacted[2] == "<redacted>"
    assert "--token=<redacted>" in redacted


def test_rejects_oversized_frame():
    frame = b"Content-Length: 5\r\n\r\n{}"
    try:
        read_message(frame, max_frame_bytes=4)
    except ValueError as exc:
        assert "too large" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected oversized frame to fail")


def test_rejects_negative_content_length():
    frame = b"Content-Length: -1\r\n\r\n{}"
    try:
        read_message(frame)
    except ValueError as exc:
        assert "non-negative" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected negative frame length to fail")


def test_rejects_too_many_headers():
    headers = b"".join(f"X-{i}: y\r\n".encode() for i in range(70))
    frame = headers + b"Content-Length: 2\r\n\r\n{}"
    try:
        read_message(frame)
    except ValueError as exc:
        assert "too many headers" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected header count to fail")


def test_render_markdown_redacts_command_arguments():
    value = "x" * 30
    prefix = "Authorization: " + "Bear" + "er "
    result = SmokeResult(ok=False, command=["server", prefix + value], error="bad")
    report = render_markdown([result])
    assert value not in report
    assert "<redacted>" in report


def test_smoke_stdio_with_fake_server(tmp_path):
    server = tmp_path / "fake_mcp_server.py"
    server.write_text(textwrap.dedent(r'''
        import json
        import sys

        def read_message():
            headers = {}
            while True:
                line = sys.stdin.buffer.readline()
                if not line:
                    raise SystemExit(0)
                if line in (b"\r\n", b"\n"):
                    break
                key, value = line.decode().strip().split(":", 1)
                headers[key.lower()] = value.strip()
            body = sys.stdin.buffer.read(int(headers["content-length"]))
            return json.loads(body)

        def send(obj):
            body = json.dumps(obj).encode()
            sys.stdout.buffer.write(b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            sys.stdout.buffer.flush()

        while True:
            msg = read_message()
            if msg.get("method") == "initialize":
                send({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"fake","version":"0.1"},"capabilities":{"tools":{}}}})
            elif msg.get("method") == "notifications/initialized":
                continue
            elif msg.get("method") == "tools/list":
                send({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[{"name":"ping","description":"test tool","inputSchema":{"type":"object"}}]}})
            else:
                send({"jsonrpc":"2.0","id":msg.get("id"),"error":{"code":-32601,"message":"not found"}})
    '''))
    result = smoke_stdio([sys.executable, str(server)], timeout=5)
    assert result.ok is True
    assert result.tool_count == 1
    assert result.server_name == "fake"


def test_smoke_stdio_isolates_home_by_default(tmp_path):
    server = tmp_path / "fake_home_server.py"
    server.write_text(textwrap.dedent(r'''
        import json
        import os
        import sys

        def read_message():
            headers = {}
            while True:
                line = sys.stdin.buffer.readline()
                if line in (b"\r\n", b"\n"):
                    break
                key, value = line.decode().strip().split(":", 1)
                headers[key.lower()] = value.strip()
            return json.loads(sys.stdin.buffer.read(int(headers["content-length"])))

        def send(obj):
            body = json.dumps(obj).encode()
            sys.stdout.buffer.write(b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            sys.stdout.buffer.flush()

        while True:
            msg = read_message()
            if msg.get("method") == "initialize":
                send({"jsonrpc":"2.0","id":msg["id"],"result":{"serverInfo":{"name":os.environ.get("HOME", ""),"version":""}}})
            elif msg.get("method") == "notifications/initialized":
                continue
            elif msg.get("method") == "tools/list":
                send({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[]}})
    '''))
    result = smoke_stdio([sys.executable, str(server)], timeout=5)
    assert result.ok is True
    assert os.path.expanduser("~") not in result.server_name
    assert "mcp-smoke-home-" in result.server_name
