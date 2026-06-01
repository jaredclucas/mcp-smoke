from __future__ import annotations

from io import BytesIO
import json
import re
from typing import BinaryIO, Any

MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_BYTES = 64 * 1024
MAX_HEADERS = 64
_CONTENT_LENGTH = re.compile(r"^[0-9]+$")


def encode_message(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body


def _readline(stream: BinaryIO) -> bytes:
    line = stream.readline(MAX_HEADER_LINE_BYTES + 1)
    if line == b"":
        raise EOFError("stream closed while reading MCP frame header")
    if len(line) > MAX_HEADER_LINE_BYTES:
        raise ValueError("MCP frame header line is too large")
    return line


def _parse_content_length(value: str, max_frame_bytes: int) -> int:
    if not _CONTENT_LENGTH.fullmatch(value):
        raise ValueError("Content-Length must be a non-negative decimal integer")
    length = int(value)
    if length > max_frame_bytes:
        raise ValueError(f"MCP frame body is too large: {length} bytes")
    return length


def read_message(source: bytes | BinaryIO, max_frame_bytes: int = MAX_FRAME_BYTES) -> dict[str, Any]:
    stream: BinaryIO
    if isinstance(source, bytes):
        stream = BytesIO(source)
    else:
        stream = source

    headers: dict[str, str] = {}
    header_bytes = 0
    while True:
        line = _readline(stream)
        header_bytes += len(line)
        if header_bytes > MAX_HEADER_BYTES:
            raise ValueError("MCP frame headers are too large")
        if line in (b"\r\n", b"\n"):
            break
        if len(headers) >= MAX_HEADERS:
            raise ValueError("MCP frame has too many headers")
        text = line.decode("ascii", errors="replace").strip()
        if ":" not in text:
            raise ValueError(f"bad MCP header line: {text!r}")
        key, value = text.split(":", 1)
        headers[key.lower()] = value.strip()

    if "content-length" not in headers:
        raise ValueError("missing Content-Length header")
    length = _parse_content_length(headers["content-length"], max_frame_bytes)
    body = stream.read(length)
    if len(body) != length:
        raise EOFError(f"wanted {length} MCP body bytes, got {len(body)}")
    message = json.loads(body.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("MCP message body must be a JSON object")
    return message
