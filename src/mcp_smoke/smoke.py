from __future__ import annotations

from dataclasses import dataclass, asdict
import json
import os
import queue
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .protocol import encode_message, read_message
from .redact import redact, redact_argv

SAFE_ENV_KEYS = {"PATH", "USER", "LANG", "LC_ALL", "TERM", "SHELL"}
MAX_STDERR_BYTES = 8192
MAX_FIELD_CHARS = 200
MAX_TOOLS_REPORTED = 50


def _clean_text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    text = redact(str(value or ""))
    text = "".join(char if char == "\n" or char == "\t" or ord(char) >= 32 else "�" for char in text)
    return text[:limit] + ("…" if len(text) > limit else "")


def redact_command(command: list[str]) -> list[str]:
    return redact_argv(command)


@dataclass
class SmokeResult:
    ok: bool
    command: list[str]
    server_name: str = ""
    server_version: str = ""
    tool_count: int = 0
    tools: list[str] | None = None
    error: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["command"] = redact_command(self.command)
        data["server_name"] = _clean_text(data["server_name"])
        data["server_version"] = _clean_text(data["server_version"])
        data["tools"] = [_clean_text(tool) for tool in (data["tools"] or [])]
        data["error"] = _clean_text(data["error"], limit=1000)
        return data


def safe_env(isolated_home: str | None = None) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key in SAFE_ENV_KEYS}
    if isolated_home:
        root = Path(isolated_home)
        for child in ("tmp", "config", "cache", "data"):
            (root / child).mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(root)
        env["TMPDIR"] = str(root / "tmp")
        env["XDG_CONFIG_HOME"] = str(root / "config")
        env["XDG_CACHE_HOME"] = str(root / "cache")
        env["XDG_DATA_HOME"] = str(root / "data")
    else:
        for key, value in os.environ.items():
            if key in {"HOME", "TMPDIR"} or key.startswith("XDG_"):
                env[key] = value
    return env


def _read_with_timeout(stream, timeout: float) -> dict[str, Any]:
    result_queue: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            result_queue.put(("ok", read_message(stream)))
        except Exception as exc:  # pragma: no cover - defensive for subprocess edges
            result_queue.put(("err", exc))

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        status, value = result_queue.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError("timed out waiting for MCP response") from exc
    if status == "err":
        raise value
    return value


def _send(proc: subprocess.Popen[Any], payload: dict[str, Any]) -> None:
    if proc.stdin is None:
        raise RuntimeError("process stdin is closed")
    proc.stdin.write(encode_message(payload))
    proc.stdin.flush()


def _collect_stderr(proc: subprocess.Popen[Any]) -> str:
    if proc.stderr is None:
        return ""
    try:
        data = proc.stderr.read(MAX_STDERR_BYTES + 1)
    except Exception:
        return ""
    if not data:
        return ""
    truncated = len(data) > MAX_STDERR_BYTES
    data = data[:MAX_STDERR_BYTES]
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else str(data)
    return text + ("\n<truncated stderr>" if truncated else "")


def _signal_process_tree(proc: subprocess.Popen[Any], sig: signal.Signals) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            proc.terminate() if sig == signal.SIGTERM else proc.kill()
        else:
            os.killpg(proc.pid, sig)
    except ProcessLookupError:
        return


def _stop_process(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    _signal_process_tree(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        _signal_process_tree(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def _expect_response(message: dict[str, Any], request_id: int) -> dict[str, Any]:
    if message.get("jsonrpc") != "2.0":
        raise RuntimeError("invalid JSON-RPC response: missing jsonrpc=2.0")
    if message.get("id") != request_id:
        raise RuntimeError(f"invalid JSON-RPC response id: expected {request_id}, got {message.get('id')!r}")
    return message


def smoke_stdio(command: list[str], timeout: float = 10, isolate_home: bool = True) -> SmokeResult:
    started = time.monotonic()
    proc: subprocess.Popen[Any] | None = None
    with tempfile.TemporaryDirectory(prefix="mcp-smoke-home-") as sandbox:
        try:
            popen_kwargs: dict[str, Any] = {}
            if os.name != "nt":
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=safe_env(sandbox if isolate_home else None),
                **popen_kwargs,
            )
            if proc.stdout is None:
                raise RuntimeError("process stdout is closed")
            assert proc is not None
            request_id = 1
            _send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "mcp-smoke", "version": "0.1.0"},
                    },
                },
            )
            init = _expect_response(_read_with_timeout(proc.stdout, timeout), request_id)
            if "error" in init:
                raise RuntimeError(json.dumps(init["error"]))
            result = init.get("result", {})
            if not isinstance(result, dict):
                raise RuntimeError("initialize result must be an object")
            server_info = result.get("serverInfo", {}) if isinstance(result.get("serverInfo", {}), dict) else {}
            _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            request_id += 1
            _send(proc, {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": {}})
            tools_response = _expect_response(_read_with_timeout(proc.stdout, timeout), request_id)
            if "error" in tools_response:
                raise RuntimeError(json.dumps(tools_response["error"]))
            tools = tools_response.get("result", {}).get("tools", [])
            if not isinstance(tools, list):
                raise RuntimeError("tools/list result.tools must be an array")
            tool_names = [_clean_text(tool.get("name", "")) for tool in tools[:MAX_TOOLS_REPORTED] if isinstance(tool, dict)]
            return SmokeResult(
                ok=True,
                command=command,
                server_name=_clean_text(server_info.get("name", "")),
                server_version=_clean_text(server_info.get("version", "")),
                tool_count=len(tools),
                tools=tool_names,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            if proc:
                _stop_process(proc)
            stderr = _collect_stderr(proc) if proc else ""
            return SmokeResult(False, command=command, error=redact(f"{exc}\n{stderr}"), duration_ms=int((time.monotonic() - started) * 1000))
        finally:
            if proc:
                _stop_process(proc)


def render_markdown(results: list[SmokeResult]) -> str:
    lines = ["# MCP smoke report", ""]
    for result in results:
        safe_result = result.to_dict()
        status = "ok" if result.ok else "failed"
        command_text = " ".join(safe_result["command"])
        lines.append(f"- `{status}` `{command_text}`")
        if result.ok:
            names = ", ".join(safe_result["tools"] or []) or "none"
            if result.tool_count > len(safe_result["tools"] or []):
                names += f", … {result.tool_count - len(safe_result['tools'])} more"
            lines.append(f"  - server: {safe_result['server_name'] or 'unknown'} {safe_result['server_version']}".rstrip())
            lines.append(f"  - tools: {result.tool_count} ({names})")
        else:
            lines.append(f"  - error: {safe_result['error'].strip()}")
        lines.append(f"  - duration: {result.duration_ms} ms")
    return "\n".join(lines) + "\n"
