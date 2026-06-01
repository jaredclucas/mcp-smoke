from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from .smoke import SmokeResult, render_markdown, smoke_stdio


def _load_config(path: str) -> list[tuple[str, list[str]]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    servers = data.get("servers", data)
    loaded: list[tuple[str, list[str]]] = []
    for name, spec in servers.items():
        command = spec.get("command")
        if isinstance(command, str):
            command = shlex.split(command)
        if not command:
            continue
        loaded.append((name, list(command)))
    return loaded


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Smoke-test MCP stdio servers by running initialize and tools/list.")
    parser.add_argument("--config", help="JSON config with server command arrays")
    parser.add_argument("--timeout", type=float, default=10, help="Per-response timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Write JSON instead of markdown")
    parser.add_argument("--inherit-home", action="store_true", help="Pass the real HOME/XDG environment to trusted servers instead of an isolated temp home")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to run after --")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets: list[tuple[str, list[str]]] = []
    if args.config:
        targets.extend(_load_config(args.config))
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if command:
        targets.append(("cli", command))
    if not targets:
        print("No MCP server command supplied. Use: mcp-smoke -- python server.py", file=sys.stderr)
        return 2

    results: list[SmokeResult] = [smoke_stdio(command, timeout=args.timeout, isolate_home=not args.inherit_home) for _, command in targets]
    if args.json:
        print(json.dumps([result.to_dict() for result in results], indent=2))
    else:
        print(render_markdown(results), end="")
    return 0 if all(result.ok for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
