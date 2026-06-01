# MCP smoke

`mcp-smoke` checks whether a stdio MCP server can complete the basic handshake. It runs `initialize`, sends `notifications/initialized`, then calls `tools/list`.

The point is simple: prove the server starts, answers, and lists tools without dumping credentials into a chat transcript.

## Install

```bash
python -m pip install .
```

## Use

```bash
mcp-smoke -- python path/to/server.py
mcp-smoke --config servers.json
mcp-smoke --json -- python path/to/server.py
```

Example `servers.json`:

```json
{
  "local-demo": {
    "command": ["python", "path/to/server.py"]
  }
}
```

## Credential posture

The subprocess gets a small environment. By default, `HOME`, `TMPDIR`, and `XDG_*` point at a temporary directory for that run. Your full shell environment is not inherited.

For trusted servers that need your real home directory, opt in:

```bash
mcp-smoke --inherit-home -- python path/to/server.py
```

This is still not a sandbox. The command you pass is executable code running as your user. A malicious server can read files your account can read, spawn child processes, and make network calls. Use this for trusted local servers. Keep credentials out of command-line arguments and config files.

Reports redact bearer/basic auth headers, common credential assignments, credential URLs, sensitive flags, and common provider token shapes before printing errors. Redaction is a seatbelt, not a vault.

## Development

```bash
PYTHONPATH=src python -m pytest -q
```
