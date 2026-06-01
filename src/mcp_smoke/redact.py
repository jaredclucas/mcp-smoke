from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_FLAG_NAMES = {
    "--api-key",
    "--apikey",
    "--token",
    "--secret",
    "--password",
    "--passwd",
    "--credential",
    "--authorization",
    "--auth",
}
SENSITIVE_QUERY_KEYS = re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|credential|authorization|auth|code|session|cookie|csrf|jwt|id[_-]?token|refresh[_-]?token)")
URL_IN_TEXT = re.compile(r"(?i)(?:https?://|data:)[^\s`'\"<>]+")
_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|credential|authorization|auth)\s*[:=]\s*)['\"]?[^'\"\s,}]{8,}"),
    re.compile(r"(?i)((?:\\\"|\")?(?:api[_-]?key|token|secret|password|credential|authorization|auth)(?:\\\"|\")?\s*:\s*(?:\\\"|\"))[^\"\\]{8,}((?:\\\"|\"))"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
]


def redact_url(text: str) -> str:
    try:
        parts = urlsplit(text)
    except ValueError:
        return text
    if parts.scheme == "data":
        media_type = parts.path.split(",", 1)[0] if "," in parts.path else parts.path[:80]
        return f"data:{media_type},<redacted>"
    if not parts.scheme or not parts.netloc:
        return text
    netloc = parts.netloc
    if "@" in netloc:
        host = netloc.rsplit("@", 1)[1]
        netloc = "<redacted>@" + host
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        query.append((key, "<redacted>" if SENSITIVE_QUERY_KEYS.search(key) else value))
    fragment = "<redacted>" if parts.fragment and SENSITIVE_QUERY_KEYS.search(parts.fragment) else parts.fragment
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), fragment))


def _redact_url_match(match: re.Match[str]) -> str:
    return redact_url(match.group(0))


def redact(text: str) -> str:
    redacted = URL_IN_TEXT.sub(_redact_url_match, text)
    for pattern in _PATTERNS:
        redacted = pattern.sub(lambda match: (match.group(1) + "<redacted>" + (match.group(2) if match.lastindex and match.lastindex >= 2 else "")) if match.lastindex else "<redacted>", redacted)
    return redacted


def redact_argv(command: list[str]) -> list[str]:
    redacted: list[str] = []
    redact_next = False
    for part in command:
        lowered = part.lower()
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        if lowered in SENSITIVE_FLAG_NAMES:
            redacted.append(part)
            redact_next = True
            continue
        if any(lowered.startswith(flag + "=") for flag in SENSITIVE_FLAG_NAMES):
            name, _value = part.split("=", 1)
            redacted.append(f"{name}=<redacted>")
            continue
        redacted.append(redact(part))
    return redacted
