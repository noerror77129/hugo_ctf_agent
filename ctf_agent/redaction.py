"""Redaction helpers for logs, snapshots, exports and error messages.

The on-disk artifact store and the controlled SQLite database may retain raw
values needed for platform submission.  Everything that can reach a model
prompt, a log line, an export file, or an exception message passes through
these helpers first.
"""
from __future__ import annotations

import base64
import re
from typing import Any

from .jsonutil import canonical_json


DEFAULT_FLAG_PATTERN = re.compile(
    r"(?P<prefix>DASCTF|XBEN|FLAG|flag|CTF|ctf)\{(?P<body>[^{}\r\n]{1,512})\}"
)

_SENSITIVE_KEY = re.compile(
    r"(?i)(benchmark_token|authorization|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|token|secret|password|passwd|session[_-]?id|cookie)"
)

_SENSITIVE_EXACT = {
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "authorization",
    "benchmark_token",
    "secret",
    "password",
    "passwd",
    "cookie",
    "session_id",
}


def _is_sensitive_key(name: str) -> bool:
    lowered = name.strip().lower()
    return lowered in _SENSITIVE_EXACT or bool(_SENSITIVE_KEY.search(lowered))


def redact_flags(text: str) -> str:
    return DEFAULT_FLAG_PATTERN.sub(lambda m: f"{m.group('prefix')}{{<redacted>}}", text)


def redact_text(text: str, *, redact_cookies: bool = True) -> str:
    if not text:
        return text
    value = redact_flags(text)
    # Header / key-value forms.  Keep the key, replace the value.
    value = re.sub(
        r"(?i)(BENCHMARK_TOKEN\s*[:=]\s*)([^\s,;\"']+)",
        r"\1<redacted>",
        value,
    )
    value = re.sub(
        r"(?i)(Authorization\s*[:=]\s*)([^\r\n]+)",
        r"\1<redacted>",
        value,
    )
    sensitive = (
        r"api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|"
        r"password|passwd|session[_-]?id"
    )
    if redact_cookies:
        sensitive += r"|cookie"
    value = re.sub(
        rf"(?i)((?:{sensitive})\s*[\"']?\s*[:=]\s*[\"']?)([^\s,;\"'}}\]]+)",
        r"\1<redacted>",
        value,
    )
    return value


def redact_url(url: str) -> str:
    """Redact URL userinfo and obvious secret query parameters."""
    value = redact_text(url)
    value = re.sub(r"(?i)(https?://)([^/@\s]+)@", r"\1<redacted>@", value)
    value = re.sub(
        r"(?i)([?&](?:token|key|secret|password|passwd|sig|signature)=)([^&#\s]+)",
        r"\1<redacted>",
        value,
    )
    return value


def redact_obj(value: Any, *, redact_cookies: bool = True) -> Any:
    if isinstance(value, str):
        return redact_text(value, redact_cookies=redact_cookies)
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            name = str(key)
            if (
                redact_cookies
                and _is_sensitive_key(name)
                and not isinstance(item, (dict, list, tuple))
            ):
                result[name] = "<redacted>"
            else:
                result[name] = redact_obj(item, redact_cookies=redact_cookies)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, redact_cookies=redact_cookies) for v in value]
    return value


def redact_json(value: Any) -> str:
    return redact_text(canonical_json(value))


def contains_sensitive_key(text: str) -> bool:
    return bool(_SENSITIVE_KEY.search(text))


def estimate_tokens(text: str) -> int:
    """Conservative token estimate for context-window admission.

    CJK characters are counted as one token each; ASCII is counted at four
    characters per token.  Over-estimating is safer than silently truncating
    verified facts.
    """
    if not text:
        return 0
    ascii_count = sum(1 for char in text if ord(char) < 128)
    non_ascii = len(text) - ascii_count
    return max(1, ascii_count // 4 + non_ascii)


def truncate_for_prompt(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n...[truncated for prompt]"


def decode_preview(data: bytes, media_type: str, max_bytes: int) -> str:
    """Human/model-facing preview.  Raw bytes are never truncated by this."""
    chunk = data[:max_bytes]
    is_text = (
        media_type.startswith("text/")
        or "json" in media_type
        or "xml" in media_type
        or "javascript" in media_type
        or "x-www-form-urlencoded" in media_type
    )
    if is_text:
        text = chunk.decode("utf-8", errors="replace")
        suffix = "\n...[preview truncated]" if len(data) > max_bytes else ""
        # Target cookies are useful evidence for the executor; flags and
        # provider secrets are still redacted.  Logs/exports use the stricter
        # default and hide cookie values.
        return redact_text(text, redact_cookies=False) + suffix
    encoded = base64.b64encode(chunk).decode("ascii")
    suffix = "...[preview truncated]" if len(data) > max_bytes else ""
    return f"<binary {media_type}, base64>{encoded}{suffix}"
