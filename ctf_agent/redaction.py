"""Redaction helpers for logs, snapshots, exports and error messages.

This project runs only against explicitly authorized lab/CTF targets.  Target
data (responses, target passwords, target API keys, session cookies, flags) is
intentionally preserved in prompts, logs and exports because it is the
intelligence the agent needs.  Only *operator* secrets injected through the
environment (benchmark token, model API keys) are redacted.
"""
from __future__ import annotations

import base64
import os
import re
from typing import Any

from .jsonutil import canonical_json


DEFAULT_FLAG_PATTERN = re.compile(
    r"(?P<prefix>DASCTF|XBEN|FLAG|flag|CTF|ctf)\{(?P<body>[^{}\r\n]{1,512})\}"
)

# Operator-side secrets.  These are never target data; leaking them would
# expose the benchmark/platform or the model account.
_OPERATOR_ENV_NAMES = {
    "BENCHMARK_TOKEN",
    "GLM_API_KEY",
    "CTF_MODEL_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
}
_OPERATOR_ENV_SUFFIXES = ("_API_KEY", "_ACCESS_KEY", "_SECRET", "_TOKEN")
_MIN_OPERATOR_SECRET_LEN = 8
_REGISTERED_OPERATOR_SECRETS: set[str] = set()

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


def register_operator_secret(value: str) -> None:
    """Register an operator secret obtained from config/env at runtime."""
    text = str(value or "").strip()
    if len(text) >= _MIN_OPERATOR_SECRET_LEN:
        _REGISTERED_OPERATOR_SECRETS.add(text)


def _operator_secret_values() -> list[str]:
    values = set(_REGISTERED_OPERATOR_SECRETS)
    for name, raw in os.environ.items():
        upper = str(name).upper()
        if upper in _OPERATOR_ENV_NAMES or upper.endswith(_OPERATOR_ENV_SUFFIXES):
            text = str(raw or "").strip()
            if len(text) >= _MIN_OPERATOR_SECRET_LEN:
                values.add(text)
    # Longest first so a secret that contains another is replaced as a unit.
    return sorted(values, key=len, reverse=True)


def redact_operator_secrets(text: str) -> str:
    if not text:
        return text
    value = text
    for secret in _operator_secret_values():
        value = value.replace(secret, "<operator-secret-redacted>")
    value = re.sub(
        r"(?i)(BENCHMARK_TOKEN\s*[:=]\s*)([^\s,;\"']+)",
        r"\1<redacted>",
        value,
    )
    return value


def redact_flags(text: str) -> str:
    """Optional helper for callers that explicitly want flag masking."""
    return DEFAULT_FLAG_PATTERN.sub(lambda m: f"{m.group('prefix')}{{<redacted>}}", text)


def redact_text(text: str, *, redact_cookies: bool = True) -> str:
    """Redact operator secrets only.

    ``redact_cookies`` is kept for API compatibility but is ignored: target
    cookies/passwords/API keys/flags are preserved in this lab-only project.
    """
    return redact_operator_secrets(text)


def redact_url(url: str) -> str:
    """Preserve target URL details; only operator secrets are masked."""
    return redact_operator_secrets(url)


def redact_obj(value: Any, *, redact_cookies: bool = True) -> Any:
    """Recursively mask operator secrets; target data is preserved."""
    if isinstance(value, str):
        return redact_operator_secrets(value)
    if isinstance(value, dict):
        return {name: redact_obj(item) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v) for v in value]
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
        # Target data is preserved for the model (this is an authorized lab);
        # only operator secrets are masked.
        return redact_operator_secrets(text) + suffix
    encoded = base64.b64encode(chunk).decode("ascii")
    suffix = "...[preview truncated]" if len(data) > max_bytes else ""
    return f"<binary {media_type}, base64>{encoded}{suffix}"
