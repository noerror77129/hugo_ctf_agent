"""Command output framing and head-tail preview helpers.

When target-side command execution runs inside an HTTP page or log-included
response, tens of kilobytes of static HTML or prior log entries can precede
the actual stdout.  Framing wraps the command with per-call markers split
across printf arguments (so the literal marker does not appear in echoed
request lines) and extracts the bounded stdout slice while leaving the raw
artifact untouched.
"""
from __future__ import annotations

import secrets


def frame_command(command: str) -> tuple[str, str, str]:
    """Wrap ``command`` with unique start/end markers.

    Returns ``(framed_command, start_marker, end_marker)``.
    """
    start_tok = secrets.token_hex(4)
    end_tok = secrets.token_hex(4)
    start_marker = f"_CTF_S_{start_tok}"
    end_marker = f"_CTF_E_{end_tok}"
    framed = (
        f"printf '%s%s\\n' _CTF_S_ {start_tok}; "
        f"{{ {command}; }}; "
        f"printf '\\n%s%s\\n' _CTF_E_ {end_tok}"
    )
    return framed, start_marker, end_marker


def extract_framed_output(
    text: str, start_marker: str, end_marker: str
) -> str | None:
    """Extract the last framed stdout segment between markers, if present."""
    if not text or not start_marker or not end_marker:
        return None
    end_idx = text.rfind(end_marker)
    if end_idx < 0:
        return None
    start_idx = text.rfind(start_marker, 0, end_idx)
    if start_idx < 0:
        return None
    inner = text[start_idx + len(start_marker) : end_idx]
    return inner.strip("\r\n")


def head_tail_preview(text: str, limit: int) -> str:
    """Keep both the beginning and end of oversized text output.

    Allocates ~30% to the head and ~70% to the tail so command stdout appended
    after large HTML/log preambles stays visible in previews.
    """
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    omitted_budget = 64
    if limit <= omitted_budget + 16:
        return text[-limit:]
    usable = limit - omitted_budget
    head_len = max(1, int(usable * 0.30))
    tail_len = max(1, usable - head_len)
    omitted = max(0, len(text) - head_len - tail_len)
    sep = f"\n... [truncated {omitted} chars] ...\n"
    if head_len + len(sep) + tail_len > limit:
        tail_len = max(1, limit - head_len - len(sep))
    return text[:head_len] + sep + text[-tail_len:]
