"""Canonical JSON, hashing, and tolerant JSON-object parsing."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_hex(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def _strip_fence(text: str) -> str:
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    lines = stripped.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def _first_object(text: str) -> str | None:
    """Return the first balanced JSON object in *text* without executing it."""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return None


# Observed provider shape typos (deepseek): "tool_calls" with the array
# attached directly to the kind value instead of a "calls" property --
# {"kind":"tool_calls":[...]} instead of {"kind":"tool_calls","calls":[...]}.
_SHAPE_FIXES = [
    (re.compile(r'("tool_calls")\s*:?\s*(\[)'), r'\1,"calls":\2'),
]


def parse_json_value(text: str) -> Any:
    """Parse a bare JSON value (object or array) after fence stripping.

    Returns ``None`` when the text is not a single valid JSON value.  Callers
    that accept provider-specific shapes (for example a bare array of tool
    calls) use this before falling back to :func:`parse_json_object`.
    """
    candidate = _strip_fence(text)
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        return None


def parse_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object from model output, tolerating code fences/prose.

    Raises ``ValueError`` if no valid object can be extracted.
    """
    candidate = _strip_fence(text)
    try:
        value = json.loads(candidate)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass

    # Deterministic shape repairs for recurring provider typos, applied only
    # after the strict parse failed.  Each entry is a (pattern, fix) pair
    # documented with the observed producer; they never alter output that
    # already parses.
    for pattern, fix in _SHAPE_FIXES:
        patched = pattern.sub(fix, candidate)
        if patched != candidate:
            try:
                value = json.loads(patched)
                if isinstance(value, dict):
                    return value
            except json.JSONDecodeError:
                continue

    obj = _first_object(candidate)
    if obj is None:
        raise ValueError("no JSON object found in model output")
    value = json.loads(obj)
    if not isinstance(value, dict):
        raise ValueError("model output JSON is not an object")
    return value
