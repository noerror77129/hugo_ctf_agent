"""Opaque identifier generation.

Identifiers are assigned by code, never by a model.  They are deliberately
short enough to keep prompts compact while remaining unique per state store.
"""
from __future__ import annotations

import uuid


_PREFIXES = {
    "run": "run",
    "decision": "dec",
    "task": "task",
    "action": "act",
    "artifact": "art",
    "claim": "clm",
    "candidate": "cand",
    "submission": "sub",
    "usage": "use",
    "event": "evt",
    "hint": "hint",
}


def new_id(kind: str) -> str:
    prefix = _PREFIXES.get(kind, kind)
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def new_run_id() -> str:
    return new_id("run")
