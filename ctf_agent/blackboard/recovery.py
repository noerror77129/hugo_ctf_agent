"""Startup reconciliation helpers."""
from __future__ import annotations

from typing import Any

from .store import Blackboard


def recover(blackboard: Blackboard, run_id: str) -> dict[str, Any]:
    return blackboard.recover(run_id)
