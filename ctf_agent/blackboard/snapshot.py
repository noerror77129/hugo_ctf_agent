"""Decision-view helpers.

The view is a derived, bounded, redacted projection of the authoritative
tables; it is never written back as state.
"""
from __future__ import annotations

from typing import Any

from ..contracts import Snapshot, SnapshotLimits
from .store import Blackboard


def build_snapshot(
    blackboard: Blackboard,
    run_id: str,
    limits: SnapshotLimits | None = None,
    capabilities: list[dict[str, Any]] | None = None,
    memory: list[dict[str, Any]] | None = None,
) -> Snapshot:
    return blackboard.snapshot(run_id, limits, capabilities, memory)
