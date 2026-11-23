"""Pure active-time accounting shared by progress renewal and budget views."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Iterable, Any

from .contracts import Run
from .timeutil import from_iso


def active_elapsed(run: Run, at: datetime) -> float:
    started = run.started_at or run.created_at
    paused = float(run.paused_seconds)
    if run.paused_at is not None:
        paused += max(0.0, (at - run.paused_at).total_seconds())
    return max(0.0, (at - started).total_seconds() - paused)


def historical_active_elapsed(
    run: Run, at: datetime, transitions: Iterable[Any],
) -> float:
    """Use pause events for a receipt persisted before a crash/restart.

    Later pauses must not move the original receipt's active-time anchor.
    """
    paused_at: datetime | None = None
    paused = 0.0
    for event in transitions:
        when = from_iso(event["created_at"])
        if when is None or when > at:
            continue
        payload = json.loads(event["payload_json"])
        if payload.get("to") == "paused":
            paused_at = when
        elif payload.get("from") == "paused" and paused_at is not None:
            paused += max(0.0, (when - paused_at).total_seconds())
            paused_at = None
    if paused_at is not None:
        paused += max(0.0, (at - paused_at).total_seconds())
    return max(0.0, (at - (run.started_at or run.created_at)).total_seconds() - paused)
