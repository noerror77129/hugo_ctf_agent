"""Clock, identifiers and monotonic deadline helpers."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...
    def monotonic(self) -> float: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


@dataclass
class FakeClock:
    current: datetime
    monotonic_value: float = 0.0

    def now(self) -> datetime:
        return self.current

    def monotonic(self) -> float:
        return self.monotonic_value

    def advance(self, seconds: float) -> None:
        self.current = self.current + timedelta(seconds=seconds)
        self.monotonic_value += seconds


class IdFactory:
    """Opaque identifiers; models never supply IDs."""

    def __init__(self) -> None:
        self._counter = 0

    def new(self, kind: str) -> str:
        self._counter += 1
        return f"{kind}-{uuid.uuid4().hex[:16]}"

    def new_run(self) -> str:
        return self.new("run")


def deadline_from(started_at: datetime, max_seconds: float, paused_seconds: float = 0.0) -> datetime:
    return started_at + timedelta(seconds=float(max_seconds) + float(paused_seconds))


def remaining_seconds(now: datetime, deadline: datetime) -> float:
    return max(0.0, (deadline - now).total_seconds())
