"""M2 non-LLM competition scheduler across independent single-challenge runs."""
from __future__ import annotations

from .config import ScheduleConfig, load_schedule
from .engine import (
    AttemptResult,
    AttemptSpec,
    CompetitionReport,
    CompetitionScheduler,
    compare_with_baseline,
)

__all__ = [
    "AttemptResult",
    "AttemptSpec",
    "CompetitionReport",
    "CompetitionScheduler",
    "ScheduleConfig",
    "compare_with_baseline",
    "load_schedule",
]
