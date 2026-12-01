"""Configuration schema for the M2 non-LLM competition scheduler."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..errors import ConfigError


class ScheduleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    max_active_instances: int = Field(default=3, ge=1, le=32)
    max_offline_workers: int = Field(default=2, ge=1, le=8)
    total_wall_seconds: int = Field(default=28800, ge=5)
    endgame_buffer_seconds: int = Field(default=600, ge=0)
    max_attempts_per_challenge: int = Field(default=2, ge=1, le=10)

    # Wave 1: fast cheap exploration across the whole board
    wave1_wall_seconds: int = Field(default=1200, ge=5)
    wave1_flag_idle_seconds: int = Field(default=900, ge=5)
    wave1_max_model_tokens: int = Field(default=4_000_000, ge=1000)
    wave1_max_model_tokens_per_flag: int | None = Field(default=4_000_000, ge=1000)
    wave1_max_tool_calls: int = Field(default=400, ge=1)
    wave1_role: str = "executor"

    # Wave 2+: revisit parked / unfinished challenges (optionally escalated)
    wave2_wall_seconds: int = Field(default=2400, ge=5)
    wave2_flag_idle_seconds: int = Field(default=1800, ge=5)
    wave2_max_model_tokens: int = Field(default=8_000_000, ge=1000)
    wave2_max_model_tokens_per_flag: int | None = Field(default=6_000_000, ge=1000)
    wave2_max_tool_calls: int = Field(default=600, ge=1)
    wave2_role: str = "escalated_executor"

    max_submissions_per_attempt: int = Field(default=20, ge=1, le=200)
    strategy: Literal["value_first", "fixed_order"] = "value_first"
    include_challenges: list[str] = Field(default_factory=list)
    exclude_challenges: list[str] = Field(default_factory=list)
    default_unknown_score: float = Field(default=300.0, gt=0, allow_inf_nan=False)
    poll_interval_seconds: float = Field(default=0.5, ge=0.005, le=30.0)
    close_instances_on_finish: bool = True


def load_schedule(path: str | Path) -> ScheduleConfig:
    file_path = Path(path).expanduser().resolve()
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot load schedule config {file_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"schedule config root must be a JSON object: {file_path}")
    try:
        return ScheduleConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"invalid schedule config {file_path}: {exc}") from exc
