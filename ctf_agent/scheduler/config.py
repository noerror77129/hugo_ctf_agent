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
    # After start(), poll the challenge list until the platform reports the
    # container as available; solving before provisioning finishes makes the
    # first tool calls fail and the run stop early.
    container_ready_timeout_seconds: int = Field(default=300, ge=10, le=1800)
    endgame_buffer_seconds: int = Field(default=600, ge=0)
    max_attempts_per_challenge: int = Field(default=2, ge=1, le=10)
    max_zero_progress_attempts: int | None = Field(default=None, ge=1, le=10)
    # Hard attempt ceiling for challenges with 0 official flags (independent of derived world_progress).
    max_zero_flag_attempts: int | None = Field(default=None, ge=1, le=10)

    # Wave 1: fast cheap exploration across the whole board
    wave1_wall_seconds: int = Field(default=1200, ge=5)
    wave1_flag_idle_seconds: int = Field(default=900, ge=5)
    wave1_max_model_tokens: int = Field(default=4_000_000, ge=1000)
    wave1_max_model_tokens_per_flag: int | None = Field(default=4_000_000, ge=1000)
    wave1_max_tool_calls: int = Field(default=400, ge=1)
    wave1_role: str = "executor"
    wave1_advisor_enabled: bool | None = None

    # Wave 2+: revisit parked / unfinished challenges (optionally escalated)
    wave2_wall_seconds: int = Field(default=2400, ge=5)
    wave2_flag_idle_seconds: int = Field(default=1800, ge=5)
    wave2_max_model_tokens: int = Field(default=8_000_000, ge=1000)
    wave2_max_model_tokens_per_flag: int | None = Field(default=6_000_000, ge=1000)
    wave2_max_tool_calls: int = Field(default=600, ge=1)
    wave2_role: str = "escalated_executor"
    wave2_advisor_enabled: bool | None = None

    # Optional tighter Wave 2 caps for challenges that had 0 progress in Wave 1
    wave2_zero_progress_wall_seconds: int | None = Field(default=None, ge=5)
    wave2_zero_progress_flag_idle_seconds: int | None = Field(default=None, ge=5)
    wave2_zero_progress_max_model_tokens: int | None = Field(default=None, ge=1000)
    wave2_zero_progress_max_tool_calls: int | None = Field(default=None, ge=1)

    # Optional inline budget extension (keep container & KV cache alive when no Wave 1 backlog)
    max_inline_extensions: int = Field(default=0, ge=0, le=5)
    inline_extension_wall_seconds: int = Field(default=900, ge=60)
    inline_extension_model_tokens: int = Field(default=2_500_000, ge=1000)
    inline_extension_tool_calls: int = Field(default=150, ge=1)
    inline_extension_model_calls: int = Field(default=80, ge=1)
    inline_extension_require_no_wave1_backlog: bool = True
    # When true, only grant inline extensions to runs with official flag progress.
    inline_extension_require_flag_progress: bool = False

    # Optional endgame overtime rounds (Wave 3+) when regular waves finish with ample clock left
    endgame_overtime_enabled: bool = False
    endgame_overtime_partial_progress_only: bool = False
    endgame_overtime_max_extra_attempts: int = Field(default=2, ge=1, le=5)
    endgame_overtime_min_remaining_seconds: int = Field(default=1200, ge=60)
    endgame_overtime_wall_seconds: int = Field(default=2400, ge=5)
    endgame_overtime_flag_idle_seconds: int = Field(default=1800, ge=5)
    endgame_overtime_max_model_tokens: int = Field(default=6_000_000, ge=1000)
    endgame_overtime_max_model_tokens_per_flag: int | None = Field(default=5_000_000, ge=1000)
    endgame_overtime_max_tool_calls: int = Field(default=500, ge=1)
    endgame_overtime_role: str | None = None
    endgame_overtime_advisor_enabled: bool | None = True
    # Optional same-instance parallel workers during endgame overtime (1 = off / default; 2 = dual orthogonal angles).
    endgame_overtime_parallel_workers: int = Field(default=1, ge=1, le=2)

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
