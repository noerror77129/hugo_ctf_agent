"""Generic method data. No executable recipes or target-specific state."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Method(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    summary: str = Field(min_length=10, max_length=500)
    preconditions: str = Field(min_length=10, max_length=800)
    verification_steps: list[str] = Field(min_length=1, max_length=5)
    counter_evidence: str = Field(min_length=10, max_length=800)
    not_applicable: str = Field(min_length=10, max_length=800)
    alternatives: list[str] = Field(min_length=1, max_length=4)
    tags: list[str] = Field(default_factory=list, max_length=8)
    tool_ids: list[str] = Field(min_length=1, max_length=8)

    @field_validator("verification_steps", "alternatives")
    @classmethod
    def _bounded_prose(cls, values: list[str]) -> list[str]:
        if any(not 10 <= len(value.strip()) <= 500 for value in values):
            raise ValueError("method steps must contain 10..500 characters of prose")
        return [value.strip() for value in values]

    @field_validator("tags", "tool_ids")
    @classmethod
    def _labels(cls, values: list[str]) -> list[str]:
        import re

        if any(not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", value) for value in values):
            raise ValueError("tags/tool IDs must be bounded capability labels")
        return sorted(set(values))


class MethodProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Method
    # Fact/claim or action/artifact IDs. The latter must resolve to a verified
    # current-run record. IDs stay audit-only, never in cross-run recall.
    evidence_ids: list[str] = Field(min_length=1, max_length=10)
