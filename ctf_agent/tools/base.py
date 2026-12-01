"""Tool plugin foundations.

Plugins receive a deliberately narrow context: no database, model gateway,
platform client, or secret.  Raw output is written through the artifact sink.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from ..contracts import (
    ArtifactRef,
    ObservationSource,
    Scope,
    ToolResult,
    ToolResultStatus,
    ToolSpec,
)
from ..interfaces import ArtifactReader, ArtifactSink, ScopeChecker
from ..timeutil import utc_now
from ..tool_context import ToolContext


class BaseTool:
    def __init__(self, spec: ToolSpec):
        self._spec = spec

    def spec(self) -> ToolSpec:
        return self._spec

    def _write_artifact(
        self,
        ctx: ToolContext,
        data: bytes,
        *,
        media_type: str,
        observation_source: ObservationSource,
        source_action_id: str | None,
        max_output_bytes: int,
        parent_artifact_id: str | None = None,
        tainted_values: tuple[str, ...] = (),
        truncated: bool = False,
    ) -> ArtifactRef:
        return ctx.artifact_sink.put_chunks(
            [data],
            run_id=ctx.run_id,
            instance_id=ctx.instance_id,
            media_type=media_type,
            source_tool=self._spec.tool_id,
            source_action_id=source_action_id,
            observation_source=observation_source,
            max_bytes=max_output_bytes,
            parent_artifact_id=parent_artifact_id,
            tainted_values=tainted_values,
            truncated=truncated,
        )

    def _error(
        self,
        action_id: str,
        *,
        status: ToolResultStatus = ToolResultStatus.TOOL_ERROR,
        code: str,
        message: str,
        started_at=None,
        metadata: dict[str, Any] | None = None,
    ) -> ToolResult:
        now = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self._spec.tool_id,
            tool_version=self._spec.version,
            status=status,
            started_at=started_at or now,
            finished_at=now,
            duration_ms=0,
            preview="",
            artifact_refs=[],
            metadata=metadata or {},
            raw_complete=False,
            error_code=code,
            error_message=message,
        )


def validate_argv_argv(argv: Any) -> list[str]:
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty array")
    result = []
    for item in argv:
        if not isinstance(item, str):
            raise ValueError("argv entries must be strings")
        result.append(item)
    return result
