"""Bounded read of an existing, provenance-bearing artifact."""
from __future__ import annotations

from typing import Any

from ..redaction import decode_preview
from ..contracts import (
    ObservationSource,
    RetryPolicy,
    RiskLevel,
    ScopeCheck,
    SideEffectClass,
    ToolResult,
    ToolResultStatus,
    ToolSpec,
)
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


class ArtifactReadTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="artifact.read",
                version="1",
                description="按引用读取当前 run 或已显式携带的原始产物片段",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "offset_bytes": {"type": "integer", "minimum": 0},
                        "limit_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
                    },
                    "required": ["artifact_id"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.ARTIFACT_REF,
                evidence_class=ObservationSource.ARTIFACT,
                default_timeout_seconds=5,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=True, max_retries=1, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        artifact_id = str(args["artifact_id"])
        offset = int(args.get("offset_bytes", 0))
        limit = int(args.get("limit_bytes", 65536))
        limit = max(1, min(limit, 65536))
        try:
            parent = ctx.artifact_reader.get_ref(artifact_id)
            data = ctx.artifact_reader.read(artifact_id, offset, limit)
        except Exception as exc:
            return self._error(
                action_id,
                code="artifact_access_error",
                message=str(exc),
                started_at=started,
            )
        raw_complete = bool(parent.raw_complete) and not bool(parent.truncated)
        if raw_complete and offset + len(data) > parent.size_bytes:
            raw_complete = False
        ref = self._write_artifact(
            ctx,
            data,
            media_type=parent.media_type,
            observation_source=(
                ObservationSource.LOCAL_DERIVATION
                if parent.observation_source == ObservationSource.LOCAL_DERIVATION
                else ObservationSource.ARTIFACT
            ),
            source_action_id=action_id or None,
            max_output_bytes=max(len(data), 1),
            parent_artifact_id=artifact_id,
            truncated=not raw_complete,
        )
        preview = decode_preview(data, parent.media_type, self.spec().max_preview_bytes)
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[ref],
            metadata={
                "parent_artifact_id": artifact_id,
                "parent_source_class": parent.observation_source.value,
                "parent_raw_complete": parent.raw_complete,
                "parent_truncated": parent.truncated,
                "offset_bytes": offset,
                "limit_bytes": limit,
                "bytes_read": len(data),
            },
            raw_complete=ref.raw_complete,
            truncation_reason=ref.truncation_reason,
        )
