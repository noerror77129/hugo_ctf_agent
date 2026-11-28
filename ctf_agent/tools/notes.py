"""Bounded advisory working-memory notes tool for continuous single-loop runs.

Notes are strictly ``LOCAL_DERIVATION`` (``advisory_only``): they survive
sliding-window conversation compression so the agent keeps track of confirmed
footholds, internal topology, and next steps, but they never act as evidence
or enter deterministic flag extraction.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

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

MAX_NOTES_BYTES = 6144


class NotesUpdateTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="notes.update",
                version="1",
                description=(
                    "更新当前 run 的精简作战笔记（≤6KB，advisory_only）：记录已确认"
                    "据点、内网拓扑、凭据线索与下一步计划，在会话滑窗压缩后保留。"
                    "不作为证据，也不参与提旗。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "content": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_NOTES_BYTES,
                            "description": "完整替换后的作战笔记（Markdown/纯文本，≤6KB）",
                        }
                    },
                    "required": ["content"],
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
                scope_tags=["local_state"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=MAX_NOTES_BYTES + 1024,
                max_preview_bytes=1024,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(retryable=False, max_retries=0),
                requires_authorization=False,
                sandbox_profile="in-process",
                contract_test_ref="tests/contracts/test_exec_proxy.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        content = str(args.get("content") or "").strip()
        raw = content.encode("utf-8")
        if not content:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="content must not be empty",
                started_at=started,
            )
        if len(raw) > MAX_NOTES_BYTES:
            return self._error(
                action_id,
                code="notes_too_large",
                message=f"notes exceed {MAX_NOTES_BYTES} bytes ({len(raw)} bytes)",
                started_at=started,
            )
        workspace = ctx.options.get("workspace")
        if workspace:
            path = Path(str(workspace)) / ".slim_notes.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        ref = ctx.artifact_sink.put_chunks(
            [raw],
            run_id=ctx.run_id,
            instance_id=ctx.instance_id,
            media_type="text/markdown",
            source_tool=self.spec().tool_id,
            source_action_id=action_id or None,
            observation_source=ObservationSource.LOCAL_DERIVATION,
            max_bytes=self.spec().max_output_bytes,
            truncated=False,
        )
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=f"notes updated ({len(raw)} bytes)",
            artifact_refs=[ref],
            metadata={"bytes": len(raw), "advisory_only": True, "notes_content": content},
            raw_complete=True,
        )
