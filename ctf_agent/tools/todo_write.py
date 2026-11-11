"""Whole-list task checklist (advisory planning state)."""
from __future__ import annotations

import json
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

_STATUSES = {"pending", "in_progress", "completed"}


class TodoWriteTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="todo.write",
                version="1",
                description=(
                    "整表替换当前任务的检查清单（pending/in_progress/completed）；"
                    "只作为计划状态，不约束循环，也不是完成依据"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "todos": {
                            "type": "array",
                            "maxItems": 20,
                            "items": {
                                "type": "object",
                                "additionalProperties": False,
                                "properties": {
                                    "content": {"type": "string", "minLength": 1},
                                    "status": {
                                        "type": "string",
                                        "enum": sorted(_STATUSES),
                                    },
                                },
                                "required": ["content", "status"],
                            },
                        }
                    },
                    "required": ["todos"],
                },
                output_schema={
                    "type": "object",
                    "properties": {"todos": {"type": "array"}},
                    "required": ["todos"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=65536,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        raw = args.get("todos")
        if not isinstance(raw, list) or len(raw) > 20:
            return self._error(
                action_id,
                code="invalid_todos",
                message="todos must be an array with at most 20 items",
                started_at=started,
            )
        todos = []
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                continue
            content = str(item.get("content") or "").strip()
            status = str(item.get("status") or "").strip()
            if not content or status not in _STATUSES or content in seen:
                continue
            seen.add(content)
            todos.append({"content": content[:300], "status": status})
        payload = {
            "todos": todos,
            "counts": {
                status: sum(1 for item in todos if item["status"] == status)
                for status in sorted(_STATUSES)
            },
        }
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ref = self._write_artifact(
            ctx,
            payload_bytes,
            media_type="application/json",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=payload_bytes.decode("utf-8")[: self.spec().max_preview_bytes],
            artifact_refs=[ref],
            metadata=payload,
            raw_complete=ref.raw_complete,
        )
