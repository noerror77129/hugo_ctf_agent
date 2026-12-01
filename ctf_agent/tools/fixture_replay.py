"""Test-profile tool that replays recorded raw observations.

It exercises the real artifact/assessment/extractor/submission pipeline
without any network access.  It is rejected by the production tool profile.
"""
from __future__ import annotations

import base64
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


class FixtureReplayTool(BaseTool):
    def __init__(self, responses: dict[str, dict[str, Any]],
                 *, default_source: ObservationSource = ObservationSource.TARGET_DIRECT):
        self.responses = responses
        self.default_source = default_source
        super().__init__(
            ToolSpec(
                tool_id="fixture.replay",
                version="1",
                description="回放固定的原始观察（仅测试/评测）",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "fixture_id": {"type": "string", "minLength": 1},
                        "note": {"type": "string"},
                    },
                    "required": ["fixture_id"],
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
                scope_tags=["fixture"],
                scope_check=ScopeCheck.NONE,
                evidence_class=default_source,
                default_timeout_seconds=5,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="none",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        fixture_id = str(args["fixture_id"])
        response = self.responses.get(fixture_id)
        if response is None:
            return self._error(
                action_id, code="fixture_missing", message=f"unknown fixture: {fixture_id}",
                started_at=started,
            )
        status = str(response.get("status", "ok"))
        if status == "timeout":
            return self._error(
                action_id, status=ToolResultStatus.TIMEOUT, code="timeout",
                message="fixture timeout", started_at=started,
                metadata={"outcome_unknown": True},
            )
        if status == "tool_error":
            return self._error(
                action_id, code="tool_error", message=str(response.get("error", "fixture error")),
                started_at=started,
            )
        body = response.get("body", "")
        if "body_base64" in response:
            body_bytes = base64.b64decode(str(response["body_base64"]))
        else:
            body_bytes = str(body).encode("utf-8")
        media_type = str(response.get("media_type", "text/plain"))
        source = ObservationSource(response.get("source_class", self.default_source.value))
        truncated = bool(response.get("truncated", False))
        if len(body_bytes) > self.spec().max_output_bytes:
            body_bytes = body_bytes[: self.spec().max_output_bytes]
            truncated = True
        preview = decode_preview(body_bytes, media_type, self.spec().max_preview_bytes)
        ref = self._write_artifact(
            ctx,
            body_bytes,
            media_type=media_type,
            observation_source=source,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=truncated,
        )
        metadata = {
            "fixture_id": fixture_id,
            "target_status": int(response.get("target_status", 200)),
            "raw_complete": bool(response.get("raw_complete", not truncated)),
            "truncated": truncated,
            "content_type": media_type,
            "source_class": source.value,
            "response_headers": response.get("headers", {}),
        }
        result_raw_complete = bool(response.get("raw_complete", ref.raw_complete)) and ref.raw_complete
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=preview,
            artifact_refs=[ref],
            metadata=metadata,
            raw_complete=result_raw_complete,
            truncation_reason=ref.truncation_reason,
        )
