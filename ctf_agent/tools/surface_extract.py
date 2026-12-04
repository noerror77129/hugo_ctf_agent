"""Deterministic surface extraction from an existing archived artifact.

This tool does not send requests.  It reads one complete (or bounded) artifact
and returns structured URLs, paths, forms, parameters, host:port pairs,
technology fingerprints and error markers.  The result is a local derivation;
the original artifact remains the authoritative evidence.
"""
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
from ..jsonutil import sha256_hex
from ..state.extract import extract_surface
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


class SurfaceExtractTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="surface.extract",
                version="1",
                description=(
                    "从已归档的完整 HTML/JS/JSON 产物确定性提取攻击表面：URL、路径、表单、"
                    "参数、host:port、技术指纹与错误标记。只读、不发网络请求，结果是 "
                    "LOCAL_DERIVATION，原始 artifact 仍是证据。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "base_url": {"type": "string", "maxLength": 2048},
                        "max_items": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                            "default": 80,
                        },
                    },
                    "required": ["artifact_id"],
                },
                output_schema={
                    "type": "object",
                    "properties": {"surface": {"type": "object"}},
                    "required": ["surface"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace", "analysis_artifacts"],
                scope_check=ScopeCheck.ANALYSIS_ARTIFACTS,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=10,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_capability_tools.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        artifact_id = str(args.get("artifact_id") or "").strip()
        if not artifact_id:
            return self._error(
                action_id, code="invalid_arguments", message="artifact_id is required"
            )
        try:
            ref = ctx.artifact_reader.get_ref(artifact_id)
        except Exception as exc:
            return self._error(
                action_id,
                code="artifact_not_found",
                message=f"cannot access artifact: {exc}",
                started_at=started,
            )
        max_bytes = min(
            int(self.spec().max_output_bytes), max(4096, int(ref.size_bytes or 0))
        )
        try:
            raw = ctx.artifact_reader.read(
                artifact_id, 0, min(max_bytes, self.spec().max_output_bytes)
            )
        except Exception as exc:
            return self._error(
                action_id,
                code="artifact_read_error",
                message=f"cannot read artifact: {exc}",
                started_at=started,
            )
        try:
            text = raw.decode("utf-8", "replace")
        except Exception:
            text = raw.decode("latin-1", "replace")
        base_url = str(args.get("base_url") or "").strip()
        surface = extract_surface(text, base_url=base_url)
        max_items = int(args.get("max_items") or 80)
        for key in ("urls", "paths", "hosts", "js_endpoints", "params"):
            values = surface.get(key)
            if isinstance(values, list):
                surface[key] = values[:max_items]

        payload = json.dumps(surface, ensure_ascii=False)
        preview = payload
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        derived = self._write_artifact(
            ctx,
            payload.encode("utf-8"),
            media_type="application/json",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            parent_artifact_id=artifact_id,
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[derived],
            metadata={
                "surface": surface,
                "parent_artifact_id": artifact_id,
                "parent_sha256": getattr(ref, "sha256", ""),
                "input_bytes": len(raw),
                "input_sha256": sha256_hex(raw),
            },
            raw_complete=True,
        )
