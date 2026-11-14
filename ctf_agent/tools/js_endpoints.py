"""Deterministic HTML/JS endpoint extraction from an existing artifact."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin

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


_PATTERNS = [
    re.compile(r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|XMLHttpRequest\.open)\s*\(\s*['"`]([^'"`\s]+)""", re.I),
    re.compile(r"""(?:url|endpoint|api|action)\s*[:=]\s*['"](/[^'"\s]+)""", re.I),
    re.compile(r"""\b(?:href|src|action)\s*=\s*["']([^"'#\s]+)""", re.I),
    re.compile(r"""["'](/api/[^"'\s]+)["']""", re.I),
]
_BAD_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:")


class JsEndpointTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="js.extract_endpoints",
                planning={"purpose": "surface-extraction", "consumes": ["endpoint", "loot"],
                          "produces": "endpoint", "requires_artifact": True},
                version="1",
                description="从 HTML/JS artifact 中确定性提取 fetch/axios/href/form action/src 端点，供后续 probe/request 使用",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "base_url": {"type": "string", "pattern": "^https?://"},
                        "max_endpoints": {"type": "integer", "minimum": 1, "maximum": 300},
                    },
                    "required": ["artifact_id"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "endpoints": {"type": "array"},
                        "count": {"type": "integer"},
                    },
                    "required": ["endpoints"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.ARTIFACT_REF,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=262144,
                max_preview_bytes=16384,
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
        base_url = args.get("base_url")
        max_endpoints = max(1, min(int(args.get("max_endpoints", 100)), 300))
        try:
            data = ctx.artifact_reader.read(artifact_id, 0, 1_000_000)
            ref = ctx.artifact_reader.get_ref(artifact_id)
        except Exception as exc:
            return self._error(
                action_id,
                code="artifact_access_error",
                message=str(exc),
                started_at=started,
            )
        text = data.decode("utf-8", errors="replace")
        endpoints: list[str] = []
        seen: set[str] = set()
        for pattern in _PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(1).strip().strip("'\"").rstrip(".,;")
                if not value or value.startswith("#") or value.lower().startswith(_BAD_SCHEMES):
                    continue
                if base_url:
                    value = urljoin(str(base_url), value)
                if value in seen:
                    continue
                seen.add(value)
                endpoints.append(value)
                if len(endpoints) >= max_endpoints:
                    break
            if len(endpoints) >= max_endpoints:
                break
        payload = {
            "artifact_id": artifact_id,
            "parent_source": ref.observation_source.value,
            "base_url": base_url,
            "endpoints": endpoints,
            "count": len(endpoints),
        }
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        preview = payload_bytes.decode("utf-8")[: self.spec().max_preview_bytes]
        result_ref = self._write_artifact(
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
            preview=preview,
            artifact_refs=[result_ref],
            metadata=payload,
            raw_complete=result_ref.raw_complete,
        )
