"""Paired request comparison for authorization and differential testing.

Each request goes through the existing ``http.request`` primitive (scope
checks, redirect policy, cookie policy, raw archiving).  The tool returns a
bounded structural diff: status, length, content type, body hash, header
changes and a small line-level sample.  Both raw responses remain the
authoritative evidence.
"""
from __future__ import annotations

import difflib
import json
from typing import Any
from urllib.parse import urlsplit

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
from .http_request import HttpRequestTool


class HttpCompareTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.compare",
                version="1",
                description=(
                    "成对/少量请求差异对比：对 2–4 个已授权请求依次执行，比较状态码、长度、"
                    "类型、正文哈希、响应头与少量正文行差异；适合认证/越权/参数变体的判别。"
                    "原始响应仍完整归档为 TARGET_DIRECT。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "requests": {
                            "type": "array",
                            "minItems": 2,
                            "maxItems": 4,
                            "items": {
                                "type": "object",
                                "additionalProperties": False,
                                "properties": {
                                    "url": {"type": "string", "minLength": 1, "maxLength": 2048},
                                    "method": {
                                        "type": "string",
                                        "enum": [
                                            "GET",
                                            "POST",
                                            "PUT",
                                            "PATCH",
                                            "DELETE",
                                            "HEAD",
                                            "OPTIONS",
                                        ],
                                    },
                                    "headers": {
                                        "type": "object",
                                        "additionalProperties": {"type": "string"},
                                    },
                                    "cookies": {
                                        "type": "object",
                                        "additionalProperties": {"type": "string"},
                                    },
                                    "data": {"type": "string"},
                                    "json": {"type": "object"},
                                    "follow_redirects": {"type": "boolean"},
                                },
                                "required": ["url"],
                            },
                        },
                        "compare_body": {"type": "boolean", "default": True},
                        "max_body_chars": {
                            "type": "integer",
                            "minimum": 200,
                            "maximum": 20000,
                            "default": 4000,
                        },
                    },
                    "required": ["requests"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "requests": {"type": "array"},
                        "comparisons": {"type": "array"},
                    },
                    "required": ["requests", "comparisons"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_capability_tools.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        requests = args.get("requests") or []
        if not isinstance(requests, list) or not 2 <= len(requests) <= 4:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="requests must contain 2-4 items",
            )
        compare_body = bool(args.get("compare_body", True))
        max_body_chars = max(200, min(20000, int(args.get("max_body_chars") or 4000)))
        tool = HttpRequestTool()
        observations: list[dict[str, Any]] = []
        artifact_refs: list[Any] = []
        for index, item in enumerate(requests):
            if not isinstance(item, dict):
                observations.append({"index": index, "status": "tool_error", "error_code": "invalid_request"})
                continue
            call_args = {
                "method": str(item.get("method") or "GET").upper(),
                "url": str(item.get("url") or ""),
                "headers": item.get("headers") if isinstance(item.get("headers"), dict) else {},
                "cookies": item.get("cookies") if isinstance(item.get("cookies"), dict) else {},
                "follow_redirects": bool(item.get("follow_redirects", True)),
            }
            if isinstance(item.get("json"), dict):
                call_args["json"] = item["json"]
            if isinstance(item.get("data"), str):
                call_args["data"] = item["data"]
            try:
                result = tool.execute(call_args, ctx)
            except Exception as exc:
                observations.append(
                    {
                        "index": index,
                        "url": call_args["url"],
                        "status": "tool_error",
                        "error_code": "tool_exception",
                        "error_message": str(exc)[:200],
                    }
                )
                continue
            meta = result.metadata if isinstance(result.metadata, dict) else {}
            refs = list(result.artifact_refs or [])
            artifact_refs.extend(refs)
            observations.append(
                {
                    "index": index,
                    "url": call_args["url"],
                    "method": call_args["method"],
                    "status": result.status.value,
                    "status_code": meta.get("status_code"),
                    "bytes_read": meta.get("bytes_read"),
                    "content_type": meta.get("content_type"),
                    "body_sha256": meta.get("body_sha256"),
                    "artifact_ids": [getattr(ref, "artifact_id", "") for ref in refs],
                    "headers": _header_view(meta.get("response_headers")),
                    "preview": str(result.preview or "")[:max_body_chars] if compare_body else "",
                    "error_code": result.error_code,
                }
            )

        comparisons: list[dict[str, Any]] = []
        base = observations[0] if observations else {}
        for item in observations[1:]:
            comparison = _compare_pair(base, item, max_body_chars=max_body_chars)
            comparisons.append(comparison)

        payload = {"requests": observations, "comparisons": comparisons}
        preview = json.dumps(payload, ensure_ascii=False)
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        hosts: list[str] = []
        paths: list[str] = []
        for item in observations:
            try:
                parsed = urlsplit(str(item.get("url") or ""))
            except ValueError:
                continue
            if parsed.hostname and parsed.hostname not in hosts:
                hosts.append(parsed.hostname)
            if parsed.path and parsed.path not in paths:
                paths.append(parsed.path)
        surface = {"paths": paths, "hosts": hosts, "technologies": {}}
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=artifact_refs[:8],
            metadata={
                "surface": surface,
                "compared": observations,
                "comparisons": comparisons,
            },
            raw_complete=all(
                bool(getattr(ref, "raw_complete", False)) for ref in artifact_refs
            )
            if artifact_refs
            else False,
        )


def _header_view(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    keep = {
        "content-type",
        "location",
        "server",
        "x-powered-by",
        "www-authenticate",
        "content-length",
        "cache-control",
    }
    return {
        str(key): str(value)[:200]
        for key, value in headers.items()
        if str(key).lower() in keep
    }


def _compare_pair(
    left: dict[str, Any], right: dict[str, Any], *, max_body_chars: int
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "left_index": left.get("index"),
        "right_index": right.get("index"),
        "status_changed": left.get("status_code") != right.get("status_code"),
        "length_delta": _delta(left.get("bytes_read"), right.get("bytes_read")),
        "body_hash_changed": bool(left.get("body_sha256"))
        and bool(right.get("body_sha256"))
        and left.get("body_sha256") != right.get("body_sha256"),
        "content_type_changed": left.get("content_type") != right.get("content_type"),
    }
    left_headers = left.get("headers") or {}
    right_headers = right.get("headers") or {}
    header_changes = {
        key: {"left": left_headers.get(key), "right": right_headers.get(key)}
        for key in sorted(set(left_headers) | set(right_headers))
        if left_headers.get(key) != right_headers.get(key)
    }
    if header_changes:
        result["header_changes"] = header_changes
    left_body = str(left.get("preview") or "")
    right_body = str(right.get("preview") or "")
    if left_body or right_body:
        diff = _line_diff(left_body, right_body, max_chars=max_body_chars)
        if diff:
            result["body_diff"] = diff
    return result


def _delta(left: Any, right: Any) -> int | None:
    try:
        return int(right) - int(left)
    except (TypeError, ValueError):
        return None


def _line_diff(left: str, right: str, *, max_chars: int) -> dict[str, Any]:
    left_lines = left.splitlines()
    right_lines = right.splitlines()
    added: list[str] = []
    removed: list[str] = []
    matcher = difflib.SequenceMatcher(a=left_lines, b=right_lines)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in {"replace", "delete"}:
            removed.extend(left_lines[i1:i2][:20])
        if tag in {"replace", "insert"}:
            added.extend(right_lines[j1:j2][:20])
    if not added and not removed:
        return {}
    return {
        "added": [line[:300] for line in added[:20]],
        "removed": [line[:300] for line in removed[:20]],
        "added_count": len(added),
        "removed_count": len(removed),
        "truncated": len(json.dumps({"a": added, "r": removed})) > max_chars,
    }
