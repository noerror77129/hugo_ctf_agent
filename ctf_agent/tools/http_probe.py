"""Bounded batch path probing for discovery.

This tool intentionally returns only status/length/type summaries, not response
bodies.  A candidate path must be re-fetched with ``http.request`` before it can
be cited as target evidence.  That keeps probing cheap while preserving the
raw-observation evidence rule.
"""
from __future__ import annotations

import json
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urljoin

import httpx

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
from ..redaction import redact_url
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from ..cookies import get_jar
from .http_common import checked_headers as _checked_headers


class HttpProbeTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.probe_paths",
                planning={"purpose": "surface-coverage", "consumes": ["endpoint"],
                          "produces": "endpoint", "estimated_calls": 2},
                version="1",
                description="对已授权目标批量探测路径，返回状态码/长度/Content-Type/Location；只做发现，正文需再用 http.request 获取",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "base_url": {"type": "string", "pattern": "^https?://"},
                        "paths": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 40,
                            "items": {"type": "string", "minLength": 1},
                        },
                        "method": {"type": "string", "enum": ["GET", "HEAD"]},
                        "headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120},
                    },
                    "required": ["base_url", "paths"],
                },
                output_schema={
                    "type": "object",
                    "properties": {"results": {"type": "array"}},
                    "required": ["results"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.MODEL_TEXT,
                default_timeout_seconds=10,
                max_output_bytes=131072,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        base_url = str(args["base_url"]).strip()
        paths = [str(item) for item in args.get("paths") or [] if str(item).strip()]
        method = str(args.get("method") or "GET").upper()
        try:
            headers = _checked_headers(args.get("headers") or {})
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc), started_at=started
            )
        cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
        timeout = float(
            args.get("timeout_seconds") or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        results: list[dict[str, Any]] = []
        jar = get_jar(ctx)
        try:
            with httpx.Client(
                trust_env=False,
                timeout=httpx.Timeout(timeout),
                follow_redirects=False,
            ) as client:
                for path in paths:
                    if ctx.should_cancel():
                        results.append({"path": path, "error": "cancelled"})
                        break
                    full = urljoin(base_url, path)
                    allowed, reason = ctx.scope_checker.check_url(full, ctx.scope)
                    if not allowed:
                        results.append(
                            {"path": path, "url": redact_url(full), "error": f"scope: {reason}"}
                        )
                        continue
                    request_headers = dict(headers)
                    merged = {}
                    if jar is not None:
                        merged.update(jar.values(full))
                    merged.update(cookies)
                    if merged:
                        cookie = SimpleCookie()
                        for key, value in merged.items():
                            cookie[key] = value
                        request_headers.setdefault(
                            "Cookie", cookie.output(header="", sep=";").strip()
                        )
                    try:
                        with client.stream(
                            method, full, headers=request_headers
                        ) as response:
                            content_length = response.headers.get("content-length")
                            try:
                                length = int(content_length) if content_length else None
                            except ValueError:
                                length = None
                            result = {
                                "path": path,
                                "url": redact_url(full),
                                "status": response.status_code,
                                "length": length,
                                "content_type": response.headers.get("content-type"),
                                "location": redact_url(response.headers.get("location", "")),
                            }
                            if jar is not None and jar.observe(
                                full,
                                list(response.headers.get_list("set-cookie")),
                                status_code=response.status_code,
                                location=response.headers.get("location"),
                            ):
                                result["session_restored"] = True
                            results.append(result)
                    except httpx.TimeoutException:
                        results.append(
                            {"path": path, "url": redact_url(full), "error": "timeout"}
                        )
                    except httpx.HTTPError as exc:
                        results.append(
                            {
                                "path": path,
                                "url": redact_url(full),
                                "error": redact_url(str(exc))[:300],
                            }
                        )
        except Exception as exc:
            return self._error(
                action_id,
                code="probe_error",
                message=redact_url(str(exc)),
                started_at=started,
            )
        payload = {"base_url": redact_url(base_url), "method": method, "results": results}
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        preview = payload_bytes.decode("utf-8")[: self.spec().max_preview_bytes]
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
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[ref],
            metadata=payload,
            raw_complete=ref.raw_complete,
        )
