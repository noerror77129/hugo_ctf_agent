"""Bounded batch path probing.

The probe intentionally returns only status/length/type/hash summaries; each
response body is archived as a normal ``TARGET_DIRECT`` artifact.  A candidate
must be re-read (or fetched with ``http.request``) before the model treats it
as a complete observation.  Scope checks, redirect handling and cookie policy
are delegated to the existing ``http.request`` primitive.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from typing import Any
from urllib.parse import urljoin, urlsplit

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
from ..cookies import OriginCookieJar
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .http_request import HttpRequestTool


class HttpProbeTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.probe",
                version="1",
                description=(
                    "有界批量路径/方法探测：对一个已授权 base_url 下的多个路径并发发送请求，"
                    "只返回状态码/长度/类型/正文哈希与 artifact_id，不返回正文；"
                    "完整响应仍按 TARGET_DIRECT 归档。适合目录/路由/方法/参数表面覆盖。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "base_url": {"type": "string", "minLength": 1, "maxLength": 2048},
                        "paths": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 80,
                            "items": {"type": "string", "minLength": 1, "maxLength": 2048},
                        },
                        "method": {
                            "type": "string",
                            "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                            "default": "GET",
                        },
                        "headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "concurrency": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 8,
                            "default": 4,
                        },
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.5,
                            "maximum": 10,
                            "default": 3,
                        },
                        "follow_redirects": {"type": "boolean", "default": False},
                    },
                    "required": ["base_url", "paths"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "results": {"type": "array"},
                        "summary": {"type": "object"},
                    },
                    "required": ["results", "summary"],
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
        base_url = str(args.get("base_url") or "").strip()
        paths = [str(item).strip() for item in (args.get("paths") or []) if str(item).strip()]
        if not base_url.startswith(("http://", "https://")):
            return self._error(
                action_id, code="invalid_arguments", message="base_url must be http(s)"
            )
        if not paths:
            return self._error(
                action_id, code="invalid_arguments", message="paths must not be empty"
            )
        paths = paths[:80]
        method = str(args.get("method") or "GET").upper()
        headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        cookies = args.get("cookies") if isinstance(args.get("cookies"), dict) else {}
        concurrency = max(1, min(8, int(args.get("concurrency") or 4)))
        timeout = max(0.5, min(10.0, float(args.get("timeout_seconds") or 3)))
        follow = bool(args.get("follow_redirects", False))

        # Resolve relative paths against base_url and keep only http(s).
        targets: list[tuple[str, str]] = []
        for path in paths:
            url = path if path.startswith(("http://", "https://")) else urljoin(base_url, path)
            targets.append((path, url))

        tool = HttpRequestTool()
        results: list[dict[str, Any]] = []
        artifact_refs: list[Any] = []

        def _one(item: tuple[str, str]) -> dict[str, Any]:
            path, url = item
            local_ctx = replace(
                ctx,
                cookie_jar=OriginCookieJar(),
                options={
                    **ctx.options,
                    "timeout_seconds": timeout,
                    "action_id": action_id,
                },
            )
            call_args = {
                "method": method,
                "url": url,
                "headers": headers,
                "cookies": cookies,
                "follow_redirects": follow,
            }
            try:
                result = tool.execute(call_args, local_ctx)
            except Exception as exc:
                return {
                    "path": path,
                    "url": url,
                    "status": "tool_error",
                    "error_code": "tool_exception",
                    "error_message": str(exc)[:200],
                }
            meta = result.metadata if isinstance(result.metadata, dict) else {}
            refs = list(result.artifact_refs or [])
            item_out: dict[str, Any] = {
                "path": path,
                "url": url,
                "status": result.status.value,
                "method": method,
                "status_code": meta.get("status_code"),
                "bytes_read": meta.get("bytes_read"),
                "content_type": meta.get("content_type"),
                "body_sha256": meta.get("body_sha256"),
                "artifact_ids": [getattr(ref, "artifact_id", "") for ref in refs],
                "location": (meta.get("response_headers") or {}).get("location")
                if isinstance(meta.get("response_headers"), dict)
                else None,
            }
            if result.error_code:
                item_out["error_code"] = result.error_code
            if result.status == ToolResultStatus.OUTCOME_UNKNOWN:
                item_out["outcome_unknown"] = True
            return item_out

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {pool.submit(_one, item): item for item in targets}
            by_path: dict[str, dict[str, Any]] = {}
            for future in as_completed(futures):
                item = future.result()
                by_path[str(item.get("path"))] = item
                for artifact_id in item.get("artifact_ids") or []:
                    try:
                        artifact_refs.append(ctx.artifact_reader.get_ref(artifact_id))
                    except Exception:
                        continue
        for path, _url in targets:
            results.append(by_path.get(path, {"path": path, "status": "missing"}))

        status_counts: dict[str, int] = {}
        interesting = 0
        for item in results:
            key = str(item.get("status_code") if item.get("status_code") is not None else item.get("status"))
            status_counts[key] = status_counts.get(key, 0) + 1
            code = item.get("status_code")
            if code is not None and int(code) not in {404, 400, 405}:
                interesting += 1
        summary = {
            "requested": len(targets),
            "completed": len([r for r in results if r.get("status") == "ok"]),
            "status_counts": status_counts,
            "interesting": interesting,
            "method": method,
            "follow_redirects": follow,
        }
        payload = {"results": results, "summary": summary}
        preview = json.dumps(payload, ensure_ascii=False)
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        try:
            parsed = urlsplit(base_url)
            host = parsed.hostname or ""
        except ValueError:
            host = ""
        surface = {
            "paths": [item.get("path") for item in results if item.get("path")],
            "hosts": [host] if host else [],
            "technologies": {},
        }
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=artifact_refs[:80],
            metadata={
                "surface": surface,
                "probe_summary": summary,
                "probe_results": results[:80],
            },
            raw_complete=all(
                bool(getattr(ref, "raw_complete", False)) for ref in artifact_refs
            )
            if artifact_refs
            else False,
        )
