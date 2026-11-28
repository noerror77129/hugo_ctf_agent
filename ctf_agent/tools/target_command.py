"""Shared target-side command execution through an HTTP primitive.

Used by ``target.exec``-style helpers that need to run a fixed diagnostic
script (network discovery, privilege checks) and parse its output.  The
primitive URL/template must already be tied to an execution primitive the run
has confirmed; this module only performs the HTTP transport, scope check and
full-artifact capture.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import quote

import httpx

from ..contracts import ObservationSource, ToolResult, ToolResultStatus, ToolSpec
from ..redaction import decode_preview, redact_url
from ..timeutil import utc_now
from .base import ToolContext
from .output_framing import extract_framed_output, frame_command, head_tail_preview
from .pivot import _checked_headers, _read_capped, _substitute


def _is_text_like(content_type: str, body: bytes) -> bool:
    ctype = (content_type or "").lower()
    if any(
        token in ctype
        for token in ("text/", "json", "xml", "javascript", "html", "x-www-form-urlencoded")
    ):
        return True
    if not ctype:
        return b"\x00" not in body[:4096]
    return False


def run_primitive(
    ctx: ToolContext,
    spec: ToolSpec,
    args: dict[str, Any],
    command: str,
    *,
    metadata: dict[str, Any] | None = None,
    frame_output: bool = False,
) -> tuple[ToolResult, str]:
    """Run ``command`` through ``args['url']`` and return (result, body text)."""
    started = utc_now()
    action_id = str(ctx.options.get("action_id", ""))
    template = str(args.get("url") or "")
    body_template = str(args.get("body_template") or "")
    if "{cmd}" not in template and "{cmd}" not in body_template:
        return _error(
            action_id, spec, started,
            code="invalid_arguments",
            message="url or body_template must contain {cmd}",
        ), ""
    use_framing = bool(frame_output or args.get("frame_output"))
    start_marker = ""
    end_marker = ""
    sent_command = command
    if use_framing:
        sent_command, start_marker, end_marker = frame_command(command)
    encoding = str(args.get("encoding") or "url")
    encoded = (
        base64.b64encode(sent_command.encode()).decode()
        if encoding == "base64"
        else quote(sent_command, safe="")
    )
    url = _substitute(template, {"cmd": encoded})
    request_body = (
        _substitute(body_template, {"cmd": encoded}) if body_template else None
    )
    try:
        headers = _checked_headers(args.get("headers"))
    except ValueError as exc:
        return _error(
            action_id, spec, started,
            code="invalid_arguments", message=str(exc),
        ), ""
    cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
    allowed, reason = ctx.scope_checker.check_url(url, ctx.scope)
    if not allowed:
        allowed, reason = ctx.scope_checker.check_pivot_url(url, ctx.scope)
    if not allowed:
        return _error(
            action_id, spec, started,
            code="scope_rejected", message=reason,
        ), ""
    timeout = float(args.get("timeout_seconds") or spec.default_timeout_seconds)
    remaining = ctx.remaining_seconds()
    if remaining is not None:
        timeout = max(0.1, min(timeout, remaining))
    method = str(args.get("method") or "GET").upper()
    verify = bool(args.get("verify_tls", True))
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            verify=verify,
            timeout=httpx.Timeout(timeout),
        ) as client:
            with client.stream(
                method,
                url,
                headers=headers,
                cookies=cookies,
                content=request_body.encode() if request_body is not None else None,
            ) as response:
                body, truncated = _read_capped(response, spec.max_output_bytes)
                content_type = response.headers.get("content-type", "")
                ref = ctx.artifact_sink.put_chunks(
                    [body],
                    run_id=ctx.run_id,
                    instance_id=ctx.instance_id,
                    media_type=content_type or "application/octet-stream",
                    source_tool=spec.tool_id,
                    source_action_id=action_id or None,
                    observation_source=ObservationSource.TARGET_DIRECT,
                    max_bytes=spec.max_output_bytes,
                    truncated=truncated,
                )
                text = body.decode("utf-8", "replace")
                extracted = (
                    extract_framed_output(text, start_marker, end_marker)
                    if use_framing
                    else None
                )
                effective_text = extracted if extracted is not None else text
                if extracted is not None:
                    preview = head_tail_preview(extracted, spec.max_preview_bytes)
                elif _is_text_like(content_type, body) and len(text) > spec.max_preview_bytes:
                    preview = head_tail_preview(text, spec.max_preview_bytes)
                else:
                    preview = decode_preview(body, content_type, spec.max_preview_bytes)
                extra_meta = dict(metadata or {})
                if use_framing:
                    extra_meta["framed_output_extracted"] = extracted is not None
                finished = utc_now()
                result = ToolResult(
                    action_id=action_id,
                    tool_id=spec.tool_id,
                    tool_version=spec.version,
                    status=ToolResultStatus.OK,
                    started_at=started,
                    finished_at=finished,
                    duration_ms=max(
                        0, int((finished - started).total_seconds() * 1000)
                    ),
                    preview=preview,
                    artifact_refs=[ref],
                    metadata={
                        "method": method,
                        "url": redact_url(url),
                        "status_code": response.status_code,
                        "content_type": content_type,
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "bytes_read": len(body),
                        "truncated": truncated,
                        "target_side_execution": True,
                        **extra_meta,
                    },
                    raw_complete=not truncated,
                )
                return result, effective_text
    except httpx.TimeoutException as exc:
        return _error(
            action_id, spec, started,
            status=ToolResultStatus.TIMEOUT,
            code="timeout", message=redact_url(str(exc)),
            metadata={"outcome_unknown": True, "target_side_execution": True},
        ), ""
    except httpx.HTTPError as exc:
        return _error(
            action_id, spec, started,
            status=ToolResultStatus.OUTCOME_UNKNOWN,
            code="http_error", message=redact_url(str(exc)),
            metadata={"outcome_unknown": True, "target_side_execution": True},
        ), ""


def _error(
    action_id: str,
    spec: ToolSpec,
    started: Any,
    *,
    status: ToolResultStatus = ToolResultStatus.TOOL_ERROR,
    code: str,
    message: str,
    metadata: dict[str, Any] | None = None,
) -> ToolResult:
    finished = utc_now()
    return ToolResult(
        action_id=action_id,
        tool_id=spec.tool_id,
        tool_version=spec.version,
        status=status,
        started_at=started,
        finished_at=finished,
        duration_ms=0,
        preview="",
        artifact_refs=[],
        metadata=metadata or {},
        raw_complete=False,
        error_code=code,
        error_message=message,
    )
