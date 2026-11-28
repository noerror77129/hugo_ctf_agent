"""Opt-in target-side execution and HTTP pivot tools.

These tools are deliberately absent unless ``enable_pivot`` is true and the
run scope explicitly authorizes internal pivot targets.  They do not contain
target recipes: the model supplies a primitive URL template (for execution) or
a tunnel URL template (for a target-side HTTP relay) discovered from evidence.
All target traffic is recorded as an artifact, and every hop is scope-checked.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import quote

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
from ..redaction import decode_preview, redact_url
from ..timeutil import utc_now
from .base import BaseTool
from .output_framing import extract_framed_output, frame_command, head_tail_preview


def _checked_headers(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("headers must be an object")
    result: dict[str, str] = {}
    for key, item in value.items():
        name = str(key)
        text = str(item)
        if any(char in name + text for char in "\r\n\x00"):
            raise ValueError("header names and values must not contain CR/LF/NUL")
        result[name] = text
    return result


def _substitute(template: str, values: dict[str, str]) -> str:
    result = template
    for key, value in values.items():
        result = result.replace("{" + key + "}", value)
    return result


def _read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    truncated = False
    for chunk in response.iter_bytes():
        room = limit - total
        if room <= 0:
            truncated = True
            break
        if len(chunk) > room:
            chunks.append(chunk[:room])
            total += room
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


class _PivotBase(BaseTool):
    def _result(
        self,
        ctx: Any,
        action_id: str,
        *,
        started: Any,
        body: bytes,
        content_type: str,
        status_code: int,
        request_url: str,
        metadata: dict[str, Any],
        truncated: bool,
        preview_override: str | None = None,
    ) -> ToolResult:
        ref = self._write_artifact(
            ctx,
            body,
            media_type=content_type or "application/octet-stream",
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=truncated,
        )
        max_preview = self.spec().max_preview_bytes
        if preview_override is not None:
            preview = head_tail_preview(preview_override, max_preview)
        else:
            ctype = (content_type or "").lower()
            is_text = (
                any(
                    tok in ctype
                    for tok in ("text/", "json", "xml", "javascript", "html")
                )
                or (not ctype and b"\x00" not in body[:4096])
            )
            if is_text and len(body) > max_preview:
                preview = head_tail_preview(
                    body.decode("utf-8", "replace"), max_preview
                )
            else:
                preview = decode_preview(body, content_type, max_preview)
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=preview,
            artifact_refs=[ref],
            metadata={
                **metadata,
                "method": metadata.get("method"),
                "url": redact_url(request_url),
                "status_code": status_code,
                "content_type": content_type,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "bytes_read": len(body),
                "truncated": truncated,
            },
            raw_complete=not truncated,
        )


class TargetExecTool(_PivotBase):
    """Send a command through an already-obtained HTTP execution primitive."""

    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="target.exec",
                description=(
                    "Send one command through a target-side execution primitive "
                    "the run has already confirmed (for example a webshell or "
                    "command-injection endpoint). url/body_template must contain "
                    "{cmd}; the command is URL-encoded or base64-encoded. The "
                    "primitive host must be in the direct authorized scope. "
                    "Disabled unless enable_pivot is on."
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "primitive URL template containing {cmd}",
                        },
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST"],
                        },
                        "command": {"type": "string", "minLength": 1, "maxLength": 8192},
                        "encoding": {
                            "type": "string",
                            "enum": ["url", "base64"],
                        },
                        "body_template": {
                            "type": "string",
                            "maxLength": 8192,
                            "description": "optional body template containing {cmd}",
                        },
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
                        "baseline_sha256": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 128,
                            "description": "optional baseline body sha256; confirmation is body_sha256 != this value",
                        },
                        "expect_contains": {
                            "type": "string",
                            "maxLength": 512,
                            "description": "optional marker expected in the command output",
                        },
                        "frame_output": {
                            "type": "boolean",
                            "description": "wrap command with start/end markers to extract clean stdout into preview",
                        },
                        "verify_tls": {"type": "boolean"},
                        "timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 120},
                    },
                    "required": ["url", "command"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "target_execution"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(retryable=False, max_retries=0),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: Any) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_pivot"):
            return self._error(
                action_id, code="disabled", message="pivot tools are disabled", started_at=started
            )
        template = str(args.get("url") or "")
        command = str(args.get("command") or "")
        body_template = str(args.get("body_template") or "")
        if "{cmd}" not in template and "{cmd}" not in body_template:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="url or body_template must contain {cmd}",
                started_at=started,
            )
        use_framing = bool(args.get("frame_output"))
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
            return self._error(action_id, code="invalid_arguments", message=str(exc), started_at=started)
        cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
        allowed, reason = ctx.scope_checker.check_url(url, ctx.scope)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        timeout = float(
            args.get("timeout_seconds") or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        method = str(args.get("method") or "GET").upper()
        verify = bool(args.get("verify_tls", True))
        try:
            with httpx.Client(
                trust_env=False, follow_redirects=False, verify=verify,
                timeout=httpx.Timeout(timeout),
            ) as client:
                with client.stream(
                    method,
                    url,
                    headers=headers,
                    cookies=cookies,
                    content=request_body.encode() if request_body is not None else None,
                ) as response:
                    body, truncated = _read_capped(response, self.spec().max_output_bytes)
                    body_sha = hashlib.sha256(body).hexdigest()
                    body_text = body.decode("utf-8", "replace")
                    extracted = (
                        extract_framed_output(body_text, start_marker, end_marker)
                        if use_framing
                        else None
                    )
                    expect = args.get("expect_contains")
                    baseline = args.get("baseline_sha256")
                    confirmed = None
                    if expect is not None:
                        check_text = extracted if extracted is not None else body_text
                        confirmed = str(expect) in check_text
                    elif baseline:
                        confirmed = body_sha != str(baseline)
                    extra_meta: dict[str, Any] = {
                        "method": method,
                        "target_side_execution": True,
                        "execution_confirmed": confirmed,
                        "command_sha256": hashlib.sha256(command.encode()).hexdigest(),
                        "command_bytes": len(command),
                        "encoding": encoding,
                    }
                    if use_framing:
                        extra_meta["framed_output_extracted"] = extracted is not None
                    return self._result(
                        ctx,
                        action_id,
                        started=started,
                        body=body,
                        content_type=response.headers.get("content-type", ""),
                        status_code=response.status_code,
                        request_url=url,
                        metadata=extra_meta,
                        truncated=truncated,
                        preview_override=extracted,
                    )
        except httpx.TimeoutException as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="timeout",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True, "target_side_execution": True},
            )
        except httpx.HTTPError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="http_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True, "target_side_execution": True},
            )


class PivotHttpTool(_PivotBase):
    """Relay an internal HTTP request through an authorized target-side tunnel."""

    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="pivot.http",
                description=(
                    "Relay one HTTP request to an internal target through a "
                    "tunnel endpoint already discovered on the authorized "
                    "compromised host. via_url must contain {target} (URL-encoded "
                    "target URL) or {target_b64} (standard base64). The via host "
                    "must be in the direct scope; target_url must be explicitly "
                    "authorized by allowed_pivot_cidrs/allowed_pivot_hosts. "
                    "Disabled unless enable_pivot is on."
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "via_url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "tunnel URL template containing {target} or {target_b64}",
                        },
                        "target_url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                        },
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
                        "data": {"type": "string", "maxLength": 65536},
                        "verify_tls": {"type": "boolean"},
                        "timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 120},
                    },
                    "required": ["via_url", "target_url"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "pivot"],
                scope_check=ScopeCheck.PIVOT,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(retryable=False, max_retries=0),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: Any) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_pivot"):
            return self._error(
                action_id, code="disabled", message="pivot tools are disabled", started_at=started
            )
        template = str(args.get("via_url") or "")
        target_url = str(args.get("target_url") or "")
        if "{target}" not in template and "{target_b64}" not in template:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="via_url must contain {target} or {target_b64}",
                started_at=started,
            )
        via_url = _substitute(
            template,
            {
                "target": quote(target_url, safe=""),
                "target_b64": base64.b64encode(target_url.encode()).decode(),
            },
        )
        allowed, reason = ctx.scope_checker.check_url(via_url, ctx.scope)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        allowed, reason = ctx.scope_checker.check_pivot_url(target_url, ctx.scope)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        try:
            headers = _checked_headers(args.get("headers"))
        except ValueError as exc:
            return self._error(action_id, code="invalid_arguments", message=str(exc), started_at=started)
        cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
        timeout = float(
            args.get("timeout_seconds") or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        method = str(args.get("method") or "GET").upper()
        verify = bool(args.get("verify_tls", True))
        data = args.get("data")
        try:
            with httpx.Client(
                trust_env=False, follow_redirects=False, verify=verify,
                timeout=httpx.Timeout(timeout),
            ) as client:
                with client.stream(
                    method,
                    via_url,
                    headers=headers,
                    cookies=cookies,
                    content=str(data).encode() if data is not None else None,
                ) as response:
                    body, truncated = _read_capped(response, self.spec().max_output_bytes)
                    return self._result(
                        ctx,
                        action_id,
                        started=started,
                        body=body,
                        content_type=response.headers.get("content-type", ""),
                        status_code=response.status_code,
                        request_url=via_url,
                        metadata={
                            "method": method,
                            "pivot": True,
                            "via_url": redact_url(via_url),
                            "target_url": redact_url(target_url),
                        },
                        truncated=truncated,
                    )
        except httpx.TimeoutException as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="timeout",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True, "pivot": True},
            )
        except httpx.HTTPError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="http_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True, "pivot": True},
            )
