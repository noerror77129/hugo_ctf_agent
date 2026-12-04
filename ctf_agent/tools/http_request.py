"""Controlled HTTP request tool.

Redirects are followed manually so every hop is scope-checked.  The complete
response (status line, headers and body) is written to a hashed artifact;
the model only sees a bounded, redacted preview.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ..redaction import DEFAULT_FLAG_PATTERN, decode_preview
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
from .http_common import (
    REDIRECT_STATUSES as _REDIRECT_STATUSES,
    carry_set_cookie,
    checked_headers as _checked_headers,
    origin_of as _origin,
    strip_credentials,
)


def _raw_response_bytes(response: httpx.Response, body: bytes) -> bytes:
    version = response.http_version or "HTTP/1.1"
    head = f"{version} {response.status_code} {response.reason_phrase}\r\n"
    for name, value in response.headers.multi_items():
        head += f"{name}: {value}\r\n"
    head += "\r\n"
    return head.encode("iso-8859-1", errors="replace") + body


class HttpRequestTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.request",
                planning={"purpose": "request-verification",
                          "consumes": ["endpoint", "contract", "session", "credential"],
                          "produces": "endpoint", "requires_verified": False},
                version="1",
                description="对已授权目标发送单个 HTTP 请求并保存完整响应",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                        },
                        "url": {"type": "string", "minLength": 1, "pattern": "^https?://"},
                        "headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "params": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "json": {"type": "object"},
                        "data": {"type": "string"},
                        "content_base64": {"type": "string"},
                        "multipart": {
                            "type": "object",
                            "additionalProperties": {
                                "oneOf": [
                                    {"type": "string"},
                                    {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {
                                            "value": {"type": "string"},
                                            "artifact_id": {"type": "string"},
                                            "content_base64": {
                                                "type": "string",
                                                "maxLength": 11_184_816,
                                            },
                                            "filename": {"type": "string"},
                                            "content_type": {"type": "string"},
                                        },
                                    },
                                ]
                            },
                        },
                        "cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "follow_redirects": {"type": "boolean"},
                        "verify_tls": {"type": "boolean"},
                    },
                    "required": ["method", "url"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "status_code": {"type": ["integer", "null"]},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=20,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def _build_multipart(
        self, spec: Any, ctx: ToolContext
    ) -> tuple[bytes, str, list[str], list[str]]:
        if not isinstance(spec, dict) or not spec:
            raise ValueError("multipart must be a non-empty object")
        boundary = "----CTFAgent" + secrets.token_hex(12)
        chunks: list[bytes] = []
        artifact_ids: list[str] = []
        echo_values: list[str] = []
        for raw_name, part in spec.items():
            name = str(raw_name)
            if not name or "\r" in name or "\n" in name or '"' in name:
                raise ValueError("invalid multipart field name")
            filename: str | None = None
            content_type: str | None = None
            data: bytes
            if isinstance(part, str):
                data = part.encode("utf-8")
            elif isinstance(part, dict):
                sources = [
                    key
                    for key in ("value", "artifact_id", "content_base64")
                    if part.get(key) is not None
                ]
                if len(sources) != 1:
                    raise ValueError(
                        f"multipart field {name} needs exactly one of "
                        "value/artifact_id/content_base64"
                    )
                if sources[0] == "artifact_id":
                    artifact_id = str(part["artifact_id"])
                    ref = ctx.artifact_reader.get_ref(artifact_id)
                    data = ctx.artifact_reader.read(artifact_id, 0, 8 * 1024 * 1024)
                    artifact_ids.append(artifact_id)
                    filename = str(part.get("filename") or f"{artifact_id}.bin")
                    content_type = str(part.get("content_type") or ref.media_type)
                    text = data.decode("latin-1", errors="replace")
                    echo_values.extend(
                        match.group(0) for match in DEFAULT_FLAG_PATTERN.finditer(text)
                    )
                elif sources[0] == "content_base64":
                    import base64 as _base64

                    try:
                        data = _base64.b64decode(
                            str(part["content_base64"]), validate=True
                        )
                    except Exception as exc:
                        raise ValueError(
                            f"multipart field {name} has invalid content_base64"
                        ) from exc
                    if len(data) > 8 * 1024 * 1024:
                        raise ValueError(
                            f"multipart field {name} exceeds the 8 MiB part limit"
                        )
                    filename = part.get("filename")
                    content_type = part.get("content_type") or "application/octet-stream"
                    text = data.decode("latin-1", errors="replace")
                    echo_values.extend(
                        match.group(0) for match in DEFAULT_FLAG_PATTERN.finditer(text)
                    )
                else:
                    data = str(part["value"]).encode("utf-8")
                    filename = part.get("filename")
                    content_type = part.get("content_type")
            else:
                raise ValueError(f"invalid multipart field {name}")
            if filename is not None:
                filename = str(filename)
                if "\r" in filename or "\n" in filename or '"' in filename:
                    raise ValueError("invalid multipart filename")
            header = f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
            if filename:
                header += f'; filename="{filename}"'
            header += "\r\n"
            if content_type:
                header += f"Content-Type: {content_type}\r\n"
            header += "\r\n"
            chunks.append(header.encode("utf-8"))
            chunks.append(data)
            chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode("ascii"))
        return (
            b"".join(chunks),
            f"multipart/form-data; boundary={boundary}",
            artifact_ids,
            echo_values,
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        method = str(args["method"]).upper()
        url = str(args["url"]).strip()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return self._error(action_id, code="invalid_url", message="URL must be http(s)", started_at=started)
        if not ctx.scope.allow_insecure_tls and args.get("verify_tls") is False:
            return self._error(
                action_id,
                code="insecure_tls_not_authorized",
                message="verify_tls=false is not authorized by the scope",
                started_at=started,
            )

        body_kind = sum(
            1
            for key in ("json", "data", "content_base64", "multipart")
            if args.get(key) is not None
        )
        if body_kind > 1:
            return self._error(
                action_id, code="invalid_arguments", message="use only one body field", started_at=started
            )
        body: bytes | None = None
        multipart_content_type: str | None = None
        request_artifact_ids: list[str] = []
        request_echo_values: list[str] = []
        json_body = args.get("json")
        if json_body is not None:
            import json as _json

            body = _json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        elif args.get("data") is not None:
            body = str(args["data"]).encode("utf-8")
        elif args.get("content_base64") is not None:
            try:
                body = base64.b64decode(str(args["content_base64"]), validate=True)
            except Exception:
                return self._error(
                    action_id, code="invalid_arguments", message="invalid content_base64", started_at=started
                )
        elif args.get("multipart") is not None:
            try:
                body, multipart_content_type, request_artifact_ids, request_echo_values = (
                    self._build_multipart(args["multipart"], ctx)
                )
            except Exception as exc:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message=str(exc),
                    started_at=started,
                )

        try:
            headers = _checked_headers(args.get("headers") or {})
        except ValueError as exc:
            return self._error(action_id, code="invalid_arguments", message=str(exc), started_at=started)
        if json_body is not None and not any(key.lower() == "content-type" for key in headers):
            headers["Content-Type"] = "application/json"
        if multipart_content_type and not any(key.lower() == "content-type" for key in headers):
            headers["Content-Type"] = multipart_content_type
        params_arg = args.get("params")
        # ``params={}`` makes httpx drop an existing query string; pass None
        # when the caller did not supply a separate params object.
        params = (
            {str(k): str(v) for k, v in params_arg.items()}
            if isinstance(params_arg, dict) and params_arg
            else None
        )
        cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
        follow = bool(args.get("follow_redirects", True))
        verify = bool(args.get("verify_tls", True))
        timeout = float(ctx.options.get("timeout_seconds") or self.spec().default_timeout_seconds)
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))

        current_url = url
        current_method = method
        current_body = body
        redirects: list[dict[str, Any]] = []
        final_response: httpx.Response | None = None
        final_body = b""
        truncated = False
        redirect_limit_hit = False
        session_restored = False
        max_redirects = 5

        try:
            with httpx.Client(
                verify=verify,
                timeout=httpx.Timeout(timeout),
                trust_env=False,
                follow_redirects=False,
            ) as client:
                for hop in range(max_redirects + 1):
                    if ctx.should_cancel():
                        return self._error(
                            action_id,
                            status=ToolResultStatus.TIMEOUT,
                            code="cancelled",
                            message="cancelled before request",
                            started_at=started,
                            metadata={"cancelled": True},
                        )
                    allowed, reason = ctx.scope_checker.check_url(current_url, ctx.scope)
                    if not allowed:
                        return self._error(
                            action_id,
                            code="scope_rejected",
                            message=reason,
                            started_at=started,
                            metadata={"url": redact_url(current_url), "redirects": redirects},
                        )
                    # Keep the cookie state under our explicit origin policy;
                    # httpx's automatic jar would otherwise forward Set-Cookie
                    # values across different origins/ports.
                    client.cookies.clear()
                    request_headers = dict(headers)
                    jar = get_jar(ctx)
                    merged_cookies = {}
                    if jar is not None:
                        merged_cookies.update(jar.values(current_url))
                    merged_cookies.update(cookies)
                    if merged_cookies:
                        cookie = SimpleCookie()
                        for key, value in merged_cookies.items():
                            cookie[key] = value
                        request_headers.setdefault("Cookie", cookie.output(header="", sep=";").strip())
                    request_params = params if hop == 0 else None
                    with client.stream(
                        current_method,
                        current_url,
                        headers=request_headers,
                        params=request_params,
                        content=current_body,
                    ) as response:
                        header_bytes = (
                            f"{response.http_version or 'HTTP/1.1'} {response.status_code} "
                            f"{response.reason_phrase}\r\n"
                        )
                        for name, value in response.headers.multi_items():
                            header_bytes += f"{name}: {value}\r\n"
                        header_bytes += "\r\n"
                        header_raw = header_bytes.encode("iso-8859-1", errors="replace")
                        cap = max(0, self.spec().max_output_bytes - len(header_raw))
                        body_buffer = bytearray()
                        for chunk in response.iter_bytes():
                            if ctx.should_cancel():
                                truncated = True
                                break
                            remaining_cap = cap - len(body_buffer)
                            if remaining_cap <= 0:
                                truncated = True
                                break
                            if len(chunk) > remaining_cap:
                                body_buffer.extend(chunk[:remaining_cap])
                                truncated = True
                                break
                            body_buffer.extend(chunk)
                        final_response = response
                        final_body = bytes(body_buffer)
                    if jar is not None:
                        session_restored = (
                            jar.observe(
                                current_url,
                                list(final_response.headers.get_list("set-cookie")),
                                status_code=final_response.status_code,
                                location=final_response.headers.get("location"),
                            )
                            or session_restored
                        )

                    if (
                        follow
                        and final_response.status_code in _REDIRECT_STATUSES
                        and final_response.headers.get("location")
                    ):
                        location = final_response.headers["location"]
                        next_url = urljoin(current_url, location)
                        redirects.append(
                            {
                                "status": final_response.status_code,
                                "from": redact_url(current_url),
                                "to": redact_url(next_url),
                            }
                        )
                        if hop >= max_redirects:
                            redirect_limit_hit = True
                            break
                        cross_origin = _origin(next_url) != _origin(current_url)
                        if cross_origin:
                            # Never forward credentials or cookies to a
                            # different origin reached through a redirect.
                            strip_credentials(headers)
                            cookies.clear()
                        else:
                            # Carry Set-Cookie values only within the origin.
                            carry_set_cookie(
                                cookies,
                                list(final_response.headers.get_list("set-cookie")),
                            )
                        if final_response.status_code in {301, 302, 303} and current_method not in {"GET", "HEAD"}:
                            current_method = "GET"
                            current_body = None
                            headers.pop("Content-Type", None)
                        current_url = next_url
                        continue
                    break
        except httpx.TimeoutException as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="timeout",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )
        except httpx.HTTPError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="http_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )
        except Exception as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="tool_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )

        if redirect_limit_hit:
            return self._error(
                action_id,
                code="too_many_redirects",
                message=f"exceeded {max_redirects} redirects",
                started_at=started,
                metadata={
                    "redirects": redirects,
                    "status_code": final_response.status_code if final_response else None,
                    "url": redact_url(current_url),
                },
            )
        if final_response is None:
            return self._error(
                action_id, code="no_response", message="no response produced", started_at=started
            )

        media_type = final_response.headers.get("content-type", "application/octet-stream")
        raw = _raw_response_bytes(final_response, final_body)
        if len(raw) > self.spec().max_output_bytes:
            raw = raw[: self.spec().max_output_bytes]
            truncated = True
        preview = decode_preview(raw, media_type, self.spec().max_preview_bytes)
        ref = self._write_artifact(
            ctx,
            raw,
            media_type=media_type,
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=truncated,
        )
        final_cookies = {}
        jar = get_jar(ctx)
        if jar is not None:
            final_cookies.update(jar.values(current_url))
        final_cookies.update(cookies)
        wire_txs: list[dict[str, Any]] = []
        try:
            from ..graph.wire import build_wire_transaction_from_http

            req_hdr_snapshot = dict(headers)
            if final_cookies and "cookie" not in {k.lower() for k in req_hdr_snapshot}:
                req_hdr_snapshot["Cookie"] = "; ".join(f"{k}=x" for k in final_cookies.keys())
            tx = build_wire_transaction_from_http(
                method=method,
                url=current_url,
                request_headers=req_hdr_snapshot,
                query_keys=list((args.get("params") or {}).keys()) if isinstance(args.get("params"), dict) else (),
                body_keys=list((args.get("json") or {}).keys()) if isinstance(args.get("json"), dict) else (),
                request_body=current_body if isinstance(current_body, bytes) else b"",
                status_code=final_response.status_code,
                response_headers={k: v for k, v in final_response.headers.multi_items()},
                response_multi_headers=list(final_response.headers.multi_items()),
                response_body=final_body,
                artifact_id=ref.artifact_id,
                source="http_request",
            )
            wire_txs.append(tx.to_dict())
        except Exception:
            pass
        metadata = {
            "method": method,
            "url": redact_url(url),
            "final_url": redact_url(current_url),
            "status_code": final_response.status_code,
            "reason": final_response.reason_phrase,
            "content_type": media_type,
            "bytes_read": len(raw),
            "body_sha256": hashlib.sha256(final_body).hexdigest(),
            "redirects": redirects,
            "cookies": final_cookies,
            "session_restored": session_restored,
            "request_artifact_ids": request_artifact_ids,
            "request_echo_values": request_echo_values,
            "truncated": truncated,
            "wire_transactions": wire_txs,
            "response_headers": {
                key: value
                for key, value in final_response.headers.multi_items()
                if key.lower() not in {"set-cookie"}
            },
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
            artifact_refs=[ref],
            metadata=metadata,
            raw_complete=ref.raw_complete,
            truncation_reason=ref.truncation_reason,
        )
