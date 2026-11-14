"""Bounded raw TCP exchange for non-HTTP services.

One call opens one connection, optionally sends a byte string, then reads until
EOF, a delimiter, an idle timeout or a byte cap.  The received bytes are
archived as a target-direct artifact; the send payload is never copied into
metadata or the preview (only its length and hash).
"""
from __future__ import annotations

import base64
import hashlib
import socket
import time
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
from ..redaction import decode_preview, redact_url
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .tcp_common import TcpConnectError, TcpScopeError, connect_checked


_MAX_BYTES = 1024 * 1024
_MAX_SEND = 1024 * 1024


def _text_or_binary(data: bytes) -> str:
    try:
        data.decode("utf-8")
        return "text/plain"
    except UnicodeDecodeError:
        return "application/octet-stream"


class TcpExchangeTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="tcp.exchange",
                planning={"purpose": "protocol-observation", "consumes": ["service"],
                          "produces": "service", "requires_raw_tcp": True},
                version="1",
                description="对已授权目标做一次有界原始 TCP 交换（telnet/Redis/自定义协议）；不发 Send 时只读 banner",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "send": {"type": "string", "maxLength": _MAX_SEND},
                        "send_base64": {"type": "string", "maxLength": 1_398_104},
                        "read_until": {"type": "string", "maxLength": 4096},
                        "read_until_base64": {"type": "string", "maxLength": 5464},
                        "max_bytes": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": _MAX_BYTES,
                        },
                        "connect_timeout_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 30,
                        },
                        "read_timeout_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 30,
                        },
                        "shutdown_write": {"type": "boolean"},
                        "tls": {"type": "boolean"},
                        "verify_tls": {"type": "boolean"},
                        "server_name": {"type": "string", "minLength": 1, "maxLength": 253},
                    },
                    "required": ["host", "port"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "bytes_read": {"type": "integer"},
                        "connected_ip": {"type": ["string", "null"]},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=20,
                max_output_bytes=_MAX_BYTES,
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

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        host = str(args["host"]).strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if (
            not host
            or "://" in host
            or any(char in host for char in "\x00\r\n /\\")
        ):
            return self._error(
                action_id, code="invalid_host", message="invalid TCP host", started_at=started
            )
        try:
            port = int(args["port"])
        except (TypeError, ValueError):
            return self._error(
                action_id, code="invalid_port", message="port must be an integer", started_at=started
            )
        if not 1 <= port <= 65535:
            return self._error(
                action_id, code="invalid_port", message=f"port out of range: {port}", started_at=started
            )

        send_text = args.get("send")
        send_b64 = args.get("send_base64")
        if send_text is not None and send_b64 is not None:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="use only one of send/send_base64",
                started_at=started,
            )
        payload = b""
        if send_b64 is not None:
            try:
                payload = base64.b64decode(str(send_b64), validate=True)
            except Exception:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="invalid send_base64",
                    started_at=started,
                )
        elif send_text is not None:
            payload = str(send_text).encode("utf-8")
        if len(payload) > _MAX_SEND:
            return self._error(
                action_id,
                code="invalid_arguments",
                message=f"send payload exceeds {_MAX_SEND} bytes",
                started_at=started,
            )

        until_text = args.get("read_until")
        until_b64 = args.get("read_until_base64")
        if until_text is not None and until_b64 is not None:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="use only one of read_until/read_until_base64",
                started_at=started,
            )
        read_until: bytes | None = None
        if until_b64 is not None:
            try:
                read_until = base64.b64decode(str(until_b64), validate=True)
            except Exception:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="invalid read_until_base64",
                    started_at=started,
                )
        elif until_text is not None:
            read_until = str(until_text).encode("utf-8")
        if read_until is not None and not read_until:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="read_until must not be empty",
                started_at=started,
            )

        max_bytes = max(1, min(int(args.get("max_bytes", 65536)), _MAX_BYTES))
        connect_timeout = max(1.0, min(float(args.get("connect_timeout_seconds", 10)), 30.0))
        read_timeout = max(1.0, min(float(args.get("read_timeout_seconds", 2)), 30.0))
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            connect_timeout = max(0.1, min(connect_timeout, remaining))
            read_timeout = max(0.1, min(read_timeout, remaining))
        shutdown_write = bool(args.get("shutdown_write", False))
        tls = bool(args.get("tls", False))
        verify = bool(args.get("verify_tls", True))
        server_name = args.get("server_name")
        if server_name is not None:
            server_name = str(server_name).strip() or None
        if not ctx.scope.allow_insecure_tls and tls and args.get("verify_tls") is False:
            return self._error(
                action_id,
                code="insecure_tls_not_authorized",
                message="verify_tls=false is not authorized by the scope",
                started_at=started,
            )

        try:
            conn = connect_checked(
                ctx,
                host=host,
                port=port,
                tls=tls,
                verify_tls=verify,
                server_name=server_name,
                timeout=connect_timeout,
            )
        except TcpScopeError as exc:
            return self._error(
                action_id,
                code="scope_rejected",
                message=str(exc),
                started_at=started,
            )
        except TcpConnectError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT if exc.timeout else ToolResultStatus.TOOL_ERROR,
                code=exc.code,
                message=str(exc),
                started_at=started,
                metadata={
                    "outcome_unknown": exc.outcome_unknown,
                    "host": host,
                    "port": port,
                },
            )
        except Exception as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="tcp_error",
                message=str(exc),
                started_at=started,
                metadata={"outcome_unknown": True, "host": host, "port": port},
            )

        sock = conn.sock
        sent_bytes = 0
        send_sha256 = hashlib.sha256(payload).hexdigest() if payload else None
        buffer = bytearray()
        truncated = False
        cancelled = False
        read_timed_out = False
        peer_closed = False
        matched = False
        send_error: str | None = None
        try:
            if payload:
                try:
                    now_remaining = ctx.remaining_seconds()
                    send_timeout = (
                        read_timeout
                        if now_remaining is None
                        else min(read_timeout, max(0.1, now_remaining))
                    )
                    sock.settimeout(send_timeout)
                    sock.sendall(payload)
                    sent_bytes = len(payload)
                except socket.timeout as exc:
                    send_error = str(exc) or "send timed out"
                    return self._error(
                        action_id,
                        status=ToolResultStatus.TIMEOUT,
                        code="send_timeout",
                        message=send_error,
                        started_at=started,
                        metadata={
                            "outcome_unknown": True,
                            "host": host,
                            "port": port,
                            "connected_ip": conn.connected_ip,
                        },
                    )
                except OSError as exc:
                    send_error = str(exc)
                    return self._error(
                        action_id,
                        status=ToolResultStatus.OUTCOME_UNKNOWN,
                        code="send_error",
                        message=send_error,
                        started_at=started,
                        metadata={
                            "outcome_unknown": True,
                            "host": host,
                            "port": port,
                            "connected_ip": conn.connected_ip,
                        },
                    )
            if shutdown_write:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            while True:
                if ctx.should_cancel():
                    cancelled = True
                    truncated = True
                    break
                now_remaining = ctx.remaining_seconds()
                if now_remaining is not None and now_remaining <= 0:
                    read_timed_out = True
                    break
                sock.settimeout(
                    read_timeout
                    if now_remaining is None
                    else min(read_timeout, max(0.1, now_remaining))
                )
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    read_timed_out = True
                    break
                except OSError as exc:
                    send_error = str(exc)
                    break
                if not chunk:
                    peer_closed = True
                    break
                room = max_bytes - len(buffer)
                if room <= 0:
                    truncated = True
                    break
                piece = chunk if len(chunk) <= room else chunk[:room]
                buffer.extend(piece)
                if len(chunk) > room:
                    truncated = True
                    break
                if read_until is not None and read_until in buffer:
                    matched = True
                    break
        finally:
            try:
                sock.close()
            except OSError:
                pass

        media_type = _text_or_binary(bytes(buffer))
        ref = self._write_artifact(
            ctx,
            bytes(buffer),
            media_type=media_type,
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=truncated,
        )
        preview = decode_preview(bytes(buffer), media_type, self.spec().max_preview_bytes)
        if read_until is not None and not matched and not truncated:
            preview = f"[read_until not matched]\n{preview}"[: self.spec().max_preview_bytes]
        status = ToolResultStatus.OK
        error_code = None
        error_message = None
        if cancelled:
            status = ToolResultStatus.TIMEOUT
            error_code = "cancelled"
            error_message = "TCP exchange cancelled"
        elif not buffer and read_timed_out:
            status = ToolResultStatus.TIMEOUT
            error_code = "read_timeout"
            error_message = "TCP read timed out without data"
        metadata = {
            "host": host,
            "port": port,
            "tls": tls,
            "resolved_ips": conn.resolved_ips,
            "connected_ip": conn.connected_ip,
            "sent_bytes": sent_bytes,
            "send_sha256": send_sha256,
            "bytes_read": len(buffer),
            "read_until_matched": matched,
            "peer_closed": peer_closed,
            "read_timed_out": read_timed_out,
            "truncated": truncated,
            "target_status": None,
        }
        if send_error:
            metadata["read_error"] = redact_url(send_error)
        if error_code:
            metadata["outcome_unknown"] = bool(sent_bytes) or cancelled
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=status,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[ref],
            metadata=metadata,
            raw_complete=ref.raw_complete and not cancelled,
            truncation_reason=ref.truncation_reason,
            error_code=error_code,
            error_message=error_message,
        )
