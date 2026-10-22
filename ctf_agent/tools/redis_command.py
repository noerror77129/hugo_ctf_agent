"""Small structured Redis RESP2 client.

The model supplies commands as arrays instead of hand-writing RESP.  AUTH and
SELECT are sent in the same pipeline.  Raw reply bytes are archived as a
target-direct artifact; parsed replies are model-facing metadata.  Passwords
never enter metadata or the preview.
"""
from __future__ import annotations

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
from ..redaction import decode_preview
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .tcp_common import TcpConnectError, TcpScopeError, connect_checked


_MAX_COMMANDS = 20
_MAX_ARGS = 20
_MAX_ARG_BYTES = 4096
_MAX_PAYLOAD = 64 * 1024
_MAX_BYTES = 1024 * 1024


class _Incomplete(Exception):
    pass


class _Truncated(Exception):
    pass


def _resp_arg(value: str) -> bytes:
    data = value.encode("utf-8")
    return b"$" + str(len(data)).encode("ascii") + b"\r\n" + data + b"\r\n"


def _resp_command(values: list[str]) -> bytes:
    return (
        b"*" + str(len(values)).encode("ascii") + b"\r\n"
        + b"".join(_resp_arg(value) for value in values)
    )


class _RespReader:
    def __init__(self, sock: socket.socket, *, deadline: float, max_bytes: int):
        self.sock = sock
        self.deadline = deadline
        self.max_bytes = max_bytes
        self.raw = bytearray()
        self.buffer = bytearray()

    def _recv_more(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise _Incomplete()
        self.sock.settimeout(max(0.1, remaining))
        try:
            chunk = self.sock.recv(65536)
        except socket.timeout as exc:
            raise _Incomplete() from exc
        if not chunk:
            raise _Incomplete()
        if len(self.raw) + len(chunk) > self.max_bytes:
            room = self.max_bytes - len(self.raw)
            if room <= 0:
                raise _Truncated()
            self.raw.extend(chunk[:room])
            self.buffer.extend(chunk[:room])
            raise _Truncated()
        self.raw.extend(chunk)
        self.buffer.extend(chunk)

    def read_line(self) -> bytes:
        while True:
            index = self.buffer.find(b"\r\n")
            if index >= 0:
                line = bytes(self.buffer[:index])
                del self.buffer[: index + 2]
                return line
            if len(self.buffer) > 65536:
                raise ValueError("RESP line too long")
            self._recv_more()

    def read_exact(self, size: int) -> bytes:
        while len(self.buffer) < size:
            self._recv_more()
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def read_reply(self) -> Any:
        line = self.read_line()
        if not line:
            raise ValueError("empty RESP reply line")
        prefix = line[:1]
        rest = line[1:]
        if prefix == b"+":
            return rest.decode("utf-8", errors="replace")
        if prefix == b"-":
            return {"error": rest.decode("utf-8", errors="replace")}
        if prefix == b":":
            return int(rest)
        if prefix == b"$":
            size = int(rest)
            if size == -1:
                return None
            data = self.read_exact(size)
            if self.read_exact(2) != b"\r\n":
                raise ValueError("invalid RESP bulk terminator")
            return data.decode("utf-8", errors="replace")
        if prefix == b"*":
            count = int(rest)
            if count == -1:
                return None
            if count < 0 or count > 10000:
                raise ValueError("invalid RESP array length")
            return [self.read_reply() for _ in range(count)]
        raise ValueError(f"unsupported RESP prefix: {prefix!r}")


class RedisCommandTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="redis.command",
                version="1",
                description="对已授权 Redis 发送结构化 RESP2 命令（可带 AUTH/SELECT），返回解析后的回复并归档原始响应",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "commands": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": _MAX_COMMANDS,
                            "items": {
                                "type": "array",
                                "minItems": 1,
                                "maxItems": _MAX_ARGS,
                                "items": {"type": "string", "minLength": 1},
                            },
                        },
                        "username": {"type": "string", "maxLength": 256},
                        "password": {"type": "string", "maxLength": 4096},
                        "db": {"type": "integer", "minimum": 0, "maximum": 65535},
                        "timeout_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 60,
                        },
                        "max_bytes": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": _MAX_BYTES,
                        },
                    },
                    "required": ["host", "port", "commands"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "replies": {"type": "array"},
                        "preflight_replies": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=15,
                max_output_bytes=_MAX_BYTES,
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
        host = str(args["host"]).strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not host or "://" in host or any(char in host for char in "\x00\r\n /\\"):
            return self._error(
                action_id, code="invalid_host", message="invalid Redis host", started_at=started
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

        raw_commands = args.get("commands")
        if not isinstance(raw_commands, list) or not raw_commands:
            return self._error(
                action_id, code="invalid_arguments", message="commands must be a non-empty array", started_at=started
            )
        commands: list[list[str]] = []
        payload_parts: list[bytes] = []
        preflight: list[str] = []
        username = args.get("username")
        password = args.get("password")
        db = args.get("db")
        if password is not None:
            auth = ["AUTH"]
            if username is not None:
                auth.append(str(username))
            auth.append(str(password))
            preflight.append("AUTH")
            payload_parts.append(_resp_command(auth))
        if db is not None:
            preflight.append("SELECT")
            payload_parts.append(_resp_command(["SELECT", str(int(db))]))
        for item in raw_commands:
            if not isinstance(item, list) or not item or len(item) > _MAX_ARGS:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="each command must be a non-empty array of strings",
                    started_at=started,
                )
            command = [str(value) for value in item]
            for value in command:
                if len(value.encode("utf-8")) > _MAX_ARG_BYTES:
                    return self._error(
                        action_id,
                        code="invalid_arguments",
                        message=f"command argument exceeds {_MAX_ARG_BYTES} bytes",
                        started_at=started,
                    )
            commands.append(command)
            payload_parts.append(_resp_command(command))
        payload = b"".join(payload_parts)
        if len(payload) > _MAX_PAYLOAD:
            return self._error(
                action_id,
                code="invalid_arguments",
                message=f"Redis payload exceeds {_MAX_PAYLOAD} bytes",
                started_at=started,
            )

        timeout = max(1.0, min(float(args.get("timeout_seconds", 10)), 60.0))
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        max_bytes = max(1, min(int(args.get("max_bytes", 65536)), _MAX_BYTES))

        try:
            conn = connect_checked(
                ctx,
                host=host,
                port=port,
                tls=False,
                verify_tls=True,
                timeout=min(10.0, timeout),
            )
        except TcpScopeError as exc:
            return self._error(
                action_id, code="scope_rejected", message=str(exc), started_at=started
            )
        except TcpConnectError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT if exc.timeout else ToolResultStatus.TOOL_ERROR,
                code=exc.code,
                message=str(exc),
                started_at=started,
                metadata={"outcome_unknown": exc.outcome_unknown, "host": host, "port": port},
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
        remaining_after_connect = ctx.remaining_seconds()
        if remaining_after_connect is not None:
            timeout = max(0.1, min(timeout, remaining_after_connect))
        deadline = time.monotonic() + timeout
        reader = _RespReader(sock, deadline=deadline, max_bytes=max_bytes)
        preflight_replies: list[Any] = []
        replies: list[Any] = []
        parse_error: str | None = None
        timed_out = False
        truncated = False
        try:
            try:
                sock.settimeout(max(0.1, timeout))
                sock.sendall(payload)
            except socket.timeout:
                timed_out = True
            except OSError as exc:
                return self._error(
                    action_id,
                    status=ToolResultStatus.OUTCOME_UNKNOWN,
                    code="send_error",
                    message=str(exc),
                    started_at=started,
                    metadata={"outcome_unknown": True, "host": host, "port": port},
                )
            if not timed_out:
                try:
                    for _ in preflight:
                        preflight_replies.append(reader.read_reply())
                    for _ in commands:
                        replies.append(reader.read_reply())
                except _Truncated:
                    truncated = True
                except _Incomplete:
                    timed_out = True
                except ValueError as exc:
                    parse_error = str(exc)
                except Exception as exc:  # noqa: BLE001 - parser errors are observations
                    parse_error = str(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

        raw_bytes = bytes(reader.raw)
        media_type = "text/plain" if _looks_text(raw_bytes) else "application/octet-stream"
        ref = self._write_artifact(
            ctx,
            raw_bytes,
            media_type=media_type,
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=truncated or timed_out,
        )
        preview_body = decode_preview(
            raw_bytes, media_type, self.spec().max_preview_bytes
        )
        summary = (
            f"Redis {host}:{port} commands={len(commands)} "
            f"preflight={','.join(preflight) or '-'} bytes={len(raw_bytes)}"
        )
        if parse_error:
            summary += f" parse_error={parse_error[:160]}"
        elif timed_out:
            summary += " timed_out"
        elif truncated:
            summary += " truncated"
        preview = f"{summary}\n{preview_body}"[: self.spec().max_preview_bytes]

        status = ToolResultStatus.OK
        error_code = None
        error_message = None
        if timed_out:
            status = ToolResultStatus.TIMEOUT
            error_code = "read_timeout"
            error_message = "Redis replies were incomplete before the deadline"
        elif truncated:
            status = ToolResultStatus.OK
            error_code = None
        metadata = {
            "host": host,
            "port": port,
            "commands": commands,
            "preflight": preflight,
            "preflight_replies": preflight_replies,
            "replies": replies,
            "bytes_read": len(raw_bytes),
            "parse_error": parse_error,
            "timed_out": timed_out,
            "truncated": truncated,
            "target_status": None,
        }
        if timed_out or truncated:
            metadata["outcome_unknown"] = True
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
            raw_complete=ref.raw_complete and not timed_out,
            truncation_reason=ref.truncation_reason,
            error_code=error_code,
            error_message=error_message,
        )


def _looks_text(data: bytes) -> bool:
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False
