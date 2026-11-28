"""Persistent SSH session with SFTP upload/download.

`ssh.exec` is one command per call.  This tool keeps a paramiko interactive
shell session so multi-step work can preserve cwd/process state, and exposes
SFTP for file delivery.  Credentials come only from environment/artifact, and
unknown host keys are rejected unless explicitly allowed.
"""
from __future__ import annotations

import base64
import io
import os
import re
import secrets
import uuid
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
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .ssh_exec import SshExecTool


class SshSessionTool(BaseTool):
    _sessions: dict[tuple[str, str], dict[str, Any]] = {}

    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="ssh.session",
                planning={
                    "purpose": "persistent-ssh",
                    "consumes": ["credential", "service"],
                    "produces": "loot",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "对授权 SSH 主机启动持久交互会话（start/exec/read/close），"
                    "并通过 SFTP 上传/下载文件；密码/密钥只从 env/artifact 读取，"
                    "默认拒绝未知 host key。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["start", "exec", "read", "close", "upload", "download"],
                        },
                        "session_id": {"type": "string", "maxLength": 128},
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "username": {"type": "string", "minLength": 1, "maxLength": 128},
                        "password_env": {"type": "string"},
                        "password_artifact_id": {"type": "string"},
                        "private_key_artifact_id": {"type": "string"},
                        "allow_unknown_host_key": {"type": "boolean"},
                        "command": {"type": "string", "maxLength": 8192},
                        "remote_path": {"type": "string", "maxLength": 4096},
                        "source_artifact_id": {"type": "string"},
                        "content_base64": {"type": "string", "maxLength": 1048576},
                        "content": {"type": "string", "maxLength": 1048576},
                        "max_bytes": {"type": "integer", "minimum": 1, "maximum": 1048576},
                        "read_timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                    },
                    "required": ["action"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "session_id": {"type": "string"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "pivot"],
                scope_check=ScopeCheck.PIVOT_TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.EXTERNAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_ssh_session.py",
            )
        )

    @staticmethod
    def _key(ctx: ToolContext, session_id: str) -> tuple[str, str]:
        return (ctx.run_id, session_id)

    def _connect(self, args: dict[str, Any], ctx: ToolContext) -> tuple[Any, Any]:
        host = str(args.get("host") or "").strip()
        username = str(args.get("username") or "").strip()
        try:
            port = int(args.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        if not host or not username:
            raise ValueError("host and username are required for start")
        allowed, reason = ctx.scope_checker.check_pivot_tcp(host, port, ctx.scope)
        if not allowed:
            allowed, reason, _addresses = ctx.scope_checker.check_tcp(
                host, port, ctx.scope
            )
        if not allowed:
            raise PermissionError(reason)
        paramiko = __import__("paramiko")
        password = None
        private_key = None
        key_artifact = args.get("private_key_artifact_id")
        if key_artifact:
            raw = ctx.artifact_reader.read(str(key_artifact), 0, 65536)
            private_key = SshExecTool._load_private_key(paramiko, raw)
        else:
            password = SshExecTool._read_secret(
                ctx,
                env_name=str(args.get("password_env")) if args.get("password_env") else None,
                artifact_id=(
                    str(args.get("password_artifact_id"))
                    if args.get("password_artifact_id") else None
                ),
            )
        client = paramiko.SSHClient()
        if args.get("allow_unknown_host_key"):
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        timeout = float(args.get("timeout_seconds") or self.spec().default_timeout_seconds)
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            pkey=private_key,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        channel = client.invoke_shell()
        channel.settimeout(0.2)
        return client, channel

    def _start(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        try:
            client, channel = self._connect(args, ctx)
        except PermissionError as exc:
            return self._error(
                action_id, code="scope_rejected", message=str(exc),
                started_at=utc_now(),
            )
        except ImportError:
            return self._error(
                action_id,
                code="ssh_unavailable",
                message="paramiko is not installed; install the optional ssh extra",
                started_at=utc_now(),
            )
        except (ValueError, OSError) as exc:
            return self._error(
                action_id, code="invalid_credentials", message=str(exc),
                started_at=utc_now(),
            )
        except Exception as exc:
            return self._error(
                action_id,
                code="ssh_error",
                message=redact_text(f"{type(exc).__name__}: {exc}")[:1000],
                started_at=utc_now(),
            )
        session_id = "ssh-" + uuid.uuid4().hex[:10]
        self._sessions[self._key(ctx, session_id)] = {
            "client": client,
            "channel": channel,
            "host": str(args.get("host") or ""),
            "port": int(args.get("port") or 22),
            "username": str(args.get("username") or ""),
        }
        return self._result(
            action_id,
            preview=f"ssh.session started {session_id}",
            metadata={"session_id": session_id, "host": args.get("host"), "port": args.get("port")},
        )

    def _exec(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        session_id = str(args.get("session_id") or "")
        session = self._sessions.get(self._key(ctx, session_id))
        if session is None:
            return self._error(
                action_id, code="unknown_session",
                message="session_id is not known in this process",
                started_at=utc_now(),
            )
        command = str(args.get("command") or "")
        if not command:
            return self._error(
                action_id, code="invalid_arguments",
                message="command is required for exec",
                started_at=utc_now(),
            )
        token = secrets.token_hex(4)
        marker = f"__END_{token}__"
        channel = session["channel"]
        timeout = float(args.get("read_timeout_seconds") or 30)
        try:
            channel.sendall(command + "\n")
            channel.sendall(f"echo {marker}\n")
            channel.settimeout(0.2)
            chunks: list[bytes] = []
            total = 0
            import time as _time
            deadline = _time.monotonic() + timeout
            while _time.monotonic() < deadline:
                try:
                    data = channel.recv(8192)
                except Exception:
                    data = b""
                if data:
                    chunks.append(data)
                    total += len(data)
                    if marker.encode() in b"".join(chunks[-3:]):
                        break
                    if total >= self.spec().max_output_bytes:
                        break
                else:
                    _time.sleep(0.05)
            raw = b"".join(chunks)
            text = raw.decode("utf-8", "replace")
            if marker in text:
                text = text.split(marker, 1)[0]
        except Exception as exc:
            return self._error(
                action_id, code="ssh_error",
                message=redact_text(f"{type(exc).__name__}: {exc}")[:1000],
                started_at=utc_now(),
            )
        return self._result(
            action_id,
            preview=text[: self.spec().max_preview_bytes],
            body=raw,
            metadata={"session_id": session_id, "bytes_read": len(raw)},
        )

    def _read(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        session_id = str(args.get("session_id") or "")
        session = self._sessions.get(self._key(ctx, session_id))
        if session is None:
            return self._error(
                action_id, code="unknown_session",
                message="session_id is not known in this process",
                started_at=utc_now(),
            )
        channel = session["channel"]
        channel.settimeout(0.2)
        chunks: list[bytes] = []
        try:
            while True:
                data = channel.recv(8192)
                if not data:
                    break
                chunks.append(data)
        except Exception:
            pass
        raw = b"".join(chunks)
        return self._result(
            action_id,
            preview=raw.decode("utf-8", "replace")[: self.spec().max_preview_bytes],
            body=raw,
            metadata={"session_id": session_id, "bytes_read": len(raw)},
        )

    def _upload(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        session_id = str(args.get("session_id") or "")
        session = self._sessions.get(self._key(ctx, session_id))
        if session is None:
            return self._error(
                action_id, code="unknown_session",
                message="session_id is not known in this process",
                started_at=utc_now(),
            )
        remote_path = str(args.get("remote_path") or "")
        if not remote_path:
            return self._error(
                action_id, code="invalid_arguments",
                message="remote_path is required for upload",
                started_at=utc_now(),
            )
        max_bytes = int(args.get("max_bytes") or self.spec().max_output_bytes)
        if args.get("source_artifact_id"):
            data = ctx.artifact_reader.read(str(args["source_artifact_id"]), 0, max_bytes)
        elif args.get("content_base64"):
            data = base64.b64decode(str(args["content_base64"]))
        elif args.get("content") is not None:
            data = str(args["content"]).encode("utf-8")
        else:
            return self._error(
                action_id, code="invalid_arguments",
                message="upload requires source_artifact_id/content_base64/content",
                started_at=utc_now(),
            )
        if len(data) > max_bytes:
            return self._error(
                action_id, code="invalid_arguments",
                message="upload exceeds max_bytes",
                started_at=utc_now(),
            )
        try:
            sftp = session["client"].open_sftp()
            try:
                sftp.putfo(io.BytesIO(data), remote_path)
                try:
                    size = int(sftp.stat(remote_path).st_size)
                except Exception:
                    size = len(data)
            finally:
                sftp.close()
        except Exception as exc:
            return self._error(
                action_id, code="sftp_error",
                message=redact_text(f"{type(exc).__name__}: {exc}")[:1000],
                started_at=utc_now(),
            )
        return self._result(
            action_id,
            preview=f"ssh.session uploaded {len(data)} bytes to {remote_path}",
            metadata={
                "session_id": session_id,
                "remote_path": remote_path,
                "size_bytes": len(data),
                "remote_size_bytes": size,
            },
        )

    def _download(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        session_id = str(args.get("session_id") or "")
        session = self._sessions.get(self._key(ctx, session_id))
        if session is None:
            return self._error(
                action_id, code="unknown_session",
                message="session_id is not known in this process",
                started_at=utc_now(),
            )
        remote_path = str(args.get("remote_path") or "")
        if not remote_path:
            return self._error(
                action_id, code="invalid_arguments",
                message="remote_path is required for download",
                started_at=utc_now(),
            )
        max_bytes = int(args.get("max_bytes") or self.spec().max_output_bytes)
        try:
            sftp = session["client"].open_sftp()
            try:
                with sftp.open(remote_path, "rb") as handle:
                    data = handle.read(max_bytes)
            finally:
                sftp.close()
        except Exception as exc:
            return self._error(
                action_id, code="sftp_error",
                message=redact_text(f"{type(exc).__name__}: {exc}")[:1000],
                started_at=utc_now(),
            )
        return self._result(
            action_id,
            preview=data[: self.spec().max_preview_bytes].decode("utf-8", "replace"),
            body=data,
            metadata={
                "session_id": session_id,
                "remote_path": remote_path,
                "size_bytes": len(data),
            },
        )

    def _close(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        session_id = str(args.get("session_id") or "")
        session = self._sessions.pop(self._key(ctx, session_id), None)
        if session is None:
            return self._error(
                action_id, code="unknown_session",
                message="session_id is not known in this process",
                started_at=utc_now(),
            )
        try:
            session["channel"].close()
        except Exception:
            pass
        try:
            session["client"].close()
        except Exception:
            pass
        return self._result(
            action_id,
            preview=f"ssh.session closed {session_id}",
            metadata={"session_id": session_id},
        )

    def _result(
        self,
        action_id: str,
        *,
        preview: str,
        body: bytes | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ToolResult:
        refs = []
        if body is not None:
            ref = self._write_artifact(
                self._ctx,
                body,
                media_type="text/plain",
                observation_source=ObservationSource.TARGET_DIRECT,
                source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes,
            )
            refs.append(ref)
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=finished,
            finished_at=finished,
            duration_ms=0,
            preview=preview,
            artifact_refs=refs,
            metadata=metadata or {},
            raw_complete=True,
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_ssh"):
            return self._error(
                action_id,
                code="disabled",
                message="ssh.session is disabled; set enable_ssh=true",
                started_at=utc_now(),
            )
        self._ctx = ctx
        action = str(args.get("action") or "")
        if action == "start":
            return self._start(args, ctx)
        if action == "exec":
            return self._exec(args, ctx)
        if action == "read":
            return self._read(args, ctx)
        if action == "upload":
            return self._upload(args, ctx)
        if action == "download":
            return self._download(args, ctx)
        if action == "close":
            return self._close(args, ctx)
        return self._error(
            action_id,
            code="invalid_action",
            message="action must be start/exec/read/upload/download/close",
            started_at=utc_now(),
        )
