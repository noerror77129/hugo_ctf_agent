"""Opt-in SSH command execution for authorized pivot hosts.

The tool never stores a password in its arguments or artifacts.  Callers pass
either an environment-variable name or an artifact containing the secret; the
tool reads it at execution time.  It is disabled by default and requires both
``enable_ssh`` and an explicit pivot/direct TCP scope.
"""
from __future__ import annotations

import hashlib
import io
import os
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


class SshExecTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="ssh.exec",
                planning={
                    "purpose": "lateral-execution",
                    "consumes": ["credential", "service"],
                    "produces": "loot",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "对授权 pivot/direct TCP 主机执行一条 SSH 命令；密码只从环境变量"
                    "或 artifact 读取，不写入参数/日志；默认拒绝未知 host key，"
                    "paramiko 未安装时 fail-closed。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "host": {"type": "string", "minLength": 1},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "username": {"type": "string", "minLength": 1},
                        "command": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                        },
                        "password_env": {"type": "string", "minLength": 1},
                        "password_artifact_id": {"type": "string", "minLength": 1},
                        "private_key_artifact_id": {"type": "string", "minLength": 1},
                        "allow_unknown_host_key": {"type": "boolean"},
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                    },
                    "required": ["host", "port", "username", "command"],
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
                scope_check=ScopeCheck.PIVOT_TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.EXTERNAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_ssh_tool.py",
            )
        )

    @staticmethod
    def _read_secret(
        ctx: ToolContext, *, env_name: str | None, artifact_id: str | None
    ) -> str:
        sources = [bool(env_name), bool(artifact_id)]
        if sum(sources) > 1:
            raise ValueError("provide at most one password source")
        if env_name:
            value = os.environ.get(str(env_name), "")
            if not value:
                raise ValueError(f"environment variable is empty: {env_name}")
            return value
        if artifact_id:
            raw = ctx.artifact_reader.read(str(artifact_id), 0, 65536)
            return raw.decode("utf-8", errors="replace").rstrip("\r\n")
        raise ValueError("a password or private key source is required")

    @staticmethod
    def _load_private_key(paramiko: Any, raw: bytes) -> Any:
        text = raw.decode("utf-8", errors="replace")
        errors: list[str] = []
        for name in ("RSAKey", "Ed25519Key", "ECDSAKey"):
            key_cls = getattr(paramiko, name, None)
            if key_cls is None:
                continue
            try:
                return key_cls.from_private_key(io.StringIO(text))
            except Exception as exc:  # paramiko raises several key errors
                errors.append(f"{name}: {type(exc).__name__}")
        raise ValueError("unsupported private key: " + ", ".join(errors))

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_ssh"):
            return self._error(
                action_id,
                code="disabled",
                message="ssh.exec is disabled; set enable_ssh=true",
                started_at=started,
            )
        host = str(args["host"]).strip()
        port = int(args["port"])
        allowed, reason = ctx.scope_checker.check_pivot_tcp(host, port, ctx.scope)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        timeout = float(args.get("timeout_seconds") or self.spec().default_timeout_seconds)
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        password_env = args.get("password_env")
        password_artifact = args.get("password_artifact_id")
        key_artifact = args.get("private_key_artifact_id")
        if password_env and key_artifact:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="password_env and private_key_artifact_id are mutually exclusive",
                started_at=started,
            )
        try:
            password = None
            private_key = None
            paramiko = __import__("paramiko")
        except ImportError:
            return self._error(
                action_id,
                code="ssh_unavailable",
                message="paramiko is not installed; install the optional ssh extra",
                started_at=started,
            )
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc), started_at=started
            )
        try:
            if key_artifact:
                raw = ctx.artifact_reader.read(str(key_artifact), 0, 65536)
                private_key = self._load_private_key(paramiko, raw)
            else:
                password = self._read_secret(
                    ctx,
                    env_name=str(password_env) if password_env else None,
                    artifact_id=str(password_artifact) if password_artifact else None,
                )
        except (ValueError, OSError, KeyError) as exc:
            return self._error(
                action_id, code="invalid_credentials", message=str(exc), started_at=started
            )

        client = paramiko.SSHClient()
        try:
            if args.get("allow_unknown_host_key"):
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            else:
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(
                hostname=host,
                port=port,
                username=str(args["username"]),
                password=password,
                pkey=private_key,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            _stdin, stdout, stderr = client.exec_command(
                str(args["command"]), timeout=timeout
            )
            out = stdout.read() or b""
            err = stderr.read() or b""
            exit_status = stdout.channel.recv_exit_status()
        except Exception as exc:
            return self._error(
                action_id,
                code="ssh_error",
                message=redact_text(f"{type(exc).__name__}: {exc}")[:1000],
                started_at=started,
            )
        finally:
            try:
                client.close()
            except Exception:
                pass

        body = (
            f"COMMAND: {args['command']}\n"
            f"EXIT: {exit_status}\n"
            "--- STDOUT ---\n"
        ).encode("utf-8") + out + b"\n--- STDERR ---\n" + err
        ref = self._write_artifact(
            ctx,
            body,
            media_type="text/plain",
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )
        preview = body.decode("utf-8", errors="replace")[: self.spec().max_preview_bytes]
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
                "host": host,
                "port": port,
                "username": str(args["username"]),
                "command": str(args["command"]),
                "exit_status": exit_status,
                "stdout_sha256": hashlib.sha256(out).hexdigest(),
                "stderr_sha256": hashlib.sha256(err).hexdigest(),
                "artifact_id": ref.artifact_id,
            },
            raw_complete=ref.raw_complete,
        )
