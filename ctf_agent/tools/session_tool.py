"""Persistent-ish command session over a confirmed target execution primitive.

A true interactive shell is not guaranteed on the target, so this tool keeps a
per-session working directory and output file under a generated target
directory and routes each step through the same HTTP primitive that
``target.exec`` uses.  It is useful for multi-step commands, background jobs
and reading their output without rebuilding the request each time.
"""
from __future__ import annotations

import shlex
import uuid
from typing import Any

from ..contracts import (
    ObservationSource,
    RetryPolicy,
    RiskLevel,
    ScopeCheck,
    SideEffectClass,
    ToolResult,
    ToolSpec,
)
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .target_command import run_primitive


class TargetSessionTool(BaseTool):
    # Per-process registry; sessions are intentionally not persisted across a
    # controller restart because the target-side directory may disappear.
    _sessions: dict[tuple[str, str], dict[str, str]] = {}

    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="target.session",
                planning={
                    "purpose": "persistent-execution",
                    "consumes": ["primitive"],
                    "produces": "primitive",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "通过已确认的目标侧执行原语维护一个带 cwd/输出文件的会话："
                    "start/exec/read/stop；支持 background=true 启动后台命令并读回"
                    "输出。不是目标上的真正交互 shell，状态仅本进程内保留。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["start", "exec", "read", "stop"],
                        },
                        "session_id": {"type": "string", "maxLength": 128},
                        "url": {
                            "type": "string",
                            "maxLength": 8192,
                            "description": "execution primitive URL template containing {cmd}",
                        },
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "encoding": {"type": "string", "enum": ["url", "base64"]},
                        "body_template": {"type": "string", "maxLength": 8192},
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
                        "command": {"type": "string", "maxLength": 8192},
                        "background": {"type": "boolean"},
                        "verify_tls": {"type": "boolean"},
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                    },
                    "required": ["action", "url"],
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
                scope_tags=["authorized_target", "target_execution"],
                scope_check=ScopeCheck.HTTP_URL,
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
                contract_test_ref="tests/contracts/test_session_tool.py",
            )
        )

    @staticmethod
    def _key(ctx: ToolContext, session_id: str) -> tuple[str, str]:
        return (ctx.run_id, session_id)

    def _run(
        self, ctx: ToolContext, args: dict[str, Any], command: str,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[ToolResult, str]:
        return run_primitive(ctx, self.spec(), args, command, metadata=metadata)

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_session"):
            return self._error(
                action_id,
                code="disabled",
                message="target.session is disabled; set enable_session=true",
                started_at=utc_now(),
            )
        action = str(args.get("action") or "")
        if action == "start":
            return self._start(args, ctx)
        if action in {"exec", "read", "stop"}:
            session_id = str(args.get("session_id") or "")
            if not session_id:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="session_id is required for exec/read/stop",
                    started_at=utc_now(),
                )
            session = self._sessions.get(self._key(ctx, session_id))
            if session is None:
                return self._error(
                    action_id,
                    code="unknown_session",
                    message="session is not known in this process",
                    started_at=utc_now(),
                )
            if action == "exec":
                return self._exec(args, ctx, session_id, session)
            if action == "read":
                return self._read(args, ctx, session_id, session)
            return self._stop(args, ctx, session_id, session)
        return self._error(
            action_id,
            code="invalid_action",
            message="action must be start, exec, read or stop",
            started_at=utc_now(),
        )

    def _start(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        session_id = "sess-" + uuid.uuid4().hex[:12]
        directory = f"/tmp/.ctfsess-{session_id}"
        command = f"mkdir -p {shlex.quote(directory)} && cd {shlex.quote(directory)} && pwd"
        result, body = self._run(
            ctx, args, command, metadata={"session_action": "start"}
        )
        if result.status.value != "ok":
            return result
        self._sessions[self._key(ctx, session_id)] = {
            "directory": directory,
            "cwd": directory,
            "output": f"{directory}/out.txt",
            "last_command": "",
        }
        return result.model_copy(
            update={
                "preview": f"target.session started {session_id}",
                "metadata": {
                    **result.metadata,
                    "session_id": session_id,
                    "cwd": directory,
                },
            }
        )

    def _exec(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        session_id: str,
        session: dict[str, str],
    ) -> ToolResult:
        command = str(args.get("command") or "")
        if not command:
            return self._error(
                str(ctx.options.get("action_id", "")),
                code="invalid_arguments",
                message="command is required for exec",
                started_at=utc_now(),
            )
        directory = shlex.quote(session["directory"])
        cwd = shlex.quote(session["cwd"])
        output = shlex.quote(session["output"])
        if args.get("background"):
            script = (
                f"cd {cwd} 2>/dev/null || cd {directory}; "
                f"nohup sh -c {shlex.quote(command)} > {output} 2>&1 & "
                f"echo PID:$!; echo CWD:$(pwd)"
            )
        else:
            script = (
                f"cd {cwd} 2>/dev/null || cd {directory}; "
                f"( {command} ) > {output} 2>&1; "
                f"echo __CWD__; pwd; echo __DONE__; cat {output}"
            )
        result, body = self._run(
            ctx, args, script,
            metadata={"session_action": "exec", "session_id": session_id},
        )
        if result.status.value != "ok":
            return result
        cwd_value = session["cwd"]
        if "__CWD__" in body and "__DONE__" in body:
            before, after = body.split("__CWD__", 1)
            cwd_part, output_part = after.split("__DONE__", 1)
            cwd_value = cwd_part.strip().splitlines()[0].strip() or cwd_value
            body = output_part.lstrip("\r\n")
        session["cwd"] = cwd_value
        session["last_command"] = command[:1000]
        return result.model_copy(
            update={
                "preview": body[:2000] or result.preview,
                "metadata": {
                    **result.metadata,
                    "session_id": session_id,
                    "cwd": cwd_value,
                    "background": bool(args.get("background")),
                },
            }
        )

    def _read(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        session_id: str,
        session: dict[str, str],
    ) -> ToolResult:
        result, body = self._run(
            ctx,
            args,
            f"cat {shlex.quote(session['output'])} 2>/dev/null",
            metadata={"session_action": "read", "session_id": session_id},
        )
        if result.status.value != "ok":
            return result
        return result.model_copy(
            update={
                "preview": body[:2000],
                "metadata": {
                    **result.metadata,
                    "session_id": session_id,
                    "cwd": session["cwd"],
                },
            }
        )

    def _stop(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        session_id: str,
        session: dict[str, str],
    ) -> ToolResult:
        result, _body = self._run(
            ctx,
            args,
            f"rm -rf {shlex.quote(session['directory'])}",
            metadata={"session_action": "stop", "session_id": session_id},
        )
        self._sessions.pop(self._key(ctx, session_id), None)
        return result.model_copy(
            update={
                "preview": f"target.session stopped {session_id}",
                "metadata": {**result.metadata, "session_id": session_id},
            }
        )
