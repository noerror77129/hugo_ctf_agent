"""Target-side process/listener inventory and cleanup.

Relays, listeners, webshell helpers and background jobs must be visible and
cleanable.  This tool lists processes/listeners and kills only explicitly
chosen PIDs (no broad pattern kill by default).
"""
from __future__ import annotations

import re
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
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .target_command import run_primitive


_PROCESS_LINE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$"
)


def parse_process_listing(text: str) -> list[dict[str, Any]]:
    processes: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        if line.strip().startswith("PROCEND"):
            break
        match = _PROCESS_LINE.match(line)
        if not match:
            continue
        processes.append(
            {
                "pid": int(match.group(1)),
                "ppid": int(match.group(2)),
                "user": match.group(3)[:64],
                "etime": match.group(4)[:32],
                "args": match.group(5).strip()[:500],
            }
        )
        if len(processes) >= 200:
            break
    return processes


class TargetProcessTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="target.process",
                planning={
                    "purpose": "target-process-control",
                    "consumes": ["primitive", "loot"],
                    "produces": "loot",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "通过已确认的目标侧执行原语列出进程/监听端口，并按显式 PID "
                    "清理 relay/listener/后台任务；不做宽泛 pattern kill。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {"type": "string", "enum": ["list", "kill"]},
                        "url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "target-side execution primitive URL template containing {cmd}",
                        },
                        "pid": {"type": "integer", "minimum": 2, "maximum": 4194304},
                        "pids": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 2, "maximum": 4194304},
                            "maxItems": 20,
                        },
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "encoding": {"type": "string", "enum": ["url", "base64"]},
                        "body_template": {"type": "string", "maxLength": 8192},
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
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
                        "processes": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "target_execution"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=524288,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.EXTERNAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_target_file_process.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_pivot"):
            return self._error(
                action_id,
                code="disabled",
                message="target.process is disabled; set enable_pivot=true",
                started_at=utc_now(),
            )
        action = str(args.get("action") or "")
        if action == "list":
            command = (
                "ps -eo pid,ppid,user,etime,args 2>/dev/null | head -200; "
                "echo PROCEND; "
                "(ss -lntp 2>/dev/null || netstat -lntp 2>/dev/null) | head -80"
            )
            result, body = run_primitive(
                ctx, self.spec(), args, command,
                metadata={"target_process_action": "list"},
                frame_output=True,
            )
            if result.status != ToolResultStatus.OK:
                return result
            processes = parse_process_listing(body)
            return result.model_copy(update={
                "preview": f"target.process processes={len(processes)}",
                "metadata": {
                    **result.metadata,
                    "processes": processes,
                    "listener_text": body.split("PROCEND", 1)[-1][:4000],
                },
            })
        if action == "kill":
            pids: list[int] = []
            if args.get("pid") is not None:
                pids.append(int(args["pid"]))
            pids.extend(int(item) for item in args.get("pids") or [])
            pids = sorted(set(pid for pid in pids if pid > 1))
            if not pids:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="kill requires an explicit pid or pids list",
                    started_at=utc_now(),
                )
            commands = []
            for pid in pids[:20]:
                commands.append(
                    f"kill -TERM {pid} 2>/dev/null || true; sleep 0.3; "
                    f"if kill -0 {pid} 2>/dev/null; then echo STILL:{pid}; "
                    f"else echo STOPPED:{pid}; fi"
                )
            result, body = run_primitive(
                ctx, self.spec(), args, "\n".join(commands),
                metadata={"target_process_action": "kill"},
                frame_output=True,
            )
            if result.status != ToolResultStatus.OK:
                return result
            stopped = [
                int(value) for value in re.findall(r"STOPPED:(\d+)", body)
            ]
            still = [
                int(value) for value in re.findall(r"STILL:(\d+)", body)
            ]
            return result.model_copy(update={
                "preview": (
                    f"target.process killed={len(stopped)} "
                    f"still_running={still}"
                ),
                "metadata": {
                    **result.metadata,
                    "stopped_pids": stopped,
                    "still_running_pids": still,
                },
            })
        return self._error(
            action_id,
            code="invalid_action",
            message="action must be list or kill",
            started_at=utc_now(),
        )
