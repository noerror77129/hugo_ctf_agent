"""Opt-in restricted Python for processing already-collected data.

This reuses ``local.command``'s best-effort user/mount/pid/net namespace and
chroot.  It is not a strong security sandbox: the namespace/chroot is the
boundary, while the audit hook is defense-in-depth.  Output is
``local_derivation`` and is deliberately never scanned or submitted as a flag.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
from pathlib import Path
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
from .local_command import LocalCommandTool


_MAX_CODE_BYTES = 64 * 1024
_MAX_STDIN_BYTES = 16 * 1024 * 1024

_PRELUDE = r'''
import sys as _sys
import io as _io

try:
    INPUT = _sys.stdin.buffer.read()
except Exception:
    INPUT = b""
try:
    INPUT_TEXT = INPUT.decode("utf-8", "replace")
except Exception:
    INPUT_TEXT = ""
try:
    _sys.stdin = _io.TextIOWrapper(_io.BytesIO(INPUT), encoding="utf-8", errors="replace")
except Exception:
    pass

_BLOCKED = (
    "socket.",
    "subprocess.",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "ctypes.dlopen",
    "ctypes.dlsym",
)

def _audit(event, args):
    if any(event.startswith(prefix) for prefix in _BLOCKED):
        raise PermissionError("blocked by local.python sandbox: " + event)

_sys.addaudithook(_audit)
'''


def _sandbox_python() -> str | None:
    """Return a python3 path that exists inside the sandbox's mounted tree."""
    import shutil

    candidates = ["/usr/bin/python3", "/bin/python3", shutil.which("python3")]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            resolved = str(Path(candidate).resolve())
        except OSError:
            continue
        if resolved.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")):
            return resolved
    return None


class LocalPythonTool(LocalCommandTool):
    def __init__(self) -> None:
        # Bypass LocalCommandTool.__init__ so this tool carries its own spec;
        # the sandbox runner (_run) is inherited unchanged.
        BaseTool.__init__(
            self,
            ToolSpec(
                tool_id="local.python",
                version="1",
                description="在无网络隔离沙箱中运行模型提供的 Python，处理已下载/已抓取数据；输出仅作本地推导，不提旗",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "code": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": _MAX_CODE_BYTES,
                        },
                        "stdin": {"type": "string", "maxLength": _MAX_STDIN_BYTES},
                        "stdin_base64": {
                            "type": "string",
                            "maxLength": ((_MAX_STDIN_BYTES * 4) // 3) + 8,
                        },
                        "stdin_artifact_id": {"type": "string", "minLength": 1},
                        "timeout_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 120,
                        },
                    },
                    "required": ["code"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "exit_code": {"type": ["integer", "null"]},
                        "code_sha256": {"type": "string"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.LOCAL_EXEC,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.LOCAL_PYTHON,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=20,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="best-effort-namespace",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            ),
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_local_python"):
            return self._error(
                action_id,
                code="disabled",
                message="local.python is disabled",
                started_at=started,
            )
        code = str(args.get("code") or "")
        code_bytes = code.encode("utf-8")
        if not code.strip() or len(code_bytes) > _MAX_CODE_BYTES:
            return self._error(
                action_id,
                code="invalid_arguments",
                message=f"code must be 1..{_MAX_CODE_BYTES} bytes",
                started_at=started,
            )
        if "\x00" in code:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="code must not contain NUL bytes",
                started_at=started,
            )

        sources = [
            name
            for name in ("stdin", "stdin_base64", "stdin_artifact_id")
            if args.get(name) is not None
        ]
        if len(sources) > 1:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="use at most one stdin source",
                started_at=started,
            )
        stdin = b""
        stdin_source = "none"
        stdin_artifact_id: str | None = None
        if "stdin_artifact_id" in sources:
            stdin_artifact_id = str(args["stdin_artifact_id"])
            try:
                ref = ctx.artifact_reader.get_ref(stdin_artifact_id)
            except Exception as exc:
                return self._error(
                    action_id,
                    code="artifact_access_error",
                    message=str(exc),
                    started_at=started,
                )
            if int(ref.size_bytes) > _MAX_STDIN_BYTES:
                return self._error(
                    action_id,
                    code="stdin_too_large",
                    message=(
                        f"artifact is {ref.size_bytes} bytes; limit is "
                        f"{_MAX_STDIN_BYTES}. Read slices with artifact.read first."
                    ),
                    started_at=started,
                )
            try:
                stdin = ctx.artifact_reader.read(stdin_artifact_id, 0, _MAX_STDIN_BYTES)
            except Exception as exc:
                return self._error(
                    action_id,
                    code="artifact_access_error",
                    message=str(exc),
                    started_at=started,
                )
            stdin_source = "artifact"
        elif "stdin_base64" in sources:
            try:
                stdin = base64.b64decode(str(args["stdin_base64"]), validate=True)
            except Exception:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="invalid stdin_base64",
                    started_at=started,
                )
            if len(stdin) > _MAX_STDIN_BYTES:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message=f"stdin exceeds {_MAX_STDIN_BYTES} bytes",
                    started_at=started,
                )
            stdin_source = "base64"
        elif "stdin" in sources:
            stdin = str(args["stdin"]).encode("utf-8")
            if len(stdin) > _MAX_STDIN_BYTES:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message=f"stdin exceeds {_MAX_STDIN_BYTES} bytes",
                    started_at=started,
                )
            stdin_source = "text"

        workspace_text = str(ctx.options.get("workspace") or "").strip()
        if not workspace_text:
            return self._error(
                action_id,
                code="workspace_not_configured",
                message="local.python requires a run workspace",
                started_at=started,
            )
        workspace = Path(workspace_text).expanduser()
        workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        safe_action = re.sub(r"[^A-Za-z0-9_-]", "_", action_id)[:48] or "action"
        workspace_resolved = workspace.resolve()
        script_dir = workspace / "_local_python" / safe_action
        script_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        script_dir_resolved = script_dir.resolve()
        if (
            script_dir_resolved != workspace_resolved
            and workspace_resolved not in script_dir_resolved.parents
        ):
            return self._error(
                action_id,
                code="sandbox_write_error",
                message="local.python script directory escapes the run workspace",
                started_at=started,
            )
        script_host = script_dir_resolved / "script.py"
        try:
            fd = os.open(
                script_host,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(_PRELUDE)
                handle.write("\n")
                handle.write(code)
        except OSError as exc:
            return self._error(
                action_id,
                code="sandbox_write_error",
                message=str(exc),
                started_at=started,
            )

        timeout = float(args.get("timeout_seconds") or self.spec().default_timeout_seconds)
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        sandbox_root = (
            Path(str(ctx.options.get("state_dir", workspace.parent.parent)))
            / "runs"
            / ctx.run_id
            / "sandbox"
            / "root"
        )
        python = _sandbox_python()
        if python is None:
            return self._error(
                action_id,
                code="python3_not_found",
                message=(
                    "no python3 available under a mounted sandbox path "
                    "(/usr, /bin, /sbin); install python3 in the hosted image"
                ),
                started_at=started,
            )
        inside_path = f"/workspace/_local_python/{safe_action}/script.py"
        result = self._run(
            [python, "-I", "-S", "-B", inside_path],
            workspace,
            sandbox_root,
            timeout,
            stdin,
            ctx,
        )
        if result.setup_failed:
            return self._error(
                action_id,
                code="sandbox_unavailable",
                message=(
                    "namespace/chroot isolation is unavailable; "
                    "refusing to run local.python on the host"
                ),
                started_at=started,
                metadata={"sandbox": "unavailable"},
            )

        stdout_preview = decode_preview(
            result.stdout, "text/plain", self.spec().max_preview_bytes
        )
        stderr_preview = decode_preview(result.stderr, "text/plain", 2048)
        preview = stdout_preview
        if stderr_preview:
            preview = f"{preview}\n[stderr]\n{stderr_preview}"
        refs = [
            self._write_artifact(
                ctx,
                result.stdout,
                media_type="application/octet-stream",
                observation_source=ObservationSource.LOCAL_DERIVATION,
                source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes,
                truncated=result.truncated,
            )
        ]
        stderr_ref = None
        if result.stderr:
            stderr_ref = self._write_artifact(
                ctx,
                result.stderr,
                media_type="text/plain",
                observation_source=ObservationSource.LOCAL_DERIVATION,
                source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes,
                truncated=result.truncated,
            )
            refs.append(stderr_ref)
        raw_complete = all(item.raw_complete for item in refs) and not result.truncated
        status = ToolResultStatus.TIMEOUT if result.timed_out else ToolResultStatus.OK
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=status,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=result.duration_ms,
            preview=preview,
            artifact_refs=refs,
            metadata={
                "code_sha256": hashlib.sha256(code_bytes).hexdigest(),
                "code_bytes": len(code_bytes),
                "stdin_source": stdin_source,
                "stdin_artifact_id": stdin_artifact_id,
                "stdin_bytes": len(stdin),
                "exit_code": result.returncode,
                "timed_out": result.timed_out,
                "truncated": result.truncated,
                "stdout_artifact_id": refs[0].artifact_id,
                "stderr_artifact_id": stderr_ref.artifact_id if stderr_ref else None,
                "sandbox": "best-effort-namespace",
                "outcome_unknown": result.timed_out,
            },
            raw_complete=raw_complete,
            truncation_reason="output exceeded cap" if not raw_complete else None,
            error_code="timeout" if result.timed_out else None,
            error_message="local.python timed out" if result.timed_out else None,
        )
