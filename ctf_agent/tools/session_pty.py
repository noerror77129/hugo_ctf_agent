"""Persistent interactive PTY sessions for authorized local/target interaction.

Unlike one-shot ``workbench.run`` scripts, this tool keeps a process alive
across turns (SSH, nc, pwntools, gdb, socat tunnels).  Output is archived as a
``TARGET_SCRIPT`` artifact on every read; the process runs in its own session /
process group and is force-cleaned on close.  Secrets from the runner process
environment are scrubbed before spawning.
"""
from __future__ import annotations

import json
import os
import pty
import select
import shlex
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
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
from ..timeutil import utc_now
from .base import BaseTool, ToolContext

_MAX_SESSIONS_PER_RUN = 4
_MAX_READ_BYTES = 131072
_MAX_SESSION_BUFFER = 4 * 1024 * 1024
_SECRET_MARKERS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "BENCHMARK",
    "CLOUDROUTER",
    "TELEAI",
    "GLM_API",
    "CTF_MODEL",
)


def _scrubbed_env(workspace: Path, options: dict[str, Any]) -> dict[str, str]:
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if any(marker in upper for marker in _SECRET_MARKERS):
            continue
        env[key] = value
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["TERM"] = "xterm-256color"
    env["HOME"] = str(workspace)
    env["TMPDIR"] = str(workspace / ".tmp")
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        value = options.get(key.lower()) or options.get(key)
        if value:
            env[key] = str(value)
    return env


@dataclass
class _PtySession:
    session_id: str
    run_id: str
    worker_id: str
    master_fd: int
    pid: int
    process: subprocess.Popen
    command: str
    created_at: float = field(default_factory=time.monotonic)
    buffer: bytearray = field(default_factory=bytearray)
    lock: threading.RLock = field(default_factory=threading.RLock)
    closed: bool = False
    archived_bytes: int = 0


class SessionPtyTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="session.pty",
                version="1",
                description=(
                    "持久交互式 PTY 会话：open/send/read/signal/close/list。适合 SSH、nc、pwntools、gdb、"
                    "socat/端口转发等需要跨轮保活的交互。单 run 最多 4 个会话；输出按 TARGET_SCRIPT 归档，"
                    "run 结束需 close 清理进程组。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["open", "send", "read", "signal", "close", "list"],
                        },
                        "session": {"type": "string", "maxLength": 80},
                        "command": {"type": "string", "maxLength": 4000},
                        "argv": {
                            "type": "array",
                            "items": {"type": "string", "maxLength": 1000},
                            "maxItems": 32,
                        },
                        "text": {"type": "string", "maxLength": 20000},
                        "newline": {"type": "boolean", "default": True},
                        "signal": {"type": "string", "maxLength": 20, "default": "SIGTERM"},
                        "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 200},
                        "max_bytes": {"type": "integer", "minimum": 1, "maximum": 131072, "default": 65536},
                    },
                    "required": ["action"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "output": {"type": "string"},
                        "status": {"type": "string"},
                    },
                    "required": ["status"],
                },
                risk_level=RiskLevel.LOCAL_EXEC,
                scope_tags=["local_workspace", "authorized_target"],
                scope_check=ScopeCheck.COMMAND_ARGV,
                evidence_class=ObservationSource.TARGET_SCRIPT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=True,
                sandbox_profile="local-exec",
                contract_test_ref="tests/contracts/test_v4_tools.py",
            )
        )
        self._sessions: dict[str, _PtySession] = {}
        self._lock = threading.RLock()

    def _key(self, ctx: ToolContext, session_id: str) -> str:
        return f"{ctx.run_id}:{session_id}"

    def _find(self, ctx: ToolContext, session_id: str) -> _PtySession | None:
        with self._lock:
            return self._sessions.get(self._key(ctx, session_id))

    def _run_sessions(self, ctx: ToolContext) -> list[_PtySession]:
        prefix = f"{ctx.run_id}:"
        with self._lock:
            return [item for key, item in self._sessions.items() if key.startswith(prefix)]

    def _archive(self, ctx: ToolContext, action_id: str, data: bytes, media: str = "text/plain"):
        if not data:
            return None
        return self._write_artifact(
            ctx,
            data,
            media_type=media,
            observation_source=ObservationSource.TARGET_SCRIPT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )

    def _drain(self, session: _PtySession, *, max_bytes: int, wait_ms: int) -> bytes:
        deadline = time.monotonic() + max(0, wait_ms) / 1000.0
        out = bytearray()
        while len(out) < max_bytes:
            timeout = max(0.0, deadline - time.monotonic())
            try:
                ready, _, _ = select.select([session.master_fd], [], [], timeout)
            except (OSError, ValueError):
                break
            if not ready:
                break
            try:
                chunk = os.read(session.master_fd, min(_MAX_READ_BYTES, max_bytes - len(out)))
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            if time.monotonic() >= deadline:
                break
        return bytes(out)

    def _consume(self, session: _PtySession, data: bytes) -> bool:
        if not data:
            return False
        with session.lock:
            session.buffer.extend(data)
            if len(session.buffer) > _MAX_SESSION_BUFFER:
                del session.buffer[: len(session.buffer) - _MAX_SESSION_BUFFER]
                return True
        return False

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        action = str(args.get("action") or "").strip().lower()
        session_id = str(args.get("session") or "default")[:80]
        if action == "list":
            items = [
                {
                    "session": item.session_id,
                    "pid": item.pid,
                    "alive": not item.closed and item.process.poll() is None,
                    "command": item.command[:200],
                    "buffered_bytes": len(item.buffer),
                }
                for item in self._run_sessions(ctx)
            ]
            return self._result(action_id, started, {"action": "list", "sessions": items})
        if action == "open":
            existing = self._find(ctx, session_id)
            if existing is not None and not existing.closed:
                return self._error(
                    action_id, code="session_exists", message=f"session already open: {session_id}", started_at=started
                )
            if len(self._run_sessions(ctx)) >= _MAX_SESSIONS_PER_RUN:
                return self._error(
                    action_id,
                    code="session_limit",
                    message=f"max {_MAX_SESSIONS_PER_RUN} sessions per run",
                    started_at=started,
                )
            argv_raw = args.get("argv")
            command_text = str(args.get("command") or "").strip()
            if isinstance(argv_raw, list) and argv_raw:
                argv = [str(item) for item in argv_raw if str(item)]
                command_text = command_text or " ".join(shlex.quote(item) for item in argv)
            elif command_text:
                argv = ["/bin/sh", "-lc", command_text]
            else:
                return self._error(
                    action_id, code="invalid_arguments", message="command or argv required", started_at=started
                )
            if any("\x00" in item for item in argv):
                return self._error(action_id, code="invalid_arguments", message="NUL byte in argv", started_at=started)
            workspace = Path(str(ctx.options.get("workspace") or ctx.options.get("workspace_dir") or ".")).resolve()
            workspace.mkdir(parents=True, exist_ok=True)
            env = _scrubbed_env(workspace, ctx.options)
            try:
                master, slave = pty.openpty()
                process = subprocess.Popen(
                    argv,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    cwd=str(workspace),
                    env=env,
                    start_new_session=True,
                    close_fds=True,
                )
                os.close(slave)
                os.set_blocking(master, False)
            except Exception as exc:
                return self._error(
                    action_id, code="pty_open_error", message=str(exc)[:300], started_at=started
                )
            session = _PtySession(
                session_id=session_id,
                run_id=ctx.run_id,
                worker_id=str(ctx.options.get("worker_id") or ""),
                master_fd=master,
                pid=process.pid,
                process=process,
                command=command_text[:400],
            )
            with self._lock:
                self._sessions[self._key(ctx, session_id)] = session
            return self._result(
                action_id,
                started,
                {"action": "open", "session": session_id, "pid": process.pid, "command": command_text[:400]},
            )
        session = self._find(ctx, session_id)
        if session is None or session.closed:
            return self._error(
                action_id, code="no_session", message=f"no open session: {session_id}", started_at=started
            )
        if action == "send":
            text = str(args.get("text") or "")
            if not text:
                return self._error(action_id, code="invalid_arguments", message="text required", started_at=started)
            payload = text.encode("utf-8", "replace")
            if bool(args.get("newline", True)):
                payload += b"\n"
            try:
                os.write(session.master_fd, payload)
            except OSError as exc:
                return self._error(action_id, code="pty_write_error", message=str(exc)[:200], started_at=started)
            data = self._drain(
                session,
                max_bytes=int(args.get("max_bytes") or 65536),
                wait_ms=int(args.get("wait_ms") or 200),
            )
            truncated = self._consume(session, data)
            ref = self._archive(ctx, action_id, data)
            return self._result(
                action_id,
                started,
                {
                    "action": "send",
                    "session": session_id,
                    "output": data.decode("utf-8", "replace")[:8000],
                    "truncated": truncated,
                },
                refs=[ref] if ref else [],
            )
        if action == "read":
            data = self._drain(
                session,
                max_bytes=int(args.get("max_bytes") or 65536),
                wait_ms=int(args.get("wait_ms") or 200),
            )
            truncated = self._consume(session, data)
            ref = self._archive(ctx, action_id, data)
            return self._result(
                action_id,
                started,
                {
                    "action": "read",
                    "session": session_id,
                    "output": data.decode("utf-8", "replace")[:8000],
                    "truncated": truncated,
                    "alive": session.process.poll() is None,
                },
                refs=[ref] if ref else [],
            )
        if action == "signal":
            name = str(args.get("signal") or "SIGTERM").upper()
            sig = getattr(signal, name, None)
            if not isinstance(sig, int):
                return self._error(action_id, code="invalid_signal", message=name, started_at=started)
            try:
                os.killpg(os.getpgid(session.pid), sig)
            except OSError as exc:
                return self._error(action_id, code="signal_error", message=str(exc)[:200], started_at=started)
            return self._result(action_id, started, {"action": "signal", "session": session_id, "signal": name})
        if action == "close":
            self._close_session(session, action_id=action_id, ctx=ctx)
            return self._result(action_id, started, {"action": "close", "session": session_id, "closed": True})
        return self._error(action_id, code="invalid_action", message=f"unknown action: {action}", started_at=started)

    def _close_session(self, session: _PtySession, *, action_id: str, ctx: ToolContext) -> None:
        if session.closed:
            return
        session.closed = True
        try:
            os.killpg(os.getpgid(session.pid), signal.SIGTERM)
        except OSError:
            pass
        try:
            session.process.wait(timeout=2)
        except Exception:
            try:
                os.killpg(os.getpgid(session.pid), signal.SIGKILL)
            except OSError:
                pass
        data = self._drain(session, max_bytes=_MAX_READ_BYTES, wait_ms=100)
        self._archive(ctx, action_id, data)
        try:
            os.close(session.master_fd)
        except OSError:
            pass
        with self._lock:
            self._sessions.pop(self._key(ctx, session.session_id), None)

    def close_all(self, run_id: str) -> int:
        """Force-clean all sessions for a run (run-end safety net)."""
        with self._lock:
            keys = [key for key in self._sessions if key.startswith(f"{run_id}:")]
            sessions = [self._sessions[key] for key in keys]
        for session in sessions:
            try:
                if not session.closed:
                    os.killpg(os.getpgid(session.pid), signal.SIGKILL)
            except OSError:
                pass
            try:
                os.close(session.master_fd)
            except OSError:
                pass
            session.closed = True
        with self._lock:
            for key in keys:
                self._sessions.pop(key, None)
        return len(sessions)

    def _result(
        self,
        action_id: str,
        started: Any,
        payload: dict[str, Any],
        *,
        refs: list[Any] | None = None,
    ) -> ToolResult:
        preview = json.dumps(payload, ensure_ascii=False)
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        refs = refs or []
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=refs,
            metadata={"pty": payload, "wire_transactions": []},
            raw_complete=all(bool(getattr(ref, "raw_complete", False)) for ref in refs) if refs else True,
        )
