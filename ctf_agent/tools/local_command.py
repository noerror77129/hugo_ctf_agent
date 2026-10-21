"""Opt-in local data-processing command.

The command runs in a best-effort unprivileged namespace with no network, a
minimal chroot root, a scrubbed environment, rlimits and capped output.  If
the isolation cannot be established the tool fails closed; it never falls
back to executing on the host directly.
"""
from __future__ import annotations

import base64
import os
import resource
import selectors
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..redaction import decode_preview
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
from .base import BaseTool, ToolContext, validate_argv_argv


DENIED_COMMANDS = {
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "sftp",
    "telnet",
    "ftp",
    "ping",
    "ping6",
    "dig",
    "nslookup",
    "host",
    "traceroute",
    "nmap",
    "masscan",
    "openssl",
}

SETUP_SCRIPT = r"""
set -eu
trap 'exit 125' EXIT
ROOT="$1"; WORK="$2"; shift 2
mkdir -p "$ROOT"/bin "$ROOT"/sbin "$ROOT"/usr "$ROOT"/lib "$ROOT"/lib64 \
         "$ROOT"/etc "$ROOT"/tmp "$ROOT"/dev "$ROOT"/workspace
for d in /usr /bin /sbin /lib /lib64; do
    if [ -d "$d" ]; then
        mkdir -p "$ROOT$d"
        mount --bind "$d" "$ROOT$d"
        mount -o remount,ro,bind "$ROOT$d" 2>/dev/null || true
    fi
done
if [ -f /etc/ld.so.cache ]; then
    mkdir -p "$ROOT/etc"
    touch "$ROOT/etc/ld.so.cache"
    mount --bind /etc/ld.so.cache "$ROOT/etc/ld.so.cache"
    mount -o remount,ro,bind "$ROOT/etc/ld.so.cache" 2>/dev/null || true
fi
for f in /etc/localtime /etc/alternatives; do
    if [ -e "$f" ]; then
        mkdir -p "$ROOT$(dirname "$f")"
        touch "$ROOT$f"
        mount --bind "$f" "$ROOT$f"
        mount -o remount,ro,bind "$ROOT$f" 2>/dev/null || true
    fi
done
for d in null zero urandom random; do
    if [ -e "/dev/$d" ]; then
        touch "$ROOT/dev/$d"
        mount --bind "/dev/$d" "$ROOT/dev/$d"
    fi
done
mount --bind "$ROOT" "$ROOT"
mount -o remount,ro,bind "$ROOT"
mount --bind "$WORK" "$ROOT/workspace"
mount -t tmpfs tmpfs "$ROOT/tmp"
trap - EXIT
exec chroot "$ROOT" /bin/sh -c 'cd /workspace && exec "$@"' sh "$@"
"""


_SANDBOX_PROBE: bool | None = None


def _probe_sandbox(unshare: str) -> bool:
    global _SANDBOX_PROBE
    if _SANDBOX_PROBE is not None:
        return _SANDBOX_PROBE
    try:
        probe = subprocess.run(
            [
                unshare,
                "--user",
                "--map-root-user",
                "--mount",
                "--pid",
                "--net",
                "--fork",
                "--kill-child",
                "--",
                "/bin/true",
            ],
            capture_output=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"},
        )
        _SANDBOX_PROBE = probe.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        _SANDBOX_PROBE = False
    return _SANDBOX_PROBE


@dataclass
class _RunResult:
    stdout: bytes
    stderr: bytes
    returncode: int | None
    timed_out: bool
    truncated: bool
    setup_failed: bool
    duration_ms: int


class LocalCommandTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="local.command",
                version="1",
                description="在无网络、受限文件系统的隔离环境中运行白名单本地命令，用于处理已抓取的数据",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "argv": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string"},
                        },
                        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 300},
                        "stdin_base64": {"type": "string"},
                    },
                    "required": ["argv"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "exit_code": {"type": ["integer", "null"]},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.LOCAL_EXEC,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.COMMAND_ARGV,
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
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_local_command"):
            return self._error(
                action_id, code="disabled", message="local.command is disabled", started_at=started
            )
        try:
            argv = validate_argv_argv(args.get("argv"))
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc), started_at=started
            )
        basename = os.path.basename(argv[0])
        allowlist = set(ctx.options.get("local_command_allowlist") or [])
        if basename in DENIED_COMMANDS or basename not in allowlist:
            return self._error(
                action_id,
                code="command_rejected",
                message=f"command not allowed: {basename}",
                started_at=started,
            )
        workspace = Path(str(ctx.options.get("workspace", ""))).expanduser()
        if not str(ctx.options.get("workspace")):
            return self._error(
                action_id, code="tool_error", message="workspace is not configured", started_at=started
            )
        workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        timeout = float(
            args.get("timeout_seconds")
            or ctx.options.get("local_command_timeout_seconds")
            or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        stdin = b""
        if args.get("stdin_base64"):
            try:
                stdin = base64.b64decode(str(args["stdin_base64"]), validate=True)
            except Exception:
                return self._error(
                    action_id, code="invalid_arguments", message="invalid stdin_base64", started_at=started
                )

        sandbox_root = Path(str(ctx.options.get("state_dir", workspace.parent.parent))) / "runs" / ctx.run_id / "sandbox" / "root"
        result = self._run(argv, workspace, sandbox_root, timeout, stdin, ctx)
        if result.setup_failed:
            return self._error(
                action_id,
                code="sandbox_unavailable",
                message="namespace/chroot isolation is unavailable; refusing to run on the host",
                started_at=started,
                metadata={"sandbox": "unavailable"},
            )
        stderr_preview = decode_preview(result.stderr, "text/plain", 2048)
        preview = decode_preview(result.stdout, "text/plain", self.spec().max_preview_bytes)
        if stderr_preview:
            preview = f"{preview}\n[stderr]\n{stderr_preview}"
        media_type = "application/octet-stream"
        refs = [
            self._write_artifact(
                ctx,
                result.stdout,
                media_type=media_type,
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
        error_code = "timeout" if result.timed_out else None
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
                "argv": [basename] + argv[1:],
                "exit_code": result.returncode,
                "timed_out": result.timed_out,
                "cancelled": result.timed_out,
                "truncated": result.truncated,
                "stderr_preview": stderr_preview,
                "stderr_artifact_id": stderr_ref.artifact_id if stderr_ref else None,
                "sandbox": "best-effort-namespace",
                "outcome_unknown": result.timed_out,
            },
            raw_complete=raw_complete,
            truncation_reason="output exceeded cap" if not raw_complete else None,
            error_code=error_code,
            error_message="command timed out" if result.timed_out else None,
        )

    def _run(self, argv: list[str], workspace: Path, sandbox_root: Path, timeout: float,
             stdin: bytes, ctx: ToolContext) -> _RunResult:
        started = time.monotonic()
        unshare = shutil.which("unshare")
        if not unshare or not shutil.which("chroot") or not shutil.which("mount"):
            return _RunResult(b"", b"", None, False, False, True, 0)
        if not _probe_sandbox(unshare):
            return _RunResult(b"", b"", None, False, False, True, 0)
        sandbox_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        # A small writable /etc is prepared on the host before the root remount.
        etc = sandbox_root / "etc"
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "passwd").write_text("root:x:0:0:root:/workspace:/bin/sh\n", encoding="utf-8")
        (etc / "group").write_text("root:x:0:\n", encoding="utf-8")
        (etc / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
        (etc / "resolv.conf").write_text("", encoding="utf-8")
        (etc / "nsswitch.conf").write_text(
            "passwd: files\ngroup: files\nhosts: files\n", encoding="utf-8"
        )

        command = [
            unshare,
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--net",
            "--fork",
            "--kill-child",
            "--",
            "/bin/sh",
            "-c",
            SETUP_SCRIPT,
            "sh",
            str(sandbox_root),
            str(workspace),
            *argv,
        ]
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": "/workspace",
            "LANG": "C.UTF-8",
            "TMPDIR": "/tmp",
        }

        def limits() -> None:
            resource.setrlimit(resource.RLIMIT_CPU, (max(1, int(timeout) + 1), max(1, int(timeout) + 1)))
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.spec().max_output_bytes * 2, self.spec().max_output_bytes * 2))
            resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
            resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
            # RLIMIT_NPROC counts per real UID and can already be exhausted by
            # the host user; a low value makes `unshare --fork` fail.  The
            # sandbox relies on namespace isolation, CPU/file limits and the
            # wall-clock deadline instead.
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(workspace),
                env=env,
                start_new_session=True,
                preexec_fn=limits,
            )
        except OSError:
            return _RunResult(b"", b"", None, False, False, True, 0)

        if stdin:
            try:
                proc.stdin.write(stdin)
            except (BrokenPipeError, OSError):
                pass
        try:
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

        selector = selectors.DefaultSelector()
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        truncated = False
        timed_out = False
        deadline = time.monotonic() + timeout
        try:
            while selector.get_map():
                if ctx.should_cancel():
                    timed_out = True
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector.select(timeout=min(0.05, remaining))
                for key, _ in events:
                    try:
                        chunk = key.fileobj.read(65536)
                    except (BlockingIOError, OSError):
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    target = buffers[key.data]
                    if len(target) < self.spec().max_output_bytes:
                        room = self.spec().max_output_bytes - len(target)
                        target.extend(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                if truncated:
                    break
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait(timeout=2)
        finally:
            selector.close()
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except OSError:
                    pass
        duration = int((time.monotonic() - started) * 1000)
        setup_failed = False
        combined_stderr = bytes(buffers["stderr"])
        if not timed_out and (
            proc.returncode == 125
            or (not buffers["stdout"] and b"unshare:" in combined_stderr)
            or (not buffers["stdout"] and b"chroot:" in combined_stderr)
        ):
            setup_failed = True
        return _RunResult(
            stdout=bytes(buffers["stdout"]),
            stderr=bytes(buffers["stderr"]),
            returncode=proc.returncode,
            timed_out=timed_out,
            truncated=truncated,
            setup_failed=setup_failed,
            duration_ms=duration,
        )
