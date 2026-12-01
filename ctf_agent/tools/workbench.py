"""Sandboxed code workbench (finalized plan §3).

A persistent per-run workspace where scripts run inside the best-effort
namespace/chroot sandbox (no network egress of its own).  All target traffic
goes through the NetBroker unix socket, which enforces scope, archives raw
bytes as target evidence and meters connections/bytes.  Long tasks run as
background jobs with a handle: poll status, read incremental output or stop
(process group); real runtime counts against the global wall clock via the
normal tool-call deadline.  Process stdout is ``local_derivation``; broker-
recorded network bytes are ``target_direct`` and eligible for evidence
scanning when the exchange completed cleanly.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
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
from .net_broker import NetBroker
from .sandbox_setup import SETUP_SCRIPT, _probe_sandbox


_MAX_SCRIPT_BYTES = 262_144
_MAX_READ_BYTES = 65_536

_HELPER_NAME = "netsock.py"

_HELPER_SOURCE = '''"""Scoped network client for the workbench sandbox.

The sandbox has no direct network egress.  open_target() is the only way
out: the broker checks the run scope, meters the connection and archives
the raw bytes.  Connections to unauthorized hosts fail closed.
"""
import socket


def open_target(host, port, timeout=10.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect("/ctfnet/net.sock")
    s.sendall(f"CONNECT {host} {port}\\n".encode())
    buf = b""
    while not buf.endswith(b"\\n"):
        chunk = s.recv(256)
        if not chunk:
            raise OSError("broker closed before answering")
        buf += chunk
    line = buf.decode(errors="replace").strip()
    if not line.startswith("OK"):
        raise OSError(f"broker denied: {line}")
    s.settimeout(timeout)
    return s
'''


@dataclass
class _Job:
    job_id: str
    proc: subprocess.Popen
    out_path: Path
    err_path: Path
    argv: list[str]
    started: float
    stopped_by_user: bool = False


class WorkbenchTool(BaseTool):
    """Per-process registries; one broker and one job set per run."""

    _brokers: dict[str, NetBroker] = {}
    _jobs: dict[str, dict[str, _Job]] = {}
    _registry_lock = threading.Lock()

    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="workbench.run",
                version="1",
                description=(
                    "在持久沙箱工作台运行 python3 脚本或 shell 命令，可多步迭代："
                    "exec 前台执行；start/read/status/stop 后台作业。"
                    "runtime 支持 python（默认）或 shell；沙箱内自动提供经 NetBroker 授权"
                    "的 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY（curl/requests/ssh 可直接用）与 "
                    "netsock.open_target(host, port)；网络原始字节自动归档供确定性提旗"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": ["exec", "start", "read", "status", "stop"],
                        },
                        "runtime": {
                            "type": "string",
                            "enum": ["python", "shell"],
                            "description": "执行运行时：python（默认）或 shell",
                        },
                        "script": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": _MAX_SCRIPT_BYTES,
                            "description": "python3 脚本或 shell 命令正文（exec/start 模式）",
                        },
                        "command": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": _MAX_SCRIPT_BYTES,
                            "description": "shell 命令别名（runtime=shell 时可替代 script）",
                        },
                        "job_id": {"type": "string", "minLength": 1, "maxLength": 64},
                        "read_offset": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 1_073_741_824,
                        },
                        "timeout_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 600,
                        },
                    },
                    "required": ["mode"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.LOCAL_EXEC,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=120,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="best-effort-namespace",
                contract_test_ref="tests/contracts/test_workbench.py",
            )
        )

    # -- entry -------------------------------------------------------------

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_workbench"):
            return self._error(
                action_id, code="disabled", message="workbench is disabled",
                started_at=started,
            )
        if not _probe_sandbox(_shutil_which("unshare")):
            return self._error(
                action_id,
                code="sandbox_unavailable",
                message="namespace/chroot isolation is unavailable; fail-closed",
                started_at=started,
            )
        workspace = Path(str(ctx.options.get("workspace") or ""))
        if not workspace:
            return self._error(
                action_id, code="invalid_arguments", message="workspace missing",
                started_at=started,
            )
        mode = str(args.get("mode") or "")
        timeout = max(1, min(int(args.get("timeout_seconds", 45)), 120))
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(1, min(timeout, int(max(1.0, remaining))))
        try:
            if mode == "exec":
                return self._exec_mode(args, ctx, workspace, timeout, started, action_id)
            if mode == "start":
                return self._start_mode(args, ctx, workspace, started, action_id)
            if mode == "read":
                return self._read_mode(args, ctx, started, action_id)
            if mode == "status":
                return self._status_mode(args, ctx, started, action_id)
            if mode == "stop":
                return self._stop_mode(args, ctx, started, action_id)
            return self._error(
                action_id, code="invalid_arguments", message=f"unknown mode: {mode}",
                started_at=started,
            )
        except SandboxUnavailable as exc:
            return self._error(
                action_id, code="sandbox_unavailable", message=str(exc),
                started_at=started,
            )
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc),
                started_at=started,
            )

    # -- sandbox command construction --------------------------------------

    def _sandbox_command(
        self, workspace: Path, script_path: Path, *, runtime: str = "python"
    ) -> list[str]:
        unshare = _shutil_which("unshare")
        chroot = _shutil_which("chroot")
        mount = _shutil_which("mount")
        if not unshare or not chroot or not mount:
            raise SandboxUnavailable("required sandbox binaries missing")
        sandbox_root = workspace.parent / "workbench-root"
        sandbox_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        etc = sandbox_root / "etc"
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "passwd").write_text("root:x:0:0:root:/workspace:/bin/sh\n", encoding="utf-8")
        (etc / "group").write_text("root:x:0:\n", encoding="utf-8")
        (etc / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
        (etc / "resolv.conf").write_text("", encoding="utf-8")
        (etc / "nsswitch.conf").write_text(
            "passwd: files\ngroup: files\nhosts: files\n", encoding="utf-8"
        )
        in_box_script = str(Path("/workspace") / script_path.relative_to(workspace))
        if runtime == "shell":
            shell_bin = "/bin/bash" if Path("/bin/bash").exists() else "/bin/sh"
            inner = [shell_bin, in_box_script]
        else:
            inner = ["python3", in_box_script]
        return [
            unshare,
            "--user", "--map-root-user", "--mount", "--pid", "--net",
            "--fork", "--kill-child", "--",
            "/bin/sh", "-c", SETUP_SCRIPT, "sh",
            str(sandbox_root), str(workspace),
            "python3", "/workspace/.ctf/sandbox_proxy.py", "--",
            *inner,
        ]

    # -- modes --------------------------------------------------------------

    def _exec_mode(self, args, ctx, workspace, timeout, started, action_id) -> ToolResult:
        runtime = str(args.get("runtime") or ("shell" if args.get("command") and not args.get("script") else "python"))
        script_path = self._write_script(workspace, args, runtime=runtime)
        broker = self._ensure_broker(ctx, workspace)
        per_call_opt = ctx.options.get("workbench_max_connections_per_call")
        broker.begin_call(int(per_call_opt) if per_call_opt is not None else None)
        st_before = broker.status()
        conns_before = int(st_before.get("connections_opened", 0))
        denied_before = int(st_before.get("connections_denied", 0))
        command = self._sandbox_command(workspace, script_path, runtime=runtime)
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/workspace",
                     "LANG": "C.UTF-8", "PYTHONUNBUFFERED": "1",
                     **self._ctfnet_env(ctx)},
                cwd=str(workspace),
            )
            stdout, stderr, exit_code, unknown = (
                proc.stdout, proc.stderr, proc.returncode, False
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or b""
            stderr = (
                (exc.stderr or b"")
                + b"\n[workbench] timed out; killed -- split large scans into smaller batches "
                b"(<=250 probes, short per-request timeout) and write full output to /workspace/scans/*.txt"
            )
            exit_code = None
            unknown = True
        broker.wait_idle(timeout=1.5)
        st_after = broker.status()
        conns_delta = max(0, int(st_after.get("connections_opened", 0)) - conns_before)
        denied_delta = max(0, int(st_after.get("connections_denied", 0)) - denied_before)
        return self._finish(
            ctx, workspace, broker, started, action_id,
            stdout=stdout, stderr=stderr, exit_code=exit_code,
            outcome_unknown=unknown,
            summary={
                "mode": "exec",
                "runtime": runtime,
                "timeout_seconds": timeout,
                "exit_code": exit_code,
                "broker_connections_delta": conns_delta,
                "broker_denied_delta": denied_delta,
                "connections_remaining": st_after.get("connections_remaining"),
                "call_connections_remaining": st_after.get("call_connections_remaining"),
            },
        )

    def _start_mode(self, args, ctx, workspace, started, action_id) -> ToolResult:
        runtime = str(args.get("runtime") or ("shell" if args.get("command") and not args.get("script") else "python"))
        script_path = self._write_script(workspace, args, runtime=runtime)
        broker = self._ensure_broker(ctx, workspace)
        per_call_opt = ctx.options.get("workbench_max_connections_per_call")
        broker.begin_call(int(per_call_opt) if per_call_opt is not None else None)
        command = self._sandbox_command(workspace, script_path, runtime=runtime)
        job_id = uuid.uuid4().hex[:10]
        jobs_dir = workspace / ".jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        out_path = jobs_dir / f"{job_id}.out"
        err_path = jobs_dir / f"{job_id}.err"
        proc = subprocess.Popen(
            command,
            stdout=open(out_path, "wb"),
            stderr=open(err_path, "wb"),
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/workspace",
                 "LANG": "C.UTF-8", "PYTHONUNBUFFERED": "1",
                 **self._ctfnet_env(ctx)},
            cwd=str(workspace),
        )
        with WorkbenchTool._registry_lock:
            WorkbenchTool._jobs.setdefault(ctx.run_id, {})[job_id] = _Job(
                job_id=job_id, proc=proc, out_path=out_path, err_path=err_path,
                argv=["python3", str(script_path)], started=time.monotonic(),
            )
        preview = f"[job {job_id}] started pid={proc.pid}"
        return self._finish(
            ctx, workspace, broker, started, action_id,
            stdout=preview.encode(), stderr=b"", exit_code=None,
            outcome_unknown=False,
            summary={"mode": "start", "job_id": job_id, "pid": proc.pid},
            extra_preview=preview,
        )

    def _read_mode(self, args, ctx, started, action_id) -> ToolResult:
        job = self._get_job(ctx, str(args.get("job_id") or ""), started)
        offset = max(0, int(args.get("read_offset", 0)))
        chunks = []
        for path in (job.out_path, job.err_path):
            try:
                data = path.read_bytes()
            except OSError:
                data = b""
            chunks.append(data[offset:offset + _MAX_READ_BYTES])
        running = job.proc.poll() is None
        exit_code = None if running else job.proc.returncode
        broker = self._ensure_broker(ctx, _workspace_of(ctx))
        read_record_refs, read_endpoints = self._archive_broker_records(
            ctx, workspace=_workspace_of(ctx), broker=broker
        )
        body = (
            f"[job {job.job_id}] running={running} exit_code={exit_code} "
            f"elapsed={int(time.monotonic() - job.started)}s\n"
        ).encode() + b"".join(chunks)
        ref = self._write_artifact(
            ctx, body, media_type="text/plain",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=len(body) >= _MAX_READ_BYTES,
        )
        # Same evidence rule as _finish: broker records are the observation.
        read_refs = (
            list(read_record_refs) if read_record_refs else [ref]
        )
        broker_st = broker.status()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=body[: self.spec().max_preview_bytes].decode("utf-8", errors="replace"),
            artifact_refs=read_refs,
            metadata={
                "mode": "read", "job_id": job.job_id, "running": running,
                "stdout_artifact": ref.artifact_id,
                "exit_code": exit_code, "next_offset": offset + sum(len(c) for c in chunks),
                "network_records": len(read_record_refs),
                "network_record_refs": [item.artifact_id for item in read_record_refs],
                "network_endpoints": read_endpoints,
                "broker": broker_st,
                "connections_remaining": broker_st.get("connections_remaining"),
                "call_connections_remaining": broker_st.get("call_connections_remaining"),
                "outcome_unknown": False, "target_status": None,
            },
            raw_complete=True,
        )

    def _status_mode(self, args, ctx, started, action_id) -> ToolResult:
        job = self._get_job(ctx, str(args.get("job_id") or ""), started)
        running = job.proc.poll() is None
        broker = self._ensure_broker(ctx, _workspace_of(ctx))
        body = (
            f"[job {job.job_id}] running={running} "
            f"exit_code={None if running else job.proc.returncode} "
            f"broker={json.dumps(broker.status(), sort_keys=True)}"
        ).encode()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=body.decode("utf-8", errors="replace"),
            artifact_refs=[],
            metadata={
                "mode": "status", "job_id": job.job_id, "running": running,
                "exit_code": None if running else job.proc.returncode,
                "broker": broker.status(),
                "outcome_unknown": False, "target_status": None,
            },
            raw_complete=True,
        )

    def _stop_mode(self, args, ctx, started, action_id) -> ToolResult:
        job = self._get_job(ctx, str(args.get("job_id") or ""), started)
        job.stopped_by_user = True
        try:
            os.killpg(os.getpgid(job.proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                job.proc.kill()
            except OSError:
                pass
        job.proc.wait(timeout=5)
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=f"[job {job.job_id}] stopped; effects must be reconciled",
            artifact_refs=[],
            metadata={
                "mode": "stop", "job_id": job.job_id,
                "outcome_unknown": True, "target_status": None,
            },
            raw_complete=True,
        )

    # -- helpers ------------------------------------------------------------

    def _write_script(
        self, workspace: Path, args: dict[str, Any], *, runtime: str = "python"
    ) -> Path:
        script = str(args.get("script") or args.get("command") or "").strip()
        if not script:
            raise ValueError("script or command is required for exec/start")
        ctf_dir = workspace / ".ctf"
        ctf_dir.mkdir(parents=True, exist_ok=True)
        # Helper lives in two places: /workspace/netsock.py is importable by
        # a bare ``import netsock`` (python adds the script's directory to
        # sys.path), /workspace/.ctf/netsock.py documents the socket's home.
        for helper in (workspace / _HELPER_NAME, ctf_dir / _HELPER_NAME):
            if not helper.exists():
                helper.write_text(_HELPER_SOURCE, encoding="utf-8")
        proxy_dst = ctf_dir / "sandbox_proxy.py"
        proxy_src = Path(__file__).resolve().parent / "sandbox_proxy.py"
        if proxy_src.is_file():
            proxy_dst.write_text(proxy_src.read_text(encoding="utf-8"), encoding="utf-8")
        ext = ".sh" if runtime == "shell" else ".py"
        name = f"script_{uuid.uuid4().hex[:8]}{ext}"
        path = workspace / name
        path.write_text(script + "\n", encoding="utf-8")
        return path

    def _ensure_broker(self, ctx: ToolContext, workspace: Path) -> NetBroker:
        with WorkbenchTool._registry_lock:
            broker = WorkbenchTool._brokers.get(ctx.run_id)
            if broker is None:
                # AF_UNIX paths cap at 108 bytes; workspace paths under a run
                # can exceed that.  Bind in a short host directory and mount
                # it into the sandbox at /ctfnet (SETUP_SCRIPT reads
                # CTFNET_SRC from the environment).
                import hashlib
                import tempfile

                short_dir = Path(tempfile.gettempdir()) / (
                    "ctf-wb-" + hashlib.sha256(ctx.run_id.encode()).hexdigest()[:12]
                )
                short_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                per_call_opt = ctx.options.get("workbench_max_connections_per_call")
                per_min_opt = ctx.options.get("workbench_max_connections_per_minute")
                broker = NetBroker(
                    socket_path=short_dir / "net.sock",
                    records_dir=workspace / ".ctf" / "records",
                    scope=ctx.scope,
                    scope_checker=ctx.scope_checker,
                    max_connections=int(ctx.options.get("workbench_max_connections", 256)),
                    max_connections_per_call=(
                        int(per_call_opt) if per_call_opt is not None else None
                    ),
                    max_connections_per_minute=(
                        int(per_min_opt) if per_min_opt is not None else None
                    ),
                    max_total_bytes=int(ctx.options.get("workbench_max_bytes", 33_554_432)),
                    max_connection_bytes=int(
                        ctx.options.get("workbench_max_connection_bytes", 4_194_304)
                    ),
                )
                broker.start()
                WorkbenchTool._brokers[ctx.run_id] = broker
            return broker

    def _ctfnet_env(self, ctx: ToolContext) -> dict[str, str]:
        import hashlib
        import sysconfig
        import tempfile

        short_dir = Path(tempfile.gettempdir()) / (
            "ctf-wb-" + hashlib.sha256(ctx.run_id.encode()).hexdigest()[:12]
        )
        env = {"CTFNET_SRC": str(short_dir)}
        purelib = sysconfig.get_paths().get("purelib") or ""
        if purelib:
            site_dir = Path(purelib).resolve()
            if site_dir.is_dir() and not str(site_dir).startswith("/usr/"):
                env["CTFVENV_SRC"] = str(site_dir)
                env["PYTHONPATH"] = "/ctfvenv"

        # Optional read-only offline security reference libraries (nuclei templates / exploitdb).
        nuclei_candidates = [
            os.environ.get("CTF_NUCLEI_TEMPLATES_DIR", "").strip(),
            str(Path.home() / "nuclei-templates"),
            str(Path.home() / ".local" / "nuclei-templates"),
            "/usr/share/nuclei-templates",
        ]
        for cand in nuclei_candidates:
            if not cand:
                continue
            p = Path(cand).expanduser()
            if p.is_dir():
                resolved = p.resolve()
                if str(resolved).startswith("/usr/"):
                    env["NUCLEI_TEMPLATES"] = str(resolved)
                else:
                    env["CTFNUCLEI_SRC"] = str(resolved)
                    env["NUCLEI_TEMPLATES"] = "/ctftools/nuclei-templates"
                break

        exploitdb_candidates = [
            os.environ.get("CTF_EXPLOITDB_DIR", "").strip(),
            "/usr/share/exploitdb",
            "/opt/exploitdb",
            str(Path.home() / "exploitdb"),
        ]
        for cand in exploitdb_candidates:
            if not cand:
                continue
            p = Path(cand).expanduser()
            if p.is_dir():
                resolved = p.resolve()
                if str(resolved).startswith("/usr/"):
                    env["EXPLOITDB_DIR"] = str(resolved)
                else:
                    env["CTFEXPLOITDB_SRC"] = str(resolved)
                    env["EXPLOITDB_DIR"] = "/ctftools/exploitdb"
                break

        handout_opt = str(ctx.options.get("handout_dir") or "").strip()
        if handout_opt:
            hpath = Path(handout_opt).expanduser()
            if hpath.is_dir():
                env["CTFHANDOUT_SRC"] = str(hpath.resolve())
                env["HANDOUT_DIR"] = "/workspace/handout"

        return env

    def _archive_broker_records(
        self, ctx: ToolContext, *, workspace: Path, broker: NetBroker
    ) -> tuple[list[Any], list[dict[str, Any]]]:
        """Persist completed broker connections as target-direct artifacts.

        The down-stream bytes are what the target actually sent to the
        script: archived verbatim (raw_complete when the exchange closed
        cleanly) so deterministic evidence scanning applies to script-made
        traffic exactly as it does to tool-made traffic.  Returns
        ``(artifact_refs, network_endpoints_summary)`` so callers can attach
        the refs to the result and expose discovered endpoints to the ROM
        asset view without re-parsing every artifact.
        """
        refs: list[Any] = []
        ids: list[str] = []
        endpoint_agg: dict[str, dict[str, Any]] = {}
        action_id = str(ctx.options.get("action_id")) or None
        for record in broker.finished_records():
            if record.get("archived"):
                continue
            down_bytes = b""
            try:
                down_bytes = Path(record["down_path"]).read_bytes()
            except OSError:
                pass
            if down_bytes:
                ref = self._write_artifact(
                    ctx, down_bytes, media_type="application/octet-stream",
                    observation_source=ObservationSource.TARGET_DIRECT,
                    source_action_id=action_id,
                    max_output_bytes=self.spec().max_output_bytes,
                    truncated=not bool(record.get("complete")),
                )
                refs.append(ref)
                ids.append(ref.artifact_id)
            payload = {
                "conn_id": record["conn_id"],
                "host": record["host"],
                "port": record["port"],
                "connected_ip": record["connected_ip"],
                "up_bytes": record["up_bytes"],
                "down_bytes": record["down_bytes"],
                "up_sha256": record.get("up_sha256"),
                "down_sha256": record.get("down_sha256"),
                "complete": bool(record.get("complete")),
                "truncated": bool(record.get("truncated")),
                "truncated_reason": record.get("truncated_reason"),
                "down_artifact": ids[-1] if down_bytes else None,
            }
            body = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
            summary_ref = self._write_artifact(
                ctx, body, media_type="application/json",
                observation_source=ObservationSource.TARGET_DIRECT,
                source_action_id=action_id,
                max_output_bytes=self.spec().max_output_bytes,
            )
            refs.append(summary_ref)
            ids.append(summary_ref.artifact_id)
            broker.mark_archived(str(record["conn_id"]))

            host = str(record.get("host") or "").strip().lower()
            port = int(record.get("port") or 0)
            if host and port > 0:
                ep_key = f"{host}:{port}"
                slot = endpoint_agg.get(ep_key)
                if slot is None:
                    slot = {
                        "host": host,
                        "port": port,
                        "connected_ip": record.get("connected_ip"),
                        "connections": 0,
                        "up_bytes": 0,
                        "down_bytes": 0,
                    }
                    endpoint_agg[ep_key] = slot
                slot["connections"] += 1
                slot["up_bytes"] += int(record.get("up_bytes") or 0)
                slot["down_bytes"] += int(record.get("down_bytes") or 0)
        self._last_record_ids = ids
        return refs, list(endpoint_agg.values())[:64]

    def _finish(
        self, ctx, workspace, broker, started, action_id, *, stdout, stderr,
        exit_code, outcome_unknown, summary, extra_preview: str | None = None,
    ) -> ToolResult:
        record_refs, endpoints = self._archive_broker_records(
            ctx, workspace=workspace, broker=broker
        )
        parts = [
            part for part in (stdout, b"\n[stderr]\n" if stderr else b"", stderr)
            if part
        ]
        body = b"".join(parts) or b"(no output)"
        ref = self._write_artifact(
            ctx, body, media_type="text/plain",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=len(body) > self.spec().max_output_bytes,
        )
        preview = extra_preview or body[: self.spec().max_preview_bytes].decode(
            "utf-8", errors="replace"
        )
        status = ToolResultStatus.OK
        error_code = None
        error_message = None
        if outcome_unknown:
            status = ToolResultStatus.OUTCOME_UNKNOWN
            error_code = "job_killed"
            error_message = "workbench job was killed before completion"
        broker_st = broker.status()
        metadata = {
            **summary,
            "stdout_artifact": ref.artifact_id,
            "network_records": len(record_refs),
            "network_truncated": int(broker_st.get("truncated_records", 0)),
            "network_record_refs": [
                item.artifact_id for item in record_refs
            ],
            "network_endpoints": endpoints,
            "broker": broker_st,
            "connections_remaining": broker_st.get("connections_remaining"),
            "call_connections_remaining": broker_st.get("call_connections_remaining"),
            "outcome_unknown": outcome_unknown,
            "target_status": None,
        }
        # Evidence composition: when the script made target traffic, the
        # broker's raw-byte records ARE the observation (TARGET_DIRECT) and
        # must be the action's artifact_refs -- the assessor takes the
        # least-trustworthy source over all refs, so listing the
        # LOCAL_DERIVATION stdout alongside would keep the whole result out
        # of the deterministic flag scan.  Stdout stays reachable via
        # metadata.stdout_artifact.
        refs = list(record_refs) if record_refs else [ref]
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=status,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=preview,
            artifact_refs=refs,
            metadata=metadata,
            raw_complete=not outcome_unknown,
            error_code=error_code,
            error_message=error_message,
        )

    def _get_job(self, ctx: ToolContext, job_id: str, started) -> _Job:
        if not job_id:
            raise ValueError("job_id is required")
        with WorkbenchTool._registry_lock:
            job = WorkbenchTool._jobs.get(ctx.run_id, {}).get(job_id)
        if job is None:
            raise ValueError(f"unknown job: {job_id}")
        return job


class SandboxUnavailable(Exception):
    pass


def _shutil_which(name: str):
    import shutil

    return shutil.which(name)


def _workspace_of(ctx: ToolContext) -> Path:
    return Path(str(ctx.options.get("workspace") or "."))
