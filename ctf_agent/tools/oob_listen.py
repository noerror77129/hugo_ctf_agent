"""Authorized out-of-band callback listener (HTTP + raw TCP).

Used for Blind SSRF/XSS/XXE/RCE callbacks.  The listener binds only to a
local/private callback address, archives every received byte as a
``TARGET_DIRECT`` artifact, and returns the artifact refs so the normal
deterministic flag extractor/submitter can reconcile anything the target
exfiltrates.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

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

_MAX_EVENTS = 128
_MAX_ACTIVE_CONNS = 8
_MAX_RECV_BYTES = 131072


@dataclass
class _OobSession:
    session_id: str
    run_id: str
    sock: socket.socket
    host: str
    port: int
    public_host: str
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.RLock = field(default_factory=threading.RLock)
    poll_index: int = 0
    active_conns: int = 0


def _valid_bind_host(host: str) -> tuple[bool, str]:
    text = str(host or "").strip().lower()
    if text in {"", "0.0.0.0", "::", "localhost"}:
        return True, ""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False, "bind host must be a literal IP or empty"
    if ip.is_loopback or ip.is_private:
        return True, ""
    return False, "bind host must be loopback/private"


class OobListenTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="oob.listen",
                version="1",
                description=(
                    "授权 OOB 回调捕获器：start/poll/stop/list。绑定本机私有/回环地址的临时端口，"
                    "接收目标 HTTP 或原始 TCP 回连；每次回连的完整原始字节按 TARGET_DIRECT 归档，"
                    "并返回 artifact_id 供确定性提旗。适合 Blind SSRF/XSS/XXE/RCE 外带验证。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["start", "poll", "stop", "list"],
                        },
                        "session": {"type": "string", "maxLength": 80},
                        "host": {"type": "string", "maxLength": 120},
                        "port": {"type": "integer", "minimum": 0, "maximum": 65535, "default": 0},
                        "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 500},
                        "max_events": {"type": "integer", "minimum": 1, "maximum": 64, "default": 16},
                        "max_bytes": {"type": "integer", "minimum": 1, "maximum": 131072, "default": 65536},
                    },
                    "required": ["action"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "port": {"type": "integer"},
                        "events": {"type": "array"},
                    },
                    "required": ["action"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target", "callback"],
                scope_check=ScopeCheck.TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.EXTERNAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_v4_tools.py",
            )
        )
        self._sessions: dict[str, _OobSession] = {}
        self._lock = threading.RLock()

    def _key(self, ctx: ToolContext, session_id: str) -> str:
        return f"{ctx.run_id}:{session_id}"

    def _find(self, ctx: ToolContext, session_id: str) -> _OobSession | None:
        with self._lock:
            return self._sessions.get(self._key(ctx, session_id))

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        action = str(args.get("action") or "").strip().lower()
        session_id = str(args.get("session") or "default")[:80]
        if action == "list":
            items = []
            with self._lock:
                for key, item in self._sessions.items():
                    if key.startswith(f"{ctx.run_id}:"):
                        items.append(
                            {
                                "session": item.session_id,
                                "host": item.host,
                                "port": item.port,
                                "callback_url": f"http://{item.public_host}:{item.port}/",
                                "events": len(item.events),
                            }
                        )
            return self._result(action_id, started, {"action": "list", "sessions": items})
        if action == "start":
            existing = self._find(ctx, session_id)
            if existing is not None:
                return self._error(
                    action_id, code="session_exists", message=f"listener already running: {session_id}", started_at=started
                )
            bind_host = str(args.get("host") or "").strip()
            ok, reason = _valid_bind_host(bind_host)
            if not ok:
                return self._error(action_id, code="invalid_bind_host", message=reason, started_at=started)
            bind_addr = bind_host or "0.0.0.0"
            port = int(args.get("port") or 0)
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((bind_addr, port))
                sock.listen(16)
                sock.settimeout(0.5)
            except OSError as exc:
                return self._error(action_id, code="bind_error", message=str(exc)[:240], started_at=started)
            actual_port = int(sock.getsockname()[1])
            public_host = str(
                ctx.options.get("callback_ip")
                or (bind_addr if bind_addr not in {"0.0.0.0", "::"} else "127.0.0.1")
            )
            session = _OobSession(
                session_id=session_id,
                run_id=ctx.run_id,
                sock=sock,
                host=bind_addr,
                port=actual_port,
                public_host=public_host,
            )
            session.thread = threading.Thread(
                target=self._accept_loop, args=(session, ctx), daemon=True, name=f"oob-{session_id}"
            )
            with self._lock:
                self._sessions[self._key(ctx, session_id)] = session
            session.thread.start()
            return self._result(
                action_id,
                started,
                {
                    "action": "start",
                    "session": session_id,
                    "host": bind_addr,
                    "port": actual_port,
                    "callback_url": f"http://{public_host}:{actual_port}/",
                },
            )
        session = self._find(ctx, session_id)
        if session is None:
            return self._error(action_id, code="no_session", message=f"no listener: {session_id}", started_at=started)
        if action == "poll":
            deadline = time.monotonic() + max(0, int(args.get("wait_ms") or 500)) / 1000.0
            max_events = max(1, min(64, int(args.get("max_events") or 16)))
            while time.monotonic() < deadline:
                with session.lock:
                    if len(session.events) > session.poll_index:
                        break
                time.sleep(0.05)
            with session.lock:
                new_events = list(session.events[session.poll_index :])
                session.poll_index = len(session.events)
            new_events = new_events[:max_events]
            refs = []
            for item in new_events:
                artifact_id = item.get("artifact_id")
                if artifact_id:
                    try:
                        refs.append(ctx.artifact_reader.get_ref(artifact_id))
                    except Exception:
                        pass
            return self._result(
                action_id,
                started,
                {
                    "action": "poll",
                    "session": session_id,
                    "port": session.port,
                    "events": new_events,
                },
                refs=refs,
                wire=[item.get("wire") for item in new_events if isinstance(item.get("wire"), dict)],
            )
        if action == "stop":
            session.stop_event.set()
            try:
                session.sock.close()
            except OSError:
                pass
            if session.thread is not None:
                session.thread.join(timeout=2)
            with self._lock:
                self._sessions.pop(self._key(ctx, session_id), None)
            return self._result(
                action_id,
                started,
                {"action": "stop", "session": session_id, "events": len(session.events)},
            )
        return self._error(action_id, code="invalid_action", message=f"unknown action: {action}", started_at=started)

    def _accept_loop(self, session: _OobSession, ctx: ToolContext) -> None:
        while not session.stop_event.is_set():
            try:
                conn, addr = session.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with session.lock:
                if session.active_conns >= _MAX_ACTIVE_CONNS:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                session.active_conns += 1
            threading.Thread(
                target=self._handle_conn,
                args=(session, ctx, conn, addr),
                daemon=True,
                name=f"oob-conn-{session.session_id}",
            ).start()

    def _handle_conn(
        self, session: _OobSession, ctx: ToolContext, conn: socket.socket, addr: tuple[Any, ...]
    ) -> None:
        try:
            conn.settimeout(2.0)
            raw = bytearray()
            while len(raw) < _MAX_RECV_BYTES:
                try:
                    chunk = conn.recv(min(65536, _MAX_RECV_BYTES - len(raw)))
                except socket.timeout:
                    break
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) >= 4 and b"\r\n\r\n" in raw[:8192]:
                    # Read a bounded body if Content-Length is present.
                    head = bytes(raw[:8192])
                    length = 0
                    for line in head.split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            try:
                                length = int(line.split(b":", 1)[1].strip())
                            except ValueError:
                                length = 0
                    if length and len(raw) < min(length + 8192, _MAX_RECV_BYTES):
                        continue
                    break
            data = bytes(raw)
            action_id = str(ctx.options.get("action_id") or "")
            ref = self._write_artifact(
                ctx,
                data,
                media_type="application/octet-stream",
                observation_source=ObservationSource.TARGET_DIRECT,
                source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes,
            )
            event, wire = self._parse_event(data, addr, ref.artifact_id)
            with session.lock:
                session.events.append(event)
                if len(session.events) > _MAX_EVENTS:
                    del session.events[: len(session.events) - _MAX_EVENTS]
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with session.lock:
                session.active_conns = max(0, session.active_conns - 1)

    def _parse_event(
        self, data: bytes, addr: tuple[Any, ...], artifact_id: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        source_ip = str(addr[0]) if addr else ""
        source_port = int(addr[1]) if len(addr) > 1 and addr[1] else 0
        header_blob, _sep, body = data.partition(b"\r\n\r\n")
        text = header_blob.decode("utf-8", "replace")
        method = "TCP"
        path = "/"
        headers: dict[str, str] = {}
        if text.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ")):
            first, _, rest = text.partition("\r\n")
            parts = first.split(" ")
            if len(parts) >= 2:
                method = parts[0]
                path = parts[1][:240]
            for line in rest.split("\r\n"):
                if not line:
                    break
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()[:64]] = value.strip()[:240]
        host_value = headers.get("host", "")
        try:
            sp = urlsplit(f"http://{host_value}{path}" if host_value else f"http://{source_ip}{path}")
            host = sp.hostname or source_ip
            port = sp.port or (443 if sp.scheme == "https" else 80)
            query_keys = [k for k, _ in parse_qsl(sp.query, keep_blank_values=True)][:40]
        except ValueError:
            host, port, query_keys = source_ip, 0, []
        body_keys: list[str] = []
        if headers.get("content-type", "").startswith("application/json"):
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    body_keys = [str(k)[:64] for k in obj.keys()][:40]
            except Exception:
                pass
        body_hash = hashlib.sha256(body).hexdigest()[:16] if body else ""
        event = {
            "source_ip": source_ip,
            "source_port": source_port,
            "protocol": "http" if method != "TCP" else "tcp",
            "method": method,
            "path": path,
            "host": host,
            "port": port,
            "query_keys": query_keys,
            "body_keys": body_keys,
            "body_length": len(body),
            "body_sha256": body_hash,
            "body_preview": body.decode("utf-8", "replace")[:400],
            "artifact_id": artifact_id,
        }
        wire = {
            "host": host,
            "port": int(port or 0),
            "method": method if method != "TCP" else "RAW",
            "raw_path": path,
            "normalized_path": path,
            "query_keys": query_keys,
            "body_keys": body_keys,
            "request_content_type": headers.get("content-type", ""),
            "has_auth": any(k in headers for k in ("authorization", "cookie")),
            "cookie_names": [],
            "jwt_meta": {},
            "test_categories": ["oob_callback"],
            "status_code": None,
            "response_content_type": "",
            "body_length": len(data),
            "body_sha256": hashlib.sha256(data).hexdigest()[:16],
            "set_cookie_names": [],
            "location_path": "",
            "technologies": {},
            "discovered_paths": [],
            "discovered_forms": [],
            "discovered_js_endpoints": [],
            "discovered_hosts": [source_ip] if source_ip else [],
            "error_indicators": [],
            "title": "",
            "up_artifact_id": artifact_id,
            "down_artifact_id": artifact_id,
            "source": "oob",
        }
        event["wire"] = wire
        return event, wire

    def close_all(self, run_id: str) -> int:
        with self._lock:
            keys = [key for key in self._sessions if key.startswith(f"{run_id}:")]
            sessions = [self._sessions[key] for key in keys]
        for session in sessions:
            session.stop_event.set()
            try:
                session.sock.close()
            except OSError:
                pass
            if session.thread is not None:
                session.thread.join(timeout=1)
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
        wire: list[dict[str, Any]] | None = None,
    ) -> ToolResult:
        preview = json.dumps(payload, ensure_ascii=False)
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        refs = refs or []
        wire = [item for item in (wire or []) if isinstance(item, dict)]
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
            metadata={"oob": payload, "wire_transactions": wire},
            raw_complete=all(bool(getattr(ref, "raw_complete", False)) for ref in refs) if refs else True,
        )
