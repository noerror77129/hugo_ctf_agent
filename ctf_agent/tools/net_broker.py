"""Transparent recording network broker for the code workbench.

The workbench sandbox runs in a network namespace with no external egress;
its only path to the target is a unix socket served by this broker from the
parent process.  The broker is the single enforcement point (finalized plan
§3):

- **scope**: every CONNECT is checked against the run scope exactly like
  ``tcp.exchange`` (``allow_raw_tcp``, CIDR/port rules, single resolution);
  denials are fail-closed;
- **evidence**: raw bytes both directions are archived per connection, so a
  script's actual target traffic becomes target-side evidence instead of
  local stdout;
- **metering**: connections and bytes are counted against per-run caps --
  a script cannot make a thousand requests under one tool-call budget.

Ownership: the broker lives in the parent process and holds the rules; the
sandboxed script only sees the unix socket and cannot alter enforcement.
"""
from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_CLOSE = b"\n"


class NetBroker:
    def __init__(
        self,
        *,
        socket_path: Path,
        records_dir: Path,
        scope: Any,
        scope_checker: Any,
        max_connections: int = 256,
        max_connections_per_call: int | None = None,
        max_connections_per_minute: int | None = None,
        max_total_bytes: int = 33_554_432,
        max_connection_bytes: int = 4_194_304,
        connect_timeout: float = 10.0,
        down_eof_grace: float = 2.0,
        idle_timeout: float = 60.0,
    ):
        self.socket_path = Path(socket_path)
        self.records_dir = Path(records_dir)
        self.scope = scope
        self.scope_checker = scope_checker
        self.max_connections = max(1, int(max_connections))
        self.max_connections_per_call = (
            max(1, int(max_connections_per_call))
            if max_connections_per_call is not None
            else None
        )
        self.max_connections_per_minute = (
            max(1, int(max_connections_per_minute))
            if max_connections_per_minute is not None
            else None
        )
        self.max_total_bytes = max(1024, int(max_total_bytes))
        self.max_connection_bytes = max(1024, int(max_connection_bytes))
        self.connect_timeout = float(connect_timeout)
        self.down_eof_grace = max(0.1, float(down_eof_grace))
        self.idle_timeout = max(1.0, float(idle_timeout))
        self._lock = threading.Lock()
        self._idle_cond = threading.Condition(self._lock)
        self._active_exchanges = 0
        self._pending_connects = 0
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._conn_seq = 0
        self.connections_opened = 0
        self.connections_denied = 0
        self.call_connections_limit: int | None = self.max_connections_per_call
        self.call_connections_opened = 0
        self.call_connections_denied = 0
        self._call_epoch = 0
        self._call_denied_reasons: dict[str, int] = {}
        self._recent_open_ts: deque[float] = deque()
        self.bytes_total = 0
        # conn_id -> record dict; "complete" flips when the exchange ends.
        self.records: dict[str, dict[str, Any]] = {}

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.records_dir.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.socket_path))
        server.listen(16)
        server.settimeout(0.5)
        self._sock = server
        self._thread = threading.Thread(
            target=self._accept_loop, name="ctf-net-broker", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        try:
            if self.socket_path.exists():
                self.socket_path.unlink()
        except OSError:
            pass

    def begin_call(self, call_limit: int | None = None) -> None:
        """Reset per-call connection counters for a new workbench invocation."""
        with self._lock:
            self._call_epoch += 1
            if call_limit is not None:
                self.call_connections_limit = max(1, int(call_limit))
            else:
                self.call_connections_limit = self.max_connections_per_call
            self.call_connections_opened = 0
            self.call_connections_denied = 0
            self._call_denied_reasons = {}

    def mark_archived(self, conn_id: str) -> None:
        """Persist archived flag on the broker's canonical record."""
        with self._lock:
            rec = self.records.get(conn_id)
            if rec is not None:
                rec["archived"] = True

    def _prune_recent_locked(self, now: float) -> None:
        cutoff = now - 60.0
        while self._recent_open_ts and self._recent_open_ts[0] < cutoff:
            self._recent_open_ts.popleft()

    def _check_caps_locked(self, now: float, *, include_pending: bool = False) -> str | None:
        self._prune_recent_locked(now)
        pending = self._pending_connects if include_pending else 0
        if self.connections_opened + pending >= self.max_connections:
            return "connection_cap_reached"
        if self.bytes_total >= self.max_total_bytes:
            return "byte_cap_reached"
        if (
            self.call_connections_limit is not None
            and self.call_connections_opened + pending >= self.call_connections_limit
        ):
            return "call_connection_cap_reached"
        if (
            self.max_connections_per_minute is not None
            and len(self._recent_open_ts) + pending >= self.max_connections_per_minute
        ):
            return "rate_limit_reached"
        return None

    def status(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._prune_recent_locked(now)
            run_remaining = max(0, self.max_connections - self.connections_opened)
            call_limit = self.call_connections_limit
            call_remaining = (
                max(0, call_limit - self.call_connections_opened)
                if call_limit is not None
                else run_remaining
            )
            minute_used = len(self._recent_open_ts)
            minute_limit = self.max_connections_per_minute
            minute_remaining = (
                max(0, minute_limit - minute_used)
                if minute_limit is not None
                else None
            )
            return {
                "connections_opened": self.connections_opened,
                "connections_denied": self.connections_denied,
                "connections_remaining": run_remaining,
                "bytes_total": self.bytes_total,
                "bytes_remaining": max(0, self.max_total_bytes - self.bytes_total),
                "max_connections": self.max_connections,
                "max_total_bytes": self.max_total_bytes,
                "max_connection_bytes": self.max_connection_bytes,
                "call_connections_opened": self.call_connections_opened,
                "call_connections_denied": self.call_connections_denied,
                "call_connections_limit": call_limit,
                "call_connections_remaining": call_remaining,
                "call_denied_reasons": dict(self._call_denied_reasons),
                "minute_connections_opened": minute_used,
                "minute_connections_limit": minute_limit,
                "minute_connections_remaining": minute_remaining,
                "truncated_records": sum(
                    1 for item in self.records.values() if item.get("truncated")
                ),
            }

    def wait_idle(self, timeout: float = 1.5) -> bool:
        """Wait briefly for in-flight broker exchanges to flush and mark complete."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._idle_cond:
            while self._active_exchanges > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle_cond.wait(timeout=remaining)
            return True

    def finished_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(item) for item in self.records.values() if item.get("complete")
            ]

    # -- serving -----------------------------------------------------------

    def _accept_loop(self) -> None:
        server = self._sock
        assert server is not None
        while not self._stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._serve_control, args=(conn,), daemon=True
            ).start()

    def _serve_control(self, control: socket.socket) -> None:
        try:
            control.settimeout(self.connect_timeout)
            buf = b""
            while not buf.endswith(_CLOSE):
                chunk = control.recv(256)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 4096:
                    self._deny(control, "request_too_large")
                    return
            request = buf.decode("utf-8", errors="replace").strip()
            parts = request.split()
            if len(parts) == 3 and parts[0] == "CONNECT":
                host = parts[1]
                try:
                    port = int(parts[2])
                except ValueError:
                    self._deny(control, "bad_port")
                    return
                conn_id, record, target = self._open_target(host, port)
            elif len(parts) == 2 and parts[0] == "OPEN_URL":
                conn_id, record, target = self._open_url_target(parts[1])
            else:
                self._deny(control, "bad_request")
                return
            if conn_id is None:
                self._deny(control, str(record))
                return
            with self._idle_cond:
                self._active_exchanges += 1
            try:
                control.sendall(b"OK\n")
                self._exchange(control, target, record)
            except OSError:
                pass
            finally:
                with self._idle_cond:
                    self._active_exchanges = max(0, self._active_exchanges - 1)
                    self._idle_cond.notify_all()
        except (OSError, ValueError):
            try:
                control.close()
            except OSError:
                pass

    def _deny(self, control: socket.socket, reason: str) -> None:
        reason_key = str(reason).split(":", 1)[0].strip() or "denied"
        with self._lock:
            self.connections_denied += 1
            self.call_connections_denied += 1
            self._call_denied_reasons[reason_key] = (
                self._call_denied_reasons.get(reason_key, 0) + 1
            )
        try:
            control.sendall(f"ERR {reason}\n".encode("utf-8"))
        except OSError:
            pass
        try:
            control.close()
        except OSError:
            pass

    def _open_target(
        self, host: str, port: int
    ) -> tuple[str | None, Any, socket.socket | None]:
        """Scope-check and connect; returns (conn_id, record-or-error, socket)."""
        with self._lock:
            cap_err = self._check_caps_locked(time.monotonic(), include_pending=True)
            if cap_err is not None:
                return None, cap_err, None
        allowed, reason, addresses = self.scope_checker.check_tcp(
            host, port, self.scope
        )
        if not allowed:
            return None, f"scope_rejected: {reason}", None
        return self._connect_and_register(host, port, addresses)

    def _open_url_target(
        self, url: str
    ) -> tuple[str | None, Any, socket.socket | None]:
        """Authorize an HTTP(S) proxy URL via check_url (works when allow_raw_tcp=False)."""
        with self._lock:
            cap_err = self._check_caps_locked(time.monotonic(), include_pending=True)
            if cap_err is not None:
                return None, cap_err, None
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None, "invalid_url", None
        host = parsed.hostname
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return None, "bad_port", None
        allowed, reason = self.scope_checker.check_url(url, self.scope)
        if not allowed:
            return None, f"scope_rejected: {reason}", None
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return None, "dns_failed", None
        addresses = [(info[0], info[4]) for info in infos]
        if not addresses:
            return None, "dns_failed", None
        return self._connect_and_register(host, port, addresses)

    def _connect_and_register(
        self,
        host: str,
        port: int,
        addresses: list[tuple[int, tuple]],
    ) -> tuple[str | None, Any, socket.socket | None]:
        with self._lock:
            cap_err = self._check_caps_locked(time.monotonic(), include_pending=True)
            if cap_err is not None:
                return None, cap_err, None
            self._pending_connects += 1
            call_epoch = self._call_epoch
        target = None
        connected_ip = None
        try:
            for family, sockaddr in addresses:
                candidate = socket.socket(family, socket.SOCK_STREAM)
                candidate.settimeout(self.connect_timeout)
                try:
                    candidate.connect(sockaddr)
                except OSError:
                    candidate.close()
                    continue
                target = candidate
                connected_ip = str(sockaddr[0])
                break
        finally:
            now_mono = time.monotonic()
            with self._lock:
                self._pending_connects = max(0, self._pending_connects - 1)
                if target is not None:
                    self._conn_seq += 1
                    self.connections_opened += 1
                    if call_epoch == self._call_epoch:
                        self.call_connections_opened += 1
                    self._recent_open_ts.append(now_mono)
        if target is None:
            return None, "target_unreachable", None
        conn_id = uuid.uuid4().hex[:12]
        record = {
            "conn_id": conn_id,
            "host": str(host),
            "port": int(port),
            "connected_ip": connected_ip,
            "up_path": str(self.records_dir / f"{conn_id}_up.bin"),
            "down_path": str(self.records_dir / f"{conn_id}_down.bin"),
            "up_bytes": 0,
            "down_bytes": 0,
            "conn_bytes": 0,
            "complete": False,
            "truncated": False,
            "truncated_reason": None,
            "started": time.time(),
        }
        with self._lock:
            self.records[conn_id] = record
        return conn_id, record, target

    # -- raw exchange (used directly by _serve_control) --------------------

    def _exchange(
        self,
        control: socket.socket,
        target: socket.socket,
        record: dict[str, Any],
    ) -> None:
        """Relay control<->target while archiving both directions to disk.

        Preserves TCP half-close semantics (client SHUT_WR never truncates a
        pending server response) while bounding post-EOF idle wait so a server
        close never deadlocks archiving when a client keeps its write half open.
        """
        poll_interval = min(1.0, max(0.05, self.down_eof_grace / 4.0))
        control.settimeout(poll_interval)
        target.settimeout(poll_interval)
        up_file = open(record["up_path"], "wb")
        down_file = open(record["down_path"], "wb")
        abort = threading.Event()
        up_eof = threading.Event()
        down_eof = threading.Event()

        def pump(
            src: socket.socket,
            dst: socket.socket,
            sink_file,
            counter: str,
            own_eof: threading.Event,
            peer_eof: threading.Event,
            peer_eof_grace: float,
        ) -> None:
            last_activity = time.monotonic()
            peer_eof_since: float | None = None
            try:
                while not abort.is_set() and not self._stop.is_set():
                    try:
                        chunk = src.recv(65536)
                    except socket.timeout:
                        now = time.monotonic()
                        if peer_eof.is_set():
                            if peer_eof_since is None:
                                peer_eof_since = now
                            if now - peer_eof_since >= peer_eof_grace:
                                break
                        elif now - last_activity >= self.idle_timeout:
                            break
                        continue
                    if not chunk:
                        break
                    last_activity = time.monotonic()
                    with self._lock:
                        remaining = min(
                            self.max_connection_bytes - record["conn_bytes"],
                            self.max_total_bytes - self.bytes_total,
                        )
                        if remaining <= 0:
                            record["truncated"] = True
                            record["truncated_reason"] = (
                                "run_byte_cap"
                                if record["conn_bytes"] < self.max_connection_bytes
                                else "connection_byte_cap"
                            )
                    if remaining <= 0:
                        abort.set()
                        for sock in (src, dst):
                            try:
                                sock.close()
                            except OSError:
                                pass
                        break
                    piece = chunk if len(chunk) <= remaining else chunk[:remaining]
                    sink_file.write(piece)
                    with self._lock:
                        record[counter] += len(piece)
                        record["conn_bytes"] += len(piece)
                        self.bytes_total += len(piece)
                    try:
                        dst.sendall(piece)
                    except OSError:
                        break
                    if len(piece) < len(chunk):
                        with self._lock:
                            record["truncated"] = True
                            record["truncated_reason"] = "connection_byte_cap"
                        abort.set()
                        for sock in (src, dst):
                            try:
                                sock.close()
                            except OSError:
                                pass
                        break
            except OSError:
                pass
            finally:
                own_eof.set()
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread_up = threading.Thread(
            target=pump,
            args=(control, target, up_file, "up_bytes", up_eof, down_eof, self.down_eof_grace),
            daemon=True,
        )
        thread_down = threading.Thread(
            target=pump,
            args=(target, control, down_file, "down_bytes", down_eof, up_eof, self.idle_timeout),
            daemon=True,
        )
        thread_up.start()
        thread_down.start()
        thread_down.join()
        thread_up.join(timeout=max(1.0, self.down_eof_grace + 1.0))
        abort.set()
        for closer in (control, target):
            try:
                closer.close()
            except OSError:
                pass
        if thread_up.is_alive():
            thread_up.join(timeout=1.0)
        for handle in (up_file, down_file):
            try:
                handle.close()
            except OSError:
                pass
        for key, path in (("up_sha256", record["up_path"]), ("down_sha256", record["down_path"])):
            try:
                digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            except OSError:
                digest = None
            record[key] = digest
        record["complete"] = True
