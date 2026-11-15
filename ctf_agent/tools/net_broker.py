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
from pathlib import Path
from typing import Any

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
        max_total_bytes: int = 33_554_432,
        max_connection_bytes: int = 4_194_304,
        connect_timeout: float = 10.0,
    ):
        self.socket_path = Path(socket_path)
        self.records_dir = Path(records_dir)
        self.scope = scope
        self.scope_checker = scope_checker
        self.max_connections = max(1, int(max_connections))
        self.max_total_bytes = max(1024, int(max_total_bytes))
        self.max_connection_bytes = max(1024, int(max_connection_bytes))
        self.connect_timeout = float(connect_timeout)
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._conn_seq = 0
        self.connections_opened = 0
        self.connections_denied = 0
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

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connections_opened": self.connections_opened,
                "connections_denied": self.connections_denied,
                "bytes_total": self.bytes_total,
                "max_connections": self.max_connections,
                "max_total_bytes": self.max_total_bytes,
                "max_connection_bytes": self.max_connection_bytes,
                "truncated_records": sum(
                    1 for item in self.records.values() if item.get("truncated")
                ),
            }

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
            if len(parts) != 3 or parts[0] != "CONNECT":
                self._deny(control, "bad_request")
                return
            host = parts[1]
            try:
                port = int(parts[2])
            except ValueError:
                self._deny(control, "bad_port")
                return
            conn_id, record, target = self._open_target(host, port)
            if conn_id is None:
                self._deny(control, str(record))
                return
            try:
                control.sendall(b"OK\n")
                self._exchange(control, target, record)
            except OSError:
                pass
        except (OSError, ValueError):
            try:
                control.close()
            except OSError:
                pass

    def _deny(self, control: socket.socket, reason: str) -> None:
        with self._lock:
            self.connections_denied += 1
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
            if self.connections_opened >= self.max_connections:
                return None, "connection_cap_reached", None
            if self.bytes_total >= self.max_total_bytes:
                return None, "byte_cap_reached", None
        allowed, reason, addresses = self.scope_checker.check_tcp(
            host, port, self.scope
        )
        if not allowed:
            return None, f"scope_rejected: {reason}", None
        target = None
        connected_ip = None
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
        if target is None:
            return None, "target_unreachable", None
        conn_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._conn_seq += 1
            self.connections_opened += 1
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
        """Relay control<->target while archiving both directions to disk."""
        control.settimeout(None)
        target.settimeout(None)
        up_file = open(record["up_path"], "wb")
        down_file = open(record["down_path"], "wb")
        stopped = threading.Event()

        def pump(src: socket.socket, dst: socket.socket, sink_file, counter: str) -> None:
            try:
                while not stopped.is_set():
                    chunk = src.recv(65536)
                    if not chunk:
                        break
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
                        stopped.set()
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
                        stopped.set()
                        for sock in (src, dst):
                            try:
                                sock.close()
                            except OSError:
                                pass
                        break
            except OSError:
                pass
            finally:
                stopped.set()
                try:
                    shutdown_target = dst is target
                except Exception:
                    shutdown_target = False
                # Wake the peer pump by closing our read side lazily; the
                # main thread joins with a timeout and finalizes.

        thread_up = threading.Thread(
            target=pump, args=(control, target, up_file, "up_bytes"), daemon=True
        )
        thread_down = threading.Thread(
            target=pump, args=(target, control, down_file, "down_bytes"), daemon=True
        )
        thread_up.start()
        thread_down.start()
        thread_up.join()
        thread_down.join(timeout=5.0)
        stopped.set()
        for closer in (control, target):
            try:
                closer.close()
            except OSError:
                pass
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
