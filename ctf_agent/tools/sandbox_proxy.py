"""In-sandbox loopback HTTP/CONNECT + SOCKS5h shim forwarding over NetBroker UNIX socket.

Pure Python standard library only so it runs cleanly inside a minimal chroot
created by ``unshare --net``.  Inside an isolated network namespace:
1. Brings up ``lo`` (127.0.0.1/8) via ``SIOCSIFFLAGS`` (no external ``ip`` tool required).
2. Starts an HTTP + CONNECT proxy and a SOCKS5h proxy on ``127.0.0.1:0``.
3. Forwards plain HTTP proxy requests via ``OPEN_URL <url>`` (authorized by
   ``ScopeChecker.check_url``, even when ``allow_raw_tcp=False``) and CONNECT /
   SOCKS5 tunnels via ``CONNECT <host> <port>`` (authorized by ``check_tcp``).
4. Exports ``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY`` and executes the child
   command.  All scope checks, DNS resolution, byte metering and raw-byte
   archiving remain exclusively on the host ``NetBroker`` process.
"""
from __future__ import annotations

import fcntl
import os
import socket
import struct
import subprocess
import sys
import threading
from urllib.parse import urlsplit


_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_IFF_UP = 0x1
_IFF_RUNNING = 0x40


def ensure_loopback_up() -> bool:
    """Best-effort bring up ``lo`` inside a fresh ``unshare --net`` namespace."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            ifreq = struct.pack("16sH14x", b"lo", 0)
            res = fcntl.ioctl(sock.fileno(), _SIOCGIFFLAGS, ifreq)
            flags = struct.unpack("16sH14x", res)[1]
            if not (flags & _IFF_UP):
                new_req = struct.pack("16sH14x", b"lo", flags | _IFF_UP | _IFF_RUNNING)
                fcntl.ioctl(sock.fileno(), _SIOCSIFFLAGS, new_req)
            return True
        finally:
            sock.close()
    except OSError:
        return False


def _open_broker(socket_path: str, command: str, timeout: float = 15.0) -> tuple[socket.socket | None, str]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        sock.sendall((command + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(256)
            if not chunk:
                sock.close()
                return None, "broker_closed"
            buf += chunk
            if len(buf) > 4096:
                sock.close()
                return None, "broker_bad_reply"
        line = buf.decode("utf-8", errors="replace").strip()
        if line.startswith("OK"):
            sock.settimeout(None)
            return sock, ""
        sock.close()
        return None, line
    except OSError as exc:
        try:
            sock.close()
        except OSError:
            pass
        return None, str(exc)


def _relay_bidirectional(a: socket.socket, b: socket.socket) -> None:
    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
    t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf += chunk
    return buf


class LoopbackBrokerProxy:
    """Loopback HTTP/CONNECT + SOCKS5h proxy backed by a host NetBroker socket."""

    def __init__(self, broker_socket: str):
        self.broker_socket = broker_socket
        self._stop = threading.Event()
        self._http_srv: socket.socket | None = None
        self._socks_srv: socket.socket | None = None
        self.http_port: int = 0
        self.socks_port: int = 0

    def start(self) -> None:
        http_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        http_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        http_srv.bind(("127.0.0.1", 0))
        http_srv.listen(32)
        http_srv.settimeout(0.25)
        self._http_srv = http_srv
        self.http_port = http_srv.getsockname()[1]

        socks_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socks_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        socks_srv.bind(("127.0.0.1", 0))
        socks_srv.listen(32)
        socks_srv.settimeout(0.25)
        self._socks_srv = socks_srv
        self.socks_port = socks_srv.getsockname()[1]

        threading.Thread(
            target=self._accept_loop, args=(http_srv, self._handle_http), daemon=True
        ).start()
        threading.Thread(
            target=self._accept_loop, args=(socks_srv, self._handle_socks5), daemon=True
        ).start()

    def stop(self) -> None:
        self._stop.set()
        for srv in (self._http_srv, self._socks_srv):
            if srv is not None:
                try:
                    srv.close()
                except OSError:
                    pass

    def env_vars(self) -> dict[str, str]:
        http_url = f"http://127.0.0.1:{self.http_port}"
        socks_url = f"socks5h://127.0.0.1:{self.socks_port}"
        return {
            "HTTP_PROXY": http_url,
            "HTTPS_PROXY": http_url,
            "http_proxy": http_url,
            "https_proxy": http_url,
            "ALL_PROXY": socks_url,
            "all_proxy": socks_url,
            "NO_PROXY": "localhost,127.0.0.1",
            "no_proxy": "localhost,127.0.0.1",
        }

    def _accept_loop(self, srv: socket.socket, handler) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    def _handle_http(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(15.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = client.recv(8192)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 131072:
                    client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                    return
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ", 2)
            if len(parts) < 3:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            method, target, version = parts[0], parts[1], parts[2]

            if method.upper() == "CONNECT":
                if ":" in target:
                    host, port_s = target.rsplit(":", 1)
                    host = host.strip("[]")
                    port = int(port_s)
                else:
                    host, port = target, 443
                upstream, err = _open_broker(self.broker_socket, f"CONNECT {host} {port}")
                if upstream is None:
                    msg = err.encode("utf-8", errors="replace")
                    client.sendall(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                        + msg
                    )
                    return
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                client.settimeout(None)
                if rest:
                    upstream.sendall(rest)
                _relay_bidirectional(client, upstream)
                return

            parsed = urlsplit(target)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            upstream, err = _open_broker(self.broker_socket, f"OPEN_URL {target}")
            if upstream is None:
                msg = err.encode("utf-8", errors="replace")
                client.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                    + msg
                )
                return
            origin_path = parsed.path or "/"
            if parsed.query:
                origin_path += "?" + parsed.query
            out_headers = [f"{method} {origin_path} {version}"]
            has_host = False
            for hline in lines[1:]:
                if not hline or ":" not in hline:
                    continue
                hname = hline.split(":", 1)[0].strip().lower()
                if hname in {"proxy-connection", "proxy-authorization", "connection"}:
                    continue
                if hname == "host":
                    has_host = True
                out_headers.append(hline)
            if not has_host:
                out_headers.append(f"Host: {parsed.netloc}")
            out_headers.append("Connection: close")
            forwarded = ("\r\n".join(out_headers) + "\r\n\r\n").encode("latin-1") + rest
            client.settimeout(None)
            upstream.sendall(forwarded)
            _relay_bidirectional(client, upstream)
        except (OSError, ValueError):
            pass
        finally:
            for sock in (upstream, client):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def _handle_socks5(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(15.0)
            hdr = _recv_exact(client, 2)
            if hdr[0] != 5:
                return
            _recv_exact(client, hdr[1])
            client.sendall(b"\x05\x00")

            req = _recv_exact(client, 4)
            ver, cmd, _rsv, atyp = req[0], req[1], req[2], req[3]
            if ver != 5 or cmd != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
            elif atyp == 3:
                dlen = _recv_exact(client, 1)[0]
                host = _recv_exact(client, dlen).decode("utf-8", errors="replace")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", _recv_exact(client, 2))[0]

            upstream, _err = _open_broker(self.broker_socket, f"CONNECT {host} {port}")
            if upstream is None:
                client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            client.settimeout(None)
            _relay_bidirectional(client, upstream)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            for sock in (upstream, client):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" in args:
        sep = args.index("--")
        child_argv = args[sep + 1 :]
    else:
        child_argv = args
    if not child_argv:
        sys.stderr.write("sandbox_proxy: missing command\n")
        return 2
    env = dict(os.environ)
    proxy: LoopbackBrokerProxy | None = None
    sock_path = env.get("CTFNET_SOCKET", "/ctfnet/net.sock")
    if os.path.exists(sock_path):
        ensure_loopback_up()
        try:
            proxy = LoopbackBrokerProxy(sock_path)
            proxy.start()
            env.update(proxy.env_vars())
        except OSError as exc:
            sys.stderr.write(f"sandbox_proxy: failed to start loopback shim: {exc}\n")
            return 125
    try:
        proc = subprocess.run(child_argv, env=env)
        return int(proc.returncode)
    finally:
        if proxy is not None:
            proxy.stop()


if __name__ == "__main__":
    raise SystemExit(main())
