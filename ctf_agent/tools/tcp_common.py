"""Checked TCP connection helpers shared by the raw TCP tools.

The scope checker resolves the host exactly once and returns the authorized
sockaddrs; these helpers connect only to those addresses so a second DNS
lookup cannot rebind the target between authorization and connection.
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any


class TcpScopeError(Exception):
    """The endpoint is not authorized by the run scope."""


class TcpConnectError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        timeout: bool = False,
        outcome_unknown: bool = False,
    ):
        super().__init__(message)
        self.code = code
        self.timeout = timeout
        self.outcome_unknown = outcome_unknown


@dataclass
class TcpConnection:
    sock: socket.socket
    host: str
    port: int
    connected_ip: str | None
    resolved_ips: list[str]


def connect_checked(
    ctx: Any,
    *,
    host: str,
    port: int,
    tls: bool = False,
    verify_tls: bool = True,
    server_name: str | None = None,
    timeout: float = 10.0,
) -> TcpConnection:
    if tls and not verify_tls and not ctx.scope.allow_insecure_tls:
        raise TcpScopeError("verify_tls=false is not authorized by the scope")
    allowed, reason, addresses = ctx.scope_checker.check_tcp(host, port, ctx.scope)
    if not allowed:
        raise TcpScopeError(reason)
    if not addresses:
        raise TcpConnectError("dns_error", f"no resolved address for {host}")

    deadline = time.monotonic() + max(0.1, float(timeout))
    resolved_ips = [str(item[1][0]) for item in addresses]
    last_error: TcpConnectError | None = None
    for family, sockaddr in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last_error = TcpConnectError(
                "connect_timeout",
                "TCP connect deadline exceeded",
                timeout=True,
                outcome_unknown=True,
            )
            break
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(max(0.1, remaining))
        try:
            sock.connect(sockaddr)
        except socket.timeout as exc:
            sock.close()
            last_error = TcpConnectError(
                "connect_timeout",
                str(exc) or "TCP connect timed out",
                timeout=True,
                outcome_unknown=True,
            )
            continue
        except OSError as exc:
            sock.close()
            last_error = TcpConnectError("connection_failed", str(exc))
            continue

        if tls:
            try:
                context = ssl.create_default_context()
                if not verify_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(
                    sock, server_hostname=server_name or host
                )
            except (ssl.SSLError, OSError) as exc:
                try:
                    sock.close()
                except OSError:
                    pass
                raise TcpConnectError("tls_error", str(exc)) from exc

        return TcpConnection(
            sock=sock,
            host=host,
            port=port,
            connected_ip=str(sockaddr[0]),
            resolved_ips=resolved_ips,
        )

    if last_error is not None:
        raise last_error
    raise TcpConnectError("connection_failed", "no address could be connected")
