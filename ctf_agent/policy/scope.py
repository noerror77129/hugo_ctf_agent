"""Authorization-scope checks for URLs, resolved addresses and commands."""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..contracts import Scope


DENIED_COMMAND_BASENAMES = {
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
}

DEFAULT_PORTS = {"http": 80, "https": 443}
_PIVOT_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_target_private_pivot(address) -> bool:
    """RFC1918 address that a target may expose as its internal network."""
    return any(address in network for network in _PIVOT_PRIVATE_NETWORKS)


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str = ""


def _ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


class ScopeChecker:
    def __init__(self, reserved_hosts: set[str] | None = None):
        self.reserved_hosts: set[str] = set()
        self.reserved_ip_ports: set[tuple[str, int]] = set()
        self.reserved_ips_any_port: set[str] = set()
        for entry in reserved_hosts or set():
            self._register_reserved(entry)

    def _register_reserved(self, entry: str) -> None:
        value = str(entry).strip().lower().rstrip(".")
        if not value:
            return
        self.reserved_hosts.add(value)
        host = value
        port: int | None = None
        if value.startswith("["):
            # [ipv6]:port or [ipv6]
            end = value.find("]")
            if end > 0:
                host = value[1:end]
                rest = value[end + 1 :]
                if rest.startswith(":") and rest[1:].isdigit():
                    port = int(rest[1:])
        elif value.count(":") == 1:
            candidate_host, candidate_port = value.rsplit(":", 1)
            if candidate_port.isdigit():
                host = candidate_host
                port = int(candidate_port)
        address = _ip(host)
        if address is not None:
            if port is None:
                self.reserved_ips_any_port.add(str(address))
            else:
                self.reserved_ip_ports.add((str(address), port))
            return
        try:
            infos = socket.getaddrinfo(
                host, port or 443, type=socket.SOCK_STREAM
            )
        except OSError:
            return
        for info in infos:
            resolved = _ip(info[4][0])
            if resolved is None:
                continue
            if port is None:
                self.reserved_ips_any_port.add(str(resolved))
            else:
                self.reserved_ip_ports.add((str(resolved), port))

    def is_reserved_host(self, host: str, port: int) -> bool:
        normalized = str(host).strip().lower().rstrip(".")
        if not normalized:
            return False
        if normalized in self.reserved_hosts or f"{normalized}:{port}" in self.reserved_hosts:
            return True
        address = _ip(normalized)
        if address is not None:
            return self._reserved_address(address, port)
        try:
            infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
        except OSError:
            return False
        for info in infos:
            resolved = _ip(info[4][0])
            if resolved is not None and self._reserved_address(resolved, port):
                return True
        return False

    def _reserved_address(self, address, port: int) -> bool:
        text = str(address)
        return text in self.reserved_ips_any_port or (text, port) in self.reserved_ip_ports

    def check_url(self, url: str, scope: Scope) -> tuple[bool, str]:
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            return False, f"invalid URL: {exc}"
        scheme = (parsed.scheme or "").lower()
        if scheme not in scope.allowed_schemes:
            return False, f"scheme not authorized: {scheme}"
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False, "URL has no host"
        try:
            port = parsed.port or DEFAULT_PORTS[scheme]
        except ValueError:
            return False, "invalid port"
        if scope.allowed_ports and port not in scope.allowed_ports:
            return False, f"port not authorized: {port}"
        if self.is_reserved_host(host, port):
            return False, "platform API host is reserved and cannot be used as a target"
        if host in scope.deny_hosts:
            return False, f"host explicitly denied: {host}"
        address = _ip(host)
        if address is not None:
            return self._check_ip(address, host, port, scope)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"DNS resolution failed for {host}: {exc}"
        addresses = []
        for info in infos:
            candidate = _ip(info[4][0])
            if candidate is not None and candidate not in addresses:
                addresses.append(candidate)
        if not addresses:
            return False, f"DNS resolution returned no addresses for {host}"
        # A hostname explicitly authorized by name may resolve to any address,
        # but the deny list always wins (metadata/link-local).
        explicitly_allowed = host in scope.allowed_hosts
        for candidate in addresses:
            if self._reserved_address(candidate, port):
                return False, "resolved address is the reserved platform endpoint"
            denied = self._denied(candidate, scope)
            if denied:
                return False, f"resolved address {candidate} is denied: {denied}"
            if not explicitly_allowed and not self._in_cidrs(candidate, scope.allowed_cidrs):
                return False, f"resolved address {candidate} is outside allowed CIDRs"
        return True, ""

    def check_pivot_url(self, url: str, scope: Scope) -> tuple[bool, str]:
        """Authorize an internal URL reached through an authorized tunnel.

        Pivot targets are a separate authorization from direct targets.  A
        hostname must be explicitly listed in ``allowed_pivot_hosts`` because
        the local resolver may not know internal names; an IP must fall inside
        an explicitly configured ``allowed_pivot_cidrs`` entry.  Deny lists and
        the reserved platform endpoint always win.
        """
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            return False, f"invalid pivot URL: {exc}"
        scheme = (parsed.scheme or "").lower()
        if scheme not in scope.allowed_schemes:
            return False, f"scheme not authorized: {scheme}"
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False, "pivot URL has no host"
        try:
            port = parsed.port or DEFAULT_PORTS[scheme]
        except ValueError:
            return False, "invalid pivot port"
        if scope.allowed_ports and port not in scope.allowed_ports:
            return False, f"port not authorized: {port}"
        if self.is_reserved_host(host, port):
            return False, "platform API host is reserved and cannot be a pivot target"
        if host in scope.deny_hosts:
            return False, f"host explicitly denied: {host}"
        address = _ip(host)
        if address is not None:
            denied = self._denied(address, scope)
            if denied:
                return False, f"pivot address is denied: {denied}"
            if self._in_cidrs(address, scope.allowed_pivot_cidrs):
                return True, ""
            if scope.allow_private_pivots and _is_target_private_pivot(address):
                return True, ""
            return False, "pivot address is outside allowed_pivot_cidrs"
        if host in scope.allowed_pivot_hosts:
            return True, ""
        return False, "pivot host is not explicitly allowed"

    def check_pivot_tcp(self, host: str, port: int, scope: Scope) -> tuple[bool, str]:
        """Authorize a raw TCP pivot endpoint.

        A pivot host must be explicitly in ``allowed_pivot_hosts`` or resolve
        inside ``allowed_pivot_cidrs``.  Directly allowed CIDRs are also
        accepted when raw TCP is authorized, which covers a target-side
        forwarder exposed on an already-authorized host.  Deny lists and the
        reserved platform endpoint always win.
        """
        normalized = str(host).strip().lower().rstrip(".")
        if not normalized or any(char in normalized for char in "\x00\r\n /"):
            return False, "invalid pivot TCP host"
        if normalized.startswith("[") and normalized.endswith("]"):
            normalized = normalized[1:-1]
        try:
            port = int(port)
        except (TypeError, ValueError):
            return False, "invalid pivot TCP port"
        if not 1 <= port <= 65535:
            return False, f"port out of range: {port}"
        if scope.allowed_ports and port not in scope.allowed_ports:
            return False, f"port not authorized: {port}"
        if self.is_reserved_host(normalized, port):
            return False, "platform API host is reserved and cannot be a pivot target"
        if normalized in scope.deny_hosts:
            return False, f"host explicitly denied: {normalized}"
        address = _ip(normalized)
        if address is not None:
            denied = self._denied(address, scope)
            if denied:
                return False, f"pivot address is denied: {denied}"
            if self._in_cidrs(address, scope.allowed_pivot_cidrs):
                return True, ""
            if scope.allow_private_pivots and _is_target_private_pivot(address):
                return True, ""
            if scope.allow_raw_tcp and self._in_cidrs(address, scope.allowed_cidrs):
                return True, ""
            return False, "pivot address is outside allowed_pivot_cidrs"
        if normalized in scope.allowed_pivot_hosts:
            return True, ""
        if scope.allow_raw_tcp and normalized in scope.allowed_hosts:
            return True, ""
        return False, "pivot host is not explicitly allowed"

    def check_tcp(self, host: str, port: int, scope: Scope) -> tuple[bool, str, list[tuple[int, tuple]]]:
        """Authorize a raw TCP endpoint and return the checked sockaddrs.

        Resolution happens exactly once.  Callers must connect to one of the
        returned ``(family, sockaddr)`` tuples instead of re-resolving the
        hostname, which closes the DNS-rebinding TOCTOU gap for this path.
        """
        if not scope.allow_raw_tcp:
            return False, "raw TCP is not authorized by the scope", []
        normalized = str(host).strip().lower().rstrip(".")
        if not normalized or any(char in normalized for char in "\x00\r\n /"):
            return False, "invalid TCP host", []
        if normalized.startswith("[") and normalized.endswith("]"):
            normalized = normalized[1:-1]
        try:
            port = int(port)
        except (TypeError, ValueError):
            return False, "invalid TCP port", []
        if not 1 <= port <= 65535:
            return False, f"port out of range: {port}", []
        if scope.allowed_ports and port not in scope.allowed_ports:
            return False, f"port not authorized: {port}", []
        if normalized in scope.deny_hosts:
            return False, f"host explicitly denied: {normalized}", []

        address = _ip(normalized)
        if address is not None:
            allowed, reason = self._check_ip(address, normalized, port, scope)
            if not allowed:
                return False, reason, []
            family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
            return True, "", [(family, (str(address), port))]

        try:
            infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"DNS resolution failed for {normalized}: {exc}", []
        explicitly_allowed = normalized in scope.allowed_hosts
        resolved: list[tuple[int, tuple]] = []
        seen: set[tuple[int, tuple]] = set()
        for family, _socktype, _proto, _canonname, sockaddr in infos:
            if family not in {socket.AF_INET, socket.AF_INET6}:
                continue
            candidate = _ip(sockaddr[0])
            if candidate is None:
                return False, f"invalid resolved address: {sockaddr[0]}", []
            if self._reserved_address(candidate, port):
                return False, "resolved address is the reserved platform endpoint", []
            denied = self._denied(candidate, scope)
            if denied:
                return False, f"resolved address {candidate} is denied: {denied}", []
            if not explicitly_allowed and not self._in_cidrs(candidate, scope.allowed_cidrs):
                return False, f"resolved address {candidate} is outside allowed CIDRs", []
            key = (family, tuple(sockaddr))
            if key not in seen:
                seen.add(key)
                resolved.append((family, tuple(sockaddr)))
        if not resolved:
            return False, f"DNS resolution returned no addresses for {normalized}", []
        resolved.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
        return True, "", resolved

    def check_resolved(self, host: str, ips: list[str], port: int, scheme: str,
                       scope: Scope) -> tuple[bool, str]:
        normalized = host.lower().rstrip(".")
        if scheme not in scope.allowed_schemes:
            return False, f"scheme not authorized: {scheme}"
        if scope.allowed_ports and port not in scope.allowed_ports:
            return False, f"port not authorized: {port}"
        if normalized in scope.deny_hosts:
            return False, "host explicitly denied"
        explicitly_allowed = normalized in scope.allowed_hosts
        for text in ips:
            address = _ip(text)
            if address is None:
                return False, f"invalid resolved address: {text}"
            if self._reserved_address(address, port):
                return False, "resolved address is the reserved platform endpoint"
            denied = self._denied(address, scope)
            if denied:
                return False, denied
            if not explicitly_allowed and not self._in_cidrs(address, scope.allowed_cidrs):
                return False, "resolved address outside allowed CIDRs"
        return True, ""

    def check_command(self, argv: list[str]) -> tuple[bool, str]:
        if not argv:
            return False, "empty argv"
        basename = os.path.basename(argv[0])
        if basename in DENIED_COMMAND_BASENAMES:
            return False, f"network command is not allowed: {basename}"
        if any("\x00" in item for item in argv):
            return False, "NUL bytes are not allowed in argv"
        return True, ""

    def _check_ip(self, address, host: str, port: int, scope: Scope) -> tuple[bool, str]:
        if self._reserved_address(address, port):
            return False, "address is the reserved platform endpoint"
        denied = self._denied(address, scope)
        if denied:
            return False, denied
        if host in scope.allowed_hosts:
            return True, ""
        if self._in_cidrs(address, scope.allowed_cidrs):
            return True, ""
        return False, f"address is outside the authorized scope: {address}"

    def _denied(self, address, scope: Scope) -> str:
        for cidr in scope.deny_cidrs:
            network = ipaddress.ip_network(cidr, strict=False)
            if address.version == network.version and address in network:
                return f"address denied by {cidr}"
        return ""

    def _in_cidrs(self, address, cidrs: list[str]) -> bool:
        for cidr in cidrs:
            network = ipaddress.ip_network(cidr, strict=False)
            if address.version == network.version and address in network:
                return True
        return False
