"""Target-side host/network discovery.

Runs a fixed read-only inventory through an already-confirmed execution
primitive (interfaces, routes, hosts, resolv.conf, ARP), then optionally a
bounded ``/dev/tcp`` reachability check over the discovered private hosts.
Results are structured for the asset ledger; no target-specific address is
embedded in the tool.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from typing import Any

from ..contracts import (
    ObservationSource,
    RetryPolicy,
    RiskLevel,
    ScopeCheck,
    SideEffectClass,
    ToolResult,
    ToolSpec,
)
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .target_command import run_primitive


DISCOVERY_SCRIPT = (
    "echo SEPID; id 2>&1; "
    "echo SEPHOST; hostname 2>&1; "
    "echo SEPADDR; (ip -o addr 2>/dev/null || ifconfig 2>/dev/null); "
    "echo SEPROUTE; (ip route 2>/dev/null || cat /proc/net/route 2>/dev/null); "
    "echo SEPHOSTS; cat /etc/hosts 2>/dev/null; "
    "echo SEPRESOLV; cat /etc/resolv.conf 2>/dev/null; "
    "echo SEPARP; cat /proc/net/arp 2>/dev/null; "
    "echo SEPEND"
)

_SECTIONS = {
    "SEPID": "id",
    "SEPHOST": "hostname",
    "SEPADDR": "addr",
    "SEPROUTE": "route",
    "SEPHOSTS": "hosts",
    "SEPRESOLV": "resolv",
    "SEPARP": "arp",
    "=== ID ===": "id",
    "=== HOSTNAME ===": "hostname",
    "=== ADDR ===": "addr",
    "=== ROUTE ===": "route",
    "=== HOSTS ===": "hosts",
    "=== RESOLV ===": "resolv",
    "=== ARP ===": "arp",
}
_PRIVATE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})\b"
)
_DEFAULT_PORTS = [22, 80, 443, 8080, 3306, 6379, 9000]
_MAX_SCAN_HOSTS = 32
_MAX_SCAN_PORTS = 16


def _private_ips(text: str) -> list[str]:
    result: list[str] = []
    for value in _PRIVATE.findall(text or ""):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_private and not address.is_loopback:
            if str(address) not in result:
                result.append(str(address))
    return result


def parse_arp_hosts(text: str) -> list[str]:
    hosts: list[str] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        ip = parts[0]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not address.is_private or address.is_loopback:
            continue
        flags = parts[2].lower() if len(parts) > 2 else ""
        mac = parts[3].lower() if len(parts) > 3 else ""
        if flags == "0x0" or mac in {"00:00:00:00:00:00", "000000000000"}:
            continue
        if str(address) not in hosts:
            hosts.append(str(address))
    return hosts


def _split_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {name: [] for name in _SECTIONS.values()}
    current = None
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped in _SECTIONS:
            current = _SECTIONS[stripped]
            continue
        if stripped in {"SEPEND", "=== END ==="}:
            current = None
            continue
        if current:
            sections[current].append(line.rstrip())
    return sections


def extract_interface_subnets(text: str) -> dict[str, Any]:
    """Extract interface IPv4 addresses and route/interface CIDRs."""
    sections = _split_sections(text)
    if not any(sections.values()):
        sections["addr"] = (text or "").splitlines()
        sections["route"] = (text or "").splitlines()
    interface_ips: list[str] = []
    networks: list[str] = []
    for line in sections["addr"]:
        for match in re.finditer(
            r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\b", line
        ):
            ip = match.group(1)
            prefix = int(match.group(2))
            try:
                iface = ipaddress.ip_interface(f"{ip}/{prefix}")
            except ValueError:
                continue
            if iface.ip.is_private and not iface.ip.is_loopback:
                if str(iface.ip) not in interface_ips:
                    interface_ips.append(str(iface.ip))
                value = str(iface.network)
                if value not in networks:
                    networks.append(value)
    for line in list(sections["route"]) + list(sections["addr"]):
        for item in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", line):
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            if network.version == 4 and network.is_private:
                value = str(network)
                if value not in networks:
                    networks.append(value)
    return {"interface_ips": interface_ips, "networks": networks}


def candidate_subnet_hosts(
    interface_ips: list[str],
    networks: list[str],
    *,
    max_hosts: int = 32,
    max_wide_hosts: int = 64,
) -> list[str]:
    """Bounded sibling-container candidates around the target interfaces."""
    exclude = set(interface_ips)
    candidates: list[str] = []
    seen: set[str] = set()

    def add(address: ipaddress.IPv4Address) -> None:
        value = str(address)
        if value in exclude or value in seen:
            return
        seen.add(value)
        candidates.append(value)

    for raw in networks:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if network.version != 4 or not network.is_private:
            continue
        if network.prefixlen >= 24:
            for address in network.hosts():
                add(address)
                if len(candidates) >= max_hosts:
                    return candidates
            continue
        # Wide network: only walk the /24 that contains one of our interfaces.
        bases: list[ipaddress.IPv4Network] = []
        for value in interface_ips:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if address in network:
                bases.append(
                    ipaddress.ip_network(f"{address}/24", strict=False)
                )
        for base in bases:
            for address in base.hosts():
                add(address)
                if len(candidates) >= max_wide_hosts:
                    return candidates
    return candidates[:max_hosts]


def parse_network_discovery(text: str) -> list[dict[str, Any]]:
    sections = _split_sections(text)
    # Raw target output may not use our marker names.  Parse the entire text
    # for private addresses and /etc/hosts-style lines as a fallback.
    if not any(sections.values()):
        sections["addr"] = (text or "").splitlines()
        sections["hosts"] = (text or "").splitlines()
    cidrs: list[ipaddress._BaseNetwork] = []
    for line in list(sections["route"]) + list(sections["addr"]):
        for item in re.findall(r"\b([0-9.]+/[0-9]{1,2})\b", line):
            try:
                cidrs.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
    def _network_or_broadcast(value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(
            address == network.network_address or address == network.broadcast_address
            for network in cidrs
        )

    hosts: dict[str, dict[str, Any]] = {}
    for section in ("addr", "route", "resolv"):
        for ip in _private_ips("\n".join(sections[section])):
            entry = hosts.setdefault(ip, {"ip": ip, "names": [], "sources": []})
            if section not in entry["sources"]:
                entry["sources"].append(section)
    for ip in parse_arp_hosts("\n".join(sections["arp"])):
        entry = hosts.setdefault(ip, {"ip": ip, "names": [], "sources": []})
        if "arp" not in entry["sources"]:
            entry["sources"].append("arp")
    for line in sections["hosts"]:
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        parts = value.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not address.is_private or address.is_loopback:
            continue
        if _network_or_broadcast(str(address)):
            continue
        entry = hosts.setdefault(str(address), {
            "ip": str(address), "names": [], "sources": [],
        })
        for name in parts[1:]:
            if name and name not in entry["names"]:
                entry["names"].append(name[:253])
        if "hosts" not in entry["sources"]:
            entry["sources"].append("hosts")
    return [
        item for ip, item in sorted(hosts.items())
        if not _network_or_broadcast(ip)
    ]


def parse_open_services(text: str) -> list[dict[str, Any]]:
    services: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for line in (text or "").splitlines():
        match = re.search(r"(?i)\bOPEN\s+([0-9.]+):([0-9]{1,5})\b", line)
        if not match:
            match = re.search(r"(?i)\b([0-9.]+):([0-9]{1,5})\s+(?:open|opened)\b", line)
        if not match:
            continue
        host, port = match.group(1), int(match.group(2))
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            continue
        if not address.is_private or address.is_loopback:
            continue
        key = (str(address), port)
        if key in seen:
            continue
        seen.add(key)
        services.append({"host": key[0], "port": key[1]})
    return services


def scan_script_targets(
    targets: list[tuple[str, list[int]]],
) -> str:
    php = (
        "php -r 'if(@fsockopen($argv[1],(int)$argv[2],$e,$s,0.6)) "
        "echo \"OPEN \".$argv[1].\":\".$argv[2].\"\\n\";' "
        "\"$h\" \"$p\""
    )
    bash = (
        "timeout 1 bash -c \"echo >/dev/tcp/$h/$p\" 2>/dev/null "
        "&& echo \"OPEN $h:$p\""
    )
    nc = "nc -z -w1 \"$h\" \"$p\" 2>/dev/null && echo \"OPEN $h:$p\""
    lines = [
        "probe() { h=\"$1\"; p=\"$2\"; "
        f"if command -v php >/dev/null 2>&1; then {php}; "
        f"elif command -v bash >/dev/null 2>&1; then {bash}; "
        f"elif command -v nc >/dev/null 2>&1; then {nc}; fi; }}"
    ]
    for host, ports in targets:
        if not ports:
            continue
        port_text = " ".join(str(port) for port in ports)
        lines.append(
            f"h={shlex.quote(host)}; for p in {port_text}; do probe \"$h\" \"$p\" & done; wait"
        )
    lines.append("echo SCANEND")
    return "; ".join(lines)


def scan_script(hosts: list[str], ports: list[int]) -> str:
    return scan_script_targets([(host, list(ports)) for host in hosts])


class NetDiscoverTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="net.discover",
                planning={
                    "purpose": "network-discovery",
                    "consumes": ["primitive", "host", "service"],
                    "produces": "host",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "通过已确认的目标侧执行原语读取接口/路由/hosts/DNS/ARP，"
                    "可选对发现的私有主机做有界 /dev/tcp 可达性探测；结果写入"
                    "host/service 事实，不包含题目特判地址。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "execution primitive URL template containing {cmd}",
                        },
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "encoding": {"type": "string", "enum": ["url", "base64"]},
                        "body_template": {"type": "string", "maxLength": 8192},
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
                        "scan_private": {"type": "boolean"},
                        "ports": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "maxItems": _MAX_SCAN_PORTS,
                        },
                        "verify_tls": {"type": "boolean"},
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                    },
                    "required": ["url"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "discovered_hosts": {"type": "array"},
                        "open_services": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "pivot"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_privesc_net.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_net_discover"):
            return self._error(
                action_id,
                code="disabled",
                message="net.discover is disabled; set enable_net_discover=true",
                started_at=utc_now(),
            )
        if not (ctx.scope.allow_private_pivots or ctx.scope.allowed_pivot_cidrs):
            return self._error(
                action_id,
                code="scope_rejected",
                message="private pivot discovery is not authorized by scope",
                started_at=utc_now(),
            )
        result, body = run_primitive(
            ctx, self.spec(), args, DISCOVERY_SCRIPT,
            metadata={"discovery": "inventory"},
            frame_output=True,
        )
        if result.status.value != "ok":
            return result
        hosts = parse_network_discovery(body)
        subnets = extract_interface_subnets(body)
        services: list[dict[str, Any]] = []
        scanned_hosts: list[str] = []
        candidate_count = 0
        if args.get("scan_private"):
            target_host = ""
            from urllib.parse import urlsplit

            try:
                target_host = str(
                    urlsplit(str(args.get("url") or "")).hostname or ""
                ).lower()
            except ValueError:
                target_host = ""
            ports = [
                int(port) for port in (args.get("ports") or _DEFAULT_PORTS)
            ][:_MAX_SCAN_PORTS]
            candidates = candidate_subnet_hosts(
                list(subnets.get("interface_ips") or []),
                list(subnets.get("networks") or []),
            )
            candidate_count = len(candidates)
            known = {item["ip"] for item in hosts if item.get("ip")}
            scan_pool = [
                item["ip"] for item in hosts
                if item["ip"] != target_host
            ]
            scan_pool.extend(
                ip for ip in candidates
                if ip != target_host and ip not in known
            )
            scan_pool = list(dict.fromkeys(scan_pool))[:_MAX_SCAN_HOSTS]
            targets: list[tuple[str, list[int]]] = []
            for host in scan_pool:
                allowed_ports: list[int] = []
                for port in ports:
                    allowed, _reason = ctx.scope_checker.check_pivot_tcp(
                        host, port, ctx.scope
                    )
                    if not allowed:
                        allowed, _reason, _addresses = ctx.scope_checker.check_tcp(
                            host, port, ctx.scope
                        )
                    if allowed:
                        allowed_ports.append(port)
                if allowed_ports:
                    targets.append((host, allowed_ports))
                    scanned_hosts.append(host)
            scan_errors: list[dict[str, Any]] = []
            scan_artifacts: list[str] = []
            scan_refs: list[Any] = []
            batch_size = 8
            for offset in range(0, len(targets), batch_size):
                batch = targets[offset:offset + batch_size]
                scan_result, scan_body = run_primitive(
                    ctx, self.spec(), args, scan_script_targets(batch),
                    metadata={"discovery": "scan", "batch": offset // batch_size},
                    frame_output=True,
                )
                if scan_result.status.value != "ok":
                    scan_errors.append({
                        "batch": offset // batch_size,
                        "error_code": scan_result.error_code,
                        "error": (scan_result.error_message or "")[:500],
                    })
                    continue
                scan_artifacts.extend(
                    ref.artifact_id for ref in scan_result.artifact_refs
                )
                scan_refs.extend(scan_result.artifact_refs)
                services.extend(parse_open_services(scan_body))
                known = {item["ip"] for item in hosts if item.get("ip")}
                for service in services:
                    if service["host"] not in known:
                        hosts.append({
                            "ip": service["host"],
                            "names": [],
                            "sources": ["scan"],
                        })
                        known.add(service["host"])
            if scan_errors:
                result = result.model_copy(update={
                    "metadata": {
                        **result.metadata,
                        "scan_status": "failed" if not services else "partial",
                        "scan_error": scan_errors[0]["error"],
                        "scan_error_code": scan_errors[0]["error_code"],
                        "scan_errors": scan_errors,
                    }
                })
            if scan_artifacts:
                result = result.model_copy(update={
                    "metadata": {
                        **result.metadata,
                        "scan_artifact_id": scan_artifacts[-1],
                        "scan_artifact_ids": scan_artifacts,
                    },
                    "artifact_refs": [*result.artifact_refs, *scan_refs],
                })
        scan_status = (result.metadata or {}).get("scan_status")
        preview = (
            f"net.discover hosts={len(hosts)} "
            f"open_services={len(services)}"
            + (
                f" scan_status={scan_status}"
                + (
                    f" scan_failed={(result.metadata or {}).get('scan_error_code')}"
                    if scan_status in {"failed", "partial"} else ""
                )
                if scan_status else ""
            )
        )
        return result.model_copy(
            update={
                "preview": preview,
                "metadata": {
                    **result.metadata,
                    "discovered_hosts": hosts,
                    "open_services": services,
                    "interface_subnets": subnets,
                    "candidate_count": candidate_count,
                    "scanned_hosts": scanned_hosts,
                },
            }
        )
