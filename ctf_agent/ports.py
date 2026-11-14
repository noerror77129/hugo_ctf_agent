"""Generic TCP service-port vocabulary shared by policy and tools.

The list is the standard "common services" set any network scanner ships
(FTP through MongoDB); it is deliberately not tuned to any target.  The
policy precheck imports this so a scan request can be validated port by
port before any socket is opened.
"""
from __future__ import annotations

from typing import Any

# Classic well-known + common service ports (nmap-services style), capped
# at MAX_SCAN_PORTS so one preset call stays inside the per-call bound.
COMMON_TCP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
    465, 515, 587, 623, 636, 993, 995, 1080, 1099, 1433, 1521, 2049,
    2181, 2375, 2376, 3000, 3128, 3306, 3389, 4444, 4848, 5000, 5432,
    5601, 5672, 5900, 5984, 6379, 6443, 7001, 7002, 8000, 8008, 8080,
    8081, 8443, 8888, 9000, 9001, 9090, 9200, 9300, 10000, 11211,
    15672, 27017, 50000,
)

_PRESETS = {
    "common": COMMON_TCP_PORTS,
}

MAX_SCAN_PORTS = 64


def preset_ports(name: str) -> tuple[int, ...]:
    return _PRESETS.get(str(name).strip().lower(), ())


def scan_ports(arguments: dict[str, Any]) -> list[int]:
    """Merge explicit ``ports`` and ``ports_preset`` into a bounded, sorted set.

    Returns at most :data:`MAX_SCAN_PORTS` ports; an empty result means the
    request named no ports at all.
    """
    merged: set[int] = set()
    for value in arguments.get("ports") or []:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            merged.add(port)
    preset = arguments.get("ports_preset")
    if preset:
        merged.update(preset_ports(str(preset)))
    return sorted(merged)[:MAX_SCAN_PORTS]
