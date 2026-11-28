"""Deterministic multi-hop foothold stage derivation.

Stages are derived from facts/assets, never from model prose.  They let the
planner advance instead of re-injecting entry-container discovery forever.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Iterable
from urllib.parse import urlsplit

from .contracts import AssetKind, AssetRecord, Fact, FactKind, FactStatus, Run

_INTERNAL_PORTS = {22, 80, 443, 3306, 5432, 6379, 8080, 8000, 8443, 5000, 3000}


def _entry_host(run: Run) -> str:
    try:
        return str(urlsplit(run.target or "").hostname or "").lower()
    except ValueError:
        return ""


def _is_internal_service(asset: AssetRecord, entry_host: str) -> bool:
    if asset.kind != AssetKind.SERVICE:
        return False
    try:
        address = ipaddress.ip_address(asset.address)
    except ValueError:
        return False
    if not address.is_private or address.is_loopback:
        return False
    if asset.address.lower() == entry_host:
        return False
    return asset.port == 22 or int(asset.port or 0) in _INTERNAL_PORTS


def derive_foothold_state(
    run: Run,
    assets: Iterable[AssetRecord],
    facts: Iterable[Fact],
    *,
    exec_confirmed: bool,
) -> dict[str, Any]:
    """Return stage, internal targets and a next-step hint."""
    entry_host = _entry_host(run)
    asset_list = list(assets)
    fact_list = list(facts)
    internal_services = [
        asset for asset in asset_list if _is_internal_service(asset, entry_host)
    ]
    verified_credentials = [
        fact for fact in fact_list
        if fact.kind == FactKind.CREDENTIAL
        and fact.status == FactStatus.VERIFIED
    ]
    credential_hosts = {
        str((fact.data or {}).get("host") or "").lower()
        for fact in verified_credentials
        if isinstance(fact.data, dict)
    }
    next_targets = []
    for asset in internal_services:
        status = (
            "credential_verified"
            if asset.address.lower() in credential_hosts
            else "untested"
        )
        next_targets.append({
            "asset_id": asset.asset_id,
            "host": asset.address,
            "port": asset.port,
            "service": asset.service,
            "status": status,
            "reachable_via": asset.reachable_via,
        })
    next_targets.sort(key=lambda item: (item["status"] != "untested", item["host"], item["port"]))
    if not exec_confirmed:
        stage = "entry_explore"
        hint = "obtain a confirmed RCE/SSH foothold before internal discovery"
    elif not internal_services:
        stage = "discover_internal"
        hint = "use net.discover (scan_private=true) to find non-entry internal services"
    elif not verified_credentials:
        stage = "advance_internal_service"
        hint = (
            "internal services are known; establish a reachable relay "
            "(pivot.forward) and validate credentials instead of re-running "
            "entry-container discovery"
        )
    else:
        stage = "escalate_or_pivot_next"
        hint = (
            "a credential is verified; run privesc.check / ssh.session on the "
            "next hop, or discover the next container"
        )
    return {
        "stage": stage,
        "entry_host": entry_host,
        "exec_confirmed": bool(exec_confirmed),
        "internal_service_count": len(internal_services),
        "verified_credential_count": len(verified_credentials),
        "credential_hosts": sorted(credential_hosts),
        "next_targets": next_targets[:10],
        "hint": hint,
    }
