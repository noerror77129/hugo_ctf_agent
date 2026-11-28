"""Deterministic asset ledger.

The planner must be able to answer "which hosts/services have we found, and
which have we not tested yet?" without trusting a model summary.  This module
derives that state from structured tool metadata and complete target
artifacts.  It never invents an address from prose.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Iterable
from urllib.parse import urlsplit

from .contracts import (
    AssetKind,
    AssetRecord,
    AssetStatus,
    Fact,
    FactKind,
    FactStatus,
    ObservationSource,
    Run,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from .ids import new_id
from .timeutil import utc_now


_OPEN_HOST_PORT = re.compile(
    r"(?i)\b(?:open|opened)\s+([0-9a-zA-Z][0-9a-zA-Z._-]{1,253}):([0-9]{1,5})\b"
)
_HOST_PORT_OPEN = re.compile(
    r"(?i)\b([0-9a-zA-Z][0-9a-zA-Z._-]{1,253}):([0-9]{1,5})\s+(?:open|opened)\b"
)
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})\b"
)


def _status_for(source: ObservationSource, raw_complete: bool) -> AssetStatus:
    if source == ObservationSource.TARGET_DIRECT and raw_complete:
        return AssetStatus.VERIFIED
    if source in {
        ObservationSource.TARGET_DIRECT,
        ObservationSource.TARGET_SCRIPT,
        ObservationSource.ARTIFACT,
    }:
        return AssetStatus.OBSERVED
    return AssetStatus.UNTESTED


def _host(url: str) -> tuple[str, int]:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "", 0
    host = str(parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, int(port)


def _make_asset(
    run: Run,
    *,
    kind: AssetKind,
    address: str,
    port: int = 0,
    service: str = "",
    identity: str = "",
    status: AssetStatus,
    source: ObservationSource,
    evidence_refs: Iterable[str] = (),
    action_id: str | None = None,
    data: dict[str, Any] | None = None,
) -> AssetRecord:
    now = utc_now()
    return AssetRecord(
        asset_id=new_id("asset"),
        run_id=run.run_id,
        instance_id=run.instance_id,
        kind=kind,
        address=address[:255],
        port=int(port or 0),
        service=service[:120],
        identity=identity[:255],
        status=status,
        observation_source=source,
        evidence_refs=list(dict.fromkeys(evidence_refs))[:20],
        action_id=action_id,
        data=data or {},
        first_seen_at=now,
        last_seen_at=now,
    )


def _open_port(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in {"open", "opened", "true", "up", "1"}


def _banner_service(banner: Any) -> str:
    text = str(banner or "").strip()
    if not text:
        return ""
    first = text.splitlines()[0][:120]
    return first


def _parse_structured(text: str) -> list[tuple[str, int, str]]:
    """Parse JSON scan shapes into (host, port, service) tuples."""
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return []
    found: list[tuple[str, int, str]] = []
    if isinstance(value, dict):
        host = str(value.get("host") or value.get("address") or "").strip()
        results = value.get("results")
        if host and isinstance(results, dict):
            for port, info in results.items():
                if not isinstance(info, dict):
                    continue
                if not _open_port(info.get("status") or info.get("state")):
                    continue
                try:
                    port_int = int(port)
                except (TypeError, ValueError):
                    continue
                found.append((host, port_int, _banner_service(info.get("banner"))))
        elif host and isinstance(results, list):
            for info in results:
                if not isinstance(info, dict):
                    continue
                if not _open_port(info.get("status") or info.get("state")):
                    continue
                try:
                    port_int = int(info.get("port"))
                except (TypeError, ValueError):
                    continue
                found.append((host, port_int, _banner_service(info.get("banner"))))
        elif isinstance(value.get("assets"), list):
            for info in value["assets"]:
                if not isinstance(info, dict):
                    continue
                found.extend(
                    _parse_structured(json.dumps(info, ensure_ascii=False))
                )
    elif isinstance(value, list):
        for info in value:
            if not isinstance(info, dict):
                continue
            host = str(info.get("host") or info.get("address") or "").strip()
            try:
                port_int = int(info.get("port"))
            except (TypeError, ValueError):
                continue
            if host and _open_port(info.get("status") or info.get("state")):
                found.append((host, port_int, _banner_service(info.get("banner"))))
    return found


_NON_HOST_TOKENS = frozenset({
    "ndots", "timeout", "attempts", "options", "rotate", "edns0",
    "http", "https", "ftp", "mailto", "tel", "data", "blob", "javascript",
    "line", "col", "column", "port", "pid", "uid", "gid",
    "width", "height", "top", "left", "right", "bottom", "margin", "padding",
    "font", "color", "border", "flex", "grid", "opacity", "scale", "z-index",
    "charset", "version", "status", "code", "error", "info", "warn", "debug",
    "tcp", "udp", "inet", "inet6", "link", "ether", "brd", "scope", "mtu",
    "lo", "eth0", "eth1", "utf", "iso", "gmt", "utc",
})
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_host(host: str) -> bool:
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host or len(host) < 2 or len(host) > 253 or host.isdigit():
        return False
    parts = host.split(".")
    if all(part.isdigit() for part in parts):
        if len(parts) != 4:
            return False
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        if addr.is_unspecified or addr.is_multicast or str(addr) == "255.255.255.255":
            return False
        return True
    if len(parts) == 1:
        if host in _NON_HOST_TOKENS:
            return False
        if not any(char.isalpha() for char in host):
            return False
        return bool(_HOST_LABEL_RE.match(host))
    return all(bool(_HOST_LABEL_RE.match(part)) for part in parts) and any(
        any(char.isalpha() for char in part) for part in parts
    )


def _parse_text(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in _OPEN_HOST_PORT.finditer(text):
        if _valid_host(match.group(1)):
            found.append((match.group(1).lower(), int(match.group(2)), ""))
    for match in _HOST_PORT_OPEN.finditer(text):
        if _valid_host(match.group(1)):
            found.append((match.group(1).lower(), int(match.group(2)), ""))
    return found


def _artifact_text(
    board: Any, run: Run, result: ToolResult, *, max_bytes: int = 262_144
) -> list[str]:
    texts: list[str] = []
    for ref in result.artifact_refs or []:
        if not ref.raw_complete or ref.truncated:
            continue
        try:
            raw = board.read_artifact(
                ref.artifact_id,
                run_id=run.run_id,
                limit_bytes=min(int(ref.size_bytes or max_bytes), max_bytes),
                allowed_external_ids=set(run.carryover_refs),
            )
        except Exception:
            continue
        texts.append(raw.decode("utf-8", "replace"))
    return texts


def ingest_action(
    board: Any,
    run: Run,
    call: ToolCall,
    result: ToolResult,
    *,
    observation_source: ObservationSource,
    raw_complete: bool,
) -> list[AssetRecord]:
    """Derive assets from one successful observation.

    Only structured metadata and complete artifacts are used.  Prose previews
    are deliberately ignored so a model cannot create a host by mentioning it.
    """
    if result.status != ToolResultStatus.OK:
        return []
    status = _status_for(observation_source, raw_complete)
    evidence = [ref.artifact_id for ref in result.artifact_refs]
    metadata = result.metadata if isinstance(result.metadata, dict) else {}
    found: list[tuple[str, int, str]] = []

    if call.tool_id == "tcp.port_scan":
        host = str(metadata.get("host") or call.arguments.get("host") or "").strip()
        for item in metadata.get("results") or []:
            if not isinstance(item, dict) or not _open_port(item.get("state")):
                continue
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if host:
                found.append((host, port, _banner_service(item.get("banner"))))
    elif call.tool_id in {"tcp.exchange", "redis.command"}:
        host = str(metadata.get("host") or call.arguments.get("host") or "").strip()
        try:
            port = int(metadata.get("port") or call.arguments.get("port"))
        except (TypeError, ValueError):
            port = 0
        if host and port:
            found.append((host, port, str(call.tool_id)))
    elif call.tool_id in {"http.request", "http.download"}:
        url = str(
            metadata.get("final_url")
            or metadata.get("url")
            or call.arguments.get("url")
            or ""
        )
        host, port = _host(url)
        if host:
            found.append((host, port, "http"))
    elif call.tool_id in {"target.exec", "workbench.run", "ssh.exec"}:
        for text in _artifact_text(board, run, result):
            found.extend(_parse_structured(text))
            found.extend(_parse_text(text))

    # A target URL always yields a host/service asset on first contact.
    target_host, target_port = _host(run.target or "")
    if target_host:
        found.append((target_host, target_port, "http"))

    assets: list[AssetRecord] = []
    for host, port, service in found:
        host = host.strip().lower().strip("[]")
        if not host or not _valid_host(host) or port <= 0 or port > 65535:
            continue
        assets.append(
            _make_asset(
                run,
                kind=AssetKind.SERVICE,
                address=host,
                port=port,
                service=service,
                status=status,
                source=observation_source,
                evidence_refs=evidence,
                action_id=call.action_id,
                data={"source_tool": call.tool_id},
            )
        )
        assets.append(
            _make_asset(
                run,
                kind=AssetKind.HOST,
                address=host,
                status=status,
                source=observation_source,
                evidence_refs=evidence,
                action_id=call.action_id,
                data={"source_tool": call.tool_id},
            )
        )
    return _store(board, assets)


def ingest_facts(board: Any, run: Run, facts: Iterable[Fact]) -> list[AssetRecord]:
    """Derive host/service/credential/session assets from typed facts."""
    assets: list[AssetRecord] = []
    for fact in facts:
        data = fact.data if isinstance(fact.data, dict) else {}
        source = fact.observation_source
        status = (
            AssetStatus.VERIFIED
            if fact.status == FactStatus.VERIFIED
            else AssetStatus.OBSERVED
        )
        if fact.kind in {FactKind.HOST, FactKind.SERVICE, FactKind.PRIMITIVE}:
            host = str(
                data.get("host")
                or data.get("address")
                or data.get("internal")
                or ""
            ).strip()
            if not host:
                url = str(data.get("url") or data.get("target") or "")
                host, _port = _host(url)
            port = 0
            try:
                port = int(data.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if host and _valid_host(host) and 0 <= port <= 65535:
                kind = (
                    AssetKind.FOOTHOLD
                    if fact.kind == FactKind.PRIMITIVE
                    else AssetKind.SERVICE if port else AssetKind.HOST
                )
                assets.append(
                    _make_asset(
                        run,
                        kind=kind,
                        address=host.lower(),
                        port=port,
                        service=str(data.get("service") or data.get("primitive_type") or ""),
                        status=status,
                        source=source,
                        evidence_refs=fact.evidence_refs,
                        action_id=fact.source_action_id,
                        data={"fact_id": fact.fact_id, "fact_kind": fact.kind.value},
                    )
                )
        elif fact.kind in {FactKind.CREDENTIAL, FactKind.SESSION}:
            host = str(data.get("host") or "").strip()
            if not host:
                host, _port = _host(str(data.get("origin") or data.get("url") or ""))
            elif "://" in host:
                host, _port = _host(host)
            identity = str(
                data.get("username")
                or data.get("user")
                or data.get("account")
                or ""
            ).strip()
            if host and _valid_host(host):
                assets.append(
                    _make_asset(
                        run,
                        kind=(
                            AssetKind.CREDENTIAL
                            if fact.kind == FactKind.CREDENTIAL
                            else AssetKind.SESSION
                        ),
                        address=host.lower(),
                        identity=identity,
                        status=status,
                        source=source,
                        evidence_refs=fact.evidence_refs,
                        action_id=fact.source_action_id,
                        data={"fact_id": fact.fact_id},
                    )
                )
    return _store(board, assets)


def _store(board: Any, assets: list[AssetRecord]) -> list[AssetRecord]:
    stored: list[AssetRecord] = []
    for asset in assets:
        try:
            row, _created = board.upsert_asset(asset)
            stored.append(row)
        except Exception:
            continue
    return stored
