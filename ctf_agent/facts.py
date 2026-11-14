"""Deterministic typed-fact ingestion from tool observations.

Facts are the unit of engagement progress.  This module only converts raw
tool results into typed facts; it never trusts model prose.  Model-declared
facts are handled by the runner and stay unverified until checked.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .contracts import (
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
from .jsonutil import canonical_json, sha256_hex

_CREDENTIAL_NAMES = {
    "username",
    "user",
    "userid",
    "login",
    "email",
    "account",
    "password",
    "pass",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "api_key",
    "apikey",
    "secret",
    "key",
    "session",
    "phpsessid",
    "jsessionid",
}


def _hash(kind: FactKind, data: dict[str, Any]) -> str:
    return sha256_hex(
        canonical_json({"kind": kind.value, "data": data})
    )


def _fact(
    run: Run,
    *,
    kind: FactKind,
    title: str,
    description: str,
    data: dict[str, Any],
    source: ObservationSource,
    evidence_refs: list[str],
    action_id: str | None,
    status: FactStatus = FactStatus.VERIFIED,
    verified_by: str | None = "tool",
    verification_basis: str | None = None,
    hash_data: dict[str, Any] | None = None,
) -> Fact:
    return Fact(
        fact_id=new_id("fact"),
        run_id=run.run_id,
        kind=kind,
        title=title[:120],
        description=description[:1000],
        data=data,
        status=status,
        observation_source=source,
        evidence_refs=evidence_refs,
        source_action_id=action_id,
        verified_by=verified_by,
        verification_basis=verification_basis,
        fact_hash=_hash(kind, hash_data if hash_data is not None else data),
    )


def _credential_names(arguments: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for key in ("params", "json", "data", "multipart"):
        value = arguments.get(key)
        if isinstance(value, dict):
            for name in value:
                if str(name).strip().lower() in _CREDENTIAL_NAMES:
                    names.append(str(name))
        elif isinstance(value, str) and "=" in value:
            try:
                from urllib.parse import parse_qsl

                for name, _ in parse_qsl(value, keep_blank_values=True):
                    if str(name).strip().lower() in _CREDENTIAL_NAMES:
                        names.append(str(name))
            except ValueError:
                continue
    return sorted(set(names))


def _origin(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if parsed.scheme and parsed.hostname:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _path(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    return parsed.path or "/"


def ingest_observation(
    run: Run,
    call: ToolCall,
    result: ToolResult,
    *,
    observation_source: ObservationSource,
    raw_complete: bool,
) -> list[Fact]:
    """Convert one successful tool observation into zero or more facts."""
    if result.status != ToolResultStatus.OK:
        return []
    metadata = result.metadata if isinstance(result.metadata, dict) else {}
    evidence = [ref.artifact_id for ref in result.artifact_refs]
    action_id = call.action_id
    source = observation_source

    if call.tool_id == "http.request":
        status = metadata.get("status_code")
        url = str(
            metadata.get("final_url")
            or metadata.get("url")
            or call.arguments.get("url")
            or ""
        )
        method = str(
            metadata.get("method") or call.arguments.get("method") or "GET"
        ).upper()
        if not url or status is None:
            return []
        body = metadata.get("body_sha256")
        endpoint_data = {
            "method": method,
            "url": url,
            "path": _path(url),
            "origin": _origin(url),
            "status": status,
            "content_type": metadata.get("content_type"),
            "body_sha256": body,
            "bytes_read": metadata.get("bytes_read"),
        }
        facts = [
            _fact(
                run,
                kind=FactKind.ENDPOINT,
                title=f"{method} {_path(url)} -> {status}",
                description=f"{method} {url} returned {status}",
                data=endpoint_data,
                source=source,
                evidence_refs=evidence,
                action_id=action_id,
                status=(
                    FactStatus.VERIFIED
                    if raw_complete and source == ObservationSource.TARGET_DIRECT
                    else FactStatus.UNVERIFIED
                ),
                verified_by="tool" if raw_complete else None,
                verification_basis="raw target response" if raw_complete else None,
                # Parameter values belong in the request log, not in the fact
                # identity: ?action=a/b/c returning the same body is one fact.
                hash_data={
                    "method": method,
                    "origin": _origin(url),
                    "path": _path(url),
                    "status": status,
                    "body_sha256": body,
                },
            )
        ]
        cookies = metadata.get("cookies")
        if isinstance(cookies, dict) and cookies:
            cookie_data = {
                "origin": _origin(url),
                "cookie_names": sorted(str(name) for name in cookies),
                "status": status,
                "url": url,
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.SESSION,
                    title=f"session cookie at {_origin(url)}",
                    description="Set-Cookie observed; authentication not yet proven",
                    data=cookie_data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.UNVERIFIED,
                    verified_by=None,
                    hash_data={
                        "origin": cookie_data["origin"],
                        "cookie_names": cookie_data["cookie_names"],
                    },
                )
            )
        names = _credential_names(call.arguments)
        if names and isinstance(status, int) and 200 <= status < 300:
            credential_data = {
                "origin": _origin(url),
                "url": url,
                "method": method,
                "field_names": names,
                "status": status,
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.CREDENTIAL,
                    title=f"credential candidate at {_path(url)}",
                    description="credential fields submitted with a 2xx response",
                    data=credential_data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.UNVERIFIED,
                    verified_by=None,
                    hash_data={
                        "origin": credential_data["origin"],
                        "method": method,
                        "field_names": names,
                    },
                )
            )
        if (
            method in {"POST", "PUT", "PATCH"}
            and isinstance(status, int)
            and 200 <= status < 300
            and any(
                isinstance(call.arguments.get(key), (dict, str))
                for key in ("json", "data", "multipart")
            )
        ):
            contract_data = {
                "origin": _origin(url),
                "url": url,
                "method": method,
                "status": status,
                "content_type": metadata.get("content_type"),
                "field_names": _field_names(call.arguments),
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.CONTRACT,
                    title=f"accepted contract {method} {_path(url)}",
                    description="request shape accepted with a 2xx response",
                    data=contract_data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.UNVERIFIED,
                    verified_by=None,
                    hash_data={
                        "origin": contract_data["origin"],
                        "path": _path(url),
                        "method": method,
                        "field_names": contract_data["field_names"],
                    },
                )
            )
        return facts

    if call.tool_id == "http.probe_paths":
        facts = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            status = item.get("status")
            if not url or status is None:
                continue
            data = {
                "method": str(item.get("method") or "GET").upper(),
                "url": url,
                "path": _path(url),
                "origin": _origin(url),
                "status": status,
                "length": item.get("length"),
                "content_type": item.get("content_type"),
                "location": item.get("location"),
                "source": "probe",
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"probe {_path(url)} -> {status}",
                    description=f"probe of {url} returned {status}",
                    data=data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                )
            )
        return facts

    if call.tool_id == "surface.extract":
        facts = []
        for endpoint in metadata.get("endpoints") or []:
            url = str(endpoint or "")
            if not url:
                continue
            data = {
                "method": "GET",
                "url": url,
                "path": _path(url),
                "origin": _origin(url),
                "source": "surface",
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"endpoint {_path(url)}",
                    description=f"endpoint extracted from a structured surface: {url}",
                    data=data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                )
            )
        for host in metadata.get("hosts") or []:
            value = str(host or "").strip().lower()
            if not value:
                continue
            data = {"host": value, "source": "surface"}
            facts.append(
                _fact(
                    run,
                    kind=FactKind.HOST,
                    title=f"host {value}",
                    description=f"hostname extracted from a structured surface: {value}",
                    data=data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                )
            )
        for service in metadata.get("services") or []:
            if not isinstance(service, dict):
                continue
            host = str(service.get("host") or "").strip().lower()
            port = service.get("port")
            if not host or port is None:
                continue
            data = {"host": host, "port": port, "source": "surface"}
            facts.append(
                _fact(
                    run,
                    kind=FactKind.SERVICE,
                    title=f"service {host}:{port}",
                    description=f"service endpoint extracted from a structured surface: {host}:{port}",
                    data=data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                )
            )
        return facts

    if call.tool_id == "js.extract_endpoints":
        facts = []
        for endpoint in metadata.get("endpoints") or []:
            url = str(endpoint or "")
            if not url:
                continue
            data = {
                "method": str(metadata.get("method") or "GET").upper(),
                "url": url,
                "path": _path(url),
                "origin": _origin(url),
                "source": "js",
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"endpoint {_path(url)}",
                    description=f"endpoint extracted from JavaScript: {url}",
                    data=data,
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                )
            )
        return facts

    if call.tool_id == "http.download":
        digest = metadata.get("sha256")
        if not digest:
            return []
        data = {
            "sha256": digest,
            "size_bytes": metadata.get("size_bytes") or metadata.get("bytes_read"),
            "url": metadata.get("url") or call.arguments.get("url"),
            "sandbox_path": metadata.get("sandbox_path"),
        }
        return [
            _fact(
                run,
                kind=FactKind.LOOT,
                title="downloaded artifact",
                description="downloaded file stored as an artifact",
                data=data,
                source=source,
                evidence_refs=evidence,
                action_id=action_id,
            )
        ]

    if call.tool_id in {"tcp.exchange", "redis.command"}:
        host = call.arguments.get("host")
        port = call.arguments.get("port")
        if not host or port is None:
            return []
        data = {
            "host": str(host),
            "port": port,
            "bytes_read": metadata.get("bytes_read"),
            "preview_sha256": metadata.get("preview_sha256"),
        }
        return [
            _fact(
                run,
                kind=FactKind.SERVICE,
                title=f"service {host}:{port}",
                description="raw TCP service responded to a bounded exchange",
                data=data,
                source=source,
                evidence_refs=evidence,
                action_id=action_id,
            )
        ]

    if call.tool_id == "tcp.port_scan":
        host = str(call.arguments.get("host") or "").strip()
        facts: list[Fact] = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict) or item.get("state") != "open":
                continue
            port = item.get("port")
            if port is None:
                continue
            facts.append(
                _fact(
                    run,
                    kind=FactKind.SERVICE,
                    title=f"service {host}:{port} open",
                    description=(
                        "TCP connect scan found the port open; protocol unknown, "
                        "probe with tcp.exchange before drawing conclusions"
                    ),
                    data={
                        "host": host,
                        "port": port,
                        "state": "open",
                        "discovered_by": "tcp.port_scan",
                    },
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis="direct TCP connect succeeded" if raw_complete else None,
                )
            )
        return facts

    return []


def _field_names(arguments: dict[str, Any]) -> list[str]:
    names: set[str] = set()
    for key in ("params", "json", "multipart"):
        value = arguments.get(key)
        if isinstance(value, dict):
            names.update(str(name) for name in value)
    data = arguments.get("data")
    if isinstance(data, str) and "=" in data:
        from urllib.parse import parse_qsl

        try:
            names.update(name for name, _ in parse_qsl(data, keep_blank_values=True))
        except ValueError:
            pass
    return sorted(names)


def model_fact(
    run: Run,
    draft: dict[str, Any],
    *,
    intent_id: str | None,
    action_id: str | None,
    evidence_refs: list[str],
) -> Fact | None:
    """Build an unverified fact from a model-declared draft.

    Evidence refs are validated by the caller; a model summary alone never
    becomes a verified fact.
    """
    try:
        kind = FactKind(str(draft.get("kind") or ""))
    except ValueError:
        return None
    data = draft.get("data")
    if not isinstance(data, dict):
        data = {}
    title = str(draft.get("title") or kind.value).strip() or kind.value
    description = str(draft.get("description") or "").strip()
    return _fact(
        run,
        kind=kind,
        title=title,
        description=description,
        data=data,
        source=ObservationSource.MODEL_TEXT,
        evidence_refs=evidence_refs,
        action_id=action_id,
        status=FactStatus.UNVERIFIED,
        verified_by=None,
        verification_basis=None,
    ).model_copy(update={"source_intent_id": intent_id})


def flag_fact(run: Run, *, value_sha256: str, evidence: list[str],
              action_id: str | None, accepted: bool) -> Fact:
    data = {"value_sha256": value_sha256, "accepted": accepted}
    return _fact(
        run,
        kind=FactKind.FLAG,
        title="flag captured" if accepted else "flag candidate",
        description="platform-accepted flag" if accepted else "flag-shaped value observed",
        data=data,
        source=ObservationSource.TARGET_DIRECT,
        evidence_refs=evidence,
        action_id=action_id,
        status=FactStatus.VERIFIED if accepted else FactStatus.UNVERIFIED,
        verified_by="platform" if accepted else None,
        verification_basis="official platform receipt" if accepted else None,
    )
