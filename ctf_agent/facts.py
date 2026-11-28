"""Deterministic typed-fact ingestion from tool observations.

Facts are the unit of engagement progress.  This module only converts raw
tool results into typed facts; it never trusts model prose.  Model-declared
facts are handled by the runner and stay unverified until checked.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from .contracts import (
    Fact,
    FactKind,
    FactStatus,
    ObservationSource,
    Run,
    TaskDecision,
    TaskOutcome,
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

    if call.tool_id == "credential.test":
        facts: list[Fact] = []
        for item in metadata.get("verified_credentials") or []:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or metadata.get("host") or "").strip()
            if not host:
                continue
            protocol = str(item.get("protocol") or metadata.get("protocol") or "")
            port = int(item.get("port") or metadata.get("port") or 0)
            username = str(item.get("username") or "").strip()
            facts.append(
                _fact(
                    run,
                    kind=FactKind.CREDENTIAL,
                    title=f"verified {protocol} credential for {username}@{host}",
                    description=(
                        "credential.test authenticated against the target and "
                        "completed its verification step"
                    ),
                    data={
                        "host": host,
                        "port": port,
                        "protocol": protocol,
                        "username": username,
                        "secret_artifact_id": item.get("secret_artifact_id"),
                        "verification": str(item.get("verification") or "")[:300],
                        "cookies": item.get("cookies") or {},
                    },
                    source=ObservationSource.TARGET_DIRECT,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.VERIFIED,
                    verified_by="credential.test",
                    verification_basis="target authentication succeeded",
                    hash_data={
                        "host": host,
                        "port": port,
                        "protocol": protocol,
                        "username": username,
                    },
                )
            )
        return facts

    if call.tool_id == "privesc.check":
        findings = metadata.get("privesc_findings") or []
        if not isinstance(findings, list):
            findings = []
        return [
            _fact(
                run,
                kind=FactKind.LOOT,
                title="privilege-escalation checklist",
                description=(
                    "target-side enumeration completed; findings are candidates "
                    "for the planner, not a guaranteed exploit"
                ),
                data={
                    "findings": findings[:100],
                    "finding_count": len(findings),
                    "check": "privesc",
                },
                source=ObservationSource.TARGET_DIRECT,
                evidence_refs=evidence,
                action_id=action_id,
                status=(
                    FactStatus.VERIFIED
                    if raw_complete and observation_source == ObservationSource.TARGET_DIRECT
                    else FactStatus.UNVERIFIED
                ),
                verified_by="privesc.check" if raw_complete else None,
                verification_basis="target-side checklist artifact",
                hash_data={
                    "kind": "privesc",
                    "findings": [
                        [item.get("kind"), item.get("detail")]
                        for item in findings[:100] if isinstance(item, dict)
                    ],
                },
            )
        ]

    if call.tool_id == "net.discover":
        facts: list[Fact] = []
        for item in metadata.get("discovered_hosts") or []:
            if not isinstance(item, dict):
                continue
            host = str(item.get("ip") or "").strip()
            if not host:
                continue
            facts.append(
                _fact(
                    run,
                    kind=FactKind.HOST,
                    title=f"host {host}",
                    description="discovered from target-side interfaces/routes/hosts/ARP",
                    data={
                        "host": host,
                        "names": list(item.get("names") or [])[:10],
                        "sources": list(item.get("sources") or [])[:10],
                    },
                    source=ObservationSource.TARGET_SCRIPT,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.UNVERIFIED,
                    verified_by=None,
                    verification_basis="target-side discovery output",
                    hash_data={"kind": "host", "host": host},
                )
            )
        for item in metadata.get("open_services") or []:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "").strip()
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if not host or port <= 0:
                continue
            facts.append(
                _fact(
                    run,
                    kind=FactKind.SERVICE,
                    title=f"service {host}:{port}",
                    description="target-side /dev/tcp reachability probe succeeded",
                    data={
                        "host": host,
                        "port": port,
                        "service": "tcp",
                        "reachability": "open",
                    },
                    source=ObservationSource.TARGET_SCRIPT,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.UNVERIFIED,
                    verified_by=None,
                    verification_basis="target-side reachability probe",
                    hash_data={"kind": "service", "host": host, "port": port},
                )
            )
        return facts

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
                    "param_keys": sorted(_field_names(call.arguments)),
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

    if call.tool_id == "http.lfi_probe":
        facts: list[Fact] = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or call.arguments.get("url") or "")
            status = item.get("status")
            if not url or status is None:
                continue
            endpoint_data = {
                "method": str(call.arguments.get("method") or "GET").upper(),
                "url": url,
                "path": _path(url),
                "origin": _origin(url),
                "status": status,
                "length": item.get("length"),
                "content_type": item.get("content_type"),
                "body_sha256": item.get("body_sha256"),
                "classification": item.get("classification"),
                "payload": item.get("payload"),
                "encoding": item.get("encoding"),
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"lfi probe {_path(url)} -> {status}",
                    description=(
                        f"LFI probe {item.get('encoding')} on {_path(url)} "
                        f"classified as {item.get('classification')}"
                    ),
                    data=endpoint_data,
                    source=source,
                    evidence_refs=[str(item.get("artifact_id"))]
                    if item.get("artifact_id")
                    else evidence,
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis="raw target response" if raw_complete else None,
                    hash_data={
                        "method": endpoint_data["method"],
                        "origin": endpoint_data["origin"],
                        "path": endpoint_data["path"],
                        "status": status,
                        "classification": item.get("classification"),
                        "param_keys": sorted(_field_names(call.arguments)),
                    },
                )
            )
        primitive = metadata.get("primitive")
        if isinstance(primitive, dict) and primitive:
            primitive_artifact = str(primitive.get("artifact_id") or "")
            facts.append(
                _fact(
                    run,
                    kind=FactKind.PRIMITIVE,
                    title=f"LFI primitive {str(primitive.get('target') or '')[:80]}",
                    description=(
                        "caller-supplied file marker observed in a complete raw "
                        "target response through a parameterized include"
                    ),
                    data=primitive,
                    source=source,
                    evidence_refs=[primitive_artifact] if primitive_artifact else evidence,
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis=(
                        "marker observed in raw target response" if raw_complete else None
                    ),
                    hash_data={
                        "primitive_type": primitive.get("primitive_type"),
                        "url": primitive.get("url"),
                        "param_name": primitive.get("param_name"),
                        "payload": primitive.get("payload"),
                        "target": primitive.get("target"),
                    },
                )
            )
        return facts

    if call.tool_id == "web.log_poison":
        facts: list[Fact] = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("include_url") or "")
            status = item.get("include_status")
            if not url or status is None:
                continue
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"log poison include {_path(url)} -> {status}",
                    description=(
                        f"log-poison attempt on {item.get('log_path')} "
                        f"classified as {item.get('classification')}"
                    ),
                    data={
                        "method": str(call.arguments.get("lfi_method") or "GET").upper(),
                        "url": url,
                        "path": _path(url),
                        "origin": _origin(url),
                        "status": status,
                        "log_path": item.get("log_path"),
                        "poison_via": item.get("poison_via"),
                        "classification": item.get("classification"),
                        "body_sha256": item.get("include_body_sha256"),
                    },
                    source=source,
                    evidence_refs=[
                        str(item.get("include_artifact_id") or ""),
                        str(item.get("poison_artifact_id") or ""),
                    ],
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis="raw target response" if raw_complete else None,
                )
            )
        primitive = metadata.get("primitive")
        if isinstance(primitive, dict) and primitive:
            refs = [
                str(primitive.get("artifact_id") or ""),
                str(primitive.get("poison_artifact_id") or ""),
            ]
            facts.append(
                _fact(
                    run,
                    kind=FactKind.PRIMITIVE,
                    title="log-poison RCE primitive",
                    description=(
                        "caller-supplied command marker observed after including a "
                        "poisoned target log through a confirmed LFI"
                    ),
                    data=primitive,
                    source=source,
                    evidence_refs=[ref for ref in refs if ref] or evidence,
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis=(
                        "command marker observed in raw target response"
                        if raw_complete
                        else None
                    ),
                    hash_data={
                        "primitive_type": primitive.get("primitive_type"),
                        "transport": primitive.get("transport"),
                        "log_path": primitive.get("log_path"),
                    },
                )
            )
        return facts

    if call.tool_id == "http.discover":
        facts: list[Fact] = []
        for item in metadata.get("results") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            status = item.get("status")
            if not url or status is None:
                continue
            if item.get("classification") not in {"real_candidate", "redirect"}:
                continue
            data = {
                "method": "GET",
                "url": url,
                "path": _path(url),
                "origin": _origin(url),
                "status": status,
                "length": item.get("length"),
                "content_type": item.get("content_type"),
                "body_sha256": item.get("body_sha256"),
                "classification": item.get("classification"),
                "source": "discover",
            }
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"discover {_path(url)} -> {status}",
                    description=(
                        f"content discovery found {item.get('classification')} "
                        f"at {_path(url)}"
                    ),
                    data=data,
                    source=source,
                    evidence_refs=[str(item.get("artifact_id"))]
                    if item.get("artifact_id")
                    else evidence,
                    action_id=action_id,
                    status=(
                        FactStatus.VERIFIED
                        if raw_complete and source == ObservationSource.TARGET_DIRECT
                        else FactStatus.UNVERIFIED
                    ),
                    verified_by="tool" if raw_complete else None,
                    verification_basis="raw target response" if raw_complete else None,
                    hash_data={
                        "method": data["method"],
                        "origin": data["origin"],
                        "path": data["path"],
                        "status": status,
                    },
                )
            )
        return facts

    if call.tool_id in {"target.exec", "pivot.http"}:
        facts: list[Fact] = []
        url = str(
            metadata.get("url")
            or call.arguments.get("target_url")
            or call.arguments.get("url")
            or ""
        )
        status = metadata.get("status_code")
        if url and status is not None:
            facts.append(
                _fact(
                    run,
                    kind=FactKind.ENDPOINT,
                    title=f"{call.tool_id} {_path(url)} -> {status}",
                    description=f"{call.tool_id} returned {status}",
                    data={
                        "method": str(
                            call.arguments.get("method") or metadata.get("method") or "GET"
                        ).upper(),
                        "url": url,
                        "path": _path(url),
                        "origin": _origin(url),
                        "status": status,
                        "content_type": metadata.get("content_type"),
                        "body_sha256": metadata.get("body_sha256"),
                        "bytes_read": metadata.get("bytes_read"),
                        "source": call.tool_id,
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
                    verification_basis="raw target response" if raw_complete else None,
                    hash_data={
                        "tool": call.tool_id,
                        "origin": _origin(url),
                        "path": _path(url),
                        "status": status,
                    },
                )
            )
        if (
            call.tool_id == "target.exec"
            and raw_complete
            and source == ObservationSource.TARGET_DIRECT
            and isinstance(status, int)
            and 200 <= status < 300
        ):
            artifact_id = evidence[0] if evidence else None
            facts.append(
                _fact(
                    run,
                    kind=FactKind.PRIMITIVE,
                    title="target.exec command primitive",
                    description=(
                        "command was sent through a previously confirmed target-side "
                        "execution endpoint and returned a complete raw response"
                    ),
                    data={
                        "primitive_type": "rce",
                        "transport": "target_exec",
                        "url": url,
                        "command": call.arguments.get("command"),
                        "expect_contains": call.arguments.get("expect_contains"),
                        "artifact_id": artifact_id,
                    },
                    source=source,
                    evidence_refs=evidence,
                    action_id=action_id,
                    status=FactStatus.VERIFIED,
                    verification_basis="raw target response after command execution",
                    hash_data={
                        "transport": "target_exec",
                        "origin": _origin(url),
                        "path": _path(url),
                    },
                )
            )
        if call.tool_id == "pivot.http" and url:
            parsed = urlsplit(url)
            if parsed.hostname:
                try:
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                except ValueError:
                    port = None
                if port is not None:
                    facts.append(
                        _fact(
                            run,
                            kind=FactKind.SERVICE,
                            title=f"pivot service {parsed.hostname}:{port}",
                            description=(
                                "internal HTTP service reached through an authorized "
                                "target-side pivot"
                            ),
                            data={
                                "host": parsed.hostname,
                                "port": port,
                                "source": "pivot.http",
                            },
                            source=source,
                            evidence_refs=evidence,
                            action_id=action_id,
                            status=(
                                FactStatus.VERIFIED
                                if raw_complete
                                and source == ObservationSource.TARGET_DIRECT
                                else FactStatus.UNVERIFIED
                            ),
                            verified_by="tool" if raw_complete else None,
                            verification_basis="raw target response" if raw_complete else None,
                            hash_data={
                                "host": parsed.hostname,
                                "port": port,
                                "source": "pivot.http",
                            },
                        )
                    )
        return facts

    if call.tool_id == "ssh.exec" and raw_complete:
        artifact_id = evidence[0] if evidence else None
        host = str(metadata.get("host") or call.arguments.get("host") or "")
        port = metadata.get("port") or call.arguments.get("port")
        return [
            _fact(
                run,
                kind=FactKind.PRIMITIVE,
                title=f"ssh execution on {host}:{port}",
                description=(
                    "command executed over an authorized SSH pivot and returned "
                    "a complete raw output artifact"
                ),
                data={
                    "primitive_type": "ssh",
                    "transport": "ssh.exec",
                    "host": host,
                    "port": port,
                    "username": metadata.get("username")
                    or call.arguments.get("username"),
                    "command": metadata.get("command")
                    or call.arguments.get("command"),
                    "exit_status": metadata.get("exit_status"),
                    "artifact_id": artifact_id,
                },
                source=source,
                evidence_refs=evidence,
                action_id=action_id,
                status=(
                    FactStatus.VERIFIED
                    if source == ObservationSource.TARGET_DIRECT
                    else FactStatus.UNVERIFIED
                ),
                verified_by="tool" if source == ObservationSource.TARGET_DIRECT else None,
                verification_basis="raw target command output" if source == ObservationSource.TARGET_DIRECT else None,
                hash_data={
                    "transport": "ssh.exec",
                    "host": host,
                    "port": port,
                    "command": call.arguments.get("command"),
                },
            )
        ]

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


_URL_IN_TEXT = re.compile(
    r"https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9._-]{0,252})"
    r"(?::([0-9]{1,5}))?"
)
_RESPONSE_MARKER = re.compile(
    r"(?i)HTTP/\d\.\d|<html|<title\b|SSH-\d|Server:\s|"
    r"Welcome to|login|dashboard|admin"
)
_OUTPUT_PATH = re.compile(r"(?:>>?|(?:^|\s)-o\s+)\s*([^\s;&|'\"]+)")
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([A-Za-z0-9._-]+)/([0-9]{1,5})")
_PRIVATE_HOST_PORT = re.compile(
    r"\b((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})):([0-9]{1,5})\b"
)


def _private_or_service_host(host: str, target_host: str) -> bool:
    host = host.strip("[]").lower()
    if not host or host == target_host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Single-label names are local service names (Docker/hosts file),
        # not public DNS names; keep them only when the caller supplied one.
        # Reject pure digit fragments such as "09" from timestamps/ports.
        if host.isdigit():
            return False
        return "." not in host
    return address.is_private or address.is_loopback


def extract_internal_endpoints(
    text: str, target_host: str
) -> set[tuple[str, int]]:
    endpoints: set[tuple[str, int]] = set()
    for match in _URL_IN_TEXT.finditer(text or ""):
        host = match.group(1).strip("[]").lower()
        if not _private_or_service_host(host, target_host):
            continue
        default_port = 443 if match.group(0).lower().startswith("https") else 80
        try:
            port = int(match.group(2) or default_port)
        except ValueError:
            continue
        endpoints.add((host, port))
    # Raw TCP forms used by target-side shells: /dev/tcp/host/port and
    # private-IP host:port pairs.  The latter may also appear inside a URL;
    # the set deduplicates them.
    for match in _DEV_TCP.finditer(text or ""):
        host = match.group(1).strip("[]").lower()
        if _private_or_service_host(host, target_host):
            endpoints.add((host, int(match.group(2))))
    for match in _PRIVATE_HOST_PORT.finditer(text or ""):
        endpoints.add((match.group(1).lower(), int(match.group(2))))
    return {(host, port) for host, port in endpoints if 0 < port <= 65535}


def extract_output_paths(text: str) -> list[str]:
    paths = [
        item.strip("'\"").replace("\\/", "/")
        for item in _OUTPUT_PATH.findall(text or "")
    ]
    # Keep only absolute, path-shaped targets.  PHP/JSON fragments such as
    # "> [" or "> true]])" are comparison operators, not redirect files.
    return [
        item for item in paths
        if item.startswith("/")
        and not item.startswith(("/dev/", "/proc/", "/sys/"))
        and not any(char in item for char in "[]{},")
    ]


def ingest_proxy_output_facts(
    run: Run,
    call: ToolCall,
    targets: set[tuple[str, int]],
    result: ToolResult,
    artifact_texts: list[str],
) -> list[Fact]:
    """Link a target-side command's internal target to a later file read.

    A command such as ``curl http://internal:8080 > /var/www/html/o.txt``
    writes the response to a target file; the next ``http.request`` to
    ``/o.txt`` returns that file.  The internal host appears only in the
    command, so this function carries the command's targets across the read
    and creates SERVICE facts backed by the read artifact.
    """
    if not targets or result.status != ToolResultStatus.OK:
        return []
    evidence = [
        ref.artifact_id for ref in result.artifact_refs
        if ref.raw_complete and not ref.truncated
    ]
    if not evidence:
        return []
    haystack = "\n".join(artifact_texts).strip()
    if not haystack:
        return []
    responded = bool(_RESPONSE_MARKER.search(haystack))
    facts: list[Fact] = []
    for host, port in sorted(targets):
        facts.append(
            _fact(
                run,
                kind=FactKind.SERVICE,
                title=f"service {host}:{port}",
                description=(
                    "a target-side command wrote this host:port response to a "
                    "file that was read back; verify before exploitation"
                ),
                data={
                    "host": host,
                    "port": port,
                    "service": "http" if port in {
                        80, 8080, 8000, 8081, 8443, 5000, 3000, 9000
                    } else "tcp",
                    "transport": call.tool_id,
                    "reachability": "responded" if responded else "file_read",
                    "proxy_output": True,
                },
                source=ObservationSource.TARGET_SCRIPT,
                evidence_refs=evidence,
                action_id=call.action_id,
                status=FactStatus.UNVERIFIED,
                verified_by=None,
                verification_basis="target-side command output read back as a file",
                hash_data={"host": host, "port": port, "proxy_output": True},
            )
        )
    return facts


def ingest_network_observation(
    run: Run,
    call: ToolCall,
    result: ToolResult,
    artifact_texts: list[str],
    *,
    source: ObservationSource = ObservationSource.TARGET_SCRIPT,
) -> list[Fact]:
    """Derive SERVICE facts from a target-side command/proxy observation.

    A target-side command often reaches internal hosts and writes their
    responses to a file/artifact, so the outer tool URL is the entry host.
    The internal host only appears in the command or script.  This parser
    couples the command's explicit http(s) targets with a complete artifact
    that contains a response marker; it does not use model prose.
    """
    if result.status != ToolResultStatus.OK:
        return []
    if call.tool_id not in {"target.exec", "workbench.run", "ssh.exec"}:
        return []
    evidence = [
        ref.artifact_id for ref in result.artifact_refs
        if ref.raw_complete and not ref.truncated
    ]
    if not evidence:
        return []
    target_host = str(urlsplit(run.target or "").hostname or "").lower()
    haystack = "\n".join(artifact_texts)
    responded = bool(_RESPONSE_MARKER.search(haystack))
    command_text = json.dumps(call.arguments, ensure_ascii=False)
    candidates: set[tuple[str, int]] = set()
    for text in (command_text, haystack):
        for match in _URL_IN_TEXT.finditer(text):
            host = match.group(1).strip("[]").lower()
            if not _private_or_service_host(host, target_host):
                continue
            default_port = 443 if match.group(0).lower().startswith("https") else 80
            try:
                port = int(match.group(2) or default_port)
            except ValueError:
                continue
            candidates.add((host, port))
    facts: list[Fact] = []
    for host, port in sorted(candidates):
        service = "https" if port == 443 else "http" if port in {
            80, 8080, 8000, 8081, 8443, 5000, 3000, 9000
        } else "tcp"
        facts.append(
            _fact(
                run,
                kind=FactKind.SERVICE,
                title=f"service {host}:{port}",
                description=(
                    "target-side command/proxy targeted this host:port; "
                    "reachability must be verified before exploitation"
                ),
                data={
                    "host": host,
                    "port": port,
                    "service": service,
                    "transport": call.tool_id,
                    "reachability": "responded" if responded else "commanded",
                },
                source=source,
                evidence_refs=evidence,
                action_id=call.action_id,
                status=FactStatus.UNVERIFIED,
                verified_by=None,
                verification_basis="target-side command output",
                hash_data={"host": host, "port": port, "transport": call.tool_id},
            )
        )
    return facts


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


def negative_observation_fact(
    run: Run,
    decision: TaskDecision,
    outcome: TaskOutcome,
    *,
    evidence_refs: list[str] | None = None,
) -> Fact:
    """Record a completed exploration that found no target fact.

    The fact is `refuted`/negative evidence with a bounded scope; it is not a
    positive target capability and cannot satisfy a positive contract.
    """
    return _fact(
        run,
        kind=FactKind.CONTRACT,
        title=f"negative observation: {(decision.objective or decision.direction or 'probe')[:80]}",
        description=(
            "the planned probe executed but produced no target fact; "
            f"stop_reason={outcome.stop_reason}"
        ),
        data={
            "negative": True,
            "direction": decision.direction,
            "expected_fact_kind": (
                decision.expected_fact_kind.value
                if decision.expected_fact_kind is not None else None
            ),
            "hypothesis": (decision.hypothesis or "")[:500],
            "stop_reason": outcome.stop_reason,
            "tool_calls": int(outcome.tool_calls or 0),
            "summary": (outcome.summary or "")[:1000],
        },
        source=ObservationSource.TARGET_SCRIPT,
        evidence_refs=list(evidence_refs or []),
        action_id=None,
        status=FactStatus.REFUTED,
        verified_by=None,
        verification_basis="completed exploration with no target fact",
        hash_data={
            "negative": True,
            "direction": decision.direction,
            "objective": decision.objective or "",
            "stop_reason": outcome.stop_reason,
        },
    )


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
