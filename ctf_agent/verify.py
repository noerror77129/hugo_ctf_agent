"""Deterministic fact verification.

A fact is promoted to ``verified`` only when a later observation demonstrates
the claim without relying on the model's prose.  Kinds that cannot be checked
deterministically (e.g. an arbitrary primitive) stay unverified and remain in
the frontier for an explicit verification intent.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from . import progress
from .blackboard.store import Blackboard
from .contracts import Fact, FactKind, FactStatus


def _origin(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if parsed.scheme and parsed.hostname:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _path(url: str) -> str:
    return urlsplit(str(url or "")).path or "/"


def _later_requests(
    actions: list[tuple[str, str, Any, Any]], source_action_id: str | None
) -> list[dict[str, Any]]:
    start = 0
    if source_action_id:
        for index, (action_id, _tool_id, _arguments, _result) in enumerate(actions):
            if action_id == source_action_id:
                start = index + 1
                break
    requests = []
    for _action_id, tool_id, arguments, result in actions[start:]:
        if tool_id != "http.request":
            continue
        metadata = result.get("metadata") if isinstance(result, dict) else {}
        if not isinstance(metadata, dict):
            metadata = {}
        requests.append(
            {
                "arguments": arguments if isinstance(arguments, dict) else {},
                "metadata": metadata,
            }
        )
    return requests


def _static_body_hashes(actions: list[tuple[str, str, Any, Any]]) -> set[str]:
    triples = [
        (tool_id, arguments, result)
        for _action_id, tool_id, arguments, result in actions
    ]
    return {
        str(group["body_sha256"])
        for group in progress.static_fallback_groups(triples)
    }


def _verify_session(
    fact: Fact,
    actions: list[tuple[str, str, Any, Any]],
    static_hashes: set[str],
) -> str | None:
    data = fact.data or {}
    origin = str(data.get("origin") or "")
    names = set(data.get("cookie_names") or [])
    source_path = _path(str(data.get("url") or ""))
    for request in _later_requests(actions, fact.source_action_id):
        metadata = request["metadata"]
        status = metadata.get("status_code")
        cookies = metadata.get("cookies")
        final_url = str(metadata.get("final_url") or "")
        body = str(metadata.get("body_sha256") or "")
        if status != 200 or not isinstance(cookies, dict):
            continue
        if not names or not names.intersection(str(name) for name in cookies):
            continue
        if origin and _origin(final_url) != origin:
            continue
        if _path(final_url) == source_path:
            continue
        if not body or body[:12] in static_hashes:
            continue
        return (
            f"protected request {final_url} returned 200 with the session "
            "cookie and a non-static body"
        )
    return None


def _verify_credential(
    fact: Fact, facts: list[Fact], sessions_ok: set[str]
) -> str | None:
    data = fact.data or {}
    origin = str(data.get("origin") or "")
    if not origin:
        return None
    for other in facts:
        if other.kind != FactKind.SESSION:
            continue
        if str((other.data or {}).get("origin") or "") != origin:
            continue
        if other.fact_id in sessions_ok or other.status == FactStatus.VERIFIED:
            return "a verified session exists for this credential origin"
    return None


def _verify_contract(
    fact: Fact, static_hashes: set[str]
) -> str | None:
    data = fact.data or {}
    body = str(data.get("body_sha256") or "")
    status = data.get("status")
    if isinstance(status, int) and 200 <= status < 300 and body and body[:12] not in static_hashes:
        return "the accepted request returned a non-static 2xx response"
    return None


def verify_pending(board: Blackboard, run_id: str) -> list[str]:
    """Promote unverified facts that later observations prove. Returns ids."""
    actions = board.action_observations(run_id)
    static_hashes = _static_body_hashes(actions)
    all_facts = board.list_facts(run_id, limit=400)
    verified_sessions: set[str] = {
        fact.fact_id
        for fact in all_facts
        if fact.kind == FactKind.SESSION and fact.status == FactStatus.VERIFIED
    }
    pending = [
        fact for fact in all_facts if fact.status == FactStatus.UNVERIFIED
    ]
    pending.sort(key=lambda fact: 0 if fact.kind == FactKind.SESSION else 1)
    promoted: list[str] = []
    for fact in pending:
        basis = None
        if fact.kind == FactKind.SESSION:
            basis = _verify_session(fact, actions, static_hashes)
            if basis:
                verified_sessions.add(fact.fact_id)
        elif fact.kind == FactKind.CREDENTIAL:
            basis = _verify_credential(fact, all_facts, verified_sessions)
        elif fact.kind == FactKind.CONTRACT:
            basis = _verify_contract(fact, static_hashes)
        if not basis:
            continue
        board.update_fact_status(
            fact.fact_id,
            FactStatus.VERIFIED,
            verified_by="deterministic",
            verification_basis=basis,
        )
        promoted.append(fact.fact_id)
    return promoted
