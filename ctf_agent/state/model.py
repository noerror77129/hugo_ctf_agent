"""Versioned, bounded world-state model used for model-facing projections.

Design rules
------------
* Everything here is a *derived* view built from tool observations.  It is
  safe to discard and rebuild; it never overrides blackboard facts.
* Only hashes/hints of credential material are stored.  The state card never
  contains a secret, a flag, a target-specific payload, or a raw response.
* All collections are bounded so a long run cannot grow the prompt without
  limit.  Trimming prefers to keep recent, signal-bearing entries.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

from ..jsonutil import sha256_hex
from ..timeutil import to_iso, utc_now

STATE_SCHEMA = 1
MAX_ASSETS = 64
MAX_ENDPOINTS = 200
MAX_CREDENTIALS = 32
MAX_HYPOTHESES = 120
MAX_COVERAGE = 800
MAX_FINDINGS = 80
MAX_TECH = 24
MAX_PARAMS = 24


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


def _norm_path(path: str) -> str:
    text = str(path or "/").strip()
    if not text.startswith("/"):
        text = "/" + text
    return text[:300] or "/"


def endpoint_key(method: str, host: str, path: str) -> str:
    return f"{str(method or 'GET').upper()} {str(host or '').strip()}{_norm_path(path)}"[:360]


def coverage_key(endpoint: str, vuln_class: str) -> str:
    return f"{endpoint}|{str(vuln_class or 'unknown').strip().lower()}"[:400]


def split_url(url: str) -> tuple[str, str, str]:
    """Return ``(host, path, query)`` for an absolute or relative URL."""
    text = str(url or "").strip()
    if not text:
        return "", "/", ""
    parsed = urlsplit(text if "://" in text else f"http://{text}")
    return (parsed.hostname or "", _norm_path(parsed.path), parsed.query or "")


def parse_params(*, query: str = "", form_fields: Iterable[str] = ()) -> list[str]:
    names: list[str] = []
    for name, _value in parse_qsl(str(query or ""), keep_blank_values=True):
        if name and name not in names:
            names.append(name[:80])
    for name in form_fields:
        text = str(name or "").strip()
        if text and text not in names:
            names.append(text[:80])
    return names[:MAX_PARAMS]


@dataclass
class AssetRecord:
    key: str
    host: str
    port: int | None = None
    service: str = ""
    banner: str = ""
    source: str = "target"
    first_seen_call: int = 0
    last_seen_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "host": self.host,
            "port": self.port,
            "service": self.service,
            "banner": self.banner,
            "source": self.source,
            "first_seen_call": self.first_seen_call,
            "last_seen_call": self.last_seen_call,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AssetRecord":
        return cls(
            key=str(data.get("key") or ""),
            host=str(data.get("host") or ""),
            port=_as_int(data.get("port")),
            service=str(data.get("service") or ""),
            banner=_clip(data.get("banner"), 120),
            source=str(data.get("source") or "target"),
            first_seen_call=_as_int(data.get("first_seen_call")) or 0,
            last_seen_call=_as_int(data.get("last_seen_call")) or 0,
        )


@dataclass
class EndpointRecord:
    key: str
    method: str
    host: str
    path: str
    params: list[str] = field(default_factory=list)
    status: int | None = None
    content_type: str = ""
    auth_required: bool | None = None
    source: str = "target"
    first_seen_call: int = 0
    last_seen_call: int = 0
    body_hash: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "params": list(self.params),
            "status": self.status,
            "content_type": self.content_type,
            "auth_required": self.auth_required,
            "source": self.source,
            "first_seen_call": self.first_seen_call,
            "last_seen_call": self.last_seen_call,
            "body_hash": self.body_hash,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EndpointRecord":
        params = [str(p)[:80] for p in (data.get("params") or []) if str(p).strip()]
        return cls(
            key=str(data.get("key") or ""),
            method=str(data.get("method") or "GET").upper(),
            host=str(data.get("host") or ""),
            path=_norm_path(str(data.get("path") or "/")),
            params=params[:MAX_PARAMS],
            status=_as_int(data.get("status")),
            content_type=str(data.get("content_type") or "")[:80],
            auth_required=data.get("auth_required") if isinstance(data.get("auth_required"), bool) else None,
            source=str(data.get("source") or "target"),
            first_seen_call=_as_int(data.get("first_seen_call")) or 0,
            last_seen_call=_as_int(data.get("last_seen_call")) or 0,
            body_hash=str(data.get("body_hash") or "")[:80],
            summary=_clip(data.get("summary"), 160),
        )


@dataclass
class CredentialRecord:
    key: str
    service: str
    username: str
    secret_sha256: str
    verified: bool = False
    source: str = ""
    first_seen_call: int = 0
    last_seen_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "service": self.service,
            "username": self.username,
            "secret_sha256": self.secret_sha256,
            "verified": self.verified,
            "source": self.source,
            "first_seen_call": self.first_seen_call,
            "last_seen_call": self.last_seen_call,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CredentialRecord":
        return cls(
            key=str(data.get("key") or ""),
            service=str(data.get("service") or "")[:80],
            username=str(data.get("username") or "")[:120],
            secret_sha256=str(data.get("secret_sha256") or "")[:80],
            verified=bool(data.get("verified")),
            source=str(data.get("source") or "")[:120],
            first_seen_call=_as_int(data.get("first_seen_call")) or 0,
            last_seen_call=_as_int(data.get("last_seen_call")) or 0,
        )


@dataclass
class HypothesisRecord:
    id: str
    vuln_class: str
    target: str
    statement: str
    expected_evidence: str
    status: str = "untested"  # untested|testing|supported|refuted|inconclusive
    attempts: int = 0
    evidence_refs: list[str] = field(default_factory=list)
    source: str = "model"
    created_call: int = 0
    updated_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "vuln_class": self.vuln_class,
            "target": self.target,
            "statement": self.statement,
            "expected_evidence": self.expected_evidence,
            "status": self.status,
            "attempts": self.attempts,
            "evidence_refs": list(self.evidence_refs)[:8],
            "source": self.source,
            "created_call": self.created_call,
            "updated_call": self.updated_call,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HypothesisRecord":
        status = str(data.get("status") or "untested")
        if status not in {"untested", "testing", "supported", "refuted", "inconclusive"}:
            status = "inconclusive"
        return cls(
            id=str(data.get("id") or ""),
            vuln_class=str(data.get("vuln_class") or "unknown")[:60],
            target=str(data.get("target") or "")[:240],
            statement=_clip(data.get("statement"), 300),
            expected_evidence=_clip(data.get("expected_evidence"), 240),
            status=status,
            attempts=_as_int(data.get("attempts")) or 0,
            evidence_refs=[str(r)[:80] for r in (data.get("evidence_refs") or [])][:8],
            source=str(data.get("source") or "model")[:40],
            created_call=_as_int(data.get("created_call")) or 0,
            updated_call=_as_int(data.get("updated_call")) or 0,
        )


@dataclass
class CoverageCell:
    key: str
    endpoint: str
    vuln_class: str
    outcome: str = "untested"  # untested|no_signal|signal|confirmed|blocked|inconclusive
    attempts: int = 0
    last_call: int = 0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "endpoint": self.endpoint,
            "vuln_class": self.vuln_class,
            "outcome": self.outcome,
            "attempts": self.attempts,
            "last_call": self.last_call,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CoverageCell":
        outcome = str(data.get("outcome") or "untested")
        if outcome not in {"untested", "no_signal", "signal", "confirmed", "blocked", "inconclusive"}:
            outcome = "inconclusive"
        return cls(
            key=str(data.get("key") or ""),
            endpoint=str(data.get("endpoint") or "")[:360],
            vuln_class=str(data.get("vuln_class") or "unknown")[:60],
            outcome=outcome,
            attempts=_as_int(data.get("attempts")) or 0,
            last_call=_as_int(data.get("last_call")) or 0,
            note=_clip(data.get("note"), 120),
        )


@dataclass
class FindingRecord:
    id: str
    kind: str
    summary: str
    evidence_refs: list[str] = field(default_factory=list)
    confidence: str = "observed"
    created_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "summary": self.summary,
            "evidence_refs": list(self.evidence_refs)[:6],
            "confidence": self.confidence,
            "created_call": self.created_call,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FindingRecord":
        return cls(
            id=str(data.get("id") or ""),
            kind=str(data.get("kind") or "observation")[:60],
            summary=_clip(data.get("summary"), 240),
            evidence_refs=[str(r)[:80] for r in (data.get("evidence_refs") or [])][:6],
            confidence=str(data.get("confidence") or "observed")[:40],
            created_call=_as_int(data.get("created_call")) or 0,
        )


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@dataclass
class WorldState:
    schema: int = STATE_SCHEMA
    version: int = 0
    stage: str = "recon"
    profile: str = ""
    targets: list[str] = field(default_factory=list)
    technologies: dict[str, str] = field(default_factory=dict)
    assets: dict[str, AssetRecord] = field(default_factory=dict)
    endpoints: dict[str, EndpointRecord] = field(default_factory=dict)
    credentials: dict[str, CredentialRecord] = field(default_factory=dict)
    hypotheses: dict[str, HypothesisRecord] = field(default_factory=dict)
    coverage: dict[str, CoverageCell] = field(default_factory=dict)
    findings: list[FindingRecord] = field(default_factory=list)
    calls_observed: int = 0
    flags_accepted: int = 0
    updated_at: str = field(default_factory=lambda: to_iso(utc_now()))
    _next_hypothesis: int = 1

    # ------------------------------------------------------------------
    # construction / serialization
    # ------------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "version": self.version,
            "stage": self.stage,
            "profile": self.profile,
            "targets": list(self.targets)[:16],
            "technologies": dict(self.technologies),
            "assets": [item.to_dict() for item in self.assets.values()],
            "endpoints": [item.to_dict() for item in self.endpoints.values()],
            "credentials": [item.to_dict() for item in self.credentials.values()],
            "hypotheses": [item.to_dict() for item in self.hypotheses.values()],
            "coverage": [item.to_dict() for item in self.coverage.values()],
            "findings": [item.to_dict() for item in self.findings],
            "calls_observed": self.calls_observed,
            "flags_accepted": self.flags_accepted,
            "updated_at": self.updated_at,
            "next_hypothesis": self._next_hypothesis,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "WorldState":
        data = data or {}
        state = cls(
            schema=_as_int(data.get("schema")) or STATE_SCHEMA,
            version=_as_int(data.get("version")) or 0,
            stage=str(data.get("stage") or "recon")[:40],
            profile=str(data.get("profile") or "")[:80],
            targets=[str(t)[:240] for t in (data.get("targets") or [])][:16],
            technologies={
                str(k)[:60]: str(v)[:80]
                for k, v in (data.get("technologies") or {}).items()
            },
            calls_observed=_as_int(data.get("calls_observed")) or 0,
            flags_accepted=_as_int(data.get("flags_accepted")) or 0,
            updated_at=str(data.get("updated_at") or to_iso(utc_now())),
            _next_hypothesis=_as_int(data.get("next_hypothesis")) or 1,
        )
        for raw in data.get("assets") or []:
            if isinstance(raw, dict):
                item = AssetRecord.from_dict(raw)
                if item.key:
                    state.assets[item.key] = item
        for raw in data.get("endpoints") or []:
            if isinstance(raw, dict):
                item = EndpointRecord.from_dict(raw)
                if item.key:
                    state.endpoints[item.key] = item
        for raw in data.get("credentials") or []:
            if isinstance(raw, dict):
                item = CredentialRecord.from_dict(raw)
                if item.key:
                    state.credentials[item.key] = item
        for raw in data.get("hypotheses") or []:
            if isinstance(raw, dict):
                item = HypothesisRecord.from_dict(raw)
                if item.id:
                    state.hypotheses[item.id] = item
        for raw in data.get("coverage") or []:
            if isinstance(raw, dict):
                item = CoverageCell.from_dict(raw)
                if item.key:
                    state.coverage[item.key] = item
        for raw in data.get("findings") or []:
            if isinstance(raw, dict):
                state.findings.append(FindingRecord.from_dict(raw))
        state._trim()
        return state

    # ------------------------------------------------------------------
    # mutation
    # ------------------------------------------------------------------
    def set_profile(self, profile: str, targets: Iterable[str] = ()) -> None:
        text = str(profile or "").strip()
        if text:
            self.profile = text[:80]
        for target in targets:
            t = str(target or "").strip()
            if t and t not in self.targets:
                self.targets.append(t[:240])
        self.targets = self.targets[:16]

    def set_stage(self, stage: str) -> None:
        text = str(stage or "").strip().lower()
        if text in {"recon", "hypothesis", "exploit", "chain", "recover"}:
            self.stage = text

    def bump(self, call: int | None = None) -> None:
        if call is not None and call > self.calls_observed:
            self.calls_observed = int(call)
        self.updated_at = to_iso(utc_now())

    def observe_tech(self, mapping: dict[str, str]) -> bool:
        changed = False
        for key, value in mapping.items():
            k = str(key or "").strip().lower()[:60]
            v = _clip(value, 80)
            if not k or not v or len(self.technologies) >= MAX_TECH and k not in self.technologies:
                continue
            if self.technologies.get(k) != v:
                self.technologies[k] = v
                changed = True
        return changed

    def observe_asset(
        self,
        host: str,
        port: int | None = None,
        *,
        service: str = "",
        banner: str = "",
        source: str = "target",
        call: int = 0,
    ) -> tuple[AssetRecord, bool]:
        h = str(host or "").strip()
        if not h:
            raise ValueError("host required")
        key = f"{h}:{port}" if port else h
        existing = self.assets.get(key)
        if existing is not None:
            existing.last_seen_call = max(existing.last_seen_call, int(call or 0))
            if service and not existing.service:
                existing.service = str(service)[:60]
            if banner and not existing.banner:
                existing.banner = _clip(banner, 120)
            return existing, False
        item = AssetRecord(
            key=key[:200],
            host=h[:120],
            port=int(port) if port else None,
            service=str(service or "")[:60],
            banner=_clip(banner, 120),
            source=str(source or "target")[:40],
            first_seen_call=int(call or 0),
            last_seen_call=int(call or 0),
        )
        self.assets[item.key] = item
        self._trim()
        return item, True

    def observe_endpoint(
        self,
        method: str,
        url: str,
        *,
        host: str = "",
        path: str = "",
        params: Iterable[str] = (),
        status: int | None = None,
        content_type: str = "",
        auth_required: bool | None = None,
        source: str = "target",
        call: int = 0,
        body_hash: str = "",
        summary: str = "",
    ) -> tuple[EndpointRecord, bool]:
        parsed_host, parsed_path, query = split_url(url)
        h = str(host or parsed_host).strip()
        p = _norm_path(path or parsed_path)
        m = str(method or "GET").upper()[:12]
        key = endpoint_key(m, h, p)
        names = parse_params(query=query, form_fields=params)
        existing = self.endpoints.get(key)
        if existing is not None:
            existing.last_seen_call = max(existing.last_seen_call, int(call or 0))
            if status is not None:
                existing.status = int(status)
            if content_type and not existing.content_type:
                existing.content_type = str(content_type)[:80]
            if auth_required is not None:
                existing.auth_required = bool(auth_required)
            if body_hash and not existing.body_hash:
                existing.body_hash = str(body_hash)[:80]
            if summary and not existing.summary:
                existing.summary = _clip(summary, 160)
            for name in names:
                if name not in existing.params and len(existing.params) < MAX_PARAMS:
                    existing.params.append(name)
            return existing, False
        item = EndpointRecord(
            key=key,
            method=m,
            host=h[:120],
            path=p,
            params=names,
            status=int(status) if status is not None else None,
            content_type=str(content_type or "")[:80],
            auth_required=auth_required if isinstance(auth_required, bool) else None,
            source=str(source or "target")[:40],
            first_seen_call=int(call or 0),
            last_seen_call=int(call or 0),
            body_hash=str(body_hash or "")[:80],
            summary=_clip(summary, 160),
        )
        self.endpoints[item.key] = item
        self._trim()
        return item, True

    def observe_credential(
        self,
        service: str,
        username: str,
        secret: str = "",
        *,
        verified: bool = False,
        source: str = "",
        call: int = 0,
    ) -> tuple[CredentialRecord, bool]:
        svc = str(service or "unknown").strip().lower()[:60]
        user = str(username or "").strip()[:120]
        secret_hash = sha256_hex(str(secret or "")) if secret else ""
        key = f"{svc}:{user}:{secret_hash[:12]}"
        existing = self.credentials.get(key)
        if existing is not None:
            existing.last_seen_call = max(existing.last_seen_call, int(call or 0))
            existing.verified = existing.verified or bool(verified)
            return existing, False
        item = CredentialRecord(
            key=key[:200],
            service=svc,
            username=user,
            secret_sha256=secret_hash,
            verified=bool(verified),
            source=str(source or "")[:120],
            first_seen_call=int(call or 0),
            last_seen_call=int(call or 0),
        )
        self.credentials[item.key] = item
        self._trim()
        return item, True

    def add_hypothesis(
        self,
        vuln_class: str,
        target: str,
        statement: str,
        expected_evidence: str = "",
        *,
        source: str = "model",
        call: int = 0,
        status: str = "untested",
    ) -> tuple[HypothesisRecord, bool]:
        vc = str(vuln_class or "unknown").strip().lower()[:60]
        tgt = str(target or "").strip()[:240]
        stmt = _clip(statement, 300)
        if not stmt:
            raise ValueError("statement required")
        # Deduplicate by (class, target, statement prefix) to prevent loops.
        for item in self.hypotheses.values():
            if (
                item.vuln_class == vc
                and item.target == tgt
                and item.statement[:120] == stmt[:120]
            ):
                item.updated_call = max(item.updated_call, int(call or 0))
                return item, False
        hid = f"H{self._next_hypothesis}"
        self._next_hypothesis += 1
        item = HypothesisRecord(
            id=hid,
            vuln_class=vc,
            target=tgt,
            statement=stmt,
            expected_evidence=_clip(expected_evidence, 240),
            status=status if status in {"untested", "testing", "supported", "refuted", "inconclusive"} else "untested",
            source=str(source or "model")[:40],
            created_call=int(call or 0),
            updated_call=int(call or 0),
        )
        self.hypotheses[hid] = item
        self._trim()
        return item, True

    def update_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: str | None = None,
        evidence_ref: str | None = None,
        call: int = 0,
        attempt: bool = True,
    ) -> HypothesisRecord | None:
        item = self.hypotheses.get(str(hypothesis_id or "").strip())
        if item is None:
            return None
        if status and status in {"untested", "testing", "supported", "refuted", "inconclusive"}:
            item.status = status
        if attempt:
            item.attempts += 1
        if evidence_ref:
            ref = str(evidence_ref)[:80]
            if ref and ref not in item.evidence_refs:
                item.evidence_refs.append(ref)
                item.evidence_refs = item.evidence_refs[-8:]
        item.updated_call = max(item.updated_call, int(call or 0))
        return item

    def mark_coverage(
        self,
        endpoint: str,
        vuln_class: str,
        outcome: str,
        *,
        call: int = 0,
        note: str = "",
    ) -> tuple[CoverageCell, bool]:
        ep = str(endpoint or "").strip()[:360]
        vc = str(vuln_class or "unknown").strip().lower()[:60]
        key = coverage_key(ep, vc)
        result = str(outcome or "inconclusive").strip().lower()
        if result not in {"untested", "no_signal", "signal", "confirmed", "blocked", "inconclusive"}:
            result = "inconclusive"
        existing = self.coverage.get(key)
        if existing is not None:
            existing.outcome = result
            existing.attempts += 1
            existing.last_call = max(existing.last_call, int(call or 0))
            if note:
                existing.note = _clip(note, 120)
            return existing, False
        item = CoverageCell(
            key=key,
            endpoint=ep,
            vuln_class=vc,
            outcome=result,
            attempts=1,
            last_call=int(call or 0),
            note=_clip(note, 120),
        )
        self.coverage[item.key] = item
        self._trim()
        return item, True

    def add_finding(
        self,
        kind: str,
        summary: str,
        *,
        evidence_refs: Iterable[str] = (),
        confidence: str = "observed",
        call: int = 0,
    ) -> tuple[FindingRecord, bool]:
        k = str(kind or "observation").strip()[:60]
        s = _clip(summary, 240)
        if not s:
            raise ValueError("summary required")
        for item in self.findings:
            if item.kind == k and item.summary[:160] == s[:160]:
                item.created_call = max(item.created_call, int(call or 0))
                return item, False
        item = FindingRecord(
            id=f"F{len(self.findings) + 1}",
            kind=k,
            summary=s,
            evidence_refs=[str(r)[:80] for r in evidence_refs][:6],
            confidence=str(confidence or "observed")[:40],
            created_call=int(call or 0),
        )
        self.findings.append(item)
        self._trim()
        return item, True

    def untested_coverages(self, limit: int = 12) -> list[CoverageCell]:
        result = [
            item
            for item in self.coverage.values()
            if item.outcome in {"untested", "no_signal", "inconclusive"}
        ]
        result.sort(key=lambda item: (item.outcome != "untested", -item.last_call))
        return result[:limit]

    def open_hypotheses(self, limit: int = 12) -> list[HypothesisRecord]:
        result = [
            item for item in self.hypotheses.values() if item.status in {"untested", "testing"}
        ]
        result.sort(key=lambda item: (item.status != "untested", -item.updated_call))
        return result[:limit]

    def supported_hypotheses(self) -> list[HypothesisRecord]:
        return [item for item in self.hypotheses.values() if item.status == "supported"]

    def _trim(self) -> None:
        self._trim_dict(self.assets, MAX_ASSETS, key_priority=lambda k, v: v.last_seen_call)
        self._trim_dict(self.endpoints, MAX_ENDPOINTS, key_priority=lambda k, v: v.last_seen_call)
        self._trim_dict(self.credentials, MAX_CREDENTIALS, key_priority=lambda k, v: (v.verified, v.last_seen_call))
        # Hypotheses: keep open/supported over refuted, then recent.
        if len(self.hypotheses) > MAX_HYPOTHESES:
            ordered = sorted(
                self.hypotheses.values(),
                key=lambda item: (
                    item.status in {"untested", "testing", "supported"},
                    item.updated_call,
                ),
            )
            keep = {item.id for item in ordered[-MAX_HYPOTHESES:]}
            self.hypotheses = {k: v for k, v in self.hypotheses.items() if k in keep}
        if len(self.coverage) > MAX_COVERAGE:
            ordered = sorted(
                self.coverage.values(),
                key=lambda item: (
                    item.outcome in {"signal", "confirmed"},
                    -item.last_call,
                ),
            )
            keep = {item.key for item in ordered[-MAX_COVERAGE:]}
            self.coverage = {k: v for k, v in self.coverage.items() if k in keep}
        if len(self.findings) > MAX_FINDINGS:
            self.findings = self.findings[-MAX_FINDINGS:]
        if len(self.technologies) > MAX_TECH:
            self.technologies = dict(list(self.technologies.items())[-MAX_TECH:])

    @staticmethod
    def _trim_dict(mapping: dict[str, Any], limit: int, *, key_priority) -> None:
        if len(mapping) <= limit:
            return
        ordered = sorted(mapping.items(), key=lambda kv: key_priority(kv[0], kv[1]))
        keep = {key for key, _ in ordered[-limit:]}
        for key in list(mapping):
            if key not in keep:
                del mapping[key]

    # ------------------------------------------------------------------
    # model-facing projection
    # ------------------------------------------------------------------
    def card(self, max_chars: int = 1500) -> str:
        """Render a compact, deterministic state card (no secrets, no payloads)."""
        limit = max(400, int(max_chars))
        lines: list[str] = []
        counts = (
            f"assets={len(self.assets)} endpoints={len(self.endpoints)} "
            f"creds={len(self.credentials)} hyp={len(self.hypotheses)} "
            f"cov={len(self.coverage)} findings={len(self.findings)}"
        )
        lines.append(
            f"[STATE v{self.version} stage={self.stage} calls={self.calls_observed} "
            f"flags={self.flags_accepted}]"
        )
        head = f"PROFILE {self.profile or 'unknown'} | {counts}"
        lines.append(_clip(head, 240))

        tech = ", ".join(
            f"{k}={v}" if v and v != k else k for k, v in list(self.technologies.items())[-8:]
        )
        if tech:
            lines.append("TECH " + _clip(tech, 200))

        if self.targets:
            lines.append("TARGETS " + ", ".join(self.targets[:6])[:240])

        if self.assets:
            parts = []
            for item in list(self.assets.values())[-10:]:
                label = item.key
                if item.service:
                    label += f"({item.service})"
                parts.append(label)
            lines.append("ASSETS " + "; ".join(parts)[:360])

        if self.endpoints:
            parts = []
            for item in list(self.endpoints.values())[-14:]:
                label = f"{item.method} {item.path}"
                if item.params:
                    label += "{" + ",".join(item.params[:6]) + "}"
                if item.status is not None:
                    label += f"→{item.status}"
                if item.auth_required is True:
                    label += "[auth]"
                parts.append(label)
            lines.append("ENDPOINTS " + "; ".join(parts)[:520])

        if self.credentials:
            parts = []
            for item in list(self.credentials.values())[-6:]:
                state = "verified" if item.verified else "unverified"
                parts.append(f"{item.username or '?'}@{item.service}:{state}")
            lines.append("CREDS " + "; ".join(parts)[:240])

        signal = [
            item for item in self.coverage.values() if item.outcome in {"signal", "confirmed"}
        ][-8:]
        untested = self.untested_coverages(limit=8)
        if signal or untested:
            parts = []
            for item in signal:
                parts.append(f"{item.endpoint} {item.vuln_class}={item.outcome}({item.attempts})")
            for item in untested:
                parts.append(f"{item.endpoint} {item.vuln_class}={item.outcome}")
            lines.append("COVERAGE " + "; ".join(parts)[:520])

        hyps = self.open_hypotheses(limit=6)
        if hyps:
            parts = []
            for item in hyps:
                parts.append(f"{item.id} {item.vuln_class}@{item.target or '?'}:{item.status}")
            lines.append("HYP " + "; ".join(parts)[:400])

        if self.findings:
            parts = [
                f"{item.kind}:{item.summary}" for item in self.findings[-5:]
            ]
            lines.append("FINDINGS " + "; ".join(parts)[:400])

        next_steps = self.next_step_hints(limit=4)
        if next_steps:
            lines.append("NEXT " + "; ".join(next_steps)[:360])

        text = "\n".join(lines)
        if len(text) <= limit:
            return text
        # Truncate whole trailing lines first, then hard-clip the last line.
        kept: list[str] = []
        used = 0
        for line in lines:
            if used + len(line) + 1 > limit:
                break
            kept.append(line)
            used += len(line) + 1
        if not kept:
            return text[:limit]
        clipped = "\n".join(kept)
        return clipped[:limit]

    def next_step_hints(self, limit: int = 4) -> list[str]:
        hints: list[str] = []
        for item in self.open_hypotheses(limit=limit):
            hints.append(f"verify {item.id} ({item.vuln_class} @ {item.target or '?'})")
        for item in self.untested_coverages(limit=limit):
            hints.append(f"test {item.vuln_class} on {item.endpoint}")
        for item in list(self.endpoints.values())[-3:]:
            if item.params:
                hints.append(f"vary params {','.join(item.params[:4])} on {item.path}")
        out: list[str] = []
        for hint in hints:
            if hint not in out:
                out.append(hint)
            if len(out) >= limit:
                break
        return out

    def summary_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "profile": self.profile,
            "assets": len(self.assets),
            "endpoints": len(self.endpoints),
            "credentials": len(self.credentials),
            "hypotheses": len(self.hypotheses),
            "open_hypotheses": len(self.open_hypotheses(limit=MAX_HYPOTHESES)),
            "coverage": len(self.coverage),
            "findings": len(self.findings),
            "calls_observed": self.calls_observed,
        }
