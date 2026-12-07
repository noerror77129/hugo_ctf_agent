"""Thread-safe, bounded, wire-driven AttackGraph state model for V4."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from .wire import WireTransaction, normalize_http_path

MAX_HOSTS = 64
MAX_SERVICES = 96
MAX_ENDPOINTS = 140
MAX_PRINCIPALS = 32
MAX_COVERAGE = 360
MAX_ANOMALIES = 60
MAX_FOOTHOLDS = 24
MAX_HYPOTHESES = 40
MAX_WORKER_SUMMARIES = 24
MAX_TECH = 24

_DEFAULT_TEST_CLASSES = (
    "authenticated_check",
    "param_interaction",
    "method_variation",
    "path_traversal_check",
    "template_syntax_check",
    "query_syntax_check",
)


@dataclass
class HostNode:
    host: str
    ports: list[int] = field(default_factory=list)
    first_seen_call: int = 0
    last_seen_call: int = 0
    source: str = "wire"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ports": list(self.ports),
            "first_seen_call": self.first_seen_call,
            "last_seen_call": self.last_seen_call,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HostNode":
        return cls(
            host=str(d.get("host") or ""),
            ports=[int(p) for p in (d.get("ports") or [])],
            first_seen_call=int(d.get("first_seen_call") or 0),
            last_seen_call=int(d.get("last_seen_call") or 0),
            source=str(d.get("source") or "wire"),
        )


@dataclass
class ServiceNode:
    key: str  # host:port
    host: str
    port: int
    protocol: str = "http"
    banner: str = ""
    first_seen_call: int = 0
    last_seen_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "banner": self.banner,
            "first_seen_call": self.first_seen_call,
            "last_seen_call": self.last_seen_call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ServiceNode":
        return cls(
            key=str(d.get("key") or ""),
            host=str(d.get("host") or ""),
            port=int(d.get("port") or 0),
            protocol=str(d.get("protocol") or "http"),
            banner=str(d.get("banner") or ""),
            first_seen_call=int(d.get("first_seen_call") or 0),
            last_seen_call=int(d.get("last_seen_call") or 0),
        )


@dataclass
class EndpointNode:
    key: str  # host:port METHOD /normalized/path
    host: str
    port: int
    method: str
    path: str
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    statuses: list[int] = field(default_factory=list)
    auth_boundary: bool = False
    baseline_length: int | None = None
    baseline_hash: str = ""
    content_type: str = ""
    hits: int = 0
    discovered_only: bool = False
    last_artifact_id: str | None = None
    last_seen_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "host": self.host,
            "port": self.port,
            "method": self.method,
            "path": self.path,
            "query_params": list(self.query_params),
            "body_params": list(self.body_params),
            "statuses": list(self.statuses),
            "auth_boundary": self.auth_boundary,
            "baseline_length": self.baseline_length,
            "baseline_hash": self.baseline_hash,
            "content_type": self.content_type,
            "hits": self.hits,
            "discovered_only": self.discovered_only,
            "last_artifact_id": self.last_artifact_id,
            "last_seen_call": self.last_seen_call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EndpointNode":
        return cls(
            key=str(d.get("key") or ""),
            host=str(d.get("host") or ""),
            port=int(d.get("port") or 0),
            method=str(d.get("method") or "GET"),
            path=str(d.get("path") or "/"),
            query_params=[str(x) for x in (d.get("query_params") or [])],
            body_params=[str(x) for x in (d.get("body_params") or [])],
            statuses=[int(x) for x in (d.get("statuses") or [])],
            auth_boundary=bool(d.get("auth_boundary", False)),
            baseline_length=d.get("baseline_length"),
            baseline_hash=str(d.get("baseline_hash") or ""),
            content_type=str(d.get("content_type") or ""),
            hits=int(d.get("hits") or 0),
            discovered_only=bool(d.get("discovered_only", False)),
            last_artifact_id=d.get("last_artifact_id"),
            last_seen_call=int(d.get("last_seen_call") or 0),
        )


@dataclass
class PrincipalNode:
    key: str
    kind: str  # cookie | jwt | basic | account
    label: str
    meta: dict[str, Any] = field(default_factory=dict)
    verified: bool = False
    last_seen_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "kind": self.kind,
            "label": self.label,
            "meta": dict(self.meta),
            "verified": self.verified,
            "last_seen_call": self.last_seen_call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PrincipalNode":
        return cls(
            key=str(d.get("key") or ""),
            kind=str(d.get("kind") or "cookie"),
            label=str(d.get("label") or ""),
            meta=dict(d.get("meta") or {}),
            verified=bool(d.get("verified", False)),
            last_seen_call=int(d.get("last_seen_call") or 0),
        )


@dataclass
class CoverageCell:
    key: str  # endpoint_key :: category
    endpoint: str
    category: str
    outcome: str = "no_signal"  # no_signal | anomaly | confirmed
    attempts: int = 1
    last_call: int = 0
    artifact_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "endpoint": self.endpoint,
            "category": self.category,
            "outcome": self.outcome,
            "attempts": self.attempts,
            "last_call": self.last_call,
            "artifact_id": self.artifact_id,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CoverageCell":
        return cls(
            key=str(d.get("key") or ""),
            endpoint=str(d.get("endpoint") or ""),
            category=str(d.get("category") or ""),
            outcome=str(d.get("outcome") or "no_signal"),
            attempts=int(d.get("attempts") or 1),
            last_call=int(d.get("last_call") or 0),
            artifact_id=d.get("artifact_id"),
        )


@dataclass
class AnomalyRecord:
    kind: str  # server_5xx | error_indicator | length_jump | status_flip | auth_boundary
    endpoint: str
    detail: str
    artifact_id: str | None = None
    call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "endpoint": self.endpoint,
            "detail": self.detail,
            "artifact_id": self.artifact_id,
            "call": self.call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AnomalyRecord":
        return cls(
            kind=str(d.get("kind") or ""),
            endpoint=str(d.get("endpoint") or ""),
            detail=str(d.get("detail") or ""),
            artifact_id=d.get("artifact_id"),
            call=int(d.get("call") or 0),
        )


@dataclass
class FootholdRecord:
    kind: str
    target: str
    summary: str
    script_path: str = ""
    artifact_id: str | None = None
    verified: bool = False
    call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "summary": self.summary,
            "script_path": self.script_path,
            "artifact_id": self.artifact_id,
            "verified": self.verified,
            "call": self.call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FootholdRecord":
        return cls(
            kind=str(d.get("kind") or ""),
            target=str(d.get("target") or ""),
            summary=str(d.get("summary") or ""),
            script_path=str(d.get("script_path") or ""),
            artifact_id=d.get("artifact_id"),
            verified=bool(d.get("verified", False)),
            call=int(d.get("call") or 0),
        )


@dataclass
class HypothesisRecord:
    hypothesis_id: str
    category: str
    target: str
    statement: str
    status: str = "open"  # open | running | supported | exhausted
    worker_id: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    updated_call: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "category": self.category,
            "target": self.target,
            "statement": self.statement,
            "status": self.status,
            "worker_id": self.worker_id,
            "evidence_refs": list(self.evidence_refs),
            "updated_call": self.updated_call,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HypothesisRecord":
        return cls(
            hypothesis_id=str(d.get("hypothesis_id") or ""),
            category=str(d.get("category") or ""),
            target=str(d.get("target") or ""),
            statement=str(d.get("statement") or ""),
            status=str(d.get("status") or "open"),
            worker_id=str(d.get("worker_id") or ""),
            evidence_refs=[str(x) for x in (d.get("evidence_refs") or [])],
            updated_call=int(d.get("updated_call") or 0),
        )


@dataclass
class WorkerSummaryRecord:
    worker_id: str
    role: str
    objective: str
    status: str
    steps: int
    summary: str
    scripts: list[str] = field(default_factory=list)
    next_leads: list[str] = field(default_factory=list)
    tried_vectors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "role": self.role,
            "objective": self.objective,
            "status": self.status,
            "steps": self.steps,
            "summary": self.summary,
            "scripts": list(self.scripts),
            "next_leads": list(self.next_leads),
            "tried_vectors": list(self.tried_vectors),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "WorkerSummaryRecord":
        return cls(
            worker_id=str(d.get("worker_id") or ""),
            role=str(d.get("role") or ""),
            objective=str(d.get("objective") or ""),
            status=str(d.get("status") or ""),
            steps=int(d.get("steps") or 0),
            summary=str(d.get("summary") or ""),
            scripts=[str(x) for x in (d.get("scripts") or [])],
            next_leads=[str(x) for x in (d.get("next_leads") or [])],
            tried_vectors=[str(x) for x in (d.get("tried_vectors") or [])],
        )


class AttackGraph:
    """Thread-safe, bounded, derived graph of discovered surface & coverage."""

    def __init__(self, *, profile: str = "unknown", phase: str = "recon") -> None:
        self._lock = threading.RLock()
        self.version: int = 0
        self.profile: str = profile
        self.phase: str = phase
        self.calls_observed: int = 0
        self.flags_accepted: int = 0
        self.flags_total: int = 0
        self.technologies: dict[str, str] = {}
        self.hosts: dict[str, HostNode] = {}
        self.services: dict[str, ServiceNode] = {}
        self.endpoints: dict[str, EndpointNode] = {}
        self.principals: dict[str, PrincipalNode] = {}
        self.coverage: dict[str, CoverageCell] = {}
        self.anomalies: list[AnomalyRecord] = []
        self.footholds: list[FootholdRecord] = []
        self.hypotheses: dict[str, HypothesisRecord] = {}
        self.worker_summaries: list[WorkerSummaryRecord] = []
        self._anomaly_keys: set[str] = set()

    def set_phase(self, phase: str) -> None:
        with self._lock:
            p = str(phase or "").strip()
            if p and p != self.phase:
                self.phase = p
                self.version += 1

    def set_flag_progress(self, accepted: int, total: int) -> None:
        with self._lock:
            self.flags_accepted = max(self.flags_accepted, int(accepted))
            self.flags_total = max(self.flags_total, int(total))

    def observe_host(self, host: str, port: int | None = None, *, source: str = "wire", call: int = 0) -> None:
        h = str(host or "").strip().lower()
        if not h:
            return
        with self._lock:
            node = self.hosts.get(h)
            if node is None:
                node = HostNode(host=h, first_seen_call=call, last_seen_call=call, source=source)
                self.hosts[h] = node
            else:
                node.last_seen_call = max(node.last_seen_call, call)
            if port and int(port) > 0:
                p = int(port)
                if p not in node.ports and len(node.ports) < 32:
                    node.ports.append(p)
                skey = f"{h}:{p}"
                if skey not in self.services:
                    self.services[skey] = ServiceNode(
                        key=skey,
                        host=h,
                        port=p,
                        protocol="https" if p == 443 else "http",
                        first_seen_call=call,
                        last_seen_call=call,
                    )
                else:
                    self.services[skey].last_seen_call = max(self.services[skey].last_seen_call, call)
            self._trim_locked()

    def ingest_transaction(self, tx: WireTransaction, *, call_seq: int = 0) -> dict[str, int]:
        """Deterministically merge a single wire transaction into the graph."""
        delta = {"endpoints": 0, "coverage": 0, "anomalies": 0, "principals": 0, "hosts": 0}
        with self._lock:
            self.calls_observed = max(self.calls_observed, int(call_seq))
            before_hosts = len(self.hosts)
            if tx.host:
                self.observe_host(tx.host, tx.port or None, source=tx.source, call=call_seq)
            for hp in tx.discovered_hosts:
                if ":" in hp:
                    dh, dp = hp.rsplit(":", 1)
                    self.observe_host(dh, int(dp) if dp.isdigit() else None, source="discovered", call=call_seq)
                else:
                    self.observe_host(hp, None, source="discovered", call=call_seq)
            delta["hosts"] = max(0, len(self.hosts) - before_hosts)

            for k, v in (tx.technologies or {}).items():
                if len(self.technologies) < MAX_TECH or k in self.technologies:
                    self.technologies[str(k)[:40]] = str(v)[:80]

            norm_path = normalize_http_path(tx.normalized_path or tx.raw_path)
            host_port = f"{tx.host}:{tx.port}" if tx.host and tx.port else (tx.host or "target")
            ep_key = f"{host_port} {tx.method.upper()} {norm_path}"
            ep = self.endpoints.get(ep_key)
            if ep is None:
                ep = EndpointNode(
                    key=ep_key,
                    host=tx.host,
                    port=tx.port,
                    method=tx.method.upper(),
                    path=norm_path,
                    discovered_only=False,
                    last_seen_call=call_seq,
                )
                self.endpoints[ep_key] = ep
                delta["endpoints"] += 1
            else:
                ep.discovered_only = False
                ep.last_seen_call = max(ep.last_seen_call, call_seq)

            ep.hits += 1
            for q in tx.query_keys:
                if q not in ep.query_params and len(ep.query_params) < 24:
                    ep.query_params.append(q)
            for b in tx.body_keys:
                if b not in ep.body_params and len(ep.body_params) < 24:
                    ep.body_params.append(b)
            if tx.response_content_type:
                ep.content_type = tx.response_content_type[:80]
            if tx.down_artifact_id:
                ep.last_artifact_id = tx.down_artifact_id

            anomaly_triggered = False
            if tx.status_code is not None:
                prev_statuses = set(ep.statuses)
                if tx.status_code not in ep.statuses and len(ep.statuses) < 12:
                    ep.statuses.append(tx.status_code)
                if tx.status_code in {401, 403}:
                    ep.auth_boundary = True
                if tx.status_code >= 500:
                    anomaly_triggered = True
                    delta["anomalies"] += self._add_anomaly_locked(
                        "server_5xx",
                        ep_key,
                        f"HTTP {tx.status_code} (len={tx.body_length})",
                        tx.down_artifact_id,
                        call_seq,
                    )
                elif prev_statuses and tx.status_code not in prev_statuses and tx.status_code in {200, 201, 204, 302}:
                    if any(s in {401, 403, 404, 400, 500} for s in prev_statuses):
                        anomaly_triggered = True
                        delta["anomalies"] += self._add_anomaly_locked(
                            "status_flip",
                            ep_key,
                            f"status changed {sorted(prev_statuses)} -> {tx.status_code}",
                            tx.down_artifact_id,
                            call_seq,
                        )

            if ep.baseline_length is None and tx.status_code is not None:
                ep.baseline_length = tx.body_length
                ep.baseline_hash = tx.body_sha256
            elif (
                ep.baseline_length is not None
                and tx.body_sha256
                and tx.body_sha256 != ep.baseline_hash
                and abs(tx.body_length - ep.baseline_length) >= max(256, int(ep.baseline_length * 0.35))
                and (tx.status_code or 0) < 400
            ):
                anomaly_triggered = True
                delta["anomalies"] += self._add_anomaly_locked(
                    "length_jump",
                    ep_key,
                    f"body len {ep.baseline_length} -> {tx.body_length}",
                    tx.down_artifact_id,
                    call_seq,
                )

            for err_ind in tx.error_indicators:
                anomaly_triggered = True
                delta["anomalies"] += self._add_anomaly_locked(
                    "error_indicator",
                    ep_key,
                    err_ind,
                    tx.down_artifact_id,
                    call_seq,
                )

            # Principals (cookies / JWT metadata)
            for cname in list(tx.set_cookie_names) + list(tx.cookie_names):
                pkey = f"cookie:{cname}"
                if pkey not in self.principals:
                    self.principals[pkey] = PrincipalNode(
                        key=pkey,
                        kind="cookie",
                        label=cname,
                        verified=cname in tx.set_cookie_names,
                        last_seen_call=call_seq,
                    )
                    delta["principals"] += 1
                else:
                    self.principals[pkey].last_seen_call = max(self.principals[pkey].last_seen_call, call_seq)
                    if cname in tx.set_cookie_names:
                        self.principals[pkey].verified = True
            if tx.jwt_meta:
                jkey = f"jwt:{tx.jwt_meta.get('alg', '?')}:{','.join(tx.jwt_meta.get('claim_keys', [])[:4])}"
                if jkey not in self.principals:
                    self.principals[jkey] = PrincipalNode(
                        key=jkey,
                        kind="jwt",
                        label=jkey,
                        meta=dict(tx.jwt_meta),
                        verified=tx.status_code in {200, 201, 204},
                        last_seen_call=call_seq,
                    )
                    delta["principals"] += 1

            # Coverage cells driven automatically from real wire categories
            outcome = "anomaly" if anomaly_triggered else "no_signal"
            for cat in tx.test_categories or ["surface_probe"]:
                ckey = f"{ep_key} :: {cat}"
                cell = self.coverage.get(ckey)
                if cell is None:
                    self.coverage[ckey] = CoverageCell(
                        key=ckey,
                        endpoint=ep_key,
                        category=cat,
                        outcome=outcome,
                        attempts=1,
                        last_call=call_seq,
                        artifact_id=tx.down_artifact_id,
                    )
                    delta["coverage"] += 1
                else:
                    cell.attempts += 1
                    cell.last_call = max(cell.last_call, call_seq)
                    if outcome == "anomaly" and cell.outcome == "no_signal":
                        cell.outcome = "anomaly"
                        cell.artifact_id = tx.down_artifact_id or cell.artifact_id

            # Seed newly discovered routes/forms as discovered_only endpoints
            for dpath in list(tx.discovered_paths) + list(tx.discovered_js_endpoints):
                np = normalize_http_path(dpath)
                dkey = f"{host_port} GET {np}"
                if dkey not in self.endpoints and len(self.endpoints) < MAX_ENDPOINTS:
                    self.endpoints[dkey] = EndpointNode(
                        key=dkey,
                        host=tx.host,
                        port=tx.port,
                        method="GET",
                        path=np,
                        discovered_only=True,
                        last_seen_call=call_seq,
                    )
                    delta["endpoints"] += 1
            for form in tx.discovered_forms:
                fmethod = str(form.get("method") or "POST").upper()
                fpath = normalize_http_path(str(form.get("action") or "/"))
                fkey = f"{host_port} {fmethod} {fpath}"
                fnode = self.endpoints.get(fkey)
                if fnode is None and len(self.endpoints) < MAX_ENDPOINTS:
                    fnode = EndpointNode(
                        key=fkey,
                        host=tx.host,
                        port=tx.port,
                        method=fmethod,
                        path=fpath,
                        discovered_only=True,
                        last_seen_call=call_seq,
                    )
                    self.endpoints[fkey] = fnode
                    delta["endpoints"] += 1
                if fnode is not None:
                    for fld in form.get("fields") or []:
                        if fld not in fnode.body_params and len(fnode.body_params) < 24:
                            fnode.body_params.append(str(fld)[:64])

            self.version += 1
            self._trim_locked()
            return delta

    def _add_anomaly_locked(
        self, kind: str, endpoint: str, detail: str, artifact_id: str | None, call: int
    ) -> int:
        sig = f"{kind}|{endpoint}|{detail[:80]}"
        if sig in self._anomaly_keys:
            return 0
        self._anomaly_keys.add(sig)
        self.anomalies.append(
            AnomalyRecord(
                kind=kind,
                endpoint=endpoint,
                detail=detail[:160],
                artifact_id=artifact_id,
                call=call,
            )
        )
        return 1

    def add_hypothesis(
        self,
        *,
        hypothesis_id: str,
        category: str,
        target: str,
        statement: str,
        worker_id: str = "",
        status: str = "open",
        call: int = 0,
    ) -> HypothesisRecord:
        with self._lock:
            rec = HypothesisRecord(
                hypothesis_id=str(hypothesis_id)[:40],
                category=str(category)[:40],
                target=str(target)[:160],
                statement=str(statement)[:240],
                status=status,
                worker_id=worker_id,
                updated_call=call,
            )
            self.hypotheses[rec.hypothesis_id] = rec
            self.version += 1
            self._trim_locked()
            return rec

    def update_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: str,
        evidence_refs: list[str] | None = None,
        call: int = 0,
    ) -> None:
        with self._lock:
            rec = self.hypotheses.get(hypothesis_id)
            if rec is None:
                return
            rec.status = status
            rec.updated_call = max(rec.updated_call, call)
            for ref in evidence_refs or []:
                if ref and ref not in rec.evidence_refs and len(rec.evidence_refs) < 12:
                    rec.evidence_refs.append(str(ref))
            self.version += 1

    def add_foothold(
        self,
        *,
        kind: str,
        target: str,
        summary: str,
        script_path: str = "",
        artifact_id: str | None = None,
        verified: bool = False,
        call: int = 0,
    ) -> None:
        clean_kind = str(kind or "foothold").strip()[:40] or "foothold"
        clean_target = str(target or "").strip()[:140]
        clean_summary = str(summary or "").strip()[:220]
        clean_script = str(script_path or "").strip()[:160]
        if not clean_target and not clean_summary:
            return
        dedupe_key = (clean_kind.lower(), clean_target.lower())
        with self._lock:
            for existing in self.footholds:
                if (existing.kind.lower(), existing.target.lower()) == dedupe_key:
                    existing.verified = bool(existing.verified or verified)
                    if clean_summary and (verified or len(clean_summary) > len(existing.summary)):
                        existing.summary = clean_summary
                    if clean_script and not existing.script_path:
                        existing.script_path = clean_script
                    if artifact_id and not existing.artifact_id:
                        existing.artifact_id = artifact_id
                    existing.call = max(existing.call, call)
                    self.version += 1
                    return
            self.footholds.append(
                FootholdRecord(
                    kind=clean_kind,
                    target=clean_target,
                    summary=clean_summary,
                    script_path=clean_script,
                    artifact_id=artifact_id,
                    verified=bool(verified),
                    call=call,
                )
            )
            self.version += 1
            self._trim_locked()

    def actionable_anomalies(self, *, limit: int = 8) -> list[dict[str, Any]]:
        """Rank deterministic anomalies most worthy of reproduction and PoC verification."""
        priority_kinds = {
            "error_trace": 100,
            "server_error_5xx": 90,
            "status_flip": 85,
            "length_jump": 75,
            "auth_header_diff": 70,
        }
        with self._lock:
            ranked: list[tuple[tuple[int, int, int], AnomalyRecord]] = []
            for an in self.anomalies:
                has_art = 1 if an.artifact_id else 0
                is_current = 0 if an.detail.startswith("[prior_run]") else 1
                kind_score = priority_kinds.get(an.kind, 60)
                ranked.append(((is_current, has_art, kind_score + an.call), an))
            ranked.sort(key=lambda pair: pair[0], reverse=True)
            return [an.to_dict() for _, an in ranked[: max(1, int(limit))]]

    def seed_from_prior(
        self,
        prior_data: dict[str, Any],
        *,
        current_target: str | None = None,
    ) -> dict[str, int]:
        """Deterministically inherit prior-run topology/surfaces without stale secrets or flags."""
        if not isinstance(prior_data, dict):
            return {"hosts": 0, "services": 0, "endpoints": 0, "anomalies": 0, "footholds": 0}
        prior = AttackGraph.from_dict(prior_data)
        seeded = {"hosts": 0, "services": 0, "endpoints": 0, "anomalies": 0, "footholds": 0}
        with self._lock:
            for k, v in prior.technologies.items():
                if k and k not in self.technologies:
                    self.technologies[k] = v
            for host_key, hnode in prior.hosts.items():
                if not host_key:
                    continue
                if host_key not in self.hosts:
                    self.hosts[host_key] = HostNode(
                        host=hnode.host,
                        ports=list(hnode.ports)[:16],
                        source="prior_run",
                        first_seen_call=0,
                        last_seen_call=0,
                    )
                    seeded["hosts"] += 1
                else:
                    cur = self.hosts[host_key]
                    for p in hnode.ports:
                        if p not in cur.ports:
                            cur.ports.append(p)
            for skey, snode in prior.services.items():
                if skey and skey not in self.services:
                    self.services[skey] = ServiceNode(
                        key=snode.key,
                        host=snode.host,
                        port=snode.port,
                        protocol=snode.protocol,
                        banner=snode.banner,
                        first_seen_call=0,
                        last_seen_call=0,
                    )
                    seeded["services"] += 1
            for ekey, enode in prior.endpoints.items():
                if ekey and ekey not in self.endpoints:
                    self.endpoints[ekey] = EndpointNode(
                        key=enode.key,
                        host=enode.host,
                        port=enode.port,
                        method=enode.method,
                        path=enode.path,
                        query_params=list(enode.query_params)[:16],
                        body_params=list(enode.body_params)[:16],
                        statuses=list(enode.statuses)[:6],
                        auth_boundary=enode.auth_boundary,
                        discovered_only=True,
                        hits=0,
                        last_seen_call=0,
                    )
                    seeded["endpoints"] += 1
            for an in prior.anomalies[-10:]:
                detail = an.detail if an.detail.startswith("[prior_run]") else f"[prior_run] {an.detail}"
                sig = f"{an.kind}|{an.endpoint}|{detail[:80]}"
                if sig not in self._anomaly_keys:
                    self._anomaly_keys.add(sig)
                    self.anomalies.append(
                        AnomalyRecord(
                            kind=an.kind,
                            endpoint=an.endpoint,
                            detail=detail[:200],
                            artifact_id=None,
                            call=0,
                        )
                    )
                    seeded["anomalies"] += 1
            for fh in prior.footholds[-6:]:
                if not fh.verified:
                    continue
                dedupe_key = (fh.kind.lower(), fh.target.lower())
                if any((x.kind.lower(), x.target.lower()) == dedupe_key for x in self.footholds):
                    continue
                summary = fh.summary if fh.summary.startswith("[prior_run]") else f"[prior_run] {fh.summary}"
                self.footholds.append(
                    FootholdRecord(
                        kind=fh.kind,
                        target=fh.target,
                        summary=summary[:220],
                        script_path="",
                        artifact_id=None,
                        verified=False,
                        call=0,
                    )
                )
                seeded["footholds"] += 1
            for hyp in prior.hypotheses.values():
                if hyp.status == "exhausted" and hyp.hypothesis_id:
                    pid = f"prior-{hyp.hypothesis_id}"
                    if pid not in self.hypotheses:
                        self.hypotheses[pid] = HypothesisRecord(
                            hypothesis_id=pid,
                            category=hyp.category,
                            target=hyp.target,
                            statement=f"[prior_unproven] {hyp.statement}"[:220],
                            worker_id="",
                            status="prior_unproven",
                            updated_call=0,
                        )
            if current_target:
                from urllib.parse import urlsplit

                sp = urlsplit(current_target)
                if sp.hostname:
                    port = sp.port or (443 if sp.scheme == "https" else 80)
                    cur_h = self.hosts.get(sp.hostname)
                    if cur_h is None:
                        self.hosts[sp.hostname] = HostNode(
                            host=sp.hostname,
                            ports=[port],
                            source="target_spec",
                        )
                    elif port not in cur_h.ports:
                        cur_h.ports.append(port)
            self.version += 1
            self._trim_locked()
        return seeded

    def record_worker_summary(self, summary: WorkerSummaryRecord) -> None:
        with self._lock:
            self.worker_summaries.append(summary)
            self.version += 1
            self._trim_locked()

    def untested_surfaces(self, *, limit: int = 12) -> list[dict[str, Any]]:
        """Rank highest-priority untested endpoints and (endpoint, category) pairs."""
        with self._lock:
            out: list[tuple[int, dict[str, Any]]] = []
            for ep in self.endpoints.values():
                if ep.discovered_only:
                    prio = 100 + len(ep.body_params) * 10 + len(ep.query_params) * 8
                    out.append((prio, {"endpoint": ep.key, "category": "initial_visit", "reason": "discovered_unvisited"}))
                    continue
                tested_cats = {
                    cell.category for cell in self.coverage.values() if cell.endpoint == ep.key
                }
                has_params = bool(ep.query_params or ep.body_params)
                for cat in _DEFAULT_TEST_CLASSES:
                    if cat in tested_cats:
                        continue
                    if cat in {"param_interaction", "query_syntax_check", "template_syntax_check"} and not has_params:
                        continue
                    if cat == "authenticated_check" and not (ep.auth_boundary or self.principals):
                        continue
                    prio = 50 + (20 if ep.auth_boundary else 0) + (15 if has_params else 0)
                    out.append((prio, {"endpoint": ep.key, "category": cat, "reason": "untested_matrix_cell"}))
            out.sort(key=lambda pair: (-pair[0], pair[1]["endpoint"], pair[1]["category"]))
            return [item for _, item in out[: max(1, int(limit))]]

    def progress_score(self) -> dict[str, Any]:
        """Objective, non-text-based progress metrics for scheduler & early stop."""
        with self._lock:
            visited_eps = sum(1 for e in self.endpoints.values() if not e.discovered_only)
            param_eps = sum(1 for e in self.endpoints.values() if e.query_params or e.body_params)
            auth_eps = sum(1 for e in self.endpoints.values() if e.auth_boundary)
            anomaly_cells = sum(1 for c in self.coverage.values() if c.outcome in {"anomaly", "confirmed"})
            verified_footholds = sum(1 for f in self.footholds if f.verified)
            score = (
                self.flags_accepted * 1000
                + verified_footholds * 250
                + len(self.anomalies) * 40
                + anomaly_cells * 30
                + len(self.principals) * 25
                + auth_eps * 20
                + param_eps * 15
                + visited_eps * 5
                + len(self.coverage) * 3
            )
            return {
                "score": int(score),
                "flags_accepted": self.flags_accepted,
                "hosts": len(self.hosts),
                "endpoints": len(self.endpoints),
                "visited_endpoints": visited_eps,
                "principals": len(self.principals),
                "coverage_cells": len(self.coverage),
                "anomalies": len(self.anomalies),
                "footholds": len(self.footholds),
                "verified_footholds": verified_footholds,
                "unverified_footholds": len(self.footholds) - verified_footholds,
                "hypotheses": len(self.hypotheses),
            }

    def _trim_locked(self) -> None:
        if len(self.hosts) > MAX_HOSTS:
            keep = sorted(self.hosts, key=lambda k: self.hosts[k].last_seen_call)[-MAX_HOSTS:]
            self.hosts = {k: self.hosts[k] for k in keep}
        if len(self.services) > MAX_SERVICES:
            keep = sorted(self.services, key=lambda k: self.services[k].last_seen_call)[-MAX_SERVICES:]
            self.services = {k: self.services[k] for k in keep}
        if len(self.endpoints) > MAX_ENDPOINTS:
            keep = sorted(
                self.endpoints,
                key=lambda k: (
                    bool(self.endpoints[k].query_params or self.endpoints[k].body_params),
                    self.endpoints[k].auth_boundary,
                    self.endpoints[k].last_seen_call,
                ),
            )[-MAX_ENDPOINTS:]
            self.endpoints = {k: self.endpoints[k] for k in keep}
        if len(self.principals) > MAX_PRINCIPALS:
            keep = sorted(self.principals, key=lambda k: (self.principals[k].verified, self.principals[k].last_seen_call))[-MAX_PRINCIPALS:]
            self.principals = {k: self.principals[k] for k in keep}
        if len(self.coverage) > MAX_COVERAGE:
            keep = sorted(
                self.coverage,
                key=lambda k: (self.coverage[k].outcome != "no_signal", self.coverage[k].last_call),
            )[-MAX_COVERAGE:]
            self.coverage = {k: self.coverage[k] for k in keep}
        if len(self.anomalies) > MAX_ANOMALIES:
            self.anomalies = self.anomalies[-MAX_ANOMALIES:]
        if len(self.footholds) > MAX_FOOTHOLDS:
            self.footholds = self.footholds[-MAX_FOOTHOLDS:]
        if len(self.hypotheses) > MAX_HYPOTHESES:
            keep = sorted(
                self.hypotheses,
                key=lambda k: (self.hypotheses[k].status in {"open", "running", "supported"}, self.hypotheses[k].updated_call),
            )[-MAX_HYPOTHESES:]
            self.hypotheses = {k: self.hypotheses[k] for k in keep}
        if len(self.worker_summaries) > MAX_WORKER_SUMMARIES:
            self.worker_summaries = self.worker_summaries[-MAX_WORKER_SUMMARIES:]

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 1,
                "version": self.version,
                "profile": self.profile,
                "phase": self.phase,
                "calls_observed": self.calls_observed,
                "flags_accepted": self.flags_accepted,
                "flags_total": self.flags_total,
                "technologies": dict(self.technologies),
                "hosts": [n.to_dict() for n in self.hosts.values()],
                "services": [n.to_dict() for n in self.services.values()],
                "endpoints": [n.to_dict() for n in self.endpoints.values()],
                "principals": [n.to_dict() for n in self.principals.values()],
                "coverage": [n.to_dict() for n in self.coverage.values()],
                "anomalies": [n.to_dict() for n in self.anomalies],
                "footholds": [n.to_dict() for n in self.footholds],
                "hypotheses": [n.to_dict() for n in self.hypotheses.values()],
                "worker_summaries": [n.to_dict() for n in self.worker_summaries],
            }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AttackGraph":
        g = cls(
            profile=str(data.get("profile") or "unknown"),
            phase=str(data.get("phase") or "recon"),
        )
        g.version = int(data.get("version") or 0)
        g.calls_observed = int(data.get("calls_observed") or 0)
        g.flags_accepted = int(data.get("flags_accepted") or 0)
        g.flags_total = int(data.get("flags_total") or 0)
        g.technologies = {str(k): str(v) for k, v in dict(data.get("technologies") or {}).items()}
        for item in data.get("hosts") or []:
            node = HostNode.from_dict(item)
            if node.host:
                g.hosts[node.host] = node
        for item in data.get("services") or []:
            node = ServiceNode.from_dict(item)
            if node.key:
                g.services[node.key] = node
        for item in data.get("endpoints") or []:
            node = EndpointNode.from_dict(item)
            if node.key:
                g.endpoints[node.key] = node
        for item in data.get("principals") or []:
            node = PrincipalNode.from_dict(item)
            if node.key:
                g.principals[node.key] = node
        for item in data.get("coverage") or []:
            cell = CoverageCell.from_dict(item)
            if cell.key:
                g.coverage[cell.key] = cell
        g.anomalies = [AnomalyRecord.from_dict(x) for x in (data.get("anomalies") or [])]
        g._anomaly_keys = {f"{a.kind}|{a.endpoint}|{a.detail[:80]}" for a in g.anomalies}
        g.footholds = [FootholdRecord.from_dict(x) for x in (data.get("footholds") or [])]
        for item in data.get("hypotheses") or []:
            hyp = HypothesisRecord.from_dict(item)
            if hyp.hypothesis_id:
                g.hypotheses[hyp.hypothesis_id] = hyp
        g.worker_summaries = [WorkerSummaryRecord.from_dict(x) for x in (data.get("worker_summaries") or [])]
        return g
