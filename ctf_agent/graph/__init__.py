"""Wire-level derived AttackGraph for V4 multi-agent orchestration.

This package has zero imports from ``blackboard``, ``core``, ``models``,
``platform``, ``policy``, or ``tools`` so it can be shared cleanly across
layers without violating dependency direction contracts.

All graph state is strictly a *derived advisory view* — flag extraction and
submission always remain exclusively on complete raw observations in host code.
"""
from __future__ import annotations

from .model import (
    AnomalyRecord,
    AttackGraph,
    CoverageCell,
    EndpointNode,
    FootholdRecord,
    HostNode,
    HypothesisRecord,
    PrincipalNode,
    ServiceNode,
    WorkerSummaryRecord,
)
from .views import render_orchestrator_view, render_worker_brief
from .wire import (
    WireTransaction,
    build_wire_transaction_from_http,
    normalize_http_path,
    parse_http_response_surface,
    parse_http_wire_pair,
)

__all__ = [
    "AnomalyRecord",
    "AttackGraph",
    "CoverageCell",
    "EndpointNode",
    "FootholdRecord",
    "HostNode",
    "HypothesisRecord",
    "PrincipalNode",
    "ServiceNode",
    "WireTransaction",
    "WorkerSummaryRecord",
    "build_wire_transaction_from_http",
    "normalize_http_path",
    "parse_http_response_surface",
    "parse_http_wire_pair",
    "render_orchestrator_view",
    "render_worker_brief",
]
