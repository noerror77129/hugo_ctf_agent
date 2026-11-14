"""Derived opportunities from plugin contracts and current-run evidence."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .contracts import (
    ExperimentCheckpoint, Fact, FactKind, FactStatus, Opportunity, Run, ToolSpec,
)
from .jsonutil import canonical_json, sha256_hex


def build_opportunities(
    run: Run, facts: Iterable[Fact], specs: Iterable[ToolSpec],
    experiments: Iterable[ExperimentCheckpoint] = (),
) -> list[Opportunity]:
    # Group alternative tools for the same purpose; tools declare applicability
    # themselves. Adding a plugin never requires a runner dispatch branch.
    specs = tuple(specs)
    groups: dict[tuple[str, str, FactKind], Opportunity] = {}
    for fact in facts:
        if fact.run_id != run.run_id or fact.status == FactStatus.REFUTED:
            continue
        if fact.kind == FactKind.FLAG:
            continue
        for spec in specs:
            plan = spec.planning
            if plan is None or fact.kind not in plan.consumes:
                continue
            if plan.requires_verified and fact.status != FactStatus.VERIFIED:
                continue
            if (fact.kind == FactKind.ENDPOINT
                    and str(fact.data.get("status")) in {"404", "410"}
                    and not plan.accepts_negative_endpoints):
                continue
            key = (fact.fact_id, plan.purpose, plan.produces)
            if key not in groups:
                identity = sha256_hex(canonical_json([fact.fact_id, plan.purpose, plan.produces.value]))
                groups[key] = Opportunity(
                    opportunity_id=f"opp-{identity[:20]}",
                    from_fact_ids=[fact.fact_id],
                    purpose=plan.purpose,
                    expected_fact_kind=plan.produces,
                    capability_ids=[],
                    reason="current-run fact satisfies plugin input contract",
                    estimated_calls=plan.estimated_calls,
                    evidence_refs=fact.evidence_refs[-3:],
                    source={
                        "kind": fact.kind.value, "title": fact.title,
                        "data": {key: value for key, value in fact.data.items()
                                 if key in {"url", "origin", "host", "port", "status", "method", "content_type"}},
                    },
                )
            candidate = groups[key]
            if plan.requires_raw_tcp and not run.scope.allow_raw_tcp:
                if not candidate.capability_ids:
                    candidate.status = "blocked"
                    candidate.reason = "raw TCP is not enabled in the current scope"
                continue
            if plan.requires_artifact and not fact.evidence_refs:
                if not candidate.capability_ids:
                    candidate.status = "blocked"
                    candidate.reason = "no source artifact is available"
                continue
            candidate.capability_ids.append(spec.tool_id)
            candidate.status = "available"
            candidate.reason = "current-run fact satisfies plugin input contract"
            candidate.estimated_calls = min(candidate.estimated_calls, plan.estimated_calls)
    history: dict[str, list[ExperimentCheckpoint]] = defaultdict(list)
    for experiment in experiments:
        if experiment.run_id == run.run_id and experiment.instance_id == run.instance_id:
            history[experiment.opportunity_id or ""].append(experiment)
    for candidate in groups.values():
        attempted = history[candidate.opportunity_id]
        candidate.attempts = sum(len(item.slices) for item in attempted)
        if candidate.status != "blocked" and attempted:
            candidate.status = (
                "completed" if any(s.acceptance_met for e in attempted for s in e.slices)
                else "attempted"
            )
            candidate.reason = "see experiment slices; completion applies only to this opportunity"
    # First exposure is allocated by purpose before taking a second item of
    # that purpose. A flood of HTTP facts cannot hide every other capability.
    buckets: dict[str, list[Opportunity]] = defaultdict(list)
    for candidate in sorted(
        groups.values(),
        key=lambda item: (
            {"available": 0, "attempted": 1, "blocked": 2, "completed": 3}[item.status],
            item.attempts, item.estimated_calls, item.opportunity_id,
        ),
    ):
        buckets[candidate.purpose].append(candidate)
    result: list[Opportunity] = []
    while buckets:
        for purpose in list(buckets):
            result.append(buckets[purpose].pop(0))
            if not buckets[purpose]:
                del buckets[purpose]
    return result
