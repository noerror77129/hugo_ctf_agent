"""Derived, conservative task reviews and asset views over the blackboard.

These projections do not promote model statements or grant network scope.
"""
from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from .contracts import FactKind, IntentRecord, TaskOutcome, TaskRecord
from .progress import request_endpoint
from .redaction import redact_text


class AttemptEvidence(BaseModel):
    action_id: str
    tool_id: str
    condition_hash: str
    endpoint: str = ""
    action_status: str
    tool_status: str | None = None
    failure_class: str | None = None
    error_code: str | None = None
    target_status: int | None = None
    same_arguments_previous: int = 0
    evidence_refs: list[str] = Field(default_factory=list)
    observation_sources: list[str] = Field(default_factory=list)
    complete: bool = False
    issues: list[str] = Field(default_factory=list)


class TaskReview(BaseModel):
    schema_version: int = 1
    task_id: str
    intent_id: str
    hypothesis: str | None = None
    objective: str
    intent_status: str
    stop_reason: str
    attempts: list[AttemptEvidence] = Field(default_factory=list)
    fact_ids: list[str] = Field(default_factory=list)
    fact_checks: list[dict[str, Any]] = Field(default_factory=list)
    branch_notes: list[dict[str, Any]] = Field(default_factory=list)
    # The conclusion is the state of the intent, not a model assertion that
    # the underlying hypothesis was proved or disproved.
    conclusion: str
    unresolved: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)


def review_task(board: Any, task: TaskRecord, outcome: TaskOutcome,
                intent: IntentRecord) -> TaskReview:
    run = board.get_run(task.run_id)
    attempts: list[AttemptEvidence] = []
    prior_by_key: dict[tuple[str, str], int] = {}
    for row in board.list_actions(task.run_id):
        key = (str(row['tool_id']), str(row.get('idempotency_key') or ''))
        prior_count = prior_by_key.get(key, 0) if key[1] else 0
        if key[1]:
            prior_by_key[key] = prior_count + 1
        if row['task_id'] != task.task_id:
            continue
        try:
            args = json.loads(row.get('arguments_json') or '{}')
            result = json.loads(row.get('result_json') or '{}')
        except (ValueError, TypeError):
            args, result = {}, {}
        if not isinstance(args, dict):
            args = {}
        if not isinstance(result, dict):
            result = {}
        metadata = result.get('metadata') if isinstance(result.get('metadata'), dict) else {}
        raw_refs = result.get('artifact_refs') if isinstance(result.get('artifact_refs'), list) else []
        refs: list[str] = []
        sources: list[str] = []
        issues: list[str] = []
        for item in raw_refs:
            ref_id = item.get('artifact_id') if isinstance(item, dict) else None
            if not isinstance(ref_id, str):
                issues.append('invalid_artifact_reference')
                continue
            try:
                ref = board.get_artifact_ref(ref_id)
                if (ref.run_id != task.run_id or ref.instance_id != run.instance_id
                        or ref.source_action_id != row['action_id']):
                    issues.append('artifact_provenance_mismatch')
                    continue
                # This read checks both the controlled path and the content hash.
                board.read_artifact(ref_id, run_id=task.run_id, limit_bytes=0)
                refs.append(ref_id)
                sources.append(ref.observation_source.value)
                if not ref.raw_complete:
                    issues.append('artifact_incomplete')
            except Exception:
                issues.append('artifact_unavailable_or_corrupt')
        complete = bool(result.get('raw_complete')) and bool(refs) and not issues
        if refs and not result.get('raw_complete'):
            issues.append('result_incomplete')
        if result.get('status') == 'ok' and not refs:
            issues.append('successful_result_without_raw_artifact')
        endpoint = str(args.get('url') or '')
        try:
            endpoint = request_endpoint(endpoint) if endpoint else ''
        except (ValueError, TypeError):
            endpoint = ''
        status = metadata.get('status_code', metadata.get('target_status'))
        attempts.append(AttemptEvidence(
            action_id=str(row['action_id']), tool_id=str(row['tool_id']),
            condition_hash=str(row.get('idempotency_key') or ''),
            endpoint=redact_text(endpoint), action_status=str(row.get('status') or ''),
            tool_status=result.get('status'), failure_class=row.get('failure_class'),
            error_code=result.get('error_code'),
            target_status=status if isinstance(status, int) and not isinstance(status, bool) else None,
            same_arguments_previous=prior_count,
            evidence_refs=refs, observation_sources=list(dict.fromkeys(sources)),
            complete=complete, issues=list(dict.fromkeys(issues)),
        ))
    facts = board.facts_for_task(task.run_id, task.task_id, intent.intent_id)
    fact_checks = []
    for fact in facts[-20:]:
        available = []
        for ref_id in fact.evidence_refs:
            try:
                ref = board.get_artifact_ref(ref_id)
                if ref.run_id != task.run_id or ref.instance_id != run.instance_id:
                    continue
                board.read_artifact(ref_id, run_id=task.run_id, limit_bytes=0)
                available.append(ref_id)
            except Exception:
                continue
        fact_checks.append({
            'fact_id': fact.fact_id, 'status': fact.status.value,
            'available_refs': available, 'declared_refs': len(fact.evidence_refs),
            'note': 'reference integrity does not prove the fact',
        })
    issues = []
    if not attempts:
        issues.append('no_recorded_attempts')
    if any(item.issues for item in attempts):
        issues.append('observation_provenance_needs_review')
    if not facts:
        issues.append('no_linked_typed_facts')
    if any(not item['available_refs'] for item in fact_checks):
        issues.append('fact_without_available_artifact')
    if outcome.invalid_branch_notes:
        issues.append('invalid_branch_notes')
    if not outcome.branch_notes:
        issues.append('no_structured_branch_notes')
    allowed_refs = ({ref for item in attempts for ref in item.evidence_refs}
                    | {item.action_id for item in attempts})
    branch_notes = []
    for note in outcome.branch_notes:
        if not note.evidence_refs or not set(note.evidence_refs).issubset(allowed_refs):
            issues.append('branch_note_without_current_task_evidence')
            continue
        branch_notes.append({
            'hypothesis': redact_text(note.hypothesis),
            'observation': redact_text(note.observation),
            'conclusion': redact_text(note.conclusion),
            'uncertainty': redact_text(note.uncertainty),
            'evidence_refs': note.evidence_refs,
            'status': 'model_proposed',
        })
    # Failed/expired intents do not mean the hypothesis was disproved.
    conclusion = ('expected_fact_recorded' if intent.status.value == 'done'
                  else 'hypothesis_unresolved')
    return TaskReview(
        task_id=task.task_id, intent_id=intent.intent_id,
        hypothesis=redact_text(intent.hypothesis or '')[:1000] or None,
        objective=redact_text(intent.objective)[:1000], intent_status=intent.status.value,
        stop_reason=outcome.stop_reason, attempts=attempts,
        fact_ids=[f.fact_id for f in facts][-20:], fact_checks=fact_checks,
        conclusion=conclusion,
        branch_notes=branch_notes,
        unresolved=[] if conclusion == 'expected_fact_recorded' else
            ['The task did not establish its expected fact; the hypothesis is not automatically refuted.'],
        issues=issues,
    )


def review_plan(board: Any, run_id: str, decision: Any, snapshot: Any) -> dict[str, Any]:
    """Report verifiable grounding only; semantic relevance remains unknown."""
    visible = {
        item.get('fact_id')
        for section in ('facts', 'frontier')
        for item in (snapshot.fact_graph.get(section) or [])
        if isinstance(item, dict)
    }
    citations = []
    for fact_id in decision.from_fact_ids:
        fact = board.get_fact(fact_id)
        citations.append({
            'fact_id': fact_id,
            'status': fact.status.value if fact is not None and fact.run_id == run_id else 'missing_or_outside_run',
            'visible_in_fact_graph': fact_id in visible,
        })
    issues = []
    if any(item['status'] in {'missing_or_outside_run', 'refuted'} for item in citations):
        issues.append('invalid_or_refuted_fact_reference')
    if any(not item['visible_in_fact_graph'] for item in citations):
        issues.append('cited_fact_not_visible_in_graph_snapshot')
    return {
        'decision_id': decision.decision_id,
        'citations': citations,
        'issues': issues,
        'semantic_relevance': 'unknown',
        'note': 'Citation checks do not establish that a plan correctly uses evidence.',
    }


def compact_review(review: dict[str, Any]) -> dict[str, Any]:
    """Bound the handoff without changing the persisted review event."""
    attempts = review.get('attempts') or []
    notes = review.get('branch_notes') or []
    return {
        **review,
        'hypothesis': str(review.get('hypothesis') or '')[:300],
        'objective': str(review.get('objective') or '')[:300],
        'attempts': attempts[-6:],
        'attempts_omitted': max(0, len(attempts) - 6),
        'branch_notes': [
            {key: (value[:300] if isinstance(value, str) else value)
             for key, value in note.items()}
            for note in notes[-2:]
        ],
        'branch_notes_omitted': max(0, len(notes) - 2),
    }


def asset_view(board: Any, run_id: str, *, limit: int = 30) -> dict[str, Any]:
    """Bounded read-only projection. Edges are associations, not access grants."""
    kinds = {FactKind.HOST, FactKind.SERVICE, FactKind.ENDPOINT, FactKind.CONTRACT,
             FactKind.CREDENTIAL, FactKind.SESSION, FactKind.PRIMITIVE}
    facts = board.list_facts(run_id, kinds=list(kinds), limit=limit + 1, newest=True)
    selected = facts[-limit:]
    nodes = []
    for fact in selected:
        data = fact.data or {}
        safe = {key: data[key] for key in ('host', 'port', 'origin', 'path', 'method', 'status', 'cookie_names', 'field_names') if key in data}
        if isinstance(safe.get('origin'), str):
            safe['origin'] = request_endpoint(safe['origin'])
        nodes.append({'fact_id': fact.fact_id, 'kind': fact.kind.value,
                      'label': redact_text(fact.title), 'status': fact.status.value,
                      'data': safe, 'evidence_refs': fact.evidence_refs[-3:],
                      'source_action_id': fact.source_action_id,
                      'verification_note': (
                          'existing heuristic status; independently validate the specific claim'
                          if fact.kind in {FactKind.CREDENTIAL, FactKind.SESSION, FactKind.CONTRACT}
                          else None
                      )})
    # Shared source action is a provenance association only; no reachability,
    # credential validity, or authorization is inferred from it.
    groups: dict[str, list[str]] = {}
    for node in nodes:
        if node['source_action_id']:
            groups.setdefault(node['source_action_id'], []).append(node['fact_id'])
    edges = [{'source_action_id': action, 'fact_ids': ids[:10],
              'relation': 'observed_in_same_action'}
             for action, ids in groups.items() if len(ids) > 1][-15:]
    hosts = [node for node in nodes if node['kind'] == 'host']
    for service in (node for node in nodes if node['kind'] == 'service'):
        host_name = str(service['data'].get('host') or '').lower()
        for host in hosts:
            if not host_name or host_name != str(host['data'].get('host') or '').lower():
                continue
            shared = sorted(set(service['evidence_refs']) & set(host['evidence_refs']))
            if shared:
                edges.append({
                    'relation': 'service_mentions_host',
                    'from_fact_id': service['fact_id'],
                    'to_fact_id': host['fact_id'],
                    'evidence_refs': shared,
                    'status': 'association_only',
                })
    return {'nodes': nodes, 'associations': edges,
            'omitted_at_least': max(0, len(facts) - len(selected)),
            'note': 'Associations do not establish reachability, authentication, or authorization.'}
