"""Program-side task postcondition verification.

This module answers the three questions a closed loop needs after a task:

1. What did the result prove?  Only complete target/artifact-backed facts and
   marker hits count; model summaries do not.
2. Is the task complete?  The task's expected fact kind and required markers
   must be met by evidence produced during this task.
3. What can the next round rely on?  The proven fact ids and explicit missing
   conditions, not the executor's prose.

The verifier is deliberately conservative: it can return a weak contract for
legacy tasks that declare no expected kind/marker, but it never lets a summary
or an unverified model fact satisfy a declared postcondition.
"""
from __future__ import annotations

from typing import Any, Iterable

from ..contracts import (
    Fact,
    FactKind,
    FactStatus,
    ObservationSource,
    Run,
    TaskContractResult,
    TaskDecision,
    TaskOutcome,
    TaskRecord,
)
from ..timeutil import utc_now

TARGET_SOURCES = {
    ObservationSource.TARGET_DIRECT,
    ObservationSource.TARGET_SCRIPT,
    ObservationSource.ARTIFACT,
}
# These kinds are useful as soon as they are observed; semantic kinds such as
# credential/session/contract/primitive need the verifier's verified status.
DIRECT_KINDS = {
    FactKind.ENDPOINT,
    FactKind.SERVICE,
    FactKind.HOST,
    FactKind.LOOT,
    FactKind.FLAG,
}
_MAX_MARKER_BYTES = 2 * 1024 * 1024


def _artifact_ids_for_task(
    board: Any, task: TaskRecord, produced: Iterable[Fact],
    explicit: list[str] | None,
) -> list[str]:
    ids: list[str] = list(explicit or [])
    try:
        for row in board.list_actions(task.run_id):
            if row.get("task_id") != task.task_id:
                continue
            ids.extend(board.artifact_ids_for_action(str(row["action_id"])))
    except Exception:
        pass
    for fact in produced:
        ids.extend(fact.evidence_refs)
    return list(dict.fromkeys(item for item in ids if item))


def _marker_hits(board: Any, run_id: str, artifact_ids: list[str],
                 markers: list[str]) -> tuple[list[str], list[str]]:
    hits: list[str] = []
    searched: list[str] = []
    if not markers:
        return hits, searched
    for artifact_id in artifact_ids:
        try:
            ref = board.get_artifact_ref(artifact_id)
        except Exception:
            continue
        if ref.observation_source not in TARGET_SOURCES:
            continue
        if not ref.raw_complete or ref.truncated:
            continue
        try:
            raw = board.read_artifact(
                artifact_id,
                run_id=run_id,
                limit_bytes=min(int(ref.size_bytes), _MAX_MARKER_BYTES),
            )
        except Exception:
            continue
        searched.append(artifact_id)
        text = raw.decode("latin-1", errors="replace")
        for marker in markers:
            if marker and marker in text and marker not in hits:
                hits.append(marker)
    return hits, searched


def verify_task_contract(
    *,
    board: Any,
    run: Run,
    task: TaskRecord,
    decision: TaskDecision,
    outcome: TaskOutcome,
    produced_facts: list[Fact],
    intent_id: str | None = None,
    artifact_ids: list[str] | None = None,
) -> TaskContractResult:
    expected = getattr(decision, "expected_fact_kind", None)
    markers = [
        str(item) for item in (getattr(decision, "required_markers", None) or [])
        if str(item)
    ]
    weak_contract = expected in {None, FactKind.OTHER} and not markers

    acceptable: list[Fact] = []
    wrong_source = 0
    for fact in produced_facts:
        if fact.run_id != run.run_id:
            continue
        if expected not in {None, FactKind.OTHER} and fact.kind != expected:
            continue
        if fact.observation_source not in TARGET_SOURCES:
            wrong_source += 1
            continue
        if expected in DIRECT_KINDS or fact.kind in DIRECT_KINDS:
            acceptable.append(fact)
        elif fact.status == FactStatus.VERIFIED:
            acceptable.append(fact)
    # A fact of the expected semantic kind (primitive/credential/session)
    # must be verified; a fact of an unrelated kind cannot satisfy it.
    if expected not in {None, FactKind.OTHER}:
        acceptable = [
            fact for fact in acceptable
            if fact.kind == expected
        ]

    proven = [
        {
            "fact_id": fact.fact_id,
            "kind": fact.kind.value,
            "status": fact.status.value,
            "observation_source": fact.observation_source.value,
            "evidence_refs": list(fact.evidence_refs),
        }
        for fact in acceptable
    ]

    # Marker and fact must be coupled: a marker in an unrelated task artifact
    # cannot complete a contract whose expected fact came from another
    # artifact.  Search only artifacts that are evidence for acceptable facts.
    marker_artifacts = list(dict.fromkeys(
        ref for fact in acceptable for ref in fact.evidence_refs
    ))
    marker_hits, searched_artifacts = _marker_hits(
        board, run.run_id, marker_artifacts, markers
    )
    markers_ok = not markers or bool(marker_hits)
    facts_ok = weak_contract or bool(acceptable)
    complete = bool(facts_ok and markers_ok)

    # A coverage/exploration act may legitimately finish with no target fact.
    # That is a scoped negative observation, not a contract failure and not a
    # positive capability claim.
    allow_negative = bool(
        getattr(decision, "allow_negative_observation", False)
    )
    valid_negative = bool(
        not complete
        and allow_negative
        and not markers
        and int(getattr(outcome, "tool_calls", 0) or 0) > 0
        and str(getattr(outcome, "stop_reason", "") or "")
        not in {
            "model_format_error", "model_error", "platform_error",
            "budget_exhausted", "interrupted",
        }
    )
    if valid_negative:
        complete = True

    missing: list[str] = []
    if not weak_contract and not acceptable:
        missing.append(
            f"fact_kind={expected.value if expected is not None else 'any'}"
        )
    if markers and not marker_hits:
        missing.append("markers=" + ",".join(markers))

    if valid_negative:
        failure_class = "valid_negative"
    elif complete:
        failure_class = "none"
    elif not weak_contract and not acceptable:
        failure_class = "wrong_source" if wrong_source else "missing_fact"
    elif markers and not marker_hits:
        failure_class = "marker_not_found"
    else:
        failure_class = "insufficient_evidence"

    observed = {
        "produced_fact_count": len(produced_facts),
        "acceptable_fact_count": len(acceptable),
        "wrong_source_count": wrong_source,
        "marker_hits": marker_hits,
        "searched_artifacts": searched_artifacts[-20:],
        "marker_fact_coupled": bool(marker_artifacts),
        "explicit_artifact_ids_ignored_for_success": bool(artifact_ids),
        "outcome_stop_reason": outcome.stop_reason,
        "summary_is_advisory": True,
        "negative_observation": valid_negative,
        "tool_calls": int(getattr(outcome, "tool_calls", 0) or 0),
    }
    return TaskContractResult(
        run_id=run.run_id,
        task_id=task.task_id,
        intent_id=intent_id,
        complete=complete,
        weak_contract=weak_contract,
        failure_class=failure_class,
        expected_fact_kinds=(
            [expected.value] if expected is not None else []
        ),
        required_markers=markers,
        proven=proven,
        missing=missing,
        observed=observed,
        next_basis=[fact.fact_id for fact in acceptable],
        negative_observation=valid_negative,
        created_at=utc_now(),
    )
