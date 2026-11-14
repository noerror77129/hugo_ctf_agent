"""Generic experiment contracts; all values are synthetic and generated locally."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from ctf_agent.bootstrap import build_catalog
from ctf_agent.core.runner import Runner
from ctf_agent.contracts import (
    BudgetState, ExperimentCheckpoint, ExperimentSlice, Fact, FactKind,
    FactStatus, IntentRecord, IntentStatus, ObservationSource, TaskDecision,
)
from ctf_agent.decision_control import (
    can_recover, continuation_error, continuation_limits, execution_status,
)
from ctf_agent.errors import ConfigError
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.opportunities import build_opportunities
from ctf_agent.progress import (
    information_signature, observation_signature, static_fallback_groups,
)
from helpers import make_agent, make_run, make_scope


def _fact(run, kind="endpoint", suffix="one", **data):
    return Fact(
        fact_id=f"fact-{suffix}", run_id=run.run_id, kind=kind,
        title="synthetic observation", data=data,
        status=FactStatus.VERIFIED, observation_source=ObservationSource.TARGET_DIRECT,
        fact_hash=sha256_hex(suffix),
    )


def _decision(run, **updates):
    values = dict(
        kind="act", direction="recon", hypothesis="an observation may distinguish the conditions",
        objective="compare controlled observations", expected_observation="a complete target observation",
        from_fact_ids=[], expected_fact_kind="primitive",
        target_scope_ref=run.scope.scope_id, allowed_capabilities=["http.request"],
        max_tool_calls=4, max_seconds=60,
    )
    values.update(updates)
    return TaskDecision(**values)


def _budget(**updates):
    values = dict(
        wall_seconds_remaining=100, model_tokens_remaining=10000,
        model_calls_remaining=10, tool_calls_remaining=20,
        submissions_remaining=2, inspect_decisions_remaining=5, decisions_remaining=10,
    )
    values.update(updates)
    return BudgetState(**values)


def _checkpoint(run, **updates):
    values = dict(
        intent_id="intent-one", run_id=run.run_id, instance_id=run.instance_id,
        allowed_capabilities=["http.request"], continuation_eligible=True,
        slices=[ExperimentSlice(
            task_id="task-one", execution_status="time_slice_exhausted",
            stop_reason="budget_exhausted", tool_calls=2, elapsed_seconds=10,
            information_gain=1,
        )],
    )
    values.update(updates)
    return ExperimentCheckpoint(**values)


def test_execution_failure_never_becomes_a_hypothesis_verdict():
    assert execution_status("budget_exhausted", ["ok"]) == "time_slice_exhausted"
    assert execution_status("model_format_error", []) == "model_format_error"
    assert execution_status("objective_met", ["timeout"]) == "tool_error"
    assert execution_status("budget_exhausted", ["outcome_unknown"]) == "outcome_unknown"
    result = ExperimentSlice(
        task_id="task", execution_status="completed", stop_reason="hypothesis_rejected",
    )
    assert result.hypothesis_status == "inconclusive"


def test_continuation_has_cumulative_caps_and_exploration_reserve(board):
    run = make_run(board)
    checkpoint = _checkpoint(run)
    config = make_agent(max_experiment_tool_calls=5, max_experiment_seconds=45)
    calls, seconds, _ = continuation_limits(
        checkpoint, config, _budget(), original_wall_seconds=120,
        original_tool_calls=30, unexplored_opportunities=True,
    )
    assert (calls, seconds) == (3, 35)
    assert continuation_limits(
        checkpoint, config, _budget(tool_calls_remaining=6),
        original_wall_seconds=120, original_tool_calls=30,
        unexplored_opportunities=True,
    )[:2] == (0, 0)
    checkpoint.slices *= config.max_experiment_slices
    assert continuation_limits(
        checkpoint, config, _budget(), original_wall_seconds=120, original_tool_calls=30,
    )[2] == "experiment slice limit"


def test_continuation_cannot_rename_experiment_or_expand_tools(board):
    run = make_run(board)
    original = _decision(run)
    checkpoint = _checkpoint(run)
    assert continuation_error(original, original, checkpoint) is None
    for update in (
        {"experiment_dimension": "different"},
        {"allowed_capabilities": ["http.request", "tcp.exchange"]},
        {"from_fact_ids": ["fact-new"]},
        {"hypothesis": "a different hypothesis"},
        {"objective": "a different objective"},
    ):
        changed = original.model_copy(update=update)
        assert continuation_error(changed, original, checkpoint)


def test_pointer_continuation_preserves_explicit_conflicts_and_rejects_foreign_context(board):
    run = make_run(board)
    original = _decision(run)
    checkpoint = _checkpoint(run)
    ledger = SimpleNamespace(
        get_experiment=lambda _: checkpoint,
        get_intent=lambda _: SimpleNamespace(run_id=run.run_id, **{
            field: getattr(original, field) for field in (
                "hypothesis", "objective", "expected_observation", "from_fact_ids",
                "direction", "expected_fact_kind",
            )
        }),
    )
    runner = SimpleNamespace(board=ledger, run_id=run.run_id)
    pointer = TaskDecision(
        kind="act", resume_intent_id=checkpoint.intent_id,
        target_scope_ref=run.scope.scope_id, max_tool_calls=1, max_seconds=30,
        hypothesis="explicitly changed question",
    )
    hydrated = Runner._hydrate_continuation(runner, pointer, run)
    assert hydrated.objective == original.objective
    assert hydrated.hypothesis == pointer.hypothesis
    assert continuation_error(hydrated, original, checkpoint)
    checkpoint.instance_id = "foreign-instance"
    assert Runner._hydrate_continuation(runner, pointer, run) is pointer
    checkpoint.instance_id = run.instance_id
    checkpoint.run_id = "foreign-run"
    assert Runner._hydrate_continuation(runner, pointer, run) is pointer


def test_recovery_uses_one_run_scoped_finite_allowance():
    config = make_agent(decision_control_enabled=True, max_control_recoveries=1)
    assert can_recover(config, 0, _budget())
    assert not can_recover(config, 1, _budget())
    assert not can_recover(config, 0, _budget(model_calls_remaining=1))
    assert not can_recover(make_agent(), 0, _budget())


def test_response_equivalence_is_inconclusive_and_separate_from_coverage():
    args = {"url": "http://fixture.invalid/", "method": "POST", "json": {"sample": "one"}}
    result = {"status": "ok", "raw_complete": True,
              "metadata": {"status_code": 500, "body_sha256": "same-error"}}
    changed = {**args, "json": {"sample": "two"}}
    groups = static_fallback_groups([
        ("http.request", args, result), ("http.request", changed, result),
    ])
    assert groups[0]["hypothesis_status"] == "inconclusive"
    assert groups[0]["interpretation"] == "response_equivalence_only"
    negative_paths = {"status": "ok", "metadata": {"results": [
        {"url": "http://fixture.invalid/arbitrary", "status": 404},
    ]}}
    assert information_signature("http.probe_paths", negative_paths) is None
    for marker in ("one", "'", "../"):
        assert information_signature("http.request", result) == information_signature(
            "http.request", {**result, "unused_request_marker": marker}
        )


def test_response_side_effects_are_not_merged_input_cookies():
    args = {"url": "http://fixture.invalid/", "method": "GET"}
    result = {"status": "ok", "metadata": {"status_code": 200, "body_sha256": "same"}}
    injected_cookie = {"status": "ok", "metadata": {
        **result["metadata"], "cookies": {"input-only": "synthetic"},
    }}
    issued_cookie = {"status": "ok", "metadata": {
        **result["metadata"], "response_headers": {"Set-Cookie": "session=synthetic; HttpOnly"},
    }}
    assert information_signature("http.request", result) == information_signature(
        "http.request", injected_cookie
    )
    assert observation_signature("http.request", args, result) != observation_signature(
        "http.request", args, issued_cookie
    )
    assert information_signature("http.request", result) != information_signature(
        "http.request", issued_cookie
    )
    rotated = {"status": "ok", "metadata": {
        **result["metadata"], "response_headers": {"Set-Cookie": "session=rotated; HttpOnly"},
    }}
    assert information_signature("http.request", rotated) == information_signature(
        "http.request", issued_cookie
    )


def test_opportunities_preserve_siblings_and_do_not_hide_service_coverage(board):
    run = make_run(board, scope=make_scope(allow_raw_tcp=True))
    specs = build_catalog().specs()
    endpoints = [_fact(run, suffix=str(index), status=200) for index in range(40)]
    host = _fact(run, kind="host", suffix="host")
    candidates = build_opportunities(run, endpoints + [host], iter(specs))
    service = next(item for item in candidates if "tcp.port_scan" in item.capability_ids)
    assert service in candidates[:12]
    selected = next(item for item in candidates if item.from_fact_ids == ["fact-0"])
    checkpoint = _checkpoint(
        run, opportunity_id=selected.opportunity_id,
        slices=[ExperimentSlice(
            task_id="task-done", execution_status="completed", stop_reason="objective_met",
            acceptance_met=True,
        )],
    )
    after = build_opportunities(run, endpoints + [host], specs, [checkpoint])
    assert next(item for item in after if item.opportunity_id == selected.opportunity_id).status == "completed"
    assert any(
        item.from_fact_ids == ["fact-0"] and item.status == "available"
        for item in after
    )
    other_run = SimpleNamespace(run_id="another-run", instance_id=run.instance_id, scope=run.scope)
    assert not build_opportunities(other_run, endpoints, specs)


def test_raw_tcp_disabled_is_an_explicit_blocked_opportunity(board):
    run = make_run(board)
    candidates = build_opportunities(run, [_fact(run, kind="host")], build_catalog().specs())
    assert candidates[0].status == "blocked"
    assert not candidates[0].capability_ids


def test_negative_http_endpoint_still_exposes_service_discovery(board):
    run = make_run(board, scope=make_scope(allow_raw_tcp=True))
    candidates = build_opportunities(
        run, [_fact(run, status=404)], build_catalog().specs(),
    )
    assert any("tcp.port_scan" in candidate.capability_ids for candidate in candidates)
    assert all("http.request" not in candidate.capability_ids for candidate in candidates)


def test_checkpoint_survives_reopen_and_completed_slices_are_immutable(board):
    run = make_run(board)
    decision = _decision(run)
    task = board.create_task(run, decision, "task-one")
    board.add_intent(IntentRecord(
        intent_id="intent-one", run_id=run.run_id, task_id=task.task_id,
        status=IntentStatus.EXPIRED,
    ))
    checkpoint = _checkpoint(run)
    board.save_experiment(checkpoint)
    from ctf_agent.blackboard.store import Blackboard
    reopened = Blackboard(board.state_dir)
    try:
        assert reopened.get_experiment("intent-one") == checkpoint
    finally:
        reopened.close()
    checkpoint.slices[0].acceptance_met = True
    with pytest.raises(ConfigError, match="immutable"):
        board.save_experiment(checkpoint)


def test_checkpoint_rejects_another_run_or_instance(board):
    run = make_run(board)
    board.add_intent(IntentRecord(intent_id="intent-one", run_id=run.run_id))
    checkpoint = _checkpoint(run, instance_id="other-instance", slices=[])
    with pytest.raises(ConfigError, match="another run or instance"):
        board.save_experiment(checkpoint)


def test_fact_can_remain_in_experimental_frontier_after_completed_intent(board):
    run = make_run(board)
    fact, _ = board.add_fact(_fact(run, status=405))
    board.add_intent(IntentRecord(
        intent_id="intent-consumed", run_id=run.run_id,
        from_fact_ids=[fact.fact_id], status=IntentStatus.DONE,
    ))
    graph = board.fact_graph(run.run_id, retain_source_facts=True)
    assert fact.fact_id in {item["fact_id"] for item in graph["frontier"]}


def test_reset_stale_task_progress_only_for_fresh_run():
    from ctf_agent.decision_control import reset_stale_task_progress

    def should(**updates):
        values = dict(
            baseline_correct_flag_count=0,
            has_submissions=False,
            stored_correct=1,
            platform_correct=0,
        )
        values.update(updates)
        return reset_stale_task_progress(**values)

    assert should() is True
    # A run that has already submitted must keep monotonic within-run progress.
    assert should(has_submissions=True) is False
    # A run created with a non-zero baseline is resuming a known state.
    assert should(baseline_correct_flag_count=1) is False
    # Equal or higher platform counts are the normal monotonic path.
    assert should(platform_correct=1) is False
    assert should(stored_correct=None) is False
