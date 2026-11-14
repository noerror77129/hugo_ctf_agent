"""Full local decision/execute/evidence/verdict tests for experiment control."""
from __future__ import annotations

from ctf_agent.contracts import (
    ActionStatus, ExperimentCheckpoint, IntentRecord, RunStatus, TaskDecision, ToolCall,
)
from ctf_agent.bootstrap import build_offline_runner
from helpers import control_replay, make_agent, make_platform, make_run, make_script


def test_repeated_inspection_recovers_and_official_verdict_completes(tmp_path):
    runner, board, script, tool, platform = control_replay(
        tmp_path, enabled=True, scenario="inspection",
    )
    try:
        outcome = runner.run()
        assert outcome.status == "completed"
        assert len(platform.submissions) == 1
        assert len(tool.executed_arguments) == 2
        assert board.get_run(runner.run_id).metadata["decision_control"]["recoveries"] == 1
        inspections = [
            event for event in board.list_events(runner.run_id, limit=1000)
            if event.type == "inspection_result"
        ]
        assert [item.payload["cached"] for item in inspections] == [False, True, True]
        assert any("decision_control" in str(prompt) for prompt in script.prompts)
    finally:
        board.close()


def test_time_slice_continues_same_intent_with_committed_history(tmp_path):
    runner, board, script, tool, _ = control_replay(
        tmp_path, enabled=True, scenario="continuation",
    )
    try:
        outcome = runner.run()
        assert outcome.status == "completed"
        intents = board.list_intents(runner.run_id)
        assert len(intents) == 1
        checkpoint = board.get_experiment(intents[0].intent_id)
        assert len(checkpoint.slices) == 2
        assert checkpoint.slices[0].execution_status == "time_slice_exhausted"
        assert checkpoint.slices[0].acceptance_met is False
        assert checkpoint.slices[0].hypothesis_status == "inconclusive"
        assert checkpoint.slices[0].task_id != checkpoint.slices[1].task_id
        assert len(tool.executed_arguments) == 2
        assert tool.executed_arguments[0] != tool.executed_arguments[1]
        tasks = board.list_tasks(runner.run_id)
        assert tasks[1].decision.hypothesis == tasks[0].decision.hypothesis
        assert tasks[1].decision.allowed_capabilities == tasks[0].decision.allowed_capabilities
        assert tasks[1].decision.resume_intent_id == intents[0].intent_id
        executor_prompts = [item for item in script.prompts if item["role"] == "executor"]
        assert "from_checkpoint" in str(executor_prompts[-1])
        assert board.list_tasks(runner.run_id)[0].stop_reason == "budget_exhausted"
    finally:
        board.close()


def test_safe_pause_reopens_and_explicitly_continues_without_replaying(tmp_path, monkeypatch):
    runner, board, script, tool, platform = control_replay(
        tmp_path, enabled=True, scenario="pause",
    )
    execute = tool.execute

    def pause_after_observation(args, context):
        result = execute(args, context)
        board.request_pause(runner.run_id)
        return result

    monkeypatch.setattr(tool, "execute", pause_after_observation)
    try:
        assert runner.run().status == "paused"
        checkpoint = board.list_experiments(runner.run_id)[0]
        assert checkpoint.active_task_id is None
        assert checkpoint.slices[0].stop_reason == "pause_requested"
        assert checkpoint.slices[0].execution_status == "interrupted"
        assert checkpoint.continuation_eligible
        assert len(tool.executed_arguments) == 1
        action_id = board.list_actions(runner.run_id)[0]["action_id"]
        run = board.get_run(runner.run_id)
        state_dir = board.state_dir
    finally:
        board.close()

    monkeypatch.setattr(tool, "execute", execute)
    resumed, reopened = build_offline_runner(
        state_dir=state_dir, run=run, script=script, fixture_responses={},
        platform=platform, config=runner.deps.config,
    )
    try:
        resumed.deps.catalog = runner.deps.catalog
        resumed.deps.executor.catalog = runner.deps.catalog
        script.board = reopened
        script.usage_store = reopened
        reopened.request_resume(run.run_id)
        reopened.transition(run.run_id, RunStatus.RUNNING, "test resume")
        assert resumed.run().status == "completed"
        checkpoint = reopened.get_experiment(checkpoint.intent_id)
        assert len(checkpoint.slices) == 2
        assert len(tool.executed_arguments) == 2
        assert tool.executed_arguments[0] != tool.executed_arguments[1]
        assert reopened.list_actions(run.run_id)[0]["action_id"] == action_id
        assert len(platform.submissions) == 1
    finally:
        reopened.close()


def test_recovery_is_finite_and_never_fabricates_success(tmp_path):
    runner, board, _, tool, platform = control_replay(
        tmp_path, enabled=True, scenario="negative", recoveries=1,
    )
    try:
        outcome = runner.run()
        assert outcome.status == "stopped"
        assert not platform.submissions
        assert board.get_run(runner.run_id).metadata["decision_control"]["recoveries"] == 1
        assert len(tool.executed_arguments) <= 5
        assert all(
            item.hypothesis_status == "inconclusive"
            for checkpoint in board.list_experiments(runner.run_id) for item in checkpoint.slices
        )
    finally:
        board.close()


def test_restart_records_unknown_effects_without_replaying_action(board):
    run = make_run(board)
    decision = TaskDecision(
        kind="act", hypothesis="controlled observation", objective="record an observation",
        expected_observation="raw evidence", target_scope_ref=run.scope.scope_id,
        allowed_capabilities=["fixture.replay"], max_tool_calls=1, max_seconds=30,
    )
    task = board.create_task(run, decision, "interrupted-task")
    board.add_intent(IntentRecord(
        intent_id="interrupted-intent", run_id=run.run_id, task_id=task.task_id, status="running",
    ))
    board.save_experiment(ExperimentCheckpoint(
        intent_id="interrupted-intent", run_id=run.run_id, instance_id=run.instance_id,
        active_task_id=task.task_id, allowed_capabilities=["fixture.replay"],
    ))
    call = ToolCall(
        action_id="interrupted-action", run_id=run.run_id, task_id=task.task_id,
        tool_id="fixture.replay", tool_version="1",
        arguments={"fixture_id": "unused"}, idempotency_key="synthetic",
    )
    board.reserve_action(task, call, board.budget_state(run.run_id))
    board.start_action(call.action_id)
    script = make_script().add("prime_minister", {"kind": "finish", "reason": "reconciliation required"})
    runner, reopened = build_offline_runner(
        state_dir=board.state_dir, run=run, script=script, fixture_responses={},
        platform=make_platform(), config=make_agent(decision_control_enabled=True),
    )
    try:
        assert runner.run().status == "stopped"
        assert len(reopened.list_actions(run.run_id)) == 1
        assert reopened.list_actions(run.run_id)[0]["status"] == ActionStatus.OUTCOME_UNKNOWN.value
        checkpoint = reopened.get_experiment("interrupted-intent")
        assert checkpoint.active_task_id is None
        assert checkpoint.slices[0].execution_status == "outcome_unknown"
        assert checkpoint.continuation_eligible is False
    finally:
        reopened.close()
