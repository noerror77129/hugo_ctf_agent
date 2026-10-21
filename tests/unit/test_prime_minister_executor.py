"""Planner/executor JSON repair and boundary behavior."""
from __future__ import annotations

import pytest

from ctf_agent.bootstrap import build_catalog
from ctf_agent.contracts import BudgetState, TaskDecision, ToolResultStatus
from ctf_agent.core.prime_minister import PrimeMinister
from ctf_agent.errors import ModelFormatError
from ctf_agent.executor.executor import LlmExecutor
from ctf_agent.models.fake import ScriptedModelGateway
from helpers import make_run


def _finish():
    return {"kind": "finish", "reason": "stop", "proposed_outcome": "stopped"}


def _act(hypothesis: str = "h"):
    return {
        "kind": "act",
        "hypothesis": hypothesis,
        "objective": "o",
        "expected_observation": "e",
        "allowed_capabilities": ["fixture.replay"],
        "max_tool_calls": 1,
        "max_seconds": 10,
    }


class _Sink:
    def __init__(self):
        self.claims = []

    def budget_state(self) -> BudgetState:
        return BudgetState(
            wall_seconds_remaining=60,
            model_tokens_remaining=10000,
            model_calls_remaining=10,
            tool_calls_remaining=5,
            submissions_remaining=5,
            inspect_decisions_remaining=2,
            decisions_remaining=5,
        )

    def should_stop(self) -> bool:
        return False

    def execute(self, task, call, spec):
        raise AssertionError("no tool call expected")

    def record_claims(self, task, drafts):
        self.claims.extend(drafts)
        return []


def test_pm_repairs_invalid_json_once(board):
    run = make_run(board)
    script = ScriptedModelGateway()
    script.add("prime_minister", "not json at all")
    script.add("prime_minister", _finish())
    pm = PrimeMinister(script)
    decision = pm.decide(board.snapshot(run.run_id), run, [])
    assert decision.kind.value == "finish"
    assert [item["purpose"] for item in script.prompts] == ["decision", "decision_repair"]


def test_pm_fails_after_one_repair(board):
    run = make_run(board)
    script = ScriptedModelGateway()
    script.add("prime_minister", "not json")
    script.add("prime_minister", '{"kind":"finish"}')  # missing reason
    pm = PrimeMinister(script)
    with pytest.raises(ModelFormatError):
        pm.decide(board.snapshot(run.run_id), run, [])


def test_pm_overrides_model_supplied_scope(board):
    run = make_run(board)
    payload = _act()
    payload["target_scope_ref"] = "attacker-chosen-scope"
    script = ScriptedModelGateway()
    script.add("prime_minister", payload)
    decision = PrimeMinister(script).decide(board.snapshot(run.run_id), run, [])
    assert decision.target_scope_ref == run.scope.scope_id


def test_executor_invalid_action_repairs_once(board):
    run = make_run(board)
    payload = _act()
    payload["target_scope_ref"] = run.scope.scope_id
    decision = TaskDecision.model_validate(payload)
    task = board.create_task(run, decision, "task-executor-repair")
    catalog = build_catalog(profile="test")
    script = ScriptedModelGateway()
    script.add("executor", "not json")
    script.add("executor", {"kind": "done", "summary": "nothing to do", "claims": []})
    outcome = LlmExecutor(script, catalog).run_task(task, task.decision, _Sink(), _Sink().budget_state())
    assert outcome.stop_reason == "objective_met"
    assert outcome.model_format_error is False


def test_executor_fails_after_one_repair(board):
    run = make_run(board)
    payload = _act()
    payload["target_scope_ref"] = run.scope.scope_id
    decision = TaskDecision.model_validate(payload)
    task = board.create_task(run, decision, "task-executor-format")
    catalog = build_catalog(profile="test")
    script = ScriptedModelGateway()
    script.add("executor", "not json")
    script.add("executor", '{"kind":"unknown"}')
    outcome = LlmExecutor(script, catalog).run_task(task, task.decision, _Sink(), _Sink().budget_state())
    assert outcome.model_format_error is True
    assert outcome.stop_reason == "model_format_error"
