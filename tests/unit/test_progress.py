"""Observation-based progress and repetition signals."""
from __future__ import annotations

from ctf_agent import progress
from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import (
    ActionStatus,
    TaskDecision,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)

from helpers import make_budget, make_run


def _action(url: str, body: str, *, params=None, method: str = "GET"):
    return (
        "http.request",
        {"method": method, "url": url, "params": params or {}},
        {
            "status": "ok",
            "metadata": {
                "method": method,
                "url": url,
                "status_code": 200,
                "body_sha256": body,
            },
        },
    )


def test_static_fallback_detects_same_url_parameter_variants():
    actions = [
        _action("http://target.test/index.php", "same", params={"action": "login"}),
        _action("http://target.test/index.php", "same", params={"action": "register"}),
        _action("http://target.test/index.php", "same", params={"action": "admin"}),
    ]
    groups = progress.static_fallback_groups(actions)
    assert len(groups) == 1
    assert groups[0]["variants"] == 3
    assert groups[0]["endpoint"] == "http://target.test/index.php"
    assert groups[0]["body_sha256"] == "same"


def test_static_fallback_ignores_varying_bodies():
    actions = [
        _action("http://target.test/index.php", "one", params={"action": "login"}),
        _action("http://target.test/index.php", "two", params={"action": "register"}),
    ]
    assert progress.static_fallback_groups(actions) == []


def test_static_fallback_detects_same_body_on_different_endpoints():
    actions = [
        _action("http://target.test/login", "same"),
        _action("http://target.test/register", "same"),
    ]
    groups = progress.static_fallback_groups(actions)
    assert len(groups) == 1
    assert set(groups[0]["urls"]) == {
        "http://target.test/login",
        "http://target.test/register",
    }


def test_observation_signature_ignores_parameter_values():
    first = progress.observation_signature(
        *_action("http://target.test/api.php", "body", params={"id": "1"})
    )
    second = progress.observation_signature(
        *_action("http://target.test/api.php", "body", params={"id": "2"})
    )
    different_body = progress.observation_signature(
        *_action("http://target.test/api.php", "other", params={"id": "1"})
    )
    assert first == second
    assert first != different_body


def test_family_lock_after_repeated_identical_result():
    actions = [
        _action("http://target.test/index.php", "same", params={"action": f"a{i}"})
        for i in range(10)
    ]
    locked = progress.family_locked(
        actions,
        "http.request",
        {"method": "GET", "url": "http://target.test/index.php", "params": {"action": "x"}},
        10,
    )
    assert locked is not None
    assert locked["repeats"] == 10
    # A different endpoint is a different family and stays usable.
    assert (
        progress.family_locked(
            actions,
            "http.request",
            {"method": "GET", "url": "http://target.test/admin.php"},
            10,
        )
        is None
    )


def test_working_state_exposes_locked_families(board: Blackboard):
    run = make_run(board, budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40))
    decision = TaskDecision(
        kind="act",
        direction="recon",
        hypothesis="repeated variants",
        objective="detect repetition",
        expected_observation="different bodies",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-family")
    budget = board.budget_state(run.run_id)

    for index in range(10):
        action_id = f"act-family-{index}"
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id="http.request",
            tool_version="1",
            arguments={
                "method": "GET",
                "url": "http://target.test/index.php",
                "params": {"action": f"a{index}"},
            },
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id,
                tool_id="http.request",
                tool_version="1",
                status=ToolResultStatus.OK,
                preview="{}",
                metadata={
                    "method": "GET",
                    "url": "http://target.test/index.php",
                    "status_code": 200,
                    "body_sha256": "same-body",
                },
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )

    state = board.working_state(run.run_id, max_family_repeats=10)
    assert state["locked_families"]
    assert "http.request|GET|http://target.test/index.php" == state["locked_families"][0]["family"]
    assert state["static_fallbacks"]
    assert state["static_fallbacks"][0]["variants"] == 10
    assert any("exhausted" in hint for hint in state["next_candidates"])
