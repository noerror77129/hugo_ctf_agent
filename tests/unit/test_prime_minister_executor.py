"""Planner/executor JSON repair and boundary behavior."""
from __future__ import annotations

import pytest
from types import SimpleNamespace

from ctf_agent.bootstrap import build_catalog
from ctf_agent.contracts import (
    Assessment,
    BudgetState,
    ClaimStrength,
    ObservationOutcome,
    ObservationSource,
    TaskDecision,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from ctf_agent.core.prime_minister import PrimeMinister
from ctf_agent.core.runner import _direction_is_stalled
from ctf_agent.errors import ModelFormatError
from ctf_agent.executor.executor import LlmExecutor
from ctf_agent.models.fake import ScriptedModelGateway
from helpers import make_agent, make_run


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

    def working_state(self):
        return {}

    def should_stop(self) -> bool:
        return False

    def execute(self, task, call, spec):
        raise AssertionError("no tool call expected")

    def record_claims(self, task, drafts):
        self.claims.extend(drafts)
        return []


def test_executor_prompt_contains_working_state(board):
    from ctf_agent.prompts import executor_user_prompt

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="reuse credentials",
        objective="login with the working contract",
        expected_observation="dashboard 200",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=2,
        max_seconds=30,
    )
    task = board.create_task(run, decision, "task-prompt")
    prompt = executor_user_prompt(
        task,
        decision,
        [],
        2,
        30,
        [],
        target="http://target.test",
        working_state={
            "working_credentials": [
                {"credentials": [{"name": "password", "value": "target-pass"}]}
            ],
            "last_success_contract": {"field_names": ["action", "password"]},
        },
    )
    assert "working_credentials" in prompt
    assert "target-pass" in prompt
    assert "last_success_contract" in prompt


def test_executor_repairs_invalid_json_twice(board):
    run = make_run(board)
    script = ScriptedModelGateway()
    script.add("executor", "not json")
    script.add("executor", "still not json")
    script.add(
        "executor",
        {"kind": "done", "summary": "recovered", "claims": []},
    )
    decision = TaskDecision(
        kind="act",
        hypothesis="repair",
        objective="recover from malformed model output",
        expected_observation="done",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=30,
    )
    task = board.create_task(run, decision, "task-repair")
    executor = LlmExecutor(script, build_catalog(profile="test"))
    sink = _Sink()
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.model_format_error is False
    assert outcome.summary == "recovered"
    assert [item["purpose"] for item in script.prompts] == [
        "tool_selection",
        "tool_selection_repair",
        "tool_selection_repair",
    ]


def test_prompts_include_static_fallback_rule():
    from ctf_agent.prompts import EXECUTOR_SYSTEM, PM_SYSTEM

    assert "static_fallbacks" in PM_SYSTEM
    assert "static_fallbacks" in EXECUTOR_SYSTEM
    # MySQL comment termination is generic syntax knowledge, not a payload.
    assert "-- -" in PM_SYSTEM
    assert "-- -" in EXECUTOR_SYSTEM


def test_direction_stall_helper():
    state = {"auth": {"budget_exhausted_streak": 2}}
    assert not _direction_is_stalled(state, "auth", 2)
    state["auth"]["no_information_streak"] = 2
    assert _direction_is_stalled(state, "auth", 2)
    assert not _direction_is_stalled(state, "recon", 2)
    assert not _direction_is_stalled(state, "auth", 0)


class _ExecSink:
    """Minimal sink that executes one successful request per proposal."""

    def __init__(self, controls=None, file_target_coverage=None):
        self.calls = 0
        self.controls = list(controls or [])
        self.file_target_coverage = list(file_target_coverage or [])

    def budget_state(self) -> BudgetState:
        return BudgetState(
            wall_seconds_remaining=120,
            model_tokens_remaining=100000,
            model_calls_remaining=50,
            tool_calls_remaining=10,
            submissions_remaining=5,
            inspect_decisions_remaining=2,
            decisions_remaining=5,
        )

    def working_state(self):
        return {
            "locked_families": [],
            "static_fallbacks": [],
            "input_surface_controls": self.controls,
            "file_target_coverage": self.file_target_coverage,
        }

    def should_stop(self) -> bool:
        return False

    def record_claims(self, task, drafts):
        return []

    def execute(self, task, call, spec):
        self.calls += 1
        result = ToolResult(
            action_id=call.action_id,
            tool_id=call.tool_id,
            tool_version="1",
            status=ToolResultStatus.OK,
            preview="{}",
            metadata={
                "method": "GET",
                "url": "http://target.test/index.php",
                "status_code": 200,
                "body_sha256": "same",
            },
            raw_complete=True,
        )
        return ObservationOutcome(
            action_id=call.action_id,
            result=result,
            assessment=Assessment(
                observation_source=ObservationSource.TARGET_DIRECT,
                strength=ClaimStrength.NONE,
                raw_complete=True,
            ),
        )


def _audit_decision(verdict: str = "refocus"):
    return {
        "decision": verdict,
        "reason": "same page for every parameter variant",
        "remaining_work": ["change endpoint"],
    }


def _tool_call():
    return {
        "kind": "tool_call",
        "tool_id": "fixture.replay",
        "arguments": {"fixture_id": "resp1"},
        "rationale": "read the fixture",
    }


def test_progress_audit_refocus_stops_task(board):
    from helpers import make_agent

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="audit",
        objective="detect a loop",
        expected_observation="a new response",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=2,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-audit-refocus")
    script = ScriptedModelGateway()
    script.roles.add("auditor")
    script.add("executor", _tool_call())
    script.add("auditor", _audit_decision("refocus"))
    executor = LlmExecutor(
        script,
        build_catalog(profile="test"),
        make_agent(progress_audit_every_steps=1),
    )
    sink = _ExecSink()
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.stop_reason == "progress_audit_refocus"
    assert outcome.tool_calls == 1
    assert any(item["purpose"] == "progress_audit" for item in script.prompts)


def test_progress_audit_continue_lets_task_finish(board):
    from helpers import make_agent

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="audit",
        objective="keep going",
        expected_observation="a new response",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=2,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-audit-continue")
    script = ScriptedModelGateway()
    script.roles.add("auditor")
    script.add("executor", _tool_call())
    script.add("auditor", _audit_decision("continue"))
    script.add("executor", {"kind": "done", "summary": "finished", "claims": []})
    executor = LlmExecutor(
        script,
        build_catalog(profile="test"),
        make_agent(progress_audit_every_steps=1),
    )
    sink = _ExecSink()
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.stop_reason == "objective_met"
    assert sink.calls == 1
    executor_prompts = [
        item for item in script.prompts if item["purpose"] == "tool_selection"
    ]
    last_prompt = "\n".join(
        str(message.get("content", ""))
        for message in executor_prompts[-1]["messages"]
    )
    # The auditor's remaining_work must reach the executor, not be discarded.
    assert "change endpoint" in last_prompt


def test_progress_audit_refocus_overridden_by_input_controls(board):
    from helpers import make_agent

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="audit",
        objective="keep the input matrix alive",
        expected_observation="a response that differs from the baseline",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=3,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-audit-controls")
    script = ScriptedModelGateway()
    script.roles.add("auditor")
    script.add("executor", _tool_call())
    script.add("auditor", _audit_decision("refocus"))
    script.add("executor", {"kind": "done", "summary": "continued", "claims": []})
    executor = LlmExecutor(
        script,
        build_catalog(profile="test"),
        make_agent(progress_audit_every_steps=1),
    )
    sink = _ExecSink(
        controls=[
            {
                "method": "POST",
                "endpoint": "http://target.test/login",
                "classes": 4,
                "statuses": [500],
            }
        ]
    )
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    # The auditor said refocus, but the control group has an untested
    # response-shape class; the task must continue.
    assert outcome.stop_reason == "objective_met"
    last_prompt = "\n".join(
        str(message.get("content", ""))
        for message in [
            item for item in script.prompts if item["purpose"] == "tool_selection"
        ][-1]["messages"]
    )
    assert "control group" in last_prompt
    assert "convergence clause" in last_prompt


def test_executor_done_returns_fact_drafts_and_deviations(board):
    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        direction="auth",
        from_fact_ids=["fact-1"],
        expected_fact_kind="session",
        hypothesis="login works",
        objective="confirm a session",
        expected_observation="protected page 200",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=2,
        max_seconds=30,
        timebox_seconds=20,
    )
    task = board.create_task(run, decision, "task-facts")
    script = ScriptedModelGateway()
    script.add(
        "executor",
        {
            "kind": "done",
            "summary": "session confirmed",
            "claims": [],
            "facts": [
                {
                    "kind": "session",
                    "title": "session confirmed",
                    "description": "dashboard 200 with cookie",
                    "data": {"cookie_names": ["PHPSESSID"]},
                    "evidence_refs": ["art-1"],
                }
            ],
            "deviations": [
                {"planned": "GET /dashboard", "actual": "GET /home", "reason": "404"}
            ],
            "stop_reason": "objective_met",
        },
    )
    outcome = LlmExecutor(script, build_catalog(profile="test")).run_task(
        task, decision, _Sink(), _Sink().budget_state()
    )
    assert outcome.stop_reason == "objective_met"
    assert outcome.fact_drafts[0]["kind"] == "session"
    assert outcome.deviations[0]["actual"] == "GET /home"


def test_executor_stops_before_model_call_when_task_time_is_too_short(board):
    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="short task",
        objective="should not call the model",
        expected_observation="none",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=1,
    )
    task = board.create_task(run, decision, "task-short")
    script = ScriptedModelGateway()
    executor = LlmExecutor(script, build_catalog(profile="test"))
    sink = _Sink()
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.stop_reason == "budget_exhausted"
    assert script.prompts == []


def test_bounded_history_reports_dropped_entries():
    from ctf_agent.prompts import _bounded_history

    history = [
        {
            "kind": "tool_result",
            "action_id": f"act-{index}",
            "arguments": "a" * 1000,
            "preview": "p" * 1000,
        }
        for index in range(20)
    ]
    bounded = _bounded_history(history, 3000)
    assert bounded[0]["kind"] == "history_summary"
    assert bounded[0]["dropped_tool_calls"] > 0


def test_executor_history_preserves_target_credentials():
    call = ToolCall(
        action_id="act-1",
        run_id="run-1",
        task_id="task-1",
        tool_id="http.request",
        tool_version="1",
        arguments={
            "json": {"username": "u", "password": "target-password"},
            "headers": {"X-API-Key": "target-api-key"},
        },
        idempotency_key="idem-1",
    )
    result = ToolResult(
        action_id="act-1",
        tool_id="http.request",
        tool_version="1",
        status=ToolResultStatus.OK,
        preview="ok",
        artifact_refs=[],
        metadata={},
        raw_complete=True,
    )
    assessment = Assessment(
        observation_source=ObservationSource.TARGET_DIRECT,
        strength=ClaimStrength.STRONG,
        raw_complete=True,
    )
    outcome = ObservationOutcome(
        action_id="act-1", result=result, assessment=assessment
    )
    entry = LlmExecutor(None, None)._history_entry(outcome, call)
    # The executor must be able to reuse the credentials it just used.
    assert "target-password" in entry["arguments"]
    assert "target-api-key" in entry["arguments"]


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


def test_executor_fails_after_two_repairs(board):
    run = make_run(board)
    payload = _act()
    payload["target_scope_ref"] = run.scope.scope_id
    decision = TaskDecision.model_validate(payload)
    task = board.create_task(run, decision, "task-executor-format")
    catalog = build_catalog(profile="test")
    script = ScriptedModelGateway()
    script.add("executor", "not json")
    script.add("executor", '{"kind":"unknown"}')
    script.add("executor", "still not json")
    outcome = LlmExecutor(script, catalog).run_task(task, task.decision, _Sink(), _Sink().budget_state())
    assert outcome.model_format_error is True
    assert outcome.stop_reason == "model_format_error"


def test_inspect_new_byte_ranges_count_as_new_information(board):
    from ctf_agent.contracts import ObservationSource
    from ctf_agent.core.runner import Runner

    run = make_run(board)
    ref = board.artifacts.put_chunks(
        [b"0123456789" * 100],
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="http.request",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=4096,
    )
    runner = Runner.__new__(Runner)
    runner.deps = SimpleNamespace(config=make_agent())
    runner.board = board
    runner.run_id = run.run_id
    stagnation: dict = {}

    first = TaskDecision(
        kind="inspect",
        artifact_refs=[ref.artifact_id],
        offset_bytes=0,
        limit_bytes=10,
    )
    second = TaskDecision(
        kind="inspect",
        artifact_refs=[ref.artifact_id],
        offset_bytes=10,
        limit_bytes=10,
    )
    runner._handle_inspect(first, stagnation)
    runner._handle_inspect(second, stagnation)
    assert stagnation["inspect_no_new"] == 0
    runner._handle_inspect(second, stagnation)
    assert stagnation["inspect_no_new"] == 1


def test_executor_batches_independent_tool_calls(board):
    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="batch",
        objective="run independent reads in one turn",
        expected_observation="two results",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=3,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-batch")
    script = ScriptedModelGateway()
    script.add(
        "executor",
        {
            "kind": "tool_calls",
            "calls": [
                {
                    "tool_id": "fixture.replay",
                    "arguments": {"fixture_id": "a"},
                    "rationale": "first",
                },
                {
                    "tool_id": "fixture.replay",
                    "arguments": {"fixture_id": "b"},
                    "rationale": "second",
                },
            ],
        },
    )
    script.add("executor", {"kind": "done", "summary": "batched", "claims": []})
    sink = _ExecSink()
    outcome = LlmExecutor(script, build_catalog(profile="test")).run_task(
        task, decision, sink, sink.budget_state()
    )
    assert outcome.tool_calls == 2
    assert sink.calls == 2
    assert outcome.stop_reason == "objective_met"


def test_executor_conversation_is_append_only_with_stable_prefix(board):
    """Turn N's messages extend turn N-1's; nothing is re-rendered.

    This is the invariant the per-action token price depends on (decisions
    doc #38): a stable prefix lets provider context caching amortize the
    system prompt + brief, and each tool result arrives as one incremental
    message instead of a rebuilt history JSON.
    """
    run = make_run(board)
    payload = _act("prefix")
    payload["allowed_capabilities"] = ["wordlist.read"]
    payload["max_tool_calls"] = 3
    payload["target_scope_ref"] = run.scope.scope_id
    decision = TaskDecision.model_validate(payload)
    task = board.create_task(run, decision, "task-prefix")
    script = ScriptedModelGateway()
    script.add(
        "executor",
        '{"kind":"tool_call","tool_id":"wordlist.read","arguments":{"name":"paths","limit":5}}',
    )
    script.add(
        "executor",
        '{"kind":"tool_call","tool_id":"wordlist.read","arguments":{"name":"paths","limit":10}}',
    )
    script.add("executor", '{"kind":"done","summary":"finished"}')
    class _ExecSink(_Sink):
        def execute(self, task, call, spec):
            result = ToolResult(
                action_id=call.action_id,
                tool_id=call.tool_id,
                tool_version=spec.version,
                status=ToolResultStatus.OK,
                preview="wordlist preview",
                artifact_refs=[],
                metadata={"results": []},
                raw_complete=True,
            )
            assessment = Assessment(
                observation_source=ObservationSource.LOCAL_DERIVATION,
                strength=ClaimStrength.WEAK,
                failure_class="none",
                raw_complete=True,
                target_status=None,
            )
            return ObservationOutcome(
                action_id=call.action_id,
                result=result,
                assessment=assessment,
            )

    snapshots: list[list[dict]] = []

    class _RecordingGateway(ScriptedModelGateway):
        def complete(self, **kwargs):
            snapshots.append([dict(m) for m in kwargs["messages"]])
            return super().complete(**kwargs)

    gateway = _RecordingGateway()
    for item in script.queue:
        gateway.queue.append(item)
    executor = LlmExecutor(gateway, build_catalog(profile="test"))
    outcome = executor.run_task(
        task, task.decision, _ExecSink(), _ExecSink().budget_state()
    )
    assert outcome.stop_reason == "objective_met"
    assert len(snapshots) == 3
    first = snapshots[0]
    second = snapshots[1]
    third = snapshots[2]
    # Stable prefix: every later call is a strict extension of the first.
    assert second[: len(first)] == first
    assert third[: len(second)] == second
    # The system prompt and brief are sent exactly once and never re-rendered.
    assert first[0]["role"] == "system"
    assert "可用工具 schema" in first[0]["content"]
    assert first[1]["role"] == "user"
    assert "任务 objective" in first[1]["content"]
    system_count = sum(
        1 for m in third if m["role"] == "system"
    )
    assert system_count == 1
    # Each tool result is one compact incremental user message.
    assert second[-1]["role"] == "user"
    assert '"kind":"tool_result"' in second[-1]["content"]


def test_executor_accepts_bare_tool_call_array():
    from ctf_agent.executor.executor import LlmExecutor

    value = LlmExecutor(None, None)._parse_action(
        '[{"tool_id":"http.request","arguments":{"method":"GET","url":"http://target.test/"}},'
        '{"tool_id":"http.request","arguments":{"method":"GET","url":"http://target.test/login"}}]'
    )
    assert value["kind"] == "tool_calls"
    assert [item["tool_id"] for item in value["calls"]] == [
        "http.request", "http.request",
    ]


def test_executor_accepts_bare_single_call_object():
    from ctf_agent.executor.executor import LlmExecutor

    value = LlmExecutor(None, None)._parse_action(
        '{"tool_id":"http.request","arguments":{"method":"GET","url":"http://target.test/"}}'
    )
    assert value["kind"] == "tool_call"
    assert value["arguments"]["url"] == "http://target.test/"


def test_audit_prompt_distinguishes_input_classes():
    from ctf_agent.prompts import PROGRESS_AUDIT_SYSTEM

    assert "输入类" in PROGRESS_AUDIT_SYSTEM
    assert "result-set" in PROGRESS_AUDIT_SYSTEM or "结果集" in PROGRESS_AUDIT_SYSTEM


def test_progress_audit_refocus_overridden_by_file_targets(board):
    from helpers import make_agent

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="audit",
        objective="cover the file surface",
        expected_observation="a response that differs by target class",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=3,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-audit-file-targets")
    script = ScriptedModelGateway()
    script.roles.add("auditor")
    script.add("executor", _tool_call())
    script.add("auditor", _audit_decision("refocus"))
    script.add("executor", {"kind": "done", "summary": "continued", "claims": []})
    executor = LlmExecutor(
        script,
        build_catalog(profile="test"),
        make_agent(progress_audit_every_steps=1),
    )
    sink = _ExecSink(
        file_target_coverage=[
            {
                "param": "lang",
                "endpoint": "http://target.test/services.php",
                "confirmed_classes": ["system_file"],
                "untested": ["flag_common", "log_file"],
            }
        ]
    )
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.stop_reason == "objective_met"
    last_prompt = "\n".join(
        str(message.get("content", ""))
        for message in [
            item for item in script.prompts if item["purpose"] == "tool_selection"
        ][-1]["messages"]
    )
    assert "flag_common" in last_prompt
    assert "one representative" in last_prompt


def test_progress_audit_refocus_overridden_by_encoding_gap(board):
    from helpers import make_agent

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="audit",
        objective="cover encoding classes",
        expected_observation="a response that differs by encoding class",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=3,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-audit-encodings")
    script = ScriptedModelGateway()
    script.roles.add("auditor")
    script.add("executor", _tool_call())
    script.add("auditor", _audit_decision("refocus"))
    script.add("executor", {"kind": "done", "summary": "continued", "claims": []})
    executor = LlmExecutor(
        script,
        build_catalog(profile="test"),
        make_agent(progress_audit_every_steps=1),
    )
    sink = _ExecSink(
        file_target_coverage=[
            {
                "param": "lang",
                "endpoint": "http://target.test/services.php",
                "confirmed_classes": [],
                "untested": ["flag_common"],
                "classes": {
                    "system_file": {
                        "hits": 0,
                        "encodings": {"plain": {"tried": 1}, "absolute": {"tried": 1}},
                    }
                },
            }
        ]
    )
    outcome = executor.run_task(task, decision, sink, sink.budget_state())
    assert outcome.stop_reason == "objective_met"
    last_prompt = "\n".join(
        str(message.get("content", ""))
        for message in [
            item for item in script.prompts if item["purpose"] == "tool_selection"
        ][-1]["messages"]
    )
    assert "nested_dot or encoded" in last_prompt
