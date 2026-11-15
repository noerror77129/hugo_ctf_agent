"""Blackboard transactions, recovery, artifacts and redacted snapshots."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import (
    ActionStatus,
    Claim,
    ClaimStatus,
    ClaimStrength,
    Fact,
    FactKind,
    FactStatus,
    ObservationSource,
    RunStatus,
    SnapshotLimits,
    TaskDecision,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from ctf_agent.ids import new_id
from ctf_agent.jsonutil import sha256_hex
from helpers import make_budget, make_run


def test_event_sequence_survives_reopen(state_dir: Path):
    board = Blackboard(state_dir)
    run = make_run(board)
    board.append_event(run.run_id, "one", {})
    board.append_event(run.run_id, "two", {})
    board.close()

    board = Blackboard(state_dir)
    try:
        board.append_event(run.run_id, "three", {})
        events = board.list_events(run.run_id, limit=100)
        seqs = [event.seq for event in events]
        assert seqs == sorted(seqs)
        assert seqs == list(range(1, len(seqs) + 1))
    finally:
        board.close()


def test_invalid_run_transition_is_rejected(board: Blackboard):
    run = make_run(board)
    board.transition(run.run_id, RunStatus.RUNNING, "start")
    board.transition(run.run_id, RunStatus.COMPLETED, "done")
    with pytest.raises(ValueError):
        board.transition(run.run_id, RunStatus.RUNNING, "bad")


def test_recovery_marks_inflight_action_unknown(state_dir: Path):
    board = Blackboard(state_dir)
    run = make_run(board)
    from ctf_agent.contracts import TaskDecision

    decision = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    task = board.create_task(run, decision, new_id("task"))
    call = ToolCall(
        action_id=new_id("action"),
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="fixture.replay",
        tool_version="1",
        arguments={"fixture_id": "x"},
        idempotency_key="idem",
    )
    board.reserve_action(task, call, board.budget_state(run.run_id))
    board.start_action(call.action_id)
    board.close()

    board = Blackboard(state_dir)
    try:
        report = board.recover(run.run_id)
        assert report["unknown_actions"] == 1
        action = board.list_actions(run.run_id)[0]
        assert action["status"] == ActionStatus.OUTCOME_UNKNOWN.value
    finally:
        board.close()


def test_artifact_hash_permissions_and_containment(board: Blackboard):
    run = make_run(board)
    ref = board.artifacts.put_bytes(
        b"payload",
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    path = board.state_dir / ref.relative_path
    assert path.is_file()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == ref.sha256
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    with board.db.tx() as conn:
        conn.execute(
            "UPDATE artifacts SET relative_path = '../escape' WHERE artifact_id = ?",
            (ref.artifact_id,),
        )
    with pytest.raises(Exception):
        board.artifacts.read(ref.artifact_id, run_id=run.run_id)


def test_artifact_symlink_escape_is_rejected(board: Blackboard, tmp_path: Path):
    run = make_run(board)
    ref = board.artifacts.put_bytes(
        b"secret",
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    path = board.state_dir / ref.relative_path
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(Exception):
        board.artifacts.read(ref.artifact_id, run_id=run.run_id)


def test_orphan_artifacts_are_quarantined(board: Blackboard):
    run = make_run(board)
    directory = board.artifacts.artifacts_dir(run.run_id)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "orphan.bin").write_bytes(b"no provenance")
    report = board.recover(run.run_id)
    assert report["quarantined_artifacts"] == 1
    assert (directory / "_orphan" / "orphan.bin").is_file()


def test_resume_does_not_clear_a_stop_request(board: Blackboard):
    run = make_run(board)
    board.request_stop(run.run_id)
    board.request_resume(run.run_id)
    assert board.stop_requested(run.run_id) is True


def test_official_completed_flag_without_flag_count_completes(board: Blackboard):
    from ctf_agent.core.state import is_complete

    run = make_run(board, flag_count=0)
    completed = run.model_copy(update={"official_is_completed": True})
    assert is_complete(completed, [], None) is True


def test_progress_is_monotonic(board: Blackboard):
    run = make_run(board)
    from ctf_agent.contracts import ChallengeProgress

    board.update_progress(
        run.run_id,
        ChallengeProgress(
            platform="mock", challenge_id=run.challenge_id, flag_count=2,
            correct_flag_count=1, is_completed=False,
        ),
    )
    stored = board.update_progress(
        run.run_id,
        ChallengeProgress(
            platform="mock", challenge_id=run.challenge_id, flag_count=2,
            correct_flag_count=0, is_completed=False,
        ),
    )
    assert stored.correct_flag_count == 1
    assert board.get_run(run.run_id).official_correct_flag_count == 1


def test_taint_and_snapshot_redaction(board: Blackboard):
    run = make_run(board)
    board.add_tainted_values(run.run_id, ["flag{input}"], first_action_id="act-1")
    assert board.is_tainted(run.run_id, "flag{input}")
    board.add_claim(
        Claim(
            claim_id=new_id("claim"),
            run_id=run.run_id,
            claim_type="observed",
            text="response contained flag{secret-value}; Set-Cookie: sid=abc; Path=/",
            status=ClaimStatus.OBSERVED,
            observation_source=ObservationSource.TARGET_DIRECT,
            strength=ClaimStrength.STRONG,
            claim_hash=sha256_hex("secret"),
        )
    )
    snapshot = board.snapshot(run.run_id)
    text = json.dumps(snapshot.model_dump(mode="json"), ensure_ascii=False)
    # This project runs against authorized labs: target flags/cookies are
    # model-facing intelligence and must survive the snapshot.
    assert "flag{secret-value}" in text
    assert "sid=abc" in text
    assert not snapshot.budget["exhausted_reason"]


def test_working_state_derives_surface_credentials_and_session(board: Blackboard):
    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        hypothesis="probe and register",
        objective="find auth surface",
        expected_observation="surface/contract",
        allowed_capabilities=["http.probe_paths", "http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=4,
        max_seconds=30,
    )
    task = board.create_task(run, decision, "task-working-state")
    budget = board.budget_state(run.run_id)

    def add_action(action_id, tool_id, arguments, result):
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id=tool_id,
            tool_version="1",
            arguments=arguments,
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(action_id, result, ActionStatus.OBSERVED, "none")

    add_action(
        "act-probe",
        "http.probe_paths",
        {"base_url": "http://target.test/", "paths": ["/api", "/missing"]},
        ToolResult(
            action_id="act-probe",
            tool_id="http.probe_paths",
            tool_version="1",
            status=ToolResultStatus.OK,
            preview="{}",
            metadata={
                "base_url": "http://target.test/",
                "method": "GET",
                "results": [
                    {
                        "path": "/api",
                        "url": "http://target.test/api",
                        "status": 401,
                        "length": 42,
                        "content_type": "application/json",
                    },
                    {
                        "path": "/missing",
                        "url": "http://target.test/missing",
                        "status": 404,
                        "length": 50,
                    },
                ],
            },
            raw_complete=True,
        ),
    )
    add_action(
        "act-register",
        "http.request",
        {
            "method": "POST",
            "url": "http://target.test/api.php",
            "json": {
                "action": "register",
                "username": "probe-user",
                "password": "probe-pass",
            },
            "headers": {"Content-Type": "application/json"},
        },
        ToolResult(
            action_id="act-register",
            tool_id="http.request",
            tool_version="1",
            status=ToolResultStatus.OK,
            preview='{"success":true}',
            metadata={
                "method": "POST",
                "url": "http://target.test/api.php",
                "final_url": "http://target.test/api.php",
                "status_code": 200,
                "content_type": "application/json",
                "bytes_read": 17,
                "cookies": {"PHPSESSID": "session-1"},
            },
            raw_complete=True,
        ),
    )

    state = board.working_state(run.run_id)
    surface = {
        (item.get("endpoint"), item.get("status"))
        for item in state["known_surface"]
    }
    assert ("http://target.test/api", 401) in surface
    credentials = state["working_credentials"][0]["credentials"]
    values = {item["name"]: item["value"] for item in credentials}
    assert values["username"] == "probe-user"
    assert values["password"] == "probe-pass"
    assert "password" in state["last_success_contract"]["field_names"]
    assert state["session"]["cookies"]["PHPSESSID"] == "session-1"
    assert any("401" in item or "authenticate" in item for item in state["next_candidates"])
    assert state["dropped"]["actions_total"] == 2
    assert state["last_task"]["hypothesis"] == "probe and register"


def test_working_state_direction_state(board: Blackboard):
    run = make_run(board)

    def add_task(task_id: str, direction: str, stop_reason: str):
        decision = TaskDecision(
            kind="act",
            direction=direction,
            hypothesis=f"{direction} hypothesis",
            objective="objective",
            expected_observation="observation",
            allowed_capabilities=["http.request"],
            target_scope_ref=run.scope.scope_id,
            max_tool_calls=1,
            max_seconds=10,
        )
        board.create_task(run, decision, task_id)
        board.finish_task(task_id, "summary", stop_reason)

    add_task("task-dir-1", "auth", "budget_exhausted")
    add_task("task-dir-2", "auth", "budget_exhausted")
    add_task("task-dir-3", "recon", "objective_met")
    add_task("task-dir-4", "analysis", "model_format_error")

    state = board.working_state(run.run_id)
    assert state["direction_state"]["auth"]["budget_exhausted_streak"] == 2
    assert state["direction_state"]["auth"]["no_information_streak"] == 0
    assert state["direction_state"]["analysis"]["format_error_streak"] == 1
    assert state["direction_state"]["analysis"]["no_information_streak"] == 0
    assert state["direction_state"]["recon"]["budget_exhausted_streak"] == 0
    assert state["last_task"]["direction"] == "analysis"


def test_working_state_detects_static_fallbacks(board: Blackboard):
    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        direction="recon",
        hypothesis="static fallback",
        objective="find distinct endpoints",
        expected_observation="different bodies",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=4,
        max_seconds=30,
    )
    task = board.create_task(run, decision, "task-static")
    budget = board.budget_state(run.run_id)

    def add_action(action_id: str, url: str, body_sha256: str):
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id="http.request",
            tool_version="1",
            arguments={
                "method": "GET",
                "url": url,
                "headers": {"User-Agent": "test-agent"},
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
                    "url": url,
                    "final_url": url,
                    "status_code": 200,
                    "body_sha256": body_sha256,
                },
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )

    add_action("act-static-1", "http://target.test/login", "same-body")
    add_action("act-static-2", "http://target.test/register", "same-body")
    add_action("act-static-3", "http://target.test/unique", "other-body")

    state = board.working_state(run.run_id)
    assert state["static_fallbacks"]
    group = state["static_fallbacks"][0]
    assert group["status"] == 200
    assert group["body_sha256"] == "same-body"
    assert set(group["urls"]) == {
        "http://target.test/login",
        "http://target.test/register",
    }
    assert any("semantics remain unknown" in hint for hint in state["next_candidates"])
    # User-Agent is not a credential, and a static 200 URL is not a success.
    assert state["working_credentials"] == []
    assert state["session"]["last_success"]["url"] == "http://target.test/unique"


def test_snapshot_trimming_is_reported(board: Blackboard):
    run = make_run(board)
    for index in range(20):
        board.add_claim(
            Claim(
                claim_id=new_id("claim"),
                run_id=run.run_id,
                claim_type="observed",
                text=f"observation number {index} " + ("x" * 200),
                status=ClaimStatus.OBSERVED,
                observation_source=ObservationSource.TARGET_DIRECT,
                strength=ClaimStrength.WEAK,
                claim_hash=sha256_hex(f"claim-{index}"),
            )
        )
        board.append_event(run.run_id, "test_event", {"index": index, "text": "y" * 100})
    snapshot = board.snapshot(
        run.run_id,
        SnapshotLimits(
            max_verified_claims=1,
            max_observed_claims=1,
            max_events=1,
            max_artifacts=1,
            max_preview_bytes=64,
            max_chars=800,
        ),
    )
    assert any("snapshot trimmed" in warning for warning in snapshot.warnings)


def test_usage_and_budget_accounting(board: Blackboard):
    run = make_run(board, budget=make_budget(max_model_tokens=100))
    from ctf_agent.contracts import UsageReservation

    usage_id = new_id("usage")
    board.reserve_usage(
        UsageReservation(
            usage_id=usage_id,
            run_id=run.run_id,
            role="prime_minister",
            alias="m",
            provider="p",
            key_id="k",
            estimated_prompt_tokens=40,
        )
    )
    board.finish_usage(
        usage_id,
        prompt_tokens=40,
        completion_tokens=20,
        cost_estimate=0.0,
        cost_known=True,
        state="reported",
    )
    totals = board.usage_totals(run.run_id)
    assert totals.total_tokens == 60
    budget = board.budget_state(run.run_id)
    assert budget.model_tokens_remaining == 40


def test_reset_progress_drops_previous_task_completion(board: Blackboard):
    from ctf_agent.contracts import ChallengeProgress

    previous = make_run(board)
    board.update_progress(
        previous.run_id,
        ChallengeProgress(
            platform="mock", challenge_id=previous.challenge_id, flag_count=1,
            correct_flag_count=1, is_completed=True,
        ),
    )
    current = make_run(board)
    board.reset_progress("mock", current.challenge_id)
    stored = board.update_progress(
        current.run_id,
        ChallengeProgress(
            platform="mock", challenge_id=current.challenge_id, flag_count=1,
            correct_flag_count=0, is_completed=False,
        ),
    )
    assert stored.correct_flag_count == 0
    assert stored.is_completed is False
    run = board.get_run(current.run_id)
    assert run.official_correct_flag_count == 0
    assert run.official_is_completed is False


def test_cross_run_primitive_memory_is_sanitized_and_requires_opt_in(board: Blackboard):
    first = make_run(board)
    decision = TaskDecision(
        kind="act",
        direction="injection",
        hypothesis="log poisoning may execute",
        objective="confirm execution",
        expected_observation="command output",
        allowed_capabilities=["http.request"],
        target_scope_ref=first.scope.scope_id,
        max_tool_calls=2,
        max_seconds=30,
    )
    task = board.create_task(first, decision, "task-memory")
    budget = board.budget_state(first.run_id)
    call = ToolCall(
        action_id="act-memory",
        run_id=first.run_id,
        task_id=task.task_id,
        tool_id="http.request",
        tool_version="1",
        arguments={
            "method": "GET",
            "url": "http://127.0.0.1:8080/poison.php",
            "headers": {"User-Agent": "<?php system($_GET['c']); ?>", "Cookie": "sid=secret"},
        },
        idempotency_key="idem-memory",
    )
    board.reserve_action(task, call, budget)
    board.start_action("act-memory")
    board.finish_action(
        "act-memory",
        ToolResult(
            action_id="act-memory",
            tool_id="http.request",
            tool_version="1",
            status=ToolResultStatus.OK,
            preview="uid=33",
            metadata={"status_code": 200, "url": "http://127.0.0.1:8080/poison.php"},
            raw_complete=True,
        ),
        ActionStatus.OBSERVED,
        "none",
    )
    board.add_fact(
        Fact(
            fact_id="fact-memory",
            run_id=first.run_id,
            kind=FactKind.PRIMITIVE,
            title="log poisoning execution",
            data={},
            status=FactStatus.UNVERIFIED,
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id="act-memory",
            fact_hash=sha256_hex("memory"),
        )
    )

    with pytest.raises(Exception):
        make_run(board, instance_id="inst-other", carryover_run_id=first.run_id)
    second = make_run(
        board,
        instance_id="inst-other",
        carryover_run_id=first.run_id,
        allow_cross_instance_carryover=True,
    )
    entries = board.carryover_primitive_memory(second.run_id)
    assert entries
    entry = entries[0]
    assert entry["tool_id"] == "http.request"
    assert entry["status"] == "unverified"
    assert entry["arguments"]["headers"]["Cookie"] == "<redacted>"
    assert "<?php" in entry["arguments"]["headers"]["User-Agent"]
    assert entry["source_run_id"] == first.run_id
    assert entry["source_fact_id"] == "fact-memory"
    assert entry["is_current_fact"] is False
    assert "fact_id" not in entry
