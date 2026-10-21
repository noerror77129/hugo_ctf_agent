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
    ObservationSource,
    RunStatus,
    ToolCall,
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
    assert "flag{secret-value}" not in text
    assert "<redacted>" in text
    # Target session cookies are model-facing evidence and must survive the
    # snapshot; only flags/provider secrets are redacted there.
    assert "sid=abc" in text
    assert not snapshot.budget["exhausted_reason"]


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
