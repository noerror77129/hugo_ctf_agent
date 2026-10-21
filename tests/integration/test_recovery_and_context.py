"""Context rebuild, cleanup and model-failure audit."""
from __future__ import annotations

from pathlib import Path

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import build_offline_runner
from ctf_agent.contracts import (
    Claim,
    ClaimStatus,
    ClaimStrength,
    ObservationSource,
    RunStatus,
)
from ctf_agent.ids import new_id
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.platform.extractor import RegexFlagExtractor
from helpers import make_agent, make_budget, make_platform, make_run, make_script


def _finish():
    return {"kind": "finish", "reason": "stop", "proposed_outcome": "stopped"}


def test_planner_context_is_rebuilt_from_blackboard(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board, flag_count=0, target="http://127.0.0.1:8080/")
    board.add_claim(
        Claim(
            claim_id=new_id("claim"),
            run_id=run.run_id,
            claim_type="http_observation",
            text="endpoint /api is reachable from the target",
            status=ClaimStatus.VERIFIED,
            observation_source=ObservationSource.TARGET_DIRECT,
            strength=ClaimStrength.STRONG,
            verification_basis="raw_exact_match",
            claim_hash=sha256_hex("ctx"),
        )
    )
    board.close()
    script = make_script()
    script.add("prime_minister", _finish(), expect_contains="endpoint /api is reachable")
    platform = make_platform(flag_count=0)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=script,
        fixture_responses={},
        platform=platform,
        config=make_agent(),
    )
    try:
        outcome = runner.run()
        assert outcome.status == "stopped"
        prompt = "\n".join(
            str(message.get("content", ""))
            for message in script.prompts[0]["messages"]
        )
        assert "endpoint /api is reachable" in prompt
    finally:
        board.close()


def test_cleanup_runs_on_terminal_but_not_on_pause(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board, flag_count=0)
    board.request_pause(run.run_id)
    board.close()
    calls: list[str] = []
    script = make_script()
    script.add("prime_minister", _finish())
    platform = make_platform(flag_count=0)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=script,
        fixture_responses={},
        platform=platform,
        config=make_agent(),
        cleanup=lambda: calls.append("cleanup"),
    )
    try:
        paused = runner.run()
        assert paused.status == "paused"
        assert calls == []
        board.request_resume(run.run_id)
        board.transition(run.run_id, RunStatus.RUNNING, "resume")
        stopped = runner.run()
        assert stopped.status == "stopped"
        assert calls == ["cleanup"]
    finally:
        board.close()


def test_terminal_run_is_not_mutated_by_a_second_run(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board, flag_count=1, correct=1)
    board.close()
    platform = make_platform(flag_count=1, correct=1)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=make_script(),
        fixture_responses={},
        platform=platform,
        config=make_agent(),
    )
    try:
        first = runner.run()
        assert first.status == "completed"
        count = len(board.list_events(run.run_id, limit=10000))
        second = runner.run()
        assert second.status == "completed"
        assert len(board.list_events(run.run_id, limit=10000)) == count
    finally:
        board.close()


def test_recovery_scans_and_submits_unprocessed_artifact(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    decoys = {f"flag{{decoy-{index}}}" for index in range(20)}
    run = make_run(board, flag_count=1, budget=make_budget(max_submissions=25))
    raw = (" ".join(sorted(decoys)) + " ").encode() + b"A" * 70000
    raw += b" flag{recovered-artifact}"
    ref = board.artifacts.put_bytes(
        raw,
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="http.request",
        source_action_id="act-recovered",
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=100000,
    )
    first = RegexFlagExtractor().extract(
        run=run,
        artifact=ref,
        raw_bytes=raw,
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
    )[0]
    board.add_candidate(first)
    board.transition(run.run_id, RunStatus.RUNNING, "start")
    board.close()
    platform = make_platform(flag_count=1, rejected=decoys)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=make_script(),
        fixture_responses={},
        platform=platform,
        config=make_agent(),
    )
    try:
        outcome = runner.run()
        assert outcome.status == "completed"
        assert len(board.list_candidates(run.run_id, limit=None)) == 21
        assert len(board.list_artifacts(run.run_id, limit=None)) >= 1
        assert platform.submit_calls() == 21
        assert platform.submissions[-1]["flag"] == "flag{recovered-artifact}"
    finally:
        board.close()


def test_model_failure_is_audited_and_blocks_run(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board, flag_count=0)
    board.close()
    script = make_script()
    script.add("prime_minister", "unused", fail="provider down")
    platform = make_platform(flag_count=0)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=script,
        fixture_responses={},
        platform=platform,
        config=make_agent(),
    )
    try:
        outcome = runner.run()
        assert outcome.status == "blocked"
        assert board.get_run(run.run_id).status == RunStatus.BLOCKED
        assert any(
            event.type == "model_failure" for event in board.list_events(run.run_id)
        )
    finally:
        board.close()
