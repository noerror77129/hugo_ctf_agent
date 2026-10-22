"""M0 offline end-to-end acceptance scenarios."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import build_offline_runner, create_run
from ctf_agent.contracts import (
    ChallengeSpec,
    Claim,
    ClaimStatus,
    ClaimStrength,
    ObservationSource,
    RunStatus,
)
from ctf_agent.ids import new_id
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.errors import ConfigError
from helpers import make_agent, make_budget, make_platform, make_run, make_scope, make_script


pytestmark = pytest.mark.integration


def _act(hypothesis: str = "fixture contains a flag", capabilities=None,
         max_tool_calls: int = 3, **overrides) -> dict:
    data = {
        "kind": "act",
        "hypothesis": hypothesis,
        "objective": "read the fixture and inspect the raw response",
        "expected_observation": "a complete raw response with a flag",
        "allowed_capabilities": capabilities or ["fixture.replay"],
        "max_tool_calls": max_tool_calls,
        "max_seconds": 30,
        "stop_on": ["hypothesis_confirmed", "hypothesis_rejected"],
    }
    data.update(overrides)
    return data


def _tool(fixture_id: str = "resp1", note: str | None = None) -> dict:
    arguments = {"fixture_id": fixture_id}
    if note is not None:
        arguments["note"] = note
    return {
        "kind": "tool_call",
        "tool_id": "fixture.replay",
        "arguments": arguments,
        "rationale": "read the recorded response",
    }


def _done(summary: str = "read the fixture", claims: list | None = None) -> dict:
    return {
        "kind": "done",
        "summary": summary,
        "claims": claims or [],
        "stop_reason": "objective_met",
    }


def _finish(reason: str = "done", outcome: str = "stopped") -> dict:
    return {"kind": "finish", "reason": reason, "proposed_outcome": outcome}


def _execute(tmp_path: Path, *, run, script_items, fixtures, platform,
             agent=None, success_criteria=None):
    state = tmp_path / "state"
    script = make_script()
    for role, payload in script_items:
        script.add(role, payload)
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=script,
        fixture_responses=fixtures,
        platform=platform,
        config=agent or make_agent(),
        success_criteria=success_criteria,
    )
    outcome = runner.run()
    return outcome, board, platform, script


def test_act_execute_extract_submit_complete(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            ("executor", _tool()),
            ("prime_minister", _finish()),
        ],
        fixtures={"resp1": {"body": "hello flag{m0-accepted}", "source_class": "target_direct"}},
        platform=platform,
    )
    try:
        assert outcome.status == "completed"
        assert platform.submit_calls() == 1
        assert platform.submissions[0]["status"] == "accepted"
        claims = board.list_claims(run.run_id, limit=100)
        assert any(
            claim.status == ClaimStatus.VERIFIED and claim.claim_type == "flag_accepted"
            for claim in claims
        )
        candidates = board.list_candidates(run.run_id)
        assert len(candidates) == 1 and candidates[0].strong
    finally:
        board.close()


def test_model_summary_and_claims_are_never_scanned(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            (
                "executor",
                _done(
                    summary="I found flag{summary-fabrication}",
                    claims=[
                        {
                            "claim_type": "flag",
                            "text": "flag{summary-fabrication}",
                            "quoted_value": "flag{summary-fabrication}",
                        }
                    ],
                ),
            ),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
    )
    try:
        assert platform.submit_calls() == 0
        assert outcome.status == "stopped"
        assert not any(
            claim.status == ClaimStatus.VERIFIED for claim in board.list_claims(run.run_id)
        )
    finally:
        board.close()


def test_truncated_response_is_not_scanned(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            ("executor", _tool()),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={
            "resp1": {
                "body": "prefix flag{truncated-should-not-submit}",
                "source_class": "target_direct",
                "truncated": True,
            }
        },
        platform=platform,
    )
    try:
        assert platform.submit_calls() == 0
        assert not board.list_candidates(run.run_id)
        assert outcome.status == "stopped"
    finally:
        board.close()


def test_request_echo_is_suppressed(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            ("executor", _tool(note="flag{echo-value}")),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={
            "resp1": {
                "body": "you sent flag{echo-value}",
                "source_class": "target_direct",
            }
        },
        platform=platform,
    )
    try:
        assert platform.submit_calls() == 0
        candidates = board.list_candidates(run.run_id)
        assert candidates and candidates[0].status.value == "echo_suppressed"
        assert not any(
            claim.claim_type == "flag_accepted" for claim in board.list_claims(run.run_id)
        )
    finally:
        board.close()


def test_script_stdout_is_weak_until_platform_accepts(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            ("executor", _tool()),
            ("prime_minister", _finish()),
        ],
        fixtures={
            "resp1": {
                "body": "script stdout flag{weak-script}",
                "source_class": "target_script",
            }
        },
        platform=platform,
    )
    try:
        assert platform.submit_calls() == 1
        assert platform.submissions[0]["status"] == "accepted"
        candidates = board.list_candidates(run.run_id)
        assert candidates and candidates[0].strong is False
        assert any(
            claim.claim_type == "flag_accepted"
            and claim.verification_basis == "platform_accepted"
            for claim in board.list_claims(run.run_id)
        )
    finally:
        board.close()


def test_wrong_flag_does_not_complete_run(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform(rejected={"flag{wrong}"})
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act()),
            ("executor", _tool()),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={"resp1": {"body": "flag{wrong}", "source_class": "target_direct"}},
        platform=platform,
    )
    try:
        assert outcome.status == "stopped"
        assert board.get_run(run.run_id).official_correct_flag_count == 0
        assert not any(
            claim.claim_type == "flag_accepted" for claim in board.list_claims(run.run_id)
        )
    finally:
        board.close()


def test_platform_progress_already_complete(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed, correct=1, flag_count=1)
    seed.close()
    platform = make_platform(correct=1)
    outcome, board, platform, _ = _execute(
        tmp_path, run=run, script_items=[], fixtures={}, platform=platform
    )
    try:
        assert outcome.status == "completed"
        assert platform.submit_calls() == 0
    finally:
        board.close()


def test_policy_denied_action_is_not_executed(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act(capabilities=["http.request"])),
            (
                "executor",
                {
                    "kind": "tool_call",
                    "tool_id": "http.request",
                    "arguments": {"method": "GET", "url": "http://192.0.2.10/"},
                    "rationale": "out of scope",
                },
            ),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
    )
    try:
        assert board.list_actions(run.run_id) == []
        assert board.list_artifacts(run.run_id) == []
        assert outcome.status == "stopped"
    finally:
        board.close()


def test_finish_without_official_progress_is_not_completed(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[("prime_minister", _finish(reason="looks done", outcome="completed"))],
        fixtures={},
        platform=platform,
    )
    try:
        assert outcome.status == "stopped"
        assert any(
            event.type == "finish_unverified" for event in board.list_events(run.run_id)
        )
    finally:
        board.close()


def test_pause_and_resume_do_not_duplicate_submission(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.request_pause(run.run_id)
    seed.close()
    platform = make_platform()
    script = make_script()
    script.add("prime_minister", _act())
    script.add("executor", _tool())
    script.add("prime_minister", _finish())
    runner, board = build_offline_runner(
        state_dir=tmp_path / "state",
        run=run,
        script=script,
        fixture_responses={"resp1": {"body": "flag{pause-resume}", "source_class": "target_direct"}},
        platform=platform,
        config=make_agent(),
    )
    try:
        first = runner.run()
        assert first.status == "paused"
        board.request_resume(run.run_id)
        board.transition(run.run_id, RunStatus.RUNNING, "resume")
        second = runner.run()
        assert second.status == "completed"
        assert platform.submit_calls() == 1
    finally:
        board.close()


def test_inspect_reads_artifact_without_tool_call(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    ref = seed.artifacts.put_bytes(
        b"artifact body",
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            (
                "prime_minister",
                {
                    "kind": "inspect",
                    "artifact_refs": [ref.artifact_id],
                    "offset_bytes": 0,
                    "limit_bytes": 64,
                },
            ),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
    )
    try:
        assert board.list_actions(run.run_id) == []
        assert any(
            event.type == "inspection_result" for event in board.list_events(run.run_id)
        )
    finally:
        board.close()


def test_carryover_requires_same_instance_and_only_verified_refs(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    artifact = seed.artifacts.put_bytes(
        b"old artifact",
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    verified = Claim(
        claim_id=new_id("claim"),
        run_id=run.run_id,
        claim_type="verified_fact",
        text="old verified fact",
        status=ClaimStatus.VERIFIED,
        observation_source=ObservationSource.TARGET_DIRECT,
        strength=ClaimStrength.STRONG,
        evidence_refs=[artifact.artifact_id],
        verification_basis="raw_exact_match",
        claim_hash=sha256_hex("old verified fact"),
    )
    seed.add_claim(verified)
    seed.close()
    platform = make_platform()
    script = make_script()
    script.add("prime_minister", _finish())
    board = Blackboard(tmp_path / "state")
    try:
        run2 = create_run(
            board,
            challenge=ChallengeSpec(
                challenge_id=run.challenge_id,
                goal="carryover",
                target=run.target,
                flag_count=1,
            ),
            scope=run.scope,
            budget=make_budget(),
            target=run.target,
            platform_name="mock",
            carryover_run_id=run.run_id,
            carryover_refs=[artifact.artifact_id, verified.claim_id],
        )
        assert run2.instance_id == run.instance_id
        snapshot = board.snapshot(run2.run_id)
        assert any(item["carried_over"] for item in snapshot.facts["verified"])
        with pytest.raises(ConfigError):
            create_run(
                board,
                challenge=ChallengeSpec(
                    challenge_id=run.challenge_id,
                    goal="carryover",
                    target="http://127.0.0.1:9090/",
                    flag_count=1,
                ),
                scope=run.scope,
                budget=make_budget(),
                target="http://127.0.0.1:9090/",
                platform_name="mock",
                carryover_run_id=run.run_id,
                carryover_refs=[artifact.artifact_id],
            )
        with pytest.raises(ConfigError):
            create_run(
                board,
                challenge=ChallengeSpec(
                    challenge_id=run.challenge_id,
                    goal="carryover",
                    target=run.target,
                    instance_id="different-instance",
                    flag_count=1,
                ),
                scope=run.scope,
                budget=make_budget(),
                target=run.target,
                instance_id="different-instance",
                platform_name="mock",
                carryover_run_id=run.run_id,
                carryover_refs=[artifact.artifact_id],
            )
    finally:
        board.close()


def test_reopening_board_after_completion_does_not_resubmit(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[("prime_minister", _act()), ("executor", _tool()), ("prime_minister", _finish())],
        fixtures={"resp1": {"body": "flag{reopen}", "source_class": "target_direct"}},
        platform=platform,
    )
    board.close()
    assert outcome.status == "completed"
    assert platform.submit_calls() == 1

    reopened = Blackboard(tmp_path / "state")
    try:
        run2 = reopened.get_run(run.run_id)
        assert run2.status == RunStatus.COMPLETED
    finally:
        reopened.close()

def test_planner_over_budget_is_clamped_not_rejected(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(
        seed,
        flag_count=0,
        budget=make_budget(max_tool_calls_per_task=2, max_tool_calls=10),
    )
    seed.close()
    platform = make_platform(flag_count=0)
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act(max_tool_calls=10)),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
    )
    try:
        tasks = board.list_tasks(run.run_id)
        assert tasks
        assert tasks[0].decision.max_tool_calls == 2
        events = board.list_events(run.run_id, limit=1000)
        assert not any(event.type == "decision_rejected" for event in events)
        assert any(event.type == "decision_clamped" for event in events)
    finally:
        board.close()



def test_act_records_intent_and_closes_it(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            (
                "prime_minister",
                _act(
                    direction="recon",
                    from_fact_ids=[],
                    expected_fact_kind="endpoint",
                    timebox_seconds=20,
                ),
            ),
            ("executor", _tool()),
            ("executor", _done()),
            ("prime_minister", _finish()),
        ],
        fixtures={"resp1": {"body": "hello", "source_class": "target_direct"}},
        platform=platform,
    )
    try:
        intents = board.list_intents(run.run_id)
        assert len(intents) == 1
        intent = intents[0]
        assert intent.expected_fact_kind.value == "endpoint"
        assert intent.timebox_seconds == 20
        assert intent.status.value in {"failed", "expired"}
        assert intent.finished_at is not None
    finally:
        board.close()


def test_act_with_unknown_fact_is_rejected_before_task_creation(tmp_path):
    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            (
                "prime_minister",
                _act(
                    direction="auth",
                    from_fact_ids=["fact-missing"],
                    expected_fact_kind="credential",
                ),
            ),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
    )
    try:
        assert board.list_tasks(run.run_id) == []
        events = board.list_events(run.run_id, limit=1000)
        rejected = [event for event in events if event.type == "intent_rejected"]
        assert rejected
        assert "unknown fact ids" in str(rejected[0].payload)
    finally:
        board.close()


def test_require_fact_grounding_rejects_ungrounded_act(tmp_path):
    from ctf_agent import facts as fact_ingest

    seed = Blackboard(tmp_path / "state")
    run = make_run(seed)
    fact_ingest_fact = fact_ingest.model_fact(
        run,
        {
            "kind": "endpoint",
            "title": "homepage",
            "description": "GET / -> 200",
            "data": {"url": "http://127.0.0.1:8080/", "status": 200},
        },
        intent_id=None,
        action_id=None,
        evidence_refs=["art-seed"],
    )
    # Facts must reference a real artifact; insert the artifact row directly
    # is unnecessary because grounding only checks fact existence.
    seed.add_fact(fact_ingest_fact)
    seed.close()
    platform = make_platform()
    outcome, board, platform, _ = _execute(
        tmp_path,
        run=run,
        script_items=[
            ("prime_minister", _act(direction="auth", hypothesis="no facts cited")),
            ("prime_minister", _finish()),
        ],
        fixtures={},
        platform=platform,
        agent=make_agent(require_fact_grounding=True),
    )
    try:
        events = board.list_events(run.run_id, limit=1000)
        rejected = [event for event in events if event.type == "intent_rejected"]
        assert rejected
        assert "expected_fact_kind" in str(rejected[0].payload)
        assert board.list_tasks(run.run_id) == []
    finally:
        board.close()
