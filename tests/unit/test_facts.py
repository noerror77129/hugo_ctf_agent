"""Typed facts, deterministic ingestion, intents and frontier."""
from __future__ import annotations

from ctf_agent import facts as fact_ingest
from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import (
    FactKind,
    FactStatus,
    IntentRecord,
    IntentStatus,
    ObservationSource,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)

from helpers import make_run


def _call(tool_id: str, arguments: dict, action_id: str = "act-1") -> ToolCall:
    return ToolCall(
        action_id=action_id,
        run_id="run",
        task_id="task",
        tool_id=tool_id,
        tool_version="1",
        arguments=arguments,
        idempotency_key=f"idem-{action_id}",
    )


def _result(metadata: dict, *, artifacts: list[str] | None = None) -> ToolResult:
    from ctf_agent.contracts import ArtifactRef

    return ToolResult(
        action_id="act-1",
        tool_id="http.request",
        tool_version="1",
        status=ToolResultStatus.OK,
        preview="{}",
        artifact_refs=[
            ArtifactRef(
                artifact_id=artifact,
                run_id="run",
                instance_id="inst",
                relative_path=f"runs/{artifact}",
                sha256="a" * 64,
                size_bytes=10,
                media_type="text/html",
                source_tool="http.request",
                observation_source=ObservationSource.TARGET_DIRECT,
            )
            for artifact in (artifacts or [])
        ],
        metadata=metadata,
        raw_complete=True,
    )


def test_http_observation_ingests_endpoint_session_and_credential(board: Blackboard):
    run = make_run(board)
    call = _call(
        "http.request",
        {
            "method": "POST",
            "url": "http://target.test/login",
            "json": {"username": "alice", "password": "secret"},
        },
    )
    result = _result(
        {
            "method": "POST",
            "url": "http://target.test/login",
            "final_url": "http://target.test/login",
            "status_code": 200,
            "content_type": "text/html",
            "body_sha256": "body",
            "bytes_read": 42,
            "cookies": {"PHPSESSID": "abc"},
        },
        artifacts=["art-1"],
    )
    ingested = fact_ingest.ingest_observation(
        run,
        call,
        result,
        observation_source=ObservationSource.TARGET_DIRECT,
        raw_complete=True,
    )
    kinds = {fact.kind for fact in ingested}
    assert FactKind.ENDPOINT in kinds
    assert FactKind.SESSION in kinds
    assert FactKind.CREDENTIAL in kinds
    endpoint = next(fact for fact in ingested if fact.kind == FactKind.ENDPOINT)
    assert endpoint.status == FactStatus.VERIFIED
    assert endpoint.evidence_refs == ["art-1"]
    session = next(fact for fact in ingested if fact.kind == FactKind.SESSION)
    assert session.status == FactStatus.UNVERIFIED
    credential = next(fact for fact in ingested if fact.kind == FactKind.CREDENTIAL)
    assert credential.status == FactStatus.UNVERIFIED
    assert credential.data["field_names"] == ["password", "username"]


def test_probe_and_js_endpoints_become_endpoint_facts(board: Blackboard):
    run = make_run(board)
    probe = fact_ingest.ingest_observation(
        run,
        _call("http.probe_paths", {"base_url": "http://target.test"}),
        _result(
            {
                "base_url": "http://target.test",
                "method": "GET",
                "results": [
                    {
                        "path": "/admin",
                        "url": "http://target.test/admin",
                        "status": 403,
                        "length": 12,
                    }
                ],
            }
        ),
        observation_source=ObservationSource.TARGET_DIRECT,
        raw_complete=True,
    )
    assert len(probe) == 1
    assert probe[0].kind == FactKind.ENDPOINT
    assert probe[0].data["status"] == 403

    js = fact_ingest.ingest_observation(
        run,
        _call("js.extract_endpoints", {"artifact_id": "art-1"}),
        _result({"endpoints": ["http://target.test/api.php?action=list"]}),
        observation_source=ObservationSource.ARTIFACT,
        raw_complete=True,
    )
    assert len(js) == 1
    assert js[0].kind == FactKind.ENDPOINT
    assert js[0].data["source"] == "js"


def test_add_fact_dedupes_identical_facts(board: Blackboard):
    run = make_run(board)
    call = _call("http.request", {"method": "GET", "url": "http://target.test/"})
    result = _result(
        {
            "method": "GET",
            "url": "http://target.test/",
            "status_code": 200,
            "body_sha256": "body",
        },
        artifacts=["art-1"],
    )
    ingested = fact_ingest.ingest_observation(
        run,
        call,
        result,
        observation_source=ObservationSource.TARGET_DIRECT,
        raw_complete=True,
    )
    stored, created = board.add_fact(ingested[0])
    assert created is True
    again, created_again = board.add_fact(ingested[0].model_copy(
        update={"fact_id": "fact-other"}
    ))
    assert created_again is False
    assert again.fact_id == stored.fact_id


def test_frontier_prefers_unverified_facts_and_skips_consumed(board: Blackboard):
    run = make_run(board)
    endpoint, _ = board.add_fact(
        fact_ingest.ingest_observation(
            run,
            _call("http.request", {"method": "GET", "url": "http://target.test/api"}),
            _result(
                {
                    "method": "GET",
                    "url": "http://target.test/api",
                    "status_code": 401,
                    "body_sha256": "body",
                },
                artifacts=["art-1"],
            ),
            observation_source=ObservationSource.TARGET_DIRECT,
            raw_complete=True,
        )[0]
    )
    credential, _ = board.add_fact(
        fact_ingest.model_fact(
            run,
            {
                "kind": "credential",
                "title": "login credential",
                "data": {"username": "alice", "origin": "http://target.test"},
            },
            intent_id=None,
            action_id=None,
            evidence_refs=["art-1"],
        )
    )
    board.add_intent(
        IntentRecord(
            intent_id="intent-1",
            run_id=run.run_id,
            from_fact_ids=[endpoint.fact_id],
            expected_fact_kind=FactKind.CONTRACT,
            direction="auth",
            objective="consume endpoint",
            status=IntentStatus.DONE,
        )
    )
    graph = board.fact_graph(run.run_id)
    frontier_ids = {item["fact_id"] for item in graph["frontier"]}
    assert credential.fact_id in frontier_ids
    assert endpoint.fact_id not in frontier_ids
    credential_item = next(
        item for item in graph["frontier"] if item["fact_id"] == credential.fact_id
    )
    assert credential_item["reason"].startswith("verify")


def test_duplicate_intent_is_structural(board: Blackboard):
    run = make_run(board)
    base = IntentRecord(
        intent_id="intent-1",
        run_id=run.run_id,
        from_fact_ids=["fact-a", "fact-b"],
        expected_fact_kind=FactKind.CREDENTIAL,
        direction="auth",
        objective="login",
        status=IntentStatus.DONE,
    )
    board.add_intent(base)
    duplicate = board.duplicate_intent(
        run.run_id,
        ["fact-b", "fact-a"],
        FactKind.CREDENTIAL,
        "auth",
    )
    assert duplicate is not None
    assert duplicate.intent_id == "intent-1"
    assert (
        board.duplicate_intent(
            run.run_id, ["fact-b", "fact-a"], FactKind.LOOT, "auth"
        )
        is None
    )


def test_verify_promotes_session_and_credential(board: Blackboard):
    from ctf_agent import verify as fact_verify
    from ctf_agent.contracts import ActionStatus, TaskDecision, ToolResultStatus

    run = make_run(board)
    decision = TaskDecision(
        kind="act",
        direction="auth",
        hypothesis="login",
        objective="login",
        expected_observation="session",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=5,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-verify")
    budget = board.budget_state(run.run_id)

    def add_action(action_id: str, arguments: dict, metadata: dict):
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id="http.request",
            tool_version="1",
            arguments=arguments,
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
                metadata=metadata,
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )
        return call

    login_args = {
        "method": "POST",
        "url": "http://target.test/login",
        "json": {"username": "alice", "password": "secret"},
    }
    login_meta = {
        "method": "POST",
        "url": "http://target.test/login",
        "final_url": "http://target.test/login",
        "status_code": 200,
        "body_sha256": "login-body",
        "cookies": {"PHPSESSID": "abc"},
    }
    login_call = add_action("act-login", login_args, login_meta)
    add_action(
        "act-dash",
        {"method": "GET", "url": "http://target.test/dashboard"},
        {
            "method": "GET",
            "url": "http://target.test/dashboard",
            "final_url": "http://target.test/dashboard",
            "status_code": 200,
            "body_sha256": "dashboard-body",
            "cookies": {"PHPSESSID": "abc"},
        },
    )

    ingested = fact_ingest.ingest_observation(
        run,
        login_call,
        _result(login_meta, artifacts=["art-login"]),
        observation_source=ObservationSource.TARGET_DIRECT,
        raw_complete=True,
    )
    for fact in ingested:
        board.add_fact(fact)

    promoted = fact_verify.verify_pending(board, run.run_id)
    assert promoted
    facts = {fact.kind: fact for fact in board.list_facts(run.run_id)}
    assert facts[FactKind.SESSION].status == FactStatus.VERIFIED
    assert facts[FactKind.CREDENTIAL].status == FactStatus.VERIFIED


def test_model_facts_require_current_run_artifact_evidence(board: Blackboard):
    from ctf_agent.contracts import TaskOutcome
    from ctf_agent.core.runner import Runner

    run = make_run(board)
    ref = board.artifacts.put_chunks(
        [b"evidence"],
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="http.request",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    runner = Runner.__new__(Runner)
    runner.board = board
    runner.run_id = run.run_id
    outcome = TaskOutcome(
        task_id="task-1",
        summary="model claims",
        stop_reason="objective_met",
        fact_drafts=[
            {
                "kind": "credential",
                "title": "valid evidence",
                "data": {"username": "alice"},
                "evidence_refs": [ref.artifact_id],
            },
            {
                "kind": "credential",
                "title": "no evidence",
                "data": {"username": "bob"},
                "evidence_refs": ["action-missing"],
            },
        ],
    )
    created = runner._record_model_facts(outcome, None, "intent-1")
    assert len(created) == 1
    assert created[0].status == FactStatus.UNVERIFIED
    assert created[0].evidence_refs == [ref.artifact_id]
