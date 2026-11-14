from __future__ import annotations

from typing import Any

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import create_run
from ctf_agent.config import AgentConfig
from ctf_agent.contracts import Budget, ChallengeInfo, ChallengeSpec, Scope
from ctf_agent.models.fake import ScriptedModelGateway
from ctf_agent.platform.mock import MockPlatform


def make_scope(**overrides: Any) -> Scope:
    data = {
        "schema_version": 1,
        "scope_id": "scope-test",
        "authorized": True,
        "allowed_hosts": ["127.0.0.1"],
        "allowed_cidrs": [],
        "allowed_ports": [],
        "allowed_schemes": ["http", "https"],
    }
    data.update(overrides)
    return Scope.model_validate(data)


def make_budget(**overrides: Any) -> Budget:
    data = {
        "schema_version": 1,
        "max_wall_seconds": 120,
        "max_model_tokens": 100_000,
        "max_model_calls": 50,
        "max_tool_calls": 30,
        "max_tool_calls_per_task": 8,
        "max_submissions": 10,
        "max_inspect_decisions": 4,
        "max_decisions": 15,
    }
    data.update(overrides)
    return Budget.model_validate(data)


def make_agent(**overrides: Any) -> AgentConfig:
    data = {
        "schema_version": 1,
        "state_dir": ".",
        "tool_profile": "test",
        "log_level": "WARNING",
    }
    data.update(overrides)
    return AgentConfig.model_validate(data)


def make_run(board: Blackboard, *, challenge_id: str = "c01", flag_count: int = 1,
             correct: int = 0, target: str = "http://127.0.0.1:8080/",
             platform: str = "mock", scope: Scope | None = None,
             budget: Budget | None = None, instance_id: str = "inst-test",
             goal: str = "find the flag", **kwargs: Any):
    return create_run(
        board,
        challenge=ChallengeSpec(
            challenge_id=challenge_id,
            goal=goal,
            target=target,
            instance_id=instance_id,
            flag_count=flag_count,
        ),
        scope=scope or make_scope(),
        budget=budget or make_budget(),
        target=target,
        instance_id=instance_id,
        platform_name=platform,
        baseline_correct_flag_count=correct,
        official_flag_count=flag_count,
        official_correct_flag_count=correct,
        official_is_completed=bool(flag_count and correct >= flag_count),
        **kwargs,
    )


def make_platform(*, challenge_id: str = "c01", flag_count: int = 1,
                  correct: int = 0, **kwargs: Any) -> MockPlatform:
    return MockPlatform(
        [
            ChallengeInfo(
                challenge_id=challenge_id,
                flag_count=flag_count,
                correct_flag_count=correct,
                container_status="available",
            )
        ],
        **kwargs,
    )


def make_script() -> ScriptedModelGateway:
    return ScriptedModelGateway()


class LedgerScript(ScriptedModelGateway):
    """A fixed policy; substitute only opaque IDs created during execution."""

    def __init__(self, board, run_id):
        super().__init__(usage_store=board)
        self.board = board
        self.run_id = run_id

    def complete(self, **kwargs):
        import json
        if kwargs["role"] == "prime_minister":
            item = next((item for item in self.queue if item.role == "prime_minister"), None)
            if item is not None:
                payload = json.loads(item.payload)
                if payload.get("kind") == "_inspect_latest":
                    actions = self.board.list_actions(self.run_id)
                    result = json.loads(actions[-1]["result_json"])
                    item.payload = json.dumps({
                        "kind": "inspect",
                        "artifact_refs": [result["artifact_refs"][0]["artifact_id"]],
                        "offset_bytes": 0, "limit_bytes": payload.get("limit_bytes", 512),
                    })
                elif payload.get("kind") == "_resume_latest":
                    intent = self.board.list_intents(self.run_id)[-1]
                    task = self.board.list_tasks(self.run_id)[-1]
                    item.payload = json.dumps({
                        "kind": "act", "resume_intent_id": intent.intent_id,
                        "max_tool_calls": task.decision.max_tool_calls,
                        "max_seconds": task.decision.max_seconds,
                    })
        return super().complete(**kwargs)


def recorded_http_tool(outputs):
    """HTTP contract with full raw artifacts and no socket use."""
    from ctf_agent.tools.http_request import HttpRequestTool
    from ctf_agent.contracts import ObservationSource, ToolResult
    from ctf_agent.jsonutil import sha256_hex

    class RecordedHttp(HttpRequestTool):
        def __init__(self):
            super().__init__()
            self.outputs = list(outputs)
            self.executed_arguments = []

        def execute(self, args, context):
            self.executed_arguments.append(args)
            record = self.outputs.pop(0)
            raw = record["body"].encode()
            action_id = context.options["action_id"]
            artifact = self._write_artifact(
                context, raw, media_type="text/plain",
                observation_source=ObservationSource.TARGET_DIRECT,
                source_action_id=action_id, max_output_bytes=self.spec().max_output_bytes,
            )
            return ToolResult(
                action_id=action_id, tool_id=self.spec().tool_id, tool_version="1",
                status="ok", raw_complete=True, preview=record["body"],
                artifact_refs=[artifact],
                metadata={
                    "status_code": record.get("status", 200), "body_sha256": sha256_hex(raw),
                    "method": args.get("method", "GET"), "url": args["url"],
                    "final_url": args["url"], "response_headers": record.get("headers", {}),
                },
            )

    return RecordedHttp()


def control_replay(tmp_path, *, enabled, scenario, seed=23, recoveries=1):
    """Synthetic policy replay. No learned solving quality is measured here."""
    from ctf_agent.jsonutil import sha256_hex
    from ctf_agent.tools.registry import ToolRegistry
    from ctf_agent.bootstrap import build_offline_runner

    state = tmp_path / "state"
    board = Blackboard(state)
    nonce = sha256_hex(f"synthetic-fixture-{seed}")[:24]
    run = make_run(
        board, target=f"http://127.0.0.1:8080/{nonce}",
        budget=make_budget(max_model_tokens=500000, max_inspect_decisions=8),
    )
    flag = f"flag{{{sha256_hex(nonce)}}}"
    class FixturePlatform(MockPlatform):
        def submit(self, challenge_id, candidate):
            if candidate != flag:
                self.rejected.add(candidate)
            return super().submit(challenge_id, candidate)

    platform = FixturePlatform(list(make_platform().challenges.values()))
    script = LedgerScript(board, run.run_id)
    config = make_agent(
        decision_control_enabled=enabled, max_control_recoveries=recoveries,
        max_no_progress_tasks=2, model_latency_fallback_seconds=1,
        progress_audit_every_steps=0,
    )

    def act(index, calls=2, dimension="baseline"):
        return {
            "kind": "act", "direction": "recon",
            "hypothesis": f"controlled observation {index} may distinguish the conditions",
            "objective": "obtain a controlled observation",
            "expected_observation": "a reproducible primitive with raw evidence",
            "expected_fact_kind": "primitive",
            "allowed_capabilities": ["http.request"],
            "experiment_dimension": dimension,
            "max_tool_calls": calls, "max_seconds": 30,
        }

    def request(index):
        return {"kind": "tool_call", "tool_id": "http.request",
                "arguments": {"url": run.target, "method": "GET", "params": {"sample": str(index)}}}

    done = {"kind": "done", "summary": "Recorded the observation; interpretation remains unknown.",
            "stop_reason": "objective_met"}
    outputs = []
    if scenario == "inspection":
        script.add("prime_minister", act(0))
        script.add("executor", request(0)).add("executor", done)
        outputs.append({"status": 500, "body": f"generic error {nonce}"})
        for _ in range(3):
            script.add("prime_minister", {"kind": "_inspect_latest"})
        script.add("prime_minister", act(1))
        script.add("executor", request(1))
        outputs.append({"body": flag})
    elif scenario in {"continuation", "pause"}:
        script.add("prime_minister", act(0, calls=1 if scenario == "continuation" else 2))
        script.add("executor", request(0))
        outputs.append({"status": 500, "body": f"generic error {nonce}"})
        script.add("prime_minister", {"kind": "_resume_latest"})
        script.add("executor", request(1))
        outputs.append({"body": flag})
    else:
        count = 4 if scenario == "stagnation" else 8
        for index in range(count):
            final = scenario == "stagnation" and index == count - 1
            script.add("prime_minister", act(index, dimension="verification" if final else "baseline"))
            script.add("executor", request(index))
            outputs.append({"body": flag if final else f"unchanged observation {nonce}"})
            if not final:
                script.add("executor", done)
    runner, live_board = build_offline_runner(
        state_dir=state, run=run, script=script,
        fixture_responses={}, platform=platform, config=config,
    )
    tool = recorded_http_tool(outputs)
    catalog = ToolRegistry(
        [tool if spec.tool_id == "http.request" else runner.deps.catalog.get(spec.tool_id)
         for spec in runner.deps.catalog.specs()],
        profile="test",
    )
    runner.deps.catalog = catalog
    runner.deps.executor.catalog = catalog
    board.close()
    script.board = live_board
    script.usage_store = live_board
    return runner, live_board, script, tool, platform
