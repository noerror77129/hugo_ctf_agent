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
