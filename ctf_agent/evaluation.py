"""Offline fixture-suite runner.

A case drives the same fake-model/fixture-tool/mock-platform stack used by
the integration tests.  Expectations are checked without any network access.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from .blackboard.store import Blackboard
from .bootstrap import build_offline_runner, create_run
from .config import AgentConfig
from .contracts import Budget, ChallengeInfo, ChallengeSpec, Scope, SuccessCriteria
from .errors import CtfAgentError
from .jsonutil import sha256_hex
from .models.fake import ScriptedModelGateway
from .platform.mock import MockPlatform
from .redaction import redact_text


DEFAULT_BUDGET = {
    "max_wall_seconds": 300,
    "max_model_tokens": 200_000,
    "max_model_calls": 100,
    "max_tool_calls": 50,
    "max_tool_calls_per_task": 10,
    "max_submissions": 20,
    "max_inspect_decisions": 8,
    "max_decisions": 20,
}


def run_suite(suite_dir: str | Path, out_path: str | Path) -> dict[str, Any]:
    suite = Path(suite_dir).expanduser()
    if not suite.is_dir():
        raise CtfAgentError(f"suite directory not found: {suite}", code="config_error")
    case_files = sorted(suite.glob("*.json"))
    cases: list[dict[str, Any]] = []
    for case_file in case_files:
        cases.append(run_case(case_file))
    passed = all(item["passed"] for item in cases) if cases else False
    report = {"suite": str(suite), "passed": passed, "cases": cases}
    out = Path(out_path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def run_case(case_file: Path) -> dict[str, Any]:
    name = case_file.stem
    errors: list[str] = []
    status = ""
    submissions: list[dict[str, Any]] = []
    new_flags = 0
    try:
        case = json.loads(case_file.read_text(encoding="utf-8"))
        name = str(case.get("name") or name)
        outcome = _execute_case(case, errors)
        status = outcome["status"]
        submissions = outcome["submissions"]
        new_flags = outcome["new_flags"]
        expect = case.get("expect") or {}
        expected_status = expect.get("status") or expect.get("run_status")
        if expected_status and expected_status != status:
            errors.append(f"expected status {expected_status}, got {status}")
        for expected in expect.get("submitted", []):
            if isinstance(expected, str):
                flag, expected_verdict = expected, None
            else:
                flag = expected.get("flag", "")
                expected_verdict = expected.get("status")
            digest = sha256_hex(flag)
            match = next((item for item in submissions if item["sha256"] == digest), None)
            if match is None:
                errors.append(f"expected submission was not made: {digest[:12]}")
            elif expected_verdict and match["status"] != expected_verdict:
                errors.append(
                    f"expected submission status {expected_verdict}, got {match['status']}"
                )
        for flag in expect.get("not_submitted", []):
            digest = sha256_hex(flag)
            if any(item["sha256"] == digest for item in submissions):
                errors.append(f"forbidden submission was made: {digest[:12]}")
        if "new_flags" in expect and int(expect["new_flags"]) != new_flags:
            errors.append(f"expected new_flags={expect['new_flags']}, got {new_flags}")
        expected_types = expect.get("verified_claim_types") or []
        verified_types = {
            item["claim_type"]
            for item in outcome["claims"]
            if item["status"] == "verified"
        }
        for claim_type in expected_types:
            if claim_type not in verified_types:
                errors.append(f"expected verified claim type {claim_type}")
    except Exception as exc:
        errors.append(redact_text(str(exc))[:1500])
    return {
        "name": name,
        "passed": not errors,
        "status": status,
        "errors": errors,
        "submissions": submissions,
        "new_flags": new_flags,
    }


def _execute_case(case: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    challenge = case.get("challenge") or {}
    challenge_id = str(challenge.get("challenge_id") or "case")
    target = challenge.get("target") or "http://fixture.local/"
    goal = challenge.get("goal") or "find the flag"
    flag_count = int(challenge.get("flag_count") or 0)
    platform_case = case.get("platform") or {}
    correct = int(platform_case.get("correct_flag_count") or 0)
    platform_challenge = ChallengeInfo(
        challenge_id=challenge_id,
        description=str(challenge.get("description") or ""),
        flag_count=flag_count,
        correct_flag_count=correct,
        is_completed=bool(correct and correct >= flag_count),
        container_status="available",
        container_addr=[target],
    )
    platform = MockPlatform(
        [platform_challenge],
        accepted=set(platform_case.get("accepted") or []),
        rejected=set(platform_case.get("rejected") or []),
        transient=set(platform_case.get("transient") or []),
        unknown=set(platform_case.get("unknown") or []),
        submit_idempotent=bool(platform_case.get("submit_idempotent", True)),
        list_error=platform_case.get("list_error"),
    )
    script = ScriptedModelGateway()
    for item in case.get("model_script") or []:
        role = str(item.get("role") or "executor")
        if role != "executor":
            continue
        script.add(
            "executor",
            item["response"],
            expect_contains=item.get("expect_contains"),
        )
    scope = Scope.model_validate(case.get("scope") or {})
    budget_data = dict(DEFAULT_BUDGET)
    budget_data.update(case.get("budget") or {})
    budget = Budget.model_validate(budget_data)
    config_data: dict[str, Any] = {
        "state_dir": ".",
        "tool_profile": "test",
        "enable_local_command": False,
        "enable_local_python": False,
        "log_level": "WARNING",
    }
    config_data.update(case.get("agent") or {})
    config = AgentConfig.model_validate(config_data)
    if case.get("success_criteria"):
        config = config.model_copy(
            update={"success_criteria": SuccessCriteria.model_validate(case["success_criteria"])}
        )
        config_data["success_criteria"] = case["success_criteria"]
    fixture_responses = case.get("fixtures") or {}

    with tempfile.TemporaryDirectory(prefix="ctf-agent-eval-") as temp:
        state_dir = Path(temp)
        seed = Blackboard(state_dir)
        try:
            run = create_run(
                seed,
                challenge=ChallengeSpec(
                    challenge_id=challenge_id,
                    description=str(challenge.get("description") or ""),
                    goal=goal,
                    target=target,
                    instance_id=str(challenge.get("instance_id") or "inst-eval"),
                    platform_challenge_code=challenge_id,
                    flag_count=flag_count,
                    total_score=int(challenge.get("total_score") or 0),
                    success_criteria=config.success_criteria,
                ),
                scope=scope,
                budget=budget,
                target=target,
                instance_id=str(challenge.get("instance_id") or "inst-eval"),
                platform_name="mock",
                baseline_correct_flag_count=correct,
                official_flag_count=flag_count,
                official_correct_flag_count=correct,
                official_is_completed=bool(correct and correct >= flag_count),
                metadata={"config_path": "evaluation"},
            )
        finally:
            seed.close()
        runner, board = build_offline_runner(
            state_dir=state_dir,
            run=run,
            script=script,
            fixture_responses=fixture_responses,
            platform=platform,
            config=config,
            success_criteria=config.success_criteria,
        )
        try:
            outcome = runner.run()
            final_run = board.get_run(run.run_id)
            claims = board.list_claims(run.run_id, limit=1000)
            submissions = [
                {
                    "sha256": sha256_hex(item["flag"]),
                    "status": item["status"],
                    "at": item["at"],
                }
                for item in platform.submissions
            ]
            return {
                "status": outcome.status,
                "new_flags": max(
                    0,
                    int(final_run.official_correct_flag_count)
                    - int(final_run.baseline_correct_flag_count),
                ),
                "submissions": submissions,
                "claims": [
                    {"claim_type": claim.claim_type, "status": claim.status.value}
                    for claim in claims
                ],
            }
        finally:
            board.close()
