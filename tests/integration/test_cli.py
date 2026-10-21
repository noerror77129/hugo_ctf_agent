"""CLI exit codes and redacted status/export."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import ctf_agent.cli as cli
from ctf_agent.blackboard.store import Blackboard
from ctf_agent.cli import main
from ctf_agent.contracts import (
    Claim,
    ClaimStatus,
    ClaimStrength,
    ObservationSource,
    RunStatus,
)
from ctf_agent.ids import new_id
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.errors import ConfigError
from helpers import make_agent, make_budget, make_run, make_scope


pytestmark = pytest.mark.integration


def test_invalid_config_returns_exit_3(tmp_path: Path, capsys):
    code = main(
        [
            "run",
            "--config",
            str(tmp_path / "missing.json"),
            "--challenge",
            "c",
            "--target",
            "http://127.0.0.1:8080/",
            "--scope",
            str(tmp_path / "missing-scope.json"),
            "--budget",
            str(tmp_path / "missing-budget.json"),
        ]
    )
    assert code == 3


def test_evaluate_returns_zero_for_offline_suite(tmp_path: Path, capsys):
    suite = Path(__file__).resolve().parents[1] / "fixtures" / "m0_suite"
    out = tmp_path / "report.json"
    code = main(["evaluate", "--suite", str(suite), "--out", str(out)])
    assert code == 0
    assert out.is_file()


def test_status_and_export_are_redacted(tmp_path: Path, capsys):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board)
    from ctf_agent.contracts import FlagCandidate, CandidateStatus

    value = "flag{cli-secret}"
    board.add_candidate(
        FlagCandidate(
            candidate_id=new_id("candidate"),
            run_id=run.run_id,
            challenge_id=run.challenge_id,
            instance_id=run.instance_id,
            normalized_value=value,
            value_sha256=sha256_hex(value),
            source_class=ObservationSource.TARGET_DIRECT,
            strong=True,
            status=CandidateStatus.NEW,
        )
    )
    board.add_claim(
        Claim(
            claim_id=new_id("claim"),
            run_id=run.run_id,
            claim_type="http_observation",
            text=f"response contained {value}",
            status=ClaimStatus.OBSERVED,
            observation_source=ObservationSource.TARGET_DIRECT,
            strength=ClaimStrength.STRONG,
            claim_hash=sha256_hex("cli"),
        )
    )
    board.close()

    code = main(["status", run.run_id, "--state-dir", str(state)])
    assert code == 0
    status_output = capsys.readouterr().out
    assert value not in status_output

    out = tmp_path / "export"
    code = main(["export", run.run_id, "--out", str(out), "--state-dir", str(state)])
    assert code == 0
    exported = "\n".join(
        path.read_text(encoding="utf-8") for path in out.iterdir() if path.is_file()
    )
    assert value not in exported
    assert "<redacted>" in exported


def test_stop_transitions_a_paused_run_to_stopped(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board)
    board.transition(run.run_id, RunStatus.RUNNING, "start")
    board.transition(run.run_id, RunStatus.PAUSED, "pause")
    board.close()
    assert main(["stop", run.run_id, "--state-dir", str(state)]) == 0
    board = Blackboard(state)
    try:
        assert board.get_run(run.run_id).status == RunStatus.STOPPED
    finally:
        board.close()


def test_pause_command_writes_control(tmp_path: Path):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board)
    board.close()
    assert main(["pause", run.run_id, "--state-dir", str(state)]) == 0
    board = Blackboard(state)
    try:
        assert board.pause_requested(run.run_id)
    finally:
        board.close()


def test_resume_interrupted_run_but_not_an_active_run(tmp_path: Path, monkeypatch, capsys):
    state = tmp_path / "state"
    board = Blackboard(state)
    run = make_run(board, config_path="test-config.json")
    board.transition(run.run_id, RunStatus.RUNNING, "start")
    board.close()

    loaded = SimpleNamespace(state_dir=state, agent=make_agent(), platform=None)
    monkeypatch.setattr(cli, "load_config", lambda path: loaded)
    monkeypatch.setattr(cli, "build_platform_from_config", lambda config: None)
    started = []

    def build_runner(**kwargs):
        assert kwargs["run"].status == RunStatus.RUNNING
        started.append(kwargs["run"].run_id)

        def finish():
            kwargs["board"].transition(run.run_id, RunStatus.STOPPED, "test_finished")
            return SimpleNamespace(status="stopped")

        return SimpleNamespace(run=finish)

    monkeypatch.setattr(cli, "build_live_runner", build_runner)
    command = ["resume", run.run_id, "--config", "test-config.json"]
    with cli._run_lease(state, run.run_id):
        assert main(command) == 3
    assert not started
    assert "already active" in capsys.readouterr().err

    assert main(command) == 2
    assert started == [run.run_id]
    board = Blackboard(state)
    try:
        assert board.get_run(run.run_id).status == RunStatus.STOPPED
    finally:
        board.close()


def test_new_run_holds_lease_during_execution(tmp_path: Path, monkeypatch):
    state = tmp_path / "state"
    loaded = SimpleNamespace(state_dir=state, agent=make_agent(), platform=None,
                             agent_path=tmp_path / "agent.json")
    monkeypatch.setattr(cli, "load_config", lambda path: loaded)
    monkeypatch.setattr(cli, "load_scope", lambda path: make_scope())
    monkeypatch.setattr(cli, "load_budget", lambda path: make_budget())
    monkeypatch.setattr(cli, "build_platform_from_config", lambda config: None)

    def build_runner(**kwargs):
        run = kwargs["run"]

        def finish():
            with pytest.raises(ConfigError, match="already active"):
                with cli._run_lease(state, run.run_id):
                    pass
            kwargs["board"].transition(run.run_id, RunStatus.RUNNING, "start")
            kwargs["board"].transition(run.run_id, RunStatus.STOPPED, "test_finished")
            return SimpleNamespace(status="stopped")

        return SimpleNamespace(run=finish)

    monkeypatch.setattr(cli, "build_live_runner", build_runner)
    assert main([
        "run", "--config", "test-config.json", "--challenge", "c01",
        "--target", "http://127.0.0.1:8080/", "--scope", "scope.json",
        "--budget", "budget.json",
    ]) == 2
