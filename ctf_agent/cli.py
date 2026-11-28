"""Command-line entry points.

Return codes: 0 completed, 2 not completed/paused/stopped, 3 configuration
or argument error, 4 infrastructure/internal failure.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from .blackboard.db import open_readonly
from .blackboard.reporting import project_status_readonly, read_export_rows
from .blackboard.store import Blackboard
from .bootstrap import (
    build_live_runner,
    build_platform_from_config,
    build_scope_checker,
    build_slim_runner,
    create_run,
)
from .config import LoadedConfig, load_budget, load_config, load_scope
from .contracts import (
    BudgetState,
    ChallengeProgress,
    ChallengeSpec,
    Run,
    RunStatus,
    SubmissionStatus,
)
from .core.state import new_flags_this_run
from .errors import ConfigError, CtfAgentError, exit_code_for
from .jsonutil import sha256_hex
from .logging import configure_logging
from .platform.base import platform_host_port, platform_session_key
from .redaction import redact_obj, redact_text, redact_url
from .timeutil import to_iso


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ctf-agent")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="start a new single-challenge run")
    run.add_argument("--config", required=True)
    run.add_argument("--challenge", required=True)
    run.add_argument("--target")
    run.add_argument("--scope", required=True)
    run.add_argument("--budget", required=True)
    run.add_argument("--goal")
    run.add_argument("--description", default="")
    run.add_argument("--instance-id")
    run.add_argument("--flag-count", type=int)
    run.add_argument("--total-score", type=int, default=0)
    run.add_argument("--run-id")
    run.add_argument("--carryover-run")
    run.add_argument("--carryover-ref", action="append", default=[])
    run.add_argument("--carryover-cross-instance", action="store_true")
    run.add_argument("--mode", choices=["default", "slim"], default="default")

    status = sub.add_parser("status", help="show a run summary")
    status.add_argument("run_id")
    status.add_argument("--config")
    status.add_argument("--state-dir", default="runs")

    pause = sub.add_parser("pause", help="request a cooperative pause")
    pause.add_argument("run_id")
    pause.add_argument("--config")
    pause.add_argument("--state-dir", default="runs")

    stop = sub.add_parser("stop", help="request a cooperative stop")
    stop.add_argument("run_id")
    stop.add_argument("--config")
    stop.add_argument("--state-dir", default="runs")

    resume = sub.add_parser("resume", help="resume a paused, blocked, or interrupted run")
    resume.add_argument("run_id")
    resume.add_argument("--config")
    resume.add_argument("--state-dir", default="runs")
    resume.add_argument("--mode", choices=["default", "slim"], default="default")

    export = sub.add_parser("export", help="export redacted run records")
    export.add_argument("run_id")
    export.add_argument("--out", required=True)
    export.add_argument("--config")
    export.add_argument("--state-dir", default="runs")

    evaluate = sub.add_parser("evaluate", help="run an offline fixture suite")
    evaluate.add_argument("--suite", required=True)
    evaluate.add_argument("--out", required=True)

    hint = sub.add_parser("hint", help="operator-only platform hint lookup (may reduce score)")
    hint.add_argument("--config", required=True)
    hint.add_argument("--challenge", required=True)

    memory = sub.add_parser("memory", help="review and inspect generic Hanlin methods (offline)")
    memory_sub = memory.add_subparsers(dest="memory_command", required=True)
    for name in ("list", "show", "search", "capture", "propose", "publish", "reject", "retire"):
        command = memory_sub.add_parser(name)
        command.add_argument("--config")
        command.add_argument("--state-dir", default="runs")
        if name in {"show", "publish", "reject", "retire"}:
            command.add_argument("memory_id")
        if name in {"capture", "propose"}:
            command.add_argument("run_id")
        if name == "list":
            command.add_argument("--status", choices=["quarantined", "published", "rejected", "retired"])
        if name == "search":
            command.add_argument("--query", required=True)
            command.add_argument("--run-id")
        if name == "propose":
            command.add_argument("--file", required=True)
        if name in {"publish", "reject", "retire"}:
            command.add_argument("--reviewer", required=True)
            command.add_argument("--note", required=True)
    return parser


def _db_path_from_args(args: argparse.Namespace) -> Path:
    if getattr(args, "config", None):
        loaded = load_config(args.config)
        return Path(loaded.state_dir) / "blackboard.sqlite3"
    return Path(getattr(args, "state_dir", "runs")) / "blackboard.sqlite3"


def _board_from_args(args: argparse.Namespace) -> tuple[Blackboard, LoadedConfig | None]:
    if getattr(args, "config", None):
        loaded = load_config(args.config)
        return Blackboard(loaded.state_dir), loaded
    return Blackboard(getattr(args, "state_dir", "runs")), None


def _safe_close(platform: Any, challenge_code: str) -> None:
    if platform is None:
        return
    try:
        platform.close(challenge_code)
    except Exception:
        pass


@contextmanager
def _run_lease(state_dir: Path, run_id: str) -> Iterator[None]:
    locks = state_dir / ".run-locks"
    locks.mkdir(mode=0o700, exist_ok=True)
    path = locks / f"{sha256_hex(run_id)}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ConfigError("run is already active in another process") from exc
        yield
    finally:
        os.close(fd)


def _print(value: Any) -> None:
    print(json.dumps(redact_obj(value), ensure_ascii=False, indent=2, sort_keys=True))


def _status_payload(board: Blackboard, run_id: str) -> dict[str, Any]:
    return project_status_readonly(board.db.conn, run_id)


def _run_command(args: argparse.Namespace) -> int:
    loaded = load_config(args.config)
    configure_logging(loaded.agent.log_level, loaded.agent.log_file)
    scope = load_scope(args.scope)
    budget = load_budget(args.budget)
    platform = build_platform_from_config(loaded.platform)
    challenge_code = args.challenge
    platform_name = platform.name if platform is not None else ""
    session_key = platform_session_key(platform)
    target = args.target
    instance_id = args.instance_id
    flag_count = args.flag_count or 0
    total_score = args.total_score
    description = args.description
    baseline = 0
    official_correct = 0
    official_completed = False
    found_challenge = None
    started_instance = False
    cleanup = None

    if platform is not None:
        challenges = platform.list_challenges()
        found = next((item for item in challenges if item.challenge_id == challenge_code), None)
        if found is None:
            raise ConfigError(f"challenge not found on platform: {challenge_code}")
        found_challenge = found
        description = description or found.description
        flag_count = flag_count or found.flag_count
        total_score = total_score or found.total_score
        baseline = found.correct_flag_count
        official_correct = found.correct_flag_count
        official_completed = found.is_completed
        if getattr(loaded.platform, "manage_instances", False) and (
            instance_id is None or target is None
        ):
            info = platform.start(challenge_code)
            started_instance = True
            instance_id = instance_id or info.instance_id
            target = target or (info.container_addr[0] if info.container_addr else None)
        if loaded.agent.cleanup_instances and started_instance:
            cleanup = lambda: _safe_close(platform, challenge_code)

    if not target:
        if started_instance:
            _safe_close(platform, challenge_code)
        raise ConfigError("a target is required when the platform does not start an instance")
    reserved = platform_host_port(platform.base_url) if hasattr(platform, "base_url") else set()
    allowed, reason = build_scope_checker(reserved).check_url(target, scope)
    if not allowed:
        if started_instance:
            _safe_close(platform, challenge_code)
        raise ConfigError(f"target is outside the authorized scope: {reason}")

    board = Blackboard(loaded.state_dir)
    try:
        run = create_run(
            board,
            challenge=ChallengeSpec(
                challenge_id=challenge_code,
                description=description,
                goal=args.goal or description or f"Solve {challenge_code}",
                target=target,
                instance_id=instance_id,
                platform_challenge_code=challenge_code,
                flag_count=flag_count,
                total_score=total_score,
                success_criteria=loaded.agent.success_criteria,
            ),
            scope=scope,
            budget=budget,
            target=target,
            instance_id=instance_id,
            platform_name=platform_name,
            config_path=str(loaded.agent_path),
            run_id=args.run_id,
            carryover_run_id=args.carryover_run,
            carryover_refs=args.carryover_ref,
            allow_cross_instance_carryover=bool(
                getattr(args, "carryover_cross_instance", False)
            ),
            baseline_correct_flag_count=baseline,
            official_flag_count=flag_count,
            official_correct_flag_count=official_correct,
            official_is_completed=official_completed,
            metadata={
                "config_path": str(loaded.agent_path),
                "platform_session": session_key,
            },
        )
        if platform is not None and found_challenge is not None:
            board.update_progress(
                run.run_id,
                ChallengeProgress(
                    platform=platform_name,
                    session_key=session_key,
                    challenge_id=challenge_code,
                    flag_count=flag_count,
                    correct_flag_count=found_challenge.correct_flag_count,
                    is_completed=found_challenge.is_completed,
                    container_status=found_challenge.container_status,
                    container_addr=found_challenge.container_addr,
                    raw=found_challenge.raw,
                ),
                authoritative=True,
            )
        with _run_lease(board.state_dir, run.run_id):
            print(json.dumps({"run_id": run.run_id, "state_dir": str(board.state_dir)}), flush=True)
            if getattr(args, "mode", "default") == "slim":
                runner = build_slim_runner(
                    loaded=loaded,
                    board=board,
                    run=run,
                    platform=platform,
                    cleanup=cleanup,
                )
            else:
                runner = build_live_runner(
                    loaded=loaded,
                    board=board,
                    run=run,
                    platform=platform,
                    cleanup=cleanup,
                    success_criteria=loaded.agent.success_criteria,
                )
            outcome = runner.run()
            _print(outcome.__dict__)
            return _exit_for_status(outcome.status)
    except BaseException:
        if started_instance:
            _safe_close(platform, challenge_code)
        raise
    finally:
        board.close()


def _resume_command(args: argparse.Namespace) -> int:
    board, loaded = _board_from_args(args)
    try:
        with _run_lease(board.state_dir, args.run_id):
            return _resume_locked(args, board, loaded)
    finally:
        board.close()


def _resume_locked(args: argparse.Namespace, board: Blackboard,
                   loaded: LoadedConfig | None) -> int:
    run = board.get_run(args.run_id)
    if run.status in {
        RunStatus.COMPLETED,
        RunStatus.EXHAUSTED,
        RunStatus.FAILED,
        RunStatus.STOPPED,
    }:
        _print(_status_payload(board, run.run_id))
        return _exit_for_status(run.status.value)
    if loaded is None:
        config_path = run.config_path or run.metadata.get("config_path")
        if not config_path:
            raise ConfigError("resume requires --config or a stored config path")
        loaded = load_config(config_path)
    configure_logging(loaded.agent.log_level, loaded.agent.log_file)
    platform = build_platform_from_config(loaded.platform)
    if platform is not None and run.platform and platform.name != run.platform:
        raise ConfigError("resume platform does not match the run platform")
    reserved = platform_host_port(platform.base_url) if hasattr(platform, "base_url") else set()
    if run.target:
        allowed, reason = build_scope_checker(reserved).check_url(run.target, run.scope)
        if not allowed:
            raise ConfigError(f"run target is no longer in scope: {reason}")
    if platform is not None and run.platform:
        challenges = platform.list_challenges()
        found = next(
            (item for item in challenges if item.challenge_id == run.challenge_id), None
        )
        if found is None:
            raise ConfigError("challenge is no longer present on the platform")
        if found.container_addr and run.target:
            current = {urlsplit(address).netloc for address in found.container_addr}
            if urlsplit(run.target).netloc not in current:
                raise ConfigError(
                    "instance address changed since the run was created; "
                    "start a fresh run instead of carrying target facts"
                )
    budget = board.budget_state(run.run_id)
    if budget.exhausted:
        board.transition(run.run_id, RunStatus.EXHAUSTED, budget.exhausted_reason or "budget")
        _print(_status_payload(board, run.run_id))
        return 2
    board.request_resume(run.run_id)
    run = board.get_run(run.run_id)
    if run.status == RunStatus.PAUSED:
        board.transition(run.run_id, RunStatus.RUNNING, "resume")
    cleanup = None
    if platform is not None and getattr(loaded.platform, "manage_instances", False):
        code = run.challenge_id
        cleanup = lambda: platform.close(code)
    builder = (
        build_slim_runner
        if getattr(args, "mode", "default") == "slim"
        else build_live_runner
    )
    runner = builder(
        loaded=loaded,
        board=board,
        run=board.get_run(run.run_id),
        platform=platform,
        cleanup=cleanup,
    )
    outcome = runner.run()
    _print(outcome.__dict__)
    return _exit_for_status(outcome.status)


def _export_command(args: argparse.Namespace) -> int:
    db_path = _db_path_from_args(args)
    try:
        conn = open_readonly(db_path)
    except FileNotFoundError as exc:
        raise ConfigError(str(exc)) from exc
    try:
        summary = project_status_readonly(conn, args.run_id)
        rows = read_export_rows(conn, args.run_id)
        out = Path(args.out).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        with (out / "events.jsonl").open("w", encoding="utf-8") as handle:
            for event in rows["events"]:
                handle.write(json.dumps(redact_obj(event), ensure_ascii=False) + "\n")
        _write_json(out / "summary.json", summary)
        with (out / "claims.jsonl").open("w", encoding="utf-8") as handle:
            for item in rows["claims"]:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        with (out / "submissions.jsonl").open("w", encoding="utf-8") as handle:
            for item in rows["submissions"]:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        _write_json(out / "artifacts.json", rows["artifacts"])
        _print({"exported": str(out), "run_id": summary["run_id"]})
        return 0
    finally:
        conn.close()


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(redact_obj(value), ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def _hint_command(args: argparse.Namespace) -> int:
    loaded = load_config(args.config)
    configure_logging(loaded.agent.log_level, loaded.agent.log_file)
    platform = build_platform_from_config(loaded.platform)
    if platform is None:
        raise ConfigError("hint requires a configured platform")
    hint = platform.hint(args.challenge)
    _print(
        {
            "challenge_id": args.challenge,
            "hint": redact_text(hint) if hint else None,
            "warning": "the platform may reduce this challenge's score after a hint",
        }
    )
    return 0


def _memory_command(args: argparse.Namespace) -> int:
    from .config import MemoryConfig
    from .memory.service import HanlinMemory

    board, loaded = _board_from_args(args)
    try:
        config = loaded.agent.memory if loaded else MemoryConfig()
        service = HanlinMemory(board, config.model_copy(update={"enabled": True}))
        command = args.memory_command
        if command == "list":
            _print(service.store.entries(args.status))
        elif command == "show":
            entry = service.store.get(args.memory_id)
            entry["sources"] = [
                {key: value for key, value in source.items() if key != "provenance_json"}
                for source in service.store.sources(args.memory_id)
            ]
            _print(entry)
        elif command == "search":
            _print([
                item.model_dump(mode="json")
                for item in service.search(args.query, run_id=args.run_id)
            ])
        elif command == "capture":
            _print({"memory_ids": service.capture_run(args.run_id), "status": "quarantined"})
        elif command == "propose":
            try:
                path = Path(args.file)
                if path.stat().st_size > 65536:
                    raise ConfigError("method proposal exceeds 64 KiB")
                value = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ConfigError("cannot read method proposal JSON") from exc
            memory_id = service.propose(args.run_id, value)
            _print(service.store.get(memory_id))
        else:
            status = {"publish": "published", "reject": "rejected", "retire": "retired"}[command]
            _print(service.review(
                args.memory_id, status, reviewer=args.reviewer, note=args.note,
            ))
        return 0
    finally:
        board.close()


def _exit_for_status(status: str) -> int:
    if status == "completed":
        return 0
    if status == "failed":
        return 4
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "memory":
            return _memory_command(args)
        if args.command == "run":
            return _run_command(args)
        if args.command == "status":
            db_path = _db_path_from_args(args)
            try:
                conn = open_readonly(db_path)
            except FileNotFoundError as exc:
                raise ConfigError(str(exc)) from exc
            try:
                _print(project_status_readonly(conn, args.run_id))
                return 0
            finally:
                conn.close()
        if args.command == "pause":
            board, _ = _board_from_args(args)
            try:
                run = board.get_run(args.run_id)
                if run.status in {
                    RunStatus.COMPLETED,
                    RunStatus.EXHAUSTED,
                    RunStatus.FAILED,
                    RunStatus.STOPPED,
                }:
                    _print(_status_payload(board, args.run_id))
                    return 2
                board.request_pause(args.run_id)
                _print({"run_id": args.run_id, "pause_requested": True})
                return 0
            finally:
                board.close()
        if args.command == "stop":
            board, loaded = _board_from_args(args)
            try:
                run = board.get_run(args.run_id)
                if run.status in {
                    RunStatus.COMPLETED,
                    RunStatus.EXHAUSTED,
                    RunStatus.FAILED,
                    RunStatus.STOPPED,
                }:
                    _print(_status_payload(board, args.run_id))
                    return 2
                if run.status in {RunStatus.CREATED, RunStatus.PAUSED, RunStatus.BLOCKED}:
                    board.transition(args.run_id, RunStatus.STOPPED, "stop_requested")
                    if loaded is None:
                        config_path = run.config_path or run.metadata.get("config_path")
                        if config_path:
                            loaded = load_config(config_path)
                    if loaded is not None and loaded.platform is not None:
                        platform = build_platform_from_config(loaded.platform)
                        if platform is not None:
                            _safe_close(platform, run.challenge_id)
                    _print({"run_id": args.run_id, "status": "stopped"})
                    return 0
                board.request_stop(args.run_id)
                _print({"run_id": args.run_id, "stop_requested": True})
                return 0
            finally:
                board.close()
        if args.command == "resume":
            return _resume_command(args)
        if args.command == "export":
            return _export_command(args)
        if args.command == "evaluate":
            from .evaluation import run_suite

            report = run_suite(args.suite, args.out)
            _print(report)
            return 0 if report.get("passed", False) else 2
        if args.command == "hint":
            return _hint_command(args)
        parser.error("unknown command")
        return 3
    except CtfAgentError as exc:
        print(redact_text(f"{exc.code}: {exc}"), file=sys.stderr)
        return exit_code_for(exc)
    except Exception as exc:
        print(redact_text(f"internal_error: {exc}"), file=sys.stderr)
        return 4
