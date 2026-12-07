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
    build_platform_from_config,
    build_scope_checker,
    build_slim_runner,
    create_run,
)
from .config import LoadedConfig, load_budget, load_config, load_scope
from .contracts import (
    ChallengeProgress,
    ChallengeSpec,
    RunStatus,
)
from .errors import ConfigError, CtfAgentError, exit_code_for
from .jsonutil import sha256_hex
from .logging import configure_logging
from .platform.base import platform_host_port, platform_session_key
from .platform.handouts import extract_sample_flags_from_dir, stage_challenge_handouts
from .redaction import redact_obj, redact_text


_DEFAULT_TCP_SCHEME_PORTS: dict[str, int] = {
    "ssh": 22,
    "ftp": 21,
    "telnet": 23,
    "smtp": 25,
    "dns": 53,
    "ldap": 389,
    "ldaps": 636,
    "smb": 445,
    "mysql": 3306,
    "rdp": 3389,
    "postgres": 5432,
    "postgresql": 5432,
    "redis": 6379,
    "mongodb": 27017,
}


def _check_target_in_scope(checker: Any, target: str, scope: Any) -> tuple[bool, str]:
    """Validate an entrypoint URL against scope, delegating non-HTTP raw-TCP targets to check_tcp."""
    if not getattr(scope, "authorized", False):
        return False, "scope is not authorized"
    text = str(target or "").strip()
    parsed = urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme in {"http", "https"} or not getattr(scope, "allow_raw_tcp", False):
        return checker.check_url(text, scope)
    host = (parsed.hostname or "").strip()
    try:
        port = parsed.port
    except ValueError:
        return False, f"invalid port in target: {text}"
    if port is None:
        port = _DEFAULT_TCP_SCHEME_PORTS.get(scheme)
    if not host or port is None:
        return False, f"non-HTTP target missing host or port: {text}"
    allowed, reason, _ = checker.check_tcp(host, int(port), scope)
    return allowed, reason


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
    run.add_argument(
        "--mode",
        choices=["slim"],
        default="slim",
        help="execution core (slim single-loop)",
    )
    run.add_argument(
        "--role",
        default="executor",
        help="initial model role from models config (e.g. executor or escalated_executor)",
    )
    run.add_argument(
        "--campaign",
        help="optional campaign id to share sanitized solved playbooks within the same competition",
    )
    run.add_argument(
        "--handout-dir",
        help="optional local directory of official challenge handouts to mount read-only at /workspace/handout",
    )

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
    resume.add_argument("--mode", choices=["slim"], default="slim")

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

    batch = sub.add_parser("batch", help="run M2 non-LLM competition scheduler across challenges")
    batch.add_argument("--config", required=True)
    batch.add_argument("--scope", required=True)
    batch.add_argument("--schedule", required=True)
    batch.add_argument("--out", help="optional path to write sanitized batch report JSON")
    batch.add_argument("--competition-id", help="optional competition_id for crash recovery resume")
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

    all_targets: list[str] = []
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
            all_targets = [a for a in (info.container_addr or []) if str(a).strip()]
            target = target or (all_targets[0] if all_targets else None)
            if not all_targets:
                # Offline-only challenge returned no container; no live instance to close.
                started_instance = False
        if loaded.agent.cleanup_instances and started_instance:
            cleanup = lambda: _safe_close(platform, challenge_code)

    # Stage official challenge handouts (or explicit --handout-dir) before run creation.
    local_handout_arg = getattr(args, "handout_dir", None)
    if local_handout_arg:
        hdir = Path(local_handout_arg).expanduser().resolve()
        if not hdir.is_dir():
            if started_instance:
                _safe_close(platform, challenge_code)
            raise ConfigError(f"handout directory not found: {hdir}")
        hfiles = [
            {
                "name": p.name,
                "path": p.relative_to(hdir).as_posix(),
                "size_bytes": p.stat().st_size,
            }
            for p in sorted(hdir.rglob("*"))
            if p.is_file() and not p.name.startswith(".")
        ][:64]
        non_brief = [f for f in hfiles if str(f["name"]).lower() != "challenge.md"]
        challenge_md = ""
        if (hdir / "challenge.md").is_file():
            try:
                challenge_md = redact_text(
                    (hdir / "challenge.md").read_text(encoding="utf-8", errors="replace")
                ).strip()[:6000]
            except OSError:
                pass
        handout_manifest: dict[str, Any] = {
            "handout_dir": str(hdir),
            "files": hfiles,
            "has_attachments": bool(non_brief),
            "challenge_md": challenge_md,
            "sample_flags": extract_sample_flags_from_dir(hdir),
        }
    else:
        handout_manifest = stage_challenge_handouts(
            platform, challenge_code, loaded.state_dir
        )

    if not target and not handout_manifest.get("handout_dir"):
        if started_instance:
            _safe_close(platform, challenge_code)
        raise ConfigError(
            "a target or challenge handouts are required when the platform does not start an instance"
        )
    if target:
        if not all_targets:
            all_targets = [target]
        reserved = platform_host_port(platform.base_url) if hasattr(platform, "base_url") else set()
        allowed, reason = _check_target_in_scope(build_scope_checker(reserved), target, scope)
        if not allowed:
            if started_instance:
                _safe_close(platform, challenge_code)
            raise ConfigError(f"target is outside the authorized scope: {reason}")
    elif not scope.authorized:
        raise ConfigError("scope must be authorized even for offline handout runs")

    challenge_mode = (
        "offline_handout"
        if not target
        else (
            "online_with_handout"
            if handout_manifest.get("has_attachments")
            else "online_blackbox"
        )
    )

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
                "runner_mode": "slim",
                "challenge_mode": challenge_mode,
                "all_targets": all_targets,
                "handout_dir": handout_manifest.get("handout_dir"),
                "handout_files": handout_manifest.get("files") or [],
                "handout_has_attachments": bool(handout_manifest.get("has_attachments")),
                "handout_challenge_md": handout_manifest.get("challenge_md") or "",
                "handout_sample_flags": handout_manifest.get("sample_flags") or [],
                "handout_map": handout_manifest.get("handout_map") or {},
                **(
                    {"campaign_id": str(args.campaign).strip()}
                    if getattr(args, "campaign", None) and str(args.campaign).strip()
                    else {}
                ),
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
            runner = build_slim_runner(
                loaded=loaded,
                board=board,
                run=run,
                platform=platform,
                cleanup=cleanup,
                initial_role=str(getattr(args, "role", "executor") or "executor"),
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
        allowed, reason = _check_target_in_scope(build_scope_checker(reserved), run.target, run.scope)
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
    runner = build_slim_runner(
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


def _batch_command(args: argparse.Namespace) -> int:
    import time as _time
    from .core.slim_runner import AdvisorCircuitBreaker
    from .scheduler import AttemptResult, AttemptSpec, CompetitionScheduler, load_schedule

    loaded = load_config(args.config)
    configure_logging(loaded.agent.log_level, loaded.agent.log_file)
    scope = load_scope(args.scope)
    schedule = load_schedule(args.schedule)
    platform = build_platform_from_config(loaded.platform)
    if platform is None:
        raise ConfigError("batch requires a configured platform")
    if loaded.models is None:
        raise ConfigError("batch requires a configured models file")
    session_key = platform_session_key(platform)
    reserved = (
        platform_host_port(platform.base_url)
        if hasattr(platform, "base_url")
        else set()
    )
    available_roles = set(loaded.models.roles.keys())
    shared_advisor_breaker = AdvisorCircuitBreaker(
        threshold=int(
            getattr(loaded.agent, "slim_advisor_circuit_breaker_threshold", 3)
            if getattr(loaded.agent, "slim_advisor_circuit_breaker_threshold", None) is not None
            else 3
        )
    )
    scheduler_holder: list[CompetitionScheduler] = []

    board = Blackboard(loaded.state_dir)
    try:
        def _execute_attempt(spec: AttemptSpec) -> AttemptResult:
            t0 = _time.monotonic()
            cid = spec.challenge.challenge_id
            handout_manifest = stage_challenge_handouts(
                platform, cid, loaded.state_dir
            )
            effective_target = spec.target_addr or None
            if not effective_target and not (
                spec.offline and handout_manifest.get("handout_dir")
            ):
                return AttemptResult(
                    challenge_id=cid,
                    attempt_number=spec.attempt_number,
                    wave=spec.wave,
                    role=spec.role,
                    run_id="",
                    instance_id=spec.instance_id,
                    status="failed",
                    stop_reason="missing_target_addr",
                    baseline_flags=spec.challenge.correct_flag_count,
                    official_flags_after=spec.challenge.correct_flag_count,
                    official_flag_count=spec.challenge.flag_count,
                    new_flags=0,
                    completed=False,
                    elapsed_seconds=round(max(0.0, _time.monotonic() - t0), 3),
                )
            if effective_target:
                allowed, reason = _check_target_in_scope(
                    build_scope_checker(reserved), effective_target, scope
                )
                if not allowed:
                    return AttemptResult(
                        challenge_id=cid,
                        attempt_number=spec.attempt_number,
                        wave=spec.wave,
                        role=spec.role,
                        run_id="",
                        instance_id=spec.instance_id,
                        status="blocked",
                        stop_reason=f"scope_rejected:{reason}",
                        baseline_flags=spec.challenge.correct_flag_count,
                        official_flags_after=spec.challenge.correct_flag_count,
                        official_flag_count=spec.challenge.flag_count,
                        new_flags=0,
                        completed=False,
                        elapsed_seconds=round(max(0.0, _time.monotonic() - t0), 3),
                    )
            challenge_mode = (
                "offline_handout"
                if not effective_target
                else (
                    "online_with_handout"
                    if handout_manifest.get("has_attachments")
                    else "online_blackbox"
                )
            )
            all_targets = list(spec.all_targets) if spec.all_targets else (
                [effective_target] if effective_target else []
            )
            run = create_run(
                board,
                challenge=ChallengeSpec(
                    challenge_id=cid,
                    description=spec.challenge.description,
                    goal=spec.challenge.description or f"Solve {cid}",
                    target=effective_target,
                    instance_id=spec.instance_id,
                    platform_challenge_code=cid,
                    flag_count=spec.challenge.flag_count,
                    total_score=spec.challenge.total_score,
                    success_criteria=loaded.agent.success_criteria,
                ),
                scope=scope,
                budget=spec.budget,
                target=effective_target,
                instance_id=spec.instance_id,
                platform_name=platform.name,
                config_path=str(loaded.agent_path),
                baseline_correct_flag_count=spec.challenge.correct_flag_count,
                official_flag_count=spec.challenge.flag_count,
                official_correct_flag_count=spec.challenge.correct_flag_count,
                official_is_completed=spec.challenge.is_completed,
                metadata={
                    "config_path": str(loaded.agent_path),
                    "platform_session": session_key,
                    "runner_mode": str(
                        getattr(loaded.agent, "runner_engine", "slim") or "slim"
                    ).lower(),
                    "competition_id": spec.competition_id,
                    "attempt_number": spec.attempt_number,
                    "wave": spec.wave,
                    "overtime_round": spec.overtime_round,
                    "parallel_angle": spec.parallel_angle,
                    "advisor_enabled": spec.advisor_enabled,
                    "initial_role": spec.role,
                    "challenge_mode": challenge_mode,
                    "all_targets": all_targets,
                    "handout_dir": handout_manifest.get("handout_dir"),
                    "handout_files": handout_manifest.get("files") or [],
                    "handout_has_attachments": bool(
                        handout_manifest.get("has_attachments")
                    ),
                    "handout_challenge_md": handout_manifest.get("challenge_md") or "",
                    "handout_sample_flags": handout_manifest.get("sample_flags") or [],
                    "handout_map": handout_manifest.get("handout_map") or {},
                },
            )
            board.update_progress(
                run.run_id,
                ChallengeProgress(
                    platform=platform.name,
                    session_key=session_key,
                    challenge_id=cid,
                    flag_count=spec.challenge.flag_count,
                    correct_flag_count=spec.challenge.correct_flag_count,
                    is_completed=spec.challenge.is_completed,
                    container_status=spec.challenge.container_status,
                    container_addr=spec.challenge.container_addr,
                    raw=spec.challenge.raw,
                ),
                authoritative=True,
            )
            if scheduler_holder:
                scheduler_holder[0].register_active_run(
                    spec.worker_key or cid, run.run_id
                )
            with _run_lease(board.state_dir, run.run_id):
                runner = build_slim_runner(
                    loaded=loaded,
                    board=board,
                    run=run,
                    platform=platform,
                    cleanup=None,  # scheduler owns instance close/lease release
                    initial_role=spec.role,
                    advisor_enabled=spec.advisor_enabled,
                    advisor_breaker=shared_advisor_breaker,
                    budget_extension_provider=(
                        (lambda req: scheduler_holder[0].request_inline_extension(req))
                        if scheduler_holder
                        else None
                    ),
                )
                outcome = runner.run()
            final_run = board.get_run(run.run_id)
            usage = board.usage_totals(run.run_id)
            return AttemptResult(
                challenge_id=cid,
                attempt_number=spec.attempt_number,
                wave=spec.wave,
                role=spec.role,
                run_id=run.run_id,
                instance_id=spec.instance_id,
                status=outcome.status,
                stop_reason=outcome.reason,
                baseline_flags=spec.challenge.correct_flag_count,
                official_flags_after=final_run.official_correct_flag_count,
                official_flag_count=final_run.official_flag_count,
                new_flags=max(
                    0,
                    final_run.official_correct_flag_count
                    - spec.challenge.correct_flag_count,
                ),
                completed=bool(final_run.official_is_completed),
                tokens=int(usage.total_tokens or 0),
                tool_calls=int(outcome.tool_calls or 0),
                elapsed_seconds=round(max(0.0, _time.monotonic() - t0), 3),
            )

        scheduler = CompetitionScheduler(
            board=board,
            platform=platform,
            config=schedule,
            run_executor=_execute_attempt,
            available_roles=available_roles,
            competition_id=args.competition_id,
        )
        scheduler_holder.append(scheduler)
        report = scheduler.run()
        payload = report.to_dict()
        if args.out:
            out_path = Path(args.out).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            _write_json(out_path, payload)
        _print(
            {
                "competition_id": report.competition_id,
                "status": report.status,
                "stop_reason": report.stop_reason,
                "first_attempt_solved": report.first_attempt_solved,
                "final_solved": report.final_solved,
                "total_challenges": report.total_challenges,
                "total_flags_gained": report.total_flags_gained,
                "total_net_score": report.total_net_score,
                "max_concurrent_observed": report.max_concurrent_observed,
                "out": str(Path(args.out).expanduser()) if args.out else None,
            }
        )
        return 0 if report.final_solved == report.total_challenges else 2
    finally:
        board.close()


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
                    board.transition(run.run_id, RunStatus.STOPPED, "stop_requested")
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
            _print(
                {
                    "suite": report["suite"],
                    "passed": report["passed"],
                    "cases": len(report["cases"]),
                    "out": str(Path(args.out).expanduser()),
                }
            )
            return 0 if report["passed"] else 2
        if args.command == "hint":
            return _hint_command(args)
        if args.command == "batch":
            return _batch_command(args)
        raise ConfigError(f"unknown command: {args.command}")
    except CtfAgentError as exc:
        print(f"error ({exc.code}): {redact_text(str(exc))}", file=sys.stderr)
        return exit_code_for(exc)
    except Exception as exc:
        print(f"internal error: {redact_text(str(exc))}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
