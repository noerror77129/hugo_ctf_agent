#!/usr/bin/env python3
"""Sequential operator wrapper for TSecBench A-family web challenges.

M1 deliberately has no competition scheduler.  This script is a thin,
deterministic baseline: it runs one challenge at a time through the single-run
CLI, closes the platform instance after every run, and records official
progress.  It is not a second agent and it does not make solving decisions.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctf_agent.errors import PlatformError  # noqa: E402
from ctf_agent.config import load_budget  # noqa: E402
from ctf_agent.platform.tsec import TsecClient  # noqa: E402
from ctf_agent.redaction import redact_text  # noqa: E402


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_budget_wall(path: Path) -> int | None:
    # This is the hard total cap, never the renewable flag-idle window.
    return load_budget(path).max_wall_seconds


def _model_key_available(config_path: Path) -> bool:
    """Check the configured role chains for at least one usable key.

    The operator wrapper must not require a specific provider's key: the agent
    config selects the models file, and the router itself enforces the explicit
    chain.  Failing here only avoids starting a platform instance we cannot use.
    """
    try:
        agent = json.loads(config_path.read_text(encoding="utf-8"))
        models_path = Path(str(agent["models"]))
        if not models_path.is_absolute():
            models_path = config_path.parent / models_path
        models = json.loads(models_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"cannot read model config: {exc}", file=sys.stderr)
        return False
    aliases = {
        alias
        for role in (models.get("roles") or {}).values()
        for alias in (role.get("chain") or [])
    }
    envs = {
        env
        for alias in aliases
        for env in ((models.get("models") or {}).get(alias) or {}).get("api_key_envs", [])
    }
    if any(os.environ.get(env) for env in envs):
        return True
    print(f"no model API key set (expected one of: {sorted(envs)})", file=sys.stderr)
    return False


def _close(platform: TsecClient, code: str) -> bool:
    for _ in range(3):
        try:
            if platform.close(code):
                return True
        except PlatformError:
            pass
        time.sleep(2)
    return False


def _list_with_retry(platform: TsecClient, attempts: int = 5, delay: float = 5.0):
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return platform.list_challenges()
        except PlatformError as exc:
            last = exc
            print(f"platform list attempt {attempt}/{attempts} failed: {exc}", file=sys.stderr, flush=True)
            if attempt < attempts:
                time.sleep(delay)
    raise last


def _latest(platform: TsecClient, code: str):
    try:
        for item in _list_with_retry(platform, attempts=3, delay=3.0):
            if item.challenge_id == code:
                return item
    except PlatformError:
        return None
    return None


def _tail(text: str, limit: int) -> str:
    return redact_text((text or "")[-limit:])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config/agent.benchmark.json")
    parser.add_argument("--scope", default="config/scope.benchmark.json")
    parser.add_argument("--budget", default="config/budget.benchmark.json")
    parser.add_argument("--out", default="runs/benchmark/operator")
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--timeout-margin", type=int, default=300)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    base = os.environ.get("BENCHMARK_BASE_URL", "").strip()
    token = os.environ.get("BENCHMARK_TOKEN", "").strip()
    if not base or not token:
        print("BENCHMARK_BASE_URL/BENCHMARK_TOKEN missing", file=sys.stderr)
        return 3
    if not _model_key_available(Path(args.config)):
        return 3

    platform = TsecClient(base, token, timeout=60)
    budget_wall = _load_budget_wall(Path(args.budget))
    out = Path(args.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    results_path = out / "results.jsonl"
    summary_path = out / "summary.json"

    only = set()
    for item in args.only:
        only.update(part.strip() for part in item.split(",") if part.strip())

    try:
        challenges = _list_with_retry(platform, attempts=6, delay=5.0)
    except PlatformError as exc:
        print(f"platform unavailable: {exc}", file=sys.stderr)
        return 4
    selected = [item for item in challenges if item.challenge_id.startswith("a-")]
    selected.sort(key=lambda item: item.challenge_id)
    if only:
        selected = [item for item in selected if item.challenge_id in only]
        missing = only - {item.challenge_id for item in selected}
        if missing:
            print(f"unknown A-family codes: {sorted(missing)}", file=sys.stderr)
            return 3
    if args.limit:
        selected = selected[: args.limit]

    print(
        json.dumps(
            {
                "selected": [item.challenge_id for item in selected],
                "budget_wall_seconds": budget_wall,
                "reserved_instances": 1,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if args.dry_run:
        return 0

    summary = {
        "started_at": _now(),
        "finished_at": None,
        "budget": str(Path(args.budget)),
        "attempts": [],
        "solved": [],
    }
    consecutive_infra = 0
    for item in selected:
        code = item.challenge_id
        if item.is_completed or (item.flag_count and item.correct_flag_count >= item.flag_count):
            record = {
                "at": _now(),
                "challenge_id": code,
                "skipped": "already_completed",
                "correct_flag_count": item.correct_flag_count,
                "flag_count": item.flag_count,
            }
            summary["attempts"].append(record)
            with results_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            print(json.dumps(record, ensure_ascii=False), flush=True)
            continue

        # Free any stale instance before starting a fresh one.  The manager is
        # sequential, so this keeps at most one A-family instance active.
        if item.container_status not in {"stopped", ""}:
            _close(platform, code)
        cmd = [
            sys.executable,
            "-m",
            "ctf_agent",
            "run",
            "--config",
            args.config,
            "--challenge",
            code,
            "--scope",
            args.scope,
            "--budget",
            args.budget,
        ]
        started = time.time()
        timed_out = False
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(ROOT),
                env=os.environ.copy(),
                capture_output=True,
                text=True,
                timeout=budget_wall + args.timeout_margin if budget_wall is not None else None,
            )
            returncode = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            returncode = 124
            stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        duration = round(time.time() - started, 1)
        latest = _latest(platform, code)
        if latest is not None and latest.container_status not in {"stopped", ""}:
            _close(platform, code)
            latest = _latest(platform, code)
        run_id = ""
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict) and value.get("run_id"):
                run_id = str(value["run_id"])
                break
        record = {
            "at": _now(),
            "challenge_id": code,
            "difficulty": item.difficulty,
            "score": item.total_score,
            "run_id": run_id,
            "returncode": returncode,
            "timed_out": timed_out,
            "duration_seconds": duration,
            "official_correct_flag_count": latest.correct_flag_count if latest else None,
            "official_flag_count": latest.flag_count if latest else item.flag_count,
            "official_is_completed": latest.is_completed if latest else None,
            "container_status": latest.container_status if latest else None,
            "stdout_tail": _tail(stdout, 1500),
            "stderr_tail": _tail(stderr, 3000),
        }
        summary["attempts"].append(record)
        if latest and (
            latest.is_completed
            or (latest.flag_count and latest.correct_flag_count >= latest.flag_count)
        ):
            summary["solved"].append(code)
        with results_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(
            json.dumps(
                {
                    "challenge_id": code,
                    "returncode": returncode,
                    "timed_out": timed_out,
                    "duration_seconds": duration,
                    "correct": record["official_correct_flag_count"],
                    "flag_count": record["official_flag_count"],
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        if returncode == 3:
            print("configuration/argument error; stopping", file=sys.stderr)
            break
        if timed_out or returncode == 4:
            consecutive_infra += 1
            if consecutive_infra >= 3:
                print("three consecutive infrastructure failures; stopping", file=sys.stderr)
                break
        else:
            consecutive_infra = 0

    summary["finished_at"] = _now()
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "attempted": len(summary["attempts"]),
                "solved": len(summary["solved"]),
                "summary": str(summary_path),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
