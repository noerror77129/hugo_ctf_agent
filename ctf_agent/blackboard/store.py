"""The authoritative blackboard.

Every state change is written in a short SQLite transaction together with an
append-only event.  No transaction is held across network or subprocess I/O.
"""
from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from ..contracts import (
    ACTION_TRANSITIONS,
    RUN_TRANSITIONS,
    ActionStatus,
    ArtifactRef,
    BudgetState,
    CandidateStatus,
    ChallengeProgress,
    Claim,
    ClaimStatus,
    ClaimStrength,
    Event,
    FailureClass,
    FlagCandidate,
    ObservationSource,
    Run,
    RunStatus,
    SubmissionReceipt,
    SubmissionStatus,
    TaskDecision,
    TaskRecord,
    ToolCall,
    ToolResult,
    UsageReservation,
    UsageTotals,
)
from ..errors import BudgetExhausted, ConfigError
from ..ids import new_id
from ..jsonutil import canonical_json, sha256_hex
from ..redaction import redact_obj, redact_text, truncate_for_prompt
from ..timeutil import from_iso, to_iso, utc_now
from ..runtime import SystemClock
from .artifacts import FileArtifactStore
from .db import Database


TERMINAL_SUBMISSION_STATUSES = {
    SubmissionStatus.ACCEPTED.value,
    SubmissionStatus.REJECTED.value,
    SubmissionStatus.DUPLICATE.value,
}


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class Blackboard:
    def __init__(self, state_dir: str | Path, *, db_path: str | Path | None = None,
                 clock: SystemClock | Any | None = None):
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path).expanduser().resolve() if db_path else self.state_dir / "blackboard.sqlite3"
        self.db = Database(self.db_path)
        self.artifacts = FileArtifactStore(self.db, self.state_dir)
        self.clock = clock or SystemClock()

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------------
    # events and run state
    # ------------------------------------------------------------------
    def _append_event_conn(self, conn: sqlite3.Connection, run_id: str, event_type: str,
                           payload: dict[str, Any], now: datetime) -> Event:
        row = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM events WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        seq = int(row["next_seq"])
        cursor = conn.execute(
            "INSERT INTO events (run_id, seq, type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (run_id, seq, event_type, _dumps(payload), to_iso(now)),
        )
        return Event(
            event_id=int(cursor.lastrowid),
            run_id=run_id,
            seq=seq,
            type=event_type,
            payload=payload,
            created_at=now,
        )

    def append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> Event:
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            return self._append_event_conn(conn, run_id, event_type, payload, now)

    def _require_run(self, conn: sqlite3.Connection, run_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise ConfigError(f"unknown run: {run_id}")
        return row

    def _run_from_row(self, row: sqlite3.Row) -> Run:
        return Run.model_validate(
            {
                "run_id": row["run_id"],
                "challenge_id": row["challenge_id"],
                "instance_id": row["instance_id"],
                "platform": row["platform"],
                "goal": row["goal"],
                "target": row["target"],
                "status": row["status"],
                "scope": _loads(row["scope_json"], {}),
                "budget": _loads(row["budget_json"], {}),
                "baseline_correct_flag_count": row["baseline_correct_flag_count"],
                "official_flag_count": row["official_flag_count"],
                "official_correct_flag_count": row["official_correct_flag_count"],
                "official_is_completed": bool(row["official_is_completed"]),
                "carryover_run_id": row["carryover_run_id"],
                "carryover_refs": _loads(row["carryover_refs_json"], []),
                "config_path": row["config_path"],
                "metadata": _loads(row["metadata_json"], {}),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "started_at": row["started_at"],
                "paused_at": row["paused_at"],
                "paused_seconds": row["paused_seconds"],
                "finished_at": row["finished_at"],
                "stop_reason": row["stop_reason"],
            }
        )

    def get_run(self, run_id: str) -> Run:
        with self.db.tx() as conn:
            row = self._require_run(conn, run_id)
        return self._run_from_row(row)

    def create_run(self, run: Run) -> Run:
        now = self.clock.now()
        with self.db.tx() as conn:
            existing = conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (run.run_id,)).fetchone()
            if existing:
                raise ConfigError(f"run already exists: {run.run_id}")
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, challenge_id, instance_id, platform, goal, target,
                    status, scope_json, budget_json, baseline_correct_flag_count,
                    official_flag_count, official_correct_flag_count,
                    official_is_completed, carryover_run_id, carryover_refs_json,
                    config_path, metadata_json, created_at, updated_at, started_at,
                    paused_at, paused_seconds, finished_at, stop_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    run.challenge_id,
                    run.instance_id,
                    run.platform,
                    run.goal,
                    run.target,
                    run.status.value,
                    run.scope.model_dump_json(),
                    run.budget.model_dump_json(),
                    run.baseline_correct_flag_count,
                    run.official_flag_count,
                    run.official_correct_flag_count,
                    1 if run.official_is_completed else 0,
                    run.carryover_run_id,
                    _dumps(run.carryover_refs),
                    run.config_path,
                    _dumps(run.metadata),
                    to_iso(run.created_at),
                    to_iso(now),
                    to_iso(run.started_at) if run.started_at else None,
                    to_iso(run.paused_at) if run.paused_at else None,
                    run.paused_seconds,
                    to_iso(run.finished_at) if run.finished_at else None,
                    run.stop_reason,
                ),
            )
            conn.execute("INSERT OR IGNORE INTO run_control (run_id) VALUES (?)", (run.run_id,))
            self._append_event_conn(conn, run.run_id, "run_created", {"status": run.status.value}, now)
        return self.get_run(run.run_id)

    def transition(self, run_id: str, to_state: RunStatus | str, reason: str, **fields: Any) -> Run:
        target = RunStatus(to_state) if not isinstance(to_state, RunStatus) else to_state
        now = self.clock.now()
        with self.db.tx() as conn:
            row = self._require_run(conn, run_id)
            current = RunStatus(row["status"])
            if target not in RUN_TRANSITIONS.get(current, set()):
                raise ValueError(f"invalid run transition: {current.value} -> {target.value}")
            updates: dict[str, Any] = {"status": target.value, "updated_at": to_iso(now)}
            if target == RunStatus.RUNNING and current in {RunStatus.CREATED, RunStatus.BLOCKED}:
                updates["started_at"] = row["started_at"] or to_iso(now)
            if target == RunStatus.PAUSED:
                updates["paused_at"] = to_iso(now)
            if current == RunStatus.PAUSED and target == RunStatus.RUNNING:
                paused_at = from_iso(row["paused_at"])
                extra = (now - paused_at).total_seconds() if paused_at else 0.0
                updates["paused_seconds"] = float(row["paused_seconds"]) + max(0.0, extra)
                updates["paused_at"] = None
            if target in {
                RunStatus.COMPLETED,
                RunStatus.EXHAUSTED,
                RunStatus.BLOCKED,
                RunStatus.FAILED,
                RunStatus.STOPPED,
            }:
                updates["finished_at"] = to_iso(now)
                updates["stop_reason"] = reason
            for key, value in fields.items():
                if key in {"started_at", "finished_at", "paused_at"} and isinstance(value, datetime):
                    updates[key] = to_iso(value)
                elif key == "status":
                    continue
                else:
                    updates[key] = value
            assignments = ", ".join(f"{key} = ?" for key in updates)
            conn.execute(
                f"UPDATE runs SET {assignments} WHERE run_id = ?",
                (*updates.values(), run_id),
            )
            self._append_event_conn(
                conn,
                run_id,
                "run_state",
                {"from": current.value, "to": target.value, "reason": reason},
                now,
            )
        return self.get_run(run_id)

    def update_run_metadata(self, run_id: str, **values: Any) -> Run:
        with self.db.tx() as conn:
            row = self._require_run(conn, run_id)
            metadata = _loads(row["metadata_json"], {})
            metadata.update(values)
            conn.execute(
                "UPDATE runs SET metadata_json = ?, updated_at = ? WHERE run_id = ?",
                (_dumps(metadata), to_iso(self.clock.now()), run_id),
            )
            self._append_event_conn(
                conn, run_id, "run_metadata", {"keys": sorted(values)}, self.clock.now()
            )
        return self.get_run(run_id)

    # ------------------------------------------------------------------
    # control
    # ------------------------------------------------------------------
    def request_pause(self, run_id: str) -> None:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            conn.execute(
                "UPDATE run_control SET pause_requested_at = ?, resume_requested_at = NULL WHERE run_id = ?",
                (now, run_id),
            )
            self._append_event_conn(conn, run_id, "control_pause_requested", {}, self.clock.now())

    def request_resume(self, run_id: str) -> None:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            conn.execute(
                "UPDATE run_control SET resume_requested_at = ?, pause_requested_at = NULL WHERE run_id = ?",
                (now, run_id),
            )
            self._append_event_conn(conn, run_id, "control_resume_requested", {}, self.clock.now())

    def request_stop(self, run_id: str) -> None:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            conn.execute(
                "UPDATE run_control SET stop_requested_at = ? WHERE run_id = ?",
                (now, run_id),
            )
            self._append_event_conn(conn, run_id, "control_stop_requested", {}, self.clock.now())

    def _control_row(self, run_id: str) -> sqlite3.Row | None:
        with self.db.tx() as conn:
            return conn.execute("SELECT * FROM run_control WHERE run_id = ?", (run_id,)).fetchone()

    def pause_requested(self, run_id: str) -> bool:
        row = self._control_row(run_id)
        return bool(row and row["pause_requested_at"])

    def stop_requested(self, run_id: str) -> bool:
        row = self._control_row(run_id)
        return bool(row and row["stop_requested_at"])

    # ------------------------------------------------------------------
    # progress and budget
    # ------------------------------------------------------------------
    def get_progress(
        self, platform: str, challenge_id: str, *, session_key: str = ""
    ) -> ChallengeProgress | None:
        with self.db.tx() as conn:
            row = conn.execute(
                """
                SELECT * FROM platform_progress
                WHERE platform = ? AND session_key = ? AND challenge_id = ?
                """,
                (platform, str(session_key or ""), challenge_id),
            ).fetchone()
        if row is None:
            return None
        return ChallengeProgress(
            platform=row["platform"],
            session_key=row["session_key"] or "",
            challenge_id=row["challenge_id"],
            last_run_id=row["last_run_id"] or "",
            flag_count=int(row["flag_count"]),
            correct_flag_count=int(row["correct_flag_count"]),
            is_completed=bool(row["is_completed"]),
            container_status=row["container_status"] or "",
            container_addr=_loads(row["addresses_json"], []),
            updated_at=from_iso(row["updated_at"]) or utc_now(),
            raw=_loads(row["raw_json"], {}),
        )

    def reset_progress(
        self, platform: str, challenge_id: str, *, session_key: str | None = None
    ) -> None:
        """Drop a stale progress row that belongs to another platform task/session.

        Callers must establish that the current run is fresh and that the
        platform's current sample is authoritative; this is not a general
        "lower the counter" operation (within-run progress stays monotonic).
        """
        with self.db.tx() as conn:
            if session_key is None:
                conn.execute(
                    "DELETE FROM platform_progress WHERE platform = ? AND challenge_id = ?",
                    (platform, challenge_id),
                )
            else:
                conn.execute(
                    """
                    DELETE FROM platform_progress
                    WHERE platform = ? AND session_key = ? AND challenge_id = ?
                    """,
                    (platform, str(session_key), challenge_id),
                )

    def update_progress(
        self, run_id: str, progress: ChallengeProgress, *,
        observed_at: datetime | None = None,
        authoritative: bool = False,
    ) -> ChallengeProgress:
        now = self.clock.now()
        with self.db.tx() as conn:
            run_row = self._require_run(conn, run_id)
            if (progress.platform != run_row["platform"]
                    or progress.challenge_id != run_row["challenge_id"]):
                raise ConfigError("official progress belongs to another run context")
            run_meta = _loads(run_row["metadata_json"], {})
            session_key = str(
                progress.session_key or run_meta.get("platform_session") or ""
            )
            # Update the clock in this same transaction. Only the incoming
            # official count can advance it, never a stale cross-run cache.
            self._renew_flag_clock(conn, run_row, progress.correct_flag_count, observed_at or now, now)
            existing = conn.execute(
                """
                SELECT * FROM platform_progress
                WHERE platform = ? AND session_key = ? AND challenge_id = ?
                """,
                (progress.platform, session_key, progress.challenge_id),
            ).fetchone()
            flag_count = int(progress.flag_count)
            correct = int(progress.correct_flag_count)
            is_completed = bool(progress.is_completed)
            # Monotonicity applies ONLY within the same run_id (protects against
            # out-of-order polls inside one run). NEVER max()/OR across different
            # runs or sessions, and NEVER override an authoritative platform sync.
            if (
                not authoritative
                and existing is not None
                and str(existing["last_run_id"] or "") == run_id
            ):
                flag_count = max(flag_count, int(existing["flag_count"]))
                correct = max(correct, int(existing["correct_flag_count"]))
                is_completed = is_completed or bool(existing["is_completed"])
            conn.execute(
                """
                INSERT INTO platform_progress (
                    platform, session_key, challenge_id, last_run_id,
                    flag_count, correct_flag_count,
                    is_completed, container_status, addresses_json, updated_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(platform, session_key, challenge_id) DO UPDATE SET
                    last_run_id = excluded.last_run_id,
                    flag_count = excluded.flag_count,
                    correct_flag_count = excluded.correct_flag_count,
                    is_completed = excluded.is_completed,
                    container_status = excluded.container_status,
                    addresses_json = excluded.addresses_json,
                    updated_at = excluded.updated_at,
                    raw_json = excluded.raw_json
                """,
                (
                    progress.platform,
                    session_key,
                    progress.challenge_id,
                    run_id,
                    flag_count,
                    correct,
                    1 if is_completed else 0,
                    progress.container_status,
                    _dumps(progress.container_addr),
                    to_iso(now),
                    _dumps(progress.raw),
                ),
            )
            if authoritative:
                run_flag_count = int(flag_count) or int(run_row["official_flag_count"])
                run_correct = int(correct)
                run_completed = bool(is_completed)
            else:
                run_flag_count = max(int(run_row["official_flag_count"]), int(flag_count))
                run_correct = max(int(run_row["official_correct_flag_count"]), int(correct))
                run_completed = bool(run_row["official_is_completed"]) or is_completed
            conn.execute(
                """
                UPDATE runs SET official_flag_count = ?, official_correct_flag_count = ?,
                    official_is_completed = ?, updated_at = ? WHERE run_id = ?
                """,
                (run_flag_count, run_correct, 1 if run_completed else 0, to_iso(now), run_id),
            )
            self._append_event_conn(
                conn,
                run_id,
                "platform_progress",
                {
                    "session_key": session_key,
                    "flag_count": run_flag_count,
                    "correct_flag_count": run_correct,
                    "is_completed": run_completed,
                },
                now,
            )
        stored = self.get_progress(
            progress.platform, progress.challenge_id, session_key=session_key
        )
        assert stored is not None
        return stored

    def reconcile_progress(self, run_id: str, progress: ChallengeProgress) -> ChallengeProgress:
        return self.update_progress(run_id, progress)

    def _renew_flag_clock(
        self, conn: sqlite3.Connection, run_row: sqlite3.Row,
        correct: int, observed_at: datetime, now: datetime,
    ) -> None:
        from ..budget import active_elapsed, historical_active_elapsed

        run = self._run_from_row(run_row)
        if run.budget.flag_idle_seconds is None:
            return
        prior = conn.execute(
            "SELECT * FROM run_flag_clock WHERE run_id = ?", (run.run_id,)
        ).fetchone()
        high_water = max(
            run.baseline_correct_flag_count, run.official_correct_flag_count,
            int(prior["high_water"]) if prior else 0,
        )
        if int(correct) <= high_water:
            return
        observed_at = min(observed_at, now)
        if observed_at < (run.started_at or run.created_at):
            return
        if observed_at == now:
            elapsed = active_elapsed(run, now)
        else:
            transitions = conn.execute(
                "SELECT created_at, payload_json FROM events "
                "WHERE run_id = ? AND type = 'run_state' ORDER BY seq",
                (run.run_id,),
            ).fetchall()
            elapsed = historical_active_elapsed(run, observed_at, transitions)
        anchor = float(prior["last_progress_elapsed"]) if prior else 0.0
        live_window = elapsed <= anchor + run.budget.flag_idle_seconds
        live_hard_cap = (
            run.budget.max_wall_seconds is None or elapsed <= run.budget.max_wall_seconds
        )
        live_competition = (
            run.budget.competition_deadline is None
            or observed_at <= run.budget.competition_deadline
        )
        if (run.status not in {RunStatus.RUNNING, RunStatus.PAUSED, RunStatus.BLOCKED}
                or not live_window or not live_hard_cap or not live_competition):
            self._append_event_conn(
                conn, run.run_id, "flag_window_not_renewed",
                {"correct_flag_count": int(correct), "reason": "outside_active_budget"}, now,
            )
            return
        conn.execute(
            "INSERT INTO run_flag_clock VALUES (?, ?, ?, ?) "
            "ON CONFLICT(run_id) DO UPDATE SET high_water = excluded.high_water, "
            "last_progress_at = excluded.last_progress_at, "
            "last_progress_elapsed = excluded.last_progress_elapsed",
            (run.run_id, int(correct), to_iso(observed_at), elapsed),
        )
        self._append_event_conn(
            conn, run.run_id, "flag_window_renewed",
            {"correct_flag_count": int(correct), "previous_high_water": high_water,
             "observed_at": to_iso(observed_at), "active_elapsed": elapsed,
             "flag_idle_seconds": run.budget.flag_idle_seconds}, now,
        )

    def budget_state(self, run_id: str) -> BudgetState:
        from ..budget import active_elapsed

        run = self.get_run(run_id)
        now = self.clock.now()
        elapsed = active_elapsed(run, now)
        hard_remaining = (
            max(0.0, float(run.budget.max_wall_seconds) - elapsed)
            if run.budget.max_wall_seconds is not None else None
        )
        time_limits = [] if hard_remaining is None else [hard_remaining]
        idle_remaining = None
        last_progress = None
        competition_remaining = None
        with self.db.tx() as conn:
            anchor = conn.execute(
                "SELECT * FROM run_flag_clock WHERE run_id = ?", (run_id,)
            ).fetchone()
        if run.budget.flag_idle_seconds is not None:
            anchor_elapsed = float(anchor["last_progress_elapsed"]) if anchor else 0.0
            last_progress = from_iso(anchor["last_progress_at"]) if anchor else None
            idle_remaining = max(0.0, run.budget.flag_idle_seconds - max(0.0, elapsed - anchor_elapsed))
            time_limits.append(idle_remaining)
        if run.budget.competition_deadline is not None:
            competition_remaining = max(0.0, (run.budget.competition_deadline - now).total_seconds())
            time_limits.append(competition_remaining)
        wall_remaining = min(time_limits)

        totals = self.usage_totals(run_id)
        tokens_used = totals.total_tokens
        token_remaining = max(0, int(run.budget.max_model_tokens) - tokens_used)
        calls_remaining = max(0, int(run.budget.max_model_calls) - totals.calls)

        with self.db.tx() as conn:
            tool_row = conn.execute(
                "SELECT COUNT(*) AS n FROM actions WHERE run_id = ? AND status != ?",
                (run_id, ActionStatus.REJECTED.value),
            ).fetchone()
            submission_row = conn.execute(
                "SELECT COUNT(*) AS n FROM submissions WHERE run_id = ? AND attempted_at IS NOT NULL",
                (run_id,),
            ).fetchone()
            decision_row = conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND type = 'decision'",
                (run_id,),
            ).fetchone()
            inspect_row = conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND type = 'inspect_decision'",
                (run_id,),
            ).fetchone()
        tool_used = int(tool_row["n"])
        submission_used = int(submission_row["n"])
        decisions_used = int(decision_row["n"])
        inspect_used = int(inspect_row["n"])

        cost_remaining: float | None = None
        cost_known = totals.cost_known
        if run.budget.max_model_cost is not None:
            if cost_known:
                cost_remaining = max(0.0, float(run.budget.max_model_cost) - totals.cost_estimate)
            else:
                cost_remaining = None

        reason: str | None = None
        if competition_remaining is not None and competition_remaining <= 0:
            reason = "competition_deadline"
        elif hard_remaining is not None and hard_remaining <= 0:
            reason = "wall_clock"
        elif idle_remaining is not None and idle_remaining <= 0:
            reason = "flag_idle"
        elif token_remaining <= 0:
            reason = "model_tokens"
        elif calls_remaining <= 0:
            reason = "model_calls"
        elif tool_used >= int(run.budget.max_tool_calls):
            reason = "tool_calls"
        elif submission_used >= int(run.budget.max_submissions):
            reason = "submissions"
        elif decisions_used >= int(run.budget.max_decisions):
            reason = "decisions"
        elif run.budget.max_model_cost is not None and not cost_known:
            reason = "model_cost_unknown"
        elif cost_remaining is not None and cost_remaining <= 0:
            reason = "model_cost"

        return BudgetState(
            wall_seconds_remaining=round(wall_remaining, 3),
            hard_wall_seconds_remaining=round(hard_remaining, 3) if hard_remaining is not None else None,
            flag_idle_seconds_remaining=round(idle_remaining, 3) if idle_remaining is not None else None,
            competition_seconds_remaining=round(competition_remaining, 3) if competition_remaining is not None else None,
            last_flag_progress_at=last_progress,
            model_tokens_remaining=token_remaining,
            model_calls_remaining=calls_remaining,
            model_cost_remaining=cost_remaining,
            model_cost_known=cost_known,
            model_cost_budget_active=run.budget.max_model_cost is not None,
            tool_calls_remaining=max(0, int(run.budget.max_tool_calls) - tool_used),
            submissions_remaining=max(0, int(run.budget.max_submissions) - submission_used),
            inspect_decisions_remaining=max(0, int(run.budget.max_inspect_decisions) - inspect_used),
            decisions_remaining=max(0, int(run.budget.max_decisions) - decisions_used),
            exhausted_reason=reason,
        )

    def extend_run_budget(
        self,
        run_id: str,
        *,
        add_wall_seconds: int = 0,
        min_remaining_wall_seconds: int = 0,
        max_total_wall_seconds: int | None = None,
        add_model_tokens: int = 0,
        add_model_calls: int = 0,
        add_tool_calls: int = 0,
        reset_flag_idle: bool = False,
        reason: str = "inline_extension",
    ) -> dict[str, Any]:
        """Atomically extend a live run's budget within competition_deadline."""
        from ..budget import active_elapsed

        now = self.clock.now()
        with self.db.tx() as conn:
            row = self._require_run(conn, run_id)
            run = self._run_from_row(row)
            elapsed = active_elapsed(run, now)
            budget = run.budget
            updates: dict[str, Any] = {}

            wall_added = 0
            if budget.max_wall_seconds is not None and (
                int(add_wall_seconds or 0) > 0 or int(min_remaining_wall_seconds or 0) > 0
            ):
                cur_wall = int(budget.max_wall_seconds)
                target_wall = cur_wall + max(0, int(add_wall_seconds or 0))
                if int(min_remaining_wall_seconds or 0) > 0:
                    target_wall = max(
                        target_wall,
                        int(math.ceil(elapsed + float(min_remaining_wall_seconds))),
                    )
                if max_total_wall_seconds is not None:
                    target_wall = min(
                        target_wall,
                        max(cur_wall, int(max_total_wall_seconds)),
                    )
                if budget.competition_deadline is not None:
                    comp_rem = max(0.0, (budget.competition_deadline - now).total_seconds())
                    comp_cap = int(math.floor(elapsed + comp_rem))
                    target_wall = min(target_wall, max(cur_wall, comp_cap))
                if target_wall > cur_wall:
                    updates["max_wall_seconds"] = target_wall
                    wall_added = target_wall - cur_wall

            tokens_added = max(0, int(add_model_tokens or 0))
            if tokens_added > 0:
                updates["max_model_tokens"] = int(budget.max_model_tokens) + tokens_added
                if budget.max_model_tokens_per_flag is not None:
                    updates["max_model_tokens_per_flag"] = (
                        int(budget.max_model_tokens_per_flag) + tokens_added
                    )

            model_calls_added = max(0, int(add_model_calls or 0))
            if model_calls_added > 0:
                updates["max_model_calls"] = int(budget.max_model_calls) + model_calls_added

            tool_calls_added = max(0, int(add_tool_calls or 0))
            if tool_calls_added > 0:
                new_tc = int(budget.max_tool_calls) + tool_calls_added
                updates["max_tool_calls"] = new_tc
                updates["max_tool_calls_per_task"] = max(
                    int(budget.max_tool_calls_per_task), new_tc
                )

            idle_reset = False
            if reset_flag_idle and budget.flag_idle_seconds is not None:
                prior = conn.execute(
                    "SELECT high_water, last_progress_elapsed FROM run_flag_clock WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                prev_hw = int(prior["high_water"]) if prior else max(
                    run.baseline_correct_flag_count, run.official_correct_flag_count
                )
                prev_elapsed = float(prior["last_progress_elapsed"]) if prior else 0.0
                if elapsed > prev_elapsed + 1e-3:
                    conn.execute(
                        "INSERT INTO run_flag_clock VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(run_id) DO UPDATE SET "
                        "last_progress_at = excluded.last_progress_at, "
                        "last_progress_elapsed = excluded.last_progress_elapsed",
                        (run_id, prev_hw, to_iso(now), elapsed),
                    )
                    idle_reset = True

            if updates:
                new_budget = budget.model_copy(update=updates)
                conn.execute(
                    "UPDATE runs SET budget_json = ?, updated_at = ? WHERE run_id = ?",
                    (new_budget.model_dump_json(), to_iso(now), run_id),
                )

            extended = bool(updates or idle_reset)
            if extended:
                self._append_event_conn(
                    conn,
                    run_id,
                    "run_budget_extended",
                    {
                        "reason": str(reason or "inline_extension"),
                        "wall_added": wall_added,
                        "tokens_added": tokens_added,
                        "model_calls_added": model_calls_added,
                        "tool_calls_added": tool_calls_added,
                        "idle_reset": idle_reset,
                        "new_max_wall_seconds": updates.get(
                            "max_wall_seconds", budget.max_wall_seconds
                        ),
                        "new_max_model_tokens": updates.get(
                            "max_model_tokens", budget.max_model_tokens
                        ),
                        "new_max_tool_calls": updates.get(
                            "max_tool_calls", budget.max_tool_calls
                        ),
                    },
                    now,
                )
            return {
                "extended": extended,
                "wall_added": wall_added,
                "tokens_added": tokens_added,
                "model_calls_added": model_calls_added,
                "tool_calls_added": tool_calls_added,
                "idle_reset": idle_reset,
            }

    # ------------------------------------------------------------------
    # tasks and actions
    # ------------------------------------------------------------------
    def _task_from_row(self, row: sqlite3.Row) -> TaskRecord:
        return TaskRecord(
            task_id=row["task_id"],
            run_id=row["run_id"],
            decision_id=row["decision_id"],
            decision=TaskDecision.model_validate_json(row["decision_json"]),
            status=row["status"],
            summary=row["summary"],
            stop_reason=row["stop_reason"],
            created_at=from_iso(row["created_at"]) or utc_now(),
            finished_at=from_iso(row["finished_at"]),
        )

    def create_task(self, run: Run, decision: TaskDecision, task_id: str) -> TaskRecord:
        now = self.clock.now()
        decision_id = decision.decision_id or new_id("decision")
        decision = decision.model_copy(update={"decision_id": decision_id})
        with self.db.tx() as conn:
            self._require_run(conn, run.run_id)
            conn.execute(
                """
                INSERT INTO tasks (task_id, run_id, decision_id, decision_json, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    run.run_id,
                    decision_id,
                    decision.model_dump_json(exclude_unset=True),
                    "open",
                    to_iso(now),
                ),
            )
            if decision.kind.value == "act":
                text = f"假设：{decision.hypothesis}"[:4000]
                claim = Claim(
                    claim_id=new_id("claim"),
                    run_id=run.run_id,
                    task_id=task_id,
                    claim_type="hypothesis",
                    text=text,
                    status=ClaimStatus.HYPOTHESIS,
                    observation_source=ObservationSource.MODEL_TEXT,
                    strength=ClaimStrength.NONE,
                    claim_hash=sha256_hex(f"hypothesis|{task_id}|{text}"),
                    created_at=now,
                )
                self._insert_claim_conn(conn, claim, now)
            self._append_event_conn(
                conn,
                run.run_id,
                "task_created",
                {"task_id": task_id, "decision_id": decision_id, "kind": decision.kind.value},
                now,
            )
        return self._task(task_id)

    def _task(self, task_id: str) -> TaskRecord:
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise ConfigError(f"unknown task: {task_id}")
        return self._task_from_row(row)

    def finish_task(self, task_id: str, summary: str, stop_reason: str) -> TaskRecord:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise ConfigError(f"unknown task: {task_id}")
            conn.execute(
                "UPDATE tasks SET status = 'finished', summary = ?, stop_reason = ?, finished_at = ? WHERE task_id = ?",
                (summary, stop_reason, to_iso(now), task_id),
            )
            self._append_event_conn(
                conn,
                row["run_id"],
                "task_finished",
                {"task_id": task_id, "stop_reason": stop_reason},
                now,
            )
        return self._task(task_id)

    def reserve_action(self, task: TaskRecord, call: ToolCall, budget: BudgetState) -> dict[str, Any]:
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, task.run_id)
            run_row = self._require_run(conn, task.run_id)
            total = conn.execute(
                "SELECT COUNT(*) AS n FROM actions WHERE run_id = ? AND status != ?",
                (task.run_id, ActionStatus.REJECTED.value),
            ).fetchone()["n"]
            per_task = conn.execute(
                "SELECT COUNT(*) AS n FROM actions WHERE task_id = ? AND status != ?",
                (task.task_id, ActionStatus.REJECTED.value),
            ).fetchone()["n"]
            run = self._run_from_row(run_row)
            if int(total) >= int(run.budget.max_tool_calls):
                raise BudgetExhausted("global tool-call budget exhausted")
            if int(per_task) >= int(run.budget.max_tool_calls_per_task):
                raise BudgetExhausted("per-task tool-call budget exhausted")
            if budget.tool_calls_remaining <= 0:
                raise BudgetExhausted("tool-call budget exhausted")
            conn.execute(
                """
                INSERT INTO actions (
                    action_id, run_id, task_id, tool_id, tool_version, arguments_json,
                    idempotency_key, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call.action_id,
                    task.run_id,
                    task.task_id,
                    call.tool_id,
                    call.tool_version,
                    _dumps(call.arguments),
                    call.idempotency_key,
                    ActionStatus.PROPOSED.value,
                    to_iso(now),
                ),
            )
            self._append_event_conn(
                conn,
                task.run_id,
                "action_proposed",
                {
                    "action_id": call.action_id,
                    "task_id": task.task_id,
                    "tool_id": call.tool_id,
                },
                now,
            )
            conn.execute(
                "UPDATE actions SET status = ?, started_at = ? WHERE action_id = ?",
                (ActionStatus.AUTHORIZED.value, to_iso(now), call.action_id),
            )
            self._append_event_conn(
                conn,
                task.run_id,
                "action_authorized",
                {
                    "action_id": call.action_id,
                    "task_id": task.task_id,
                    "tool_id": call.tool_id,
                    "tool_version": call.tool_version,
                },
                now,
            )
        return {"action_id": call.action_id, "status": ActionStatus.AUTHORIZED.value}

    def start_action(self, action_id: str) -> None:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
            if row is None:
                raise ConfigError(f"unknown action: {action_id}")
            current = ActionStatus(row["status"])
            if ActionStatus.RUNNING not in ACTION_TRANSITIONS.get(current, set()):
                raise ValueError(f"invalid action transition: {current.value} -> running")
            conn.execute(
                "UPDATE actions SET status = ? WHERE action_id = ?",
                (ActionStatus.RUNNING.value, action_id),
            )
            self._append_event_conn(
                conn, row["run_id"], "action_running", {"action_id": action_id}, now
            )

    def finish_action(self, action_id: str, result: ToolResult | None,
                      status: ActionStatus | str, failure_class: str | None = None) -> None:
        target = ActionStatus(status) if not isinstance(status, ActionStatus) else status
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
            if row is None:
                raise ConfigError(f"unknown action: {action_id}")
            current = ActionStatus(row["status"])
            if target not in ACTION_TRANSITIONS.get(current, set()):
                raise ValueError(f"invalid action transition: {current.value} -> {target.value}")
            conn.execute(
                """
                UPDATE actions SET status = ?, result_json = ?, failure_class = ?, finished_at = ?
                WHERE action_id = ?
                """,
                (
                    target.value,
                    result.model_dump_json() if result else None,
                    failure_class,
                    to_iso(now),
                    action_id,
                ),
            )
            self._append_event_conn(
                conn,
                row["run_id"],
                f"action_{target.value}",
                {"action_id": action_id, "tool_id": row["tool_id"]},
                now,
            )

    # ------------------------------------------------------------------
    # claims and candidates
    # ------------------------------------------------------------------
    def _insert_claim_conn(self, conn: sqlite3.Connection, claim: Claim, now: datetime) -> Claim:
        existing = conn.execute(
            "SELECT * FROM claims WHERE run_id = ? AND claim_hash = ?",
            (claim.run_id, claim.claim_hash),
        ).fetchone()
        if existing is not None:
            return self._claim_from_row(existing)
        conn.execute(
            """
            INSERT INTO claims (
                claim_id, run_id, task_id, action_id, claim_type, text, status,
                observation_source, strength, evidence_refs_json, target_ref,
                verification_basis, quoted_value, claim_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                claim.claim_id,
                claim.run_id,
                claim.task_id,
                claim.action_id,
                claim.claim_type,
                claim.text,
                claim.status.value,
                claim.observation_source.value,
                claim.strength.value,
                _dumps(claim.evidence_refs),
                claim.target_ref,
                claim.verification_basis,
                claim.quoted_value,
                claim.claim_hash,
                to_iso(claim.created_at or now),
            ),
        )
        self._append_event_conn(
            conn,
            claim.run_id,
            "claim_added",
            {
                "claim_id": claim.claim_id,
                "claim_type": claim.claim_type,
                "status": claim.status.value,
                "strength": claim.strength.value,
            },
            now,
        )
        return claim

    def add_claim(self, claim: Claim) -> Claim:
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, claim.run_id)
            return self._insert_claim_conn(conn, claim, now)

    def _claim_from_row(self, row: sqlite3.Row) -> Claim:
        return Claim(
            claim_id=row["claim_id"],
            run_id=row["run_id"],
            task_id=row["task_id"],
            action_id=row["action_id"],
            claim_type=row["claim_type"],
            text=row["text"],
            status=ClaimStatus(row["status"]),
            observation_source=ObservationSource(row["observation_source"]),
            strength=ClaimStrength(row["strength"]),
            evidence_refs=_loads(row["evidence_refs_json"], []),
            target_ref=row["target_ref"],
            verification_basis=row["verification_basis"],
            quoted_value=row["quoted_value"],
            claim_hash=row["claim_hash"],
            created_at=from_iso(row["created_at"]) or utc_now(),
        )

    def list_claims(self, run_id: str, statuses: list[ClaimStatus | str] | None = None,
                    limit: int = 100) -> list[Claim]:
        with self.db.tx() as conn:
            if statuses:
                values = [status.value if isinstance(status, ClaimStatus) else str(status) for status in statuses]
                placeholders = ",".join("?" for _ in values)
                rows = conn.execute(
                    f"SELECT * FROM claims WHERE run_id = ? AND status IN ({placeholders}) ORDER BY created_at LIMIT ?",
                    (run_id, *values, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM claims WHERE run_id = ? ORDER BY created_at LIMIT ?",
                    (run_id, limit),
                ).fetchall()
        return [self._claim_from_row(row) for row in rows]

    def _candidate_from_row(self, row: sqlite3.Row) -> FlagCandidate:
        return FlagCandidate(
            candidate_id=row["candidate_id"],
            run_id=row["run_id"],
            challenge_id=row["challenge_id"],
            instance_id=row["instance_id"],
            normalized_value=row["normalized_value"],
            value_sha256=row["value_sha256"],
            raw_ref=row["raw_ref"],
            offset_bytes=int(row["offset_bytes"]),
            length=int(row["length"]),
            source_class=ObservationSource(row["source_class"]),
            strong=bool(row["strong"]),
            action_id=row["action_id"],
            evidence_ref=row["evidence_ref"],
            status=CandidateStatus(row["status"]),
            suppressed_reason=row["suppressed_reason"],
            created_at=from_iso(row["created_at"]) or utc_now(),
        )

    def add_candidate(self, candidate: FlagCandidate) -> FlagCandidate:
        stored, _changed = self.add_candidate_with_meta(candidate)
        return stored

    def add_candidate_with_meta(
        self, candidate: FlagCandidate
    ) -> tuple[FlagCandidate, bool]:
        """Store a candidate and report whether its evidence changed.

        ``changed`` is True for a new row and for a weak-to-strong upgrade.
        The runner uses it as progress signal so a late strong observation is
        not mistaken for a stalled task.
        """
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, candidate.run_id)
            existing = conn.execute(
                "SELECT * FROM flag_candidates WHERE run_id = ? AND normalized_value = ?",
                (candidate.run_id, candidate.normalized_value),
            ).fetchone()
            if existing is not None:
                if candidate.strong and not bool(existing["strong"]) and existing["status"] in {
                    CandidateStatus.NEW.value,
                    CandidateStatus.ECHO_SUPPRESSED.value,
                    CandidateStatus.UNKNOWN.value,
                    CandidateStatus.SUBMITTED.value,
                }:
                    new_status = (
                        CandidateStatus.NEW.value
                        if existing["status"] == CandidateStatus.ECHO_SUPPRESSED.value
                        else existing["status"]
                    )
                    conn.execute(
                        """
                        UPDATE flag_candidates SET strong = 1, source_class = ?, raw_ref = ?,
                            offset_bytes = ?, length = ?, action_id = ?, evidence_ref = ?,
                            status = ?, suppressed_reason = NULL
                        WHERE candidate_id = ?
                        """,
                        (
                            candidate.source_class.value,
                            candidate.raw_ref,
                            candidate.offset_bytes,
                            candidate.length,
                            candidate.action_id,
                            candidate.evidence_ref,
                            new_status,
                            existing["candidate_id"],
                        ),
                    )
                    self._append_event_conn(
                        conn,
                        candidate.run_id,
                        "candidate_upgraded",
                        {"candidate_id": existing["candidate_id"]},
                        now,
                    )
                    row = conn.execute(
                        "SELECT * FROM flag_candidates WHERE candidate_id = ?",
                        (existing["candidate_id"],),
                    ).fetchone()
                    return self._candidate_from_row(row), True
                return self._candidate_from_row(existing), False
            conn.execute(
                """
                INSERT INTO flag_candidates (
                    candidate_id, run_id, challenge_id, instance_id, normalized_value,
                    value_sha256, raw_ref, offset_bytes, length, source_class, strong,
                    action_id, evidence_ref, status, suppressed_reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate.candidate_id,
                    candidate.run_id,
                    candidate.challenge_id,
                    candidate.instance_id,
                    candidate.normalized_value,
                    candidate.value_sha256,
                    candidate.raw_ref,
                    candidate.offset_bytes,
                    candidate.length,
                    candidate.source_class.value,
                    1 if candidate.strong else 0,
                    candidate.action_id,
                    candidate.evidence_ref,
                    candidate.status.value,
                    candidate.suppressed_reason,
                    to_iso(now),
                ),
            )
            self._append_event_conn(
                conn,
                candidate.run_id,
                "flag_candidate",
                {
                    "candidate_id": candidate.candidate_id,
                    "source_class": candidate.source_class.value,
                    "strong": candidate.strong,
                    "status": candidate.status.value,
                    "value_sha256": candidate.value_sha256,
                },
                now,
            )
            return candidate, True

    def find_candidate(self, run_id: str, normalized_value: str) -> FlagCandidate | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM flag_candidates WHERE run_id = ? AND normalized_value = ?",
                (run_id, normalized_value),
            ).fetchone()
        return self._candidate_from_row(row) if row else None

    def update_candidate_status(self, candidate_id: str, status: CandidateStatus | str,
                                reason: str | None = None) -> None:
        target = CandidateStatus(status) if not isinstance(status, CandidateStatus) else status
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM flag_candidates WHERE candidate_id = ?", (candidate_id,)
            ).fetchone()
            if row is None:
                raise ConfigError(f"unknown candidate: {candidate_id}")
            conn.execute(
                "UPDATE flag_candidates SET status = ?, suppressed_reason = ? WHERE candidate_id = ?",
                (target.value, reason, candidate_id),
            )
            self._append_event_conn(
                conn,
                row["run_id"],
                "candidate_status",
                {"candidate_id": candidate_id, "status": target.value, "reason": reason},
                self.clock.now(),
            )

    def get_candidate(self, candidate_id: str) -> FlagCandidate | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM flag_candidates WHERE candidate_id = ?", (candidate_id,)
            ).fetchone()
        return self._candidate_from_row(row) if row else None

    def list_candidates(self, run_id: str, limit: int | None = 100) -> list[FlagCandidate]:
        query = "SELECT * FROM flag_candidates WHERE run_id = ? ORDER BY created_at"
        params: tuple[Any, ...] = (run_id,)
        if limit is not None:
            query += " LIMIT ?"
            params += (limit,)
        with self.db.tx() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._candidate_from_row(row) for row in rows]

    # ------------------------------------------------------------------
    # tainted inputs (request echo protection)
    # ------------------------------------------------------------------
    def add_tainted_values(self, run_id: str, values: Iterable[str], *,
                           first_action_id: str | None = None) -> None:
        now = self.clock.now()
        cleaned = []
        for value in values:
            text = str(value).strip()
            if text:
                cleaned.append(text)
        if not cleaned:
            return
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            for value in cleaned:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO tainted_inputs
                        (run_id, value_sha256, normalized_value, first_action_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (run_id, sha256_hex(value), value, first_action_id, to_iso(now)),
                )
            self._append_event_conn(
                conn,
                run_id,
                "tainted_inputs",
                {"hashes": [sha256_hex(value) for value in cleaned]},
                now,
            )

    def is_tainted(self, run_id: str, value: str) -> bool:
        return sha256_hex(value.strip()) in self.tainted_hashes(run_id)

    def tainted_hashes(self, run_id: str) -> set[str]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT value_sha256 FROM tainted_inputs WHERE run_id = ?", (run_id,)
            ).fetchall()
        return {row["value_sha256"] for row in rows}

    # ------------------------------------------------------------------
    # submissions
    # ------------------------------------------------------------------
    def _submission_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["created_at"] = from_iso(row["created_at"])
        data["updated_at"] = from_iso(row["updated_at"])
        data["attempted_at"] = from_iso(row["attempted_at"])
        data["submitted_at"] = from_iso(row["submitted_at"])
        return data

    def reserve_submission(self, run: Run, candidate: FlagCandidate, *,
                           progress: ChallengeProgress | None) -> tuple[dict[str, Any], bool]:
        now = self.clock.now()
        dedupe_key = sha256_hex(candidate.normalized_value.strip())
        with self.db.tx() as conn:
            run_row = self._require_run(conn, run.run_id)
            run_meta = _loads(run_row["metadata_json"], {})
            run_session = str(run_meta.get("platform_session") or "")
            # official_correct_before must come from THIS run's authoritative
            # state (never a stale cross-run / cross-session progress cache).
            baseline = max(
                int(run_row["official_correct_flag_count"]),
                int(run_row["baseline_correct_flag_count"]),
            )
            if (
                progress is not None
                and str(progress.session_key or "") == run_session
                and str(progress.last_run_id or "") == run.run_id
            ):
                baseline = max(baseline, int(progress.correct_flag_count))
            existing = conn.execute(
                """
                SELECT * FROM submissions
                WHERE platform = ? AND challenge_id = ? AND instance_id = ? AND dedupe_key = ?
                """,
                (run.platform, run.challenge_id, run.instance_id, dedupe_key),
            ).fetchone()
            if existing is not None:
                status = SubmissionStatus(existing["status"])
                if status in {SubmissionStatus.ACCEPTED, SubmissionStatus.REJECTED, SubmissionStatus.DUPLICATE}:
                    return self._submission_from_row(existing), False
                if status == SubmissionStatus.PENDING:
                    should_send = existing["attempted_at"] is None
                    return self._submission_from_row(existing), should_send
                return self._submission_from_row(existing), False
            submission_id = new_id("submission")
            conn.execute(
                """
                INSERT INTO submissions (
                    submission_id, run_id, candidate_id, platform, challenge_id,
                    instance_id, dedupe_key, status, official_correct_before,
                    new_flag_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    submission_id,
                    run.run_id,
                    candidate.candidate_id,
                    run.platform,
                    run.challenge_id,
                    run.instance_id,
                    dedupe_key,
                    SubmissionStatus.PENDING.value,
                    baseline,
                    to_iso(now),
                    to_iso(now),
                ),
            )
            self._append_event_conn(
                conn,
                run.run_id,
                "submission_pending",
                {"submission_id": submission_id, "candidate_id": candidate.candidate_id},
                now,
            )
            row = conn.execute(
                "SELECT * FROM submissions WHERE submission_id = ?", (submission_id,)
            ).fetchone()
        return self._submission_from_row(row), True

    def mark_attempted(self, submission_id: str) -> None:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM submissions WHERE submission_id = ?", (submission_id,)
            ).fetchone()
            if row is None:
                raise ConfigError(f"unknown submission: {submission_id}")
            conn.execute(
                "UPDATE submissions SET attempted_at = ?, updated_at = ? WHERE submission_id = ?",
                (to_iso(now), to_iso(now), submission_id),
            )
            self._append_event_conn(
                conn,
                row["run_id"],
                "submission_attempted",
                {"submission_id": submission_id},
                now,
            )

    def store_receipt(self, receipt: SubmissionReceipt) -> SubmissionReceipt:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM submissions WHERE submission_id = ?", (receipt.submission_id,)
            ).fetchone()
            if row is None:
                raise ConfigError(f"unknown submission: {receipt.submission_id}")
            run_row = self._require_run(conn, receipt.run_id)
            # The dedupe reservation is shared by fresh attempts on the same
            # instance. A later run can reconcile it, but not change its
            # platform/challenge/instance context or renew the earlier run.
            if any(
                row[name] != getattr(receipt, name) or run_row[name] != getattr(receipt, name)
                for name in ("platform", "challenge_id", "instance_id")
            ):
                raise ConfigError("receipt belongs to another submission context")
            if receipt.status == SubmissionStatus.ACCEPTED:
                correct = (
                    receipt.correct_flag_count if receipt.correct_flag_count is not None
                    else receipt.official_correct_before + receipt.new_flag_count
                )
                self._renew_flag_clock(conn, run_row, correct, receipt.submitted_at, now)
            conn.execute(
                """
                UPDATE submissions SET status = ?, submitted_at = ?, request_id = ?,
                    awarded = ?, cumulative_score = ?, correct_flag_count = ?,
                    total_flag_count = ?, matched_flag_index = ?, raw_ref = ?,
                    raw_status_code = ?, error_code = ?, error_message = ?,
                    new_flag_count = ?, receipt_json = ?, updated_at = ?
                WHERE submission_id = ?
                """,
                (
                    receipt.status.value,
                    to_iso(receipt.submitted_at),
                    receipt.request_id,
                    receipt.awarded,
                    receipt.cumulative_score,
                    receipt.correct_flag_count,
                    receipt.total_flag_count,
                    receipt.matched_flag_index,
                    receipt.raw_ref,
                    receipt.raw_status_code,
                    receipt.error_code,
                    receipt.error_message,
                    receipt.new_flag_count,
                    receipt.model_dump_json(),
                    to_iso(now),
                    receipt.submission_id,
                ),
            )
            candidate_status = {
                SubmissionStatus.ACCEPTED: CandidateStatus.ACCEPTED,
                SubmissionStatus.REJECTED: CandidateStatus.REJECTED,
                SubmissionStatus.DUPLICATE: CandidateStatus.DUPLICATE,
                SubmissionStatus.TRANSIENT_ERROR: CandidateStatus.UNKNOWN,
                SubmissionStatus.UNKNOWN: CandidateStatus.UNKNOWN,
            }.get(receipt.status)
            if receipt.candidate_id and candidate_status is not None:
                conn.execute(
                    "UPDATE flag_candidates SET status = ? WHERE candidate_id = ?",
                    (candidate_status.value, receipt.candidate_id),
                )
            self._append_event_conn(
                conn,
                receipt.run_id,
                "submission_receipt",
                {
                    "submission_id": receipt.submission_id,
                    "status": receipt.status.value,
                    "new_flag_count": receipt.new_flag_count,
                    "request_id": receipt.request_id,
                },
                now,
            )
        return receipt

    def terminal_receipt(self, platform: str, challenge_id: str, instance_id: str,
                         dedupe_key: str) -> SubmissionReceipt | None:
        with self.db.tx() as conn:
            row = conn.execute(
                """
                SELECT * FROM submissions
                WHERE platform = ? AND challenge_id = ? AND instance_id = ? AND dedupe_key = ?
                """,
                (platform, challenge_id, instance_id, dedupe_key),
            ).fetchone()
        if row is None:
            return None
        status = SubmissionStatus(row["status"])
        if status not in {SubmissionStatus.ACCEPTED, SubmissionStatus.REJECTED, SubmissionStatus.DUPLICATE}:
            return None
        if row["receipt_json"]:
            return SubmissionReceipt.model_validate_json(row["receipt_json"])
        return SubmissionReceipt(
            submission_id=row["submission_id"],
            run_id=row["run_id"],
            candidate_id=row["candidate_id"] or "",
            platform=row["platform"],
            challenge_id=row["challenge_id"],
            instance_id=row["instance_id"],
            status=status,
            submitted_at=from_iso(row["submitted_at"]) or utc_now(),
            request_id=row["request_id"],
            awarded=float(row["awarded"] or 0),
            cumulative_score=row["cumulative_score"],
            correct_flag_count=row["correct_flag_count"],
            total_flag_count=row["total_flag_count"],
            matched_flag_index=row["matched_flag_index"],
            official_correct_before=int(row["official_correct_before"]),
            new_flag_count=int(row["new_flag_count"]),
            raw_ref=row["raw_ref"],
            raw_status_code=row["raw_status_code"],
            error_code=row["error_code"],
            error_message=row["error_message"],
        )

    def pending_submissions(self, run_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM submissions WHERE run_id = ? AND status NOT IN (?, ?, ?)",
                (
                    run_id,
                    SubmissionStatus.ACCEPTED.value,
                    SubmissionStatus.REJECTED.value,
                    SubmissionStatus.DUPLICATE.value,
                ),
            ).fetchall()
        return [self._submission_from_row(row) for row in rows]

    def list_submissions(self, run_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM submissions WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [self._submission_from_row(row) for row in rows]

    # ------------------------------------------------------------------
    # usage
    # ------------------------------------------------------------------
    def reserve_usage(self, reservation: UsageReservation) -> str:
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, reservation.run_id)
            conn.execute(
                """
                INSERT INTO usage (
                    usage_id, run_id, task_id, role, alias, provider, key_id,
                    prompt_tokens, completion_tokens, total_tokens, cost_known,
                    state, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, 'reserved', ?, ?)
                """,
                (
                    reservation.usage_id,
                    reservation.run_id,
                    reservation.task_id,
                    reservation.role,
                    reservation.alias,
                    reservation.provider,
                    reservation.key_id,
                    reservation.estimated_prompt_tokens,
                    reservation.estimated_prompt_tokens,
                    to_iso(now),
                    to_iso(now),
                ),
            )
        return reservation.usage_id

    def finish_usage(self, usage_id: str, *, prompt_tokens: int | None,
                     completion_tokens: int | None, cost_estimate: float | None,
                     cost_known: bool, state: str, request_id: str | None = None,
                     latency_ms: int | None = None, error_code: str | None = None) -> None:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM usage WHERE usage_id = ?", (usage_id,)).fetchone()
            if row is None:
                raise ConfigError(f"unknown usage row: {usage_id}")
            total = None
            if prompt_tokens is not None and completion_tokens is not None:
                total = int(prompt_tokens) + int(completion_tokens)
            conn.execute(
                """
                UPDATE usage SET prompt_tokens = ?, completion_tokens = ?, total_tokens = ?,
                    latency_ms = ?, cost_estimate = ?, cost_known = ?, state = ?,
                    request_id = ?, error_code = ?, updated_at = ?
                WHERE usage_id = ?
                """,
                (
                    prompt_tokens,
                    completion_tokens,
                    total,
                    latency_ms,
                    cost_estimate,
                    1 if cost_known else 0,
                    state,
                    request_id,
                    error_code,
                    to_iso(now),
                    usage_id,
                ),
            )

    def usage_totals(self, run_id: str) -> UsageTotals:
        with self.db.tx() as conn:
            rows = conn.execute("SELECT * FROM usage WHERE run_id = ?", (run_id,)).fetchall()
        calls = len(rows)
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0
        cost = 0.0
        cost_known = True
        unknown_calls = 0
        for row in rows:
            prompt = row["prompt_tokens"]
            completion = row["completion_tokens"]
            if prompt is None or completion is None:
                unknown_calls += 1
                cost_known = False
                # Reserved/estimated prompt tokens still count conservatively.
                if prompt is not None:
                    prompt_tokens += int(prompt)
                    total_tokens += int(prompt)
                continue
            prompt_tokens += int(prompt)
            completion_tokens += int(completion)
            total_tokens += int(prompt) + int(completion)
            if row["cost_known"] and row["cost_estimate"] is not None:
                cost += float(row["cost_estimate"])
            else:
                cost_known = False
        return UsageTotals(
            calls=calls,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cost_estimate=cost,
            cost_known=cost_known,
            unknown_calls=unknown_calls,
        )

    # ------------------------------------------------------------------
    # recovery and queries
    # ------------------------------------------------------------------
    def count_action_rejections_by_reason(self, run_id: str) -> dict[str, int]:
        with self.db.tx() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(json_extract(payload_json, '$.reason_code'), 'unknown') AS reason,
                       COUNT(*) AS count
                FROM events
                WHERE run_id = ? AND type = 'action_rejected'
                GROUP BY reason
                """,
                (run_id,),
            ).fetchall()
        return {row["reason"]: row["count"] for row in rows}

    def list_events(self, run_id: str, limit: int = 100) -> list[Event]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE run_id = ? ORDER BY seq DESC LIMIT ?",
                (run_id, limit),
            ).fetchall()
        events = [
            Event(
                event_id=int(row["event_id"]),
                run_id=row["run_id"],
                seq=int(row["seq"]),
                type=row["type"],
                payload=_loads(row["payload_json"], {}),
                created_at=from_iso(row["created_at"]) or utc_now(),
            )
            for row in rows
        ]
        events.reverse()
        return events

    def list_artifacts(self, run_id: str, limit: int | None = 1000) -> list[dict[str, Any]]:
        query = "SELECT * FROM artifacts WHERE run_id = ? ORDER BY collected_at"
        params: tuple[Any, ...] = (run_id,)
        if limit is not None:
            query += " LIMIT ?"
            params += (limit,)
        with self.db.tx() as conn:
            rows = conn.execute(query, params).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item.pop("tainted_values_json", None)
            result.append(item)
        return result

    def list_actions(self, run_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM actions WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def list_usage(self, run_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM usage WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def list_tasks(self, run_id: str) -> list[TaskRecord]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM tasks WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [self._task_from_row(row) for row in rows]

    def get_artifact_ref(self, artifact_id: str) -> ArtifactRef:
        return self.artifacts.get_ref(artifact_id)

    def get_artifact_tainted(self, artifact_id: str) -> set[str]:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT tainted_values_json FROM artifacts WHERE artifact_id = ?",
                (artifact_id,),
            ).fetchone()
        if row is None:
            return set()
        return set(_loads(row["tainted_values_json"], []))

    def read_artifact(self, artifact_id: str, *, run_id: str, offset_bytes: int = 0,
                      limit_bytes: int = 65536,
                      allowed_external_ids: set[str] | None = None) -> bytes:
        return self.artifacts.read(
            artifact_id,
            run_id=run_id,
            allowed_external_ids=allowed_external_ids,
            offset_bytes=offset_bytes,
            limit_bytes=limit_bytes,
        )

    def recover(self, run_id: str) -> dict[str, Any]:
        now = self.clock.now()
        unknown_actions = 0
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            rows = conn.execute(
                "SELECT * FROM actions WHERE run_id = ? AND status IN (?, ?)",
                (run_id, ActionStatus.AUTHORIZED.value, ActionStatus.RUNNING.value),
            ).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE actions SET status = ?, failure_class = ?, finished_at = ? WHERE action_id = ?",
                    (
                        ActionStatus.OUTCOME_UNKNOWN.value,
                        FailureClass.OUTCOME_UNKNOWN.value,
                        to_iso(now),
                        row["action_id"],
                    ),
                )
                self._append_event_conn(
                    conn,
                    run_id,
                    "recovery_outcome_unknown",
                    {"action_id": row["action_id"]},
                    now,
                )
                unknown_actions += 1
            pending = conn.execute(
                "SELECT COUNT(*) AS n FROM submissions WHERE run_id = ? AND status NOT IN (?, ?, ?)",
                (
                    run_id,
                    SubmissionStatus.ACCEPTED.value,
                    SubmissionStatus.REJECTED.value,
                    SubmissionStatus.DUPLICATE.value,
                ),
            ).fetchone()["n"]
        orphans = self.artifacts.quarantine_orphans(run_id)
        return {
            "unknown_actions": unknown_actions,
            "pending_submissions": int(pending),
            "quarantined_artifacts": orphans,
        }

    # -- M2 competition scheduler ledger & atomic slot leases ----------------

    def create_competition(
        self,
        *,
        competition_id: str,
        platform: str,
        session_key: str = "",
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO competition_runs (
                    competition_id, platform, session_key, status, config_json,
                    summary_json, started_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    competition_id,
                    platform,
                    session_key,
                    "running",
                    canonical_json(redact_obj(config or {})),
                    "{}",
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM competition_runs WHERE competition_id = ?",
                (competition_id,),
            ).fetchone()
        return self._competition_from_row(row)

    def get_competition(self, competition_id: str) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM competition_runs WHERE competition_id = ?",
                (competition_id,),
            ).fetchone()
        return self._competition_from_row(row) if row is not None else None

    def update_competition(
        self,
        competition_id: str,
        *,
        status: str,
        stop_reason: str | None = None,
        summary: dict[str, Any] | None = None,
        finished: bool = False,
    ) -> dict[str, Any]:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            existing = conn.execute(
                "SELECT summary_json, finished_at FROM competition_runs WHERE competition_id = ?",
                (competition_id,),
            ).fetchone()
            if existing is None:
                raise BlackboardError(f"unknown competition_id: {competition_id}")
            summary_json = (
                canonical_json(redact_obj(summary))
                if summary is not None
                else existing["summary_json"]
            )
            finished_at = now if finished else existing["finished_at"]
            conn.execute(
                """
                UPDATE competition_runs
                SET status = ?, stop_reason = ?, summary_json = ?,
                    updated_at = ?, finished_at = ?
                WHERE competition_id = ?
                """,
                (status, stop_reason, summary_json, now, finished_at, competition_id),
            )
            row = conn.execute(
                "SELECT * FROM competition_runs WHERE competition_id = ?",
                (competition_id,),
            ).fetchone()
        return self._competition_from_row(row)

    def reserve_instance_lease(
        self,
        competition_id: str,
        challenge_id: str,
        *,
        max_slots: int,
        attempt_number: int = 1,
        worker_slot: int | None = None,
        external_occupied: int = 0,
    ) -> bool:
        """Atomically reserve an instance slot if total occupied slots < max_slots."""
        now = to_iso(self.clock.now())
        occupied_states = ("reserving", "active", "stopping", "cleanup_pending")
        with self.db.tx() as conn:
            cur = conn.execute(
                """
                SELECT state FROM instance_leases
                WHERE competition_id = ? AND challenge_id = ?
                """,
                (competition_id, challenge_id),
            ).fetchone()
            if cur is not None and cur["state"] in occupied_states:
                return False
            cnt = int(
                conn.execute(
                    """
                    SELECT COUNT(*) AS n FROM instance_leases
                    WHERE competition_id = ?
                      AND state IN ('reserving', 'active', 'stopping', 'cleanup_pending')
                    """,
                    (competition_id,),
                ).fetchone()["n"]
            )
            if cnt + max(0, int(external_occupied)) >= max(1, int(max_slots)):
                return False
            conn.execute(
                """
                INSERT INTO instance_leases (
                    competition_id, challenge_id, state, instance_id, run_id,
                    worker_slot, attempt_number, updated_at
                ) VALUES (?, ?, 'reserving', NULL, NULL, ?, ?, ?)
                ON CONFLICT(competition_id, challenge_id) DO UPDATE SET
                    state = 'reserving',
                    instance_id = NULL,
                    run_id = NULL,
                    worker_slot = excluded.worker_slot,
                    attempt_number = excluded.attempt_number,
                    updated_at = excluded.updated_at
                """,
                (competition_id, challenge_id, worker_slot, int(attempt_number), now),
            )
        return True

    def update_instance_lease(
        self,
        competition_id: str,
        challenge_id: str,
        *,
        state: str,
        instance_id: str | None = None,
        run_id: str | None = None,
    ) -> None:
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO instance_leases (
                    competition_id, challenge_id, state, instance_id, run_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(competition_id, challenge_id) DO UPDATE SET
                    state = excluded.state,
                    instance_id = COALESCE(excluded.instance_id, instance_leases.instance_id),
                    run_id = COALESCE(excluded.run_id, instance_leases.run_id),
                    updated_at = excluded.updated_at
                """,
                (competition_id, challenge_id, state, instance_id, run_id, now),
            )

    def list_instance_leases(
        self,
        competition_id: str,
        *,
        states: tuple[str, ...] | None = None,
    ) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            if states:
                placeholders = ",".join("?" for _ in states)
                rows = conn.execute(
                    f"SELECT * FROM instance_leases WHERE competition_id = ? AND state IN ({placeholders}) ORDER BY challenge_id",
                    (competition_id, *states),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM instance_leases WHERE competition_id = ? ORDER BY challenge_id",
                    (competition_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def record_schedule_decision(
        self,
        competition_id: str,
        *,
        action: str,
        reason: str,
        challenge_id: str | None = None,
        priority: float | None = None,
        payload: dict[str, Any] | None = None,
        outcome: str = "recorded",
    ) -> str:
        decision_id = new_id("sched")
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            seq = (
                int(
                    conn.execute(
                        "SELECT COALESCE(MAX(seq), 0) FROM schedule_decisions WHERE competition_id = ?",
                        (competition_id,),
                    ).fetchone()[0]
                )
                + 1
            )
            conn.execute(
                """
                INSERT INTO schedule_decisions (
                    decision_id, competition_id, seq, challenge_id, action, reason,
                    priority, payload_json, outcome, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    competition_id,
                    seq,
                    challenge_id,
                    action,
                    reason,
                    priority,
                    canonical_json(redact_obj(payload or {})),
                    outcome,
                    now,
                ),
            )
        return decision_id

    def list_schedule_decisions(self, competition_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM schedule_decisions WHERE competition_id = ? ORDER BY seq",
                (competition_id,),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["payload"] = _loads(item.pop("payload_json", "{}"), {})
            out.append(item)
        return out

    @staticmethod
    def _competition_from_row(row: Any) -> dict[str, Any]:
        item = dict(row)
        item["config"] = _loads(item.pop("config_json", "{}"), {})
        item["summary"] = _loads(item.pop("summary_json", "{}"), {})
        return item

    # ------------------------------------------------------------------
    # Intra-campaign sanitized solved playbooks
    # ------------------------------------------------------------------
    def upsert_campaign_playbook(
        self,
        campaign_id: str,
        *,
        source_run_id: str,
        source_challenge_id: str,
        artifact_id: str,
        summary: str,
    ) -> dict[str, Any]:
        playbook_id = new_id("playbook")
        now = to_iso(self.clock.now())
        clean_campaign = str(campaign_id).strip()
        clean_summary = str(summary).strip()[:240]
        with self.db.tx() as conn:
            self._require_run(conn, source_run_id)
            conn.execute(
                """
                INSERT INTO campaign_playbooks (
                    playbook_id, campaign_id, source_run_id, source_challenge_id,
                    artifact_id, summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(campaign_id, source_challenge_id) DO UPDATE SET
                    source_run_id = excluded.source_run_id,
                    artifact_id = excluded.artifact_id,
                    summary = excluded.summary,
                    created_at = excluded.created_at
                """,
                (
                    playbook_id,
                    clean_campaign,
                    source_run_id,
                    source_challenge_id,
                    artifact_id,
                    clean_summary,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM campaign_playbooks
                WHERE campaign_id = ? AND source_challenge_id = ?
                """,
                (clean_campaign, source_challenge_id),
            ).fetchone()
        return dict(row)

    def list_campaign_playbooks(
        self,
        campaign_id: str,
        *,
        exclude_challenge_id: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        clean_campaign = str(campaign_id).strip()
        if not clean_campaign:
            return []
        with self.db.tx() as conn:
            if exclude_challenge_id:
                rows = conn.execute(
                    """
                    SELECT * FROM campaign_playbooks
                    WHERE campaign_id = ? AND source_challenge_id != ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (clean_campaign, exclude_challenge_id, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM campaign_playbooks
                    WHERE campaign_id = ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (clean_campaign, max(1, int(limit))),
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # cross-wave challenge handoffs
    # ------------------------------------------------------------------
    def upsert_challenge_handoff(
        self,
        scope_key: str,
        challenge_id: str,
        source_run_id: str,
        handoff: dict[str, Any],
    ) -> None:
        clean_scope = str(scope_key or "").strip() or "local"
        clean_cid = str(challenge_id or "").strip()
        if not clean_cid:
            return
        now = to_iso(self.clock.now())
        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO challenge_handoffs
                    (scope_key, challenge_id, source_run_id, handoff_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scope_key, challenge_id) DO UPDATE SET
                    source_run_id = excluded.source_run_id,
                    handoff_json = excluded.handoff_json,
                    updated_at = excluded.updated_at
                """,
                (clean_scope, clean_cid, source_run_id, _dumps(handoff), now),
            )

    def get_challenge_handoff(
        self, scope_key: str, challenge_id: str
    ) -> dict[str, Any] | None:
        clean_scope = str(scope_key or "").strip() or "local"
        clean_cid = str(challenge_id or "").strip()
        if not clean_cid:
            return None
        with self.db.tx() as conn:
            row = conn.execute(
                """
                SELECT source_run_id, handoff_json, updated_at
                FROM challenge_handoffs
                WHERE scope_key = ? AND challenge_id = ?
                """,
                (clean_scope, clean_cid),
            ).fetchone()
        if row is None:
            return None
        data = _loads(row["handoff_json"], None)
        if not isinstance(data, dict):
            return None
        data.setdefault("source_run_id", row["source_run_id"])
        data["updated_at"] = row["updated_at"]
        return data

    # ------------------------------------------------------------------
    # derived world state (versioned projection; never authoritative facts)
    # ------------------------------------------------------------------
    def save_world_state(
        self,
        run_id: str,
        state: dict[str, Any],
        *,
        event: bool = True,
        keep_versions: int = 50,
    ) -> int:
        """Persist a new derived world-state version and return its version."""
        now = self.clock.now()
        payload = dict(state or {})
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) + 1 AS next_version "
                "FROM world_states WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            version = int(row["next_version"])
            payload["version"] = version
            stage = str(payload.get("stage") or "")[:40]
            conn.execute(
                """
                INSERT INTO world_states (run_id, version, stage, state_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, version, stage, _dumps(payload), to_iso(now)),
            )
            if event:
                self._append_event_conn(
                    conn,
                    run_id,
                    "world_state_updated",
                    {
                        "version": version,
                        "stage": stage,
                        "assets": len(payload.get("assets") or []),
                        "endpoints": len(payload.get("endpoints") or []),
                        "hypotheses": len(payload.get("hypotheses") or []),
                        "coverage": len(payload.get("coverage") or []),
                        "findings": len(payload.get("findings") or []),
                    },
                    now,
                )
            # Bound history so a long single run cannot grow the DB without limit.
            if keep_versions > 0:
                conn.execute(
                    """
                    DELETE FROM world_states
                    WHERE run_id = ? AND version <= (
                        SELECT MAX(version) - ? FROM world_states WHERE run_id = ?
                    )
                    """,
                    (run_id, int(keep_versions), run_id),
                )
        return version

    def get_world_state(
        self, run_id: str, version: int | None = None
    ) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            if version is None:
                row = conn.execute(
                    """
                    SELECT state_json FROM world_states
                    WHERE run_id = ? ORDER BY version DESC LIMIT 1
                    """,
                    (run_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT state_json FROM world_states
                    WHERE run_id = ? AND version = ?
                    """,
                    (run_id, int(version)),
                ).fetchone()
        if row is None:
            return None
        data = _loads(row["state_json"], None)
        return data if isinstance(data, dict) else None

    def list_world_state_versions(self, run_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                """
                SELECT version, stage, updated_at, LENGTH(state_json) AS chars
                FROM world_states WHERE run_id = ?
                ORDER BY version DESC LIMIT ?
                """,
                (run_id, max(1, int(limit))),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_attack_graph(
        self,
        run_id: str,
        graph: dict[str, Any],
        *,
        event: bool = True,
        keep_versions: int = 40,
    ) -> int:
        """Persist a new derived V4 AttackGraph snapshot and return its version."""
        now = self.clock.now()
        payload = dict(graph or {})
        with self.db.tx() as conn:
            self._require_run(conn, run_id)
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) + 1 AS next_version "
                "FROM attack_graphs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            version = int(row["next_version"])
            payload["version"] = version
            phase = str(payload.get("phase") or "")[:40]
            conn.execute(
                """
                INSERT INTO attack_graphs (run_id, version, phase, graph_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, version, phase, _dumps(payload), to_iso(now)),
            )
            if event:
                self._append_event_conn(
                    conn,
                    run_id,
                    "attack_graph_updated",
                    {
                        "version": version,
                        "phase": phase,
                        "hosts": len(payload.get("hosts") or []),
                        "endpoints": len(payload.get("endpoints") or []),
                        "coverage": len(payload.get("coverage") or []),
                        "anomalies": len(payload.get("anomalies") or []),
                        "footholds": len(payload.get("footholds") or []),
                    },
                    now,
                )
            if keep_versions > 0:
                conn.execute(
                    """
                    DELETE FROM attack_graphs
                    WHERE run_id = ? AND version <= (
                        SELECT MAX(version) - ? FROM attack_graphs WHERE run_id = ?
                    )
                    """,
                    (run_id, int(keep_versions), run_id),
                )
        return version

    def get_attack_graph(
        self, run_id: str, version: int | None = None
    ) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            if version is None:
                row = conn.execute(
                    """
                    SELECT graph_json FROM attack_graphs
                    WHERE run_id = ? ORDER BY version DESC LIMIT 1
                    """,
                    (run_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT graph_json FROM attack_graphs
                    WHERE run_id = ? AND version = ?
                    """,
                    (run_id, int(version)),
                ).fetchone()
        if row is None:
            return None
        data = _loads(row["graph_json"], None)
        return data if isinstance(data, dict) else None

    def get_latest_challenge_attack_graph(
        self,
        challenge_id: str,
        *,
        competition_id: str | None = None,
        exclude_run_id: str | None = None,
    ) -> tuple[str, dict[str, Any]] | None:
        """Return ``(source_run_id, graph_dict)`` for the latest prior run of a challenge."""
        clean_cid = str(challenge_id or "").strip()
        if not clean_cid:
            return None
        clean_comp = str(competition_id or "").strip()
        with self.db.tx() as conn:
            rows = conn.execute(
                """
                SELECT ag.run_id, ag.graph_json, r.metadata_json
                FROM attack_graphs AS ag
                JOIN runs AS r ON r.run_id = ag.run_id
                WHERE r.challenge_id = ?
                  AND (? IS NULL OR ag.run_id != ?)
                ORDER BY ag.updated_at DESC, ag.version DESC
                LIMIT 25
                """,
                (clean_cid, exclude_run_id, exclude_run_id),
            ).fetchall()
        for row in rows:
            if clean_comp:
                meta = _loads(row["metadata_json"], {})
                if not isinstance(meta, dict):
                    continue
                row_scope = str(
                    meta.get("competition_id") or meta.get("campaign_id") or ""
                ).strip()
                if row_scope != clean_comp:
                    continue
            data = _loads(row["graph_json"], None)
            if isinstance(data, dict):
                return str(row["run_id"]), data
        return None



