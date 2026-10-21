"""The authoritative blackboard.

Every state change is written in a short SQLite transaction together with an
append-only event.  No transaction is held across network or subprocess I/O.
"""
from __future__ import annotations

import json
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
    Snapshot,
    SnapshotLimits,
    SubmissionReceipt,
    SubmissionRow,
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
    def get_progress(self, platform: str, challenge_id: str) -> ChallengeProgress | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM platform_progress WHERE platform = ? AND challenge_id = ?",
                (platform, challenge_id),
            ).fetchone()
        if row is None:
            return None
        return ChallengeProgress(
            platform=row["platform"],
            challenge_id=row["challenge_id"],
            flag_count=int(row["flag_count"]),
            correct_flag_count=int(row["correct_flag_count"]),
            is_completed=bool(row["is_completed"]),
            container_status=row["container_status"] or "",
            container_addr=_loads(row["addresses_json"], []),
            updated_at=from_iso(row["updated_at"]) or utc_now(),
            raw=_loads(row["raw_json"], {}),
        )

    def update_progress(self, run_id: str, progress: ChallengeProgress) -> ChallengeProgress:
        now = self.clock.now()
        with self.db.tx() as conn:
            run_row = self._require_run(conn, run_id)
            existing = conn.execute(
                "SELECT * FROM platform_progress WHERE platform = ? AND challenge_id = ?",
                (progress.platform, progress.challenge_id),
            ).fetchone()
            flag_count = progress.flag_count
            correct = progress.correct_flag_count
            is_completed = progress.is_completed
            if existing is not None:
                flag_count = max(flag_count, int(existing["flag_count"]))
                correct = max(correct, int(existing["correct_flag_count"]))
                is_completed = is_completed or bool(existing["is_completed"])
            conn.execute(
                """
                INSERT INTO platform_progress (
                    platform, challenge_id, flag_count, correct_flag_count,
                    is_completed, container_status, addresses_json, updated_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(platform, challenge_id) DO UPDATE SET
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
                    progress.challenge_id,
                    flag_count,
                    correct,
                    1 if is_completed else 0,
                    progress.container_status,
                    _dumps(progress.container_addr),
                    to_iso(now),
                    _dumps(progress.raw),
                ),
            )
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
                    "flag_count": run_flag_count,
                    "correct_flag_count": run_correct,
                    "is_completed": run_completed,
                },
                now,
            )
        stored = self.get_progress(progress.platform, progress.challenge_id)
        assert stored is not None
        return stored

    def reconcile_progress(self, run_id: str, progress: ChallengeProgress) -> ChallengeProgress:
        return self.update_progress(run_id, progress)

    def budget_state(self, run_id: str) -> BudgetState:
        run = self.get_run(run_id)
        now = self.clock.now()
        started = run.started_at or run.created_at
        elapsed = max(0.0, (now - started).total_seconds()) - float(run.paused_seconds)
        if run.paused_at is not None:
            elapsed -= max(0.0, (now - run.paused_at).total_seconds())
        wall_remaining = max(0.0, float(run.budget.max_wall_seconds) - elapsed)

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
        if wall_remaining <= 0:
            reason = "wall_clock"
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
        baseline = (
            int(progress.correct_flag_count)
            if progress is not None
            else int(run.official_correct_flag_count)
        )
        baseline = max(baseline, int(run.baseline_correct_flag_count))
        with self.db.tx() as conn:
            self._require_run(conn, run.run_id)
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
    # snapshot
    # ------------------------------------------------------------------
    def snapshot(self, run_id: str, limits: SnapshotLimits | None = None,
                 capabilities: list[dict[str, Any]] | None = None,
                 memory: list[dict[str, Any]] | None = None) -> Snapshot:
        limits = limits or SnapshotLimits()
        run = self.get_run(run_id)
        budget = self.budget_state(run_id)
        all_claims = self.list_claims(run_id, limit=400)
        groups: dict[str, list[dict[str, Any]]] = {
            "verified": [],
            "observed_strong": [],
            "observed_weak": [],
            "hypotheses": [],
            "refuted": [],
        }
        for claim in all_claims:
            item = {
                "claim_id": claim.claim_id,
                "text": truncate_for_prompt(
                    redact_text(claim.text, redact_cookies=False), 1200
                ),
                "claim_type": claim.claim_type,
                "source": claim.observation_source.value,
                "strength": claim.strength.value,
                "status": claim.status.value,
                "evidence_refs": claim.evidence_refs,
                "action_id": claim.action_id,
                "created_at": to_iso(claim.created_at),
            }
            if claim.status == ClaimStatus.VERIFIED:
                groups["verified"].append(item)
            elif claim.status == ClaimStatus.OBSERVED and claim.strength == ClaimStrength.STRONG:
                groups["observed_strong"].append(item)
            elif claim.status == ClaimStatus.OBSERVED:
                groups["observed_weak"].append(item)
            elif claim.status == ClaimStatus.HYPOTHESIS:
                groups["hypotheses"].append(item)
            elif claim.status == ClaimStatus.REFUTED:
                groups["refuted"].append(item)
        groups["verified"] = groups["verified"][-limits.max_verified_claims:]
        groups["observed_strong"] = groups["observed_strong"][-limits.max_observed_claims:]
        groups["observed_weak"] = groups["observed_weak"][-limits.max_observed_claims:]
        groups["hypotheses"] = groups["hypotheses"][-limits.max_observed_claims:]
        groups["refuted"] = groups["refuted"][-limits.max_observed_claims:]

        carry_access = self._carryover_access(run)
        carried_claims = self._carryover_claims(run, limits)
        for item in carried_claims:
            groups["verified"].append(item)

        artifacts = self._artifact_index(run, limits, carry_access)
        candidates = []
        for candidate in self.list_candidates(run_id, limit=limits.max_artifacts):
            candidates.append(
                {
                    "candidate_id": candidate.candidate_id,
                    "value": redact_text(candidate.normalized_value),
                    "value_sha256": candidate.value_sha256[:12],
                    "source_class": candidate.source_class.value,
                    "strong": candidate.strong,
                    "status": candidate.status.value,
                    "suppressed_reason": candidate.suppressed_reason,
                }
            )

        recent_events = []
        for event in self.list_events(run_id, limit=limits.max_events):
            payload = redact_obj(event.payload, redact_cookies=False)
            recent_events.append(
                {
                    "seq": event.seq,
                    "type": event.type,
                    "payload": truncate_for_prompt(_dumps(payload), 1200),
                    "created_at": to_iso(event.created_at),
                }
            )
        inspection_results = []
        for event in reversed(self.list_events(run_id, limit=200)):
            if event.type != "inspection_result":
                continue
            payload = redact_obj(event.payload, redact_cookies=False)
            inspection_results.append(
                {
                    "artifact_id": payload.get("artifact_id"),
                    "offset_bytes": payload.get("offset_bytes"),
                    "content": truncate_for_prompt(
                        str(payload.get("content", "")), limits.max_preview_bytes
                    ),
                }
            )
            if len(inspection_results) >= 5:
                break
        inspection_results.reverse()

        warnings = list(run.metadata.get("warnings", []))
        stagnation = run.metadata.get("stagnation", {})
        if int(stagnation.get("no_progress", 0)):
            warnings.append(
                f"consecutive tasks without new evidence: {stagnation.get('no_progress')}"
            )
        if int(stagnation.get("hypothesis_count", 0)):
            warnings.append(
                f"same hypothesis repeated: {stagnation.get('hypothesis_count')}"
            )
        if int(stagnation.get("inspect_no_new", 0)):
            warnings.append(
                f"consecutive inspections without new refs: {stagnation.get('inspect_no_new')}"
            )
        if int(stagnation.get("rejections", 0)):
            warnings.append(
                f"consecutive decision rejections: {stagnation.get('rejections')}"
            )
        snapshot = Snapshot(
            run={
                "run_id": run.run_id,
                "challenge_id": run.challenge_id,
                "instance_id": run.instance_id,
                "status": run.status.value,
                "target": redact_text(run.target or ""),
                "carryover_run_id": run.carryover_run_id,
            },
            goal=redact_text(run.goal),
            official={
                "flag_count": run.official_flag_count,
                "correct_flag_count": run.official_correct_flag_count,
                "baseline_correct_flag_count": run.baseline_correct_flag_count,
                "is_completed": run.official_is_completed,
                "new_flags_this_run": max(
                    0, run.official_correct_flag_count - run.baseline_correct_flag_count
                ),
            },
            budget=budget.model_dump(mode="json"),
            facts={
                "verified": groups["verified"],
                "observed_strong": groups["observed_strong"],
                "observed_weak": groups["observed_weak"],
                "hypotheses": groups["hypotheses"],
                "refuted": groups["refuted"],
            },
            artifacts=artifacts,
            recent_events=recent_events,
            capabilities=capabilities or [],
            memory=memory or [],
            candidates=candidates,
            inspection_results=inspection_results,
            warnings=warnings,
        )
        return self._trim_snapshot(snapshot, limits.max_chars)

    def _trim_snapshot(self, snapshot: Snapshot, max_chars: int) -> Snapshot:
        def size(value: Snapshot) -> int:
            return len(value.model_dump_json())

        while size(snapshot) > max_chars:
            if snapshot.recent_events:
                snapshot.recent_events.pop(0)
            elif snapshot.facts["observed_weak"]:
                snapshot.facts["observed_weak"].pop(0)
            elif snapshot.artifacts:
                snapshot.artifacts.pop(0)
            elif snapshot.candidates:
                snapshot.candidates.pop(0)
            elif snapshot.inspection_results:
                snapshot.inspection_results.pop(0)
            else:
                break
        return snapshot

    def _carryover_access(self, run: Run) -> set[str]:
        return set(run.carryover_refs)

    def _carryover_claims(self, run: Run, limits: SnapshotLimits) -> list[dict[str, Any]]:
        if not run.carryover_run_id:
            return []
        ids = [ref for ref in run.carryover_refs if ref.startswith("clm-")]
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        with self.db.tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM claims WHERE claim_id IN ({placeholders}) AND status = ? LIMIT ?",
                (*ids, ClaimStatus.VERIFIED.value, limits.max_verified_claims),
            ).fetchall()
        result = []
        for row in rows:
            claim = self._claim_from_row(row)
            result.append(
                {
                    "claim_id": claim.claim_id,
                    "text": truncate_for_prompt(
                    redact_text(claim.text, redact_cookies=False), 1200
                ),
                    "claim_type": claim.claim_type,
                    "source": claim.observation_source.value,
                    "strength": claim.strength.value,
                    "status": claim.status.value,
                    "evidence_refs": claim.evidence_refs,
                    "action_id": claim.action_id,
                    "created_at": to_iso(claim.created_at),
                    "source_run_id": claim.run_id,
                    "carried_over": True,
                }
            )
        return result

    def _artifact_index(self, run: Run, limits: SnapshotLimits, carry_access: set[str]) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE run_id = ? ORDER BY collected_at DESC LIMIT ?",
                (run.run_id, limits.max_artifacts),
            ).fetchall()
            if run.carryover_run_id and carry_access:
                carried_ids = [ref for ref in carry_access if ref.startswith("art-")]
                if carried_ids:
                    placeholders = ",".join("?" for _ in carried_ids)
                    rows = list(rows) + conn.execute(
                        f"SELECT * FROM artifacts WHERE artifact_id IN ({placeholders}) LIMIT ?",
                        (*carried_ids, limits.max_artifacts),
                    ).fetchall()
        result = []
        seen = set()
        for row in rows:
            if row["artifact_id"] in seen:
                continue
            seen.add(row["artifact_id"])
            try:
                preview = self.artifacts.preview(
                    row["artifact_id"],
                    run_id=run.run_id,
                    max_bytes=limits.max_preview_bytes,
                    allowed_external_ids=carry_access,
                )
            except Exception:
                preview = "<preview unavailable>"
            result.append(
                {
                    "artifact_id": row["artifact_id"],
                    "source_tool": row["source_tool"],
                    "source_class": row["observation_source"],
                    "media_type": row["media_type"],
                    "size_bytes": int(row["size_bytes"]),
                    "sha256_prefix": row["sha256"][:12],
                    "raw_complete": bool(row["raw_complete"]),
                    "truncated": bool(row["truncated"]),
                    "parent_artifact_id": row["parent_artifact_id"],
                    "collected_at": row["collected_at"],
                    "preview": preview,
                }
            )
        return result

    # ------------------------------------------------------------------
    # recovery and queries
    # ------------------------------------------------------------------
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
