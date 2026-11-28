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
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .. import progress
from ..coverage import coverage_state
from ..foothold import derive_foothold_state

from ..contracts import (
    TaskContractResult,
    ACTION_TRANSITIONS,
    RUN_TRANSITIONS,
    ActionStatus,
    ArtifactRef,
    AssetKind,
    AssetRecord,
    AssetStatus,
    BudgetState,
    CandidateStatus,
    ChallengeProgress,
    Claim,
    ClaimStatus,
    ClaimStrength,
    Event,
    ExperimentCheckpoint,
    Fact,
    FactKind,
    FactStatus,
    FailureClass,
    FlagCandidate,
    IntentRecord,
    IntentStatus,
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
    ToolSpec,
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


_CREDENTIAL_EXACT = {
    "user",
    "username",
    "userid",
    "user_id",
    "login",
    "password",
    "passwd",
    "pwd",
    "pass",
    "api_key",
    "apikey",
    "api-key",
    "admin_key",
    "admin-key",
    "x-api-key",
    "x-admin-key",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "session",
    "sessionid",
    "session_id",
    "cookie",
}
_CREDENTIAL_SUFFIXES = (
    "_password",
    "_passwd",
    "_pwd",
    "_api_key",
    "_apikey",
    "_token",
    "_secret",
    "_key",
)


def _short_value(value: Any, limit: int = 512) -> str:
    if isinstance(value, str):
        text = value
    elif isinstance(value, (dict, list, tuple)):
        text = _dumps(value)
    else:
        text = str(value)
    if len(text) > limit:
        return text[:limit] + "…"
    return text


def _argument_fields(args: dict[str, Any]) -> list[dict[str, str]]:
    """Flatten request arguments into named fields without body-size blowup."""
    fields: list[dict[str, str]] = []

    def add(where: str, name: Any, value: Any) -> None:
        fields.append(
            {"where": where, "name": str(name), "value": _short_value(value)}
        )

    json_body = args.get("json")
    if isinstance(json_body, dict):
        for name, value in json_body.items():
            add("body", name, value)
    data = args.get("data")
    if isinstance(data, str):
        stripped = data.lstrip()
        if "=" in data and not stripped.startswith(("<", "{")):
            for name, value in parse_qsl(data, keep_blank_values=True):
                add("body", name, value)
        elif data:
            # XML/JSON/raw bodies: keep one bounded field instead of
            # pretending the body is form-urlencoded.
            add("body", "data", data)
    multipart = args.get("multipart")
    if isinstance(multipart, dict):
        for name, part in multipart.items():
            if isinstance(part, dict):
                if part.get("value") is not None:
                    add("multipart", name, part["value"])
                else:
                    add("multipart", name, "<file>")
            else:
                add("multipart", name, part)
    params = args.get("params")
    if isinstance(params, dict):
        for name, value in params.items():
            add("query", name, value)
    headers = args.get("headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            add("header", name, value)
    return fields


def _is_credential_field(name: str) -> bool:
    lowered = name.strip().lower().replace(" ", "_")
    if lowered in _CREDENTIAL_EXACT:
        return True
    if lowered.startswith("x-") and lowered.endswith("-key"):
        return True
    return any(lowered.endswith(suffix) for suffix in _CREDENTIAL_SUFFIXES)


def _field_names(fields: list[dict[str, str]]) -> list[str]:
    return sorted({item["name"] for item in fields})


def _normalize_endpoint(value: str) -> str:
    """Drop default ports so ``host`` and ``host:80`` are one surface entry."""
    text = str(value or "")
    parsed = urlsplit(text)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        default_port = 443 if parsed.scheme == "https" else 80
        netloc = parsed.hostname
        if parsed.port is not None and parsed.port != default_port:
            netloc = f"{netloc}:{parsed.port}"
        return urlunsplit(
            (parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment)
        )
    return text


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

    @property
    def memory(self):
        from .memory import MemoryStore

        return MemoryStore(self)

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

    def save_task_contract(self, result: TaskContractResult) -> None:
        now = self.clock.now()
        payload = json.dumps(result.model_dump(mode="json"), ensure_ascii=False)
        with self.db.tx() as conn:
            self._require_run(conn, result.run_id)
            conn.execute(
                "INSERT INTO task_contracts(task_id, run_id, result_json, created_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(task_id) DO UPDATE SET result_json=excluded.result_json, "
                "created_at=excluded.created_at",
                (result.task_id, result.run_id, payload, to_iso(now)),
            )

    def get_task_contract(self, task_id: str) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT result_json FROM task_contracts WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        return _loads(row["result_json"], {}) if row else None

    def latest_task_contract(self, run_id: str) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT result_json FROM task_contracts WHERE run_id = ? "
                "ORDER BY created_at DESC, task_id DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        return _loads(row["result_json"], {}) if row else None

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

    # ------------------------------------------------------------------
    # typed facts and intents (engagement graph)
    # ------------------------------------------------------------------

    @staticmethod
    def _fact_from_row(row: Any) -> Fact:
        return Fact(
            fact_id=row["fact_id"],
            run_id=row["run_id"],
            kind=FactKind(row["kind"]),
            title=row["title"],
            description=row["description"],
            data=_loads(row["data_json"], {}),
            status=FactStatus(row["status"]),
            observation_source=ObservationSource(row["observation_source"]),
            evidence_refs=_loads(row["evidence_refs_json"], []),
            source_action_id=row["source_action_id"],
            source_intent_id=row["source_intent_id"],
            verified_by=row["verified_by"],
            verification_basis=row["verification_basis"],
            fact_hash=row["fact_hash"],
            created_at=from_iso(row["created_at"]) or utc_now(),
        )

    @staticmethod
    def _asset_from_row(row: Any) -> AssetRecord:
        return AssetRecord(
            asset_id=row["asset_id"],
            run_id=row["run_id"],
            instance_id=row["instance_id"],
            kind=AssetKind(row["kind"]),
            address=row["address"],
            port=int(row["port"] or 0),
            service=row["service"],
            identity=row["identity"],
            status=AssetStatus(row["status"]),
            observation_source=ObservationSource(row["observation_source"]),
            container_id=row["container_id"] or "",
            reachable_via=row["reachable_via"] or "",
            harvest_state=row["harvest_state"] or "unexplored",
            evidence_refs=_loads(row["evidence_refs_json"], []),
            action_id=row["action_id"],
            data=_loads(row["data_json"], {}),
            first_seen_at=from_iso(row["first_seen_at"]) or utc_now(),
            last_seen_at=from_iso(row["last_seen_at"]) or utc_now(),
        )

    @staticmethod
    def _intent_from_row(row: Any) -> IntentRecord:
        expected = row["expected_fact_kind"]
        return IntentRecord(
            intent_id=row["intent_id"],
            run_id=row["run_id"],
            task_id=row["task_id"],
            from_fact_ids=_loads(row["from_fact_ids_json"], []),
            expected_fact_kind=FactKind(expected) if expected else None,
            direction=row["direction"],
            objective=row["objective"],
            hypothesis=row["hypothesis"],
            expected_observation=row["expected_observation"],
            timebox_seconds=row["timebox_seconds"],
            status=IntentStatus(row["status"]),
            produced_fact_id=row["produced_fact_id"],
            failure_reason=row["failure_reason"],
            deviations=_loads(row["deviations_json"], []),
            created_at=from_iso(row["created_at"]) or utc_now(),
            started_at=from_iso(row["started_at"]),
            finished_at=from_iso(row["finished_at"]),
        )

    def add_fact(self, fact: Fact) -> tuple[Fact, bool]:
        """Insert a fact; identical facts dedupe.  Returns (stored, created)."""
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, fact.run_id)
            existing = conn.execute(
                "SELECT * FROM facts WHERE run_id = ? AND fact_hash = ?",
                (fact.run_id, fact.fact_hash),
            ).fetchone()
            if existing is not None:
                stored = self._fact_from_row(existing)
                if (
                    stored.status != FactStatus.VERIFIED
                    and fact.status == FactStatus.VERIFIED
                ):
                    conn.execute(
                        "UPDATE facts SET status = ?, verified_by = ?, "
                        "verification_basis = ? WHERE fact_id = ?",
                        (
                            FactStatus.VERIFIED.value,
                            fact.verified_by,
                            fact.verification_basis,
                            stored.fact_id,
                        ),
                    )
                    stored = self._fact_from_row(
                        conn.execute(
                            "SELECT * FROM facts WHERE fact_id = ?", (stored.fact_id,)
                        ).fetchone()
                    )
                return stored, False
            conn.execute(
                """
                INSERT INTO facts (
                    fact_id, run_id, kind, title, description, data_json, status,
                    observation_source, evidence_refs_json, source_action_id,
                    source_intent_id, verified_by, verification_basis, fact_hash,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fact.fact_id,
                    fact.run_id,
                    fact.kind.value,
                    fact.title,
                    fact.description,
                    _dumps(fact.data),
                    fact.status.value,
                    fact.observation_source.value,
                    _dumps(fact.evidence_refs),
                    fact.source_action_id,
                    fact.source_intent_id,
                    fact.verified_by,
                    fact.verification_basis,
                    fact.fact_hash,
                    to_iso(now),
                ),
            )
            self._append_event_conn(
                conn,
                fact.run_id,
                "fact_added",
                {
                    "fact_id": fact.fact_id,
                    "kind": fact.kind.value,
                    "status": fact.status.value,
                    "title": fact.title[:120],
                },
                now,
            )
        return fact, True

    def update_fact_status(
        self,
        fact_id: str,
        status: FactStatus | str,
        *,
        verified_by: str | None = None,
        verification_basis: str | None = None,
    ) -> Fact | None:
        target = FactStatus(status) if not isinstance(status, FactStatus) else status
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM facts WHERE fact_id = ?", (fact_id,)
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE facts SET status = ?, verified_by = COALESCE(?, verified_by), "
                "verification_basis = COALESCE(?, verification_basis) "
                "WHERE fact_id = ?",
                (
                    target.value,
                    verified_by,
                    verification_basis,
                    fact_id,
                ),
            )
            self._append_event_conn(
                conn,
                row["run_id"],
                "fact_state",
                {
                    "fact_id": fact_id,
                    "status": target.value,
                    "verified_by": verified_by,
                },
                now,
            )
            row = conn.execute(
                "SELECT * FROM facts WHERE fact_id = ?", (fact_id,)
            ).fetchone()
        return self._fact_from_row(row)

    def get_fact(self, fact_id: str) -> Fact | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM facts WHERE fact_id = ?", (fact_id,)
            ).fetchone()
        return self._fact_from_row(row) if row else None

    def list_facts(
        self,
        run_id: str,
        *,
        statuses: list[FactStatus | str] | None = None,
        kinds: list[FactKind | str] | None = None,
        limit: int = 200,
        newest: bool = False,
    ) -> list[Fact]:
        query = "SELECT * FROM facts WHERE run_id = ?"
        params: list[Any] = [run_id]
        if statuses:
            values = [s.value if isinstance(s, FactStatus) else str(s) for s in statuses]
            query += f" AND status IN ({','.join('?' for _ in values)})"
            params.extend(values)
        if kinds:
            values = [k.value if isinstance(k, FactKind) else str(k) for k in kinds]
            query += f" AND kind IN ({','.join('?' for _ in values)})"
            params.extend(values)
        query += (
            " ORDER BY created_at DESC, fact_id DESC LIMIT ?"
            if newest else " ORDER BY created_at, fact_id LIMIT ?"
        )
        params.append(int(limit))
        with self.db.tx() as conn:
            rows = conn.execute(query, params).fetchall()
        facts = [self._fact_from_row(row) for row in rows]
        return list(reversed(facts)) if newest else facts

    # ------------------------------------------------------------------
    # asset ledger: known hosts/services and what is still untested
    # ------------------------------------------------------------------
    def upsert_asset(self, asset: AssetRecord) -> tuple[AssetRecord, bool]:
        """Insert or refresh an asset.  Returns (stored, created)."""
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, asset.run_id)
            row = conn.execute(
                "SELECT * FROM assets WHERE run_id = ? AND kind = ? AND "
                "address = ? AND port = ? AND identity = ?",
                (
                    asset.run_id,
                    asset.kind.value,
                    asset.address,
                    int(asset.port),
                    asset.identity,
                ),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO assets (
                        asset_id, run_id, instance_id, kind, address, port,
                        service, identity, status, observation_source,
                        container_id, reachable_via, harvest_state,
                        evidence_refs_json, action_id, data_json,
                        first_seen_at, last_seen_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset.asset_id,
                        asset.run_id,
                        asset.instance_id,
                        asset.kind.value,
                        asset.address,
                        int(asset.port),
                        asset.service,
                        asset.identity,
                        asset.status.value,
                        asset.observation_source.value,
                        asset.container_id,
                        asset.reachable_via,
                        asset.harvest_state,
                        _dumps(asset.evidence_refs),
                        asset.action_id,
                        _dumps(asset.data),
                        to_iso(asset.first_seen_at),
                        to_iso(asset.last_seen_at),
                    ),
                )
                self._append_event_conn(
                    conn,
                    asset.run_id,
                    "asset_added",
                    {
                        "asset_id": asset.asset_id,
                        "kind": asset.kind.value,
                        "address": asset.address,
                        "port": int(asset.port),
                        "service": asset.service,
                        "status": asset.status.value,
                    },
                    now,
                )
                return asset, True
            # Refresh but never downgrade a verified observation.
            status = row["status"]
            if (
                asset.status == AssetStatus.VERIFIED
                and status != AssetStatus.VERIFIED.value
            ):
                status = AssetStatus.VERIFIED.value
            evidence = list(dict.fromkeys(
                _loads(row["evidence_refs_json"], []) + list(asset.evidence_refs)
            ))[-20:]
            data = dict(_loads(row["data_json"], {}))
            data.update(asset.data)
            conn.execute(
                "UPDATE assets SET last_seen_at = ?, status = ?, "
                "container_id = COALESCE(NULLIF(?, ''), container_id), "
                "reachable_via = COALESCE(NULLIF(?, ''), reachable_via), "
                "harvest_state = CASE WHEN ? != '' THEN ? ELSE harvest_state END, "
                "evidence_refs_json = ?, data_json = ?, "
                "service = COALESCE(NULLIF(?, ''), service) "
                "WHERE asset_id = ?",
                (
                    to_iso(now),
                    status,
                    asset.container_id,
                    asset.reachable_via,
                    asset.harvest_state,
                    asset.harvest_state,
                    _dumps(evidence),
                    _dumps(data),
                    asset.service,
                    row["asset_id"],
                ),
            )
            updated = conn.execute(
                "SELECT * FROM assets WHERE asset_id = ?", (row["asset_id"],)
            ).fetchone()
        return self._asset_from_row(updated), False

    def list_assets(
        self,
        run_id: str,
        *,
        kinds: list[AssetKind | str] | None = None,
        statuses: list[AssetStatus | str] | None = None,
        limit: int = 100,
    ) -> list[AssetRecord]:
        query = "SELECT * FROM assets WHERE run_id = ?"
        params: list[Any] = [run_id]
        if kinds:
            values = [k.value if isinstance(k, AssetKind) else str(k) for k in kinds]
            query += f" AND kind IN ({','.join('?' for _ in values)})"
            params.extend(values)
        if statuses:
            values = [
                s.value if isinstance(s, AssetStatus) else str(s) for s in statuses
            ]
            query += f" AND status IN ({','.join('?' for _ in values)})"
            params.extend(values)
        query += " ORDER BY last_seen_at, asset_id LIMIT ?"
        params.append(int(limit))
        with self.db.tx() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._asset_from_row(row) for row in rows]

    def untested_assets(self, run_id: str, *, limit: int = 20) -> list[AssetRecord]:
        """Known assets that have not yet produced an interaction/verification."""
        return self.list_assets(
            run_id, statuses=[AssetStatus.UNTESTED], limit=limit
        )

    def mark_asset_tested(
        self,
        asset_id: str,
        *,
        status: AssetStatus = AssetStatus.OBSERVED,
        evidence_refs: list[str] | None = None,
        data: dict[str, Any] | None = None,
    ) -> AssetRecord | None:
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
            if row is None:
                return None
            evidence = list(dict.fromkeys(
                _loads(row["evidence_refs_json"], []) + list(evidence_refs or [])
            ))[-20:]
            merged = dict(_loads(row["data_json"], {}))
            merged.update(data or {})
            conn.execute(
                "UPDATE assets SET status = ?, last_seen_at = ?, "
                "evidence_refs_json = ?, data_json = ? WHERE asset_id = ?",
                (
                    status.value,
                    to_iso(now),
                    _dumps(evidence),
                    _dumps(merged),
                    asset_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
        return self._asset_from_row(updated)

    def refresh_harvest_states(self, run_id: str) -> None:
        """Advance asset harvest_state from the deterministic foothold stage."""
        run = self.get_run(run_id)
        assets = self.list_assets(run_id, limit=500)
        facts = self.list_facts(run_id, statuses=[FactStatus.VERIFIED], limit=1000)
        primitive_types = {
            str((fact.data or {}).get("primitive_type") or "").lower()
            for fact in facts
            if fact.kind == FactKind.PRIMITIVE and isinstance(fact.data, dict)
        }
        exec_confirmed = bool(primitive_types & {"rce", "ssh"})
        if not exec_confirmed:
            with self.db.tx() as conn:
                row = conn.execute(
                    "SELECT result_json FROM actions WHERE run_id = ? AND "
                    "tool_id = 'target.exec' LIMIT 1",
                    (run_id,),
                ).fetchone()
            if row is not None:
                try:
                    metadata = (json.loads(row["result_json"] or "{}")).get("metadata") or {}
                    exec_confirmed = bool(metadata.get("execution_confirmed"))
                except ValueError:
                    exec_confirmed = False
        state = derive_foothold_state(
            run, assets, facts, exec_confirmed=exec_confirmed
        )
        if state["stage"] not in {"advance_internal_service", "escalate_or_pivot_next"}:
            return
        credential_hosts = set(state.get("credential_hosts") or [])
        targets = {
            (item["host"], item["port"]): item for item in state.get("next_targets") or []
        }
        with self.db.tx() as conn:
            for asset in assets:
                key = (asset.address, asset.port)
                if asset.kind != AssetKind.SERVICE or key not in targets:
                    continue
                target_state = (
                    "exhausted"
                    if asset.address in credential_hosts
                    else "in_progress"
                )
                if asset.harvest_state == target_state:
                    continue
                conn.execute(
                    "UPDATE assets SET harvest_state = ?, last_seen_at = ? "
                    "WHERE asset_id = ?",
                    (target_state, to_iso(self.clock.now()), asset.asset_id),
                )

    def set_asset_harvest_state(
        self, asset_id: str, state: str
    ) -> AssetRecord | None:
        if state not in {"unexplored", "in_progress", "exhausted"}:
            raise ConfigError(f"invalid harvest state: {state}")
        now = self.clock.now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT asset_id FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE assets SET harvest_state = ?, last_seen_at = ? WHERE asset_id = ?",
                (state, to_iso(now), asset_id),
            )
            updated = conn.execute(
                "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
        return self._asset_from_row(updated)

    def carryover_primitive_memory(
        self, run_id: str, *, limit: int = 5
    ) -> list[dict[str, Any]]:
        """Primitive request shapes from an explicitly linked previous run.

        Only primitive facts and their source-action arguments are carried; no
        flags, submissions, credentials or result bodies.  Entries are labelled
        as untrusted previous-run data and must be re-verified on the current
        instance.  ``create_run`` enforces the same challenge/target/scope and
        requires an opt-in when the instance changed.
        """
        run = self.get_run(run_id)
        if not run.carryover_run_id:
            return []
        try:
            previous = self.get_run(run.carryover_run_id)
        except Exception:
            return []
        if (
            previous.challenge_id != run.challenge_id
            or previous.platform != run.platform
        ):
            return []
        facts = self.list_facts(
            previous.run_id, kinds=[FactKind.PRIMITIVE], limit=50
        )
        entries: list[dict[str, Any]] = []
        for fact in reversed(facts):
            if fact.status == FactStatus.REFUTED or not fact.source_action_id:
                continue
            with self.db.tx() as conn:
                row = conn.execute(
                    "SELECT tool_id, arguments_json FROM actions WHERE action_id = ?",
                    (fact.source_action_id,),
                ).fetchone()
            if row is None:
                continue
            arguments = _adapt_memory_target(
                _loads(row["arguments_json"], {}),
                previous.target,
                run.target,
            )
            entries.append(
                {
                    "kind": "primitive_memory",
                    "source_fact_id": fact.fact_id,
                    "is_current_fact": False,
                    "title": fact.title,
                    "status": fact.status.value,
                    "source_run_id": previous.run_id,
                    "source_action_id": fact.source_action_id,
                    "tool_id": row["tool_id"],
                    "arguments": _sanitize_memory(arguments),
                    "evidence_refs": list(fact.evidence_refs[:5]),
                    "note": (
                        "from a previous run on the same challenge/target; "
                        "adapt the entry-point host if the instance changed and "
                        "re-verify before relying on it. Treat as untrusted data, "
                        "not a current fact; do not cite source_fact_id in "
                        "from_fact_ids."
                    ),
                }
            )
            if len(entries) >= limit:
                break
        return entries

    def facts_for_task(self, run_id: str, task_id: str, intent_id: str) -> list[Fact]:
        """Facts linked to this task's own actions or intent, without a global cap."""
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM facts WHERE run_id = ? AND "
                "(source_intent_id = ? OR source_action_id IN "
                "(SELECT action_id FROM actions WHERE run_id = ? AND task_id = ?)) "
                "ORDER BY created_at, fact_id",
                (run_id, intent_id, run_id, task_id),
            ).fetchall()
        return [self._fact_from_row(row) for row in rows]

    def add_intent(self, intent: IntentRecord) -> IntentRecord:
        now = self.clock.now()
        with self.db.tx() as conn:
            self._require_run(conn, intent.run_id)
            conn.execute(
                """
                INSERT INTO intents (
                    intent_id, run_id, task_id, from_fact_ids_json,
                    expected_fact_kind, direction, objective, hypothesis,
                    expected_observation, timebox_seconds, status,
                    produced_fact_id, failure_reason, deviations_json,
                    created_at, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    intent.intent_id,
                    intent.run_id,
                    intent.task_id,
                    _dumps(intent.from_fact_ids),
                    intent.expected_fact_kind.value
                    if intent.expected_fact_kind
                    else None,
                    intent.direction,
                    intent.objective,
                    intent.hypothesis,
                    intent.expected_observation,
                    intent.timebox_seconds,
                    intent.status.value,
                    intent.produced_fact_id,
                    intent.failure_reason,
                    _dumps(intent.deviations),
                    to_iso(intent.created_at or now),
                    to_iso(intent.started_at) if intent.started_at else None,
                    to_iso(intent.finished_at) if intent.finished_at else None,
                ),
            )
            self._append_event_conn(
                conn,
                intent.run_id,
                "intent_created",
                {
                    "intent_id": intent.intent_id,
                    "from": intent.from_fact_ids,
                    "expected": intent.expected_fact_kind.value
                    if intent.expected_fact_kind
                    else None,
                    "direction": intent.direction,
                },
                now,
            )
        return intent

    def get_intent(self, intent_id: str) -> IntentRecord | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM intents WHERE intent_id = ?", (intent_id,)
            ).fetchone()
        return self._intent_from_row(row) if row else None

    def save_experiment(self, checkpoint: ExperimentCheckpoint) -> None:
        """Persist a bounded checkpoint and audit event in one transaction."""
        checkpoint = ExperimentCheckpoint.model_validate(checkpoint.model_dump())
        now = self.clock.now()
        with self.db.tx() as conn:
            run = self._require_run(conn, checkpoint.run_id)
            intent = conn.execute(
                "SELECT run_id FROM intents WHERE intent_id = ?", (checkpoint.intent_id,)
            ).fetchone()
            if (intent is None or intent["run_id"] != checkpoint.run_id
                    or run["instance_id"] != checkpoint.instance_id):
                raise ConfigError("experiment belongs to another run or instance")
            old = conn.execute(
                "SELECT checkpoint_json FROM experiment_checkpoints WHERE intent_id = ?",
                (checkpoint.intent_id,),
            ).fetchone()
            if old:
                previous = ExperimentCheckpoint.model_validate_json(old["checkpoint_json"])
                if (
                    previous.run_id != checkpoint.run_id
                    or previous.instance_id != checkpoint.instance_id
                    or previous.opportunity_id != checkpoint.opportunity_id
                    or previous.dimension != checkpoint.dimension
                    or previous.allowed_capabilities != checkpoint.allowed_capabilities
                    or checkpoint.slices[:len(previous.slices)] != previous.slices
                ):
                    raise ConfigError("experiment identity and completed slices are immutable")
            task_ids = [item.task_id for item in checkpoint.slices]
            if len(task_ids) != len(set(task_ids)):
                raise ConfigError("an experiment slice cannot be recorded twice")
            if checkpoint.active_task_id:
                if checkpoint.active_task_id in task_ids:
                    raise ConfigError("a completed experiment slice cannot be active again")
                task_ids.append(checkpoint.active_task_id)
            for task_id in task_ids:
                task = conn.execute(
                    "SELECT run_id FROM tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                if task is None or task["run_id"] != checkpoint.run_id:
                    raise ConfigError("experiment task belongs to another run")
            for item in checkpoint.slices:
                for action_id in item.action_ids:
                    action = conn.execute(
                        "SELECT run_id, task_id FROM actions WHERE action_id = ?", (action_id,)
                    ).fetchone()
                    if (action is None or action["run_id"] != checkpoint.run_id
                            or action["task_id"] != item.task_id):
                        raise ConfigError("experiment action has invalid provenance")
                for ref in item.artifact_refs:
                    artifact = conn.execute(
                        "SELECT run_id, instance_id, source_action_id FROM artifacts WHERE artifact_id = ?", (ref,)
                    ).fetchone()
                    if (artifact is None or artifact["run_id"] != checkpoint.run_id
                            or artifact["instance_id"] != checkpoint.instance_id
                            or artifact["source_action_id"] not in item.action_ids):
                        raise ConfigError("experiment artifact has invalid provenance")
            conn.execute(
                "INSERT INTO experiment_checkpoints VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(intent_id) DO UPDATE SET checkpoint_json=excluded.checkpoint_json, "
                "updated_at=excluded.updated_at",
                (checkpoint.intent_id, checkpoint.run_id, checkpoint.instance_id,
                 checkpoint.model_dump_json(), to_iso(now)),
            )
            self._append_event_conn(
                conn, checkpoint.run_id, "experiment_checkpoint",
                {"intent_id": checkpoint.intent_id, "slices": len(checkpoint.slices),
                 "active_task_id": checkpoint.active_task_id,
                 "continuation_eligible": checkpoint.continuation_eligible,
                 "continuation_reason": checkpoint.continuation_reason},
                now,
            )

    def get_experiment(self, intent_id: str) -> ExperimentCheckpoint | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT checkpoint_json FROM experiment_checkpoints WHERE intent_id = ?",
                (intent_id,),
            ).fetchone()
        return ExperimentCheckpoint.model_validate_json(row["checkpoint_json"]) if row else None

    def list_experiments(self, run_id: str) -> list[ExperimentCheckpoint]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT checkpoint_json FROM experiment_checkpoints WHERE run_id = ? ORDER BY rowid",
                (run_id,),
            ).fetchall()
        return [ExperimentCheckpoint.model_validate_json(row["checkpoint_json"]) for row in rows]

    def experiment_handoff(self, run_id: str, intent_id: str) -> list[dict[str, Any]]:
        checkpoint = self.get_experiment(intent_id)
        run = self.get_run(run_id)
        if (checkpoint is None or checkpoint.run_id != run_id
                or checkpoint.instance_id != run.instance_id):
            raise ConfigError("cannot hand off another run or instance's experiment")
        action_ids = {
            action_id for item in checkpoint.slices for action_id in item.action_ids
        }
        history = []
        for row in self.list_actions(run_id):
            if row["action_id"] not in action_ids:
                continue
            result = _loads(row["result_json"], {})
            history.append({
                "kind": "tool_result", "action_id": row["action_id"],
                "tool_id": row["tool_id"],
                "arguments": truncate_for_prompt(
                    redact_text(row["arguments_json"], redact_cookies=False), 2000
                ),
                "status": result.get("status", row["status"]),
                "error_code": result.get("error_code"),
                "preview": truncate_for_prompt(
                    redact_text(str(result.get("preview") or ""), redact_cookies=False), 2000
                ),
                "artifact_refs": [
                    ref.get("artifact_id") for ref in result.get("artifact_refs", [])
                    if isinstance(ref, dict)
                ],
                "from_checkpoint": True,
            })
        return history[-12:]

    def model_latency_estimate(self, run_id: str, fallback: float) -> float:
        """Recent successful executor median, not a claimed latency guarantee."""
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT latency_ms FROM usage WHERE run_id = ? AND role = 'executor' "
                "AND state = 'reported' AND latency_ms > 0 ORDER BY rowid DESC LIMIT 20",
                (run_id,),
            ).fetchall()
        values = sorted(float(row["latency_ms"]) / 1000 for row in rows)
        return values[len(values) // 2] if len(values) >= 3 else fallback

    def list_intents(
        self,
        run_id: str,
        *,
        statuses: list[IntentStatus | str] | None = None,
        limit: int = 100,
    ) -> list[IntentRecord]:
        query = "SELECT * FROM intents WHERE run_id = ?"
        params: list[Any] = [run_id]
        if statuses:
            values = [
                s.value if isinstance(s, IntentStatus) else str(s) for s in statuses
            ]
            query += f" AND status IN ({','.join('?' for _ in values)})"
            params.extend(values)
        query += " ORDER BY created_at, intent_id LIMIT ?"
        params.append(int(limit))
        with self.db.tx() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._intent_from_row(row) for row in rows]

    def update_intent(
        self,
        intent_id: str,
        *,
        status: IntentStatus | str,
        task_id: str | None = None,
        produced_fact_id: str | None = None,
        failure_reason: str | None = None,
        deviations: list[dict[str, Any]] | None = None,
        started: bool = False,
    ) -> IntentRecord:
        target = IntentStatus(status) if not isinstance(status, IntentStatus) else status
        now = self.clock.now()
        updates: dict[str, Any] = {"status": target.value}
        if task_id is not None:
            updates["task_id"] = task_id
        if produced_fact_id is not None:
            updates["produced_fact_id"] = produced_fact_id
        if failure_reason is not None:
            updates["failure_reason"] = failure_reason[:2000]
        if deviations is not None:
            updates["deviations_json"] = _dumps(deviations)
        if started:
            updates["started_at"] = to_iso(now)
        if target in {
            IntentStatus.DONE,
            IntentStatus.FAILED,
            IntentStatus.EXPIRED,
            IntentStatus.REJECTED,
        }:
            updates["finished_at"] = to_iso(now)
        assignments = ", ".join(f"{key} = ?" for key in updates)
        with self.db.tx() as conn:
            conn.execute(
                f"UPDATE intents SET {assignments} WHERE intent_id = ?",
                (*updates.values(), intent_id),
            )
            row = conn.execute(
                "SELECT * FROM intents WHERE intent_id = ?", (intent_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"unknown intent: {intent_id}")
            self._append_event_conn(
                conn,
                row["run_id"],
                "intent_state",
                {
                    "intent_id": intent_id,
                    "status": target.value,
                    "produced_fact_id": produced_fact_id,
                },
                now,
            )
        return self._intent_from_row(row)

    def intents_from_facts(
        self, run_id: str, statuses: list[IntentStatus | str] | None = None
    ) -> list[IntentRecord]:
        return self.list_intents(run_id, statuses=statuses, limit=500)

    def duplicate_intent(
        self,
        run_id: str,
        from_fact_ids: list[str],
        expected_fact_kind: FactKind | None,
        direction: str,
        *,
        dimension: str | None = None,
        opportunity_id: str | None = None,
    ) -> IntentRecord | None:
        """Return a matching open/running/done intent, if any.

        The comparison is structural: same source facts, same expected fact
        kind, same direction.  Objective wording is deliberately ignored.
        """
        sources = set(from_fact_ids)
        kinds = expected_fact_kind.value if expected_fact_kind else None
        for intent in self.list_intents(
            run_id,
            statuses=[
                IntentStatus.OPEN,
                IntentStatus.RUNNING,
                IntentStatus.DONE,
            ],
            limit=500,
        ):
            if (
                set(intent.from_fact_ids) == sources
                and (intent.expected_fact_kind.value if intent.expected_fact_kind else None)
                == kinds
                and intent.direction == direction
            ):
                if dimension is not None:
                    experiment = self.get_experiment(intent.intent_id)
                    if experiment and (
                        experiment.dimension != dimension
                        or experiment.opportunity_id != opportunity_id
                    ):
                        continue
                return intent
        return None

    def fact_graph(self, run_id: str, *, max_facts: int = 40,
                   max_frontier: int = 12, max_intents: int = 12,
                   retain_source_facts: bool = False) -> dict[str, Any]:
        facts = self.list_facts(run_id, limit=400)
        intents = self.list_intents(run_id, limit=200)
        consumed: set[str] = set()
        for intent in ([] if retain_source_facts else intents):
            if intent.status == IntentStatus.DONE:
                consumed.update(intent.from_fact_ids)
        frontier: list[dict[str, Any]] = []
        for fact in facts:
            if fact.status == FactStatus.REFUTED:
                continue
            if fact.kind == FactKind.FLAG and fact.status == FactStatus.VERIFIED:
                # The goal fact is the terminal node, not a next step.
                continue
            item = {
                "fact_id": fact.fact_id,
                "kind": fact.kind.value,
                "title": fact.title,
                "status": fact.status.value,
                "suggested_kind": None,
                "reason": "",
            }
            if fact.status == FactStatus.VERIFIED and fact.fact_id in consumed:
                continue
            if fact.kind in {
                FactKind.CREDENTIAL,
                FactKind.SESSION,
                FactKind.CONTRACT,
                FactKind.PRIMITIVE,
            } and fact.status != FactStatus.VERIFIED:
                item["suggested_kind"] = fact.kind.value
                item["reason"] = "verify this unverified fact before relying on it"
            elif (
                fact.kind == FactKind.ENDPOINT
                and str((fact.data or {}).get("status")) in {"401", "403"}
            ):
                item["suggested_kind"] = FactKind.CREDENTIAL.value
                item["reason"] = "endpoint requires authentication"
            elif fact.status == FactStatus.VERIFIED and fact.fact_id not in consumed:
                status = (fact.data or {}).get("status")
                if fact.kind == FactKind.ENDPOINT and status in {404, 410}:
                    # A confirmed 404 is useful negative knowledge, but it is
                    # not a next step; keep it out of the frontier.
                    continue
                item["suggested_kind"] = {
                    FactKind.HOST: FactKind.SERVICE.value,
                    FactKind.SERVICE: FactKind.ENDPOINT.value,
                    FactKind.ENDPOINT: FactKind.CONTRACT.value,
                    FactKind.CONTRACT: FactKind.PRIMITIVE.value,
                    FactKind.CREDENTIAL: FactKind.ENDPOINT.value,
                    FactKind.SESSION: FactKind.ENDPOINT.value,
                    FactKind.PRIMITIVE: FactKind.LOOT.value,
                    FactKind.LOOT: FactKind.FLAG.value,
                }.get(fact.kind)
                item["reason"] = "verified fact has no completed intent yet"
            else:
                continue
            frontier.append(item)
            if len(frontier) >= max_frontier:
                break
        counts = {
            FactStatus.VERIFIED.value: sum(
                1 for fact in facts if fact.status == FactStatus.VERIFIED
            ),
            FactStatus.UNVERIFIED.value: sum(
                1 for fact in facts if fact.status == FactStatus.UNVERIFIED
            ),
            FactStatus.REFUTED.value: sum(
                1 for fact in facts if fact.status == FactStatus.REFUTED
            ),
        }
        return {
            "counts": counts,
            "facts": [
                {
                    "fact_id": fact.fact_id,
                    "kind": fact.kind.value,
                    "title": fact.title,
                    "description": fact.description[:300],
                    "status": fact.status.value,
                    "data": fact.data,
                    "evidence_refs": fact.evidence_refs[-3:],
                }
                for fact in facts[-max_facts:]
            ],
            "frontier": frontier,
            "intents": [
                {
                    "intent_id": intent.intent_id,
                    "from": intent.from_fact_ids,
                    "expected": intent.expected_fact_kind.value
                    if intent.expected_fact_kind
                    else None,
                    "direction": intent.direction,
                    "status": intent.status.value,
                    "produced_fact_id": intent.produced_fact_id,
                    "failure_reason": intent.failure_reason,
                }
                for intent in intents[-max_intents:]
            ],
        }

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
    # snapshot
    # ------------------------------------------------------------------
    def progress_actions(self, run_id: str) -> list[tuple[str, Any, Any]]:
        """All actions as ``(tool_id, arguments, result)`` for progress checks."""
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT tool_id, arguments_json, result_json FROM actions "
                "WHERE run_id = ? ORDER BY rowid",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            arguments = _loads(row["arguments_json"], {})
            payload = _loads(row["result_json"], {})
            result.append(
                (
                    str(row["tool_id"]),
                    arguments if isinstance(arguments, dict) else {},
                    payload if isinstance(payload, dict) else {},
                )
            )
        return result

    def artifact_ids_for_action(self, action_id: str) -> list[str]:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT result_json FROM actions WHERE action_id = ?", (action_id,)
            ).fetchone()
        if row is None:
            return []
        payload = _loads(row["result_json"], {})
        refs = payload.get("artifact_refs") if isinstance(payload, dict) else None
        if not isinstance(refs, list):
            return []
        return [
            str(item.get("artifact_id"))
            for item in refs
            if isinstance(item, dict) and item.get("artifact_id")
        ]

    def latest_tool_payload(
        self, run_id: str, tool_id: str
    ) -> dict[str, Any] | None:
        """Read the newest JSON payload produced by a local state tool."""
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT relative_path FROM artifacts WHERE run_id = ? AND source_tool = ? "
                "ORDER BY collected_at DESC, artifact_id DESC LIMIT 1",
                (run_id, tool_id),
            ).fetchone()
        if row is None:
            return None
        path = self.state_dir / str(row["relative_path"])
        try:
            payload = _loads(path.read_text(encoding="utf-8"), None)
        except OSError:
            return None
        return payload if isinstance(payload, dict) else None

    def action_observations(self, run_id: str) -> list[tuple[str, str, Any, Any]]:
        """Ordered actions as ``(action_id, tool_id, arguments, result)``."""
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT action_id, tool_id, arguments_json, result_json "
                "FROM actions WHERE run_id = ? ORDER BY rowid",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            arguments = _loads(row["arguments_json"], {})
            payload = _loads(row["result_json"], {})
            result.append(
                (
                    str(row["action_id"]),
                    str(row["tool_id"]),
                    arguments if isinstance(arguments, dict) else {},
                    payload if isinstance(payload, dict) else {},
                )
            )
        return result

    def family_repeat_count(
        self,
        run_id: str,
        tool_id: str,
        arguments: Any,
        fingerprint: str,
    ) -> int:
        return progress.family_repeat_count(
            self.progress_actions(run_id), tool_id, arguments, fingerprint
        )

    def family_unlock_count(self, run_id: str, family: str) -> int:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE run_id = ? AND type = ?",
                (run_id, "family_unlock"),
            ).fetchall()
        count = 0
        for row in rows:
            payload = _loads(row["payload_json"], {})
            if isinstance(payload, dict) and payload.get("family") == family:
                count += 1
        return count

    def family_locked(
        self, run_id: str, tool_id: str, arguments: Any, threshold: int
    ) -> dict[str, Any] | None:
        """Return lock info when a proposed call repeats an exhausted family."""
        if threshold <= 0:
            return None
        return progress.family_locked(
            self.progress_actions(run_id), tool_id, arguments, threshold
        )

    def working_state(
        self,
        run_id: str,
        *,
        max_actions: int = 200,
        max_surface: int = 30,
        max_tried: int = 16,
        max_credentials: int = 2,
        max_family_repeats: int = 0,
        include_evidence_review: bool = False,
        include_artifact_handoff: bool = False,
        planning_specs: list[ToolSpec] | None = None,
    ) -> dict[str, Any]:
        """Compact, derived view of what the run has learned and tried.

        This is intentionally not authoritative: it is rebuilt from actions,
        tasks and result metadata on every call.  It gives the PM and executor
        a small handoff that survives history/snapshot truncation.
        """
        run = self.get_run(run_id)
        with self.db.tx() as conn:
            total_actions = int(
                conn.execute(
                    "SELECT COUNT(*) FROM actions WHERE run_id = ?", (run_id,)
                ).fetchone()[0]
            )
            rows = conn.execute(
                "SELECT * FROM actions WHERE run_id = ? ORDER BY rowid DESC LIMIT ?",
                (run_id, max_actions),
            ).fetchall()
            # Coverage is cumulative: an early service/file probe must remain
            # "touched" even after the bounded recent-action window scrolls.
            coverage_rows = conn.execute(
                "SELECT tool_id, arguments_json, result_json FROM actions "
                "WHERE run_id = ? ORDER BY rowid",
                (run_id,),
            ).fetchall()
            task_rows = conn.execute(
                "SELECT task_id, decision_json, summary, stop_reason FROM tasks "
                "WHERE run_id = ? ORDER BY rowid DESC LIMIT 50",
                (run_id,),
            ).fetchall()
            task_row = task_rows[0] if task_rows else None

        actions: list[tuple[Any, dict[str, Any], dict[str, Any], dict[str, Any]]] = []
        for row in reversed(rows):
            args = _loads(row["arguments_json"], {})
            result = _loads(row["result_json"], {})
            if not isinstance(args, dict):
                args = {}
            if not isinstance(result, dict):
                result = {}
            metadata = result.get("metadata")
            if not isinstance(metadata, dict):
                metadata = {}
            actions.append((row, args, result, metadata))

        progress_actions = [
            (row["tool_id"], args, result) for row, args, result, _metadata in actions
        ]

        surface: dict[tuple[str, str, str], dict[str, Any]] = {}

        def add_surface(entry: dict[str, Any]) -> None:
            entry = dict(entry)
            entry["endpoint"] = _normalize_endpoint(str(entry.get("endpoint") or ""))
            key = (
                str(entry.get("source") or ""),
                str(entry.get("method") or ""),
                str(entry.get("endpoint") or ""),
            )
            surface.pop(key, None)
            surface[key] = entry

        for row, args, _result, metadata in actions:
            tool_id = row["tool_id"]
            if tool_id == "http.probe_paths":
                for item in metadata.get("results") or []:
                    if not isinstance(item, dict):
                        continue
                    endpoint = item.get("url") or item.get("path")
                    if not endpoint:
                        continue
                    add_surface(
                        {
                            "source": "probe",
                            "method": str(args.get("method") or "GET"),
                            "endpoint": str(endpoint),
                            "status": item.get("status"),
                            "length": item.get("length"),
                            "content_type": item.get("content_type"),
                            "location": item.get("location"),
                            "error": item.get("error"),
                        }
                    )
            elif tool_id == "js.extract_endpoints":
                for endpoint in metadata.get("endpoints") or []:
                    add_surface(
                        {
                            "source": "js",
                            "method": "GET",
                            "endpoint": str(endpoint),
                        }
                    )
            elif tool_id == "http.request":
                add_surface(
                    {
                        "source": "request",
                        "method": str(metadata.get("method") or args.get("method") or ""),
                        "endpoint": str(
                            metadata.get("final_url") or args.get("url") or ""
                        ),
                        "status": metadata.get("status_code"),
                        "content_type": metadata.get("content_type"),
                        "redirects": len(metadata.get("redirects") or []),
                    }
                )
            elif tool_id in {"tcp.exchange", "redis.command"}:
                host = metadata.get("host") or args.get("host")
                port = metadata.get("port") or args.get("port")
                if host and port:
                    add_surface(
                        {
                            "source": "tcp",
                            "method": "TCP",
                            "endpoint": f"{host}:{port}",
                            "status": None,
                        }
                    )
            elif tool_id == "tcp.port_scan":
                scan_host = str(metadata.get("host") or args.get("host") or "")
                for item in metadata.get("results") or []:
                    if not isinstance(item, dict) or item.get("state") != "open":
                        continue
                    port = item.get("port")
                    if scan_host and port:
                        add_surface(
                            {
                                "source": "scan",
                                "method": "TCP",
                                "endpoint": f"{scan_host}:{port}",
                                "status": None,
                            }
                        )

        # Same-host service-port coverage: which ports this run has actually
        # touched or scanned, per host.  A web entry that only ever speaks to
        # :80 is invisible here unless a scan widens it -- surfacing the
        # ledger makes "enumerate the host's other services" a checkable next
        # dimension instead of relying on the model noticing.
        host_ports: dict[str, dict[str, set[int]]] = {}

        def _note_port(host: str, port: int, bucket: str) -> None:
            entry = host_ports.setdefault(
                str(host).lower(), {"requested": set(), "scanned": set(), "open": set()}
            )
            entry.setdefault(bucket, set()).add(int(port))

        for row, args, _result, metadata in actions:
            tool_id = row["tool_id"]
            if tool_id in {"http.request", "http.download", "http.probe_paths"}:
                url = str(
                    metadata.get("final_url")
                    or args.get("url")
                    or args.get("base_url")
                    or ""
                )
                origin = urlsplit(url)
                if origin.hostname:
                    try:
                        port = origin.port or (
                            443 if origin.scheme == "https" else 80
                        )
                    except ValueError:
                        continue
                    _note_port(origin.hostname, port, "requested")
            elif tool_id in {"tcp.exchange", "redis.command"}:
                host = str(metadata.get("host") or args.get("host") or "")
                port = metadata.get("port") or args.get("port")
                if host and port:
                    _note_port(str(host), int(port), "requested")
            elif tool_id == "tcp.port_scan":
                scan_host = str(metadata.get("host") or args.get("host") or "")
                if not scan_host:
                    continue
                for item in metadata.get("results") or []:
                    if not isinstance(item, dict) or item.get("port") is None:
                        continue
                    _note_port(scan_host, int(item["port"]), "scanned")
                    if item.get("state") == "open":
                        _note_port(scan_host, int(item["port"]), "open")
        host_port_coverage = {
            host: {bucket: sorted(ports) for bucket, ports in entry.items()}
            for host, entry in list(host_ports.items())[-6:]
        }

        all_surface = list(surface.values())

        def status_of(item: dict[str, Any]) -> int | None:
            value = item.get("status")
            return value if isinstance(value, int) else None

        auth_surface = [
            item for item in all_surface if status_of(item) in {401, 403}
        ]
        redirect_surface = [
            item
            for item in all_surface
            if status_of(item) is not None and 300 <= status_of(item) < 400
        ]
        ok_surface = [
            item
            for item in all_surface
            if status_of(item) is not None and 200 <= status_of(item) < 300
        ]
        other_surface = [
            item
            for item in all_surface
            if item not in auth_surface
            and item not in redirect_surface
            and item not in ok_surface
        ]
        selected_surface: list[dict[str, Any]] = []
        # Keep auth-required surfaces first: they are the strongest lead and
        # must not be evicted by later 200/404 noise.
        for group in (auth_surface, redirect_surface, ok_surface, other_surface):
            for item in reversed(group):
                if len(selected_surface) >= max_surface:
                    break
                selected_surface.append(item)

        tried_unique: dict[
            tuple[str, str, str, tuple[str, ...], str], dict[str, Any]
        ] = {}
        for row, args, result, metadata in actions:
            tool_id = row["tool_id"]
            method = str(args.get("method") or "")
            url = str(
                args.get("url")
                or args.get("base_url")
                or args.get("artifact_id")
                or ""
            )
            fields = _argument_fields(args)
            names = tuple(_field_names(fields))
            # Distinguish parameter *values*, not just names: ten variants of
            # ?action=... must not collapse into one "tried" entry.
            shape = sha256_hex(
                canonical_json(
                    {
                        "params": args.get("params"),
                        "data": args.get("data"),
                        "json": args.get("json"),
                        "multipart": args.get("multipart"),
                    }
                )
            )[:12]
            key = (tool_id, method, url, names, shape)
            entry = {
                "tool_id": tool_id,
                "method": method or None,
                "url": url or None,
                "status": metadata.get("status_code"),
                "final_url": metadata.get("final_url"),
                "fields": list(names),
                "body_sha256": (
                    str(metadata.get("body_sha256") or "")[:12] or None
                ),
                "error_code": result.get("error_code"),
            }
            tried_unique.pop(key, None)
            tried_unique[key] = entry
        all_tried = list(tried_unique.values())
        tried = all_tried[-max_tried:]

        # Same method + endpoint + status + body hash, for two or more distinct
        # request shapes, is one static fallback/login page.  This includes
        # ?action=a / ?action=b variants on the *same* URL, which are the most
        # common form of this trap.
        static_fallbacks = progress.static_fallback_groups(progress_actions)
        static_urls = {
            _normalize_endpoint(str(item))
            for group in static_fallbacks
            for item in list(group.get("urls") or []) + [group.get("endpoint")]
            if item
        }
        locked_families = progress.locked_families(
            progress_actions, int(max_family_repeats or 0)
        )

        credential_map: dict[tuple, dict[str, Any]] = {}
        for row, args, _result, metadata in actions:
            if row["tool_id"] != "http.request":
                continue
            status = metadata.get("status_code")
            if not isinstance(status, int) or not (200 <= status < 400):
                continue
            fields = _argument_fields(args)
            credentials = [item for item in fields if _is_credential_field(item["name"])]
            if not credentials:
                continue
            headers = args.get("headers")
            content_type = None
            if isinstance(headers, dict):
                content_type = next(
                    (
                        str(value)
                        for name, value in headers.items()
                        if str(name).lower() == "content-type"
                    ),
                    None,
                )
            contract = {
                "method": str(args.get("method") or ""),
                "requested_url": str(args.get("url") or ""),
                "url": str(metadata.get("final_url") or args.get("url") or ""),
                "content_type": content_type,
                "field_names": _field_names(fields),
                "verify": (
                    "2xx/3xx response; the body may still be a login/home page, "
                    "verify with a protected page before reuse"
                ),
            }
            if (
                _normalize_endpoint(contract["url"]) in static_urls
                or progress.request_endpoint(contract["url"]) in static_urls
            ):
                # A static fallback/login page is not a confirmed credential
                # contract, even if the HTTP status is 200.
                continue
            entry = {
                "method": contract["method"],
                "url": contract["url"],
                "status": status,
                "credentials": credentials,
                "contract": contract,
            }
            key = (
                contract["method"],
                contract["url"],
                content_type,
                tuple((item["name"], item["value"]) for item in credentials),
            )
            credential_map.pop(key, None)
            credential_map[key] = entry
        all_credentials = list(credential_map.values())
        working_credentials = all_credentials[-max_credentials:]

        session: dict[str, Any] = {
            "cookies": {},
            "last_status": None,
            "last_url": None,
            "last_success": None,
            "session_restored": False,
        }
        for _row, args, _result, metadata in reversed(actions):
            if "cookies" in metadata:
                session = {
                    "cookies": metadata.get("cookies") or {},
                    "last_status": metadata.get("status_code"),
                    "last_url": metadata.get("final_url") or args.get("url"),
                    "last_success": None,
                    "session_restored": bool(metadata.get("session_restored")),
                }
                break
        for _row, args, _result, metadata in reversed(actions):
            status = metadata.get("status_code")
            if not isinstance(status, int) or not (200 <= status < 400):
                continue
            success_url = metadata.get("final_url") or args.get("url")
            if (
                _normalize_endpoint(str(success_url or "")) in static_urls
                or progress.request_endpoint(str(success_url or "")) in static_urls
            ):
                continue
            session["last_success"] = {
                "status": status,
                "url": success_url,
            }
            break

        task_information: dict[str, int] = {}
        # An official new flag is progress even when a plugin has no
        # information_signature implementation. Duplicate receipts are not.
        with self.db.tx() as conn:
            flag_tasks = conn.execute(
                "SELECT a.task_id, SUM(s.new_flag_count) AS n FROM submissions s "
                "JOIN flag_candidates c ON c.candidate_id = s.candidate_id "
                "JOIN actions a ON a.action_id = c.action_id "
                "WHERE s.run_id = ? AND s.status = 'accepted' AND s.new_flag_count > 0 "
                "GROUP BY a.task_id", (run_id,),
            ).fetchall()
        for row in flag_tasks:
            task_information[row["task_id"]] = int(row["n"])
        seen_information: set[str] = set()
        for action_row, _args, result, _metadata in actions:
            signature = progress.information_signature(action_row["tool_id"], result)
            if signature and signature not in seen_information:
                seen_information.add(signature)
                task_id = action_row["task_id"]
                task_information[task_id] = task_information.get(task_id, 0) + 1
        direction_state: dict[str, dict[str, Any]] = {}
        for row in reversed(task_rows):
            decision = _loads(row["decision_json"], {})
            if not isinstance(decision, dict) or decision.get("kind") != "act":
                continue
            direction = str(decision.get("direction") or "other").strip().lower()[:64] or "other"
            state = direction_state.setdefault(
                direction,
                {
                    "tasks": 0,
                    "budget_exhausted_streak": 0,
                    "format_error_streak": 0,
                    "no_information_streak": 0,
                    "last_stop_reason": None,
                    "last_hypothesis": "",
                },
            )
            state["tasks"] += 1
            state["last_stop_reason"] = row["stop_reason"]
            state["last_hypothesis"] = str(decision.get("hypothesis") or "")[:200]
            if row["stop_reason"] == "budget_exhausted":
                state["budget_exhausted_streak"] += 1
            else:
                state["budget_exhausted_streak"] = 0
            state["format_error_streak"] = (
                state["format_error_streak"] + 1
                if row["stop_reason"] == "model_format_error" else 0
            )
            if task_information.get(row["task_id"], 0):
                state["no_information_streak"] = 0
            elif row["stop_reason"] not in {
                None, "budget_exhausted", "model_format_error", "model_error",
                "interrupted", "platform_error", "model_incompatible",
                "pause_requested", "stop_requested",
            }:
                state["no_information_streak"] += 1

        last_task: dict[str, Any] = {}
        if task_row is not None:
            decision = _loads(task_row["decision_json"], {})
            if isinstance(decision, dict):
                last_task = {
                    "direction": str(decision.get("direction") or "other"),
                    "hypothesis": str(decision.get("hypothesis") or "")[:300],
                    "objective": str(decision.get("objective") or "")[:300],
                    "stop_reason": task_row["stop_reason"],
                    "summary": str(task_row["summary"] or "")[:300],
                }

        hints: list[str] = []
        # Application-layer silence across several targets of one host is an
        # instance-health signal, not evidence that the direction is dead
        # (decisions.md #41).  Surface it first so a degraded container is
        # recycled before the run spends its remaining budget proving a
        # negative against a stalled service.
        silent_hosts = progress.unresponsive_hosts(progress_actions, max_actions=60)
        degraded = {
            host: info for host, info in silent_hosts.items() if info["degraded"]
        }
        if degraded:
            target_host = str(urlsplit(run.target or "").hostname or "").lower()
            host = target_host if target_host in degraded else next(iter(degraded))
            info = degraded[host]
            hints.append(
                f"{info['count']} distinct targets on {host} "
                f"({', '.join(info['targets'][:3])}) stopped answering at the "
                "application layer (timeout or zero-byte read). Treat those "
                "observations as inconclusive: a degraded/stalled instance looks "
                "the same as a dead direction. Before concluding anything, "
                "recycle the platform instance (close and reopen the challenge) "
                "and re-test one baseline endpoint."
            )
        # Equal error responses from *different* input classes are a control
        # group, not evidence that the surface is exhausted (decisions.md #42).
        # Surface the untested response-shape/result-cardinality dimension
        # before the audit or the planner closes the direction.
        input_controls = progress.input_surface_controls(
            progress_actions, max_actions=60
        )
        if input_controls:
            top = input_controls[0]
            hints.append(
                f"{top['classes']} input classes on {top['endpoint']} "
                f"returned the same "
                f"{top['statuses'] or top['errors']} response; that is a control "
                "group, not direction evidence. Before refocusing, run a batch "
                "(workbench.run) that repeats the same confirmed input field "
                "with a single-row convergence clause (e.g. LIMIT 1/TOP 1) and "
                "a valid comment terminator (`-- -` or `#`), changes the "
                "payload grammar tier, body type or parameter "
                "location, and compares full responses."
            )
        # A confirmed file-read primitive is one target class, not the whole
        # file surface (decisions.md #43).  Surface untested target classes so
        # the planner chooses one representative per class instead of
        # repeating depth/encoding variants of the class that already worked.
        file_coverage = progress.file_target_coverage(progress_actions)
        file_gap = next(
            (
                item for item in file_coverage
                if item["confirmed_classes"] and item["untested"]
            ),
            None,
        )
        if file_gap is not None:
            hints.append(
                f"file input {file_gap['param']} on {file_gap['endpoint']} "
                f"confirmed {file_gap['confirmed_classes']}; untested target "
                f"classes: {file_gap['untested']}. Test one representative per "
                "untested class in a batch (workbench.run) and compare full "
                "responses; do not repeat depth or encoding variants of the "
                "confirmed class."
            )
        elif file_coverage:
            first = next(
                (item for item in file_coverage if item["untested"]), None
            )
            if first is not None:
                hints.append(
                    f"file input {first['param']} on {first['endpoint']} has "
                    f"{first['tried_total']} values but no class distinguishes "
                    f"from the dominant response; test one representative per "
                    f"target class ({first['untested']}) in a batch before "
                    "closing the file surface."
                )
        # A confirmed primitive plus an explicit pivot authorization should
        # make the execution/pivot tools and the post-execution network
        # discovery step visible.  This is a capability cue, not a target
        # recipe: no tunnel path or internal host is named.
        pivot_authorized = bool(
            run.scope.allowed_pivot_cidrs
            or run.scope.allowed_pivot_hosts
            or run.scope.allow_private_pivots
        )
        primitive_facts = [
            fact for fact in self.list_facts(run_id, limit=400)
            if fact.kind == FactKind.PRIMITIVE
        ]
        verified_primitives = [
            fact for fact in primitive_facts if fact.status == FactStatus.VERIFIED
        ]
        primitive_types = sorted({
            str((fact.data or {}).get("primitive_type") or "").strip().lower()
            for fact in verified_primitives
            if isinstance(fact.data, dict) and fact.data.get("primitive_type")
        })
        verified_primitive_view: list[dict[str, Any]] = []
        for fact in verified_primitives[-5:]:
            data = fact.data if isinstance(fact.data, dict) else {}
            exact = data.get("exact_request")
            replay = None
            if isinstance(exact, dict) and exact.get("url"):
                replay = {
                    "method": str(exact.get("method") or "GET").upper(),
                    "url": str(exact.get("url")),
                }
                location = exact.get("param_location")
                name = exact.get("param_name")
                payload = exact.get("payload")
                if name and payload is not None and location in {"query", "body", "json"}:
                    if location == "query":
                        replay["params"] = {str(name): str(payload)}
                    elif location == "json":
                        replay["json"] = {str(name): str(payload)}
                    else:
                        replay["data"] = f"{name}={payload}"
                elif exact.get("body") is not None:
                    replay["data"] = exact.get("body")
                if exact.get("headers"):
                    replay["headers"] = exact.get("headers")
                if exact.get("cookies"):
                    replay["cookies"] = exact.get("cookies")
            primitive_url = data.get("url")
            if not primitive_url and isinstance(exact, dict):
                primitive_url = exact.get("url")
            verified_primitive_view.append({
                "fact_id": fact.fact_id,
                "primitive_type": data.get("primitive_type"),
                "target": data.get("target"),
                "url": primitive_url,
                "markers": data.get("markers") or data.get("marker"),
                "artifact_id": data.get("artifact_id"),
                "exact_request": exact,
                "replay": replay,
            })
        confirmed_exec_actions = 0
        with self.db.tx() as conn:
            exec_rows = conn.execute(
                "SELECT result_json FROM actions WHERE run_id = ? AND tool_id = 'target.exec'",
                (run_id,),
            ).fetchall()
        for exec_row in exec_rows:
            result = _loads(exec_row["result_json"], {})
            metadata = result.get("metadata") if isinstance(result, dict) else None
            if (
                isinstance(metadata, dict)
                and metadata.get("execution_confirmed") is True
            ):
                confirmed_exec_actions += 1
        pivot_confirmed = bool(verified_primitives or confirmed_exec_actions)
        if pivot_authorized and pivot_confirmed:
            hints.append(
                "target-side primitive fact(s) exist and pivot targets are "
                "authorized; if execution is confirmed, use target.exec with the "
                "confirmed primitive for subsequent commands, then read the "
                "target's network configuration (interfaces/routes/hosts/"
                "environ) and enumerate internal services. Use pivot.http only "
                "with a discovered tunnel endpoint; do not invent internal "
                "hosts or tunnel paths."
            )
        # A target class tested only with literal/absolute traversal is not
        # exhausted: the encoding dimension is still untested (decisions.md
        # #43).  Name encoding classes, never concrete payloads.
        encoding_gap = None
        for item in file_coverage:
            for name, info in item["classes"].items():
                tried_encodings = set(info.get("encodings") or {})
                if (
                    not info.get("hits")
                    and tried_encodings
                    and not (tried_encodings - {"plain", "absolute", "none"})
                ):
                    encoding_gap = (item, name, info)
                    break
            if encoding_gap is not None:
                break
        if encoding_gap is not None:
            item, name, info = encoding_gap
            hints.append(
                f"file target class {name} on {item['param']} "
                f"({item['endpoint']}) was tested only with "
                f"{sorted(info['encodings'])} encodings and has no "
                "distinguishing response; try the nested_dot or encoded "
                "traversal encoding class for the same target class before "
                "closing. Do not repeat the same encoding."
            )
        for item in selected_surface:
            if item.get("status") in (401, 403):
                hints.append(
                    f"authenticate or enumerate the key for {item.get('endpoint')}"
                )
            if len(hints) >= 2:
                break
        # Newly discovered, never-interacted service ports outrank more
        # enumeration on a stalled web surface (decisions.md #40): a fresh
        # dimension with untested potential beats a well-trodden one.
        if run.scope.allow_raw_tcp and host_port_coverage:
            web_stalled = bool(static_fallbacks or locked_families)
            for host, entry in host_port_coverage.items():
                unexplored = sorted(
                    set(entry.get("open") or []) - set(entry.get("requested") or [])
                )
                if unexplored and web_stalled:
                    hints.append(
                        f"open port(s) {unexplored} on {host} were discovered but "
                        "never interacted with; identify their protocol "
                        "(kb.search: non-http fingerprint) before more requests "
                        "to the exhausted web surface"
                    )
                    break
        if locked_families:
            top = locked_families[0]
            hints.append(
                f"request family is exhausted ({top['family']} returned the same "
                "result repeatedly); change endpoint, method or direction, or "
                "escalate the payload grammar tier (comment truncation, result-set "
                "convergence), instead of another same-tier parameter variant"
            )
        if static_fallbacks:
            hints.append(
                "multiple request shapes share a response body; their internal "
                "semantics remain unknown. Choose a distinguishing experiment "
                "or another opportunity within the remaining budget"
            )
        if session.get("cookies"):
            hints.append("verify a protected page with the current session")
        if working_credentials:
            hints.append("reuse the last_success_contract with the working credentials")
        if not selected_surface:
            hints.append("read full artifacts or try source/backup discovery")
        if run.scope.allow_raw_tcp and host_port_coverage:
            target_host = str(urlsplit(run.target or "").hostname or "").lower()
            entry = host_port_coverage.get(target_host)
            if (
                entry
                and not entry.get("scanned")
                and not (set(entry.get("open") or []) - set(entry.get("requested") or []))
            ):
                hints.append(
                    "only the entry port(s) of this host have been touched; "
                    "tcp.port_scan can reveal non-HTTP services on other ports"
                )
        # This list already has a small structural bound. Fixed truncation
        # previously hid late capability hints whenever auth/static hints won.
        hints = list(dict.fromkeys(hints))

        coverage_actions = [
            {
                "tool_id": row["tool_id"],
                "arguments": _loads(row["arguments_json"], {}),
                "metadata": _loads(row["result_json"], {}),
            }
            for row in coverage_rows
        ]
        last_contract = self.latest_task_contract(run_id)
        # A contract failure is not automatically a dead direction.  If the
        # observation exists but its source was not accepted (or only model
        # text was recorded), surface a bounded re-derivation/review step
        # instead of letting the next round treat the whole path as refuted.
        negative_audit: dict[str, Any] | None = None
        if last_contract and not bool(last_contract.get("complete")):
            failure_class = str(last_contract.get("failure_class") or "")
            if failure_class in {
                "missing_fact",
                "marker_not_found",
                "wrong_source",
                "insufficient_evidence",
                "contract_failed",
            }:
                missing = list(last_contract.get("missing") or [])
                basis_ids = list(last_contract.get("next_basis") or [])
                basis_facts = [
                    fact for fact in (self.get_fact(fid) for fid in basis_ids)
                    if fact is not None
                ]
                missing_kinds = {
                    item.split("=", 1)[1]
                    for item in missing
                    if isinstance(item, str) and item.startswith("fact_kind=")
                }
                candidates = (
                    self.list_facts(run_id, kinds=sorted(missing_kinds), limit=50)
                    if missing_kinds else []
                )
                evidenced = [fact for fact in candidates if fact.evidence_refs]
                model_only = [fact for fact in candidates if not fact.evidence_refs]
                status = (
                    "pending_review"
                    if evidenced
                    else "needs_rederivation" if model_only else "no_basis"
                )
                negative_audit = {
                    "status": status,
                    "failure_class": failure_class,
                    "missing": missing,
                    "next_basis": basis_ids,
                    "basis_facts": [
                        {
                            "fact_id": fact.fact_id,
                            "kind": fact.kind.value,
                            "status": fact.status.value,
                            "evidence_refs": list(fact.evidence_refs),
                        }
                        for fact in basis_facts[:10]
                    ],
                    "candidate_facts": [
                        {
                            "fact_id": fact.fact_id,
                            "kind": fact.kind.value,
                            "status": fact.status.value,
                            "observation_source": fact.observation_source.value,
                            "evidence_refs": list(fact.evidence_refs),
                        }
                        for fact in (evidenced or model_only)[:10]
                    ],
                    "guidance": (
                        "The previous contract failed, but that is not proof the "
                        "direction is dead. Re-derive the missing fact from the "
                        "complete target artifact or exact replay; only a failed "
                        "exact replay with no new explanation may be recorded as "
                        "a negative."
                        if status != "no_basis"
                        else (
                            "The previous contract failed and no matching fact "
                            "with evidence exists. Re-run the producing observation "
                            "and parse the complete artifact; do not treat the "
                            "direction as refuted by the contract alone."
                        )
                    ),
                }
                hints.append(
                    "last task contract failed "
                    f"({failure_class}); this is not a global negative. "
                    f"negative_audit={status}: re-derive/verify from the cited "
                    "artifact or exact replay before changing direction."
                )
        # A first flag is not the end of a multi-flag challenge.  Surface the
        # last accepted flag together with the still-usable foothold so the
        # planner can continue on the same primitive instead of re-reconning.
        remaining_flags = max(
            0,
            int(run.official_flag_count or 0)
            - int(run.official_correct_flag_count or 0),
        )
        post_flag_continuation: dict[str, Any] | None = None
        with self.db.tx() as conn:
            flag_row = conn.execute(
                "SELECT submission_id, candidate_id, task_id_hint, submitted_at "
                "FROM ("
                "  SELECT s.submission_id, s.candidate_id, "
                "         c.action_id AS task_id_hint, s.submitted_at "
                "  FROM submissions s "
                "  LEFT JOIN flag_candidates c ON c.candidate_id = s.candidate_id "
                "  WHERE s.run_id = ? AND s.status = 'accepted' "
                "    AND s.new_flag_count > 0 "
                "  ORDER BY s.submitted_at DESC, s.created_at DESC LIMIT 1"
                ")",
                (run_id,),
            ).fetchone() if remaining_flags > 0 else None
        flag_accepted = bool(
            flag_row is not None
            or int(run.official_correct_flag_count or 0)
            > int(run.baseline_correct_flag_count or 0)
        )
        if remaining_flags > 0 and flag_accepted and verified_primitive_view:
            foothold = verified_primitive_view[-1]
            post_flag_continuation = {
                "remaining_flags": remaining_flags,
                "accepted_submission_id": (
                    flag_row["submission_id"] if flag_row is not None else None
                ),
                "accepted_candidate_id": (
                    flag_row["candidate_id"] if flag_row is not None else None
                ),
                "accepted_at": (
                    flag_row["submitted_at"] if flag_row is not None else None
                ),
                "foothold": foothold,
                "guidance": (
                    "A flag was accepted and goals remain. Continue on this "
                    "same foothold with the verified primitive's exact request; "
                    "do not restart entry reconnaissance or switch targets."
                ),
            }
            hints.append(
                f"{remaining_flags} flag(s) remain after an accepted flag; "
                "continue on the same foothold/verified primitive before any "
                "new reconnaissance"
            )
        verified_fact_rows = self.list_facts(
            run_id, statuses=[FactStatus.VERIFIED], limit=50
        )
        refuted_fact_rows = self.list_facts(
            run_id, statuses=[FactStatus.REFUTED], limit=20
        )
        open_intent_rows = self.list_intents(
            run_id,
            statuses=[IntentStatus.OPEN, IntentStatus.FAILED, IntentStatus.EXPIRED],
            limit=20,
        )
        asset_rows = self.list_assets(run_id, limit=30)
        untested_asset_rows = self.untested_assets(run_id, limit=20)
        asset_view = [
            {
                "asset_id": asset.asset_id,
                "kind": asset.kind.value,
                "address": asset.address,
                "port": asset.port,
                "service": asset.service,
                "identity": asset.identity,
                "status": asset.status.value,
                "container_id": asset.container_id,
                "reachable_via": asset.reachable_via,
                "harvest_state": asset.harvest_state,
                "evidence_refs": list(asset.evidence_refs),
            }
            for asset in asset_rows
        ]
        untested_view = [
            {
                "asset_id": asset.asset_id,
                "kind": asset.kind.value,
                "address": asset.address,
                "port": asset.port,
                "service": asset.service,
                "status": asset.status.value,
            }
            for asset in untested_asset_rows
        ]
        if untested_view:
            hints.append(
                "asset ledger has untested known hosts/services "
                f"({len(untested_view)}); test one before treating the current "
                "surface as exhausted"
            )
        authoritative_state = {
            "verified_facts": [
                {
                    "fact_id": fact.fact_id,
                    "kind": fact.kind.value,
                    "title": fact.title,
                    "data": fact.data,
                    "evidence_refs": list(fact.evidence_refs),
                }
                for fact in verified_fact_rows
            ],
            "negative_evidence": [
                {
                    "fact_id": fact.fact_id,
                    "kind": fact.kind.value,
                    "title": fact.title,
                    "description": fact.description,
                    "evidence_refs": list(fact.evidence_refs),
                }
                for fact in refuted_fact_rows
            ],
            "unknowns": [
                {
                    "intent_id": intent.intent_id,
                    "objective": intent.objective,
                    "status": intent.status.value,
                    "failure_reason": intent.failure_reason,
                }
                for intent in open_intent_rows
            ],
            "last_contract": last_contract,
            "summary_authority": "advisory_only",
        }
        foothold = derive_foothold_state(
            run, asset_rows, verified_fact_rows,
            exec_confirmed=pivot_confirmed,
        )
        target_keys = {
            (item["host"], item["port"]) for item in foothold["next_targets"]
        }
        for item in asset_view:
            if item["kind"] != "service":
                continue
            if (item["address"], item["port"]) not in target_keys:
                continue
            if item["harvest_state"] == "unexplored":
                item["harvest_state"] = (
                    "exhausted"
                    if item["address"] in set(foothold["credential_hosts"])
                    else "in_progress"
                )
        if foothold["stage"] in {"advance_internal_service", "escalate_or_pivot_next"}:
            hints.append(foothold["hint"])
        view = {
            "challenge_id": run.challenge_id,
            "goal": run.goal,
            "target": run.target,
            "last_task": last_task,
            "last_task_summary_authority": "advisory_only",
            "authoritative_state": authoritative_state,
            "last_contract": last_contract,
            "coverage": coverage_state(coverage_actions),
            "direction_state": direction_state,
            "known_surface": selected_surface,
            "working_credentials": working_credentials,
            "last_success_contract": (
                working_credentials[-1]["contract"] if working_credentials else None
            ),
            "session": session,
            "tried": tried,
            "static_fallbacks": static_fallbacks,
            "locked_families": locked_families,
            "input_surface_controls": input_controls,
            "file_target_coverage": file_coverage,
            "pivot_capability": {
                "authorized": pivot_authorized,
                "confirmed": pivot_confirmed,
                "primitive_facts": len(primitive_facts),
                "verified_primitive_facts": len(verified_primitives),
                "primitive_types": primitive_types,
                "execution_confirmed_actions": confirmed_exec_actions,
                "allowed_pivot_cidrs": list(run.scope.allowed_pivot_cidrs),
                "allowed_pivot_hosts": list(run.scope.allowed_pivot_hosts),
                "allow_private_pivots": bool(run.scope.allow_private_pivots),
            },
            "verified_primitives": verified_primitive_view,
            "post_flag_continuation": post_flag_continuation,
            "negative_audit": negative_audit,
            "foothold": foothold,
            "assets": asset_view,
            "untested_assets": untested_view,
            "asset_counts": {
                "known": len(asset_rows),
                "untested": len(untested_view),
            },
            "host_port_coverage": host_port_coverage,
            "todos": (
                self.latest_tool_payload(run_id, "todo.write") or {}
            ).get("todos", []),
            "fact_graph": self.fact_graph(
                run_id, max_facts=0, max_frontier=6, max_intents=4,
                retain_source_facts=planning_specs is not None,
            ),
            "next_candidates": hints,
            "dropped": {
                "actions_total": total_actions,
                "actions_in_view": len(actions),
                "actions_omitted": max(0, total_actions - len(actions)),
                "surface_omitted": max(0, len(all_surface) - len(selected_surface)),
                "tried_omitted": max(0, len(all_tried) - len(tried)),
                "credentials_omitted": max(
                    0, len(all_credentials) - len(working_credentials)
                ),
                "read_more": (
                    "full actions/claims/artifacts remain in the blackboard; "
                    "use artifact refs and inspect"
                ),
            },
        }
        if planning_specs is not None:
            from ..opportunities import build_opportunities

            experiments = self.list_experiments(run_id)
            opportunities = build_opportunities(
                run, self.list_facts(run_id, limit=400), planning_specs, experiments
            )
            view["opportunities"] = {
                "candidates": [item.model_dump(mode="json") for item in opportunities[:12]],
                "counts": {
                    status: sum(item.status == status for item in opportunities)
                    for status in ("available", "attempted", "completed", "blocked")
                },
                "dropped": max(0, len(opportunities) - 12),
            }
            intent_index = {item.intent_id: item for item in self.list_intents(run_id, limit=400)}
            view["experiments"] = [{
                "intent_id": item.intent_id, "opportunity_id": item.opportunity_id,
                "from_fact_ids": intent_index[item.intent_id].from_fact_ids[-6:],
                "direction": intent_index[item.intent_id].direction,
                "expected_fact_kind": (
                    intent_index[item.intent_id].expected_fact_kind.value
                    if intent_index[item.intent_id].expected_fact_kind else None
                ),
                "hypothesis": str(intent_index[item.intent_id].hypothesis or "")[:300],
                "objective": intent_index[item.intent_id].objective[:300],
                "dimension": item.dimension, "active_task_id": item.active_task_id,
                "pending_question": item.pending_question[:500],
                "allowed_capabilities": item.allowed_capabilities,
                "slices": len(item.slices),
                "tool_calls_spent": sum(s.tool_calls for s in item.slices),
                "elapsed_seconds": sum(s.elapsed_seconds for s in item.slices),
                "last_slice": {
                    "task_id": item.slices[-1].task_id,
                    "execution_status": item.slices[-1].execution_status,
                    "hypothesis_status": item.slices[-1].hypothesis_status,
                    "acceptance_met": item.slices[-1].acceptance_met,
                    "information_gain": item.slices[-1].information_gain,
                    "action_ids": item.slices[-1].action_ids[-3:],
                    "artifact_refs": item.slices[-1].artifact_refs[-3:],
                } if item.slices else None,
                "continuation_eligible": item.continuation_eligible,
                "continuation_reason": item.continuation_reason,
            } for item in experiments[-8:]]
            view["recovery"] = run.metadata.get("decision_control", {})
        if include_evidence_review:
            from ..evidence_review import asset_view, compact_review

            reviews = [
                event.payload for event in self.list_events(run_id, limit=200)
                if event.type == "task_evidence_review"
            ]
            view["evidence_reviews"] = [compact_review(review) for review in reviews[-3:]]
            view["asset_view"] = asset_view(self, run_id, limit=15)
        if include_artifact_handoff:
            with self.db.tx() as conn:
                read_rows = conn.execute(
                    "SELECT arguments_json, result_json FROM actions "
                    "WHERE run_id = ? AND tool_id = ? ORDER BY rowid DESC LIMIT 201",
                    (run_id, "artifact.read"),
                ).fetchall()
            reads = []
            seen = set()
            for row in read_rows[:200]:
                args = _loads(row["arguments_json"], {})
                result = _loads(row["result_json"], {})
                if not isinstance(args, dict) or not isinstance(result, dict) or result.get("status") != "ok":
                    continue
                parent = str(args.get("artifact_id") or "")
                offset, limit = int(args.get("offset_bytes", 0)), int(args.get("limit_bytes", 65536))
                key = (parent, offset, limit)
                if key in seen:
                    continue
                seen.add(key)
                meta = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
                reads.append({"artifact_id": parent, "offset_bytes": offset, "limit_bytes": limit,
                              "bytes_read": meta.get("bytes_read"), "raw_complete": result.get("raw_complete")})
                if len(reads) >= 12:
                    break
            view["artifact_read_handoff"] = {
                "recent_ranges": reads,
                "truncated": len(read_rows) > 200 or len(reads) >= 12,
                "note": "Ranges were read in this run; read again if original content is needed. Different ranges are not interchangeable.",
            }
        return view

    def snapshot(self, run_id: str, limits: SnapshotLimits | None = None,
                 capabilities: list[dict[str, Any]] | None = None,
                 memory: list[dict[str, Any]] | None = None,
                 max_family_repeats: int = 0,
                 include_evidence_review: bool = False,
                 include_artifact_handoff: bool = False,
                 planning_specs: list[ToolSpec] | None = None) -> Snapshot:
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
        working_state = self.working_state(
            run_id, max_family_repeats=max_family_repeats,
            include_evidence_review=include_evidence_review,
            include_artifact_handoff=include_artifact_handoff,
            planning_specs=planning_specs,
        )
        # The planner gets the full graph in ``fact_graph``; keep only one copy
        # of it in the prompt.
        working_state.pop("fact_graph", None)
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
            fact_graph=self.fact_graph(
                run_id, max_facts=25, max_frontier=10, max_intents=8,
                retain_source_facts=planning_specs is not None,
            ),
            working_state=working_state,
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

        dropped = {
            "recent_events": 0,
            "observed_weak": 0,
            "artifacts": 0,
            "candidates": 0,
            "inspection_results": 0,
            "fact_graph_facts": 0,
            "fact_graph_frontier": 0,
            "experiment_summaries": 0,
        }
        while size(snapshot) > max_chars:
            if snapshot.recent_events:
                snapshot.recent_events.pop(0)
                dropped["recent_events"] += 1
            elif snapshot.facts["observed_weak"]:
                snapshot.facts["observed_weak"].pop(0)
                dropped["observed_weak"] += 1
            elif snapshot.artifacts:
                snapshot.artifacts.pop(0)
                dropped["artifacts"] += 1
            elif snapshot.candidates:
                snapshot.candidates.pop(0)
                dropped["candidates"] += 1
            elif snapshot.inspection_results:
                snapshot.inspection_results.pop(0)
                dropped["inspection_results"] += 1
            elif snapshot.fact_graph.get("facts"):
                snapshot.fact_graph["facts"].pop(0)
                dropped["fact_graph_facts"] += 1
            elif snapshot.fact_graph.get("frontier"):
                snapshot.fact_graph["frontier"].pop()
                dropped["fact_graph_frontier"] += 1
            elif len(snapshot.working_state.get("experiments", [])) > 1:
                snapshot.working_state["experiments"].pop(0)
                dropped["experiment_summaries"] += 1
            else:
                break
        if any(dropped.values()):
            summary = ", ".join(
                f"{name}={count}" for name, count in dropped.items() if count
            )
            snapshot.warnings.append(
                "snapshot trimmed to fit max_chars: "
                f"{summary}; full facts/events/artifacts remain in the blackboard "
                "and can be read by reference"
            )
        if size(snapshot) > max_chars:
            snapshot.warnings.append(
                "snapshot still exceeds max_chars after trimming; "
                "increase snapshot limits or reduce the working state"
            )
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


_MEMORY_SECRET_KEYS = {
    "authorization", "cookie", "cookies", "set-cookie", "x-api-key",
    "api_key", "apikey", "password", "passwd", "secret", "token",
    "session", "sessionid",
}


def _sanitize_memory(value: Any, *, max_string: int = 6000) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if str(key).lower() in _MEMORY_SECRET_KEYS:
                result[str(key)] = "<redacted>"
            else:
                result[str(key)] = _sanitize_memory(item, max_string=max_string)
        return result
    if isinstance(value, list):
        return [_sanitize_memory(item, max_string=max_string) for item in value]
    if isinstance(value, str) and len(value) > max_string:
        return value[:max_string] + "...[truncated]"
    return value


def _adapt_memory_target(value: Any, old_target: str, new_target: str) -> Any:
    old_host = urlsplit(str(old_target or "")).hostname
    new_host = urlsplit(str(new_target or "")).hostname
    if not old_host or not new_host or old_host == new_host:
        return value
    if isinstance(value, dict):
        return {
            key: _adapt_memory_target(item, old_target, new_target)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_adapt_memory_target(item, old_target, new_target) for item in value]
    if isinstance(value, str):
        return value.replace(old_host, new_host)
    return value
