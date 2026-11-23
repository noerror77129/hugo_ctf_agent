"""Blackboard-owned persistence for quarantined and reviewed method versions."""
from __future__ import annotations

import json
from typing import Any

from ..errors import ConfigError
from ..ids import new_id
from ..jsonutil import canonical_json, sha256_hex
from ..timeutil import to_iso


class MemoryStore:
    def __init__(self, board: Any):
        self.board = board

    @staticmethod
    def _entry(row: Any) -> dict[str, Any]:
        result = dict(row)
        result["method"] = json.loads(result.pop("method_json"))
        result["validation_errors"] = json.loads(result.pop("validation_errors_json"))
        return result

    def get(self, memory_id: str) -> dict[str, Any]:
        with self.board.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM memory_entries WHERE memory_id = ?", (memory_id,)
            ).fetchone()
        if row is None:
            raise ConfigError("unknown memory ID")
        return self._entry(row)

    def entries(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.board.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_entries" + (" WHERE status = ?" if status else "")
                + " ORDER BY memory_id",
                (status,) if status else (),
            ).fetchall()
        return [self._entry(row) for row in rows]

    def sources(self, memory_id: str) -> list[dict[str, Any]]:
        with self.board.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_sources WHERE memory_id = ? ORDER BY run_id, evidence_id",
                (memory_id,),
            ).fetchall()
        return [
            {**dict(row), "provenance": json.loads(row["provenance_json"])}
            for row in rows
        ]

    def propose(
        self, run_id: str, method: dict[str, Any],
        sources: dict[str, dict[str, Any]], errors: list[str],
    ) -> str:
        encoded = canonical_json(method)
        fingerprint = sha256_hex(encoded)
        now = self.board.clock.now()
        with self.board.db.tx() as conn:
            self.board._require_run(conn, run_id)
            existing = conn.execute(
                "SELECT memory_id FROM memory_entries WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            memory_id = existing["memory_id"] if existing else new_id("memory")
            conn.execute(
                "INSERT OR IGNORE INTO memory_entries "
                "(memory_id, fingerprint, status, method_json, validation_errors_json, created_at, updated_at) "
                "VALUES (?, ?, 'quarantined', ?, ?, ?, ?)",
                (memory_id, fingerprint, encoded, canonical_json(errors), to_iso(now), to_iso(now)),
            )
            for evidence_id, provenance in sources.items():
                conn.execute(
                    "INSERT OR IGNORE INTO memory_sources VALUES (?, ?, ?, ?)",
                    (memory_id, run_id, evidence_id, canonical_json(provenance)),
                )
            self.board._append_event_conn(
                conn, run_id, "memory_candidate",
                {"memory_id": memory_id, "validation_errors": errors, "source_count": len(sources)}, now,
            )
        return memory_id

    def review(self, memory_id: str, status: str, reviewer: str, note: str) -> dict[str, Any]:
        if status not in {"published", "rejected", "retired"}:
            raise ConfigError("invalid memory lifecycle status")
        entry = self.get(memory_id)
        allowed = {
            "quarantined": {"published", "rejected"},
            "published": {"retired"},
            "rejected": set(),
            "retired": set(),
        }
        if status not in allowed[entry["status"]]:
            raise ConfigError("invalid memory lifecycle transition")
        now = self.board.clock.now()
        with self.board.db.tx() as conn:
            changed = conn.execute(
                "UPDATE memory_entries SET status = ?, revision = revision + 1, "
                "reviewed_by = ?, review_note = ?, updated_at = ? "
                "WHERE memory_id = ? AND status = ?",
                (status, reviewer, note, to_iso(now), memory_id, entry["status"]),
            ).rowcount
            if changed != 1:
                raise ConfigError("memory changed during review")
            runs = conn.execute(
                "SELECT DISTINCT run_id FROM memory_sources WHERE memory_id = ?", (memory_id,)
            ).fetchall()
            for row in runs:
                self.board._append_event_conn(
                    conn, row["run_id"], "memory_review",
                    {"memory_id": memory_id, "status": status,
                     "reviewer": reviewer, "revision": entry["revision"] + 1}, now,
                )
        return self.get(memory_id)

    def trial_state(self, run_id: str, memory_id: str) -> dict[str, Any]:
        with self.board.db.tx() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(tool_calls), 0) calls, "
                "COALESCE(SUM(elapsed_seconds), 0) seconds "
                "FROM memory_trials WHERE run_id = ? AND memory_id = ?",
                (run_id, memory_id),
            ).fetchone()
            disposition = conn.execute(
                "SELECT disposition FROM memory_decisions WHERE run_id = ? AND memory_id = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1", (run_id, memory_id),
            ).fetchone()
        return {**dict(row), "disposition": disposition["disposition"] if disposition else None}

    def trial_totals(self, run_id: str) -> tuple[int, float]:
        with self.board.db.tx() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(tool_calls), 0) calls, "
                "COALESCE(SUM(elapsed_seconds), 0) seconds FROM memory_trials WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        return int(row["calls"]), float(row["seconds"])

    def decision(self, run_id: str, decision: Any) -> None:
        with self.board.db.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO memory_decisions VALUES (?, ?, ?, ?, ?)",
                (run_id, decision.decision_id, decision.memory_id,
                 decision.memory_disposition, to_iso(self.board.clock.now())),
            )
            self.board._append_event_conn(
                conn, run_id, "memory_decision",
                {"memory_id": decision.memory_id, "disposition": decision.memory_disposition},
                self.board.clock.now(),
            )

    def trial(self, run_id: str, task_id: str, memory_id: str, calls: int,
              seconds: float, outcome: str) -> None:
        with self.board.db.tx() as conn:
            conn.execute(
                "INSERT INTO memory_trials VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(run_id, task_id) DO UPDATE SET "
                "tool_calls = excluded.tool_calls, elapsed_seconds = excluded.elapsed_seconds, "
                "outcome = excluded.outcome "
                "WHERE memory_trials.outcome = 'running' AND excluded.outcome != 'running'",
                (run_id, task_id, memory_id, calls, max(0.0, seconds), outcome,
                 to_iso(self.board.clock.now())),
            )
