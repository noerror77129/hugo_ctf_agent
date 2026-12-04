"""Read-only telemetry, usage/progress projection, and grouped diagnostics.

Single source of truth shared by ``ctf_agent/cli.py`` (``status`` / ``export``)
and ``scripts/run_summary.py``.  All queries operate on a read-only SQLite
connection, inspect actual tables/columns before reading (compatible with
legacy 15/16/23-table blackboards), and separate confirmed usage from
``reserved`` estimates and missing rows.
"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

from ..budget import active_elapsed
from ..contracts import (
    ActionStatus,
    Budget,
    BudgetState,
    Run,
    RunStatus,
    Scope,
    SubmissionStatus,
)
from ..errors import ConfigError
from ..redaction import redact_text, redact_url
from ..timeutil import from_iso, to_iso, utc_now
from .db import open_readonly

SUCCESS_USAGE_STATES = frozenset({"reported", "ok", "settled", "completed"})
DIRECT_HTTP_TOOLS = frozenset(
    {
        "http.request",
        "http.probe",
        "http.compare",
        "browser.act",
        "oob.listen",
        "http.probe_paths",
        "http.lfi_probe",
        "http.discover",
        "http.download",
        "web.log_poison",
        "target.exec",
        "pivot.http",
    }
)
ENTRY_SURFACE_TOOLS = frozenset(
    {
        "http.request",
        "http.probe",
        "http.compare",
        "browser.act",
        "oob.listen",
        "http.probe_paths",
        "http.lfi_probe",
        "http.discover",
        "http.download",
        "web.log_poison",
        "js.extract_endpoints",
        "surface.extract",
        "artifact.read",
    }
)
ABORT_STOP_REASONS = frozenset(
    {"contract_failed", "model_format_error", "progress_audit_refocus"}
)


def list_tables(conn: sqlite3.Connection) -> set[str]:
    return {
        str(row["name"])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {
        str(row["name"])
        for row in conn.execute(f"PRAGMA table_info({table})")
    }


def _json_dict(raw: Any) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _duration_seconds(start: str | None, end: str | None) -> float | None:
    if not start or not end:
        return None
    try:
        t0 = datetime.fromisoformat(start.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except ValueError:
        return None
    return round(max(0.0, (t1 - t0).total_seconds()), 2)


def _row_val(row: sqlite3.Row, key: str, default: Any = None) -> Any:
    return row[key] if key in row.keys() else default


def _config_group(config_path: str | None) -> str:
    if not config_path:
        return "unknown"
    name = Path(str(config_path)).name.strip()
    return name or "unknown"


# ---------------------------------------------------------------------------
# Shared usage & progress projections
# ---------------------------------------------------------------------------


def project_usage(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    tables: set[str] | None = None,
) -> dict[str, Any]:
    """Project model usage separating confirmed usage, reserved estimates, and missing rows."""
    present = tables if tables is not None else list_tables(conn)
    by_role: dict[str, dict[str, Any]] = {}
    error_codes: Counter[str] = Counter()

    total_calls = 0
    reported_calls = 0
    failed_calls = 0
    reserved_calls = 0
    unknown_state_calls = 0

    known_prompt = 0
    known_completion = 0
    known_total = 0
    reserved_estimated_tokens = 0
    missing_usage_rows = 0

    cost_estimate = 0.0
    cost_known_rows = 0
    total_latency_ms = 0
    latency_rows = 0

    if "usage" in present:
        cols = table_columns(conn, "usage")
        select_cols = [
            c
            for c in (
                "role",
                "state",
                "error_code",
                "prompt_tokens",
                "completion_tokens",
                "total_tokens",
                "latency_ms",
                "cost_estimate",
                "cost_known",
            )
            if c in cols
        ]
        sql = f"SELECT {', '.join(select_cols)} FROM usage WHERE run_id = ?"
        for u in conn.execute(sql, (run_id,)):
            role = str(_row_val(u, "role") or "unknown")
            state = str(_row_val(u, "state") or "").strip().lower()
            bucket = by_role.setdefault(
                role,
                {
                    "calls": 0,
                    "ok_calls": 0,
                    "reported_calls": 0,
                    "failed_calls": 0,
                    "reserved_calls": 0,
                    "unknown_state_calls": 0,
                    "error_calls": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "known_total_tokens": 0,
                    "reserved_estimated_tokens": 0,
                    "missing_usage_rows": 0,
                    "avg_latency_ms": None,
                    "total_latency_ms": 0,
                    "_latency_count": 0,
                },
            )
            bucket["calls"] += 1
            total_calls += 1

            if state in SUCCESS_USAGE_STATES:
                reported_calls += 1
                bucket["reported_calls"] += 1
                bucket["ok_calls"] += 1
            elif state == "failed":
                failed_calls += 1
                bucket["failed_calls"] += 1
                bucket["error_calls"] += 1
                err = _row_val(u, "error_code")
                if err:
                    error_codes[str(err)] += 1
            elif state == "reserved":
                reserved_calls += 1
                bucket["reserved_calls"] += 1
            else:
                unknown_state_calls += 1
                bucket["unknown_state_calls"] += 1
                bucket["error_calls"] += 1
                err = _row_val(u, "error_code")
                if err:
                    error_codes[str(err)] += 1

            raw_pt = _row_val(u, "prompt_tokens")
            raw_ct = _row_val(u, "completion_tokens")
            raw_tt = _row_val(u, "total_tokens")

            if state == "reserved":
                est = (
                    int(raw_tt)
                    if raw_tt is not None
                    else int(raw_pt or 0) + int(raw_ct or 0)
                )
                reserved_estimated_tokens += max(0, est)
                bucket["reserved_estimated_tokens"] += max(0, est)
            else:
                if raw_pt is None and raw_ct is None and raw_tt is None:
                    missing_usage_rows += 1
                    bucket["missing_usage_rows"] += 1
                else:
                    pt = int(raw_pt or 0)
                    ct = int(raw_ct or 0)
                    tt = int(raw_tt) if raw_tt is not None else (pt + ct)
                    known_prompt += pt
                    known_completion += ct
                    known_total += tt
                    bucket["prompt_tokens"] += pt
                    bucket["completion_tokens"] += ct
                    bucket["total_tokens"] += tt
                    bucket["known_total_tokens"] += tt

            lat = _row_val(u, "latency_ms")
            if lat is not None:
                lat_i = max(0, int(lat))
                total_latency_ms += lat_i
                latency_rows += 1
                bucket["total_latency_ms"] += lat_i
                bucket["_latency_count"] += 1

            if _row_val(u, "cost_known") and _row_val(u, "cost_estimate") is not None:
                cost_estimate += float(_row_val(u, "cost_estimate"))
                cost_known_rows += 1

        for bucket in by_role.values():
            cnt = bucket.pop("_latency_count")
            bucket["avg_latency_ms"] = (
                round(bucket["total_latency_ms"] / cnt, 1) if cnt else None
            )

    settled_non_reserved = total_calls - reserved_calls
    cost_coverage = (
        round(cost_known_rows / settled_non_reserved, 4)
        if settled_non_reserved > 0
        else None
    )
    return {
        "calls": total_calls,
        "ok_calls": reported_calls,
        "reported_calls": reported_calls,
        "failed_calls": failed_calls,
        "reserved_calls": reserved_calls,
        "unknown_state_calls": unknown_state_calls,
        "error_calls": failed_calls + unknown_state_calls,
        "prompt_tokens": known_prompt,
        "completion_tokens": known_completion,
        "total_tokens": known_total,
        "known_prompt_tokens": known_prompt,
        "known_completion_tokens": known_completion,
        "known_total_tokens": known_total,
        "reserved_estimated_tokens": reserved_estimated_tokens,
        "conservative_total_tokens": known_total + reserved_estimated_tokens,
        "missing_usage_rows": missing_usage_rows,
        "cost_known_rows": cost_known_rows,
        "cost_coverage_ratio": cost_coverage,
        "cost_estimate": round(cost_estimate, 6) if cost_known_rows > 0 else None,
        "total_latency_ms": total_latency_ms,
        "avg_latency_ms": round(total_latency_ms / latency_rows, 1) if latency_rows else None,
        "error_codes": dict(error_codes),
        "by_role": by_role,
    }


def project_progress(
    conn: sqlite3.Connection,
    run_row: sqlite3.Row,
    *,
    tables: set[str] | None = None,
) -> dict[str, Any]:
    """Project official cumulative progress separately from this run's submission receipts."""
    present = tables if tables is not None else list_tables(conn)
    run_id = str(run_row["run_id"])
    baseline = int(_row_val(run_row, "baseline_correct_flag_count") or 0)
    correct = int(_row_val(run_row, "official_correct_flag_count") or 0)
    total = int(_row_val(run_row, "official_flag_count") or 0)
    completed = bool(_row_val(run_row, "official_is_completed"))
    official_progress_delta = max(0, correct - baseline)

    submissions_by_status: Counter[str] = Counter()
    run_receipt_accepted_new = 0
    accepted_submission_count = 0
    first_accepted_at: str | None = None

    if "submissions" in present:
        cols = table_columns(conn, "submissions")
        select_cols = [
            c
            for c in ("status", "new_flag_count", "attempted_at", "created_at")
            if c in cols
        ]
        for s in conn.execute(
            f"SELECT {', '.join(select_cols)} FROM submissions WHERE run_id = ?",
            (run_id,),
        ):
            status = str(_row_val(s, "status") or "unknown")
            submissions_by_status[status] += 1
            run_receipt_accepted_new += max(0, int(_row_val(s, "new_flag_count") or 0))
            if status == SubmissionStatus.ACCEPTED.value:
                accepted_submission_count += 1
                ts = _row_val(s, "attempted_at") or _row_val(s, "created_at")
                if ts and (first_accepted_at is None or str(ts) < first_accepted_at):
                    first_accepted_at = str(ts)

    return {
        "baseline_correct": baseline,
        "correct": correct,
        "total": total,
        "completed": completed,
        "official_progress_delta": official_progress_delta,
        "run_receipt_accepted_new": run_receipt_accepted_new,
        "new_flags_submitted": run_receipt_accepted_new,
        "accepted_submission_count": accepted_submission_count,
        "submissions_by_status": dict(submissions_by_status),
        "first_accepted_at": first_accepted_at,
    }


# ---------------------------------------------------------------------------
# Read-only CLI status & export helpers
# ---------------------------------------------------------------------------


def _run_model_from_row(row: sqlite3.Row) -> Run:
    scope_dict = _json_dict(_row_val(row, "scope_json"))
    budget_dict = _json_dict(_row_val(row, "budget_json"))
    metadata = _json_dict(_row_val(row, "metadata_json"))
    try:
        scope = Scope.model_validate(scope_dict) if scope_dict else Scope.model_construct(scope_id="unknown", authorized=False)
    except Exception:
        scope = Scope.model_construct(
            scope_id=str(scope_dict.get("scope_id") or "unknown"),
            authorized=bool(scope_dict.get("authorized", False)),
        )
    try:
        budget = Budget.model_validate(budget_dict)
    except Exception:
        budget = Budget.model_construct(
            max_wall_seconds=budget_dict.get("max_wall_seconds"),
            flag_idle_seconds=budget_dict.get("flag_idle_seconds"),
            competition_deadline=from_iso(budget_dict.get("competition_deadline")),
            max_model_tokens=int(budget_dict.get("max_model_tokens") or 0),
            max_model_calls=int(budget_dict.get("max_model_calls") or 0),
            max_model_cost=budget_dict.get("max_model_cost"),
            max_tool_calls=int(budget_dict.get("max_tool_calls") or 0),
            max_tool_calls_per_task=int(budget_dict.get("max_tool_calls_per_task") or 0),
            max_submissions=int(budget_dict.get("max_submissions") or 0),
            max_inspect_decisions=int(budget_dict.get("max_inspect_decisions") or 0),
            max_decisions=int(budget_dict.get("max_decisions") or 0),
        )
    created_at = from_iso(_row_val(row, "created_at")) or utc_now()
    updated_at = from_iso(_row_val(row, "updated_at")) or created_at
    return Run.model_construct(
        run_id=str(row["run_id"]),
        challenge_id=str(_row_val(row, "challenge_id") or ""),
        instance_id=str(_row_val(row, "instance_id") or ""),
        platform=str(_row_val(row, "platform") or ""),
        goal=str(_row_val(row, "goal") or ""),
        target=_row_val(row, "target"),
        status=RunStatus(str(_row_val(row, "status") or "created")),
        scope=scope,
        budget=budget,
        baseline_correct_flag_count=int(_row_val(row, "baseline_correct_flag_count") or 0),
        official_flag_count=int(_row_val(row, "official_flag_count") or 0),
        official_correct_flag_count=int(_row_val(row, "official_correct_flag_count") or 0),
        official_is_completed=bool(_row_val(row, "official_is_completed")),
        carryover_run_id=_row_val(row, "carryover_run_id"),
        config_path=_row_val(row, "config_path"),
        metadata=metadata,
        created_at=created_at,
        updated_at=updated_at,
        started_at=from_iso(_row_val(row, "started_at")),
        paused_at=from_iso(_row_val(row, "paused_at")),
        paused_seconds=float(_row_val(row, "paused_seconds") or 0.0),
        finished_at=from_iso(_row_val(row, "finished_at")),
        stop_reason=_row_val(row, "stop_reason"),
    )


def _budget_state_readonly(
    conn: sqlite3.Connection,
    run: Run,
    usage: dict[str, Any],
    *,
    tables: set[str],
) -> BudgetState:
    now = utc_now()
    elapsed = active_elapsed(run, now)
    hard_remaining = (
        max(0.0, float(run.budget.max_wall_seconds) - elapsed)
        if run.budget.max_wall_seconds is not None
        else None
    )
    time_limits = [] if hard_remaining is None else [hard_remaining]
    idle_remaining = None
    last_progress = None
    competition_remaining = None
    anchor = None
    if "run_flag_clock" in tables:
        anchor = conn.execute(
            "SELECT * FROM run_flag_clock WHERE run_id = ?", (run.run_id,)
        ).fetchone()
    if run.budget.flag_idle_seconds is not None:
        anchor_elapsed = float(anchor["last_progress_elapsed"]) if anchor else 0.0
        last_progress = from_iso(anchor["last_progress_at"]) if anchor else None
        idle_remaining = max(
            0.0, run.budget.flag_idle_seconds - max(0.0, elapsed - anchor_elapsed)
        )
        time_limits.append(idle_remaining)
    if run.budget.competition_deadline is not None:
        competition_remaining = max(
            0.0, (run.budget.competition_deadline - now).total_seconds()
        )
        time_limits.append(competition_remaining)
    wall_remaining = min(time_limits) if time_limits else 0.0

    # Budget accounting stays conservative (includes reserved estimates).
    tokens_used = int(usage["conservative_total_tokens"])
    token_remaining = max(0, int(run.budget.max_model_tokens) - tokens_used)
    calls_remaining = max(0, int(run.budget.max_model_calls) - int(usage["calls"]))

    tool_calls_used = 0
    if "actions" in tables:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM actions WHERE run_id = ? AND status != ?",
            (run.run_id, ActionStatus.REJECTED.value),
        ).fetchone()
        tool_calls_used = int(row["n"]) if row else 0
    submissions_used = 0
    if "submissions" in tables:
        cols = table_columns(conn, "submissions")
        if "attempted_at" in cols:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM submissions WHERE run_id = ? AND attempted_at IS NOT NULL",
                (run.run_id,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM submissions WHERE run_id = ?",
                (run.run_id,),
            ).fetchone()
        submissions_used = int(row["n"]) if row else 0
    decisions_used = 0
    inspect_used = 0
    if "events" in tables:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND type = 'decision'",
            (run.run_id,),
        ).fetchone()
        decisions_used = int(row["n"]) if row else 0
        for ev in conn.execute(
            "SELECT payload_json FROM events WHERE run_id = ? AND type = 'decision'",
            (run.run_id,),
        ):
            if _json_dict(ev["payload_json"]).get("kind") == "inspect":
                inspect_used += 1

    cost_active = run.budget.max_model_cost is not None
    cost_remaining = None
    if cost_active and run.budget.max_model_cost is not None:
        cost_remaining = max(
            0.0, float(run.budget.max_model_cost) - float(usage["cost_estimate"] or 0.0)
        )

    exhausted_reason = None
    if wall_remaining <= 0:
        if competition_remaining is not None and competition_remaining <= 0:
            exhausted_reason = "competition_deadline"
        elif idle_remaining is not None and idle_remaining <= 0:
            exhausted_reason = "flag_idle_seconds"
        else:
            exhausted_reason = "max_wall_seconds"
    elif token_remaining <= 0:
        exhausted_reason = "max_model_tokens"
    elif calls_remaining <= 0:
        exhausted_reason = "max_model_calls"
    elif cost_remaining is not None and cost_remaining <= 0:
        exhausted_reason = "max_model_cost"
    elif max(0, int(run.budget.max_tool_calls) - tool_calls_used) <= 0:
        exhausted_reason = "max_tool_calls"
    elif max(0, int(run.budget.max_decisions) - decisions_used) <= 0:
        exhausted_reason = "max_decisions"

    return BudgetState(
        wall_seconds_remaining=round(wall_remaining, 2),
        hard_wall_seconds_remaining=(
            round(hard_remaining, 2) if hard_remaining is not None else None
        ),
        flag_idle_seconds_remaining=(
            round(idle_remaining, 2) if idle_remaining is not None else None
        ),
        competition_seconds_remaining=(
            round(competition_remaining, 2)
            if competition_remaining is not None
            else None
        ),
        last_flag_progress_at=last_progress,
        model_tokens_remaining=token_remaining,
        model_calls_remaining=calls_remaining,
        model_cost_remaining=(
            round(cost_remaining, 6) if cost_remaining is not None else None
        ),
        model_cost_known=(
            usage["cost_coverage_ratio"] == 1.0
            if usage["cost_coverage_ratio"] is not None
            else True
        ),
        model_cost_budget_active=cost_active,
        tool_calls_remaining=max(0, int(run.budget.max_tool_calls) - tool_calls_used),
        submissions_remaining=max(
            0, int(run.budget.max_submissions) - submissions_used
        ),
        inspect_decisions_remaining=max(
            0, int(run.budget.max_inspect_decisions) - inspect_used
        ),
        decisions_remaining=max(0, int(run.budget.max_decisions) - decisions_used),
        exhausted_reason=exhausted_reason,
    )


def project_status_readonly(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    tables: set[str] | None = None,
) -> dict[str, Any]:
    """Build CLI ``status`` / ``export`` summary payload strictly via read-only SQL."""
    present = tables if tables is not None else list_tables(conn)
    if "runs" not in present:
        raise ConfigError("runs table missing in blackboard")
    row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        raise ConfigError(f"unknown run: {run_id}")
    run = _run_model_from_row(row)
    usage = project_usage(conn, run_id, tables=present)
    progress = project_progress(conn, row, tables=present)
    budget = _budget_state_readonly(conn, run, usage, tables=present)

    # Full SQL counts (never capped at 1,000 rows).
    claims_by_status: Counter[str] = Counter()
    if "claims" in present:
        for r in conn.execute(
            "SELECT status, COUNT(*) AS n FROM claims WHERE run_id = ? GROUP BY status",
            (run_id,),
        ):
            claims_by_status[str(r["status"] or "unknown")] = int(r["n"])

    action_count = 0
    if "actions" in present:
        r = conn.execute(
            "SELECT COUNT(*) AS n FROM actions WHERE run_id = ?", (run_id,)
        ).fetchone()
        action_count = int(r["n"]) if r else 0

    submission_count = sum(progress["submissions_by_status"].values())
    rejections_by_reason: Counter[str] = Counter()
    if "events" in present:
        for ev in conn.execute(
            "SELECT payload_json FROM events WHERE run_id = ? AND type = 'action_rejected'",
            (run_id,),
        ):
            code = str(_json_dict(ev["payload_json"]).get("reason_code") or "unknown")
            rejections_by_reason[code] += 1

    known_tokens = int(usage["known_total_tokens"])
    return {
        "run_id": run.run_id,
        "challenge_id": run.challenge_id,
        "instance_id": run.instance_id,
        "platform": run.platform,
        "status": run.status.value,
        "stop_reason": run.stop_reason,
        "target": redact_url(run.target or ""),
        "official": {
            "flag_count": progress["total"],
            "correct_flag_count": progress["correct"],
            "is_completed": progress["completed"],
            "baseline_correct_flag_count": progress["baseline_correct"],
            "new_flags_this_run": progress["official_progress_delta"],
            "official_progress_delta": progress["official_progress_delta"],
            "run_receipt_accepted_new": progress["run_receipt_accepted_new"],
            "accepted_submission_count": progress["accepted_submission_count"],
        },
        "usage": {
            "calls": usage["calls"],
            "reported_calls": usage["reported_calls"],
            "failed_calls": usage["failed_calls"],
            "reserved_calls": usage["reserved_calls"],
            "unknown_state_calls": usage["unknown_state_calls"],
            "known_total_tokens": known_tokens,
            "reserved_estimated_tokens": usage["reserved_estimated_tokens"],
            "missing_usage_rows": usage["missing_usage_rows"],
            "cost_known_rows": usage["cost_known_rows"],
            "cost_coverage_ratio": usage["cost_coverage_ratio"],
            "cost_estimate": usage["cost_estimate"],
        },
        "economics": {
            "actions": action_count,
            "model_calls": usage["calls"],
            "model_tokens": known_tokens,
            "known_total_tokens": known_tokens,
            "reserved_estimated_tokens": usage["reserved_estimated_tokens"],
            "tokens_per_action": (
                round(known_tokens / action_count, 1) if action_count else None
            ),
        },
        "budget": budget.model_dump(mode="json"),
        "timing_policy": {
            "max_wall_seconds": run.budget.max_wall_seconds,
            "flag_idle_seconds": run.budget.flag_idle_seconds,
            "competition_deadline": (
                to_iso(run.budget.competition_deadline)
                if run.budget.competition_deadline
                else None
            ),
        },
        "counts": {
            "claims_verified": int(claims_by_status.get("verified", 0)),
            "claims_observed": int(claims_by_status.get("observed", 0)),
            "claims_hypothesis": int(claims_by_status.get("hypothesis", 0)),
            "claims_total": sum(claims_by_status.values()),
            "actions": action_count,
            "submissions": submission_count,
            "recorded_action_rejections_by_reason": dict(rejections_by_reason),
        },
        "created_at": to_iso(run.created_at),
        "updated_at": to_iso(run.updated_at),
    }


def read_export_rows(
    conn: sqlite3.Connection, run_id: str, *, tables: set[str] | None = None
) -> dict[str, list[dict[str, Any]]]:
    """Read redacted export rows for ``events``, ``claims``, ``submissions``, ``artifacts``."""
    present = tables if tables is not None else list_tables(conn)
    events_out: list[dict[str, Any]] = []
    if "events" in present:
        for ev in conn.execute(
            "SELECT event_id, seq, type, payload_json, created_at FROM events WHERE run_id = ? ORDER BY seq",
            (run_id,),
        ):
            events_out.append(
                {
                    "event_id": ev["event_id"],
                    "seq": ev["seq"],
                    "type": ev["type"],
                    "payload": _json_dict(ev["payload_json"]),
                    "created_at": ev["created_at"],
                }
            )

    claims_out: list[dict[str, Any]] = []
    if "claims" in present:
        cols = table_columns(conn, "claims")
        for cl in conn.execute(
            "SELECT * FROM claims WHERE run_id = ? ORDER BY created_at", (run_id,)
        ):
            item = {k: cl[k] for k in cols}
            if "evidence_refs_json" in item:
                try:
                    item["evidence_refs"] = json.loads(item.pop("evidence_refs_json") or "[]")
                except (ValueError, TypeError):
                    item["evidence_refs"] = []
            item["text"] = redact_text(str(item.get("text") or ""))
            item["quoted_value"] = "<redacted>" if item.get("quoted_value") else None
            claims_out.append(item)

    submissions_out: list[dict[str, Any]] = []
    if "submissions" in present:
        for sub in conn.execute(
            "SELECT * FROM submissions WHERE run_id = ? ORDER BY created_at", (run_id,)
        ):
            submissions_out.append(
                {
                    "submission_id": _row_val(sub, "submission_id"),
                    "candidate_id": _row_val(sub, "candidate_id"),
                    "status": _row_val(sub, "status"),
                    "new_flag_count": _row_val(sub, "new_flag_count"),
                    "request_id": _row_val(sub, "request_id"),
                    "raw_status_code": _row_val(sub, "raw_status_code"),
                    "error_code": _row_val(sub, "error_code"),
                    "created_at": str(_row_val(sub, "created_at")),
                }
            )

    artifacts_out: list[dict[str, Any]] = []
    if "artifacts" in present:
        art_cols = table_columns(conn, "artifacts")
        art_order = "collected_at" if "collected_at" in art_cols else ("created_at" if "created_at" in art_cols else "artifact_id")
        for art in conn.execute(
            f"SELECT * FROM artifacts WHERE run_id = ? ORDER BY {art_order}", (run_id,)
        ):
            artifacts_out.append(
                {
                    "artifact_id": _row_val(art, "artifact_id"),
                    "source_tool": _row_val(art, "source_tool"),
                    "observation_source": _row_val(art, "observation_source"),
                    "media_type": _row_val(art, "media_type"),
                    "size_bytes": _row_val(art, "size_bytes"),
                    "sha256": _row_val(art, "sha256"),
                    "raw_complete": bool(_row_val(art, "raw_complete")),
                    "truncated": bool(_row_val(art, "truncated")),
                }
            )

    return {
        "events": events_out,
        "claims": claims_out,
        "submissions": submissions_out,
        "artifacts": artifacts_out,
    }


# ---------------------------------------------------------------------------
# Sanitized telemetry summary & 8 same-unit health ratios
# ---------------------------------------------------------------------------


def summarize_run(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    tables: set[str] | None = None,
    registered_tool_count: int | None = None,
) -> dict[str, Any]:
    """Return a strictly sanitized structural telemetry dict (with 8 health ratios) for one run."""
    present = tables if tables is not None else list_tables(conn)
    run_cols = table_columns(conn, "runs")
    select_cols = [
        c
        for c in (
            "run_id",
            "challenge_id",
            "platform",
            "status",
            "stop_reason",
            "config_path",
            "baseline_correct_flag_count",
            "official_correct_flag_count",
            "official_flag_count",
            "official_is_completed",
            "created_at",
            "started_at",
            "updated_at",
            "finished_at",
        )
        if c in run_cols
    ]
    row = conn.execute(
        f"SELECT {', '.join(select_cols)} FROM runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        raise KeyError(f"run not found: {run_id}")

    end_ts = _row_val(row, "finished_at") or _row_val(row, "updated_at")
    start_ts = _row_val(row, "started_at") or _row_val(row, "created_at")
    duration_s = _duration_seconds(start_ts, end_ts)
    is_finished = _row_val(row, "finished_at") is not None

    usage = project_usage(conn, run_id, tables=present)
    progress = project_progress(conn, row, tables=present)

    # Tool actions (no arguments, URLs, commands, or previews).
    tools: dict[str, dict[str, Any]] = {}
    total_actions = 0
    direct_http_actions = 0
    broker_connections_max = 0
    post_flag_total = 0
    post_flag_entry_surface = 0
    first_accepted_at = progress["first_accepted_at"]

    if "actions" in present:
        act_cols = table_columns(conn, "actions")
        sel = [
            c
            for c in ("tool_id", "status", "failure_class", "result_json", "created_at")
            if c in act_cols
        ]
        for a in conn.execute(
            f"SELECT {', '.join(sel)} FROM actions WHERE run_id = ?",
            (run_id,),
        ):
            total_actions += 1
            tool_id = str(_row_val(a, "tool_id") or "unknown")
            entry = tools.setdefault(
                tool_id,
                {
                    "total": 0,
                    "action_statuses": Counter(),
                    "result_statuses": Counter(),
                    "error_codes": Counter(),
                    "failure_classes": Counter(),
                },
            )
            entry["total"] += 1
            entry["action_statuses"][str(_row_val(a, "status") or "unknown")] += 1
            fc = _row_val(a, "failure_class")
            if fc:
                entry["failure_classes"][str(fc)] += 1
            res = _json_dict(_row_val(a, "result_json"))
            if res.get("status"):
                entry["result_statuses"][str(res["status"])] += 1
            if res.get("error_code"):
                entry["error_codes"][str(res["error_code"])] += 1
            if tool_id in DIRECT_HTTP_TOOLS:
                direct_http_actions += 1
            meta = res.get("metadata") if isinstance(res.get("metadata"), dict) else {}
            broker_meta = meta.get("broker") if isinstance(meta.get("broker"), dict) else {}
            if isinstance(broker_meta.get("connections_opened"), int):
                broker_connections_max = max(
                    broker_connections_max, int(broker_meta["connections_opened"])
                )
            created_at = _row_val(a, "created_at")
            if first_accepted_at and created_at and str(created_at) >= first_accepted_at:
                post_flag_total += 1
                if tool_id in ENTRY_SURFACE_TOOLS:
                    post_flag_entry_surface += 1

    tools_clean = {
        tid: {
            "total": data["total"],
            "action_statuses": dict(data["action_statuses"]),
            "result_statuses": dict(data["result_statuses"]),
            "error_codes": dict(data["error_codes"]),
            "failure_classes": dict(data["failure_classes"]),
        }
        for tid, data in sorted(
            tools.items(), key=lambda kv: (-kv[1]["total"], kv[0])
        )
    }

    # Tasks & contracts
    task_statuses: Counter[str] = Counter()
    task_stop_reasons: Counter[str] = Counter()
    task_total = 0
    aborted_tasks = 0
    format_error_tasks = 0
    if "tasks" in present:
        for t in conn.execute(
            "SELECT status, stop_reason FROM tasks WHERE run_id = ?", (run_id,)
        ):
            task_total += 1
            task_statuses[str(t["status"] or "unknown")] += 1
            sr = str(t["stop_reason"] or "")
            if sr:
                task_stop_reasons[sr] += 1
            if sr in ABORT_STOP_REASONS:
                aborted_tasks += 1
            if sr == "model_format_error":
                format_error_tasks += 1

    contract_total = 0
    contract_complete = 0
    contract_failure_classes: Counter[str] = Counter()
    contract_missing_kinds: Counter[str] = Counter()
    if "task_contracts" in present:
        for tc in conn.execute(
            "SELECT result_json FROM task_contracts WHERE run_id = ?", (run_id,)
        ):
            contract_total += 1
            payload = _json_dict(tc["result_json"])
            if payload.get("complete"):
                contract_complete += 1
            else:
                fc = str(payload.get("failure_class") or "unknown")
                contract_failure_classes[fc] += 1
                for item in payload.get("missing") or []:
                    text = str(item)
                    if text.startswith("fact_kind=") or text in {
                        "raw_complete",
                        "marker",
                        "evidence",
                        "source",
                    }:
                        contract_missing_kinds[text] += 1
                    else:
                        contract_missing_kinds[text.split("=", 1)[0][:32]] += 1

    # Events
    event_counts: Counter[str] = Counter()
    branches_by_role: Counter[str] = Counter()
    branches_by_face: Counter[str] = Counter()
    invalidation_reasons: Counter[str] = Counter()
    action_reject_codes: Counter[str] = Counter()
    decision_reject_codes: Counter[str] = Counter()
    intent_reject_count = 0
    format_error_events = 0
    if "events" in present:
        for ev in conn.execute(
            "SELECT type, payload_json FROM events WHERE run_id = ? ORDER BY seq",
            (run_id,),
        ):
            etype = str(ev["type"] or "unknown")
            event_counts[etype] += 1
            payload = _json_dict(ev["payload_json"])
            if etype == "branch_scheduled":
                branches_by_role[str(payload.get("role") or "unknown")] += 1
                face = payload.get("coverage_face")
                if face:
                    branches_by_face[str(face)] += 1
            elif etype == "round_plan_invalidated":
                reason = str(payload.get("reason") or "unknown")[:80]
                invalidation_reasons[reason] += 1
            elif etype == "action_rejected":
                code = str(payload.get("reason_code") or "unknown")
                action_reject_codes[code] += 1
            elif etype == "decision_rejected":
                code = str(payload.get("reason_code") or "unknown")
                decision_reject_codes[code] += 1
            elif etype == "intent_rejected":
                intent_reject_count += 1
            elif etype == "executor_model_format_error":
                format_error_events += 1

    # Facts & assets counts
    facts_by_kind_status: dict[str, dict[str, int]] = {}
    if "facts" in present:
        for f in conn.execute(
            "SELECT kind, status, COUNT(*) AS c FROM facts WHERE run_id = ? GROUP BY kind, status",
            (run_id,),
        ):
            kind = str(f["kind"] or "unknown")
            facts_by_kind_status.setdefault(kind, {})[str(f["status"] or "unknown")] = int(
                f["c"]
            )

    assets_by_kind_status: dict[str, dict[str, int]] = {}
    if "assets" in present:
        for a in conn.execute(
            "SELECT kind, status, COUNT(*) AS c FROM assets WHERE run_id = ? GROUP BY kind, status",
            (run_id,),
        ):
            kind = str(a["kind"] or "unknown")
            assets_by_kind_status.setdefault(kind, {})[str(a["status"] or "unknown")] = int(
                a["c"]
            )

    # 8 same-unit health ratios
    agent_calls = int(
        (usage["by_role"].get("executor") or {}).get("calls")
        or (usage["by_role"].get("agent") or {}).get("calls")
        or usage["calls"]
    )
    target_interactions = broker_connections_max + direct_http_actions
    effective_new_flags = max(
        int(progress["official_progress_delta"]),
        int(progress["run_receipt_accepted_new"]),
    )
    used_tool_count = len(tools_clean)
    tool_idle_rate = (
        round(max(0, registered_tool_count - used_tool_count) / registered_tool_count, 4)
        if registered_tool_count and registered_tool_count > 0
        else None
    )
    health_ratios = {
        "model_wall_ratio": (
            round((usage["total_latency_ms"] / 1000.0) / duration_s, 4)
            if duration_s and duration_s > 0
            else None
        ),
        "target_interactions_per_call": (
            round(target_interactions / agent_calls, 3) if agent_calls > 0 else None
        ),
        "actions_per_call": (
            round(total_actions / agent_calls, 3) if agent_calls > 0 else None
        ),
        "calls_per_new_flag": (
            round(usage["calls"] / effective_new_flags, 2)
            if effective_new_flags > 0
            else None
        ),
        "task_abort_rate": (
            round(aborted_tasks / task_total, 4) if task_total > 0 else None
        ),
        "format_error_call_rate": (
            round(format_error_events / usage["calls"], 4)
            if usage["calls"] > 0
            else None
        ),
        "format_error_task_rate": (
            round(format_error_tasks / task_total, 4) if task_total > 0 else None
        ),
        "tool_idle_rate": tool_idle_rate,
        "used_tool_count": used_tool_count,
        "post_flag_surface_gravity": (
            round(post_flag_entry_surface / post_flag_total, 4)
            if post_flag_total > 0
            else None
        ),
        "official_flag_rate": (
            round(progress["official_progress_delta"] / progress["total"], 4)
            if progress["total"] > 0
            else None
        ),
        "target_interactions": target_interactions,
        "broker_connections": broker_connections_max,
        "direct_http_actions": direct_http_actions,
        "post_flag_actions": post_flag_total,
    }

    return {
        "schema_version": 2,
        "run_id": row["run_id"],
        "challenge_id": _row_val(row, "challenge_id"),
        "platform": _row_val(row, "platform"),
        "config_group": _config_group(_row_val(row, "config_path")),
        "schema_table_count": len(present),
        "status": _row_val(row, "status"),
        "is_finished": is_finished,
        "stop_reason": _row_val(row, "stop_reason"),
        "created_at": _row_val(row, "created_at"),
        "finished_or_updated_at": end_ts,
        "duration_seconds": duration_s,
        "official_progress": {
            "baseline_correct": progress["baseline_correct"],
            "correct": progress["correct"],
            "total": progress["total"],
            "completed": progress["completed"],
            "official_progress_delta": progress["official_progress_delta"],
            "run_receipt_accepted_new": progress["run_receipt_accepted_new"],
            "new_flags_submitted": progress["new_flags_submitted"],
            "accepted_submission_count": progress["accepted_submission_count"],
        },
        "usage": usage,
        "tasks": {
            "total": task_total,
            "aborted": aborted_tasks,
            "format_error_tasks": format_error_tasks,
            "statuses": dict(task_statuses),
            "stop_reasons": dict(task_stop_reasons),
            "contracts": {
                "total": contract_total,
                "complete": contract_complete,
                "failed": contract_total - contract_complete,
                "failure_classes": dict(contract_failure_classes),
                "missing_kinds": dict(contract_missing_kinds),
            },
        },
        "planning_and_policy": {
            "round_plans": int(event_counts.get("round_plan", 0)),
            "branches_scheduled": int(event_counts.get("branch_scheduled", 0)),
            "branches_by_role": dict(branches_by_role),
            "branches_by_face": dict(branches_by_face),
            "round_plan_invalidations": int(
                event_counts.get("round_plan_invalidated", 0)
            ),
            "invalidation_reasons": dict(invalidation_reasons),
            "action_rejected_codes": dict(action_reject_codes),
            "decision_rejected_codes": dict(decision_reject_codes),
            "intent_rejected": intent_reject_count,
            "executor_format_errors": format_error_events,
        },
        "actions": {
            "total": total_actions,
            "by_tool": tools_clean,
        },
        "health_ratios": health_ratios,
        "facts": facts_by_kind_status,
        "assets": assets_by_kind_status,
        "submissions": progress["submissions_by_status"],
    }


def list_run_ids(
    conn: sqlite3.Connection,
    *,
    latest: int | None = 5,
    challenge_id: str | None = None,
) -> list[str]:
    params: list[Any] = []
    sql = "SELECT run_id FROM runs"
    if challenge_id:
        sql += " WHERE challenge_id = ?"
        params.append(challenge_id)
    sql += " ORDER BY created_at DESC"
    if latest is not None:
        sql += " LIMIT ?"
        params.append(max(1, int(latest)))
    rows = conn.execute(sql, params).fetchall()
    return [str(r["run_id"]) for r in rows]


def _median_or_none(values: list[float]) -> float | None:
    return round(float(median(values)), 4) if values else None


def aggregate_groups(
    summaries: list[dict[str, Any]],
    *,
    group_by: str = "config",
    registered_tool_count: int | None = None,
) -> list[dict[str, Any]]:
    """Group run summaries by config/schema era, keeping unfinished runs out of finished denominators."""
    buckets: dict[str, list[dict[str, Any]]] = {}
    for item in summaries:
        if group_by == "config":
            key = f"{item.get('config_group', 'unknown')}|tables={item.get('schema_table_count', 0)}"
        else:
            key = "all"
        buckets.setdefault(key, []).append(item)

    groups: list[dict[str, Any]] = []
    for key, items in sorted(buckets.items()):
        finished = [x for x in items if x.get("is_finished")]
        unfinished = [x for x in items if not x.get("is_finished")]
        denom = finished  # never mix unfinished running samples into finished denominators

        total_calls = sum(int(x["usage"]["calls"]) for x in denom)
        reported_calls = sum(int(x["usage"]["reported_calls"]) for x in denom)
        failed_calls = sum(int(x["usage"]["failed_calls"]) for x in denom)
        reserved_calls = sum(int(x["usage"]["reserved_calls"]) for x in denom)
        known_tokens = sum(int(x["usage"]["known_total_tokens"]) for x in denom)
        reserved_tokens = sum(int(x["usage"]["reserved_estimated_tokens"]) for x in denom)
        total_actions = sum(int(x["actions"]["total"]) for x in denom)
        total_tasks = sum(int(x["tasks"]["total"]) for x in denom)
        aborted_tasks = sum(int(x["tasks"]["aborted"]) for x in denom)
        fmt_events = sum(int(x["planning_and_policy"]["executor_format_errors"]) for x in denom)
        fmt_tasks = sum(int(x["tasks"]["format_error_tasks"]) for x in denom)
        total_interactions = sum(int(x["health_ratios"]["target_interactions"]) for x in denom)
        agent_calls = sum(
            int(
                (x["usage"]["by_role"].get("executor") or {}).get("calls")
                or (x["usage"]["by_role"].get("agent") or {}).get("calls")
                or x["usage"]["calls"]
            )
            for x in denom
        )
        new_flags = sum(
            max(
                int(x["official_progress"]["official_progress_delta"]),
                int(x["official_progress"]["run_receipt_accepted_new"]),
            )
            for x in denom
        )
        used_tools = sorted(
            {tid for x in denom for tid in x["actions"]["by_tool"].keys()}
        )
        tool_idle_rate = (
            round(
                max(0, registered_tool_count - len(used_tools)) / registered_tool_count,
                4,
            )
            if registered_tool_count and registered_tool_count > 0
            else None
        )

        wall_ratios = [
            float(x["health_ratios"]["model_wall_ratio"])
            for x in denom
            if x["health_ratios"]["model_wall_ratio"] is not None
        ]
        gravity_vals = [
            float(x["health_ratios"]["post_flag_surface_gravity"])
            for x in denom
            if x["health_ratios"]["post_flag_surface_gravity"] is not None
        ]
        flag_rates = [
            float(x["health_ratios"]["official_flag_rate"])
            for x in denom
            if x["health_ratios"]["official_flag_rate"] is not None
        ]
        groups.append(
            {
                "group": key,
                "runs_total": len(items),
                "runs_finished": len(finished),
                "runs_unfinished": len(unfinished),
                "unfinished_run_ids": [x["run_id"] for x in unfinished],
                "usage": {
                    "calls": total_calls,
                    "reported_calls": reported_calls,
                    "failed_calls": failed_calls,
                    "reserved_calls": reserved_calls,
                    "known_total_tokens": known_tokens,
                    "reserved_estimated_tokens": reserved_tokens,
                },
                "ratios": {
                    "model_wall_ratio_median": _median_or_none(wall_ratios),
                    "target_interactions_per_call": (
                        round(total_interactions / agent_calls, 3)
                        if agent_calls > 0
                        else None
                    ),
                    "actions_per_call": (
                        round(total_actions / agent_calls, 3)
                        if agent_calls > 0
                        else None
                    ),
                    "calls_per_new_flag": (
                        round(total_calls / new_flags, 2) if new_flags > 0 else None
                    ),
                    "task_abort_rate": (
                        round(aborted_tasks / total_tasks, 4) if total_tasks > 0 else None
                    ),
                    "format_error_call_rate": (
                        round(fmt_events / total_calls, 4) if total_calls > 0 else None
                    ),
                    "format_error_task_rate": (
                        round(fmt_tasks / total_tasks, 4) if total_tasks > 0 else None
                    ),
                    "tool_idle_rate": tool_idle_rate,
                    "used_tool_count": len(used_tools),
                    "post_flag_surface_gravity_median": _median_or_none(gravity_vals),
                    "official_flag_rate_median": _median_or_none(flag_rates),
                },
                "new_flags_total": new_flags,
            }
        )
    return groups


__all__ = [
    "SUCCESS_USAGE_STATES",
    "aggregate_groups",
    "list_run_ids",
    "list_tables",
    "open_readonly",
    "project_progress",
    "project_status_readonly",
    "project_usage",
    "read_export_rows",
    "summarize_run",
    "table_columns",
]
