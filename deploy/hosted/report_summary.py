#!/usr/bin/env python3
"""Print a compact, payload-free sanitized summary from blackboard.sqlite3 on hosted exit."""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path


def _elapsed_minutes(started: str | None, finished: str | None) -> float:
    if not started or not finished:
        return 0.0
    try:
        t0 = datetime.fromisoformat(started)
        t1 = datetime.fromisoformat(finished)
        return round(max(0.0, (t1 - t0).total_seconds()) / 60.0, 1)
    except ValueError:
        return 0.0


def summarize(db_path: Path) -> str:
    if not db_path.is_file():
        return f"[hosted-summary] database not found: {db_path}"
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        runs = conn.execute(
            "SELECT run_id, challenge_id, status, stop_reason, "
            "official_correct_flag_count, official_flag_count, started_at, finished_at "
            "FROM runs ORDER BY started_at"
        ).fetchall()
        if not runs:
            return "[hosted-summary] no runs recorded"

        by_challenge: dict[str, tuple[int, int]] = {}
        stop_reasons: Counter[str] = Counter()
        for _, cid, status, reason, corr, total, _, _ in runs:
            prev_c, prev_t = by_challenge.get(cid, (0, 0))
            by_challenge[cid] = (max(prev_c, int(corr or 0)), max(prev_t, int(total or 0)))
            stop_reasons[str(reason or status or "unknown")] += 1

        full = sum(1 for c, t in by_challenge.values() if t > 0 and c >= t)
        partial = sum(1 for c, t in by_challenge.values() if c > 0 and (t == 0 or c < t))
        zero = sum(1 for c, _ in by_challenge.values() if c == 0)
        total_flags = sum(c for c, _ in by_challenge.values())
        max_flags = sum(t for _, t in by_challenge.values())

        usage_rows = conn.execute(
            "SELECT role, alias, COUNT(*), COALESCE(SUM(prompt_tokens), 0), "
            "COALESCE(SUM(completion_tokens), 0) "
            "FROM usage GROUP BY role, alias ORDER BY SUM(prompt_tokens) DESC"
        ).fetchall()

        cache_by_role: dict[str, list[int]] = {}
        for (pj,) in conn.execute(
            "SELECT payload_json FROM events WHERE type='model_call_attempt'"
        ):
            try:
                d = json.loads(pj)
            except Exception:
                continue
            if d.get("error") is not None:
                continue
            role = str(d.get("role") or "unknown")
            pair = cache_by_role.setdefault(role, [0, 0])
            pair[0] += int(d.get("prompt_tokens") or 0)
            pair[1] += int(d.get("cached_tokens") or 0)

        ev_counts = dict(
            conn.execute(
                "SELECT type, COUNT(*) FROM events WHERE type IN ("
                "'slim_advisor_consulted','slim_advisor_failed',"
                "'slim_context_compressed','slim_platform_hint_fetched',"
                "'slim_submission_batch_capped','slim_submission_circuit_open'"
                ") GROUP BY type"
            ).fetchall()
        )

        tok_by_run = dict(
            conn.execute(
                "SELECT run_id, COALESCE(SUM(total_tokens), 0) FROM usage GROUP BY run_id"
            ).fetchall()
        )
        ranked = sorted(
            [
                (
                    _elapsed_minutes(st, fn),
                    cid,
                    str(reason or status),
                    f"{int(corr or 0)}/{int(tot or 0)}",
                    int(tok_by_run.get(rid, 0)),
                )
                for rid, cid, status, reason, corr, tot, st, fn in runs
            ],
            reverse=True,
        )[:10]

        lines = [
            "================ [HOSTED SANITIZED SUMMARY] ================",
            f"Challenges: {len(by_challenge)} (full={full}, partial={partial}, zero={zero}) | "
            f"Flags: {total_flags}/{max_flags} | Attempts: {len(runs)}",
            f"Stop reasons: {dict(stop_reasons)}",
            f"Control events: {ev_counts}",
            "Model usage by role:",
        ]
        grand_tokens = 0
        for role, alias, calls, p_tok, c_tok in usage_rows:
            grand_tokens += int(p_tok) + int(c_tok)
            p_sum, hit_sum = cache_by_role.get(role, [0, 0])
            ratio = f"{(hit_sum / p_sum):.1%}" if p_sum > 0 else "n/a"
            lines.append(
                f"  - {role} ({alias}): calls={calls}, prompt={p_tok:,}, "
                f"cached={hit_sum:,} ({ratio}), completion={c_tok:,}"
            )
        lines.append(f"Grand total tokens: {grand_tokens:,}")
        lines.append("Top-10 longest runs (min | cid | stop_reason | flags | tokens):")
        for mins, cid, reason, fl, toks in ranked:
            lines.append(f"  - {mins:5.1f}m | {cid} | {reason} | {fl} | {toks:,}")
        lines.append("============================================================")
        return "\n".join(lines)
    finally:
        conn.close()


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runs/hosted/blackboard.sqlite3")
    print(summarize(target), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
