"""Paired mechanism evaluation, distinct seeds from development tests.

The fixed scripted policy cannot establish real-model solving improvements.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from ctf_agent.progress import information_signature
from helpers import control_replay


def test_paired_decision_control_report(tmp_path, monkeypatch):
    # Identical system prompt strategy on both sides: isolate state/control
    # changes rather than compare two prompt-writing strategies.
    monkeypatch.setattr("ctf_agent.core.prime_minister.DECISION_CONTROL_SYSTEM", "")
    cases = []
    for seed in (137503, 216091, 538147):
        for scenario in ("inspection", "stagnation", "negative"):
            for enabled in (False, True):
                runner, board, script, _, platform = control_replay(
                    tmp_path / f"{seed}-{scenario}-{enabled}",
                    enabled=enabled, scenario=scenario, seed=seed,
                )
                try:
                    outcome = runner.run()
                    totals = board.usage_totals(runner.run_id)
                    signatures = [
                        information_signature(tool, result)
                        for tool, _arguments, result in board.progress_actions(runner.run_id)
                    ]
                    seen = set()
                    idle = 0
                    for signature in signatures:
                        if signature is None or signature in seen:
                            idle += 1
                        if signature:
                            seen.add(signature)
                    events = board.list_events(runner.run_id, limit=1000)
                    inspections = [event for event in events if event.type == "inspection_result"]
                    inspection_ranges = [
                        (item.payload["artifact_id"], item.payload["offset_bytes"],
                         item.payload.get("limit_bytes"))
                        for item in inspections
                    ]
                    cases.append({
                        "seed": seed, "scenario": scenario, "enabled": enabled,
                        "model": "fixed-script", "status": outcome.status,
                        "reason": outcome.reason,
                        "official_new_flags": outcome.accepted_new_flags,
                        "accepted_receipts": sum(
                            item["status"] == "accepted" for item in platform.submissions
                        ),
                        "model_calls": totals.calls, "estimated_tokens": totals.total_tokens,
                        "model_cost": totals.cost_estimate, "tool_calls": outcome.tool_calls,
                        "uninformative_tool_calls": idle,
                        "repeated_inspections": len(inspection_ranges) - len(set(inspection_ranges)),
                        "cached_inspections": sum(bool(item.payload.get("cached")) for item in inspections),
                        "recoveries": sum(event.type == "decision_control_recovery" for event in events),
                    })
                finally:
                    board.close()
    groups = {}
    for enabled in (False, True):
        rows = [item for item in cases if item["enabled"] == enabled]
        groups["control" if enabled else "baseline"] = {
            "cases": len(rows),
            "official_completions": sum(item["status"] == "completed" for item in rows),
            "model_calls": sum(item["model_calls"] for item in rows),
            "estimated_tokens": sum(item["estimated_tokens"] for item in rows),
            "tool_calls": sum(item["tool_calls"] for item in rows),
            "uninformative_tool_calls": sum(item["uninformative_tool_calls"] for item in rows),
            "repeated_inspections": sum(item["repeated_inspections"] for item in rows),
            "failure_distribution": dict(Counter(
                item["reason"] for item in rows if item["status"] != "completed"
            )),
        }
    report = {
        "evaluation_kind": "synthetic mechanism replay; not real-model solving evaluation",
        "baseline": "current code with decision_control_enabled=false",
        "controls": {
            "policy": "identical fixed scripted choices; runtime IDs substituted only",
            "system_prompt_strategy": "identical; optional control appendix disabled in both arms",
            "budget": "identical", "scope": "identical", "network": "none",
            "tokens": "character estimates from ScriptedModelGateway, not provider billing",
            "seed_split": "development 23; evaluation 137503/216091/538147",
        },
        "aggregate": groups, "cases": cases,
    }
    destination = Path(os.environ.get("DECISION_CONTROL_REPORT", str(tmp_path / "comparison.json")))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(groups, ensure_ascii=False))
    assert groups["baseline"]["official_completions"] == 0
    assert groups["control"]["official_completions"] == 6
    assert all(item["status"] != "completed" for item in cases if item["scenario"] == "negative")
    assert all(item["recoveries"] <= 1 for item in cases)
    assert all(item["model_calls"] <= 50 and item["tool_calls"] <= 30 for item in cases)
