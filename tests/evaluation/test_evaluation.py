"""Offline fixture-suite evaluation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctf_agent.evaluation import run_suite


pytestmark = pytest.mark.evaluation

SUITE = Path(__file__).resolve().parents[1] / "fixtures" / "m0_suite"


def test_m0_suite_runs_offline_and_reports_assertions(tmp_path: Path):
    out = tmp_path / "report.json"
    report = run_suite(SUITE, out)
    assert out.is_file()
    assert report["passed"] is True, json.dumps(report, ensure_ascii=False, indent=2)
    assert len(report["cases"]) >= 6
    names = {case["name"] for case in report["cases"]}
    assert "accept-direct" in names
    assert "truncated-not-scanned" in names
    assert "echo-suppressed" in names
    assert all(case["passed"] for case in report["cases"])
    # The report must not contain raw flag values.
    text = out.read_text(encoding="utf-8")
    assert "flag{eval-accepted}" not in text
    assert "flag{eval-truncated}" not in text
