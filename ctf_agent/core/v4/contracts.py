"""Data contracts and role policies for the V4 Orchestrator + Worker runtime."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

ROLE_TOOL_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "recon_web": (
        "browser.act",
        "http.request",
        "http.probe",
        "workbench.run",
        "workspace.inspect",
        "artifact.read",
        "knowledge",
    ),
    "recon_whitebox": (
        "workspace.inspect",
        "workbench.run",
        "artifact.read",
        "http.request",
        "knowledge",
    ),
    "recon_offline": (
        "workspace.inspect",
        "workbench.run",
        "artifact.read",
        "knowledge",
    ),
    "exploit_web": (
        "http.request",
        "http.compare",
        "workbench.run",
        "browser.act",
        "oob.listen",
        "artifact.read",
        "knowledge",
    ),
    "exploit_verify": (
        "workbench.run",
        "http.request",
        "http.compare",
        "workspace.inspect",
        "session.pty",
        "oob.listen",
        "artifact.read",
        "knowledge",
    ),
    "exploit_binary": (
        "workbench.run",
        "session.pty",
        "workspace.inspect",
        "artifact.read",
        "knowledge",
    ),
    "chain_pivot": (
        "workbench.run",
        "session.pty",
        "ssh.exec",
        "http.request",
        "artifact.read",
        "knowledge",
    ),
    "synthesis_deep": (
        "workbench.run",
        "http.request",
        "http.compare",
        "workspace.inspect",
        "browser.act",
        "oob.listen",
        "artifact.read",
        "knowledge",
    ),
}

VALID_WORKER_ROLES = frozenset(ROLE_TOOL_ALLOWLIST.keys())


@dataclass
class MissionBrief:
    worker_id: str
    role: str
    category: str
    objective: str
    hypothesis_id: str = ""
    target_focus: list[str] = field(default_factory=list)
    skill_names: list[str] = field(default_factory=list)
    kb_hints: list[str] = field(default_factory=list)
    artifact_focus: list[str] = field(default_factory=list)
    max_steps: int = 18
    model_tier: str = "fast"  # "fast" | "deep"
    wave: int = 1


@dataclass
class WorkerReport:
    worker_id: str
    role: str
    hypothesis_id: str
    status: str  # completed | solved | step_budget | cancelled | budget_exhausted | error
    steps: int
    tool_calls: int
    accepted_new_flags: int = 0
    summary: str = ""
    confirmed_facts: list[str] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)
    footholds: list[dict[str, Any]] = field(default_factory=list)
    scripts_created: list[str] = field(default_factory=list)
    tried_vectors: list[str] = field(default_factory=list)
    next_leads: list[str] = field(default_factory=list)
    error_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "role": self.role,
            "hypothesis_id": self.hypothesis_id,
            "status": self.status,
            "steps": self.steps,
            "tool_calls": self.tool_calls,
            "accepted_new_flags": self.accepted_new_flags,
            "summary": self.summary,
            "confirmed_facts": list(self.confirmed_facts),
            "anomalies": list(self.anomalies),
            "footholds": list(self.footholds),
            "scripts_created": list(self.scripts_created),
            "tried_vectors": list(self.tried_vectors),
            "next_leads": list(self.next_leads),
            "error_reason": self.error_reason,
        }


@dataclass
class OrchestratorPlan:
    action: str  # "dispatch" | "stop"
    rationale: str = ""
    stop_reason: str = ""
    missions: list[MissionBrief] = field(default_factory=list)


@dataclass
class V4Deps:
    blackboard: Any
    catalog: Any
    models: Any
    platform: Any | None
    scope_checker: Any
    extractor: Any
    submitter: Any | None
    config: Any
    cleanup: Callable[[], None] | None = None
    initial_role: str = "executor"
    orchestrator_role: str | None = None
    thinking_role: str | None = None
    sleep_fn: Callable[[float], None] = time.sleep
    budget_extension_gate: Callable[[], bool] | None = None
