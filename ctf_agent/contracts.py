"""Versioned data contracts shared by every module.

The database stores the JSON form of these models.  Models are strict about
unknown fields at module boundaries; the one exception is model-generated
decisions, which are validated by the same contract after parsing.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .timeutil import utc_now


SCHEMA_VERSION = 1


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)


class DecisionKind(str, Enum):
    ACT = "act"
    INSPECT = "inspect"
    FINISH = "finish"


class RunStatus(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    EXHAUSTED = "exhausted"
    BLOCKED = "blocked"
    FAILED = "failed"
    STOPPED = "stopped"


TERMINAL_RUN_STATUSES = {
    RunStatus.COMPLETED,
    RunStatus.EXHAUSTED,
    RunStatus.BLOCKED,
    RunStatus.FAILED,
    RunStatus.STOPPED,
}


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    OBSERVED = "observed"
    ASSESSED = "assessed"
    REJECTED = "rejected"
    OUTCOME_UNKNOWN = "outcome_unknown"


class ObservationSource(str, Enum):
    TARGET_DIRECT = "target_direct"
    TARGET_SCRIPT = "target_script"
    ARTIFACT = "artifact"
    MODEL_TEXT = "model_text"
    LOCAL_DERIVATION = "local_derivation"


class ClaimStatus(str, Enum):
    HYPOTHESIS = "hypothesis"
    OBSERVED = "observed"
    VERIFIED = "verified"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class ClaimStrength(str, Enum):
    NONE = "none"
    WEAK = "weak"
    STRONG = "strong"


class FactKind(str, Enum):
    """Typed engagement facts (Sapper-style), deliberately generic."""

    HOST = "host"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    CONTRACT = "contract"
    CREDENTIAL = "credential"
    SESSION = "session"
    PRIMITIVE = "primitive"
    LOOT = "loot"
    FLAG = "flag"
    OTHER = "other"


class FactStatus(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    REFUTED = "refuted"


class AssetKind(str, Enum):
    """Structured engagement state derived from target observations."""

    HOST = "host"
    SERVICE = "service"
    CREDENTIAL = "credential"
    SESSION = "session"
    FOOTHOLD = "foothold"


class AssetStatus(str, Enum):
    UNTESTED = "untested"
    OBSERVED = "observed"
    VERIFIED = "verified"
    REFUTED = "refuted"


class AssetRecord(_Base):
    """A known host/service/credential plus what still needs testing.

    Assets are derived, not model-authored: the ledger is rebuilt from
    deterministic tool metadata and verified facts.  Keeping them separate
    from free-text facts lets the planner ask "what have we not tried yet?"
    without trusting a summary.
    """

    schema_version: Literal[1] = SCHEMA_VERSION
    asset_id: str
    run_id: str
    instance_id: str
    kind: AssetKind
    address: str = ""
    port: int = 0
    service: str = ""
    identity: str = ""
    status: AssetStatus = AssetStatus.UNTESTED
    observation_source: ObservationSource = ObservationSource.MODEL_TEXT
    # Optional topology/coverage metadata (backward compatible).
    container_id: str = ""
    reachable_via: str = ""
    harvest_state: Literal["unexplored", "in_progress", "exhausted"] = "unexplored"
    evidence_refs: list[str] = Field(default_factory=list)
    action_id: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    first_seen_at: datetime = Field(default_factory=utc_now)
    last_seen_at: datetime = Field(default_factory=utc_now)


class IntentStatus(str, Enum):
    OPEN = "open"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    EXPIRED = "expired"
    REJECTED = "rejected"


class CandidateStatus(str, Enum):
    NEW = "new"
    ECHO_SUPPRESSED = "echo_suppressed"
    SUBMITTED = "submitted"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"
    UNKNOWN = "unknown"


class SubmissionStatus(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"
    TRANSIENT_ERROR = "transient_error"
    UNKNOWN = "unknown"


class ToolResultStatus(str, Enum):
    OK = "ok"
    TOOL_ERROR = "tool_error"
    TIMEOUT = "timeout"
    OUTCOME_UNKNOWN = "outcome_unknown"


class FailureClass(str, Enum):
    NONE = "none"
    TOOL_ERROR = "tool_error"
    TIMEOUT = "timeout"
    OUTCOME_UNKNOWN = "outcome_unknown"
    SCOPE_REJECTED = "scope_rejected"
    TARGET_NEGATIVE = "target_negative"
    TARGET_SERVER_ERROR = "target_server_error"
    INPUT_ECHO = "input_echo"
    TRUNCATED_OUTPUT = "truncated_output"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    DNS_ERROR = "dns_error"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    MODEL_ERROR = "model_error"
    PLATFORM_ERROR = "platform_error"


class RiskLevel(str, Enum):
    READ_ONLY = "read_only"
    NETWORK = "network"
    LOCAL_EXEC = "local_exec"
    HIGH = "high"


class SideEffectClass(str, Enum):
    NONE = "none"
    POTENTIAL = "potential"
    EXTERNAL = "external"


class ScopeCheck(str, Enum):
    HTTP_URL = "http_url"
    TCP = "tcp"
    TCP_PORTS = "tcp_ports"
    ARTIFACT_REF = "artifact_ref"
    ANALYSIS_ARTIFACTS = "analysis_artifacts"
    COMMAND_ARGV = "command_argv"
    LOCAL_PYTHON = "local_python"
    PIVOT = "pivot"
    PIVOT_TCP = "pivot_tcp"
    NONE = "none"


# ---------------------------------------------------------------------------
# Scope and budget
# ---------------------------------------------------------------------------


DEFAULT_DENY_CIDRS = [
    "169.254.0.0/16",      # link-local; cloud metadata lives here
    "fe80::/10",
    "fd00:ec2::254/128",   # AWS IPv6 metadata
    "100.100.100.200/32",  # Alibaba Cloud metadata
]


class Scope(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    scope_id: str
    authorized: bool = False
    authorization_note: str = ""
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    allowed_schemes: list[str] = Field(default_factory=lambda: ["http", "https"])
    deny_hosts: list[str] = Field(default_factory=list)
    deny_cidrs: list[str] = Field(default_factory=lambda: list(DEFAULT_DENY_CIDRS))
    allow_insecure_tls: bool = False
    allow_broad_cidrs: bool = False
    # Raw TCP is a separate authorization from HTTP(S).  A web-only scope must
    # not silently authorize telnet/Redis/custom protocols.
    allow_raw_tcp: bool = False
    # Pivot targets are a separate authorization from direct targets.  The
    # direct entry host may relay requests into these hosts through a
    # target-side tunnel; empty means pivoting is disabled.  These are always
    # explicit CIDRs/hosts, never broad ranges.
    allowed_pivot_cidrs: list[str] = Field(default_factory=list)
    # Target-exposed private networks (RFC1918) are authorized for pivot tools
    # when this is enabled.  This is the multi-hop case: the internal CIDR is
    # learned from the target's own responses/config, so it cannot be declared
    # before reconnaissance.  Deny lists and the platform endpoint still win.
    allow_private_pivots: bool = False
    allowed_pivot_hosts: list[str] = Field(default_factory=list)

    @field_validator("allowed_pivot_hosts")
    @classmethod
    def _normalize_pivot_hosts(cls, values: list[str]) -> list[str]:
        return [
            str(value).strip().lower().rstrip(".")
            for value in values if str(value).strip()
        ]

    @field_validator("allowed_hosts", "deny_hosts")
    @classmethod
    def _normalize_hosts(cls, values: list[str]) -> list[str]:
        return [str(value).strip().lower().rstrip(".") for value in values if str(value).strip()]

    @field_validator("allowed_pivot_cidrs")
    @classmethod
    def _validate_pivot_cidrs(cls, values: list[str]) -> list[str]:
        result: list[str] = []
        for value in values:
            text = str(value).strip()
            if not text:
                continue
            network = ipaddress.ip_network(text, strict=False)
            if network.prefixlen == 0:
                raise ValueError("allowed_pivot_cidrs must not be 0.0.0.0/0")
            result.append(str(network))
        return result

    @field_validator("allowed_cidrs", "deny_cidrs")
    @classmethod
    def _validate_cidrs(cls, values: list[str]) -> list[str]:
        result: list[str] = []
        for value in values:
            text = str(value).strip()
            if not text:
                continue
            network = ipaddress.ip_network(text, strict=False)
            result.append(str(network))
        return result

    @field_validator("allowed_ports")
    @classmethod
    def _validate_ports(cls, values: list[int]) -> list[int]:
        result = []
        for value in values:
            port = int(value)
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
            result.append(port)
        return sorted(set(result))

    @field_validator("allowed_schemes")
    @classmethod
    def _validate_schemes(cls, values: list[str]) -> list[str]:
        schemes = [str(value).strip().lower() for value in values if str(value).strip()]
        if not schemes:
            raise ValueError("allowed_schemes must not be empty")
        invalid = set(schemes) - {"http", "https"}
        if invalid:
            raise ValueError(f"unsupported schemes: {sorted(invalid)}")
        return schemes

    @model_validator(mode="after")
    def _validate_scope(self) -> "Scope":
        if not self.authorized:
            raise ValueError("scope.authorized must be true: explicit authorization is required")
        if not self.allowed_hosts and not self.allowed_cidrs:
            raise ValueError("scope must allow at least one host or CIDR")
        if not self.allow_broad_cidrs:
            for cidr in self.allowed_cidrs:
                if ipaddress.ip_network(cidr).prefixlen == 0:
                    raise ValueError(
                        "0.0.0.0/0 or ::/0 requires allow_broad_cidrs=true"
                    )
        return self


class Budget(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    # Optional total active-time cap. Rolling runs can use only an idle window.
    max_wall_seconds: int | None = Field(default=None, gt=0)
    flag_idle_seconds: int | None = Field(default=None, gt=0)
    competition_deadline: datetime | None = None
    max_model_tokens: int
    # Optional renewable token window: each newly accepted official flag resets
    # the window, so a multi-flag run gets a fresh allowance per flag.
    max_model_tokens_per_flag: int | None = Field(default=None, gt=0)
    max_model_calls: int = 200
    max_model_cost: float | None = None
    max_tool_calls: int
    max_tool_calls_per_task: int
    max_submissions: int
    max_inspect_decisions: int = 8
    max_decisions: int = 50

    @field_validator(
        "max_model_tokens",
        "max_model_calls",
        "max_tool_calls",
        "max_tool_calls_per_task",
        "max_submissions",
        "max_inspect_decisions",
        "max_decisions",
    )
    @classmethod
    def _positive(cls, value: int) -> int:
        if int(value) <= 0:
            raise ValueError("budget limits must be positive")
        return int(value)

    @field_validator("max_model_cost")
    @classmethod
    def _cost_positive(cls, value: float | None) -> float | None:
        if value is None:
            return None
        if float(value) <= 0:
            raise ValueError("max_model_cost must be positive when set")
        return float(value)

    @field_validator("competition_deadline")
    @classmethod
    def _aware_deadline(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() is None:
            raise ValueError("competition_deadline must include a timezone")
        return value

    @model_validator(mode="after")
    def _time_constraint(self) -> "Budget":
        if self.max_wall_seconds is None and self.flag_idle_seconds is None:
            raise ValueError("set max_wall_seconds or flag_idle_seconds")
        return self

    @property
    def time_reference_seconds(self) -> int:
        """Finite reference for local reserves, never a rolling run's total cap."""
        if self.max_wall_seconds is not None:
            return self.max_wall_seconds
        assert self.flag_idle_seconds is not None
        return self.flag_idle_seconds


class BudgetState(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    wall_seconds_remaining: float
    hard_wall_seconds_remaining: float | None = None
    flag_idle_seconds_remaining: float | None = None
    competition_seconds_remaining: float | None = None
    last_flag_progress_at: datetime | None = None
    model_tokens_remaining: int
    model_calls_remaining: int
    model_cost_remaining: float | None = None
    model_cost_known: bool = True
    model_cost_budget_active: bool = False
    tool_calls_remaining: int
    submissions_remaining: int
    inspect_decisions_remaining: int
    decisions_remaining: int
    exhausted_reason: str | None = None

    @property
    def exhausted(self) -> bool:
        return self.exhausted_reason is not None


# ---------------------------------------------------------------------------
# Run, task and decision
# ---------------------------------------------------------------------------


class Run(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    run_id: str
    challenge_id: str
    instance_id: str
    platform: str = ""
    goal: str = Field(max_length=20000)
    target: str | None = None
    status: RunStatus = RunStatus.CREATED
    scope: Scope
    budget: Budget
    baseline_correct_flag_count: int = 0
    official_flag_count: int = 0
    official_correct_flag_count: int = 0
    official_is_completed: bool = False
    carryover_run_id: str | None = None
    carryover_refs: list[str] = Field(default_factory=list)
    config_path: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    paused_at: datetime | None = None
    paused_seconds: float = 0.0
    finished_at: datetime | None = None
    stop_reason: str | None = None


class TaskDecision(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    decision_id: str | None = None
    kind: DecisionKind

    # act
    # General direction label used for stall detection.  It is not a
    # challenge-specific hint; unknown/blank values normalize to "other".
    direction: str = Field(default="other", max_length=64)
    hypothesis: str | None = Field(default=None, max_length=4000)
    objective: str | None = Field(default=None, max_length=2000)
    expected_observation: str | None = Field(default=None, max_length=2000)
    # Any one of these markers in a complete target artifact from this task
    # counts as machine-checkable postcondition evidence.
    required_markers: list[str] = Field(default_factory=list, max_length=8)
    # A coverage/exploration act may complete as a valid negative observation
    # (the planned probe ran, but no target fact was found) instead of being
    # collapsed into contract_failed.
    allow_negative_observation: bool = False
    allowed_capabilities: list[str] = Field(default_factory=list)
    target_scope_ref: str | None = None
    max_tool_calls: int | None = None
    max_seconds: int | None = None
    stop_on: list[str] = Field(default_factory=list)

    # Intent graph: an act is an edge from existing facts toward a new typed
    # fact.  Optional for backward compatibility; the planner prompt requires
    # them for new acts and the runner validates any that are supplied.
    from_fact_ids: list[str] = Field(default_factory=list)
    expected_fact_kind: FactKind | None = None
    timebox_seconds: int | None = None
    doc: str | None = Field(default=None, max_length=3000)
    # Experimental decision control. These describe an experiment, never a
    # target-specific recipe. Continuations are validated against the ledger.
    opportunity_id: str | None = Field(default=None, min_length=1, max_length=100)
    experiment_dimension: Literal[
        "baseline", "input-location", "encoding", "type", "cardinality",
        "session-state", "protocol", "coverage", "verification", "other",
    ] = "baseline"
    resume_intent_id: str | None = Field(default=None, min_length=1, max_length=100)
    # Optional advisory attribution. Omitting this never restricts planning.
    memory_id: str | None = Field(default=None, min_length=1, max_length=100)
    memory_disposition: Literal["use", "adapt", "defer", "reject"] | None = None
    memory_reason: str | None = Field(default=None, max_length=500)

    # inspect
    artifact_refs: list[str] = Field(default_factory=list)
    offset_bytes: int = 0
    limit_bytes: int = 8192

    # finish
    reason: str | None = Field(default=None, max_length=4000)
    proposed_outcome: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)

    @field_validator("direction")
    @classmethod
    def _normalize_direction(cls, value: str) -> str:
        text = str(value or "").strip().lower()
        return text[:64] or "other"

    @model_validator(mode="after")
    def _conditional_fields(self) -> "TaskDecision":
        if self.kind == DecisionKind.ACT:
            required = (
                ("target_scope_ref", "max_tool_calls", "max_seconds")
                if self.resume_intent_id
                else ("hypothesis", "objective", "expected_observation",
                      "target_scope_ref", "max_tool_calls", "max_seconds")
            )
            missing = [
                name
                for name in required
                if getattr(self, name) in (None, "")
            ]
            if missing:
                raise ValueError(f"act decision missing: {', '.join(missing)}")
            if not self.allowed_capabilities and not self.resume_intent_id:
                raise ValueError("act decision requires allowed_capabilities")
            if int(self.max_tool_calls or 0) <= 0 or int(self.max_seconds or 0) <= 0:
                raise ValueError("act decision limits must be positive")
            if self.timebox_seconds is not None and int(self.timebox_seconds) <= 0:
                raise ValueError("timebox_seconds must be positive")
            forbidden = self.model_fields_set & {
                "artifact_refs",
                "offset_bytes",
                "limit_bytes",
                "reason",
                "proposed_outcome",
                "evidence_refs",
            }
            if forbidden:
                raise ValueError(f"act decision declares inspect/finish fields: {sorted(forbidden)}")
        elif self.kind == DecisionKind.INSPECT:
            if not self.artifact_refs:
                raise ValueError("inspect decision requires artifact_refs")
            if self.offset_bytes < 0 or not 1 <= self.limit_bytes <= 65536:
                raise ValueError("inspect byte range is invalid")
            forbidden = self.model_fields_set & {
                "direction",
                "hypothesis",
                "objective",
                "expected_observation",
                "allowed_capabilities",
                "target_scope_ref",
                "max_tool_calls",
                "max_seconds",
                "stop_on",
                "from_fact_ids",
                "expected_fact_kind",
                "timebox_seconds",
                "doc",
                "opportunity_id",
                "experiment_dimension",
                "resume_intent_id",
                "reason",
                "proposed_outcome",
                "evidence_refs",
            }
            if forbidden:
                raise ValueError(f"inspect decision declares act/finish fields: {sorted(forbidden)}")
        elif self.kind == DecisionKind.FINISH:
            if not self.reason:
                raise ValueError("finish decision requires reason")
            forbidden = self.model_fields_set & {
                "direction",
                "hypothesis",
                "objective",
                "expected_observation",
                "allowed_capabilities",
                "target_scope_ref",
                "max_tool_calls",
                "max_seconds",
                "stop_on",
                "from_fact_ids",
                "expected_fact_kind",
                "timebox_seconds",
                "doc",
                "opportunity_id",
                "experiment_dimension",
                "resume_intent_id",
                "artifact_refs",
                "offset_bytes",
                "limit_bytes",
            }
            if forbidden:
                raise ValueError(f"finish decision declares act/inspect fields: {sorted(forbidden)}")
        return self


class BranchDirective(_Base):
    """One independently executable branch in a round plan.

    This is a planning contract, not a tool recipe.  The runner converts it
    into a normal ``TaskDecision``; the existing precheck/assessor/submitter
    still govern every action.
    """

    branch_id: str = Field(min_length=1, max_length=32)
    role: str = Field(default="solver", min_length=1, max_length=32)
    direction: str = Field(default="other", max_length=64)
    hypothesis: str = Field(min_length=1, max_length=4000)
    objective: str = Field(min_length=1, max_length=2000)
    expected_observation: str = Field(min_length=1, max_length=2000)
    from_fact_ids: list[str] = Field(default_factory=list, max_length=32)
    expected_fact_kind: FactKind | None = None
    required_markers: list[str] = Field(default_factory=list, max_length=8)
    allow_negative_observation: bool = False
    # Optional continuation of an eligible checkpoint.  Branch mode previously
    # could not express this even though decision control recorded it.
    resume_intent_id: str | None = Field(default=None, min_length=1, max_length=100)
    allowed_capabilities: list[str] = Field(default_factory=list, max_length=16)
    max_tool_calls: int = Field(default=100, ge=1, le=1000)
    max_seconds: int = Field(default=900, ge=1, le=7200)
    stop_on: list[str] = Field(default_factory=list, max_length=16)
    coverage_face: str | None = Field(default=None, max_length=32)
    doc: str | None = Field(default=None, max_length=3000)


class RoundPlan(_Base):
    """Planner output for one round: up to a small number of branches."""

    schema_version: Literal[1] = SCHEMA_VERSION
    kind: Literal["plan"] = "plan"
    branches: list[BranchDirective] = Field(default_factory=list, max_length=3)
    notes: list[str] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def _unique_branch_ids(self) -> "RoundPlan":
        ids = [branch.branch_id for branch in self.branches]
        if len(ids) != len(set(ids)):
            raise ValueError("round plan branch_id values must be unique")
        return self


class TaskRecord(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    task_id: str
    run_id: str
    decision_id: str
    decision: TaskDecision
    status: str = "open"
    summary: str | None = None
    stop_reason: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None


class BranchNote(_Base):
    """Executor's untrusted interpretation of a bounded attempt."""

    hypothesis: str = Field(min_length=1, max_length=1000)
    observation: str = Field(min_length=1, max_length=1000)
    conclusion: str = Field(min_length=1, max_length=1000)
    uncertainty: str = Field(min_length=1, max_length=1000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=10)


class TaskOutcome(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    task_id: str
    summary: str = Field(max_length=4000)
    stop_reason: str
    accepted_new_flags: int = 0
    tool_calls: int = 0
    model_format_error: bool = False
    # Executor's proposed verdict for the experiment hypothesis.  Always a
    # proposal: the runner records it verbatim on the slice and never lets it
    # create target facts; "blocked/budget" outcomes leave it None because
    # execution failure carries no hypothesis evidence.
    hypothesis_status: (
        Literal[
            "supported",
            "not_supported_under_tested_conditions",
            "inconclusive",
            "untested",
        ]
        | None
    ) = None
    # Model-declared typed facts.  They stay unverified until the verifier
    # accepts their evidence; deterministic tool ingestion does not use this.
    fact_drafts: list[dict[str, Any]] = Field(default_factory=list)
    deviations: list[dict[str, Any]] = Field(default_factory=list)
    branch_notes: list[BranchNote] = Field(default_factory=list, max_length=10)
    invalid_branch_notes: int = Field(default=0, ge=0)
    method_proposals: list[dict[str, Any]] = Field(default_factory=list, max_length=3)


class TaskContractResult(_Base):
    """Program-derived answer to: proven, complete, next-round basis.

    This is the authoritative postcondition result for one task.  It is built
    from facts/artifacts, never from the executor's summary.  A summary may be
    stored for humans but cannot set ``complete`` or ``proven``.
    """

    schema_version: Literal[1] = SCHEMA_VERSION
    run_id: str
    task_id: str
    intent_id: str | None = None
    complete: bool = False
    weak_contract: bool = False
    failure_class: Literal[
        "none", "missing_fact", "marker_not_found",
        "wrong_source", "insufficient_evidence", "contract_failed",
        "valid_negative",
    ] = "none"
    negative_observation: bool = False
    expected_fact_kinds: list[str] = Field(default_factory=list)
    required_markers: list[str] = Field(default_factory=list)
    proven: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    missing: list[str] = Field(default_factory=list, max_length=20)
    observed: dict[str, Any] = Field(default_factory=dict)
    next_basis: list[str] = Field(default_factory=list, max_length=50)
    created_at: datetime = Field(default_factory=utc_now)


class ExperimentSlice(_Base):
    """Code-derived execution result; acceptance is not a hypothesis verdict."""

    task_id: str
    execution_status: Literal[
        "completed", "time_slice_exhausted", "model_format_error",
        "tool_error", "model_error", "platform_error", "outcome_unknown", "interrupted",
    ]
    stop_reason: str
    acceptance_met: bool = False
    # Verdict vocabulary (finalized plan §4): a hypothesis is never "refuted"
    # by budget exhaustion or execution failure; those live in execution_status.
    hypothesis_status: Literal[
        "supported",
        "not_supported_under_tested_conditions",
        "inconclusive",
        "untested",
    ] = "inconclusive"
    tool_calls: int = Field(default=0, ge=0)
    elapsed_seconds: float = Field(default=0, ge=0, allow_inf_nan=False)
    information_gain: int = Field(default=0, ge=0)
    action_ids: list[str] = Field(default_factory=list, max_length=80)
    artifact_refs: list[str] = Field(default_factory=list, max_length=80)
    created_at: datetime = Field(default_factory=utc_now)


class ExperimentCheckpoint(_Base):
    intent_id: str
    run_id: str
    instance_id: str
    opportunity_id: str | None = None
    dimension: str = Field(default="baseline", min_length=1, max_length=80)
    allowed_capabilities: list[str] = Field(default_factory=list)
    active_task_id: str | None = None
    # A planner's question is a proposal, not a target fact.
    pending_question: str = Field(default="", max_length=2000)
    slices: list[ExperimentSlice] = Field(default_factory=list, max_length=20)
    continuation_eligible: bool = False
    continuation_reason: str = ""


class CapabilityPlanning(_Base):
    """Declarative plugin metadata; does not grant execution authority."""

    purpose: str = Field(min_length=1, max_length=80)
    consumes: list[FactKind] = Field(min_length=1)
    produces: FactKind
    requires_verified: bool = True
    requires_raw_tcp: bool = False
    requires_artifact: bool = False
    accepts_negative_endpoints: bool = False
    estimated_calls: int = Field(default=1, ge=1, le=40)


class Opportunity(_Base):
    opportunity_id: str
    from_fact_ids: list[str]
    purpose: str
    expected_fact_kind: FactKind
    capability_ids: list[str]
    status: Literal["available", "attempted", "completed", "blocked"] = "available"
    reason: str
    attempts: int = 0
    estimated_calls: int = 1
    evidence_refs: list[str] = Field(default_factory=list)
    source: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


class RetryPolicy(_Base):
    retryable: bool = False
    max_retries: int = 0
    idempotency_required: bool = True

    @model_validator(mode="after")
    def _validate(self) -> "RetryPolicy":
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if self.retryable and self.max_retries <= 0:
            raise ValueError("retryable tools require max_retries > 0")
        return self


class ToolSpec(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    tool_id: str
    version: str = "1"
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    risk_level: RiskLevel
    scope_tags: list[str] = Field(default_factory=list)
    scope_check: ScopeCheck = ScopeCheck.NONE
    evidence_class: ObservationSource
    default_timeout_seconds: int = 20
    max_output_bytes: int = 1_048_576
    max_preview_bytes: int = 8192
    side_effect_class: SideEffectClass = SideEffectClass.NONE
    retry_policy: RetryPolicy = Field(default_factory=RetryPolicy)
    requires_authorization: bool = True
    sandbox_profile: str = "network-scoped"
    contract_test_ref: str
    planning: CapabilityPlanning | None = None

    @field_validator("tool_id")
    @classmethod
    def _tool_id(cls, value: str) -> str:
        text = str(value).strip()
        if not text or "/" in text or " " in text:
            raise ValueError("tool_id must be a non-empty identifier")
        return text

    @model_validator(mode="after")
    def _validate_limits(self) -> "ToolSpec":
        if not self.input_schema or not self.output_schema:
            raise ValueError("input_schema and output_schema must be non-empty")
        if self.default_timeout_seconds <= 0:
            raise ValueError("default_timeout_seconds must be positive")
        if self.max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be positive")
        if not 0 < self.max_preview_bytes <= self.max_output_bytes:
            raise ValueError("max_preview_bytes must be in (0, max_output_bytes]")
        if not self.scope_tags:
            raise ValueError("scope_tags must not be empty")
        return self


class ToolCall(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    action_id: str
    run_id: str
    task_id: str
    tool_id: str
    tool_version: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    timeout_seconds: int | None = None
    # Optional, bounded justification for re-entering a locked action family.
    justification: str | None = Field(default=None, max_length=500)
    created_at: datetime = Field(default_factory=utc_now)


class ArtifactRef(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    artifact_id: str
    run_id: str
    instance_id: str
    relative_path: str
    sha256: str
    size_bytes: int
    media_type: str
    source_tool: str
    source_action_id: str | None = None
    observation_source: ObservationSource
    collected_at: datetime = Field(default_factory=utc_now)
    raw_complete: bool = True
    truncated: bool = False
    truncation_reason: str | None = None
    parent_artifact_id: str | None = None


class ToolResult(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    action_id: str
    tool_id: str
    tool_version: str
    status: ToolResultStatus
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime = Field(default_factory=utc_now)
    duration_ms: int = 0
    preview: str = Field(default="", max_length=65536)
    artifact_refs: list[ArtifactRef] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw_complete: bool = False
    truncation_reason: str | None = None
    error_code: str | None = None
    error_message: str | None = None


# ---------------------------------------------------------------------------
# Claims, flag candidates and submissions
# ---------------------------------------------------------------------------


class Claim(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    claim_id: str
    run_id: str
    task_id: str | None = None
    action_id: str | None = None
    claim_type: str = "tool_observation"
    text: str = Field(max_length=4000)
    status: ClaimStatus = ClaimStatus.OBSERVED
    observation_source: ObservationSource = ObservationSource.MODEL_TEXT
    strength: ClaimStrength = ClaimStrength.NONE
    evidence_refs: list[str] = Field(default_factory=list)
    target_ref: str | None = None
    verification_basis: str | None = None
    quoted_value: str | None = Field(default=None, max_length=4096, repr=False)
    claim_hash: str
    created_at: datetime = Field(default_factory=utc_now)


class Fact(_Base):
    """An immutable typed engagement fact.

    Facts are the unit of progress.  Unlike free-form claims, a fact has a
    kind, structured data, and evidence refs; the frontier is computed from
    facts and intents, not from model prose.
    """

    schema_version: Literal[1] = SCHEMA_VERSION
    fact_id: str
    run_id: str
    kind: FactKind
    title: str = Field(max_length=120)
    description: str = Field(default="", max_length=1000)
    data: dict[str, Any] = Field(default_factory=dict)
    status: FactStatus = FactStatus.UNVERIFIED
    observation_source: ObservationSource = ObservationSource.MODEL_TEXT
    evidence_refs: list[str] = Field(default_factory=list)
    source_action_id: str | None = None
    source_intent_id: str | None = None
    verified_by: str | None = None
    verification_basis: str | None = None
    fact_hash: str
    created_at: datetime = Field(default_factory=utc_now)


class IntentRecord(_Base):
    """One bounded engagement intent (edge from facts to an expected fact)."""

    schema_version: Literal[1] = SCHEMA_VERSION
    intent_id: str
    run_id: str
    task_id: str | None = None
    from_fact_ids: list[str] = Field(default_factory=list)
    expected_fact_kind: FactKind | None = None
    direction: str = "other"
    objective: str = Field(default="", max_length=2000)
    hypothesis: str | None = Field(default=None, max_length=4000)
    expected_observation: str | None = Field(default=None, max_length=2000)
    timebox_seconds: int | None = None
    status: IntentStatus = IntentStatus.OPEN
    produced_fact_id: str | None = None
    failure_reason: str | None = None
    deviations: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None


class FlagCandidate(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    candidate_id: str
    run_id: str
    challenge_id: str
    instance_id: str
    normalized_value: str = Field(repr=False)
    value_sha256: str
    raw_ref: str | None = None
    offset_bytes: int = 0
    length: int = 0
    source_class: ObservationSource
    strong: bool = False
    action_id: str | None = None
    evidence_ref: str | None = None
    status: CandidateStatus = CandidateStatus.NEW
    suppressed_reason: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class SubmissionReceipt(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    submission_id: str
    run_id: str
    candidate_id: str
    platform: str
    challenge_id: str
    instance_id: str
    status: SubmissionStatus
    submitted_at: datetime = Field(default_factory=utc_now)
    request_id: str | None = None
    awarded: float = 0.0
    cumulative_score: float | None = None
    correct_flag_count: int | None = None
    total_flag_count: int | None = None
    matched_flag_index: int | None = None
    official_correct_before: int = 0
    new_flag_count: int = 0
    raw_ref: str | None = None
    raw_status_code: int | None = None
    error_code: str | None = None
    error_message: str | None = None


class SubmissionRow(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    submission_id: str
    run_id: str
    candidate_id: str | None = None
    platform: str
    challenge_id: str
    instance_id: str
    dedupe_key: str
    status: SubmissionStatus = SubmissionStatus.PENDING
    official_correct_before: int = 0
    attempted_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class SubmitResponse(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    status: SubmissionStatus
    correct: bool = False
    awarded: float = 0.0
    cumulative_score: float | None = None
    correct_flag_count: int | None = None
    total_flag_count: int | None = None
    matched_flag_index: int | None = None
    request_id: str | None = None
    raw_status_code: int | None = None
    error_code: str | None = None
    error_message: str | None = None
    transient: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)


class HandoutEntry(_Base):
    """Metadata for a single official challenge attachment/file served by a platform."""

    name: str
    path: str
    size_bytes: int = 0
    sha256: str = ""
    entry_type: Literal["file", "dir"] = "file"


class ChallengeInfo(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    challenge_id: str
    description: str = ""
    difficulty: str = ""
    level: int = 0
    total_score: int = 0
    flag_count: int = 0
    correct_flag_count: int = 0
    is_completed: bool = False
    container_status: str = ""
    container_addr: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class InstanceInfo(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    challenge_id: str
    instance_id: str
    container_addr: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    raw: dict[str, Any] = Field(default_factory=dict)


class ChallengeProgress(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    platform: str
    challenge_id: str
    session_key: str = ""
    last_run_id: str = ""
    flag_count: int = 0
    correct_flag_count: int = 0
    is_completed: bool = False
    container_status: str = ""
    container_addr: list[str] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=utc_now)
    raw: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Evidence assessment / policy / snapshot
# ---------------------------------------------------------------------------


class PolicyDecision(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    allowed: bool
    reason_code: str = "ok"
    reason: str = ""
    limits: dict[str, Any] = Field(default_factory=dict)


class Assessment(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    observation_source: ObservationSource
    strength: ClaimStrength
    failure_class: FailureClass = FailureClass.NONE
    raw_complete: bool = False
    target_status: int | None = None
    notes: list[str] = Field(default_factory=list)
    flag_scan_eligible: bool = False
    echo_value_hashes: list[str] = Field(default_factory=list)


class ObservationOutcome(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    action_id: str
    result: ToolResult
    assessment: Assessment
    claims: list[Claim] = Field(default_factory=list)
    candidates: list[FlagCandidate] = Field(default_factory=list)
    receipts: list[SubmissionReceipt] = Field(default_factory=list)
    accepted_new_flags: int = 0
    stop_task: bool = False
    rejected_reason: str | None = None
    # Advisory notes (repeat reminders, static-fallback warnings) surfaced to
    # the executor in the next history entry.
    notes: list[str] = Field(default_factory=list)


class SnapshotLimits(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    max_verified_claims: int = 20
    max_observed_claims: int = 20
    max_events: int = 15
    max_artifacts: int = 20
    max_preview_bytes: int = 1024
    max_chars: int = 24000


class Snapshot(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    run: dict[str, Any]
    goal: str
    official: dict[str, Any]
    budget: dict[str, Any]
    facts: dict[str, Any]
    # Typed fact graph: facts, frontier, intents and counts.  Separate from
    # ``facts`` (claim groups) above for backward compatibility.
    fact_graph: dict[str, Any] = Field(default_factory=dict)
    working_state: dict[str, Any] = Field(default_factory=dict)
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    recent_events: list[dict[str, Any]] = Field(default_factory=list)
    capabilities: list[dict[str, Any]] = Field(default_factory=list)
    memory: list[dict[str, Any]] = Field(default_factory=list)
    candidates: list[dict[str, Any]] = Field(default_factory=list)
    inspection_results: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class MemorySuggestion(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    summary: str
    preconditions: str = ""
    source: str = ""
    validated: bool = False
    not_applicable: str = ""
    memory_id: str | None = None
    kind: Literal["method_memory"] = "method_memory"
    tags: list[str] = Field(default_factory=list)
    tool_ids: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    counter_evidence: str = ""
    alternatives: list[str] = Field(default_factory=list)
    advisory_only: Literal[True] = True
    is_current_fact: Literal[False] = False
    revision: int = 1
    remaining_trial_calls: int | None = None
    remaining_trial_seconds: float | None = None
    validation_scope: str = "Untrusted advice; current applicability must be tested."


class SuccessCriteria(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    required_claim_types: list[str] = Field(default_factory=list)
    required_claim_patterns: list[str] = Field(default_factory=list)
    require_verified: bool = True


class ChallengeSpec(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    challenge_id: str
    description: str = ""
    goal: str = Field(max_length=20000)
    target: str | None = None
    instance_id: str | None = None
    platform_challenge_code: str | None = None
    flag_count: int | None = None
    total_score: int = 0
    success_criteria: SuccessCriteria | None = None


# ---------------------------------------------------------------------------
# Events and usage
# ---------------------------------------------------------------------------


class Event(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    event_id: int
    run_id: str
    seq: int
    type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class UsageTotals(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_estimate: float = 0.0
    cost_known: bool = True
    unknown_calls: int = 0


class UsageReservation(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    usage_id: str
    run_id: str
    task_id: str | None = None
    role: str
    alias: str
    provider: str
    key_id: str = ""
    estimated_prompt_tokens: int = 0


class ModelResponse(_Base):
    schema_version: Literal[1] = SCHEMA_VERSION
    text: str = ""
    reasoning_content: str = ""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    finish_reason: str | None = None
    model_alias: str
    provider: str
    request_id: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cached_tokens: int | None = None
    latency_ms: int = 0
    cost_estimate: float | None = None
    cost_known: bool = False
    failover_from: str | None = None
    attempts: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# State machines
# ---------------------------------------------------------------------------


RUN_TRANSITIONS: dict[RunStatus, set[RunStatus]] = {
    RunStatus.CREATED: {RunStatus.RUNNING, RunStatus.BLOCKED, RunStatus.FAILED, RunStatus.STOPPED},
    RunStatus.RUNNING: {
        RunStatus.PAUSED,
        RunStatus.COMPLETED,
        RunStatus.EXHAUSTED,
        RunStatus.BLOCKED,
        RunStatus.FAILED,
        RunStatus.STOPPED,
    },
    RunStatus.PAUSED: {RunStatus.RUNNING, RunStatus.STOPPED, RunStatus.FAILED},
    RunStatus.COMPLETED: set(),
    RunStatus.EXHAUSTED: set(),
    RunStatus.BLOCKED: {RunStatus.RUNNING, RunStatus.STOPPED},
    RunStatus.FAILED: set(),
    RunStatus.STOPPED: set(),
}


ACTION_TRANSITIONS: dict[ActionStatus, set[ActionStatus]] = {
    ActionStatus.PROPOSED: {ActionStatus.AUTHORIZED, ActionStatus.REJECTED},
    ActionStatus.AUTHORIZED: {
        ActionStatus.RUNNING,
        ActionStatus.REJECTED,
        ActionStatus.OUTCOME_UNKNOWN,
    },
    ActionStatus.RUNNING: {
        ActionStatus.OBSERVED,
        ActionStatus.OUTCOME_UNKNOWN,
        ActionStatus.REJECTED,
    },
    ActionStatus.OBSERVED: {ActionStatus.ASSESSED, ActionStatus.OUTCOME_UNKNOWN},
    ActionStatus.ASSESSED: set(),
    ActionStatus.REJECTED: set(),
    ActionStatus.OUTCOME_UNKNOWN: set(),
}
