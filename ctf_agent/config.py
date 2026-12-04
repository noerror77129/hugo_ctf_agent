"""Strict configuration loading.

Configuration files never contain literal secrets.  Model keys and platform
tokens are referenced by environment-variable names only.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .contracts import Budget, ChallengeSpec, Scope, SnapshotLimits, SuccessCriteria
from .errors import ConfigError


class _ConfigBase(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ModelSpecConfig(_ConfigBase):
    provider: Literal["openai_compatible", "anthropic"]
    model_name: str
    base_url: str
    api_key_env: str | None = None
    api_key_envs: list[str] = Field(default_factory=list)
    context_window: int
    max_output_tokens: int
    supports_structured_output: bool = False
    supports_native_tools: bool = False
    # "native" uses tools + assistant.tool_calls; "text" emulates the same
    # protocol through a fenced JSON block for gateways that strip tools.
    tool_protocol: Literal["native", "text"] = "native"
    input_cost_per_1m: float | None = None
    output_cost_per_1m: float | None = None
    timeout_seconds: int = 120
    min_call_seconds: float = Field(default=3.0, gt=0, allow_inf_nan=False)
    max_retries: int = 2
    temperature: float = 0.2
    enable_thinking: bool = False
    thinking_budget_tokens: int | None = Field(default=None, ge=1024, le=65536)
    reasoning_effort: Literal["low", "medium", "high"] | None = None
    data_policy: str = "standard"

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        text = value.strip().rstrip("/")
        parsed = urlsplit(text)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be an absolute http(s) URL")
        return text

    @field_validator("model_name")
    @classmethod
    def _model_name(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("model_name must not be empty")
        return text

    @field_validator("context_window", "max_output_tokens", "timeout_seconds", "max_retries")
    @classmethod
    def _nonnegative_ints(cls, value: int) -> int:
        if int(value) < 0:
            raise ValueError("value must be >= 0")
        return int(value)

    @field_validator("input_cost_per_1m", "output_cost_per_1m")
    @classmethod
    def _costs(cls, value: float | None) -> float | None:
        if value is None:
            return None
        if float(value) < 0:
            raise ValueError("cost must be >= 0")
        return float(value)

    @model_validator(mode="after")
    def _keys(self) -> "ModelSpecConfig":
        envs = [env for env in self.api_key_envs if env.strip()]
        if self.api_key_env:
            envs.insert(0, self.api_key_env)
        if not envs:
            raise ValueError("one of api_key_env/api_key_envs is required")
        self.api_key_envs = list(dict.fromkeys(envs))
        if self.context_window <= 0 or self.max_output_tokens <= 0:
            raise ValueError("context_window and max_output_tokens must be positive")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        return self

    @property
    def cost_known(self) -> bool:
        return self.input_cost_per_1m is not None and self.output_cost_per_1m is not None


class RoleChainConfig(_ConfigBase):
    required_capabilities: list[str] = Field(default_factory=list)
    chain: list[str]

    @field_validator("required_capabilities")
    @classmethod
    def _capabilities(cls, values: list[str]) -> list[str]:
        allowed = {"structured_output", "native_tools"}
        unknown = set(values) - allowed
        if unknown:
            raise ValueError(f"unknown required capabilities: {sorted(unknown)}")
        return list(dict.fromkeys(values))

    @field_validator("chain")
    @classmethod
    def _chain(cls, values: list[str]) -> list[str]:
        cleaned = [str(value).strip() for value in values if str(value).strip()]
        if not cleaned:
            raise ValueError("role chain must not be empty")
        return cleaned


class ModelsConfig(_ConfigBase):
    schema_version: Literal[1] = 1
    models: dict[str, ModelSpecConfig]
    roles: dict[str, RoleChainConfig]

    @model_validator(mode="after")
    def _validate(self) -> "ModelsConfig":
        if not self.models:
            raise ValueError("models must not be empty")
        for role in ("prime_minister", "executor"):
            if role not in self.roles:
                raise ValueError(f"missing role config: {role}")
        for role, chain in self.roles.items():
            missing = [alias for alias in chain.chain if alias not in self.models]
            if missing:
                raise ValueError(f"role {role} references unknown models: {missing}")
        return self


class PlatformConfig(_ConfigBase):
    schema_version: Literal[1] = 1
    kind: Literal["tsec", "mock", "none"] = "none"
    base_url_env: str = "BENCHMARK_BASE_URL"
    token_env: str = "BENCHMARK_TOKEN"
    timeout_seconds: int = 30
    manage_instances: bool = True
    submit_idempotent: bool = True
    challenge_code: str | None = None

    @field_validator("timeout_seconds")
    @classmethod
    def _timeout(cls, value: int) -> int:
        if int(value) <= 0:
            raise ValueError("timeout_seconds must be positive")
        return int(value)

    @field_validator("base_url_env", "token_env")
    @classmethod
    def _env_name(cls, value: str) -> str:
        text = value.strip()
        if not text or "=" in text:
            raise ValueError("expected an environment variable name, not a value")
        return text


class MemoryConfig(_ConfigBase):
    # Independent opt-ins until paired held-out evaluation justifies defaults.
    enabled: bool = False
    capture_enabled: bool = False
    max_suggestions: int = Field(default=3, ge=1, le=5)
    max_trial_calls: int = Field(default=4, ge=1, le=40)
    max_trial_seconds: int = Field(default=60, ge=1, le=600)
    trial_budget_fraction: float = Field(default=0.15, gt=0, le=0.5, allow_inf_nan=False)


class AgentConfig(_ConfigBase):
    schema_version: Literal[1] = 1
    state_dir: str = "runs"
    models: str | None = None
    platform: str | None = None
    tool_profile: Literal["production", "test"] = "production"
    strict_contracts: bool = True
    enable_local_command: bool = False
    enable_local_python: bool = False
    enable_workbench: bool = False
    # Opt-in target-side execution and HTTP pivot.  The tools are also gated by
    # explicit allowed_pivot_cidrs/allowed_pivot_hosts in the run scope, so
    # enabling this flag without a pivot authorization still denies targets.
    enable_pivot: bool = False
    # Opt-in web exploitation helper that writes a quote-free PHP payload into
    # target logs and verifies command execution through a confirmed LFI.
    # It is gated by explicit scope authorization and is disabled by default.
    enable_web_rce: bool = False
    # Opt-in SSH execution against an authorized pivot/direct TCP host.
    # Requires the optional paramiko dependency and an explicit scope.
    enable_ssh: bool = False
    # Opt-in read-only public web search (ONLY for competitions permitting
    # public Internet reference lookup; OFF by default).
    enable_web_search: bool = False
    # V4 engine and physical tools (opt-in; default slim keeps legacy behavior).
    runner_engine: Literal["slim", "v4"] = "slim"
    enable_browser: bool = False
    enable_session_pty: bool = False
    enable_oob: bool = False
    v4_parallel_workers: int = Field(default=2, ge=1, le=4)
    v4_max_waves: int = Field(default=4, ge=1, le=8)
    v4_recon_max_steps: int = Field(default=14, ge=4, le=30)
    v4_worker_max_steps: int = Field(default=18, ge=6, le=40)
    v4_orchestrator_role: str | None = None
    web_search_provider: Literal["deepseek"] = "deepseek"
    web_search_endpoint: str | None = None
    web_search_api_key_env: str | None = None
    web_search_timeout_seconds: float = Field(default=12.0, gt=0, le=60)
    # Opt-in bounded credential validation against SSH/HTTP services.
    # Passwords are read from artifacts only, never from tool arguments.
    enable_credential_test: bool = False
    # Opt-in target-side privilege-escalation checklist.
    enable_privesc: bool = False
    # Opt-in target-side network/host discovery.
    enable_net_discover: bool = False
    # Opt-in target-side command session (cwd/output file/background jobs).
    enable_session: bool = False
    # Opt-in bounded MySQL/PostgreSQL query tool.
    enable_db: bool = False
    # Executor transcript compression threshold in characters.  The effective
    # value is min(configured, context_window_chars * 0.35); the old 160K
    # fallback almost never triggered on 1M-context models.
    executor_compress_chars: int = Field(default=28000, ge=4000)
    workbench_max_connections: int = Field(default=256, ge=1, le=4096)
    workbench_max_bytes: int = Field(default=33554432, ge=1024)
    workbench_max_connection_bytes: int = Field(default=4194304, ge=1024)
    local_command_allowlist: list[str] = Field(
        default_factory=lambda: [
            "python3",
            "python",
            "file",
            "strings",
            "xxd",
            "base64",
            "sha256sum",
            "grep",
            "sed",
            "awk",
            "jq",
            "tar",
            "unzip",
        ]
    )
    local_command_timeout_seconds: int = 20
    local_command_max_output_bytes: int = 1_048_576
    max_same_hypothesis: int = 3
    max_no_progress_tasks: int = 3
    max_repeated_action: int = 2
    max_consecutive_rejections: int = 4
    max_inspect_without_new: int = 2
    max_direction_stalled_tasks: int = 2
    # Run-scoped circuit breaker: identical result for the same
    # tool+method+endpoint family this many times locks the family.
    max_family_repeats: int = 10
    # Independent progress audit cadence in executed tool calls (0 disables).
    progress_audit_every_steps: int = 10
    # Experimental derived evidence and asset views. Kept opt-in until
    # independently evaluated under a fixed model and budget.
    evidence_review_enabled: bool = False
    enable_local_analysis: bool = False
    enable_artifact_handoff: bool = False
    # Single-threaded experiment/recovery policy. Opt-in pending independent
    # model evaluation; no additional model roles or implicit budget increases.
    decision_control_enabled: bool = False
    # Round-based branch fanout.  When enabled, the PM emits a RoundPlan with
    # 1..max_branches_per_round independent directives; each directive becomes
    # a normal task with its own executor session and action budget.  Branches
    # are executed sequentially by the single-threaded runner; the gain is
    # independent search directions plus a shared blackboard, not OS threads.
    branch_mode_enabled: bool = False
    # Enforce machine-checkable task postconditions.  When enabled, an
    # executor ``done`` without the declared fact/marker is recorded as
    # contract_failed instead of a completed task.  Default false for
    # backward-compatible legacy runs; benchmark/multistage enable it.
    enforce_task_contracts: bool = False
    max_branches_per_round: int = Field(default=3, ge=1, le=3)
    branch_tool_calls: int = Field(default=100, ge=1, le=500)
    branch_seconds: int = Field(default=900, ge=1, le=7200)
    # Coverage branches are bounded more tightly than exploit branches so a
    # sequential round always leaves room for the primitive/exploit branch.
    coverage_branch_tool_calls: int = Field(default=20, ge=1, le=200)
    max_control_recoveries: int = Field(default=2, ge=0, le=20)
    max_experiment_slices: int = Field(default=3, ge=1, le=20)
    max_experiment_tool_calls: int = Field(default=40, ge=1)
    max_experiment_seconds: int = Field(default=900, ge=1)
    exploration_reserve_fraction: float = Field(default=0.2, ge=0, lt=1)
    model_latency_fallback_seconds: float = Field(default=15.0, gt=0, allow_inf_nan=False)
    # When true, an act must cite existing facts and declare the expected
    # fact kind once the run has any facts.  Benchmark configs enable it.
    require_fact_grounding: bool = False
    slim_compress_chars: int = Field(default=56000, ge=4000, le=400000)
    slim_compress_prompt_tokens: int = Field(default=38000, ge=4000, le=200000)
    slim_max_tool_result_chars: int = Field(default=3600, ge=1000, le=20000)
    slim_max_tool_result_lines: int = Field(default=100, ge=20, le=500)
    slim_workbench_max_connections: int = Field(default=100_000, ge=64, le=500_000)
    slim_workbench_max_connections_per_call: int = Field(default=512, ge=16, le=10_000)
    slim_workbench_max_connections_per_minute: int = Field(default=1500, ge=32, le=50_000)
    # Hosted containers often deny nested user namespaces (unshare/chroot).
    # When the container itself is the isolation boundary, opt into running
    # workbench scripts directly while keeping the NetBroker proxy/archiving.
    slim_workbench_allow_unsandboxed: bool = False
    # Network mode for workbench.run:
    # - "broker": route through NetBroker proxy (default for backward compat & strict sandboxing)
    # - "direct": run directly on container/local network stack (preserves scrubbed env)
    slim_workbench_network_mode: Literal["broker", "direct"] = "broker"
    slim_workbench_max_bytes: int = Field(default=134_217_728, ge=1_048_576, le=536_870_912)
    slim_surface_gravity_threshold: int = Field(default=12, ge=3, le=100)
    slim_workbench_surface_gravity_threshold: int = Field(default=12, ge=2, le=50)
    slim_surface_gravity_enforce: bool = True
    slim_advisor_role: str | None = None
    slim_advisor_after_calls: int = Field(default=30, ge=2, le=500)
    slim_advisor_after_seconds: int = Field(default=480, ge=10, le=7200)
    slim_advisor_max_consults_per_flag: int = Field(default=3, ge=1, le=10)
    slim_advisor_max_output_chars: int = Field(default=4000, ge=400, le=12000)
    slim_advisor_pivot_enabled: bool = False
    slim_advisor_post_exhaust_calls: int = Field(default=0, ge=0, le=200)
    # Consecutive advisor call failures (network/timeout/billing/auth/empty) before
    # permanently disabling advisor for the remainder of the run/competition (0 = off).
    slim_advisor_circuit_breaker_threshold: int = Field(default=3, ge=0, le=20)
    # Optional ceiling multiplier when sliding-extending hard wall cap upon new official flag.
    slim_flag_extension_max_wall_multiplier: float = Field(default=2.5, ge=1.0, le=10.0)
    # Strip subjective notes/advisor text from cross-wave handoff cards to prevent Wave 2 anchoring.
    slim_handoff_objective_only: bool = False
    # Derived world state: bounded projection of observed assets/endpoints,
    # technologies, hypotheses and coverage.  It is injected as a compact card
    # and preserved across context compression; it never replaces authoritative
    # blackboard facts or flag extraction.
    slim_world_state_enabled: bool = True
    slim_state_card_chars: int = Field(default=1500, ge=400, le=8000)
    slim_state_observe_artifacts: bool = True
    slim_state_observe_max_chars: int = Field(default=65536, ge=4096, le=524288)
    slim_state_inject_every_calls: int = Field(default=6, ge=1, le=50)
    # Generic methodology skills: selected deterministically from profile,
    # observed technologies and stage; loaded on demand via the ``knowledge``
    # meta-tool.  Skills contain no challenge-specific data.
    slim_skills_enabled: bool = True
    slim_skills_inject_limit: int = Field(default=2, ge=1, le=5)
    slim_skills_hint_chars: int = Field(default=1200, ge=400, le=6000)
    # Structured capability tools (surface.extract, http.probe, http.compare).
    # They are exposed only to online runs; offline handout runs keep the
    # smaller primitive surface.
    slim_capability_tools_enabled: bool = True
    # Optional short-context strategy planner (separate model call, JSON
    # hypotheses).  Off by default until an A/B proves net benefit.
    slim_planner_enabled: bool = False
    slim_planner_role: str | None = None
    slim_planner_max_calls_per_flag: int = Field(default=2, ge=0, le=10)
    slim_planner_timeout_seconds: int = Field(default=120, ge=10, le=300)
    # Deterministic stuck hint: consecutive tool calls without any new world
    # state before injecting the uncovered matrix (0 disables).
    slim_state_stuck_calls: int = Field(default=12, ge=0, le=100)
    # Pillar 1: Bounded isolated subtask delegation (one-level deep, zero recursion).
    slim_subtask_enabled: bool = True
    slim_subtask_max_steps: int = Field(default=10, ge=2, le=20)
    slim_subtask_max_per_flag: int = Field(default=4, ge=0, le=20)
    # Pillar 2: Recon checkpoint & hypothesis rollback/branching to break tunnel vision.
    slim_hypothesis_branch_enabled: bool = True
    slim_checkpoint_after_calls: int = Field(default=6, ge=2, le=40)
    slim_max_rollbacks_per_flag: int = Field(default=2, ge=0, le=10)
    slim_auto_branch_nudge_calls: int = Field(default=26, ge=0, le=120)
    slim_model_transient_retries: int = Field(default=2, ge=0, le=5)
    slim_model_transient_backoff_seconds: float = Field(default=10.0, ge=0.0, le=120.0)
    # Optional stall-triggered platform hint fetch (defaults to strictly FREE hints: cost_ratio <= 0.0).
    slim_auto_hint_after_seconds: int = Field(default=480, ge=0, le=7200)
    slim_auto_hint_max_cost_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    snapshot: SnapshotLimits = Field(default_factory=SnapshotLimits)
    success_criteria: SuccessCriteria | None = None
    memory: MemoryConfig = Field(default_factory=MemoryConfig)
    cleanup_instances: bool = True
    log_level: str = "INFO"
    log_file: str | None = None

    @field_validator(
        "max_same_hypothesis",
        "max_no_progress_tasks",
        "max_repeated_action",
        "max_consecutive_rejections",
        "max_inspect_without_new",
        "max_direction_stalled_tasks",
        "max_family_repeats",
        "local_command_timeout_seconds",
        "local_command_max_output_bytes",
    )
    @classmethod
    def _positive(cls, value: int) -> int:
        if int(value) <= 0:
            raise ValueError("value must be positive")
        return int(value)

    @field_validator("progress_audit_every_steps")
    @classmethod
    def _nonnegative(cls, value: int) -> int:
        if int(value) < 0:
            raise ValueError("value must be zero or positive")
        return int(value)


@dataclass(frozen=True)
class LoadedConfig:
    agent: AgentConfig
    models: ModelsConfig | None
    platform: PlatformConfig | None
    agent_path: Path
    state_dir: Path


def _load_json(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ConfigError(f"config root must be an object: {path}")
    return value


def load_scope(path: str | Path) -> Scope:
    file_path = Path(path).expanduser()
    try:
        return Scope.model_validate(_load_json(file_path))
    except ValidationError as exc:
        raise ConfigError(f"invalid scope file {file_path}: {exc}") from exc


def load_budget(path: str | Path) -> Budget:
    file_path = Path(path).expanduser()
    try:
        return Budget.model_validate(_load_json(file_path))
    except ValidationError as exc:
        raise ConfigError(f"invalid budget file {file_path}: {exc}") from exc


def load_challenge_spec(path: str | Path) -> ChallengeSpec:
    file_path = Path(path).expanduser()
    try:
        return ChallengeSpec.model_validate(_load_json(file_path))
    except ValidationError as exc:
        raise ConfigError(f"invalid challenge file {file_path}: {exc}") from exc


def load_config(path: str | Path) -> LoadedConfig:
    agent_path = Path(path).expanduser().resolve()
    try:
        agent = AgentConfig.model_validate(_load_json(agent_path))
    except ValidationError as exc:
        raise ConfigError(f"invalid agent config {agent_path}: {exc}") from exc

    base = agent_path.parent
    models: ModelsConfig | None = None
    platform: PlatformConfig | None = None
    if agent.models:
        model_path = (base / agent.models).resolve() if not Path(agent.models).is_absolute() else Path(agent.models)
        try:
            models = ModelsConfig.model_validate(_load_json(model_path))
        except ValidationError as exc:
            raise ConfigError(f"invalid model config {model_path}: {exc}") from exc
    if agent.platform:
        platform_path = (
            (base / agent.platform).resolve()
            if not Path(agent.platform).is_absolute()
            else Path(agent.platform)
        )
        try:
            platform = PlatformConfig.model_validate(_load_json(platform_path))
        except ValidationError as exc:
            raise ConfigError(f"invalid platform config {platform_path}: {exc}") from exc

    state_dir = Path(agent.state_dir).expanduser()
    if not state_dir.is_absolute():
        state_dir = (base / state_dir).resolve()
    return LoadedConfig(
        agent=agent,
        models=models,
        platform=platform,
        agent_path=agent_path,
        state_dir=state_dir,
    )


def env_value(names: list[str]) -> tuple[str | None, str | None]:
    """Return the first set environment value and its variable name."""
    for name in names:
        value = os.environ.get(name)
        if value:
            return value, name
    return None, None
