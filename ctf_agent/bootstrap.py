"""Composition root for the slim execution core.

Concrete adapters are constructed here; the runner only receives interfaces.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from .blackboard.store import Blackboard
from .config import LoadedConfig, ModelsConfig, PlatformConfig
from .contracts import (
    Budget,
    ChallengeSpec,
    ClaimStatus,
    Run,
    Scope,
    SuccessCriteria,
)
from .core.slim_runner import SlimRunner, SlimRunnerDeps
from .errors import ConfigError
from .ids import new_id
from .models.fake import ScriptedModelGateway
from .models.router import ModelRouter
from .platform.base import platform_host_port
from .platform.extractor import RegexFlagExtractor
from .platform.mock import MockPlatform
from .platform.submitter import SubmitterImpl
from .platform.tsec import TsecClient
from .policy.scope import ScopeChecker
from .tools.artifact_read import ArtifactReadTool
from .tools.browser_act import BrowserActTool
from .tools.fixture_replay import FixtureReplayTool
from .tools.http_compare import HttpCompareTool
from .tools.http_probe import HttpProbeTool
from .tools.http_request import HttpRequestTool
from .tools.notes import NotesUpdateTool
from .tools.oob_listen import OobListenTool
from .tools.registry import ToolRegistry
from .tools.session_pty import SessionPtyTool
from .tools.ssh_exec import SshExecTool
from .tools.surface_extract import SurfaceExtractTool
from .tools.web_search import WebSearchTool
from .tools.wordlists import WordlistTool
from .tools.workbench import WorkbenchTool
from .tools.workspace_inspect import WorkspaceInspectTool


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def build_catalog(
    *,
    profile: str = "production",
    enable_workbench: bool = True,
    enable_notes: bool = True,
    enable_ssh: bool = False,
    enable_web_search: bool = False,
    enable_capability_tools: bool = False,
    enable_browser: bool = False,
    enable_session_pty: bool = False,
    enable_oob: bool = False,
    web_search_provider: str = "deepseek",
    web_search_endpoint: str | None = None,
    web_search_api_key_env: str | None = None,
    web_search_timeout_seconds: float = 12.0,
    fixture_responses: dict[str, dict[str, Any]] | None = None,
    strict_contracts: bool = True,
    **_ignored: Any,
) -> ToolRegistry:
    """Build the narrow orthogonal tool catalog (<= 6 production primitives by default)."""
    tools: list[Any] = [
        HttpRequestTool(),
        ArtifactReadTool(),
        WordlistTool(),
        WorkspaceInspectTool(),
    ]
    if enable_workbench:
        tools.append(WorkbenchTool())
    if enable_notes:
        tools.append(NotesUpdateTool())
    if enable_capability_tools:
        tools.extend([SurfaceExtractTool(), HttpProbeTool(), HttpCompareTool()])
    if enable_browser:
        tools.append(BrowserActTool())
    if enable_session_pty:
        tools.append(SessionPtyTool())
    if enable_oob:
        tools.append(OobListenTool())
    if enable_ssh:
        tools.append(SshExecTool())
    if enable_web_search:
        tools.append(
            WebSearchTool(
                provider=web_search_provider,
                endpoint=web_search_endpoint,
                api_key_env=web_search_api_key_env,
                timeout_seconds=web_search_timeout_seconds,
            )
        )
    if profile == "test":
        tools.append(FixtureReplayTool(fixture_responses or {}))
    return ToolRegistry(
        tools,
        profile=profile,  # type: ignore[arg-type]
        strict_contracts=strict_contracts,
        project_root=PROJECT_ROOT,
    )


def build_models_from_config(
    models_config: ModelsConfig,
    *,
    usage_store: Any,
    event_sink: Callable[[str, str, dict[str, Any]], None] | None = None,
    transport_factory: Callable[[str], Any] | None = None,
) -> ModelRouter:
    return ModelRouter(
        models_config,
        usage_store=usage_store,
        event_sink=event_sink,
        transport_factory=transport_factory,
    )


def build_platform_from_config(platform_config: PlatformConfig | None) -> Any | None:
    if platform_config is None or platform_config.kind == "none":
        return None
    if platform_config.kind == "mock":
        return MockPlatform([])
    base_url = os.environ.get(platform_config.base_url_env, "").strip()
    token = os.environ.get(platform_config.token_env, "").strip()
    if not base_url or not token:
        raise ConfigError(
            f"platform environment variables are missing: "
            f"{platform_config.base_url_env}, {platform_config.token_env}"
        )
    from .redaction import register_operator_secret

    register_operator_secret(token)
    client = TsecClient(base_url, token, timeout=float(platform_config.timeout_seconds))
    client.submit_idempotent = bool(platform_config.submit_idempotent)
    return client


def build_scope_checker(reserved_hosts: set[str] | None = None) -> ScopeChecker:
    return ScopeChecker(reserved_hosts or set())


def _scope_signature(scope: Scope) -> tuple:
    return (
        scope.scope_id,
        tuple(scope.allowed_hosts),
        tuple(scope.allowed_cidrs),
        tuple(scope.allowed_ports),
        tuple(scope.allowed_schemes),
        tuple(scope.deny_hosts),
        tuple(scope.deny_cidrs),
        scope.allow_insecure_tls,
        scope.allow_broad_cidrs,
        scope.allow_raw_tcp,
        tuple(scope.allowed_pivot_cidrs),
        tuple(scope.allowed_pivot_hosts),
    )


def create_run(
    board: Blackboard,
    *,
    challenge: ChallengeSpec,
    scope: Scope,
    budget: Budget,
    target: str | None,
    instance_id: str | None = None,
    platform_name: str = "",
    config_path: str | None = None,
    run_id: str | None = None,
    carryover_run_id: str | None = None,
    carryover_refs: list[str] | None = None,
    allow_cross_instance_carryover: bool = False,
    baseline_correct_flag_count: int = 0,
    official_flag_count: int = 0,
    official_correct_flag_count: int = 0,
    official_is_completed: bool = False,
    metadata: dict[str, Any] | None = None,
) -> Run:
    refs = list(carryover_refs or [])
    effective_instance = instance_id
    if carryover_run_id:
        old = board.get_run(carryover_run_id)
        if instance_id is None:
            effective_instance = old.instance_id
        if old.challenge_id != challenge.challenge_id:
            raise ConfigError("carryover run has a different challenge_id")
        if (
            old.instance_id != effective_instance
            and not allow_cross_instance_carryover
        ):
            raise ConfigError(
                "carryover is only allowed for the same instance_id "
                "(set allow_cross_instance_carryover for same-target primitive memory)"
            )
        if platform_name and old.platform and old.platform != platform_name:
            raise ConfigError("carryover run has a different platform")
        if old.target != target and not allow_cross_instance_carryover:
            raise ConfigError(
                "carryover run has a different target "
                "(allowed with cross-instance primitive memory; host is adapted)"
            )
        if _scope_signature(old.scope) != _scope_signature(scope):
            raise ConfigError("carryover run has a different authorization scope")
        verified_claims = {
            claim.claim_id
            for claim in board.list_claims(
                carryover_run_id, statuses=[ClaimStatus.VERIFIED], limit=1000
            )
        }
        for ref in refs:
            if ref in verified_claims:
                continue
            if ref.startswith("art-"):
                old_ref = board.get_artifact_ref(ref)
                if old_ref.run_id == carryover_run_id:
                    continue
            raise ConfigError(f"carryover ref is not a verified claim or old-run artifact: {ref}")
    elif refs:
        raise ConfigError("carryover_refs require carryover_run_id")

    run = Run(
        run_id=run_id or new_id("run"),
        challenge_id=challenge.challenge_id,
        instance_id=effective_instance
        or ("inst-local-" + new_id("instance").split("-")[-1]),
        platform=platform_name,
        goal=challenge.goal,
        target=target,
        scope=scope,
        budget=budget,
        baseline_correct_flag_count=baseline_correct_flag_count,
        official_flag_count=official_flag_count,
        official_correct_flag_count=official_correct_flag_count,
        official_is_completed=official_is_completed,
        carryover_run_id=carryover_run_id,
        carryover_refs=refs,
        config_path=config_path,
        metadata=metadata or {},
    )
    return board.create_run(run)


def build_slim_runner(
    *,
    loaded: LoadedConfig,
    board: Blackboard,
    run: Run,
    platform: Any | None,
    cleanup: Callable[[], None] | None = None,
    transport_factory: Callable[[str], Any] | None = None,
    initial_role: str = "executor",
    advisor_enabled: bool | None = None,
    advisor_breaker: Any | None = None,
    budget_extension_provider: Callable[[dict[str, Any]], dict[str, int] | None] | None = None,
) -> Any:
    """Build the configured execution engine (slim by default, v4 opt-in)."""
    if loaded.models is None:
        raise ConfigError("a model configuration is required for live runs")
    catalog = build_catalog(
        profile=loaded.agent.tool_profile,
        enable_workbench=True,
        enable_notes=True,
        enable_ssh=loaded.agent.enable_ssh,
        enable_web_search=loaded.agent.enable_web_search,
        enable_capability_tools=bool(
            getattr(loaded.agent, "slim_capability_tools_enabled", True)
        ),
        enable_browser=bool(getattr(loaded.agent, "enable_browser", False)),
        enable_session_pty=bool(getattr(loaded.agent, "enable_session_pty", False)),
        enable_oob=bool(getattr(loaded.agent, "enable_oob", False)),
        web_search_provider=loaded.agent.web_search_provider,
        web_search_endpoint=loaded.agent.web_search_endpoint,
        web_search_api_key_env=loaded.agent.web_search_api_key_env,
        web_search_timeout_seconds=loaded.agent.web_search_timeout_seconds,
        strict_contracts=loaded.agent.strict_contracts,
    )
    reserved = (
        platform_host_port(platform.base_url)
        if platform is not None and hasattr(platform, "base_url")
        else set()
    )
    scope_checker = build_scope_checker(reserved)
    models = build_models_from_config(
        loaded.models,
        usage_store=board,
        event_sink=lambda run_id, event_type, payload: board.append_event(
            run_id, event_type, payload
        ),
        transport_factory=transport_factory,
    )
    submitter = SubmitterImpl(board, platform) if platform is not None else None
    if str(getattr(loaded.agent, "runner_engine", "slim") or "slim").lower() == "v4":
        from .core.v4 import V4Deps, V4Orchestrator

        v4_deps = V4Deps(
            blackboard=board,
            catalog=catalog,
            models=models,
            platform=platform,
            scope_checker=scope_checker,
            extractor=RegexFlagExtractor(),
            submitter=submitter,
            config=loaded.agent,
            cleanup=cleanup,
            initial_role=initial_role,
            orchestrator_role=getattr(loaded.agent, "v4_orchestrator_role", None),
            thinking_role="thinking_executor",
        )
        return V4Orchestrator(v4_deps, run.run_id)
    deps = SlimRunnerDeps(
        blackboard=board,
        catalog=catalog,
        models=models,
        platform=platform,
        scope_checker=scope_checker,
        extractor=RegexFlagExtractor(),
        submitter=submitter,
        config=loaded.agent,
        clock=board.clock,
        cleanup=cleanup,
        advisor_breaker=advisor_breaker,
        budget_extension_provider=budget_extension_provider,
    )
    return SlimRunner(
        deps,
        run.run_id,
        initial_role=initial_role,
        advisor_enabled=advisor_enabled,
    )


build_live_runner = build_slim_runner


def build_offline_runner(
    *,
    state_dir: str | Path,
    run: Run,
    script: ScriptedModelGateway,
    fixture_responses: dict[str, dict[str, Any]],
    platform: MockPlatform,
    config: Any,
    cleanup: Callable[[], None] | None = None,
    success_criteria: SuccessCriteria | None = None,
    **_ignored: Any,
) -> tuple[SlimRunner, Blackboard]:
    board = Blackboard(state_dir)
    if board.get_run(run.run_id).run_id != run.run_id:
        raise ConfigError("run was not created on this blackboard")
    if getattr(script, "usage_store", None) is None:
        script.usage_store = board
    catalog = build_catalog(
        profile="test",
        enable_workbench=True,
        enable_notes=True,
        enable_ssh=bool(getattr(config, "enable_ssh", False)),
        fixture_responses=fixture_responses,
    )
    scope_checker = build_scope_checker()
    submitter = SubmitterImpl(board, platform)
    deps = SlimRunnerDeps(
        blackboard=board,
        catalog=catalog,
        models=script,
        platform=platform,
        scope_checker=scope_checker,
        extractor=RegexFlagExtractor(),
        submitter=submitter,
        config=config,
        clock=board.clock,
        cleanup=cleanup,
    )
    return SlimRunner(deps, run.run_id), board
