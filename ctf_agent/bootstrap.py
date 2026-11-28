"""Composition root.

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
from .core.prime_minister import PrimeMinister
from .core.runner import Runner, RunnerDeps
from .core.slim_runner import SlimRunner, SlimRunnerDeps
from .errors import ConfigError
from .executor.executor import LlmExecutor
from .ids import new_id
from .memory.service import HanlinMemory
from .models.fake import ScriptedModelGateway
from .models.router import ModelRouter
from .platform.base import platform_host_port
from .platform.extractor import RegexFlagExtractor
from .platform.mock import MockPlatform
from .platform.submitter import SubmitterImpl
from .platform.tsec import TsecClient
from .policy.assessor import Assessor
from .policy.precheck import Prechecker
from .policy.scope import ScopeChecker
from .tools.artifact_read import ArtifactReadTool
from .tools.credential_candidates import CredentialCandidatesTool
from .tools.credential_test import CredentialTestTool
from .tools.db_query import DbQueryTool
from .tools.discovery import HttpDiscoverTool
from .tools.fixture_replay import FixtureReplayTool
from .tools.http_download import HttpDownloadTool
from .tools.http_lfi import HttpLfiTool
from .tools.http_probe import HttpProbeTool
from .tools.http_request import HttpRequestTool
from .tools.js_endpoints import JsEndpointTool
from .tools.log_poison import LogPoisonTool
from .tools.net_discover import NetDiscoverTool
from .tools.notes import NotesUpdateTool
from .tools.privesc_check import PrivescCheckTool
from .tools.kb import KbReadTool, KbSearchTool
from .tools.local_command import LocalCommandTool
from .tools.local_python import LocalPythonTool
from .tools.local_analysis import LocalAnalysisTool
from .tools.response_compare import ResponseCompareTool
from .tools.redis_command import RedisCommandTool
from .tools.registry import ToolRegistry
from .tools.session_tool import TargetSessionTool
from .tools.ssh_exec import SshExecTool
from .tools.ssh_session import SshSessionTool
from .tools.surface_extract import SurfaceExtractTool
from .tools.target_file import TargetFileTool
from .tools.target_process import TargetProcessTool
from .tools.tcp_exchange import TcpExchangeTool
from .tools.tcp_port_scan import TcpPortScanTool
from .tools.workbench import WorkbenchTool
from .tools.todo_write import TodoWriteTool
from .tools.wordlists import WordlistTool


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def build_catalog(
    *,
    profile: str = "production",
    enable_local_command: bool = False,
    enable_local_python: bool = False,
    enable_local_analysis: bool = False,
    enable_workbench: bool = False,
    enable_pivot: bool = False,
    enable_web_rce: bool = False,
    enable_ssh: bool = False,
    enable_credential_test: bool = False,
    enable_privesc: bool = False,
    enable_net_discover: bool = False,
    enable_session: bool = False,
    enable_db: bool = False,
    enable_notes: bool = False,
    fixture_responses: dict[str, dict[str, Any]] | None = None,
    strict_contracts: bool = True,
) -> ToolRegistry:
    tools = [
        HttpRequestTool(),
        HttpDownloadTool(),
        ArtifactReadTool(),
        HttpLfiTool(),
        HttpDiscoverTool(),
        HttpProbeTool(),
        JsEndpointTool(),
        KbSearchTool(),
        KbReadTool(),
        SurfaceExtractTool(),
        TodoWriteTool(),
        WordlistTool(),
        TcpExchangeTool(),
        TcpPortScanTool(),
        RedisCommandTool(),
    ]
    if enable_local_command:
        tools.append(LocalCommandTool())
    if enable_local_python:
        tools.append(LocalPythonTool())
    if enable_workbench:
        tools.append(WorkbenchTool())
    if enable_web_rce:
        tools.append(LogPoisonTool())
    if enable_ssh:
        tools.extend([SshExecTool(), SshSessionTool()])
    if enable_credential_test:
        tools.extend([CredentialTestTool(), CredentialCandidatesTool()])
    if enable_privesc:
        tools.append(PrivescCheckTool())
    if enable_net_discover:
        tools.append(NetDiscoverTool())
    if enable_session:
        tools.append(TargetSessionTool())
    if enable_db:
        tools.append(DbQueryTool())
    if enable_notes:
        tools.append(NotesUpdateTool())
    if enable_pivot:
        from .tools.pivot import PivotHttpTool, TargetExecTool
        from .tools.pivot_forward import PivotForwardTool

        tools.extend([
            TargetExecTool(), PivotHttpTool(), PivotForwardTool(),
            TargetFileTool(), TargetProcessTool(),
        ])
    if enable_local_analysis:
        tools.extend([LocalAnalysisTool(), ResponseCompareTool()])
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


def build_prechecker(
    *,
    scope_checker: ScopeChecker,
    board: Blackboard,
    run: Run,
    config: Any,
) -> Prechecker:
    def known_artifact(artifact_id: str) -> bool:
        try:
            ref = board.get_artifact_ref(artifact_id)
        except Exception:
            return False
        return ref.run_id == run.run_id or artifact_id in run.carryover_refs

    high_risk: set[str] = set()
    if config.enable_local_command:
        high_risk.add("local.command")
    if getattr(config, "enable_local_python", False):
        high_risk.add("local.python")
    if getattr(config, "enable_workbench", False):
        high_risk.add("workbench.run")
    if getattr(config, "enable_web_rce", False):
        high_risk.add("web.log_poison")
    if getattr(config, "enable_ssh", False):
        high_risk.update({"ssh.exec", "ssh.session"})
    if getattr(config, "enable_pivot", False):
        high_risk.update({
            "target.exec", "pivot.http", "pivot.forward",
            "target.file", "target.process",
        })
    if getattr(config, "enable_credential_test", False):
        high_risk.add("credential.test")
    if getattr(config, "enable_privesc", False):
        high_risk.add("privesc.check")
    if getattr(config, "enable_net_discover", False):
        high_risk.add("net.discover")
    if getattr(config, "enable_session", False):
        high_risk.add("target.session")
    if getattr(config, "enable_db", False):
        high_risk.add("db.query")
    return Prechecker(
        scope_checker,
        known_artifact=known_artifact,
        allowed_high_risk_tools=high_risk,
        local_command_allowlist=set(config.local_command_allowlist),
    )


def build_assessor(board: Blackboard) -> Assessor:
    def lookup(artifact_id: str):
        try:
            return board.get_artifact_ref(artifact_id)
        except Exception:
            return None

    return Assessor(
        artifact_lookup=lookup,
        artifact_taint=board.get_artifact_tainted,
        taint_store=board,
    )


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


def build_live_runner(
    *,
    loaded: LoadedConfig,
    board: Blackboard,
    run: Run,
    platform: Any | None,
    cleanup: Callable[[], None] | None = None,
    success_criteria: SuccessCriteria | None = None,
    memory: Any | None = None,
    transport_factory: Callable[[str], Any] | None = None,
) -> Runner:
    if loaded.models is None:
        raise ConfigError("a model configuration is required for live runs")
    catalog = build_catalog(
        profile=loaded.agent.tool_profile,
        enable_local_command=loaded.agent.enable_local_command,
        enable_local_python=loaded.agent.enable_local_python,
        enable_local_analysis=loaded.agent.enable_local_analysis,
        enable_workbench=bool(getattr(loaded.agent, "enable_workbench", False)),
        enable_pivot=bool(getattr(loaded.agent, "enable_pivot", False)),
        enable_web_rce=bool(getattr(loaded.agent, "enable_web_rce", False)),
        enable_ssh=bool(getattr(loaded.agent, "enable_ssh", False)),
        enable_credential_test=bool(
            getattr(loaded.agent, "enable_credential_test", False)
        ),
        enable_privesc=bool(getattr(loaded.agent, "enable_privesc", False)),
        enable_net_discover=bool(
            getattr(loaded.agent, "enable_net_discover", False)
        ),
        enable_session=bool(getattr(loaded.agent, "enable_session", False)),
        enable_db=bool(getattr(loaded.agent, "enable_db", False)),
        strict_contracts=loaded.agent.strict_contracts,
    )
    models = build_models_from_config(
        loaded.models,
        usage_store=board,
        event_sink=lambda run_id, event_type, payload: board.append_event(
            run_id, event_type, payload
        ),
        transport_factory=transport_factory,
    )
    reserved = platform_host_port(platform.base_url) if hasattr(platform, "base_url") else set()
    scope_checker = build_scope_checker(reserved)
    prechecker = build_prechecker(
        scope_checker=scope_checker, board=board, run=run, config=loaded.agent
    )
    assessor = build_assessor(board)
    extractor = RegexFlagExtractor()
    submitter = SubmitterImpl(board, platform) if platform is not None else None
    pm = PrimeMinister(models)
    executor = LlmExecutor(models, catalog, loaded.agent)
    deps = RunnerDeps(
        blackboard=board,
        catalog=catalog,
        models=models,
        platform=platform,
        pm=pm,
        executor=executor,
        prechecker=prechecker,
        assessor=assessor,
        extractor=extractor,
        submitter=submitter,
        memory=memory if memory is not None else HanlinMemory(board, loaded.agent.memory),
        config=loaded.agent,
        clock=board.clock,
        cleanup=cleanup,
        success_criteria=success_criteria or loaded.agent.success_criteria,
    )
    return Runner(deps, run.run_id)


def build_slim_runner(
    *,
    loaded: LoadedConfig,
    board: Blackboard,
    run: Run,
    platform: Any | None,
    cleanup: Callable[[], None] | None = None,
) -> SlimRunner:
    """Build the continuous single-loop ``--mode slim`` runner (decisions.md #56)."""
    catalog = build_catalog(
        profile=loaded.agent.tool_profile,
        enable_workbench=True,
        enable_notes=True,
        enable_ssh=loaded.agent.enable_ssh,
        enable_pivot=loaded.agent.enable_pivot,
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
    )
    submitter = SubmitterImpl(board, platform) if platform is not None else None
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
    )
    return SlimRunner(deps, run.run_id)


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
    enable_local_command: bool = False,
    enable_local_python: bool = False,
) -> tuple[Runner, Blackboard]:
    board = Blackboard(state_dir)
    if board.get_run(run.run_id).run_id != run.run_id:
        raise ConfigError("run was not created on this blackboard")
    if getattr(script, "usage_store", None) is None:
        script.usage_store = board
    catalog = build_catalog(
        profile="test",
        enable_local_command=enable_local_command,
        enable_local_python=enable_local_python,
        enable_local_analysis=bool(getattr(config, "enable_local_analysis", False)),
        enable_workbench=bool(getattr(config, "enable_workbench", False)),
        enable_pivot=bool(getattr(config, "enable_pivot", False)),
        enable_web_rce=bool(getattr(config, "enable_web_rce", False)),
        enable_ssh=bool(getattr(config, "enable_ssh", False)),
        enable_credential_test=bool(
            getattr(config, "enable_credential_test", False)
        ),
        enable_privesc=bool(getattr(config, "enable_privesc", False)),
        enable_net_discover=bool(getattr(config, "enable_net_discover", False)),
        enable_session=bool(getattr(config, "enable_session", False)),
        enable_db=bool(getattr(config, "enable_db", False)),
        fixture_responses=fixture_responses,
    )
    # Keep the catalog and prechecker opt-ins identical for this offline
    # composition path; otherwise a tool can be registered but immediately
    # denied (or vice versa).
    effective_config = config.model_copy(
        update={
            "enable_local_command": enable_local_command,
            "enable_local_python": enable_local_python,
            "enable_web_rce": bool(getattr(config, "enable_web_rce", False)),
            "enable_ssh": bool(getattr(config, "enable_ssh", False)),
        }
    )
    scope_checker = build_scope_checker()
    prechecker = build_prechecker(
        scope_checker=scope_checker, board=board, run=run, config=effective_config
    )
    assessor = build_assessor(board)
    submitter = SubmitterImpl(board, platform)
    pm = PrimeMinister(script)
    executor = LlmExecutor(script, catalog, effective_config)
    deps = RunnerDeps(
        blackboard=board,
        catalog=catalog,
        models=script,
        platform=platform,
        pm=pm,
        executor=executor,
        prechecker=prechecker,
        assessor=assessor,
        extractor=RegexFlagExtractor(),
        submitter=submitter,
        memory=HanlinMemory(board, effective_config.memory),
        config=effective_config,
        clock=board.clock,
        cleanup=cleanup,
        success_criteria=success_criteria or effective_config.success_criteria,
    )
    return Runner(deps, run.run_id), board
