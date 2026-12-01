"""Narrow protocols at the trust boundaries.

Consumers receive only the capabilities they need.  In particular, tool
plugins never receive a database handle, a model gateway, a platform client or
any secret.
"""
from __future__ import annotations

from typing import Any, Iterable, Protocol, runtime_checkable

from .contracts import (
    Assessment,
    BudgetState,
    ChallengeInfo,
    ChallengeProgress,
    Claim,
    Event,
    FlagCandidate,
    InstanceInfo,
    ModelResponse,
    ObservationOutcome,
    PolicyDecision,
    Run,
    Snapshot,
    SubmitResponse,
    SubmissionReceipt,
    TaskDecision,
    TaskOutcome,
    TaskRecord,
    ToolCall,
    ToolResult,
    ToolSpec,
    UsageReservation,
    UsageTotals,
)


class ModelGateway(Protocol):
    def complete(
        self,
        *,
        role: str,
        messages: list[dict[str, Any]],
        purpose: str,
        run_id: str,
        task_id: str | None = None,
        json_mode: bool = True,
        cost_budget_active: bool = False,
        max_output_tokens: int | None = None,
        timeout_seconds: float | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
    ) -> ModelResponse: ...


class ToolPlugin(Protocol):
    def spec(self) -> ToolSpec: ...

    def execute(self, args: dict[str, Any], ctx: Any) -> ToolResult: ...


class ToolCatalog(Protocol):
    def get(self, tool_id: str) -> ToolPlugin | None: ...

    def specs(self) -> list[ToolSpec]: ...

    def has(self, tool_id: str) -> bool: ...


class PlatformGateway(Protocol):
    name: str
    submit_idempotent: bool

    def list_challenges(self) -> list[ChallengeInfo]: ...

    def start(self, challenge_id: str) -> InstanceInfo: ...

    def hint(self, challenge_id: str) -> str | None: ...

    def submit(self, challenge_id: str, flag: str) -> SubmitResponse: ...

    def close(self, challenge_id: str) -> bool: ...


class ScopeChecker(Protocol):
    def check_url(self, url: str, scope: Any) -> tuple[bool, str]: ...

    def check_tcp(self, host: str, port: int, scope: Any) -> tuple[bool, str, list[tuple[int, tuple]]]: ...

    def is_reserved_host(self, host: str, port: int) -> bool: ...


class ArtifactSink(Protocol):
    def put_chunks(
        self,
        chunks: Iterable[bytes],
        *,
        run_id: str,
        instance_id: str,
        media_type: str,
        source_tool: str,
        source_action_id: str | None,
        observation_source: Any,
        max_bytes: int,
        parent_artifact_id: str | None = None,
        tainted_values: Iterable[str] = (),
        truncated: bool = False,
    ) -> Any: ...


class ArtifactReader(Protocol):
    def get_ref(self, artifact_id: str) -> Any: ...

    def read(self, artifact_id: str, offset_bytes: int = 0, limit_bytes: int = 65536) -> bytes: ...

    def preview(self, artifact_id: str, max_bytes: int = 1024) -> str: ...


class TaintStore(Protocol):
    def add_tainted_values(
        self, run_id: str, values: Iterable[str], *, first_action_id: str | None = None
    ) -> None: ...

    def is_tainted(self, run_id: str, value: str) -> bool: ...

    def tainted_hashes(self, run_id: str) -> set[str]: ...


class RunStore(Protocol):
    def get_run(self, run_id: str) -> Run: ...

    def transition(self, run_id: str, to_state: Any, reason: str, **fields: Any) -> Run: ...

    def snapshot(self, run_id: str, limits: Any, capabilities: list[dict[str, Any]] | None = None,
                 memory: list[dict[str, Any]] | None = None) -> Snapshot: ...

    def budget_state(self, run_id: str) -> BudgetState: ...

    def reconcile_progress(self, run_id: str, progress: ChallengeProgress) -> ChallengeProgress: ...

    def get_progress(self, platform: str, challenge_id: str) -> ChallengeProgress | None: ...

    def append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> Event: ...

    def list_events(self, run_id: str, limit: int = 100) -> list[Event]: ...


class WorkStore(Protocol):
    def create_task(self, run: Run, decision: TaskDecision, task_id: str) -> TaskRecord: ...

    def finish_task(self, task_id: str, summary: str, stop_reason: str) -> TaskRecord: ...

    def reserve_action(self, task: TaskRecord, call: ToolCall, budget: BudgetState) -> dict[str, Any]: ...

    def finish_action(
        self,
        action_id: str,
        result: ToolResult | None,
        status: Any,
        failure_class: str | None = None,
    ) -> None: ...

    def add_claim(self, claim: Claim) -> Claim: ...

    def list_claims(self, run_id: str, statuses: list[Any] | None = None, limit: int = 100) -> list[Claim]: ...

    def add_candidate(self, candidate: FlagCandidate) -> FlagCandidate: ...

    def find_candidate(self, run_id: str, normalized_value: str) -> FlagCandidate | None: ...

    def update_candidate_status(self, candidate_id: str, status: Any, reason: str | None = None) -> None: ...


class SubmissionLedger(Protocol):
    def reserve_submission(
        self,
        run: Run,
        candidate: FlagCandidate,
        *,
        progress: ChallengeProgress | None,
    ) -> tuple[dict[str, Any], bool]: ...

    def mark_attempted(self, submission_id: str) -> None: ...

    def store_receipt(self, receipt: SubmissionReceipt) -> SubmissionReceipt: ...

    def update_progress(self, progress: ChallengeProgress) -> ChallengeProgress: ...

    def terminal_receipt(
        self, platform: str, challenge_id: str, instance_id: str, dedupe_key: str
    ) -> SubmissionReceipt | None: ...

    def pending_submissions(self, run_id: str) -> list[dict[str, Any]]: ...


class UsageStore(Protocol):
    def reserve_usage(self, reservation: UsageReservation) -> str: ...

    def finish_usage(
        self,
        usage_id: str,
        *,
        prompt_tokens: int | None,
        completion_tokens: int | None,
        cost_estimate: float | None,
        cost_known: bool,
        state: str,
        request_id: str | None = None,
        latency_ms: int | None = None,
        error_code: str | None = None,
    ) -> None: ...

    def usage_totals(self, run_id: str) -> UsageTotals: ...


class ControlStore(Protocol):
    def stop_requested(self, run_id: str) -> bool: ...

    def pause_requested(self, run_id: str) -> bool: ...

    def request_pause(self, run_id: str) -> None: ...

    def request_resume(self, run_id: str) -> None: ...

    def request_stop(self, run_id: str) -> None: ...


class PolicyEngine(Protocol):
    def precheck_decision(
        self, decision: TaskDecision, run: Run, budget: BudgetState, catalog: ToolCatalog
    ) -> PolicyDecision: ...

    def precheck_call(
        self,
        call: ToolCall,
        spec: ToolSpec,
        task: TaskRecord,
        run: Run,
        budget: BudgetState,
    ) -> PolicyDecision: ...

    def assess(self, run: Run, call: ToolCall, spec: ToolSpec, result: ToolResult) -> Assessment: ...


class ObservationSink(Protocol):
    def execute(self, task: TaskRecord, call: ToolCall, spec: ToolSpec) -> ObservationOutcome: ...

    def record_claims(self, task: TaskRecord, drafts: list[dict[str, Any]]) -> list[Claim]: ...

    def budget_state(self) -> BudgetState: ...

    def working_state(self) -> dict[str, Any]: ...

    def should_stop(self) -> bool: ...


class DecisionMaker(Protocol):
    def decide(
        self,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> TaskDecision: ...


class Executor(Protocol):
    def run_task(
        self,
        task: TaskRecord,
        decision: TaskDecision,
        sink: ObservationSink,
        budget: BudgetState,
    ) -> TaskOutcome: ...


class FlagExtractor(Protocol):
    def extract(
        self,
        *,
        run: Run,
        artifact: Any,
        raw_bytes: bytes,
        source_class: Any,
        tainted_hashes: set[str],
        strong_origin: bool = False,
    ) -> list[FlagCandidate]: ...


class Submitter(Protocol):
    def submit(
        self,
        run: Run,
        candidate: FlagCandidate,
        progress: ChallengeProgress | None,
    ) -> SubmissionReceipt: ...

    def reconcile_pending(self, run: Run) -> list[SubmissionReceipt]: ...


class MemoryReader(Protocol):
    def search(self, query: str, limit: int = 5) -> list[Any]: ...


@runtime_checkable
class MemoryService(MemoryReader, Protocol):
    """Optional runtime service; publication is never exposed to the model."""

    def search(self, query: str, limit: int = 5, *, run_id: str | None = None,
               tool_ids: set[str] | None = None) -> list[Any]: ...
    def prepare_decision(self, run_id: str, decision: TaskDecision,
                         recalled_ids: set[str]) -> TaskDecision: ...
    def reserve_trial(self, run_id: str, task_id: str, decision: TaskDecision) -> None: ...
    def record_trial(self, run_id: str, task_id: str, decision: TaskDecision,
                     calls: int, seconds: float, new_information: int,
                     stop_reason: str) -> None: ...
    def propose(self, run_id: str, value: dict[str, Any]) -> str: ...
    def capture_run(self, run_id: str) -> list[str]: ...
