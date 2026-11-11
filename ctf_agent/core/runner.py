"""Single-run orchestration.

The loop is deliberately synchronous and single-writer.  Every piece of
durable state goes through the blackboard; the planner and executor rebuild
their context from the blackboard on every call.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..redaction import decode_preview
from ..blackboard.store import Blackboard
from ..contracts import (
    ActionStatus,
    Assessment,
    BudgetState,
    CandidateStatus,
    ChallengeProgress,
    Claim,
    ClaimStatus,
    ClaimStrength,
    Fact,
    FactKind,
    FactStatus,
    FailureClass,
    IntentRecord,
    IntentStatus,
    ObservationOutcome,
    ObservationSource,
    Run,
    RunStatus,
    SnapshotLimits,
    SubmissionReceipt,
    SubmissionStatus,
    TaskDecision,
    TaskOutcome,
    TaskRecord,
    ToolCall,
    ToolResult,
    ToolResultStatus,
    ToolSpec,
)
from .. import facts as fact_ingest
from .. import progress as progress_signals
from .. import verify as fact_verify
from ..errors import (
    ArtifactAccessError,
    BudgetExhausted,
    ConfigError,
    ModelDeadlineExhausted,
    ModelError,
    ModelFormatError,
    ModelIncompatible,
    PlatformError,
)
from ..ids import new_id
from ..jsonutil import canonical_json, sha256_hex
from ..redaction import redact_text, redact_url, truncate_for_prompt
from ..timeutil import utc_now
from ..tool_context import ToolContext
from ..cookies import OriginCookieJar
from .state import is_complete, new_flags_this_run


@dataclass
class RunOutcome:
    run_id: str
    status: str
    reason: str
    accepted_new_flags: int = 0
    tool_calls: int = 0


@dataclass
class RunnerDeps:
    blackboard: Blackboard
    catalog: Any
    models: Any
    platform: Any | None
    pm: Any
    executor: Any
    prechecker: Any
    assessor: Any
    extractor: Any
    submitter: Any | None
    memory: Any
    config: Any
    clock: Any
    cleanup: Callable[[], None] | None = None
    success_criteria: Any | None = None


class ScopedArtifactReader:
    def __init__(self, board: Blackboard, run_id: str, allowed_external_ids: set[str]):
        self.board = board
        self.run_id = run_id
        self.allowed = allowed_external_ids

    def get_ref(self, artifact_id: str):
        ref = self.board.get_artifact_ref(artifact_id)
        if ref.run_id != self.run_id and artifact_id not in self.allowed:
            raise ArtifactAccessError("artifact belongs to another run and was not carried over")
        return ref

    def read(self, artifact_id: str, offset_bytes: int = 0, limit_bytes: int = 65536) -> bytes:
        self.get_ref(artifact_id)
        return self.board.read_artifact(
            artifact_id,
            run_id=self.run_id,
            offset_bytes=offset_bytes,
            limit_bytes=limit_bytes,
            allowed_external_ids=self.allowed,
        )

    def preview(self, artifact_id: str, max_bytes: int = 1024) -> str:
        self.get_ref(artifact_id)
        return self.board.artifacts.preview(
            artifact_id,
            run_id=self.run_id,
            max_bytes=max_bytes,
            allowed_external_ids=self.allowed,
        )


class ScopedArtifactSink:
    def __init__(self, board: Blackboard, run_id: str, instance_id: str):
        self.board = board
        self.run_id = run_id
        self.instance_id = instance_id

    def put_chunks(self, chunks, **kwargs):
        kwargs["run_id"] = self.run_id
        kwargs["instance_id"] = self.instance_id
        return self.board.artifacts.put_chunks(chunks, **kwargs)


class ObservationSinkImpl:
    def __init__(self, deps: RunnerDeps, run: Run, task: TaskRecord,
                 decision: TaskDecision, evidence_signatures: set[str],
                 cookie_jar: OriginCookieJar | None = None):
        self.deps = deps
        self.board = deps.blackboard
        self.run = run
        self.task = task
        self.decision = decision
        self.target = run.target
        self.tool_calls = 0
        self.new_evidence = 0
        self.accepted_new_flags = 0
        self.stop = False
        self.action_contexts: dict[str, dict[str, Any]] = {}
        self.last_context: dict[str, Any] | None = None
        self.recent_signatures: dict[str, tuple[int, int]] = {}
        self.evidence_signatures = evidence_signatures
        self.new_facts: list[str] = []
        self.cookie_jar = cookie_jar or OriginCookieJar()
        self.started = time.monotonic()

    def budget_state(self) -> BudgetState:
        return self.board.budget_state(self.run.run_id)

    def working_state(self) -> dict[str, Any]:
        return self.board.working_state(
            self.run.run_id,
            include_evidence_review=bool(
                getattr(self.deps.config, "evidence_review_enabled", False)
            ),
            include_artifact_handoff=bool(
                getattr(self.deps.config, "enable_artifact_handoff", False)
            ),
            max_family_repeats=int(
                getattr(self.deps.config, "max_family_repeats", 0) or 0
            ),
        )

    def should_stop(self) -> bool:
        if self.stop:
            return True
        if self.board.stop_requested(self.run.run_id) or self.board.pause_requested(
            self.run.run_id
        ):
            return True
        return self.budget_state().exhausted

    # ------------------------------------------------------------------
    def execute(self, task: TaskRecord, call: ToolCall, spec: ToolSpec) -> ObservationOutcome:
        if self.board.stop_requested(self.run.run_id) or self.board.pause_requested(
            self.run.run_id
        ):
            return self._rejected(
                call, "control_requested", "stop/pause requested before tool execution"
            )
        budget = self.budget_state()
        if budget.exhausted:
            self.stop = True
            raise BudgetExhausted(budget.exhausted_reason or "budget exhausted")
        elapsed = time.monotonic() - self.started
        if self.tool_calls >= int(self.decision.max_tool_calls or 0) or elapsed >= float(
            self.decision.max_seconds or 0
        ):
            self.stop = True
            raise BudgetExhausted("task budget exhausted")

        previous = self.recent_signatures.get(call.idempotency_key)
        if (
            previous is not None
            and previous[0] >= int(self.deps.config.max_repeated_action)
            and previous[1] == self.new_evidence
        ):
            return self._rejected(
                call, "repeated_action",
                "identical tool call produced no new evidence; change the hypothesis or arguments",
            )

        # Run-scoped circuit breaker: task-local counters reset at every task,
        # so a planner could otherwise re-issue the same request forever.
        family_threshold = int(
            getattr(self.deps.config, "max_family_repeats", 0) or 0
        )
        if family_threshold > 0:
            locked = self.board.family_locked(
                self.run.run_id, call.tool_id, call.arguments, family_threshold
            )
            if locked:
                family = str(locked["family"])
                unlocks = self.board.family_unlock_count(
                    self.run.run_id, family
                )
                if call.justification and unlocks < 2:
                    self.board.append_event(
                        self.run.run_id,
                        "family_unlock",
                        {
                            "family": family,
                            "unlock": unlocks + 1,
                            "justification": call.justification[:500],
                        },
                    )
                else:
                    return self._rejected(
                        call,
                        "family_locked",
                        (
                            f"request family {family} already returned the "
                            f"same result {locked['repeats']} times; change "
                            "endpoint, method or direction instead of another "
                            "parameter variant"
                        ),
                    )

        precheck = self.deps.prechecker.precheck_call(call, spec, task, self.run, budget)
        if not precheck.allowed:
            self.board.append_event(
                self.run.run_id,
                "action_rejected",
                {
                    "action_id": call.action_id,
                    "tool_id": call.tool_id,
                    "reason_code": precheck.reason_code,
                    "reason": precheck.reason,
                },
            )
            return self._rejected(call, precheck.reason_code, precheck.reason)

        self.board.reserve_action(task, call, budget)
        self.board.start_action(call.action_id)
        reader = ScopedArtifactReader(
            self.board, self.run.run_id, set(self.run.carryover_refs)
        )
        sink = ScopedArtifactSink(self.board, self.run.run_id, self.run.instance_id)
        ctx = ToolContext(
            run_id=self.run.run_id,
            instance_id=self.run.instance_id,
            scope=self.run.scope,
            scope_checker=self.deps.prechecker.scope_checker,
            artifact_sink=sink,
            artifact_reader=reader,
            logger=logging.getLogger("ctf_agent.tool"),
            cancel_event=threading.Event(),
            deadline_monotonic=time.monotonic() + float(call.timeout_seconds or spec.default_timeout_seconds),
            cookie_jar=self.cookie_jar,
            options={
                "action_id": call.action_id,
                "timeout_seconds": call.timeout_seconds or spec.default_timeout_seconds,
                "enable_local_command": bool(self.deps.config.enable_local_command),
                "enable_local_python": bool(
                    getattr(self.deps.config, "enable_local_python", False)
                ),
                "local_command_allowlist": list(self.deps.config.local_command_allowlist),
                "local_command_timeout_seconds": self.deps.config.local_command_timeout_seconds,
                "state_dir": str(self.board.state_dir),
                "workspace": str(self.board.state_dir / "runs" / self.run.run_id / "workspace"),
            },
        )
        tool = self.deps.catalog.get(call.tool_id)
        if tool is None:
            result = self._error_result(call, spec, "unknown_tool", "tool disappeared from the catalog")
        else:
            try:
                result = tool.execute(call.arguments, ctx)
            except Exception as exc:
                result = self._error_result(
                    call, spec, "tool_exception", redact_text(str(exc))
                )
        result = result.model_copy(
            update={
                "action_id": call.action_id,
                "tool_id": spec.tool_id,
                "tool_version": spec.version,
            }
        )
        assessment = self.deps.assessor.assess(self.run, call, spec, result)
        # Progress is decided by what the target returned, not by how the model
        # describes it.  Repeating the same endpoint/status/body is not progress
        # even if the next claim is worded differently.
        observation = progress_signals.observation_signature(
            call.tool_id, call.arguments, result.model_dump(mode="json")
        )
        if observation:
            self._mark_evidence(observation)
        # Deterministic engagement facts.  These do not depend on model text
        # and are what the frontier is computed from.
        for fact in fact_ingest.ingest_observation(
            self.run,
            call,
            result,
            observation_source=assessment.observation_source,
            raw_complete=assessment.raw_complete,
        ):
            stored, created = self.board.add_fact(fact)
            if created:
                self.new_facts.append(stored.fact_id)
        failure = assessment.failure_class.value
        if result.status in {
            ToolResultStatus.TIMEOUT,
            ToolResultStatus.OUTCOME_UNKNOWN,
        } or bool(result.metadata.get("outcome_unknown")):
            self.board.finish_action(
                call.action_id, result, ActionStatus.OUTCOME_UNKNOWN, failure
            )
        else:
            self.board.finish_action(call.action_id, result, ActionStatus.OBSERVED, failure)
            self.board.finish_action(call.action_id, result, ActionStatus.ASSESSED, failure)

        claims: list[Claim] = []
        automatic = self.deps.assessor.automatic_claim(
            self.run, task, call, spec, result, assessment
        )
        if automatic is not None:
            claims.append(self.board.add_claim(automatic))

        raw_bytes = None
        if result.artifact_refs:
            try:
                raw_bytes = self.board.read_artifact(
                    result.artifact_refs[0].artifact_id,
                    run_id=self.run.run_id,
                    allowed_external_ids=set(self.run.carryover_refs),
                )
            except Exception:
                raw_bytes = None
        context = {
            "call": call,
            "spec": spec,
            "result": result,
            "assessment": assessment,
            "raw_bytes": raw_bytes,
        }
        self.action_contexts[call.action_id] = context
        self.last_context = context

        candidates = []
        receipts: list[SubmissionReceipt] = []
        if assessment.flag_scan_eligible and result.artifact_refs:
            tainted = self.board.tainted_hashes(self.run.run_id)
            for ref in result.artifact_refs:
                try:
                    raw = self.board.read_artifact(
                        ref.artifact_id,
                        run_id=self.run.run_id,
                        limit_bytes=ref.size_bytes,
                        allowed_external_ids=set(self.run.carryover_refs),
                    )
                except Exception:
                    continue
                strong_origin = False
                if ref.parent_artifact_id:
                    try:
                        parent = self.board.get_artifact_ref(ref.parent_artifact_id)
                        strong_origin = (
                            parent.observation_source == ObservationSource.TARGET_DIRECT
                            and parent.raw_complete
                        )
                    except Exception:
                        strong_origin = False
                found = self.deps.extractor.extract(
                    run=self.run,
                    artifact=ref,
                    raw_bytes=raw,
                    source_class=ref.observation_source,
                    tainted_hashes=tainted,
                    strong_origin=strong_origin,
                    strong_allowed=assessment.strength == ClaimStrength.STRONG,
                )
                for candidate in found:
                    stored, changed = self.board.add_candidate_with_meta(candidate)
                    candidates.append(stored)
                    if changed:
                        self._mark_evidence(f"candidate|{candidate.value_sha256}")
                    if stored.status.value in {
                        "echo_suppressed",
                        "accepted",
                        "rejected",
                        "duplicate",
                    }:
                        continue
                    if self.deps.submitter is None:
                        continue
                    if self.budget_state().submissions_remaining <= 0:
                        self.stop = True
                        break
                    progress = self.board.get_progress(self.run.platform, self.run.challenge_id)
                    receipt = self.deps.submitter.submit(self.run, stored, progress)
                    receipts.append(receipt)
                    if receipt.status in {
                        SubmissionStatus.ACCEPTED,
                        SubmissionStatus.DUPLICATE,
                    }:
                        self.accepted_new_flags += max(0, int(receipt.new_flag_count))
                        self.board.add_fact(
                            fact_ingest.flag_fact(
                                self.run,
                                value_sha256=stored.value_sha256,
                                evidence=[stored.evidence_ref]
                                if stored.evidence_ref
                                else [],
                                action_id=stored.action_id,
                                accepted=True,
                            )
                        )
                        self.stop = True
                        updated = self.board.get_run(self.run.run_id)
                        if updated.official_is_completed or (
                            updated.official_flag_count > 0
                            and updated.official_correct_flag_count >= updated.official_flag_count
                        ):
                            break
                    elif (
                        receipt.error_code == "progress_reconciled"
                        and int(receipt.new_flag_count) > 0
                    ):
                        # Official progress rose but could not be attributed to
                        # this candidate; return to the planner and re-read it.
                        self.accepted_new_flags += int(receipt.new_flag_count)
                        self.stop = True

        self.tool_calls += 1
        count = 1
        if previous is not None and previous[1] == self.new_evidence:
            count = previous[0] + 1
        self.recent_signatures[call.idempotency_key] = (count, self.new_evidence)
        notes: list[str] = []
        try:
            fingerprint = progress_signals.result_fingerprint(
                call.tool_id, result.model_dump(mode="json")
            )
            repeats = self.board.family_repeat_count(
                self.run.run_id, call.tool_id, call.arguments, fingerprint
            )
            if repeats in {3, 5, 8}:
                notes.append(
                    f"repeat advisory: this tool/method/endpoint family has "
                    f"returned the same result {repeats} times. Change endpoint, "
                    "method, authentication, input channel or encoding instead "
                    "of another parameter value."
                )
        except Exception:
            pass
        return ObservationOutcome(
            action_id=call.action_id,
            result=result,
            assessment=assessment,
            claims=claims,
            candidates=candidates,
            receipts=receipts,
            accepted_new_flags=max(0, self.accepted_new_flags),
            stop_task=self.stop,
            rejected_reason=None,
            notes=notes,
        )

    def record_claims(self, task: TaskRecord, drafts: list[dict[str, Any]]) -> list[Claim]:
        created: list[Claim] = []
        for draft in drafts:
            action_id = draft.get("action_id")
            context = self.action_contexts.get(str(action_id)) if action_id else None
            if context is None:
                # A model may quote an action id loosely.  Claims are still
                # checked against the last raw observation; never trust the
                # model's id without the artifact/quote checks below.
                context = self.last_context
            if context is None:
                self.board.append_event(
                    self.run.run_id,
                    "claim_rejected",
                    {"reason": "no matching action context", "draft": redact_text(canonical_json(draft))[:500]},
                )
                continue
            tainted = self.board.tainted_hashes(self.run.run_id)
            claim = self.deps.assessor.build_claim_from_draft(
                run=self.run,
                task=task,
                call=context["call"],
                result=context["result"],
                assessment=context["assessment"],
                draft=draft,
                raw_bytes=context.get("raw_bytes"),
                tainted_hashes=tainted,
            )
            stored = self.board.add_claim(claim)
            if stored.claim_id == claim.claim_id and claim.quoted_value:
                # A claim only adds evidence when it pins an exact raw value;
                # paraphrased summaries of an already-seen response do not.
                self._mark_evidence(
                    f"claim|{claim.claim_type}|{claim.quoted_value}"
                )
            created.append(stored)
        return created

    def _mark_evidence(self, signature: str) -> None:
        if signature not in self.evidence_signatures:
            self.evidence_signatures.add(signature)
            self.new_evidence += 1

    def _rejected(self, call: ToolCall, code: str, reason: str) -> ObservationOutcome:
        result = ToolResult(
            action_id=call.action_id,
            tool_id=call.tool_id,
            tool_version=call.tool_version,
            status=ToolResultStatus.TOOL_ERROR,
            started_at=utc_now(),
            finished_at=utc_now(),
            preview=f"policy denied: {reason}",
            artifact_refs=[],
            metadata={"policy_reason_code": code},
            raw_complete=False,
            error_code=f"policy_{code}",
            error_message=reason,
        )
        assessment = Assessment(
            observation_source=ObservationSource.MODEL_TEXT,
            strength=ClaimStrength.NONE,
            failure_class=FailureClass.SCOPE_REJECTED,
            raw_complete=False,
            notes=[reason],
            flag_scan_eligible=False,
        )
        return ObservationOutcome(
            action_id=call.action_id,
            result=result,
            assessment=assessment,
            rejected_reason=f"{code}: {reason}",
        )

    def _error_result(self, call: ToolCall, spec: ToolSpec, code: str,
                      message: str) -> ToolResult:
        return ToolResult(
            action_id=call.action_id,
            tool_id=spec.tool_id,
            tool_version=spec.version,
            status=ToolResultStatus.OUTCOME_UNKNOWN,
            started_at=utc_now(),
            finished_at=utc_now(),
            preview=f"tool error: {message}",
            artifact_refs=[],
            metadata={"outcome_unknown": True},
            raw_complete=False,
            error_code=code,
            error_message=message,
        )


_MAX_RUN_FORMAT_ERRORS = 3


def _direction_is_stalled(
    direction_state: dict[str, Any], direction: str, threshold: int
) -> bool:
    if threshold <= 0:
        return False
    state = direction_state.get(direction) or {}
    return int(state.get("budget_exhausted_streak", 0)) >= threshold


def _clamp_act_decision(decision: TaskDecision, run: Run,
                        budget: BudgetState) -> tuple[TaskDecision, dict[str, Any] | None]:
    """Clamp model-requested task limits to the code-enforced budget.

    The planner states a cost ceiling; it does not get to raise the harness
    cap.  Rejecting otherwise-valid decisions because the model wrote 10
    instead of 8 wastes a decision and can stop a productive run.
    """
    if decision.kind.value != "act":
        return decision, None
    requested_calls = int(decision.max_tool_calls or 0)
    cap_calls = min(
        int(run.budget.max_tool_calls_per_task),
        max(0, int(budget.tool_calls_remaining)),
    )
    requested_seconds = int(decision.max_seconds or 0)
    cap_seconds = max(1, int(budget.wall_seconds_remaining))
    changes: dict[str, Any] = {}
    applied_calls = requested_calls
    applied_seconds = requested_seconds
    if cap_calls > 0 and requested_calls > cap_calls:
        applied_calls = cap_calls
        changes["max_tool_calls"] = {
            "requested": requested_calls,
            "applied": cap_calls,
        }
    if requested_seconds > cap_seconds:
        applied_seconds = cap_seconds
        changes["max_seconds"] = {
            "requested": requested_seconds,
            "applied": cap_seconds,
        }
    applied_timebox = decision.timebox_seconds
    if applied_timebox is not None and int(applied_timebox) > applied_seconds:
        changes["timebox_seconds"] = {
            "requested": int(applied_timebox),
            "applied": applied_seconds,
        }
        applied_timebox = applied_seconds
    if not changes:
        return decision, None
    return (
        decision.model_copy(
            update={
                "max_tool_calls": applied_calls,
                "max_seconds": applied_seconds,
                "timebox_seconds": applied_timebox,
            }
        ),
        changes,
    )


class Runner:
    def __init__(self, deps: RunnerDeps, run_id: str):
        self.deps = deps
        self.run_id = run_id
        self.board = deps.blackboard
        self.tool_calls = 0
        self.cookie_jar = OriginCookieJar()

    def run(self) -> RunOutcome:
        board = self.board
        run = board.get_run(self.run_id)
        # A terminal run is immutable: do not append recovery events or move
        # artifacts beneath a finished result.
        if run.status in {
            RunStatus.COMPLETED,
            RunStatus.EXHAUSTED,
            RunStatus.FAILED,
            RunStatus.STOPPED,
        }:
            return self._outcome(run, run.status.value, run.stop_reason or "terminal")
        if run.status == RunStatus.PAUSED:
            return self._outcome(run, "paused", "run is paused")
        report = board.recover(self.run_id)
        board.append_event(self.run_id, "run_recovered", report)
        run = board.get_run(self.run_id)

        if run.status == RunStatus.CREATED:
            board.transition(self.run_id, RunStatus.RUNNING, "start")
        elif run.status == RunStatus.BLOCKED:
            board.transition(self.run_id, RunStatus.RUNNING, "resume-blocked")
        run = board.get_run(self.run_id)

        stagnation = dict(run.metadata.get("stagnation", {}))
        evidence_signatures = set(stagnation.get("evidence_signatures", []))
        criteria = self.deps.success_criteria
        try:
            self._reconcile_start(run)
            if self.deps.submitter is not None:
                for receipt in self.deps.submitter.reconcile_pending(
                    board.get_run(self.run_id)
                ):
                    board.append_event(
                        self.run_id,
                        "submission_reconciled",
                        {
                            "submission_id": receipt.submission_id,
                            "status": receipt.status.value,
                            "new_flag_count": receipt.new_flag_count,
                            "error_code": receipt.error_code,
                        },
                    )
            self._recover_unprocessed_artifacts(board.get_run(self.run_id))
            run = board.get_run(self.run_id)
            if self._maybe_complete(run, criteria):
                board.transition(self.run_id, RunStatus.COMPLETED, "completion_condition_at_start")
                return self._outcome(board.get_run(self.run_id), "completed", "completion_condition")

            while True:
                run = board.get_run(self.run_id)
                if run.status == RunStatus.PAUSED:
                    return self._outcome(run, "paused", "run is paused")
                if board.stop_requested(self.run_id):
                    board.transition(self.run_id, RunStatus.STOPPED, "stop_requested")
                    break
                if board.pause_requested(self.run_id):
                    board.transition(self.run_id, RunStatus.PAUSED, "pause_requested")
                    return self._outcome(board.get_run(self.run_id), "paused", "pause_requested")

                budget = board.budget_state(self.run_id)
                if budget.exhausted:
                    board.transition(self.run_id, RunStatus.EXHAUSTED, budget.exhausted_reason or "budget")
                    break
                if self._maybe_complete(run, criteria):
                    board.transition(self.run_id, RunStatus.COMPLETED, "completion_condition")
                    break

                limits = SnapshotLimits(
                    **self.deps.config.snapshot.model_dump(exclude={"schema_version"})
                )
                capabilities = self.deps.catalog.summaries(include_schema=False)
                memory = [
                    item.model_dump(mode="json")
                    for item in self.deps.memory.search(run.goal, limit=5)
                ]
                snapshot = board.snapshot(
                    self.run_id,
                    limits,
                    capabilities,
                    memory,
                    max_family_repeats=int(
                        getattr(self.deps.config, "max_family_repeats", 0) or 0
                    ),
                    include_evidence_review=bool(
                        getattr(self.deps.config, "evidence_review_enabled", False)
                    ),
                    include_artifact_handoff=bool(
                        getattr(self.deps.config, "enable_artifact_handoff", False)
                    ),
                )
                decision = self.deps.pm.decide(snapshot, run, capabilities)
                if (getattr(self.deps.config, "evidence_review_enabled", False)
                        and decision.kind.value == "act"):
                    from ..evidence_review import review_plan

                    board.append_event(
                        self.run_id, "decision_evidence_review",
                        review_plan(board, self.run_id, decision, snapshot),
                    )
                if decision.kind.value == "act":
                    direction = (
                        str(decision.direction or "other").strip().lower() or "other"
                    )
                    direction_state = (
                        (snapshot.working_state or {}).get("direction_state", {}) or {}
                    )
                    stalled = int(
                        (direction_state.get(direction, {}) or {}).get(
                            "budget_exhausted_streak", 0
                        )
                    )
                    if _direction_is_stalled(
                        direction_state,
                        direction,
                        int(self.deps.config.max_direction_stalled_tasks),
                    ):
                        board.append_event(
                            self.run_id,
                            "decision_direction_stalled",
                            {
                                "direction": direction,
                                "budget_exhausted_streak": stalled,
                                "max": int(self.deps.config.max_direction_stalled_tasks),
                                "hypothesis": (decision.hypothesis or "")[:400],
                            },
                        )
                        stagnation["rejections"] = int(
                            stagnation.get("rejections", 0)
                        ) + 1
                        self._persist_stagnation(stagnation, evidence_signatures)
                        if int(stagnation["rejections"]) >= int(
                            self.deps.config.max_consecutive_rejections
                        ):
                            board.transition(
                                self.run_id, RunStatus.STOPPED, "direction_stalled"
                            )
                            break
                        continue
                if decision.kind.value == "act":
                    # Local read-only tools (current-run artifacts, local
                    # wordlists, deterministic endpoint extraction) are safe
                    # baseline capabilities; network capabilities still come
                    # only from the planner's decision.
                    auto_tools = [
                        tool_id
                        for tool_id in (
                            "artifact.read",
                            "js.extract_endpoints",
                            "surface.extract",
                            "todo.write",
                            "kb.search",
                            "kb.read",
                            "wordlist.read",
                        )
                        if self.deps.catalog.has(tool_id)
                        and tool_id not in decision.allowed_capabilities
                    ]
                    if auto_tools:
                        decision = decision.model_copy(
                            update={
                                "allowed_capabilities": [
                                    *decision.allowed_capabilities,
                                    *auto_tools,
                                ]
                            }
                        )
                decision, clamps = _clamp_act_decision(decision, run, budget)
                if clamps:
                    board.append_event(
                        self.run_id, "decision_clamped", clamps
                    )
                board.append_event(
                    self.run_id, "decision", decision.model_dump(mode="json")
                )
                precheck = self.deps.prechecker.precheck_decision(
                    decision, run, budget, self.deps.catalog
                )
                if not precheck.allowed:
                    board.append_event(
                        self.run_id,
                        "decision_rejected",
                        {
                            "kind": decision.kind.value,
                            "reason_code": precheck.reason_code,
                            "reason": precheck.reason,
                        },
                    )
                    stagnation["rejections"] = int(stagnation.get("rejections", 0)) + 1
                    self._persist_stagnation(stagnation, evidence_signatures)
                    if stagnation["rejections"] >= self.deps.config.max_consecutive_rejections:
                        board.transition(
                            self.run_id, RunStatus.STOPPED, "too_many_decision_rejections"
                        )
                        break
                    continue
                if decision.kind.value == "act":
                    intent_error = self._intent_rejection(decision)
                    if intent_error:
                        board.append_event(
                            self.run_id,
                            "intent_rejected",
                            {
                                "reason": intent_error,
                                "from_fact_ids": list(decision.from_fact_ids),
                                "expected_fact_kind": (
                                    decision.expected_fact_kind.value
                                    if decision.expected_fact_kind
                                    else None
                                ),
                            },
                        )
                        stagnation["rejections"] = int(
                            stagnation.get("rejections", 0)
                        ) + 1
                        self._persist_stagnation(stagnation, evidence_signatures)
                        if int(stagnation["rejections"]) >= int(
                            self.deps.config.max_consecutive_rejections
                        ):
                            board.transition(
                                self.run_id, RunStatus.STOPPED, "invalid_intent"
                            )
                            break
                        continue
                stagnation["rejections"] = 0

                if decision.kind.value == "finish":
                    run = board.get_run(self.run_id)
                    if self._maybe_complete(run, criteria):
                        board.transition(self.run_id, RunStatus.COMPLETED, "finish_and_completion_condition")
                    else:
                        if (decision.proposed_outcome or "").lower() == "completed":
                            board.append_event(
                                self.run_id,
                                "finish_unverified",
                                {"reason": decision.reason or "", "proposed_outcome": decision.proposed_outcome},
                            )
                        board.transition(
                            self.run_id, RunStatus.STOPPED, f"finish: {decision.reason or 'model stop'}"
                        )
                    break

                if decision.kind.value == "inspect":
                    self._handle_inspect(decision, stagnation)
                    if int(stagnation.get("inspect_no_new", 0)) >= self.deps.config.max_inspect_without_new:
                        board.transition(self.run_id, RunStatus.STOPPED, "inspect_no_progress")
                        break
                    self._persist_stagnation(stagnation, evidence_signatures)
                    continue

                hypothesis_hash = sha256_hex((decision.hypothesis or "").strip().lower())
                if (
                    stagnation.get("hypothesis_hash") == hypothesis_hash
                    and int(stagnation.get("hypothesis_count", 0))
                    >= self.deps.config.max_same_hypothesis
                ):
                    board.transition(self.run_id, RunStatus.STOPPED, "repeated_hypothesis")
                    break

                intent = IntentRecord(
                    intent_id=new_id("intent"),
                    run_id=self.run_id,
                    from_fact_ids=list(decision.from_fact_ids),
                    expected_fact_kind=decision.expected_fact_kind,
                    direction=str(decision.direction or "other"),
                    objective=str(decision.objective or ""),
                    hypothesis=decision.hypothesis,
                    expected_observation=decision.expected_observation,
                    timebox_seconds=(
                        int(decision.timebox_seconds)
                        if decision.timebox_seconds is not None
                        else int(decision.max_seconds or 0)
                    ),
                    status=IntentStatus.OPEN,
                )
                board.add_intent(intent)
                task_id = new_id("task")
                task = board.create_task(run, decision, task_id)
                board.update_intent(
                    intent.intent_id,
                    status=IntentStatus.RUNNING,
                    task_id=task_id,
                    started=True,
                )
                sink = ObservationSinkImpl(
                    self.deps,
                    run,
                    task,
                    decision,
                    evidence_signatures,
                    cookie_jar=self.cookie_jar,
                )
                try:
                    outcome = self.deps.executor.run_task(task, decision, sink, budget)
                except BudgetExhausted:
                    board.finish_task(task_id, "budget exhausted", "budget_exhausted")
                    self._fail_intent(intent, "budget_exhausted")
                    board.transition(self.run_id, RunStatus.EXHAUSTED, "budget_exhausted")
                    break
                except ModelFormatError:
                    board.finish_task(task_id, "model format error", "model_format_error")
                    self._fail_intent(intent, "model_format_error")
                    board.transition(self.run_id, RunStatus.BLOCKED, "model_format_error")
                    break
                except ModelIncompatible as exc:
                    board.finish_task(task_id, str(exc), "model_incompatible")
                    self._fail_intent(intent, str(exc))
                    board.append_event(
                        self.run_id,
                        "model_incompatible",
                        {"error": redact_text(str(exc)), "details": exc.details},
                    )
                    board.transition(self.run_id, RunStatus.BLOCKED, "model_incompatible")
                    break
                except ModelError as exc:
                    board.finish_task(task_id, str(exc), "model_error")
                    self._fail_intent(intent, str(exc))
                    board.append_event(
                        self.run_id,
                        "model_failure",
                        {"error": redact_text(str(exc)), "details": exc.details},
                    )
                    board.transition(self.run_id, RunStatus.BLOCKED, "model_error")
                    break
                except PlatformError as exc:
                    board.finish_task(task_id, str(exc), "platform_error")
                    self._fail_intent(intent, str(exc))
                    board.transition(self.run_id, RunStatus.BLOCKED, "platform_error")
                    break
                board.finish_task(task_id, outcome.summary, outcome.stop_reason)
                self._finish_intent(intent, task, decision, outcome, sink)
                if getattr(self.deps.config, "evidence_review_enabled", False):
                    from ..evidence_review import review_task

                    try:
                        updated_intent = board.get_intent(intent.intent_id)
                        if updated_intent is None:
                            raise ValueError("intent missing after task completion")
                        review = review_task(board, task, outcome, updated_intent)
                        board.append_event(
                            self.run_id, "task_evidence_review",
                            review.model_dump(mode="json"),
                        )
                    except Exception as exc:
                        board.append_event(
                            self.run_id, "task_evidence_review_error",
                            {"task_id": task.task_id, "error_type": type(exc).__name__},
                        )
                self.tool_calls += sink.tool_calls
                new_evidence = sink.new_evidence + sink.accepted_new_flags
                if new_evidence > 0:
                    stagnation["no_progress"] = 0
                    stagnation["hypothesis_hash"] = None
                    stagnation["hypothesis_count"] = 0
                    stagnation["format_errors"] = 0
                else:
                    stagnation["no_progress"] = int(stagnation.get("no_progress", 0)) + 1
                    if stagnation.get("hypothesis_hash") == hypothesis_hash:
                        stagnation["hypothesis_count"] = int(
                            stagnation.get("hypothesis_count", 0)
                        ) + 1
                    else:
                        stagnation["hypothesis_hash"] = hypothesis_hash
                        stagnation["hypothesis_count"] = 1
                if outcome.model_format_error:
                    # A malformed model action is a task-level failure, not a
                    # reason to abort the whole run on the first occurrence.
                    stagnation["format_errors"] = int(
                        stagnation.get("format_errors", 0)
                    ) + 1
                    board.append_event(
                        self.run_id,
                        "executor_model_format_error",
                        {
                            "count": stagnation["format_errors"],
                            "summary": outcome.summary[:1000],
                        },
                    )
                    self._persist_stagnation(stagnation, evidence_signatures)
                    if int(stagnation["format_errors"]) >= _MAX_RUN_FORMAT_ERRORS:
                        board.transition(
                            self.run_id,
                            RunStatus.BLOCKED,
                            "executor_model_format_error",
                        )
                        break
                    continue
                self._persist_stagnation(stagnation, evidence_signatures)
                if int(stagnation["no_progress"]) >= self.deps.config.max_no_progress_tasks:
                    board.transition(self.run_id, RunStatus.STOPPED, "no_progress")
                    break
                run = board.get_run(self.run_id)
                if self._maybe_complete(run, criteria):
                    board.transition(self.run_id, RunStatus.COMPLETED, "completion_condition")
                    break

        except BudgetExhausted:
            board.transition(self.run_id, RunStatus.EXHAUSTED, "budget_exhausted")
        except ModelDeadlineExhausted as exc:
            board.append_event(
                self.run_id, "model_time_budget_exhausted",
                {"error": redact_text(str(exc)), "details": exc.details},
            )
            board.transition(self.run_id, RunStatus.EXHAUSTED, "budget_exhausted")
        except ModelFormatError:
            board.transition(self.run_id, RunStatus.BLOCKED, "model_format_error")
        except ModelIncompatible as exc:
            board.append_event(
                self.run_id,
                "model_incompatible",
                {"error": redact_text(str(exc)), "details": exc.details},
            )
            board.transition(self.run_id, RunStatus.BLOCKED, "model_incompatible")
        except ModelError as exc:
            board.append_event(
                self.run_id,
                "model_failure",
                {"error": redact_text(str(exc)), "details": exc.details},
            )
            board.transition(self.run_id, RunStatus.BLOCKED, "model_error")
        except PlatformError:
            board.transition(self.run_id, RunStatus.BLOCKED, "platform_error")
        except Exception as exc:
            board.append_event(
                self.run_id, "run_failure", {"error": redact_text(str(exc))[:2000]}
            )
            board.transition(self.run_id, RunStatus.FAILED, "internal_error")
        finally:
            try:
                final_status = board.get_run(self.run_id).status
            except Exception:
                final_status = RunStatus.FAILED
            if (
                self.deps.cleanup is not None
                and final_status
                in {RunStatus.COMPLETED, RunStatus.EXHAUSTED, RunStatus.STOPPED, RunStatus.FAILED}
            ):
                try:
                    self.deps.cleanup()
                except Exception as exc:
                    try:
                        board.append_event(
                            self.run_id,
                            "cleanup_failed",
                            {"error": redact_text(str(exc))[:1000]},
                        )
                    except Exception:
                        pass
        run = board.get_run(self.run_id)
        return self._outcome(run, run.status.value, run.stop_reason or "")

    # ------------------------------------------------------------------
    def _reconcile_start(self, run: Run) -> None:
        platform = self.deps.platform
        if platform is None or not run.platform:
            return
        challenges = platform.list_challenges()
        found = next(
            (item for item in challenges if item.challenge_id == run.challenge_id), None
        )
        if found is None:
            raise PlatformError(
                f"challenge not found on platform: {run.challenge_id}",
                code="challenge_not_found",
            )
        self.board.update_progress(
            self.run_id,
            ChallengeProgress(
                platform=run.platform,
                challenge_id=run.challenge_id,
                flag_count=found.flag_count,
                correct_flag_count=found.correct_flag_count,
                is_completed=found.is_completed,
                container_status=found.container_status,
                container_addr=found.container_addr,
                raw=found.raw,
            ),
        )

    def _recover_unprocessed_artifacts(self, run: Run) -> None:
        """Rescan complete artifacts after a crash, including partially indexed ones.

        Candidate dedupe makes rescanning safe even if only some candidates
        were persisted before the previous process exited.
        """
        artifacts = self.board.list_artifacts(run.run_id, limit=None)
        tainted = self.board.tainted_hashes(run.run_id)
        new_candidates = 0
        for row in artifacts:
            try:
                source = ObservationSource(row["observation_source"])
            except ValueError:
                continue
            if source not in {
                ObservationSource.TARGET_DIRECT,
                ObservationSource.TARGET_SCRIPT,
                ObservationSource.ARTIFACT,
            }:
                continue
            if not bool(row["raw_complete"]) or bool(row["truncated"]):
                continue
            artifact_id = row["artifact_id"]
            try:
                ref = self.board.get_artifact_ref(artifact_id)
                raw = self.board.read_artifact(
                    artifact_id,
                    run_id=run.run_id,
                    limit_bytes=ref.size_bytes,
                    allowed_external_ids=set(run.carryover_refs),
                )
            except Exception:
                continue
            strong_origin = False
            if ref.parent_artifact_id:
                try:
                    parent = self.board.get_artifact_ref(ref.parent_artifact_id)
                    strong_origin = (
                        parent.observation_source == ObservationSource.TARGET_DIRECT
                        and parent.raw_complete
                    )
                except Exception:
                    strong_origin = False
            # Recovery is a backstop for artifacts written before a crash.  It
            # has no live Assessment, so it must not mint strong evidence;
            # candidates remain submittable weak candidates for the platform.
            found = self.deps.extractor.extract(
                run=run,
                artifact=ref,
                raw_bytes=raw,
                source_class=source,
                tainted_hashes=tainted,
                strong_origin=strong_origin,
                strong_allowed=False,
            )
            for candidate in found:
                _stored, changed = self.board.add_candidate_with_meta(candidate)
                if changed:
                    new_candidates += 1
        if new_candidates:
            self.board.append_event(
                self.run_id,
                "recovery_artifact_scan",
                {"new_candidates": new_candidates},
            )
        if self.deps.submitter is None:
            return
        for candidate in self.board.list_candidates(run.run_id, limit=None):
            if candidate.status != CandidateStatus.NEW:
                continue
            if candidate.source_class not in {
                ObservationSource.TARGET_DIRECT,
                ObservationSource.TARGET_SCRIPT,
                ObservationSource.ARTIFACT,
            }:
                continue
            if self.board.budget_state(run.run_id).submissions_remaining <= 0:
                break
            progress = self.board.get_progress(run.platform, run.challenge_id)
            receipt = self.deps.submitter.submit(run, candidate, progress)
            self.board.append_event(
                self.run_id,
                "recovery_submission",
                {
                    "candidate_id": candidate.candidate_id,
                    "status": receipt.status.value,
                    "new_flag_count": receipt.new_flag_count,
                },
            )
            updated = self.board.get_run(run.run_id)
            if updated.official_is_completed or (
                updated.official_flag_count > 0
                and updated.official_correct_flag_count >= updated.official_flag_count
            ):
                break

    def _maybe_complete(self, run: Run, criteria: Any) -> bool:
        claims = self.board.list_claims(
            self.run_id,
            statuses=[ClaimStatus.VERIFIED, ClaimStatus.OBSERVED],
            limit=500,
        )
        return is_complete(run, claims, criteria)

    def _handle_inspect(self, decision: TaskDecision, stagnation: dict[str, Any]) -> None:
        self.board.append_event(
            self.run_id,
            "inspect_decision",
            {
                "artifact_refs": decision.artifact_refs,
                "offset_bytes": decision.offset_bytes,
                "limit_bytes": decision.limit_bytes,
            },
        )
        seen = set(stagnation.get("inspect_seen", []))
        new_ref = False
        for artifact_id in decision.artifact_refs:
            # A new byte range of the same artifact is new information; only
            # re-reading the exact same range counts as an idle inspection.
            range_key = (
                f"{artifact_id}@{decision.offset_bytes}:{decision.limit_bytes}"
            )
            if range_key not in seen:
                new_ref = True
                seen.add(range_key)
            try:
                ref = self.board.get_artifact_ref(artifact_id)
                raw = self.board.read_artifact(
                    artifact_id,
                    run_id=self.run_id,
                    offset_bytes=decision.offset_bytes,
                    limit_bytes=decision.limit_bytes,
                    allowed_external_ids=set(self.board.get_run(self.run_id).carryover_refs),
                )
                content = decode_preview(raw, ref.media_type, decision.limit_bytes)
            except Exception as exc:
                content = f"<inspect failed: {redact_text(str(exc))}>"
            self.board.append_event(
                self.run_id,
                "inspection_result",
                {
                    "artifact_id": artifact_id,
                    "offset_bytes": decision.offset_bytes,
                    "content": redact_text(content, redact_cookies=False)[:4096],
                },
            )
        stagnation["inspect_seen"] = sorted(seen)[-50:]
        if new_ref:
            stagnation["inspect_no_new"] = 0
        else:
            stagnation["inspect_no_new"] = int(stagnation.get("inspect_no_new", 0)) + 1

    def _intent_rejection(self, decision: TaskDecision) -> str | None:
        """Validate an act's grounding before a task is created."""
        if bool(getattr(self.deps.config, "require_fact_grounding", False)):
            existing = self.board.list_facts(
                self.run_id, statuses=[FactStatus.VERIFIED, FactStatus.UNVERIFIED], limit=1
            )
            if existing:
                if decision.expected_fact_kind is None:
                    return (
                        "act must declare expected_fact_kind once facts exist "
                        "(require_fact_grounding)"
                    )
                if not decision.from_fact_ids:
                    return (
                        "act must cite from_fact_ids once facts exist "
                        "(require_fact_grounding)"
                    )
        from_facts = list(decision.from_fact_ids or [])
        missing = []
        wrong_run = []
        for fact_id in from_facts:
            fact = self.board.get_fact(fact_id)
            if fact is None:
                missing.append(fact_id)
            elif fact.run_id != self.run_id:
                wrong_run.append(fact_id)
        if missing:
            return f"unknown fact ids: {missing}"
        if wrong_run:
            return f"facts belong to another run: {wrong_run}"
        if decision.expected_fact_kind is not None:
            duplicate = self.board.duplicate_intent(
                self.run_id,
                from_facts,
                decision.expected_fact_kind,
                str(decision.direction or "other"),
            )
            if duplicate is not None:
                return (
                    f"duplicate intent {duplicate.intent_id} "
                    f"({duplicate.status.value}); build on its produced fact, "
                    "change the source facts, or change direction "
                    "(e.g. direction=verify)"
                )
        return None

    def _record_model_facts(
        self, outcome: TaskOutcome, task: TaskRecord, intent_id: str
    ) -> list[Fact]:
        created: list[Fact] = []
        for draft in outcome.fact_drafts:
            if not isinstance(draft, dict):
                continue
            evidence = []
            for ref in draft.get("evidence_refs") or []:
                if not isinstance(ref, str):
                    continue
                try:
                    artifact = self.board.get_artifact_ref(ref)
                except Exception:
                    artifact = None
                if artifact is not None:
                    if artifact.run_id == self.run_id:
                        evidence.append(ref)
                    continue
                # An action id is also acceptable evidence: resolve it to the
                # artifacts that action produced.
                for artifact_id in self.board.artifact_ids_for_action(ref):
                    try:
                        linked = self.board.get_artifact_ref(artifact_id)
                    except Exception:
                        continue
                    if linked.run_id == self.run_id:
                        evidence.append(artifact_id)
            evidence = list(dict.fromkeys(evidence))
            if not evidence:
                # A model summary without a current-run artifact is not a fact.
                continue
            fact = fact_ingest.model_fact(
                self.board.get_run(self.run_id),
                draft,
                intent_id=intent_id,
                action_id=str(draft.get("action_id") or "") or None,
                evidence_refs=evidence,
            )
            if fact is None:
                continue
            stored, is_new = self.board.add_fact(fact)
            if is_new:
                created.append(stored)
        return created

    def _finish_intent(
        self,
        intent: IntentRecord,
        task: TaskRecord,
        decision: TaskDecision,
        outcome: TaskOutcome,
        sink: Any,
    ) -> None:
        model_facts = self._record_model_facts(outcome, task, intent.intent_id)
        # Verification must run before we decide whether the intent produced
        # its expected fact: an unverified contract/session is not a result.
        fact_verify.verify_pending(self.board, self.run_id)
        produced: list[Fact] = []
        for fact in model_facts:
            refreshed = self.board.get_fact(fact.fact_id)
            produced.append(refreshed or fact)
        for fact_id in sink.new_facts:
            fact = self.board.get_fact(fact_id)
            if fact is not None:
                produced.append(fact)
        expected = intent.expected_fact_kind
        direct_kinds = {
            FactKind.ENDPOINT,
            FactKind.SERVICE,
            FactKind.LOOT,
            FactKind.FLAG,
            FactKind.HOST,
        }
        if expected is None:
            matching_facts = produced
        elif expected in direct_kinds:
            matching_facts = [fact for fact in produced if fact.kind == expected]
        else:
            matching_facts = [
                fact for fact in produced
                if fact.kind == expected and fact.status == FactStatus.VERIFIED
            ]
        matched = bool(matching_facts)
        elapsed = max(
            0.0, (utc_now() - task.created_at).total_seconds()
        )
        timebox = int(intent.timebox_seconds or decision.max_seconds or 0)
        if matched:
            status = IntentStatus.DONE
        elif timebox and elapsed > timebox:
            status = IntentStatus.EXPIRED
        else:
            status = IntentStatus.FAILED
        self.board.update_intent(
            intent.intent_id,
            status=status,
            produced_fact_id=matching_facts[0].fact_id if matching_facts else None,
            failure_reason=(
                None
                if matched
                else (outcome.summary or outcome.stop_reason)[:1000]
            ),
            deviations=outcome.deviations,
        )

    def _fail_intent(self, intent: IntentRecord, reason: str) -> None:
        try:
            current = self.board.get_intent(intent.intent_id)
            if current is not None and current.status in {
                IntentStatus.OPEN,
                IntentStatus.RUNNING,
            }:
                self.board.update_intent(
                    intent.intent_id,
                    status=IntentStatus.FAILED,
                    failure_reason=reason,
                )
        except Exception:
            pass

    def _persist_stagnation(self, stagnation: dict[str, Any],
                            evidence_signatures: set[str]) -> None:
        stagnation["evidence_signatures"] = sorted(evidence_signatures)[-500:]
        self.board.update_run_metadata(self.run_id, stagnation=stagnation)

    def _outcome(self, run: Run, status: str, reason: str) -> RunOutcome:
        return RunOutcome(
            run_id=run.run_id,
            status=status,
            reason=reason,
            accepted_new_flags=new_flags_this_run(run),
            tool_calls=self.tool_calls,
        )
