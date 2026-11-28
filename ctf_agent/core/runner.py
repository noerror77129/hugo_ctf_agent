"""Single-run orchestration.

The loop is deliberately synchronous and single-writer.  Every piece of
durable state goes through the blackboard; the planner and executor rebuild
their context from the blackboard on every call.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from ..redaction import decode_preview
from ..blackboard.store import Blackboard
from ..contracts import (
    ActionStatus,
    Assessment,
    BranchDirective,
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
    ExperimentCheckpoint,
    ExperimentSlice,
    IntentRecord,
    IntentStatus,
    ObservationOutcome,
    ObservationSource,
    RoundPlan,
    Run,
    RunStatus,
    SnapshotLimits,
    SubmissionReceipt,
    SubmissionStatus,
    TaskContractResult,
    TaskDecision,
    TaskOutcome,
    TaskRecord,
    ToolCall,
    ToolResult,
    ToolResultStatus,
    ToolSpec,
)
from .. import assets as asset_ingest
from .. import facts as fact_ingest
from .. import progress as progress_signals
from .. import verify as fact_verify
from .. import decision_control
from ..policy.postcondition import verify_task_contract
from ..errors import (
    ArtifactAccessError,
    BudgetExhausted,
    ConfigError,
    ModelDeadlineExhausted,
    ModelError,
    ModelFormatError,
    ModelIncompatible,
    MemoryTrialExhausted,
    PlatformError,
)
from ..ids import new_id
from ..interfaces import MemoryReader, MemoryService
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
    memory: MemoryReader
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
        self.new_information = 0
        self.accepted_new_flags = 0
        self.stop = False
        self.action_contexts: dict[str, dict[str, Any]] = {}
        self.last_context: dict[str, Any] | None = None
        self.recent_signatures: dict[str, tuple[int, int]] = {}
        self.evidence_signatures = evidence_signatures
        self.new_facts: list[str] = []
        self.contract_result: TaskContractResult | None = None
        self.cookie_jar = cookie_jar or OriginCookieJar()
        # Target-side commands may write internal responses to a file that a
        # later request reads back.  The internal host appears only in the
        # command, so carry path -> endpoints across actions within this task.
        self.proxy_targets: dict[str, set[tuple[str, int]]] = {}
        self.started = time.monotonic()

    def budget_state(self) -> BudgetState:
        return self.board.budget_state(self.run.run_id)

    def working_state(self) -> dict[str, Any]:
        state = self.board.working_state(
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
            planning_specs=(
                self.deps.catalog.specs()
                if self.deps.config.decision_control_enabled else None
            ),
        )
        if self.decision.resume_intent_id and self.deps.config.decision_control_enabled:
            state["resume_history"] = self.board.experiment_handoff(
                self.run.run_id, self.decision.resume_intent_id
            )
        return state

    def _result_artifact_texts(self, result: ToolResult) -> list[str]:
        texts: list[str] = []
        for ref in result.artifact_refs or []:
            if not ref.raw_complete or ref.truncated:
                continue
            try:
                raw = self.board.read_artifact(
                    ref.artifact_id,
                    run_id=self.run.run_id,
                    limit_bytes=min(int(ref.size_bytes or 262144), 262144),
                    allowed_external_ids=set(self.run.carryover_refs),
                )
            except Exception:
                continue
            texts.append(raw.decode("utf-8", "replace"))
        return texts

    def _note_proxy_outputs(self, call: ToolCall) -> None:
        text = json.dumps(call.arguments, ensure_ascii=False)
        target_host = str(urlsplit(self.run.target or "").hostname or "").lower()
        endpoints = fact_ingest.extract_internal_endpoints(text, target_host)
        if not endpoints:
            return
        for path in fact_ingest.extract_output_paths(text):
            key = path.rsplit("/", 1)[-1]
            if key:
                self.proxy_targets.setdefault(key, set()).update(endpoints)

    def _proxy_output_facts(
        self, call: ToolCall, result: ToolResult
    ) -> list[Fact]:
        if call.tool_id not in {"http.request", "http.download"}:
            return []
        url = str(call.arguments.get("url") or "")
        try:
            path = urlsplit(url).path
        except ValueError:
            return []
        key = path.rsplit("/", 1)[-1]
        targets = self.proxy_targets.get(key)
        if not targets:
            return []
        return fact_ingest.ingest_proxy_output_facts(
            self.run,
            call,
            set(targets),
            result,
            self._result_artifact_texts(result),
        )

    def should_stop(self) -> bool:
        if self.stop:
            return True
        if self.board.stop_requested(self.run.run_id) or self.board.pause_requested(
            self.run.run_id
        ):
            return True
        return self.budget_state().exhausted

    def control_reason(self) -> str | None:
        if self.board.stop_requested(self.run.run_id):
            return "stop_requested"
        if self.board.pause_requested(self.run.run_id):
            return "pause_requested"
        return None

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
                "enable_workbench": bool(
                    getattr(self.deps.config, "enable_workbench", False)
                ),
                "enable_pivot": bool(
                    getattr(self.deps.config, "enable_pivot", False)
                ),
                "enable_web_rce": bool(
                    getattr(self.deps.config, "enable_web_rce", False)
                ),
                "enable_ssh": bool(
                    getattr(self.deps.config, "enable_ssh", False)
                ),
                "enable_credential_test": bool(
                    getattr(self.deps.config, "enable_credential_test", False)
                ),
                "enable_privesc": bool(
                    getattr(self.deps.config, "enable_privesc", False)
                ),
                "enable_net_discover": bool(
                    getattr(self.deps.config, "enable_net_discover", False)
                ),
                "enable_session": bool(
                    getattr(self.deps.config, "enable_session", False)
                ),
                "enable_db": bool(
                    getattr(self.deps.config, "enable_db", False)
                ),
                "workbench_max_connections": int(
                    getattr(self.deps.config, "workbench_max_connections", 256)
                ),
                "workbench_max_bytes": int(
                    getattr(self.deps.config, "workbench_max_bytes", 33_554_432)
                ),
                "workbench_max_connection_bytes": int(
                    getattr(
                        self.deps.config,
                        "workbench_max_connection_bytes",
                        4_194_304,
                    )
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
        information = progress_signals.information_signature(
            call.tool_id, result.model_dump(mode="json")
        )
        if information and information not in self.evidence_signatures:
            self.evidence_signatures.add(information)
            self.new_information += 1
        # Deterministic engagement facts.  These do not depend on model text
        # and are what the frontier is computed from.
        observed_facts = []
        for fact in fact_ingest.ingest_observation(
            self.run,
            call,
            result,
            observation_source=assessment.observation_source,
            raw_complete=assessment.raw_complete,
        ):
            stored, created = self.board.add_fact(fact)
            observed_facts.append(stored)
            if created:
                self.new_facts.append(stored.fact_id)
        # Target-side commands/proxies often reach an internal host and write
        # the response to a file/artifact, so the outer tool URL is the entry
        # host.  Derive SERVICE facts from the command's explicit internal
        # targets plus a complete response artifact; prose is never used.
        try:
            self._note_proxy_outputs(call)
            network_facts: list[Fact] = []
            if call.tool_id in {"target.exec", "workbench.run", "ssh.exec"}:
                network_facts.extend(
                    fact_ingest.ingest_network_observation(
                        self.run, call, result, self._result_artifact_texts(result)
                    )
                )
            network_facts.extend(self._proxy_output_facts(call, result))
            for fact in network_facts:
                stored, created = self.board.add_fact(fact)
                observed_facts.append(stored)
                if created:
                    self.new_facts.append(stored.fact_id)
        except Exception:
            pass
        # The asset ledger is deterministic state, not model prose: derive it
        # from the same observation that produced the typed facts and from
        # complete target artifacts containing structured scan results.
        try:
            asset_ingest.ingest_facts(self.board, self.run, observed_facts)
            asset_ingest.ingest_action(
                self.board,
                self.run,
                call,
                result,
                observation_source=assessment.observation_source,
                raw_complete=assessment.raw_complete,
            )
        except Exception:
            # Asset derivation must never break the action pipeline.
            pass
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
                    sess_key = str(
                        (self.run.metadata or {}).get("platform_session")
                        or getattr(self.deps.platform, "session_key", "")
                        or ""
                    ).strip()
                    progress = self.board.get_progress(
                        self.run.platform, self.run.challenge_id, session_key=sess_key
                    )
                    receipt = self.deps.submitter.submit(self.run, stored, progress)
                    receipts.append(receipt)
                    if receipt.status in {
                        SubmissionStatus.ACCEPTED,
                        SubmissionStatus.DUPLICATE,
                    }:
                        self.accepted_new_flags += max(0, int(receipt.new_flag_count))
                        accepted_fact, created = self.board.add_fact(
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
                        if created:
                            self.new_facts.append(accepted_fact.fact_id)
                        updated = self.board.get_run(self.run.run_id)
                        completed = updated.official_is_completed or (
                            updated.official_flag_count > 0
                            and updated.official_correct_flag_count >= updated.official_flag_count
                        )
                        # Only interrupt the active task when this submission
                        # actually achieved a new flag or completed the challenge.
                        # A DUPLICATE receipt with 0 new flags should not abort
                        # an active multi-container lateral task.
                        if (
                            receipt.status == SubmissionStatus.ACCEPTED
                            or int(receipt.new_flag_count) > 0
                            or completed
                        ):
                            self.stop = True
                        if completed:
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
    return int(state.get("no_information_streak", 0)) >= threshold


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
        # Round-based branch mode: directives planned for the current round,
        # executed sequentially by the single-threaded runner.  The blackboard
        # and executor sessions are shared exactly as in the normal path.
        self.pending_decisions: list[TaskDecision] = []
        self.pending_plan_signature: tuple[int, int, int, int] | None = None
        self.branch_round = 0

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
        if self.deps.config.decision_control_enabled:
            for checkpoint in board.list_experiments(self.run_id):
                if checkpoint.active_task_id:
                    self._close_interrupted_experiment(checkpoint)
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
                try:
                    board.refresh_harvest_states(self.run_id)
                except Exception:
                    pass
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
                if isinstance(self.deps.memory, MemoryService):
                    current_facts = board.list_facts(self.run_id, limit=20, newest=True)
                    query = " ".join([
                        run.goal,
                        *[f"{fact.kind.value} {fact.title}" for fact in current_facts],
                    ])
                    try:
                        suggestions = self.deps.memory.search(
                            query, limit=self.deps.config.memory.max_suggestions,
                            run_id=self.run_id,
                            tool_ids={item["tool_id"] for item in capabilities},
                        )
                    except Exception as exc:
                        board.append_event(
                            self.run_id, "memory_recall_error",
                            {"error_type": type(exc).__name__},
                        )
                        suggestions = []
                else:
                    suggestions = self.deps.memory.search(run.goal, limit=5)
                memory = [item.model_dump(mode="json") for item in suggestions]
                recalled_ids = {item.memory_id for item in suggestions if item.memory_id}
                if recalled_ids:
                    board.append_event(
                        self.run_id, "memory_recalled",
                        {"methods": [
                            {"memory_id": item.memory_id, "revision": item.revision}
                            for item in suggestions if item.memory_id
                        ]},
                    )
                try:
                    memory.extend(
                        board.carryover_primitive_memory(self.run_id, limit=3)
                    )
                except Exception:
                    pass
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
                    planning_specs=(
                        self.deps.catalog.specs()
                        if self.deps.config.decision_control_enabled else None
                    ),
                )
                if self.deps.config.decision_control_enabled:
                    estimate = board.model_latency_estimate(
                        self.run_id, self.deps.config.model_latency_fallback_seconds
                    )
                    snapshot.working_state["budget_advice"] = {
                        "executor_model_seconds_estimate": estimate,
                        "estimate_kind": "recent_median_or_configured_fallback",
                        "minimum_two_model_turns_seconds": estimate * 2,
                        "max_experiment_slices": self.deps.config.max_experiment_slices,
                        "max_experiment_tool_calls": self.deps.config.max_experiment_tool_calls,
                        "max_experiment_seconds": self.deps.config.max_experiment_seconds,
                        "exploration_reserve_fraction": self.deps.config.exploration_reserve_fraction,
                    }
                if (
                    self.pending_decisions
                    and self.pending_plan_signature != self._plan_signature()
                ):
                    # New chain-relevant evidence arrived after the round was
                    # queued; do not silently consume a stale plan.
                    board.append_event(
                        self.run_id,
                        "round_plan_invalidated",
                        {
                            "round": self.branch_round,
                            "reason": "new verified chain evidence since plan",
                        },
                    )
                    self.pending_decisions.clear()
                    self.pending_plan_signature = None
                if self.pending_decisions:
                    decision = self.pending_decisions.pop(0)
                elif getattr(self.deps.config, "branch_mode_enabled", False):
                    self.branch_round += 1
                    plan = self.deps.pm.plan(snapshot, run, capabilities)
                    board.append_event(
                        self.run_id,
                        "round_plan",
                        {
                            "round": self.branch_round,
                            "notes": list(plan.notes),
                            "branches": [
                                {
                                    "branch_id": item.branch_id,
                                    "role": item.role,
                                    "direction": item.direction,
                                    "coverage_face": item.coverage_face,
                                    "objective": item.objective[:500],
                                    "allowed_capabilities": list(item.allowed_capabilities),
                                    "max_tool_calls": item.max_tool_calls,
                                    "max_seconds": item.max_seconds,
                                }
                                for item in plan.branches
                            ],
                        },
                    )
                    self.pending_decisions = self._decisions_from_plan(
                        plan, run, capabilities
                    )
                    self.pending_plan_signature = self._plan_signature()
                    if self.pending_decisions:
                        decision = self.pending_decisions.pop(0)
                    else:
                        # The fallback should always produce at least one
                        # branch; if the catalog is empty, keep the normal
                        # single-decision path rather than silently stalling.
                        decision = self.deps.pm.decide(snapshot, run, capabilities)
                else:
                    decision = self.deps.pm.decide(snapshot, run, capabilities)
                if isinstance(self.deps.memory, MemoryService):
                    try:
                        decision = self.deps.memory.prepare_decision(
                            self.run_id, decision, recalled_ids
                        )
                    except MemoryTrialExhausted:
                        board.append_event(
                            self.run_id, "memory_trial_exhausted",
                            {"memory_id": decision.memory_id,
                             "instruction": "Choose a fresh experiment or reject this suggestion; the direction remains available."},
                        )
                        stagnation["rejections"] = int(stagnation.get("rejections", 0)) + 1
                        self._persist_stagnation(stagnation, evidence_signatures)
                        if stagnation["rejections"] >= self.deps.config.max_consecutive_rejections:
                            board.transition(self.run_id, RunStatus.STOPPED, "memory_trial_exhausted")
                            break
                        continue
                if self.deps.config.decision_control_enabled and decision.resume_intent_id:
                    decision = self._hydrate_continuation(decision, run)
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
                            "no_information_streak", 0
                        )
                    )
                    if (
                        not getattr(self.deps.config, "branch_mode_enabled", False)
                        and _direction_is_stalled(
                            direction_state,
                            direction,
                            int(self.deps.config.max_direction_stalled_tasks),
                        )
                        and not self._has_new_experiment_condition(decision)
                    ):
                        board.append_event(
                            self.run_id,
                            "decision_direction_stalled",
                            {
                                "direction": direction,
                                "no_information_streak": stalled,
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
                            if self._try_control_recovery(
                                "direction_stalled", stagnation, evidence_signatures
                            ):
                                continue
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
                if self.deps.config.decision_control_enabled and decision.kind.value == "act":
                    limits = {
                        "max_tool_calls": min(
                            int(decision.max_tool_calls or 0),
                            self.deps.config.max_experiment_tool_calls,
                        ),
                        "max_seconds": min(
                            int(decision.max_seconds or 0),
                            int(decision.timebox_seconds or decision.max_seconds or 0),
                            self.deps.config.max_experiment_seconds,
                        ),
                    }
                    limits["timebox_seconds"] = min(
                        int(decision.timebox_seconds or decision.max_seconds or 0),
                        limits["max_seconds"],
                    )
                    if any(getattr(decision, key) != value for key, value in limits.items()):
                        board.append_event(
                            self.run_id, "experiment_budget_clamped",
                            {"requested": {key: getattr(decision, key) for key in limits},
                             "applied": limits},
                        )
                    decision = decision.model_copy(update=limits)
                if self.deps.config.decision_control_enabled and decision.resume_intent_id:
                    checkpoint = board.get_experiment(decision.resume_intent_id)
                    if checkpoint is not None:
                        calls, seconds, _reason = self._continuation_limits(checkpoint)
                        if calls > 0 and seconds > 0:
                            decision = decision.model_copy(update={
                                "max_tool_calls": min(int(decision.max_tool_calls or 0), calls),
                                "max_seconds": min(int(decision.max_seconds or 0), seconds),
                                "timebox_seconds": min(
                                    int(decision.timebox_seconds or decision.max_seconds or 0), seconds
                                ),
                            })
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
                        if self._try_control_recovery(
                            "too_many_decision_rejections", stagnation, evidence_signatures
                        ):
                            continue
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
                            if self._try_control_recovery(
                                "invalid_intent", stagnation, evidence_signatures
                            ):
                                continue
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
                        if self._try_control_recovery(
                            "inspect_no_progress", stagnation, evidence_signatures
                        ):
                            continue
                        board.transition(self.run_id, RunStatus.STOPPED, "inspect_no_progress")
                        break
                    self._persist_stagnation(stagnation, evidence_signatures)
                    continue

                hypothesis_hash = sha256_hex((decision.hypothesis or "").strip().lower())
                if (
                    stagnation.get("hypothesis_hash") == hypothesis_hash
                    and not decision.resume_intent_id
                    and int(stagnation.get("hypothesis_count", 0))
                    >= self.deps.config.max_same_hypothesis
                ):
                    if self._try_control_recovery(
                        "repeated_hypothesis", stagnation, evidence_signatures
                    ):
                        continue
                    board.transition(self.run_id, RunStatus.STOPPED, "repeated_hypothesis")
                    break

                intent = board.get_intent(decision.resume_intent_id) if decision.resume_intent_id else None
                intent = intent or IntentRecord(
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
                if not decision.resume_intent_id:
                    board.add_intent(intent)
                task_id = new_id("task")
                task = board.create_task(run, decision, task_id)
                if isinstance(self.deps.memory, MemoryService):
                    self.deps.memory.reserve_trial(self.run_id, task_id, decision)
                board.update_intent(
                    intent.intent_id,
                    status=IntentStatus.RUNNING,
                    task_id=task_id,
                    started=True,
                )
                if self.deps.config.decision_control_enabled:
                    checkpoint = board.get_experiment(intent.intent_id) or ExperimentCheckpoint(
                        intent_id=intent.intent_id, run_id=self.run_id,
                        instance_id=run.instance_id,
                        opportunity_id=decision.opportunity_id,
                        dimension=decision.experiment_dimension,
                        allowed_capabilities=list(decision.allowed_capabilities),
                        pending_question=str(decision.expected_observation or ""),
                    )
                    checkpoint.active_task_id = task.task_id
                    board.save_experiment(checkpoint)
                sink = ObservationSinkImpl(
                    self.deps,
                    run,
                    task,
                    decision,
                    evidence_signatures,
                    cookie_jar=self.cookie_jar,
                )
                task_started = board.clock.monotonic()
                try:
                    outcome = self.deps.executor.run_task(task, decision, sink, budget)
                    self._alias_executor_session(task, decision, intent)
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
                if isinstance(self.deps.memory, MemoryService):
                    self.deps.memory.record_trial(
                        self.run_id, task_id, decision, sink.tool_calls,
                        board.clock.monotonic() - task_started,
                        sink.new_information + sink.accepted_new_flags,
                        outcome.stop_reason,
                    )
                    if self.deps.config.memory.capture_enabled:
                        for proposal in outcome.method_proposals:
                            try:
                                self.deps.memory.propose(self.run_id, proposal)
                            except Exception as exc:
                                board.append_event(
                                    self.run_id, "memory_candidate_rejected",
                                    {"task_id": task_id, "error_type": type(exc).__name__},
                                )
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
                            {
                        "task_id": task.task_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    },
                        )
                self.tool_calls += sink.tool_calls
                task_contract = getattr(sink, "contract_result", None)
                if task_contract is not None:
                    # A response body hash change alone is not task progress;
                    # only facts proven by the program or official flags are.
                    new_evidence = (
                        len(task_contract.proven)
                        + int(sink.accepted_new_flags or 0)
                        + (1 if task_contract.negative_observation else 0)
                    )
                else:
                    new_evidence = (
                        sink.new_information if self.deps.config.decision_control_enabled
                        else sink.new_evidence
                    ) + sink.accepted_new_flags
                if new_evidence > 0:
                    stagnation["no_progress"] = 0
                    stagnation["hypothesis_hash"] = None
                    stagnation["hypothesis_count"] = 0
                    # A task that produced new evidence proves the executor can
                    # still emit a valid action.  Reset the run-level format
                    # counter even when decision control is enabled; otherwise
                    # three unrelated malformed outputs spread across a long
                    # run block an otherwise healthy run.
                    stagnation["format_errors"] = 0
                elif not (
                    self.deps.config.decision_control_enabled
                    and outcome.stop_reason == "model_format_error"
                ):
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
                if (
                    not self.pending_decisions
                    and int(stagnation["no_progress"])
                    >= self.deps.config.max_no_progress_tasks
                ):
                    if self._try_control_recovery(
                        "no_progress", stagnation, evidence_signatures
                    ):
                        continue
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
            if (isinstance(self.deps.memory, MemoryService)
                    and self.deps.config.memory.capture_enabled):
                try:
                    self.deps.memory.capture_run(self.run_id)
                except Exception as exc:
                    try:
                        board.append_event(
                            self.run_id, "memory_capture_error",
                            {"error_type": type(exc).__name__},
                        )
                    except Exception:
                        pass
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
        # Progress is stored by challenge code, but benchmark codes are reused
        # across independent tasks.  A fresh run (zero baseline, no
        # submissions) must not inherit a previous task's completed row and
        # stop with zero actions; the platform's current sample wins.
        session_key = str(
            (run.metadata or {}).get("platform_session")
            or getattr(platform, "session_key", "")
            or ""
        ).strip()
        stored = self.board.get_progress(
            run.platform, run.challenge_id, session_key=session_key
        )
        if decision_control.reset_stale_task_progress(
            baseline_correct_flag_count=int(run.baseline_correct_flag_count),
            has_submissions=bool(self.board.list_submissions(run.run_id)),
            stored_correct=stored.correct_flag_count if stored else None,
            platform_correct=int(found.correct_flag_count),
        ):
            self.board.append_event(
                self.run_id,
                "stale_progress_reset",
                {
                    "challenge_id": run.challenge_id,
                    "session_key": session_key,
                    "stored_correct": stored.correct_flag_count if stored else None,
                    "platform_correct": found.correct_flag_count,
                },
            )
            self.board.reset_progress(
                run.platform, run.challenge_id, session_key=session_key
            )
        self.board.update_progress(
            self.run_id,
            ChallengeProgress(
                platform=run.platform,
                session_key=session_key,
                challenge_id=run.challenge_id,
                flag_count=found.flag_count,
                correct_flag_count=found.correct_flag_count,
                is_completed=found.is_completed,
                container_status=found.container_status,
                container_addr=found.container_addr,
                raw=found.raw,
            ),
            authoritative=True,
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
            sess_key = str(
                (run.metadata or {}).get("platform_session")
                or getattr(self.deps.platform, "session_key", "")
                or ""
            ).strip()
            progress = self.board.get_progress(
                run.platform, run.challenge_id, session_key=sess_key
            )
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

    def _plan_signature(self) -> tuple[int, int, int, int]:
        """Chain-relevant state that invalidates a queued round plan.

        Endpoint churn and repeated commands on the same confirmed primitive
        must not invalidate a queued plan, but a new verified primitive *class*
        (e.g. LFI -> RCE -> SSH), a new distinct host/service, or a new
        official flag does: those are the transitions that should trigger
        re-planning.
        """
        run = self.board.get_run(self.run_id)
        facts = self.board.list_facts(
            self.run_id, statuses=[FactStatus.VERIFIED], limit=1000
        )
        primitive_classes: set[str] = set()
        hosts: set[str] = set()
        services: set[tuple[str, int]] = set()
        for fact in facts:
            data = fact.data if isinstance(fact.data, dict) else {}
            if fact.kind == FactKind.PRIMITIVE:
                ptype = str(
                    data.get("primitive_type") or data.get("transport") or fact.title
                ).strip().lower()
                primitive_classes.add(ptype)
            elif fact.kind == FactKind.HOST:
                host = str(data.get("host") or data.get("address") or "").strip().lower()
                if host:
                    hosts.add(host)
            elif fact.kind == FactKind.SERVICE:
                host = str(data.get("host") or data.get("address") or "").strip().lower()
                try:
                    port = int(data.get("port") or 0)
                except (TypeError, ValueError):
                    port = 0
                if host:
                    services.add((host, port))
        return (
            len(primitive_classes),
            len(hosts),
            len(services),
            int(run.official_correct_flag_count or 0),
        )

    def _decisions_from_plan(
        self,
        plan: RoundPlan,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> list[TaskDecision]:
        """Convert a RoundPlan into normal task decisions under current limits."""
        budget = self.board.budget_state(self.run_id)
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        max_branches = int(getattr(self.deps.config, "max_branches_per_round", 3) or 3)
        branch_calls = int(getattr(self.deps.config, "branch_tool_calls", 100) or 100)
        branch_seconds = int(getattr(self.deps.config, "branch_seconds", 900) or 900)
        coverage_calls = int(
            getattr(self.deps.config, "coverage_branch_tool_calls", 20) or 20
        )
        # Sequential branch execution makes order a budget decision: a
        # primitive/exploit branch must run before broad coverage branches,
        # otherwise a 40-call file-read branch can consume the whole round.
        ordered = sorted(
            plan.branches[:max_branches], key=self._branch_priority
        )
        decisions: list[TaskDecision] = []
        for branch in ordered:
            caps = [item for item in branch.allowed_capabilities if item in available]
            if not caps:
                continue
            calls = min(
                int(branch.max_tool_calls),
                branch_calls,
                int(run.budget.max_tool_calls_per_task),
                int(budget.tool_calls_remaining),
            )
            if branch.coverage_face:
                calls = min(calls, coverage_calls)
            seconds = min(
                int(branch.max_seconds),
                branch_seconds,
                int(budget.wall_seconds_remaining),
            )
            if calls <= 0 or seconds <= 1:
                continue
            decision = TaskDecision(
                kind="act",
                direction=branch.direction,
                hypothesis=branch.hypothesis,
                objective=branch.objective,
                expected_observation=branch.expected_observation,
                allowed_capabilities=caps,
                target_scope_ref=run.scope.scope_id,
                max_tool_calls=calls,
                max_seconds=seconds,
                stop_on=list(branch.stop_on),
                from_fact_ids=list(branch.from_fact_ids),
                expected_fact_kind=branch.expected_fact_kind,
                required_markers=list(branch.required_markers),
                allow_negative_observation=(
                    branch.allow_negative_observation
                    or (
                        not branch.required_markers
                        and (
                            branch.role in {"recon", "service", "files", "coverage"}
                            or branch.direction in {"recon", "file-read"}
                        )
                    )
                ),
                resume_intent_id=branch.resume_intent_id,
                experiment_dimension=(
                    "coverage" if branch.coverage_face else "other"
                ),
                timebox_seconds=seconds,
                doc=(
                    f"round={self.branch_round} branch={branch.branch_id} "
                    f"coverage_face={branch.coverage_face or '-'} "
                    + (branch.doc or "")
                )[:3000],
            )
            decisions.append(decision)
            self.board.append_event(
                self.run_id,
                "branch_scheduled",
                {
                    "round": self.branch_round,
                    "branch_id": branch.branch_id,
                    "role": branch.role,
                    "direction": branch.direction,
                    "coverage_face": branch.coverage_face,
                    "max_tool_calls": calls,
                    "max_seconds": seconds,
                },
            )
        return decisions

    @staticmethod
    def _branch_priority(branch: BranchDirective) -> tuple[int, str]:
        caps = set(branch.allowed_capabilities)
        if branch.role == "pivot":
            return -1, branch.branch_id
        if branch.role in {"auth", "privesc"}:
            return 0, branch.branch_id
        if caps & {"pivot.http", "pivot.forward", "ssh.exec"} and branch.role != "auth":
            return 1, branch.branch_id
        if caps & {"web.log_poison", "target.exec", "net.discover"}:
            return 1, branch.branch_id
        if "http.lfi_probe" in caps:
            return 2, branch.branch_id
        if branch.role == "auth":
            return 3, branch.branch_id
        if branch.coverage_face:
            return 4, branch.branch_id
        return 3, branch.branch_id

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
            cached = None
            if self.deps.config.decision_control_enabled and range_key in seen:
                for event in reversed(self.board.list_events(self.run_id, limit=200)):
                    if (event.type == "inspection_result"
                            and event.payload.get("artifact_id") == artifact_id
                            and event.payload.get("offset_bytes") == decision.offset_bytes
                            and event.payload.get("limit_bytes") == decision.limit_bytes):
                        cached = event.payload.get("content")
                        break
            try:
                if cached is not None:
                    content = str(cached)
                else:
                    ref = self.board.get_artifact_ref(artifact_id)
                    raw = self.board.read_artifact(
                        artifact_id,
                        run_id=self.run_id,
                        offset_bytes=decision.offset_bytes,
                        limit_bytes=decision.limit_bytes,
                        allowed_external_ids=set(self.board.get_run(self.run_id).carryover_refs),
                    )
                    content = decode_preview(raw, ref.media_type, decision.limit_bytes)
                    if range_key not in seen and raw:
                        new_ref = True
                        seen.add(range_key)
            except Exception as exc:
                content = f"<inspect failed: {redact_text(str(exc))}>"
            self.board.append_event(
                self.run_id,
                "inspection_result",
                {
                    "artifact_id": artifact_id,
                    "offset_bytes": decision.offset_bytes,
                    "limit_bytes": decision.limit_bytes,
                    "content": redact_text(content, redact_cookies=False)[:4096],
                    "cached": cached is not None,
                },
            )
        stagnation["inspect_seen"] = sorted(seen)[-50:]
        if new_ref:
            stagnation["inspect_no_new"] = 0
        else:
            stagnation["inspect_no_new"] = int(stagnation.get("inspect_no_new", 0)) + 1

    @staticmethod
    def _is_injected_decision(decision: TaskDecision) -> bool:
        """Mechanical coverage/primitive/pivot branches are code-generated.

        They intentionally start from a general objective rather than a
        specific source fact.  Treating them like a model act and rejecting
        empty ``from_fact_ids`` would silently drop the forced pivot branch.
        """
        doc = str(decision.doc or "")
        return (
            "mechanical" in doc
            or "deterministic coverage fallback" in doc
            or "injected deterministic" in doc
        )

    def _intent_rejection(self, decision: TaskDecision) -> str | None:
        """Validate an act's grounding before a task is created."""
        injected = self._is_injected_decision(decision)
        if not self.deps.config.decision_control_enabled:
            if decision.resume_intent_id or decision.opportunity_id:
                return "experiment control requires decision_control_enabled"
        else:
            run = self.board.get_run(self.run_id)
            estimate = self.board.model_latency_estimate(
                self.run_id, self.deps.config.model_latency_fallback_seconds
            )
            if int(decision.max_seconds or 0) < estimate * 2:
                return "time slice cannot accommodate two estimated executor model turns"
            if decision.resume_intent_id:
                checkpoint = self.board.get_experiment(decision.resume_intent_id)
                original = self.board.get_intent(decision.resume_intent_id)
                if (checkpoint is None or original is None
                        or checkpoint.run_id != self.run_id
                        or checkpoint.instance_id != run.instance_id
                        or checkpoint.active_task_id):
                    return "continuation requires an idle checkpoint from this run and instance"
                error = decision_control.continuation_error(decision, original, checkpoint)
                if error:
                    return error
                if original.status == IntentStatus.DONE or any(
                    (fact := self.board.get_fact(ref)) is None
                    or fact.run_id != self.run_id or fact.status == FactStatus.REFUTED
                    for ref in original.from_fact_ids
                ):
                    return "continuation source facts are no longer applicable"
                calls, seconds, reason = self._continuation_limits(checkpoint)
                if calls <= 0 or seconds <= 0:
                    return f"continuation denied: {reason}"
                return None
            if decision.opportunity_id:
                from ..opportunities import build_opportunities

                candidates = build_opportunities(
                    run, self.board.list_facts(self.run_id, limit=400),
                    self.deps.catalog.specs(), self.board.list_experiments(self.run_id),
                )
                candidate = next(
                    (item for item in candidates if item.opportunity_id == decision.opportunity_id), None
                )
                if candidate is None or candidate.status in {"blocked", "completed"}:
                    return "opportunity is unavailable; cite a current available opportunity"
                if (set(candidate.from_fact_ids) != set(decision.from_fact_ids)
                        or candidate.expected_fact_kind != decision.expected_fact_kind
                        or not set(candidate.capability_ids) & set(decision.allowed_capabilities)):
                    return "decision does not match the opportunity contract"
        if (
            bool(getattr(self.deps.config, "require_fact_grounding", False))
            and not injected
        ):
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
        if decision.expected_fact_kind is not None and not injected:
            duplicate = self.board.duplicate_intent(
                self.run_id,
                from_facts,
                decision.expected_fact_kind,
                str(decision.direction or "other"),
                dimension=(
                    decision.experiment_dimension
                    if self.deps.config.decision_control_enabled else None
                ),
                opportunity_id=decision.opportunity_id,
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
        run = self.board.get_run(self.run_id)
        verifier_error: str | None = None
        try:
            contract = verify_task_contract(
                board=self.board,
                run=run,
                task=task,
                decision=decision,
                outcome=outcome,
                produced_facts=produced,
                intent_id=intent.intent_id,
            )
        except Exception as exc:
            # A legacy/mocked execution path without a real task/board shape
            # must not crash the run.  A verifier failure is itself not proof
            # of completion; record a weak contract and an explicit event.
            verifier_error = f"{type(exc).__name__}: {exc}"
            contract = TaskContractResult(
                run_id=self.run_id,
                task_id=str(getattr(task, "task_id", "") or ""),
                intent_id=intent.intent_id,
                complete=False,
                weak_contract=True,
                failure_class="insufficient_evidence",
                missing=["verifier_error"],
                observed={"verifier_error": verifier_error[:500]},
            )
        try:
            sink.contract_result = contract
        except Exception:
            pass
        self.board.save_task_contract(contract) if getattr(
            task, "task_id", None
        ) else None
        self.board.append_event(
            self.run_id,
            "task_contract_result",
            contract.model_dump(mode="json"),
        )
        negative_fact = None
        if contract.negative_observation:
            evidence_refs: list[str] = []
            try:
                for row in self.board.list_actions(self.run_id):
                    if row.get("task_id") != task.task_id:
                        continue
                    evidence_refs.extend(
                        self.board.artifact_ids_for_action(str(row["action_id"]))
                    )
            except Exception:
                pass
            try:
                negative_fact, created = self.board.add_fact(
                    fact_ingest.negative_observation_fact(
                        run, decision, outcome,
                        evidence_refs=list(dict.fromkeys(evidence_refs)),
                    )
                )
                if created:
                    try:
                        sink.new_facts.append(negative_fact.fact_id)
                    except Exception:
                        pass
                contract = contract.model_copy(update={
                    "observed": {
                        **contract.observed,
                        "negative_fact_id": negative_fact.fact_id,
                    }
                })
                try:
                    sink.contract_result = contract
                except Exception:
                    pass
                self.board.save_task_contract(contract)
                self.board.append_event(
                    self.run_id,
                    "task_negative_observation",
                    {
                        "task_id": task.task_id,
                        "intent_id": intent.intent_id,
                        "fact_id": negative_fact.fact_id,
                        "direction": decision.direction,
                        "stop_reason": outcome.stop_reason,
                    },
                )
            except Exception as exc:
                self.board.append_event(
                    self.run_id,
                    "task_negative_observation_error",
                    {
                        "task_id": task.task_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    },
                )
        if verifier_error:
            self.board.append_event(
                self.run_id,
                "task_contract_verifier_error",
                {"task_id": getattr(task, "task_id", None), "error": verifier_error[:1000]},
            )
        config = getattr(getattr(self, "deps", None), "config", None)
        enforce = bool(
            getattr(config, "enforce_task_contracts", False)
        )
        declared_expected = getattr(decision, "expected_fact_kind", None)
        declared_markers = getattr(decision, "required_markers", None) or []
        declared = (
            declared_expected not in {None, FactKind.OTHER}
            or bool(declared_markers)
        )
        contract_failed = bool(
            enforce
            and declared
            and not contract.complete
            and (not contract.weak_contract or verifier_error is not None)
            and int(outcome.accepted_new_flags or 0) <= 0
        )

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
        if contract_failed:
            matched = False
            matching_facts = []
        if contract.negative_observation and negative_fact is not None:
            matched = True
            matching_facts = [negative_fact]
            status = IntentStatus.DONE
        elif matched:
            status = IntentStatus.DONE
        else:
            elapsed = max(
                0.0, (self.board.clock.now() - task.created_at).total_seconds()
            )
            timebox = int(intent.timebox_seconds or decision.max_seconds or 0)
            status = (
                IntentStatus.EXPIRED
                if outcome.stop_reason == "budget_exhausted" or (timebox and elapsed > timebox)
                else IntentStatus.FAILED
            )
        failure_reason = (
            (
                f"contract_failed: {contract.failure_class}; "
                f"missing={contract.missing}"
            )
            if contract_failed
            else (
                None
                if matched
                else (outcome.summary or outcome.stop_reason)[:1000]
            )
        )
        self.board.update_intent(
            intent.intent_id,
            status=status,
            produced_fact_id=matching_facts[0].fact_id if matching_facts else None,
            failure_reason=failure_reason,
            deviations=outcome.deviations,
        )
        if contract_failed:
            # The executor said done, but the program could not verify the
            # postcondition.  Replace the task's model summary with the
            # structured contract failure so the next PM round cannot treat
            # an unproven attempt as completed.
            self.board.finish_task(
                task.task_id,
                (
                    f"contract_failed: {contract.failure_class}; "
                    f"missing={contract.missing}; "
                    f"produced={contract.observed.get('produced_fact_count', 0)}; "
                    f"acceptable={contract.observed.get('acceptable_fact_count', 0)}"
                )[:4000],
                "contract_failed",
            )
            self.board.append_event(
                self.run_id,
                "task_contract_failed",
                {
                    "task_id": task.task_id,
                    "intent_id": intent.intent_id,
                    "failure_class": contract.failure_class,
                    "missing": contract.missing,
                    "next_basis": contract.next_basis,
                },
            )
        control_config = getattr(getattr(self, "deps", None), "config", None)
        if control_config is not None and control_config.decision_control_enabled:
            checkpoint = self.board.get_experiment(intent.intent_id)
            if checkpoint is not None:
                rows = [
                    row for row in self.board.list_actions(self.run_id)
                    if row["task_id"] == task.task_id
                ]
                results = [
                    json.loads(row["result_json"] or "{}") for row in rows
                ]
                execution = decision_control.execution_status(
                    outcome.stop_reason,
                    [str(result.get("status", "")) for result in results],
                )
                refs = list(dict.fromkeys(
                    ref for row in rows
                    for ref in self.board.artifact_ids_for_action(row["action_id"])
                ))
                checkpoint.slices.append(ExperimentSlice(
                    task_id=task.task_id, execution_status=execution,
                    stop_reason=outcome.stop_reason, acceptance_met=matched,
                    hypothesis_status=(
                        outcome.hypothesis_status
                        or ("inconclusive" if rows else "untested")
                    ),
                    tool_calls=sink.tool_calls,
                    elapsed_seconds=max(0.0, time.monotonic() - sink.started),
                    information_gain=sink.new_information,
                    action_ids=[row["action_id"] for row in rows][-80:],
                    artifact_refs=refs[-80:],
                ))
                checkpoint.active_task_id = None
                prerequisite_step = not checkpoint.slices[:-1] and any(
                    result.get("status") == "ok" and result.get("artifact_refs")
                    and (tool := self.deps.catalog.get(row["tool_id"])) is not None
                    and tool.spec().planning is not None
                    and tool.spec().planning.requires_artifact
                    for row, result in zip(rows, results)
                )
                verified_primitive = decision_control.has_verified_primitive(
                    produced + self.board.list_facts(self.run_id, limit=400)
                )
                checkpoint.continuation_eligible = (
                    decision_control.task_continuation_eligible(
                        matched=matched,
                        execution_status=execution,
                        stop_reason=outcome.stop_reason,
                        new_information=sink.new_information,
                        prerequisite_step=prerequisite_step,
                        verified_primitive=verified_primitive,
                    )
                )
                checkpoint.continuation_reason = (
                    "target information, a completed artifact prerequisite, or a "
                    "verified primitive remains usable; question unresolved"
                    if checkpoint.continuation_eligible
                    else "requires a new experiment or reconciliation; no automatic replay"
                )
                if (
                    execution == "time_slice_exhausted"
                    and verified_primitive
                    and not matched
                ):
                    self.board.append_event(
                        self.run_id,
                        "task_budget_exhausted_with_primitive",
                        {
                            "task_id": task.task_id,
                            "intent_id": intent.intent_id,
                            "continuation_eligible": checkpoint.continuation_eligible,
                        },
                    )
                self.board.save_experiment(checkpoint)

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
            if self.deps.config.decision_control_enabled:
                checkpoint = self.board.get_experiment(intent.intent_id)
                if checkpoint and checkpoint.active_task_id:
                    self._close_interrupted_experiment(checkpoint)
        except Exception:
            pass

    def _alias_executor_session(self, task, decision, intent) -> None:
        """Key the slice's carried session under the intent id (decisions #38).

        The executor saves under decision_id (fresh acts) or resume_intent_id
        (continuations); a fresh act's intent id is only known here, so alias
        it immediately -- the next slice resumes the same transcript instead
        of falling back to the committed-action reconstruction.
        """
        executor = getattr(self.deps, "executor", None)
        sessions = getattr(executor, "sessions", None)
        if sessions is None or decision.resume_intent_id:
            return
        try:
            sessions.alias(task.run_id, task.decision_id, intent.intent_id)
        except Exception:
            pass

    def _close_interrupted_experiment(self, checkpoint: ExperimentCheckpoint) -> None:
        task_id = checkpoint.active_task_id
        rows = [
            row for row in self.board.list_actions(self.run_id) if row["task_id"] == task_id
        ]
        unknown = any(row["status"] == "outcome_unknown" for row in rows)
        task = next(
            (item for item in self.board.list_tasks(self.run_id) if item.task_id == task_id), None
        )
        reason = task.stop_reason if task and task.stop_reason else "interrupted"
        execution = decision_control.execution_status(
            reason, [json.loads(row["result_json"] or "{}").get("status", "") for row in rows]
        )
        if task and task.status != "finished":
            self.board.finish_task(task.task_id, "Interrupted; effects require reconciliation.", reason)
        intent = self.board.get_intent(checkpoint.intent_id)
        if intent and intent.status == IntentStatus.RUNNING:
            self.board.update_intent(
                intent.intent_id, status=IntentStatus.FAILED, failure_reason=reason
            )
        checkpoint.slices.append(ExperimentSlice(
            task_id=str(task_id),
            execution_status="outcome_unknown" if unknown else execution,
            stop_reason=reason,
            hypothesis_status="inconclusive" if rows else "untested",
            tool_calls=len(rows),
            action_ids=[row["action_id"] for row in rows][-80:],
            artifact_refs=[
                ref for row in rows for ref in self.board.artifact_ids_for_action(row["action_id"])
            ][-80:],
        ))
        checkpoint.active_task_id = None
        checkpoint.continuation_eligible = False
        checkpoint.continuation_reason = "interrupted task; reconcile effects before a new experiment"
        self.board.save_experiment(checkpoint)

    def _continuation_limits(self, checkpoint: ExperimentCheckpoint) -> tuple[int, int, str]:
        from ..opportunities import build_opportunities

        run = self.board.get_run(self.run_id)
        opportunities = build_opportunities(
            run, self.board.list_facts(self.run_id, limit=400),
            self.deps.catalog.specs(), self.board.list_experiments(self.run_id),
        )
        return decision_control.continuation_limits(
            checkpoint, self.deps.config, self.board.budget_state(self.run_id),
            original_wall_seconds=run.budget.time_reference_seconds,
            original_tool_calls=run.budget.max_tool_calls,
            unexplored_opportunities=any(
                item.status == "available" and item.opportunity_id != checkpoint.opportunity_id
                for item in opportunities
            ),
            model_seconds=self.board.model_latency_estimate(
                self.run_id, self.deps.config.model_latency_fallback_seconds
            ),
        )

    def _has_new_experiment_condition(self, decision: TaskDecision) -> bool:
        if not self.deps.config.decision_control_enabled:
            return False
        if decision.resume_intent_id:
            # The actual continuation contract is checked before dispatch.
            return True
        if not decision.opportunity_id and decision.experiment_dimension in {"baseline", "other"}:
            return False
        for intent in self.board.list_intents(self.run_id, limit=400):
            if (intent.direction != decision.direction
                    or set(intent.from_fact_ids) != set(decision.from_fact_ids)):
                continue
            experiment = self.board.get_experiment(intent.intent_id)
            if experiment and (
                experiment.opportunity_id == decision.opportunity_id
                and experiment.dimension == decision.experiment_dimension
            ):
                return False
        # New conditions get a bounded chance; they do not reset the global
        # information counter or imply that an observation was novel.
        return True

    def _hydrate_continuation(self, decision: TaskDecision, run: Run) -> TaskDecision:
        """Resolve omitted immutable fields from the ledger, not model memory."""
        checkpoint = self.board.get_experiment(str(decision.resume_intent_id))
        original = self.board.get_intent(str(decision.resume_intent_id))
        if (checkpoint is None or original is None
                or checkpoint.run_id != self.run_id or original.run_id != self.run_id
                or checkpoint.instance_id != run.instance_id):
            return decision  # The normal rejection path explains the invalid ID.
        values = {
            "hypothesis": original.hypothesis, "objective": original.objective,
            "expected_observation": original.expected_observation,
            "from_fact_ids": original.from_fact_ids, "direction": original.direction,
            "expected_fact_kind": original.expected_fact_kind,
            "opportunity_id": checkpoint.opportunity_id,
            "experiment_dimension": checkpoint.dimension,
            "allowed_capabilities": checkpoint.allowed_capabilities,
        }
        return decision.model_copy(update={
            key: value for key, value in values.items() if key not in decision.model_fields_set
        })

    def _try_control_recovery(
        self, trigger: str, stagnation: dict[str, Any], evidence_signatures: set[str],
    ) -> bool:
        run = self.board.get_run(self.run_id)
        state = dict(run.metadata.get("decision_control", {}))
        count = int(state.get("recoveries", 0))
        if not decision_control.can_recover(
            self.deps.config, count, self.board.budget_state(self.run_id)
        ):
            return False
        state.update(
            recoveries=count + 1, trigger=trigger,
            instruction=(
                "The preceding behavior is locally stalled. Choose a distinguishing "
                "experiment, an eligible continuation or another available opportunity. "
                "Repeated observations and execution errors do not refute a direction."
            ),
        )
        self.board.update_run_metadata(self.run_id, decision_control=state)
        self.board.append_event(self.run_id, "decision_control_recovery", state)
        stagnation.update(
            no_progress=0, hypothesis_hash=None, hypothesis_count=0,
            rejections=0, inspect_no_new=0,
        )
        self._persist_stagnation(stagnation, evidence_signatures)
        return True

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
