"""Bounded executor loop (兵部).

One approved task at a time.  The model may choose only from the capabilities
declared by the planner; every call still passes through the policy sink.
"""
from __future__ import annotations

import time
from typing import Any

from pydantic import ValidationError

from ..contracts import (
    BudgetState,
    BranchNote,
    TaskDecision,
    TaskOutcome,
    TaskRecord,
    ToolCall,
    ToolSpec,
)
from ..errors import BudgetExhausted, ModelDeadlineExhausted
from ..ids import new_id
from ..jsonutil import canonical_json, parse_json_object, sha256_hex
from ..redaction import redact_text, truncate_for_prompt
from ..prompts import (
    EXECUTOR_SYSTEM,
    PROGRESS_AUDIT_SYSTEM,
    audit_user_prompt,
    executor_user_prompt,
)


# A model call that would be given less than this much task/wall time cannot
# complete; treat it as task-budget exhaustion instead of a model failure.
_MIN_MODEL_SECONDS = 3.0
# Old project's model_error_retry_count was 2; keep two repair attempts so a
# provider that occasionally emits malformed JSON (e.g. DeepSeek) does not
# abort the whole run on one bad response.
_MAX_FORMAT_REPAIRS = 2


class LlmExecutor:
    def __init__(self, models: Any, catalog: Any, config: Any | None = None):
        self.models = models
        self.catalog = catalog
        self.config = config

    def run_task(self, task: TaskRecord, decision: TaskDecision,
                 sink: Any, budget: BudgetState) -> TaskOutcome:
        allowed_specs: list[ToolSpec] = []
        for tool_id in decision.allowed_capabilities:
            tool = self.catalog.get(tool_id)
            if tool is not None:
                allowed_specs.append(tool.spec())
        if not allowed_specs:
            return TaskOutcome(
                task_id=task.task_id,
                summary="no allowed tools",
                stop_reason="no_allowed_tools",
            )
        allowed_ids = {spec.tool_id for spec in allowed_specs}
        history: list[dict[str, Any]] = []
        calls = 0
        proposals = 0
        max_proposals = max(4, int(decision.max_tool_calls or 1) * 2 + 2)
        started = time.monotonic()
        working_state: dict[str, Any] = {}
        try:
            working_state = sink.working_state()
        except Exception:
            working_state = {}

        while True:
            if sink.should_stop():
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="stopped by budget/control",
                    stop_reason="budget_exhausted",
                    tool_calls=calls,
                )
            elapsed = time.monotonic() - started
            remaining_seconds = float(decision.max_seconds or 0) - elapsed
            budget_now = sink.budget_state()
            remaining_calls = min(
                int(decision.max_tool_calls or 0) - calls,
                budget_now.tool_calls_remaining,
            )
            if (
                remaining_calls <= 0
                or remaining_seconds < _MIN_MODEL_SECONDS
                or budget_now.wall_seconds_remaining < _MIN_MODEL_SECONDS
            ):
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="task budget exhausted",
                    stop_reason="budget_exhausted",
                    tool_calls=calls,
                )

            # Refresh the derived view every turn: facts, frontier and locked
            # families change as soon as the previous action lands.
            try:
                working_state = sink.working_state()
            except Exception:
                pass
            messages = [
                {"role": "system", "content": EXECUTOR_SYSTEM + (
                    "\n结束时可增加 branch_notes 数组，每项包含 hypothesis、observation、"
                    "conclusion、uncertainty 和 evidence_refs。只引用本任务的动作或产物；"
                    "超时、缺少证据或工具错误不能推断假设已被否定。"
                    if getattr(self.config, "evidence_review_enabled", False) else ""
                )},
                {
                    "role": "user",
                    "content": executor_user_prompt(
                        task,
                        decision,
                        history,
                        remaining_calls,
                        remaining_seconds,
                        allowed_specs,
                        target=getattr(sink, "target", None),
                        working_state=working_state,
                        budget=budget_now,
                        deduplicate_artifact_reads=bool(
                            getattr(self.config, "enable_artifact_handoff", False)
                        ),
                    ),
                },
            ]
            conversation = list(messages)
            action: dict[str, Any] | None = None
            response = None
            for repair_index in range(_MAX_FORMAT_REPAIRS + 1):
                remaining_seconds = float(decision.max_seconds or 0) - (time.monotonic() - started)
                live_wall = sink.budget_state().wall_seconds_remaining
                timeout_seconds = max(
                    0.1, min(remaining_seconds, live_wall)
                )
                if timeout_seconds < _MIN_MODEL_SECONDS:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="task budget exhausted before model call",
                        stop_reason="budget_exhausted",
                        tool_calls=calls,
                    )
                try:
                    response = self.models.complete(
                        role="executor",
                        messages=conversation,
                        purpose=(
                            "tool_selection"
                            if repair_index == 0
                            else "tool_selection_repair"
                        ),
                        run_id=task.run_id,
                        task_id=task.task_id,
                        json_mode=True,
                        cost_budget_active=budget.model_cost_budget_active,
                        timeout_seconds=timeout_seconds,
                    )
                except ModelDeadlineExhausted:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="insufficient time for another model attempt",
                        stop_reason="budget_exhausted",
                        tool_calls=calls,
                    )
                try:
                    action = self._parse_action(response.text)
                    break
                except (ValueError, ValidationError) as error:
                    if repair_index >= _MAX_FORMAT_REPAIRS:
                        return TaskOutcome(
                            task_id=task.task_id,
                            summary=(
                                "executor output remained invalid after "
                                f"{_MAX_FORMAT_REPAIRS} repairs"
                            ),
                            stop_reason="model_format_error",
                            tool_calls=calls,
                            model_format_error=True,
                        )
                    conversation = conversation + [
                        {"role": "assistant", "content": response.text},
                        {
                            "role": "user",
                            "content": (
                                "上一个输出不是合法的单一 JSON 动作，错误如下：\n"
                                f"{truncate_for_prompt(redact_text(str(error)), 1500)}\n"
                                "只输出一个 {\"kind\":\"tool_call\",...} 或 {\"kind\":\"done\",...} 对象。"
                            ),
                        },
                    ]
            if action is None:
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="executor produced no parseable action",
                    stop_reason="model_format_error",
                    tool_calls=calls,
                    model_format_error=True,
                )

            kind = action["kind"]
            if kind == "done":
                summary = str(action.get("summary", "")).strip()
                drafts = action.get("claims") or []
                if isinstance(drafts, list):
                    sink.record_claims(task, [item for item in drafts if isinstance(item, dict)])
                fact_drafts = action.get("facts") or []
                if not isinstance(fact_drafts, list):
                    fact_drafts = []
                deviations = action.get("deviations") or []
                if not isinstance(deviations, list):
                    deviations = []
                branch_notes = []
                invalid_branch_notes = 0
                if getattr(self.config, "evidence_review_enabled", False):
                    proposed_notes = action.get("branch_notes")
                    if not isinstance(proposed_notes, list):
                        invalid_branch_notes = int(proposed_notes is not None)
                        proposed_notes = []
                    for item in proposed_notes[:10]:
                        try:
                            branch_notes.append(BranchNote.model_validate(item))
                        except (ValidationError, TypeError):
                            invalid_branch_notes += 1
                    invalid_branch_notes += max(0, len(proposed_notes) - 10)
                return TaskOutcome(
                    task_id=task.task_id,
                    summary=(summary or "executor finished the task")[:4000],
                    stop_reason=str(action.get("stop_reason") or "objective_met"),
                    tool_calls=calls,
                    fact_drafts=[
                        item for item in fact_drafts if isinstance(item, dict)
                    ][:10],
                    deviations=[
                        item for item in deviations if isinstance(item, dict)
                    ][:10],
                    branch_notes=branch_notes,
                    invalid_branch_notes=invalid_branch_notes,
                )

            if kind == "tool_calls":
                proposed = action.get("calls")
                if not isinstance(proposed, list) or not proposed:
                    history.append(
                        {
                            "kind": "rejected",
                            "reason": "tool_calls requires a non-empty calls list",
                        }
                    )
                    continue
                if len(proposed) > 4:
                    history.append(
                        {
                            "kind": "rejected",
                            "reason": "at most 4 tool calls per turn; split the batch",
                        }
                    )
                    continue
            else:
                proposed = [action]

            proposals += 1
            if proposals > max_proposals:
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="too many rejected or malformed tool proposals",
                    stop_reason="too_many_proposals",
                    tool_calls=calls,
                )
            for item in proposed:
                tool_id = str(item.get("tool_id", ""))
                arguments = item.get("arguments")
                if tool_id not in allowed_ids:
                    history.append(
                        {
                            "kind": "rejected",
                            "reason": f"tool is not allowed for this task: {tool_id}",
                        }
                    )
                    continue
                if not isinstance(arguments, dict):
                    history.append(
                        {"kind": "rejected", "reason": "arguments must be an object"}
                    )
                    continue
                tool = self.catalog.get(tool_id)
                assert tool is not None
                spec = tool.spec()
                remaining_seconds = min(
                    float(decision.max_seconds or 0) - (time.monotonic() - started),
                    float(sink.budget_state().wall_seconds_remaining),
                )
                if remaining_seconds < 1:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="task budget exhausted before tool call",
                        stop_reason="budget_exhausted",
                        tool_calls=calls,
                    )
                call = ToolCall(
                    action_id=new_id("action"),
                    run_id=task.run_id,
                    task_id=task.task_id,
                    tool_id=tool_id,
                    tool_version=spec.version,
                    arguments=arguments,
                    idempotency_key=sha256_hex(
                        canonical_json({"tool_id": tool_id, "arguments": arguments})
                    ),
                    timeout_seconds=max(
                        1,
                        min(spec.default_timeout_seconds, int(remaining_seconds)),
                    ),
                    justification=(
                        str(item.get("justification"))[:500]
                        if item.get("justification")
                        else None
                    ),
                )
                try:
                    outcome = sink.execute(task, call, spec)
                except BudgetExhausted:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="budget exhausted during tool execution",
                        stop_reason="budget_exhausted",
                        tool_calls=calls,
                    )
                if outcome.rejected_reason:
                    history.append(
                        {
                            "kind": "rejected",
                            "tool_id": tool_id,
                            "reason": outcome.rejected_reason,
                        }
                    )
                    continue
                calls += 1
                history.append(self._history_entry(outcome, call))
                if outcome.stop_task or outcome.accepted_new_flags > 0:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="accepted a new flag; returning to the planner",
                        stop_reason="flag_accepted",
                        accepted_new_flags=outcome.accepted_new_flags,
                        tool_calls=calls,
                    )
                audit = self._audit_progress(
                    task, decision, history, sink, budget_now,
                    float(decision.max_seconds or 0) - (time.monotonic() - started), calls
                )
                if audit is not None:
                    verdict, reason = audit
                    if verdict in {"refocus", "blocked", "completed"}:
                        return TaskOutcome(
                            task_id=task.task_id,
                            summary=f"progress audit {verdict}: {reason}"[:4000],
                            stop_reason=f"progress_audit_{verdict}",
                            tool_calls=calls,
                        )
                    history.append(
                        {
                            "kind": "progress_audit",
                            "decision": verdict,
                            "reason": reason,
                        }
                    )

    def _role_configured(self, role: str) -> bool:
        models_config = getattr(self.models, "models", None)
        roles = getattr(models_config, "roles", None)
        if isinstance(roles, dict):
            return role in roles
        roles = getattr(self.models, "roles", None)
        if isinstance(roles, (dict, list, set, tuple)):
            return role in roles
        return False

    def _audit_progress(
        self,
        task: TaskRecord,
        decision: TaskDecision,
        history: list[dict[str, Any]],
        sink: Any,
        budget_now: BudgetState,
        remaining_seconds: float,
        calls: int,
    ) -> tuple[str, str] | None:
        """Independent progress check every N executed calls.

        Failure to audit is non-fatal: the deterministic family breaker and the
        observation-based progress accounting still apply.
        """
        interval = int(
            getattr(self.config, "progress_audit_every_steps", 0) or 0
        )
        if interval <= 0 or calls % interval != 0:
            return None
        if not self._role_configured("auditor"):
            return None
        budget_now = sink.budget_state()
        available = min(
            float(remaining_seconds), float(budget_now.wall_seconds_remaining)
        )
        if available < _MIN_MODEL_SECONDS + 5:
            return None
        try:
            working_state = sink.working_state()
        except Exception:
            working_state = {}
        try:
            response = self.models.complete(
                role="auditor",
                messages=[
                    {"role": "system", "content": PROGRESS_AUDIT_SYSTEM},
                    {
                        "role": "user",
                        "content": audit_user_prompt(
                            task, decision, history, working_state
                        ),
                    },
                ],
                purpose="progress_audit",
                run_id=task.run_id,
                task_id=task.task_id,
                json_mode=True,
                cost_budget_active=budget_now.model_cost_budget_active,
                timeout_seconds=max(0.1, available),
            )
            payload = parse_json_object(response.text)
        except Exception:
            return None
        verdict = str(payload.get("decision") or "").strip().lower()
        if verdict not in {"continue", "refocus", "completed", "blocked"}:
            return None
        reason = str(payload.get("reason") or "").strip()[:600]
        return verdict, reason

    def _history_entry(self, outcome: Any, call: ToolCall) -> dict[str, Any]:
        result = outcome.result
        assessment = outcome.assessment
        return {
            "kind": "tool_result",
            "action_id": result.action_id,
            "arguments": truncate_for_prompt(
                redact_text(canonical_json(call.arguments), redact_cookies=False), 2000
            ),
            "tool_id": result.tool_id,
            "status": result.status.value,
            "error_code": result.error_code,
            "target_status": assessment.target_status,
            "failure_class": assessment.failure_class.value,
            "observation_source": assessment.observation_source.value,
            "strength": assessment.strength.value,
            "raw_complete": assessment.raw_complete,
            "truncation_reason": result.truncation_reason,
            "final_url": result.metadata.get("final_url"),
            "redirects": (result.metadata.get("redirects") or [])[-5:],
            "bytes_read": result.metadata.get("bytes_read"),
            "body_sha256": result.metadata.get("body_sha256"),
            "artifact_refs": [ref.artifact_id for ref in result.artifact_refs],
            "artifact_sizes": {
                ref.artifact_id: ref.size_bytes for ref in result.artifact_refs
            },
            "cookies": result.metadata.get("cookies"),
            "preview": truncate_for_prompt(redact_text(result.preview), 2500),
            "notes": list(getattr(outcome, "notes", []) or []),
            "candidates": [
                {
                    "candidate_id": item.candidate_id,
                    "source_class": item.source_class.value,
                    "strong": item.strong,
                    "status": item.status.value,
                }
                for item in outcome.candidates
            ],
            "receipts": [
                {
                    "status": item.status.value,
                    "new_flag_count": item.new_flag_count,
                    "error_code": item.error_code,
                }
                for item in outcome.receipts
            ],
        }

    def _parse_action(self, text: str) -> dict[str, Any]:
        value = parse_json_object(text)
        kind = value.get("kind")
        if kind not in {"tool_call", "tool_calls", "done"}:
            raise ValueError("kind must be 'tool_call', 'tool_calls' or 'done'")
        if kind == "tool_call":
            if not isinstance(value.get("tool_id"), str) or not value["tool_id"].strip():
                raise ValueError("tool_call requires tool_id")
            if not isinstance(value.get("arguments"), dict):
                raise ValueError("tool_call requires an arguments object")
            if value.get("justification") is not None and not isinstance(
                value.get("justification"), str
            ):
                raise ValueError("justification must be a string")
        elif kind == "tool_calls":
            calls = value.get("calls")
            if not isinstance(calls, list) or not 1 <= len(calls) <= 4:
                raise ValueError("tool_calls requires 1-4 calls")
            for item in calls:
                if not isinstance(item, dict):
                    raise ValueError("each call must be an object")
                if not isinstance(item.get("tool_id"), str) or not item["tool_id"].strip():
                    raise ValueError("each call requires tool_id")
                if not isinstance(item.get("arguments"), dict):
                    raise ValueError("each call requires an arguments object")
                if item.get("justification") is not None and not isinstance(
                    item.get("justification"), str
                ):
                    raise ValueError("justification must be a string")
        else:
            claims = value.get("claims", [])
            if claims is not None and not isinstance(claims, list):
                raise ValueError("done.claims must be an array")
        return value
