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
    TaskDecision,
    TaskOutcome,
    TaskRecord,
    ToolCall,
    ToolSpec,
)
from ..errors import BudgetExhausted
from ..ids import new_id
from ..jsonutil import canonical_json, parse_json_object, sha256_hex
from ..redaction import redact_text, truncate_for_prompt
from ..prompts import EXECUTOR_SYSTEM, executor_user_prompt


class LlmExecutor:
    def __init__(self, models: Any, catalog: Any):
        self.models = models
        self.catalog = catalog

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
            remaining_calls = min(
                int(decision.max_tool_calls or 0) - calls,
                sink.budget_state().tool_calls_remaining,
            )
            if remaining_calls <= 0 or remaining_seconds <= 0:
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="task budget exhausted",
                    stop_reason="budget_exhausted",
                    tool_calls=calls,
                )

            messages = [
                {"role": "system", "content": EXECUTOR_SYSTEM},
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
                    ),
                },
            ]
            response = self.models.complete(
                role="executor",
                messages=messages,
                purpose="tool_selection",
                run_id=task.run_id,
                task_id=task.task_id,
                json_mode=True,
                cost_budget_active=budget.model_cost_budget_active,
                timeout_seconds=max(0.1, min(remaining_seconds, budget.wall_seconds_remaining)),
            )
            try:
                action = self._parse_action(response.text)
            except (ValueError, ValidationError) as first_error:
                repaired = self.models.complete(
                    role="executor",
                    messages=messages + [
                        {"role": "assistant", "content": response.text},
                        {
                            "role": "user",
                            "content": (
                                "上一个输出不是合法的单一 JSON 动作，错误如下：\n"
                                f"{truncate_for_prompt(redact_text(str(first_error)), 1500)}\n"
                                "只输出一个 {\"kind\":\"tool_call\",...} 或 {\"kind\":\"done\",...} 对象。"
                            ),
                        },
                    ],
                    purpose="tool_selection_repair",
                    run_id=task.run_id,
                    task_id=task.task_id,
                    json_mode=True,
                    cost_budget_active=budget.model_cost_budget_active,
                    timeout_seconds=max(0.1, min(remaining_seconds, budget.wall_seconds_remaining)),
                )
                try:
                    action = self._parse_action(repaired.text)
                except (ValueError, ValidationError) as second_error:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="executor output remained invalid after one repair",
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
                return TaskOutcome(
                    task_id=task.task_id,
                    summary=(summary or "executor finished the task")[:4000],
                    stop_reason=str(action.get("stop_reason") or "objective_met"),
                    tool_calls=calls,
                )

            proposals += 1
            if proposals > max_proposals:
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="too many rejected or malformed tool proposals",
                    stop_reason="too_many_proposals",
                    tool_calls=calls,
                )
            tool_id = str(action.get("tool_id", ""))
            arguments = action.get("arguments")
            if tool_id not in allowed_ids:
                history.append(
                    {
                        "kind": "rejected",
                        "reason": f"tool is not allowed for this task: {tool_id}",
                    }
                )
                continue
            if not isinstance(arguments, dict):
                history.append({"kind": "rejected", "reason": "arguments must be an object"})
                continue
            tool = self.catalog.get(tool_id)
            assert tool is not None
            spec = tool.spec()
            call = ToolCall(
                action_id=new_id("action"),
                run_id=task.run_id,
                task_id=task.task_id,
                tool_id=tool_id,
                tool_version=spec.version,
                arguments=arguments,
                idempotency_key=sha256_hex(canonical_json({"tool_id": tool_id, "arguments": arguments})),
                timeout_seconds=max(1, min(spec.default_timeout_seconds, int(remaining_seconds))),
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
            "artifact_refs": [ref.artifact_id for ref in result.artifact_refs],
            "cookies": result.metadata.get("cookies"),
            "preview": truncate_for_prompt(redact_text(result.preview), 2500),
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
        if kind not in {"tool_call", "done"}:
            raise ValueError("kind must be 'tool_call' or 'done'")
        if kind == "tool_call":
            if not isinstance(value.get("tool_id"), str) or not value["tool_id"].strip():
                raise ValueError("tool_call requires tool_id")
            if not isinstance(value.get("arguments"), dict):
                raise ValueError("tool_call requires an arguments object")
        else:
            claims = value.get("claims", [])
            if claims is not None and not isinstance(claims, list):
                raise ValueError("done.claims must be an array")
        return value
