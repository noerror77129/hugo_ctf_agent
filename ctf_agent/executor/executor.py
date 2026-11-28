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
    ToolResultStatus,
    ToolSpec,
)
from ..errors import BudgetExhausted, ModelDeadlineExhausted
from ..ids import new_id
from ..jsonutil import canonical_json, parse_json_object, parse_json_value, sha256_hex
from ..progress import payload_tier_name
from ..redaction import redact_text, truncate_for_prompt
import json

from ..prompts import (
    PROGRESS_AUDIT_SYSTEM,
    audit_user_prompt,
    executor_brief,
    executor_system_prompt,
    milestone_note,
    render_result_message,
)
from .sessions import SessionStore

# A done action may propose one of these verdicts for the experiment
# hypothesis; anything else is dropped to the code-derived default.
_HYPOTHESIS_STATUSES = {
    "supported",
    "not_supported_under_tested_conditions",
    "inconclusive",
    "untested",
}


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
        self.sessions = SessionStore()
        # Per-task cap for overriding a refocus while an input-surface control
        # group still has untested classes (see decisions.md #42).
        self._control_overrides: dict[str, int] = {}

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
        intent_key = decision.resume_intent_id or task.decision_id
        carried = (
            self.sessions.load(task.run_id, decision.resume_intent_id)
            if decision.resume_intent_id
            else None
        )
        try:
            working_state = sink.working_state()
        except Exception:
            working_state = {}

        # Transcript-native session (decisions.md #38): append-only messages
        # with a stable prefix.  Continuations reuse the carried transcript
        # and append a fresh brief; a crash without a live session falls
        # back to the committed-action reconstruction (data, never replay).
        system_extra = (
            "\n结束时可增加 branch_notes 数组，每项包含 hypothesis、observation、"
            "conclusion、uncertainty 和 evidence_refs。只引用本任务的动作或产物；"
            "超时、缺少证据或工具错误不能推断假设已被否定。"
            if getattr(self.config, "evidence_review_enabled", False)
            else ""
        )
        if getattr(getattr(self.config, "memory", None), "capture_enabled", False):
            system_extra += (
                "\n若本任务验证了可迁移的方法，done 中可增加 method_proposals 数组，最多三项。"
                "每项为 {method:{schema_version:1,summary,preconditions,verification_steps:[自然语言步骤],"
                "counter_evidence,not_applicable,alternatives:[替代方向],tags:[通用英文标签],tool_ids:[实际工具]},"
                "evidence_ids:[本次运行可见的 action_id 或 artifact_id，或已验证的 fact_id 或 claim_id]}。"
                "动作与产物必须能由代码关联到已验证事实，不能仅靠模型陈述。"
                "仅描述通用机制、适用前提及反证；不要端点、参数名、题目名、实例信息、代码、凭据或 flag。"
                "这些内容只会成为隔离候选，不能证明当前事实；无可靠来源时省略。"
            )
        budget_now = sink.budget_state()
        brief = executor_brief(
            decision,
            target=getattr(sink, "target", None),
            working_state=working_state,
            remaining_calls=int(decision.max_tool_calls or 0),
            remaining_seconds=float(decision.max_seconds or 0),
            budget=budget_now,
            continuation=carried is not None,
            carried_unknown_actions=(
                carried.unknown_effect_actions if carried else None
            ),
        )
        if carried is not None and carried.messages:
            messages: list[dict[str, Any]] = list(carried.messages)
            messages.append({"role": "user", "content": brief})
        else:
            messages = [
                {
                    "role": "system",
                    "content": executor_system_prompt(
                        allowed_specs, suffix=system_extra
                    ),
                },
                {"role": "user", "content": brief},
            ]

        # Compression threshold from the primary executor model's measured
        # window; unknown gateways get a conservative default.
        try:
            window_chars = self.models.context_chars_for("executor")
        except AttributeError:
            window_chars = None
        configured_compress = int(
            getattr(self.config, "executor_compress_chars", 28_000) or 28_000
        )
        window_cap = int(window_chars * 0.35) if window_chars else configured_compress
        compress_threshold = max(4_000, min(configured_compress, window_cap))

        history: list[dict[str, Any]] = []
        if carried is None and decision.resume_intent_id:
            history = list(working_state.get("resume_history", []))
        if carried is not None:
            history.append(carried.checkpoint_entry())
        unknown_effect_actions: list[str] = (
            list(carried.unknown_effect_actions) if carried else []
        )

        try:
            return self._run_loop(
                task,
                decision,
                sink,
                budget,
                allowed_ids,
                messages,
                history,
                compress_threshold,
                unknown_effect_actions,
            )
        finally:
            try:
                self.sessions.save(
                    task.run_id,
                    intent_key,
                    messages,
                    unknown_effect_actions=unknown_effect_actions,
                )
            except Exception:
                pass

    def _run_loop(
        self,
        task: TaskRecord,
        decision: TaskDecision,
        sink: Any,
        budget: Any,
        allowed_ids: set[str],
        messages: list[dict[str, Any]],
        history: list[dict[str, Any]],
        compress_threshold: int,
        unknown_effect_actions: list[str],
    ) -> TaskOutcome:
        calls = 0
        proposals = 0
        format_repairs = 0
        empty_retries = 0
        repairing = False
        max_proposals = max(4, int(decision.max_tool_calls or 1) * 2 + 2)
        started = time.monotonic()

        while True:
            if sink.should_stop():
                control_reason = getattr(sink, "control_reason", lambda: None)()
                return TaskOutcome(
                    task_id=task.task_id,
                    summary="stopped by budget/control",
                    stop_reason=control_reason or "budget_exhausted",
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

            self._maybe_compress(messages, compress_threshold)

            timeout_seconds = max(
                0.1,
                min(
                    float(decision.max_seconds or 0)
                    - (time.monotonic() - started),
                    sink.budget_state().wall_seconds_remaining,
                ),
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
                    messages=messages,
                    purpose=(
                        "tool_selection_repair" if repairing else "tool_selection"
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
            # A whitespace-only response is a transient provider quirk
            # (observed with deepseek json_mode), not a format regression:
            # retry inside the session without burning the repair budget.
            if not str(response.text or "").strip():
                empty_retries += 1
                if empty_retries > 3:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="executor returned empty output 4 times in a row",
                        stop_reason="model_format_error",
                        tool_calls=calls,
                        model_format_error=True,
                    )
                messages.append(
                    {"role": "assistant", "content": str(response.text or "")}
                )
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "输出为空白。只输出一个 "
                            '{"kind":"tool_call",...} 或 {"kind":"done",...} JSON 对象。'
                        ),
                    }
                )
                continue

            try:
                action = self._parse_action(response.text)
                repairing = False
            except (ValueError, ValidationError) as error:
                proposals += 1
                repairing = True
                if format_repairs >= _MAX_FORMAT_REPAIRS:
                    excerpt = truncate_for_prompt(
                        redact_text(response.text), 600
                    )
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary=(
                            "executor output remained invalid after "
                            f"{_MAX_FORMAT_REPAIRS} repairs; last error: "
                            f"{truncate_for_prompt(redact_text(str(error)), 200)}"
                            f"; last output excerpt: {excerpt}"
                        ),
                        stop_reason="model_format_error",
                        tool_calls=calls,
                        model_format_error=True,
                    )
                format_repairs += 1
                if proposals > max_proposals:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="too many rejected or malformed tool proposals",
                        stop_reason="too_many_proposals",
                        tool_calls=calls,
                    )
                # The failed attempt is part of the transcript (append-only);
                # repairs continue in the same session instead of rebuilding.
                messages.append(
                    {"role": "assistant", "content": response.text}
                )
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "上一个输出不是合法的单一 JSON 动作，错误如下：\n"
                            + truncate_for_prompt(
                                redact_text(str(error)), 1500
                            )
                            + "\n只输出一个 {\"kind\":\"tool_call\",...} 或 "
                            "{\"kind\":\"done\",...} 的纯 JSON 对象；"
                            "禁止 <｜｜DSML｜｜> 等原生工具调用标记、"
                            "禁止 markdown 围栏、禁止 JSON 之外的任何文字。"
                        ),
                    }
                )
                continue

            messages.append({"role": "assistant", "content": response.text})

            kind = action["kind"]
            if kind == "done":
                summary = str(action.get("summary", "")).strip()
                drafts = action.get("claims") or []
                if isinstance(drafts, list):
                    sink.record_claims(
                        task, [item for item in drafts if isinstance(item, dict)]
                    )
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
                verdict = str(action.get("hypothesis_status") or "").strip()
                if verdict not in _HYPOTHESIS_STATUSES:
                    verdict = None
                return TaskOutcome(
                    task_id=task.task_id,
                    summary=(summary or "executor finished the task")[:4000],
                    stop_reason=str(action.get("stop_reason") or "objective_met"),
                    tool_calls=calls,
                    hypothesis_status=verdict,
                    fact_drafts=[
                        item for item in fact_drafts if isinstance(item, dict)
                    ][:10],
                    deviations=[
                        item for item in deviations if isinstance(item, dict)
                    ][:10],
                    branch_notes=branch_notes,
                    invalid_branch_notes=invalid_branch_notes,
                    method_proposals=[
                        item for item in (action.get("method_proposals") or [])
                        if isinstance(item, dict)
                    ][:3] if isinstance(action.get("method_proposals", []), list) else [],
                )

            if kind == "tool_calls":
                proposed = action.get("calls")
                if not isinstance(proposed, list) or not proposed:
                    messages.append(
                        {
                            "role": "user",
                            "content": "拒绝：tool_calls 需要非空 calls 列表。重新输出一个动作。",
                        }
                    )
                    continue
                if len(proposed) > 4:
                    messages.append(
                        {
                            "role": "user",
                            "content": "拒绝：每回合最多 4 个工具调用，请拆分。重新输出。",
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
                    messages.append(
                        {
                            "role": "user",
                            "content": f"拒绝：工具不在本任务允许列表：{tool_id}。重新输出。",
                        }
                    )
                    continue
                if not isinstance(arguments, dict):
                    messages.append(
                        {
                            "role": "user",
                            "content": "拒绝：arguments 必须是对象。重新输出。",
                        }
                    )
                    continue
                tool = self.catalog.get(tool_id)
                assert tool is not None
                spec = tool.spec()
                remaining_seconds = min(
                    float(decision.max_seconds or 0)
                    - (time.monotonic() - started),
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
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"策略拒绝 {tool_id}：{outcome.rejected_reason}"
                                "。调整参数或换动作。"
                            ),
                        }
                    )
                    continue
                calls += 1
                entry = self._history_entry(outcome, call)
                history.append(entry)
                result_status = getattr(outcome.result, "status", None)
                metadata = getattr(outcome.result, "metadata", {}) or {}
                if result_status in {
                    ToolResultStatus.TIMEOUT,
                    ToolResultStatus.OUTCOME_UNKNOWN,
                } or (
                    isinstance(metadata, dict) and metadata.get("outcome_unknown")
                ):
                    # External effects cannot be ruled out; the carried session
                    # must surface this for reconciliation (plan §1).
                    unknown_effect_actions.append(call.action_id)
                if outcome.stop_task or outcome.accepted_new_flags > 0:
                    return TaskOutcome(
                        task_id=task.task_id,
                        summary="accepted a new flag; returning to the planner",
                        stop_reason="flag_accepted",
                        accepted_new_flags=outcome.accepted_new_flags,
                        tool_calls=calls,
                    )
                budget_now = sink.budget_state()
                remaining = min(
                    float(decision.max_seconds or 0)
                    - (time.monotonic() - started),
                    float(budget_now.wall_seconds_remaining),
                )
                messages.append(
                    {
                        "role": "user",
                        "content": render_result_message(
                            entry,
                            remaining_calls=min(
                                int(decision.max_tool_calls or 0) - calls,
                                budget_now.tool_calls_remaining,
                            ),
                            remaining_seconds=remaining,
                            notes=list(getattr(outcome, "notes", []) or []),
                        ),
                    }
                )
                audit = self._audit_progress(
                    task,
                    decision,
                    history,
                    sink,
                    budget_now,
                    float(decision.max_seconds or 0)
                    - (time.monotonic() - started),
                    calls,
                )
                if audit is not None:
                    verdict, reason, remaining_work = audit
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
                    remaining = (
                        "；剩余工作：" + "；".join(remaining_work)
                        if remaining_work
                        else ""
                    )
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "进度审计（独立上下文判定 continue）："
                                f"{reason}{remaining}。继续当前实验；"
                                "优先执行剩余工作中的区分性输入类，"
                                "不要把相同响应当成方向已关闭。"
                            ),
                        }
                    )

    def _maybe_compress(
        self, messages: list[dict[str, Any]], threshold: int
    ) -> None:
        """Fold the oldest turns into a milestone note past the threshold.

        Keeps the stable prefix (system + brief) and the newest half; the
        folded note preserves tried conditions, key results and artifact
        locators (the five essentials; the current question lives in the
        brief that survives untouched).
        """
        total = sum(len(str(item.get("content") or "")) for item in messages)
        if total <= threshold or len(messages) <= 8:
            return
        foldable = messages[2:]
        keep_from = max(4, len(foldable) // 2)
        dropped = foldable[:keep_from]
        pseudo_entries = []
        for item in dropped:
            content = str(item.get("content") or "")
            head = content.split("\n", 1)[0]
            try:
                parsed = json.loads(head)
                if isinstance(parsed, dict):
                    pseudo_entries.append(parsed)
                    continue
            except (ValueError, TypeError):
                pass
            pseudo_entries.append(
                {
                    "tool_id": item.get("role"),
                    "preview": content[:200],
                }
            )
        note = milestone_note(pseudo_entries, f"transcript {total} > {threshold} chars")
        messages[:] = (
            [messages[0], messages[1], {"role": "user", "content": note}]
            + foldable[keep_from:]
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
        controls = (
            working_state.get("input_surface_controls")
            if isinstance(working_state, dict)
            else []
        )
        file_gaps = (
            [
                item for item in (working_state.get("file_target_coverage") or [])
                if isinstance(item, dict)
                and item.get("confirmed_classes")
                and item.get("untested")
            ]
            if isinstance(working_state, dict)
            else []
        )
        encoding_gaps: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
        if isinstance(working_state, dict):
            for item in working_state.get("file_target_coverage") or []:
                if not isinstance(item, dict):
                    continue
                for name, info in (item.get("classes") or {}).items():
                    if not isinstance(info, dict):
                        continue
                    tried = set(info.get("encodings") or {})
                    if (
                        not info.get("hits")
                        and tried
                        and not (tried - {"plain", "absolute", "none"})
                    ):
                        encoding_gaps.append((item, str(name), info))
                        break
        if (
            verdict == "refocus"
            and (controls or file_gaps or encoding_gaps)
            and budget_now.tool_calls_remaining > 0
        ):
            # A confirmed class is not the whole surface.  Do not let the
            # auditor close the direction before the untested response-shape
            # or file-target classes are tried.  The cap keeps a genuinely
            # exhausted surface from looping.
            used = self._control_overrides.get(task.task_id, 0)
            if used < 2:
                self._control_overrides[task.task_id] = used + 1
                if controls:
                    top = controls[0] if isinstance(controls[0], dict) else {}
                    return (
                        "continue",
                        "input-surface control group on "
                        f"{top.get('endpoint', '')}: "
                        f"{top.get('classes', 'several')} input classes share "
                        f"the same response ({reason})",
                        [
                            "repeat the same confirmed input field with a "
                            "single-row convergence clause (e.g. LIMIT 1/TOP 1), "
                            "change the payload grammar tier, body type or "
                            "parameter location, and compare full responses"
                        ],
                    )
                if file_gaps:
                    gap = file_gaps[0]
                    return (
                        "continue",
                        "file-read primitive confirmed "
                        f"({', '.join(gap.get('confirmed_classes') or [])}) but "
                        f"target classes {', '.join(gap.get('untested') or [])} "
                        f"remain untested on {gap.get('param')} ({reason})",
                        [
                            "test one representative per untested file target "
                            f"class ({', '.join(gap.get('untested') or [])}) on "
                            f"{gap.get('param')} in a batch and compare full "
                            "responses; do not repeat depth/encoding variants of "
                            "the confirmed class"
                        ],
                    )
                gap_item, gap_class, gap_info = encoding_gaps[0]
                tried = sorted((gap_info.get("encodings") or {}).keys())
                return (
                    "continue",
                    f"file target class {gap_class} on "
                    f"{gap_item.get('param')} was tested only with {tried} "
                    f"encodings and has no distinguishing response ({reason})",
                    [
                        f"try nested_dot or encoded traversal encoding classes "
                        f"for the same target class {gap_class} on "
                        f"{gap_item.get('param')} before closing; do not repeat "
                        "the same encoding"
                    ],
                )
        raw_remaining = payload.get("remaining_work")
        remaining_work = (
            [str(item).strip()[:200] for item in raw_remaining if str(item).strip()][:6]
            if isinstance(raw_remaining, list)
            else []
        )
        return verdict, reason, remaining_work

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
            "input_class": (
                payload_tier_name(call.arguments)
                if result.tool_id in {"http.request", "http.download", "http.probe_paths"}
                else None
            ),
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
        raw = parse_json_value(text)
        if isinstance(raw, list):
            # Providers sometimes emit a bare array of calls instead of the
            # documented {"kind":"tool_calls","calls":[...]} envelope.  Accept
            # it only when every element is a well-formed call object; never
            # reinterpret arbitrary arrays.
            calls = [
                item for item in raw
                if isinstance(item, dict)
                and isinstance(item.get("tool_id"), str)
                and isinstance(item.get("arguments"), dict)
            ]
            if not calls or len(calls) != len(raw) or not 1 <= len(calls) <= 4:
                raise ValueError(
                    "bare JSON array must contain 1-4 tool call objects"
                )
            value = {"kind": "tool_calls", "calls": calls}
        else:
            value = parse_json_object(text)
            if (
                "kind" not in value
                and isinstance(value.get("tool_id"), str)
                and isinstance(value.get("arguments"), dict)
            ):
                # A bare call object is the same repair as the bare array,
                # with one call.
                value = {
                    "kind": "tool_call",
                    "tool_id": value["tool_id"],
                    "arguments": value["arguments"],
                    "justification": value.get("justification"),
                }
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
