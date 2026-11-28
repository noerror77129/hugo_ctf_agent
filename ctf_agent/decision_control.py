"""Small deterministic policies for one single-threaded run.

No tool execution, model calls, target recipes or authoritative facts live here.
"""
from __future__ import annotations

from typing import Any

from .contracts import (
    BudgetState,
    ExperimentCheckpoint,
    Fact,
    FactKind,
    FactStatus,
    TaskDecision,
)


def has_verified_primitive(facts: list[Fact]) -> bool:
    """True when the run already has a tool-verified execution/read primitive.

    A primitive is durable evidence.  A task that exhausts its time slice while
    a primitive is alive must be continuation-eligible even when the last batch
    of variants produced no new information.
    """
    return any(
        fact.kind == FactKind.PRIMITIVE and fact.status == FactStatus.VERIFIED
        for fact in facts
    )


def task_continuation_eligible(
    *,
    matched: bool,
    execution_status: str,
    stop_reason: str,
    new_information: int,
    prerequisite_step: bool,
    verified_primitive: bool,
) -> bool:
    return bool(
        not matched
        and (
            execution_status == "time_slice_exhausted"
            or stop_reason == "pause_requested"
        )
        and (new_information > 0 or prerequisite_step or verified_primitive)
    )


def execution_status(stop_reason: str, action_statuses: list[str]) -> str:
    if any(status == "outcome_unknown" for status in action_statuses):
        return "outcome_unknown"
    if stop_reason == "model_format_error":
        return "model_format_error"
    if stop_reason in {"model_error", "model_incompatible"}:
        return "model_error"
    if stop_reason == "platform_error":
        return "platform_error"
    if stop_reason == "budget_exhausted":
        return "time_slice_exhausted"
    if any(status in {"tool_error", "timeout"} for status in action_statuses):
        return "tool_error"
    if stop_reason in {"control_requested", "pause_requested", "stop_requested", "interrupted"}:
        return "interrupted"
    return "completed"


def reset_stale_task_progress(
    *,
    baseline_correct_flag_count: int,
    has_submissions: bool,
    stored_correct: int | None,
    platform_correct: int,
) -> bool:
    """Whether a stored challenge progress row belongs to a previous task.

    The blackboard keys platform progress by ``(platform, challenge_id)``.
    Benchmark platforms reuse challenge codes across independent tasks, and a
    new task starts that code at zero.  Max-merging the new sample with an old
    task's completed row makes a fresh run look completed at start (zero
    actions, no submission).  Only a fresh run -- no submissions and a zero
    baseline -- may discard the stored row, and only when the platform's
    current count is strictly lower than the stored one.
    """
    return (
        not has_submissions
        and baseline_correct_flag_count == 0
        and stored_correct is not None
        and platform_correct < stored_correct
    )


def continuation_limits(
    checkpoint: ExperimentCheckpoint, config: Any, budget: BudgetState,
    *, original_wall_seconds: int, original_tool_calls: int,
    unexplored_opportunities: bool = False,
    model_seconds: float | None = None,
) -> tuple[int, int, str]:
    """Return admissible slice limits without ever extending global budgets."""
    if not checkpoint.slices:
        return 0, 0, "no completed slice"
    last = checkpoint.slices[-1]
    if last.acceptance_met:
        return 0, 0, "acceptance already met"
    if not checkpoint.continuation_eligible:
        return 0, 0, checkpoint.continuation_reason or "not eligible"
    if len(checkpoint.slices) >= config.max_experiment_slices:
        return 0, 0, "experiment slice limit"
    spent_calls = sum(item.tool_calls for item in checkpoint.slices)
    spent_seconds = sum(item.elapsed_seconds for item in checkpoint.slices)
    reserve = config.exploration_reserve_fraction if unexplored_opportunities else 0
    calls = min(
        config.max_experiment_tool_calls - spent_calls,
        budget.tool_calls_remaining - int(original_tool_calls * reserve),
    )
    seconds = min(
        config.max_experiment_seconds - spent_seconds,
        budget.wall_seconds_remaining - original_wall_seconds * reserve,
    )
    if budget.exhausted or budget.model_calls_remaining < 2:
        return 0, 0, "global model budget"
    if calls <= 0 or seconds < 2 * (model_seconds or config.model_latency_fallback_seconds):
        return 0, 0, "experiment cap or exploration reserve"
    return int(calls), int(seconds), "eligible"


def continuation_error(
    decision: TaskDecision, original: Any, checkpoint: ExperimentCheckpoint,
) -> str | None:
    """A continuation cannot rename the experiment or expand its tools."""
    if set(decision.from_fact_ids) != set(original.from_fact_ids):
        return "continuation must retain source facts"
    if (
        decision.direction != original.direction
        or decision.expected_fact_kind != original.expected_fact_kind
        or decision.experiment_dimension != checkpoint.dimension
        or decision.opportunity_id != checkpoint.opportunity_id
        or decision.hypothesis != original.hypothesis
        or decision.objective != original.objective
        or decision.expected_observation != original.expected_observation
    ):
        return "continuation must retain experiment identity"
    if not set(decision.allowed_capabilities) <= set(checkpoint.allowed_capabilities):
        return "continuation cannot expand allowed capabilities"
    return None


def can_recover(config: Any, recoveries: int, budget: BudgetState) -> bool:
    return bool(
        config.decision_control_enabled
        and recoveries < config.max_control_recoveries
        and not budget.exhausted
        and budget.decisions_remaining > 0
        and budget.tool_calls_remaining > 0
        and budget.model_calls_remaining >= 2
        and budget.wall_seconds_remaining >= config.model_latency_fallback_seconds * 2
    )
