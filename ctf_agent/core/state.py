"""State-machine and completion rules."""
from __future__ import annotations

import re

from ..contracts import (
    ACTION_TRANSITIONS,
    RUN_TRANSITIONS,
    ActionStatus,
    Claim,
    ClaimStatus,
    Run,
    RunStatus,
    SuccessCriteria,
)


def validate_run_transition(current: RunStatus, target: RunStatus) -> bool:
    return target in RUN_TRANSITIONS.get(current, set())


def validate_action_transition(current: ActionStatus, target: ActionStatus) -> bool:
    return target in ACTION_TRANSITIONS.get(current, set())


def new_flags_this_run(run: Run) -> int:
    return max(0, int(run.official_correct_flag_count) - int(run.baseline_correct_flag_count))


def is_complete(run: Run, claims: list[Claim],
                criteria: SuccessCriteria | None = None) -> bool:
    if run.official_is_completed:
        return True
    if run.official_flag_count > 0:
        return bool(
            run.official_is_completed
            or run.official_correct_flag_count >= run.official_flag_count
        )
    if criteria is None:
        return False
    if not criteria.required_claim_types and not criteria.required_claim_patterns:
        return False
    acceptable = {ClaimStatus.VERIFIED}
    if not criteria.require_verified:
        acceptable.add(ClaimStatus.OBSERVED)
    pool = [claim for claim in claims if claim.status in acceptable]
    for claim_type in criteria.required_claim_types:
        if not any(claim.claim_type == claim_type for claim in pool):
            return False
    for pattern in criteria.required_claim_patterns:
        compiled = re.compile(pattern)
        if not any(compiled.search(claim.text) for claim in pool):
            return False
    return True
