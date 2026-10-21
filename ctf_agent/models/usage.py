"""Usage-accounting helpers."""
from __future__ import annotations

from typing import Any

from ..contracts import UsageTotals


class NullUsageStore:
    def reserve_usage(self, reservation: Any) -> str:
        return reservation.usage_id

    def finish_usage(self, usage_id: str, **kwargs: Any) -> None:
        return None

    def usage_totals(self, run_id: str) -> UsageTotals:
        return UsageTotals()


def estimate_cost(prompt_tokens: int | None, completion_tokens: int | None,
                  input_cost_per_1m: float | None,
                  output_cost_per_1m: float | None) -> tuple[float | None, bool]:
    if prompt_tokens is None or completion_tokens is None:
        return None, False
    if input_cost_per_1m is None or output_cost_per_1m is None:
        return None, False
    cost = (
        float(prompt_tokens) * float(input_cost_per_1m) / 1_000_000.0
        + float(completion_tokens) * float(output_cost_per_1m) / 1_000_000.0
    )
    return cost, True
