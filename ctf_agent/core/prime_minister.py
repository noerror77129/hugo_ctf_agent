"""Prime-minister decision call, JSON parsing and one repair attempt."""
from __future__ import annotations

import time
from typing import Any

from pydantic import ValidationError

from ..contracts import Run, Snapshot, TaskDecision
from ..errors import ModelFormatError
from ..jsonutil import parse_json_object
from ..redaction import redact_text, truncate_for_prompt
from ..prompts import DECISION_CONTROL_SYSTEM, PM_SYSTEM, pm_user_prompt


class PrimeMinister:
    def __init__(self, models: Any):
        self.models = models

    def decide(self, snapshot: Snapshot, run: Run,
               capabilities: list[dict[str, Any]]) -> TaskDecision:
        messages = [
            {"role": "system", "content": PM_SYSTEM + (
                DECISION_CONTROL_SYSTEM if "opportunities" in snapshot.working_state else ""
            )},
            {"role": "user", "content": pm_user_prompt(snapshot, run)},
        ]
        cost_budget_active = run.budget.max_model_cost is not None
        timeout_seconds = snapshot.budget.get("wall_seconds_remaining")
        deadline = (time.monotonic() + float(timeout_seconds)
                    if timeout_seconds is not None else None)
        response = self.models.complete(
            role="prime_minister",
            messages=messages,
            purpose="decision",
            run_id=run.run_id,
            json_mode=True,
            cost_budget_active=cost_budget_active,
            timeout_seconds=timeout_seconds,
        )
        try:
            return self._validate(response.text, run)
        except (ValueError, ValidationError) as first_error:
            repair_messages = messages + [
                {"role": "assistant", "content": response.text},
                {
                    "role": "user",
                    "content": (
                        "上一个输出不是合法的单一 JSON 决策，错误如下：\n"
                        f"{truncate_for_prompt(redact_text(str(first_error)), 2000)}\n"
                        "请只输出一个符合 schema 的 JSON 对象；不要 markdown 围栏，不要解释。"
                    ),
                },
            ]
            repaired = self.models.complete(
                role="prime_minister",
                messages=repair_messages,
                purpose="decision_repair",
                run_id=run.run_id,
                json_mode=True,
                cost_budget_active=cost_budget_active,
                timeout_seconds=(
                    max(0.0, deadline - time.monotonic()) if deadline is not None else None
                ),
            )
            try:
                return self._validate(repaired.text, run)
            except (ValueError, ValidationError) as second_error:
                raise ModelFormatError(
                    "prime minister output remained invalid after one repair",
                    details={
                        "error": truncate_for_prompt(redact_text(str(second_error)), 2000),
                        "raw": truncate_for_prompt(redact_text(repaired.text), 2000),
                    },
                ) from second_error

    def _validate(self, text: str, run: Run) -> TaskDecision:
        data = parse_json_object(text)
        data.setdefault("schema_version", 1)
        if data.get("kind") == "act":
            # The model may not choose a scope; the runner owns it.
            data["target_scope_ref"] = run.scope.scope_id
        data.pop("decision_id", None)
        return TaskDecision.model_validate(data)
