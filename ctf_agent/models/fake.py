"""Scripted model gateway for offline evaluation fixtures and tests."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..contracts import ModelResponse, UsageReservation
from ..errors import ModelError
from ..ids import new_id
from ..redaction import estimate_tokens


@dataclass
class ScriptedItem:
    role: str
    payload: str
    expect_contains: str | None = None
    fail: str | None = None


class ScriptedModelGateway:
    def __init__(self, usage_store: Any | None = None):
        self.queue: list[ScriptedItem] = []
        self.prompts: list[dict[str, Any]] = []
        self.usage_store = usage_store
        self.roles: set[str] = {"prime_minister", "executor"}

    def add(
        self,
        role: str,
        payload: str | dict[str, Any],
        *,
        expect_contains: str | None = None,
        fail: str | None = None,
    ) -> "ScriptedModelGateway":
        text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        self.queue.append(
            ScriptedItem(role=role, payload=text, expect_contains=expect_contains, fail=fail)
        )
        return self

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
        tool_choice: str | dict[str, Any] | None = None,
    ) -> ModelResponse:
        self.prompts.append(
            {
                "role": role,
                "purpose": purpose,
                "task_id": task_id,
                "messages": messages,
                "tools": tools,
            }
        )
        index = next((i for i, item in enumerate(self.queue) if item.role == role), None)
        if index is None:
            if tools is not None:
                return ModelResponse(
                    text="done",
                    tool_calls=[],
                    model_alias="fake",
                    provider="fake",
                    request_id="fake-" + new_id("usage"),
                )
            raise ModelError(f"scripted model has no response for role {role}")
        item = self.queue.pop(index)
        joined = "\n".join(str(message.get("content", "")) for message in messages)
        if item.expect_contains and item.expect_contains not in joined:
            raise AssertionError(
                f"scripted {role} call did not contain expected text: {item.expect_contains}"
            )
        if item.fail:
            raise ModelError(item.fail, code="scripted_failure")
        prompt_tokens = max(1, estimate_tokens(joined))
        completion_tokens = max(1, estimate_tokens(item.payload))
        if self.usage_store is not None:
            usage_id = new_id("usage")
            self.usage_store.reserve_usage(
                UsageReservation(
                    usage_id=usage_id,
                    run_id=run_id,
                    task_id=task_id,
                    role=role,
                    alias="fake",
                    provider="fake",
                    key_id="fake",
                    estimated_prompt_tokens=prompt_tokens,
                )
            )
            self.usage_store.finish_usage(
                usage_id,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_estimate=0.0,
                cost_known=True,
                state="reported",
                request_id="fake-" + new_id("usage"),
                latency_ms=0,
            )

        tool_calls: list[dict[str, Any]] = []
        text = item.payload
        if tools is not None:
            try:
                parsed = json.loads(item.payload)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, dict):
                if isinstance(parsed.get("tool_calls"), list):
                    tool_calls = parsed["tool_calls"]
                    text = str(parsed.get("text") or "")
                elif parsed.get("kind") == "tool_call" and parsed.get("tool_id"):
                    tool_calls = [
                        {
                            "id": "call_" + new_id("act")[-8:],
                            "name": str(parsed["tool_id"]).replace(".", "_"),
                            "arguments_raw": json.dumps(
                                parsed.get("arguments") or {}, ensure_ascii=False
                            ),
                        }
                    ]
                    text = ""
                elif parsed.get("kind") in {"done", "finish"}:
                    text = str(parsed.get("summary") or parsed.get("reason") or "done")
                    tool_calls = []

        return ModelResponse(
            text=text,
            tool_calls=tool_calls,
            model_alias="fake",
            provider="fake",
            request_id="fake-" + new_id("usage"),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=0,
            cost_estimate=0.0,
            cost_known=True,
        )
