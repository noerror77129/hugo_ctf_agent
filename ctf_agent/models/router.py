"""Explicit, audited model routing.

A role has an ordered chain.  The router may fail over only within that chain,
only after compatibility checks, and every failover is visible in the returned
attempt list and (optionally) the blackboard event sink.  There is no implicit
fallback to another provider or model.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable

import httpx

from ..config import ModelSpecConfig, ModelsConfig
from ..contracts import ModelResponse, UsageReservation
from ..errors import ModelDeadlineExhausted, ModelError, ModelIncompatible
from ..ids import new_id
from ..jsonutil import sha256_hex
from ..redaction import estimate_tokens, register_operator_secret
from .client import ClientResponse, build_client
from .usage import NullUsageStore, estimate_cost


class ModelRouter:
    def __init__(
        self,
        models: ModelsConfig,
        usage_store: Any | None = None,
        *,
        sleeper: Callable[[float], None] = time.sleep,
        transport_factory: Callable[[str], httpx.BaseTransport | None] | None = None,
        event_sink: Callable[[str, str, dict[str, Any]], None] | None = None,
        key_cooldown_seconds: float = 30.0,
    ):
        self.models = models
        self.usage_store = usage_store or NullUsageStore()
        self.sleeper = sleeper
        self.transport_factory = transport_factory
        self.event_sink = event_sink
        self.key_cooldown_seconds = key_cooldown_seconds
        self._clients: dict[str, Any] = {}
        self._dead_keys: set[str] = set()
        self._cooldown: dict[str, float] = {}

    def _client(self, alias: str) -> Any:
        if alias not in self._clients:
            transport = self.transport_factory(alias) if self.transport_factory else None
            self._clients[alias] = build_client(self.models.models[alias], transport=transport)
        return self._clients[alias]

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
        tool_choice: Any | None = None,
    ) -> ModelResponse:
        role_config = self.models.roles.get(role)
        if role_config is None:
            raise ModelIncompatible(f"no model chain configured for role: {role}")
        import json as _json
        prompt_parts = [str(item.get("content") or "") for item in messages]
        for item in messages:
            if item.get("tool_calls"):
                prompt_parts.append(_json.dumps(item["tool_calls"], ensure_ascii=False))
        if tools:
            prompt_parts.append(_json.dumps(tools, ensure_ascii=False))
        prompt_text = "\n".join(prompt_parts)
        prompt_estimate = max(1, estimate_tokens(prompt_text))
        attempts: list[dict[str, Any]] = []
        first_attempted: str | None = None
        compatible_seen = False
        deadline = (time.monotonic() + max(0.0, timeout_seconds)
                    if timeout_seconds is not None else None)

        for alias in role_config.chain:
            spec = self.models.models[alias]
            output_cap = min(
                int(max_output_tokens or spec.max_output_tokens), spec.max_output_tokens
            )
            incompat = self._incompatible(
                spec, role_config.required_capabilities, prompt_estimate,
                output_cap, cost_budget_active,
                tools_requested=bool(tools),
            )
            if incompat:
                attempts.append({"alias": alias, "status": "incompatible", "reason": incompat})
                if self.event_sink:
                    self.event_sink(
                        run_id,
                        "model_incompatible",
                        {"alias": alias, "reason": incompat},
                    )
                continue
            compatible_seen = True
            first_attempted = first_attempted or alias
            keys = self._keys(alias)
            if not keys:
                attempts.append({"alias": alias, "status": "missing_key"})
                continue
            for key in keys:
                key_id = sha256_hex(key)[:12]
                if key_id in self._dead_keys:
                    attempts.append({"alias": alias, "key_id": key_id, "status": "key_dead"})
                    continue
                cooldown_until = self._cooldown.get(key_id, 0.0)
                if cooldown_until > time.monotonic():
                    attempts.append({"alias": alias, "key_id": key_id, "status": "key_cooldown"})
                    continue
                success = self._try_key(
                    alias=alias,
                    spec=spec,
                    key=key,
                    key_id=key_id,
                    messages=messages,
                    json_mode=json_mode,
                    output_cap=output_cap,
                    prompt_estimate=prompt_estimate,
                    attempts=attempts,
                    deadline=deadline,
                    run_id=run_id,
                    task_id=task_id,
                    role=role,
                    tools=tools,
                    tool_choice=tool_choice,
                )
                if success is not None:
                    response = success
                    response.failover_from = (
                        first_attempted if alias != first_attempted else None
                    )
                    response.attempts = attempts
                    if response.failover_from and self.event_sink:
                        self.event_sink(
                            run_id,
                            "model_failover",
                            {
                                "from": response.failover_from,
                                "to": alias,
                                "reason": "previous model failed or was incompatible",
                            },
                        )
                    return response
        if not compatible_seen:
            raise ModelIncompatible(
                f"no compatible model in role chain {role_config.chain}: "
                f"{[attempt.get('reason') for attempt in attempts]}",
                details={"attempts": attempts},
            )
        budget_skipped = any(a.get("status") == "deadline_exhausted" for a in attempts)
        real_failures = [
            a for a in attempts
            if a.get("status") not in {"incompatible", "deadline_exhausted"}
        ]
        if budget_skipped and all(
            a.get("error") == "timeout" and a.get("deadline_limited")
            for a in real_failures
        ):
            raise ModelDeadlineExhausted(
                "model chain cannot continue within the remaining time",
                details={"attempts": attempts},
            )
        err = ModelError(
            f"all models in role chain {role_config.chain} failed",
            code="model_unavailable",
            details={"attempts": attempts},
        )
        transient_codes = {
            "transport_error",
            "timeout",
            "model_timeout",
            "rate_limited",
            "server_error",
            "service_unavailable",
            "transient_error",
            "http_429",
            "http_500",
            "http_502",
            "http_503",
            "http_504",
        }
        transient_statuses = {429, 500, 502, 503, 504}
        if real_failures and all(
            (str(a.get("error") or "").strip().lower() in transient_codes)
            or (a.get("http_status") in transient_statuses)
            for a in real_failures
        ):
            err.transient = True
        raise err

    def _incompatible(
        self,
        spec: ModelSpecConfig,
        required: list[str],
        prompt_estimate: int,
        output_cap: int,
        cost_budget_active: bool,
        *,
        tools_requested: bool = False,
    ) -> str | None:
        if prompt_estimate + output_cap > spec.context_window:
            return "context_window"
        if "structured_output" in required and not spec.supports_structured_output:
            return "structured_output_unsupported"
        text_tools = tools_requested and getattr(spec, "tool_protocol", "native") == "text"
        if (
            "native_tools" in required or (tools_requested and not text_tools)
        ) and not spec.supports_native_tools:
            return "native_tools_unsupported"
        if cost_budget_active and not spec.cost_known:
            return "cost_unknown"
        return None

    def context_chars_for(self, role: str) -> int | None:
        """Context window (in characters) of the role chain's primary model.

        Used for dynamic history sizing: the executor keeps more carried
        context when the primary model has room for it and falls back to a
        small default when the gateway cannot answer (e.g. offline scripts).
        """
        role_config = self.models.roles.get(role)
        if role_config is None or not role_config.chain:
            return None
        spec = self.models.models.get(role_config.chain[0])
        if spec is None or spec.context_window <= 0:
            return None
        return spec.context_window

    def _keys(self, alias: str) -> list[str]:
        spec = self.models.models[alias]
        values = []
        for name in spec.api_key_envs:
            value = os.environ.get(name)
            if value:
                register_operator_secret(value)
                values.append(value)
        return list(dict.fromkeys(values))

    def _try_key(
        self,
        *,
        alias: str,
        spec: ModelSpecConfig,
        key: str,
        key_id: str,
        messages: list[dict[str, Any]],
        json_mode: bool,
        output_cap: int,
        prompt_estimate: int,
        attempts: list[dict[str, Any]],
        deadline: float | None = None,
        run_id: str = "",
        task_id: str | None = None,
        role: str = "",
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
    ) -> ModelResponse | None:
        client = self._client(alias)
        for attempt in range(spec.max_retries + 1):
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            minimum = min(float(spec.min_call_seconds), float(spec.timeout_seconds))
            if remaining is not None and remaining < minimum:
                item = {"alias": alias, "attempt": attempt + 1,
                        "status": "deadline_exhausted", "remaining_seconds": remaining,
                        "min_call_seconds": minimum}
                attempts.append(item)
                if self.event_sink:
                    self.event_sink(run_id, "model_call_deadline", {
                        "role": role, "task_id": task_id, **item,
                    })
                return None
            attempt_timeout = (float(spec.timeout_seconds) if remaining is None
                               else min(float(spec.timeout_seconds), remaining))
            deadline_limited = remaining is not None and remaining < float(spec.timeout_seconds)
            reservation = UsageReservation(
                usage_id=new_id("usage"),
                run_id=run_id,
                task_id=task_id,
                role=role,
                alias=alias,
                provider=spec.provider,
                key_id=key_id,
                estimated_prompt_tokens=prompt_estimate,
            )
            self.usage_store.reserve_usage(reservation)
            if self.event_sink and deadline is not None:
                self.event_sink(run_id, "model_call_started", {
                    "role": role, "task_id": task_id, "alias": alias,
                    "attempt": attempt + 1, "timeout_seconds": attempt_timeout,
                    "remaining_seconds": remaining, "min_call_seconds": minimum,
                })
            response = client.complete(
                api_key=key,
                messages=messages,
                json_mode=json_mode,
                max_output_tokens=output_cap,
                timeout_seconds=attempt_timeout,
                tools=tools,
                tool_choice=tool_choice,
            )
            attempts.append(
                {
                    "alias": alias,
                    "key_id": key_id,
                    "attempt": attempt + 1,
                    "status": "ok" if response.ok else "error",
                    "error": response.error_code,
                    "http_status": response.status_code,
                    "timeout_seconds": attempt_timeout,
                    "remaining_seconds": remaining,
                    "deadline_limited": deadline_limited,
                }
            )
            if self.event_sink and deadline is not None:
                hit_ratio = (
                    round(response.cached_tokens / response.prompt_tokens, 4)
                    if (
                        response.cached_tokens is not None
                        and response.prompt_tokens
                        and response.prompt_tokens > 0
                    )
                    else None
                )
                self.event_sink(run_id, "model_call_attempt", {
                    "role": role, "task_id": task_id, "alias": alias,
                    "attempt": attempt + 1, "timeout_seconds": attempt_timeout,
                    "remaining_seconds": remaining, "latency_ms": response.latency_ms,
                    "prompt_tokens": response.prompt_tokens,
                    "cached_tokens": response.cached_tokens,
                    "cache_hit_ratio": hit_ratio,
                    "reasoning_chars": len(response.reasoning_content or ""),
                    "error": response.error_code,
                })
            if response.ok:
                usage_complete = (
                    response.prompt_tokens is not None
                    and response.completion_tokens is not None
                )
                prompt_tokens = (
                    response.prompt_tokens
                    if response.prompt_tokens is not None
                    else prompt_estimate
                )
                completion_tokens = (
                    response.completion_tokens
                    if response.completion_tokens is not None
                    else max(1, estimate_tokens(response.text))
                )
                cost, prices_known = estimate_cost(
                    prompt_tokens,
                    completion_tokens,
                    spec.input_cost_per_1m,
                    spec.output_cost_per_1m,
                )
                cost_known = prices_known and usage_complete
                self.usage_store.finish_usage(
                    reservation.usage_id,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_estimate=cost,
                    cost_known=cost_known,
                    state="reported",
                    request_id=response.request_id,
                    latency_ms=response.latency_ms,
                )
                return ModelResponse(
                    text=response.text,
                    reasoning_content=response.reasoning_content,
                    tool_calls=response.tool_calls,
                    finish_reason=response.finish_reason,
                    model_alias=alias,
                    provider=spec.provider,
                    request_id=response.request_id,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cached_tokens=response.cached_tokens,
                    latency_ms=response.latency_ms,
                    cost_estimate=cost,
                    cost_known=cost_known,
                )
            if response.key_invalid:
                self._dead_keys.add(key_id)
                # Auth rejection happens before inference; record it as a
                # known-zero-usage failure rather than an unknown charge.
                self._finish_failure(
                    reservation.usage_id, prompt_estimate, response, no_usage=True
                )
                return None
            if response.rate_limited:
                self._cooldown[key_id] = time.monotonic() + (
                    response.retry_after or self.key_cooldown_seconds
                )
                self._finish_failure(
                    reservation.usage_id, prompt_estimate, response, no_usage=True
                )
                return None
            self._finish_failure(reservation.usage_id, prompt_estimate, response)
            if response.retryable and attempt < spec.max_retries:
                delay = min(2 ** attempt, 8.0)
                if deadline is not None and time.monotonic() + delay >= deadline:
                    continue
                self.sleeper(delay)
                continue
            if (response.error_code == "timeout" and deadline_limited
                    and deadline is not None
                    and deadline - time.monotonic() < minimum):
                attempts.append({"alias": alias, "status": "deadline_exhausted",
                                 "remaining_seconds": max(0.0, deadline - time.monotonic()),
                                 "min_call_seconds": minimum})
            return None
        return None

    def _finish_failure(self, usage_id: str, prompt_estimate: int,
                        response: ClientResponse, *, no_usage: bool = False) -> None:
        self.usage_store.finish_usage(
            usage_id,
            prompt_tokens=0 if no_usage else prompt_estimate,
            completion_tokens=0 if no_usage else None,
            cost_estimate=0.0 if no_usage else None,
            cost_known=no_usage,
            state="failed",
            request_id=response.request_id,
            latency_ms=response.latency_ms,
            error_code=response.error_code,
        )
