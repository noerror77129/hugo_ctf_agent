"""Minimal OpenAI-compatible and Anthropic Messages clients.

No provider SDK is used.  Requests are deliberately small and explicit so the
capability registry, retries and usage accounting stay visible.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import ModelSpecConfig
from ..redaction import redact_text


@dataclass
class ClientResponse:
    text: str = ""
    reasoning_content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str | None = None
    request_id: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cached_tokens: int | None = None
    status_code: int = 0
    error_code: str | None = None
    error_message: str | None = None
    retryable: bool = False
    key_invalid: bool = False
    rate_limited: bool = False
    retry_after: float | None = None
    latency_ms: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error_code is None


def _error_from_response(response: httpx.Response) -> tuple[str | None, str | None]:
    try:
        body = response.json()
    except ValueError:
        return None, redact_text(response.text[:500])
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            message = error.get("message") or error.get("type")
            code = error.get("code") or error.get("type")
            return (str(code) if code else None), (redact_text(str(message)) if message else None)
        message = body.get("message") or body.get("detail")
        if message is not None:
            return None, redact_text(str(message))
    return None, redact_text(str(body)[:500])


class OpenAICompatibleClient:
    def __init__(self, spec: ModelSpecConfig, *, transport: httpx.BaseTransport | None = None):
        self.spec = spec
        self.transport = transport

    def complete(
        self,
        *,
        api_key: str,
        messages: list[dict[str, Any]],
        json_mode: bool,
        max_output_tokens: int | None,
        timeout_seconds: float | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
    ) -> ClientResponse:
        started = time.monotonic()
        url = f"{self.spec.base_url}/chat/completions"
        body: dict[str, Any] = {
            "model": self.spec.model_name,
            "messages": messages,
            "max_tokens": int(max_output_tokens or self.spec.max_output_tokens),
            "stream": False,
        }
        if getattr(self.spec, "enable_thinking", False):
            body["thinking"] = {"type": "enabled"}
        else:
            body["temperature"] = self.spec.temperature
        reasoning_effort = getattr(self.spec, "reasoning_effort", None)
        if reasoning_effort:
            body["reasoning_effort"] = reasoning_effort
        if tools:
            body["tools"] = tools
            if tool_choice is not None:
                body["tool_choice"] = tool_choice
        elif json_mode and self.spec.supports_structured_output:
            body["response_format"] = {"type": "json_object"}
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            timeout = float(self.spec.timeout_seconds)
            if timeout_seconds is not None:
                timeout = max(0.1, min(timeout, float(timeout_seconds)))
            with httpx.Client(
                timeout=httpx.Timeout(timeout),
                transport=self.transport,
                trust_env=False,
            ) as client:
                response = client.post(url, json=body, headers=headers)
        except httpx.TimeoutException:
            return ClientResponse(
                error_code="timeout",
                error_message="model request timed out",
                retryable=True,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        except httpx.HTTPError as exc:
            return ClientResponse(
                error_code="transport_error",
                error_message=redact_text(str(exc)),
                retryable=True,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        latency = int((time.monotonic() - started) * 1000)
        if response.status_code >= 400:
            code, message = _error_from_response(response)
            retryable = response.status_code in {408, 409, 425, 429} or response.status_code >= 500
            return ClientResponse(
                status_code=response.status_code,
                error_code=code or f"http_{response.status_code}",
                error_message=message or f"model HTTP {response.status_code}",
                retryable=retryable,
                key_invalid=response.status_code in {401, 403},
                rate_limited=response.status_code == 429,
                retry_after=_retry_after(response),
                latency_ms=latency,
            )
        try:
            payload = response.json()
        except ValueError:
            return ClientResponse(
                status_code=response.status_code,
                error_code="invalid_response",
                error_message="model returned non-JSON",
                retryable=False,
                latency_ms=latency,
            )
        choices = payload.get("choices") if isinstance(payload, dict) else None
        text = ""
        reasoning_content = ""
        parsed_tool_calls: list[dict[str, Any]] = []
        finish_reason: str | None = None
        if isinstance(choices, list) and choices:
            first_choice = choices[0] if isinstance(choices[0], dict) else {}
            if first_choice.get("finish_reason") is not None:
                finish_reason = str(first_choice.get("finish_reason"))
            message = first_choice.get("message") or {}
            rc_raw = message.get("reasoning_content")
            if isinstance(rc_raw, str):
                reasoning_content = rc_raw
            content = message.get("content")
            if isinstance(content, str):
                text = content
            elif isinstance(content, list):
                text = "".join(
                    block.get("text", "")
                    for block in content
                    if isinstance(block, dict) and block.get("type") in {"text", "output_text"}
                )
            raw_calls = message.get("tool_calls")
            if isinstance(raw_calls, list):
                for idx, item in enumerate(raw_calls):
                    if not isinstance(item, dict):
                        continue
                    fn = item.get("function") if isinstance(item.get("function"), dict) else {}
                    name = str(fn.get("name") or item.get("name") or "").strip()
                    if not name:
                        continue
                    raw_args = fn.get("arguments")
                    if raw_args is None:
                        raw_args = "{}"
                    elif not isinstance(raw_args, str):
                        import json as _json
                        raw_args = _json.dumps(raw_args, ensure_ascii=False)
                    call_id = str(item.get("id") or f"call_{idx + 1}")
                    parsed_tool_calls.append(
                        {
                            "id": call_id,
                            "name": name,
                            "arguments_raw": raw_args,
                        }
                    )
        usage = payload.get("usage") if isinstance(payload, dict) else None
        prompt_tokens = _int_or_none(usage.get("prompt_tokens")) if isinstance(usage, dict) else None
        completion_tokens = (
            _int_or_none(usage.get("completion_tokens")) if isinstance(usage, dict) else None
        )
        cached_tokens = None
        if isinstance(usage, dict):
            cached_tokens = _int_or_none(usage.get("prompt_cache_hit_tokens"))
            if cached_tokens is None:
                details = usage.get("prompt_tokens_details")
                if isinstance(details, dict):
                    cached_tokens = _int_or_none(details.get("cached_tokens"))
        request_id = None
        if isinstance(payload, dict):
            request_id = payload.get("id")
        if request_id is None:
            request_id = response.headers.get("x-request-id")
        if not text and not parsed_tool_calls and not reasoning_content:
            return ClientResponse(
                status_code=response.status_code,
                error_code="empty_response",
                error_message="model returned an empty response",
                retryable=True,
                latency_ms=latency,
                raw=payload if isinstance(payload, dict) else {},
            )
        return ClientResponse(
            text=text,
            reasoning_content=reasoning_content,
            tool_calls=parsed_tool_calls,
            finish_reason=finish_reason,
            request_id=str(request_id) if request_id else None,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
            status_code=response.status_code,
            latency_ms=latency,
            raw=payload if isinstance(payload, dict) else {},
        )


class AnthropicMessagesClient:
    def __init__(self, spec: ModelSpecConfig, *, transport: httpx.BaseTransport | None = None):
        self.spec = spec
        self.transport = transport

    def complete(
        self,
        *,
        api_key: str,
        messages: list[dict[str, Any]],
        json_mode: bool,
        max_output_tokens: int | None,
        timeout_seconds: float | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
    ) -> ClientResponse:
        started = time.monotonic()
        base = self.spec.base_url.rstrip("/")
        url = f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages"
        system_parts = [str(item.get("content", "")) for item in messages if item.get("role") == "system"]
        conversation = [item for item in messages if item.get("role") != "system"]
        body: dict[str, Any] = {
            "model": self.spec.model_name,
            "max_tokens": int(max_output_tokens or self.spec.max_output_tokens),
            "messages": conversation,
        }
        if getattr(self.spec, "enable_thinking", False):
            budget_tok = int(getattr(self.spec, "thinking_budget_tokens", None) or 8192)
            body["thinking"] = {"type": "enabled", "budget_tokens": budget_tok}
        else:
            body["temperature"] = self.spec.temperature
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        if tools:
            anthropic_tools = []
            for item in tools:
                if not isinstance(item, dict):
                    continue
                fn = item.get("function") if item.get("type") == "function" else item
                if isinstance(fn, dict) and fn.get("name"):
                    anthropic_tools.append(
                        {
                            "name": fn["name"],
                            "description": str(fn.get("description") or ""),
                            "input_schema": fn.get("parameters") or fn.get("input_schema") or {"type": "object", "properties": {}},
                        }
                    )
            if anthropic_tools:
                body["tools"] = anthropic_tools
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            timeout = float(self.spec.timeout_seconds)
            if timeout_seconds is not None:
                timeout = max(0.1, min(timeout, float(timeout_seconds)))
            with httpx.Client(
                timeout=httpx.Timeout(timeout),
                transport=self.transport,
                trust_env=False,
            ) as client:
                response = client.post(url, json=body, headers=headers)
        except httpx.TimeoutException:
            return ClientResponse(
                error_code="timeout",
                error_message="model request timed out",
                retryable=True,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        except httpx.HTTPError as exc:
            return ClientResponse(
                error_code="transport_error",
                error_message=redact_text(str(exc)),
                retryable=True,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        latency = int((time.monotonic() - started) * 1000)
        if response.status_code >= 400:
            code, message = _error_from_response(response)
            retryable = response.status_code in {408, 409, 425, 429} or response.status_code >= 500
            return ClientResponse(
                status_code=response.status_code,
                error_code=code or f"http_{response.status_code}",
                error_message=message or f"model HTTP {response.status_code}",
                retryable=retryable,
                key_invalid=response.status_code in {401, 403},
                rate_limited=response.status_code == 429,
                retry_after=_retry_after(response),
                latency_ms=latency,
            )
        try:
            payload = response.json()
        except ValueError:
            return ClientResponse(
                status_code=response.status_code,
                error_code="invalid_response",
                error_message="model returned non-JSON",
                retryable=False,
                latency_ms=latency,
            )
        blocks = payload.get("content") if isinstance(payload, dict) else None
        text = ""
        reasoning_content = ""
        parsed_tool_calls: list[dict[str, Any]] = []
        if isinstance(blocks, list):
            import json as _json
            text = "".join(
                block.get("text", "")
                for block in blocks
                if isinstance(block, dict) and block.get("type") == "text"
            )
            reasoning_content = "".join(
                block.get("thinking", "")
                for block in blocks
                if isinstance(block, dict) and block.get("type") == "thinking"
            )
            for idx, block in enumerate(blocks):
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    name = str(block.get("name") or "").strip()
                    if not name:
                        continue
                    parsed_tool_calls.append(
                        {
                            "id": str(block.get("id") or f"toolu_{idx + 1}"),
                            "name": name,
                            "arguments_raw": _json.dumps(block.get("input") or {}, ensure_ascii=False),
                        }
                    )
        usage = payload.get("usage") if isinstance(payload, dict) else None
        prompt_tokens = _int_or_none(usage.get("input_tokens")) if isinstance(usage, dict) else None
        completion_tokens = _int_or_none(usage.get("output_tokens")) if isinstance(usage, dict) else None
        cached_tokens = _int_or_none(usage.get("cache_read_input_tokens")) if isinstance(usage, dict) else None
        request_id = payload.get("id") if isinstance(payload, dict) else None
        finish_reason = str(payload.get("stop_reason")) if isinstance(payload, dict) and payload.get("stop_reason") else None
        if not text and not parsed_tool_calls and not reasoning_content:
            return ClientResponse(
                status_code=response.status_code,
                error_code="empty_response",
                error_message="model returned an empty response",
                retryable=True,
                latency_ms=latency,
                raw=payload if isinstance(payload, dict) else {},
            )
        return ClientResponse(
            text=text,
            reasoning_content=reasoning_content,
            tool_calls=parsed_tool_calls,
            finish_reason=finish_reason,
            request_id=str(request_id) if request_id else response.headers.get("request-id"),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
            status_code=response.status_code,
            latency_ms=latency,
            raw=payload if isinstance(payload, dict) else {},
        )


def build_client(spec: ModelSpecConfig, *, transport: httpx.BaseTransport | None = None):
    if spec.provider == "anthropic":
        return AnthropicMessagesClient(spec, transport=transport)
    return OpenAICompatibleClient(spec, transport=transport)


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None
