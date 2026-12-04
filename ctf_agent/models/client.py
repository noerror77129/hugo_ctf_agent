"""Minimal OpenAI-compatible and Anthropic Messages clients.

No provider SDK is used.  Requests are deliberately small and explicit so the
capability registry, retries and usage accounting stay visible.
"""
from __future__ import annotations

import json
import re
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


_TEXT_TOOL_FENCE_RE = re.compile(r"```(?:json)?\s*([\[{].*?[\]}])\s*```", re.S | re.I)


def _flatten_messages_for_text(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rewrite native tool messages into plain chat messages for text mode."""
    flattened: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        if role == "assistant" and message.get("tool_calls"):
            parts: list[str] = []
            if message.get("content"):
                parts.append(str(message.get("content")))
            for call in message.get("tool_calls") or []:
                fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                parts.append(
                    f"[TOOL_CALL id={call.get('id', '')} name={fn.get('name', '')} "
                    f"arguments={fn.get('arguments', '{}')}]"
                )
            flattened.append({"role": "assistant", "content": "\n".join(parts)})
        elif role == "tool":
            flattened.append(
                {
                    "role": "user",
                    "content": (
                        f"[TOOL_RESULT id={message.get('tool_call_id', '')}]\n"
                        f"{message.get('content') or ''}"
                    ),
                }
            )
        else:
            flattened.append(dict(message))
    return flattened


def _text_tool_instruction(tools: list[dict[str, Any]]) -> str:
    catalog = json.dumps(tools, ensure_ascii=False)
    return (
        "== TOOL PROTOCOL (TEXT MODE) ==\n"
        "Native function calling is unavailable in this environment. To call one or more "
        "tools, reply with exactly one fenced json block and no surrounding prose:\n"
        '```json\n{"tool_calls":[{"name":"<tool_name>","arguments":{...}}]}\n```\n'
        "Put multiple calls in the same tool_calls list when needed. When no tool call is "
        "needed, reply with plain text and no tool_calls block.\n"
        "Only use tool names and argument schemas from this catalog:\n"
        f"{catalog}"
    )


def _coerce_text_tool_calls(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict) and isinstance(data.get("tool_calls"), list):
        items = data["tool_calls"]
    elif isinstance(data, list):
        items = data
    elif isinstance(data, dict) and (data.get("name") or data.get("tool")):
        items = [data]
    else:
        return []
    calls: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else item
        name = str(fn.get("name") or item.get("tool") or "").strip()
        if not name:
            continue
        args = fn.get("arguments", item.get("arguments", item.get("args", {})))
        if isinstance(args, str):
            arguments_raw = args
        else:
            arguments_raw = json.dumps(args, ensure_ascii=False)
        call_id = str(item.get("id") or f"textcall_{index + 1}")
        calls.append({"id": call_id, "name": name, "arguments_raw": arguments_raw})
    return calls


def _parse_text_tool_calls(text: str) -> list[dict[str, Any]]:
    candidates: list[str] = []
    for match in _TEXT_TOOL_FENCE_RE.finditer(text):
        candidates.append(match.group(1).strip())
    stripped = text.strip()
    if stripped:
        candidates.append(stripped)
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char not in "[{":
            continue
        try:
            value, _end = decoder.raw_decode(text[index:])
        except ValueError:
            continue
        try:
            candidates.append(json.dumps(value, ensure_ascii=False))
        except (TypeError, ValueError):
            continue
    for blob in candidates:
        try:
            data = json.loads(blob)
        except (TypeError, ValueError):
            continue
        calls = _coerce_text_tool_calls(data)
        if calls:
            return calls
    return []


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
        text_mode = bool(tools) and getattr(self.spec, "tool_protocol", "native") == "text"
        request_messages = messages
        if text_mode:
            request_messages = _flatten_messages_for_text(messages)
            instruction = _text_tool_instruction(tools or [])
            system_index = next(
                (i for i, item in enumerate(request_messages) if item.get("role") == "system"),
                None,
            )
            if system_index is None:
                request_messages = [
                    {"role": "system", "content": instruction},
                    *request_messages,
                ]
            else:
                merged = dict(request_messages[system_index])
                merged["content"] = (
                    str(merged.get("content") or "") + "\n\n" + instruction
                ).strip()
                request_messages = list(request_messages)
                request_messages[system_index] = merged
        body: dict[str, Any] = {
            "model": self.spec.model_name,
            "messages": request_messages,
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
        if tools and not text_mode:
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
        if text_mode and not parsed_tool_calls and text:
            parsed_tool_calls = _parse_text_tool_calls(text)
            if parsed_tool_calls and finish_reason is None:
                finish_reason = "tool_calls"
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
