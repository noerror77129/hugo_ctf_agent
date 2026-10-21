"""Model client wire shapes and explicit routing/failover behavior."""
from __future__ import annotations

import json

import httpx
import pytest

from ctf_agent.config import ModelSpecConfig, ModelsConfig, RoleChainConfig
from ctf_agent.contracts import UsageTotals
from ctf_agent.errors import ModelError, ModelIncompatible
from ctf_agent.models.client import AnthropicMessagesClient, OpenAICompatibleClient
from ctf_agent.models.router import ModelRouter
from ctf_agent.redaction import estimate_tokens


pytestmark = pytest.mark.integration


class RecordingUsage:
    def __init__(self):
        self.reserved: list[dict] = []
        self.finished: list[dict] = []

    def reserve_usage(self, reservation) -> str:
        self.reserved.append(reservation.model_dump(mode="json"))
        return reservation.usage_id

    def finish_usage(self, usage_id: str, **kwargs) -> None:
        self.finished.append({"usage_id": usage_id, **kwargs})

    def usage_totals(self, run_id: str) -> UsageTotals:
        return UsageTotals()


def _spec(alias: str, *, structured: bool = False, keys=("TEST_KEY",),
          context_window: int = 4096, costs: tuple[float | None, float | None] = (None, None)):
    return ModelSpecConfig(
        provider="openai_compatible",
        model_name=alias,
        base_url=f"https://{alias}.test/v1",
        api_key_envs=list(keys),
        context_window=context_window,
        max_output_tokens=512,
        supports_structured_output=structured,
        input_cost_per_1m=costs[0],
        output_cost_per_1m=costs[1],
        timeout_seconds=5,
        max_retries=1,
    )


def _models(primary: ModelSpecConfig, secondary: ModelSpecConfig | None = None,
            *, required=()) -> ModelsConfig:
    models = {primary.model_name: primary}
    chain = [primary.model_name]
    if secondary is not None:
        models[secondary.model_name] = secondary
        chain.append(secondary.model_name)
    return ModelsConfig(
        models=models,
        roles={
            "prime_minister": RoleChainConfig(required_capabilities=list(required), chain=chain),
            "executor": RoleChainConfig(required_capabilities=list(required), chain=chain),
        },
    )


def test_openai_compatible_request_and_usage():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer secret"
        body = json.loads(request.content)
        assert body["model"] == "primary"
        assert body["messages"][0]["content"] == "hi"
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(
            200,
            json={
                "id": "req-1",
                "choices": [{"message": {"content": '{"kind":"finish","reason":"ok"}'}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7},
            },
        )

    client = OpenAICompatibleClient(_spec("primary", structured=True), transport=httpx.MockTransport(handler))
    response = client.complete(
        api_key="secret",
        messages=[{"role": "user", "content": "hi"}],
        json_mode=True,
        max_output_tokens=128,
    )
    assert response.ok
    assert response.text.startswith('{"kind"')
    assert response.prompt_tokens == 11
    assert response.completion_tokens == 7
    assert response.request_id == "req-1"


def test_openai_error_classification():
    def handler(request):
        return httpx.Response(401, json={"error": {"message": "bad key", "code": "auth"}})

    client = OpenAICompatibleClient(_spec("primary"), transport=httpx.MockTransport(handler))
    response = client.complete(
        api_key="secret", messages=[{"role": "user", "content": "hi"}],
        json_mode=False, max_output_tokens=10,
    )
    assert response.key_invalid and not response.retryable

    def limited(request):
        return httpx.Response(429, headers={"retry-after": "3"}, json={"error": {"message": "slow"}})

    client = OpenAICompatibleClient(_spec("primary"), transport=httpx.MockTransport(limited))
    response = client.complete(
        api_key="secret", messages=[{"role": "user", "content": "hi"}],
        json_mode=False, max_output_tokens=10,
    )
    assert response.rate_limited and response.retryable and response.retry_after == 3.0


def test_anthropic_messages_shape():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/messages"
        assert request.headers["x-api-key"] == "secret"
        body = json.loads(request.content)
        assert body["system"] == "sys"
        assert body["messages"] == [{"role": "user", "content": "hi"}]
        assert "response_format" not in body
        return httpx.Response(
            200,
            json={
                "id": "msg-1",
                "content": [{"type": "text", "text": '{"kind":"done"}'}],
                "usage": {"input_tokens": 9, "output_tokens": 4},
            },
        )

    spec = ModelSpecConfig(
        provider="anthropic",
        model_name="claude",
        base_url="https://anthropic.test",
        api_key_envs=["ANTHROPIC_KEY"],
        context_window=4096,
        max_output_tokens=512,
    )
    client = AnthropicMessagesClient(spec, transport=httpx.MockTransport(handler))
    response = client.complete(
        api_key="secret",
        messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        json_mode=True,
        max_output_tokens=128,
    )
    assert response.ok
    assert response.text == '{"kind":"done"}'
    assert response.prompt_tokens == 9
    assert response.completion_tokens == 4
    assert response.request_id == "msg-1"


def test_router_failover_within_explicit_chain(monkeypatch):
    monkeypatch.setenv("PRIMARY_KEY", "p-key")
    monkeypatch.setenv("SECONDARY_KEY", "s-key")
    calls = {"primary": 0, "secondary": 0}

    def primary(request):
        calls["primary"] += 1
        return httpx.Response(500, json={"error": {"message": "down"}})

    def secondary(request):
        calls["secondary"] += 1
        return httpx.Response(
            200,
            json={"id": "s", "choices": [{"message": {"content": "ok"}}], "usage": {
                "prompt_tokens": 3, "completion_tokens": 2}},
        )

    models = _models(_spec("primary", keys=("PRIMARY_KEY",)),
                     _spec("secondary", keys=("SECONDARY_KEY",)))
    usage = RecordingUsage()
    events = []
    router = ModelRouter(
        models,
        usage,
        sleeper=lambda _: None,
        transport_factory=lambda alias: httpx.MockTransport(primary if alias == "primary" else secondary),
        event_sink=lambda run_id, event_type, payload: events.append((event_type, payload)),
    )
    response = router.complete(
        role="prime_minister",
        messages=[{"role": "user", "content": "hi"}],
        purpose="test",
        run_id="run-1",
    )
    assert response.model_alias == "secondary"
    assert response.failover_from == "primary"
    assert calls["primary"] == 2  # max_retries=1 -> two attempts
    assert calls["secondary"] == 1
    assert events and events[0][0] == "model_failover"
    assert any(item.get("state") == "reported" for item in usage.finished)
    # Every provider attempt has its own usage row, including the failed one.
    assert len(usage.reserved) == 3
    assert len(usage.finished) == 3


def test_router_estimates_missing_usage(monkeypatch):
    monkeypatch.setenv("PRIMARY_KEY", "p-key")

    def handler(request):
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "ok"}}]},
        )

    models = _models(_spec("primary", keys=("PRIMARY_KEY",), costs=(1.0, 1.0)))
    usage = RecordingUsage()
    router = ModelRouter(
        models,
        usage,
        sleeper=lambda _: None,
        transport_factory=lambda alias: httpx.MockTransport(handler),
    )
    response = router.complete(
        role="prime_minister",
        messages=[{"role": "user", "content": "hi"}],
        purpose="test",
        run_id="run-1",
    )
    assert response.prompt_tokens is not None
    assert response.completion_tokens is not None
    assert response.cost_known is False
    finished = usage.finished[0]
    assert finished["prompt_tokens"] is not None
    assert finished["completion_tokens"] is not None
    assert finished["cost_known"] is False


def test_router_does_not_use_models_outside_chain(monkeypatch):
    monkeypatch.setenv("PRIMARY_KEY", "p-key")
    monkeypatch.setenv("SECONDARY_KEY", "s-key")
    calls = {"secondary": 0}

    def primary(request):
        return httpx.Response(500, json={"error": {"message": "down"}})

    def secondary(request):
        calls["secondary"] += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    models = _models(_spec("primary", keys=("PRIMARY_KEY",)),
                     _spec("secondary", keys=("SECONDARY_KEY",)))
    # Remove the secondary from the role chain; it must not be tried.
    models = models.model_copy(
        update={
            "roles": {
                **models.roles,
                "prime_minister": RoleChainConfig(chain=["primary"]),
                "executor": RoleChainConfig(chain=["primary"]),
            }
        }
    )
    router = ModelRouter(
        models,
        RecordingUsage(),
        sleeper=lambda _: None,
        transport_factory=lambda alias: httpx.MockTransport(primary if alias == "primary" else secondary),
    )
    with pytest.raises(ModelError):
        router.complete(role="prime_minister", messages=[{"role": "user", "content": "hi"}],
                        purpose="test", run_id="run-1")
    assert calls["secondary"] == 0


def test_router_refuses_incompatible_models(monkeypatch):
    monkeypatch.setenv("PRIMARY_KEY", "p-key")
    models = _models(_spec("primary", structured=False, keys=("PRIMARY_KEY",)), required=["structured_output"])
    usage = RecordingUsage()
    router = ModelRouter(models, usage, sleeper=lambda _: None)
    with pytest.raises(ModelIncompatible):
        router.complete(role="prime_minister", messages=[{"role": "user", "content": "hi"}],
                        purpose="test", run_id="run-1")
    assert not usage.reserved


def test_router_refuses_unknown_cost_when_cost_budget_active(monkeypatch):
    monkeypatch.setenv("PRIMARY_KEY", "p-key")
    models = _models(_spec("primary", keys=("PRIMARY_KEY",), costs=(None, None)))
    router = ModelRouter(models, RecordingUsage(), sleeper=lambda _: None)
    with pytest.raises(ModelIncompatible):
        router.complete(
            role="prime_minister",
            messages=[{"role": "user", "content": "hi"}],
            purpose="test",
            run_id="run-1",
            cost_budget_active=True,
        )


def test_router_rotates_revoked_keys(monkeypatch):
    monkeypatch.setenv("KEY_ONE", "bad")
    monkeypatch.setenv("KEY_TWO", "good")
    seen = []

    def handler(request):
        key = request.headers["authorization"]
        seen.append(key)
        if key == "Bearer bad":
            return httpx.Response(401, json={"error": {"message": "revoked"}})
        return httpx.Response(
            200,
            json={"id": "ok", "choices": [{"message": {"content": "fine"}}], "usage": {
                "prompt_tokens": 2, "completion_tokens": 1}},
        )

    models = _models(_spec("primary", keys=("KEY_ONE", "KEY_TWO")))
    usage = RecordingUsage()
    router = ModelRouter(
        models, usage, sleeper=lambda _: None,
        transport_factory=lambda alias: httpx.MockTransport(handler),
    )
    response = router.complete(role="prime_minister",
                               messages=[{"role": "user", "content": "hi"}],
                               purpose="test", run_id="run-1")
    assert response.text == "fine"
    assert seen == ["Bearer bad", "Bearer good"]
    assert any(item.get("key_id") for item in usage.reserved)
    assert all("bad" not in str(item) and "good" not in str(item) for item in usage.reserved)
