"""Strict configuration and redaction boundaries."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from ctf_agent.config import (
    AgentConfig,
    ConfigError,
    ModelSpecConfig,
    ModelsConfig,
    RoleChainConfig,
    load_config,
    load_scope,
)
from ctf_agent.redaction import (
    decode_preview,
    estimate_tokens,
    redact_obj,
    redact_text,
    redact_url,
)


def test_agent_config_rejects_unknown_and_literal_secrets():
    with pytest.raises(ValidationError):
        AgentConfig.model_validate({"schema_version": 1, "unknown": True})
    with pytest.raises(ValidationError):
        ModelSpecConfig.model_validate(
            {
                "provider": "openai_compatible",
                "model_name": "m",
                "base_url": "https://api.test/v1",
                "api_key": "sk-literal",
                "context_window": 1000,
                "max_output_tokens": 100,
            }
        )
    with pytest.raises(ValidationError):
        ModelSpecConfig.model_validate(
            {
                "provider": "openai_compatible",
                "model_name": "m",
                "base_url": "https://api.test/v1",
                "context_window": 1000,
                "max_output_tokens": 100,
            }
        )


def test_local_python_and_raw_tcp_are_fail_closed_by_default():
    config = AgentConfig.model_validate({"schema_version": 1, "state_dir": "."})
    assert config.enable_local_python is False
    assert config.enable_local_command is False
    from ctf_agent.contracts import Scope

    scope = Scope.model_validate(
        {
            "schema_version": 1,
            "scope_id": "scope-default",
            "authorized": True,
            "allowed_hosts": ["127.0.0.1"],
        }
    )
    assert scope.allow_raw_tcp is False


def test_models_config_requires_roles_and_known_chain():
    spec = ModelSpecConfig(
        provider="openai_compatible",
        model_name="m",
        base_url="https://api.test/v1",
        api_key_envs=["KEY"],
        context_window=1000,
        max_output_tokens=100,
    )
    with pytest.raises(ValidationError):
        ModelsConfig(models={"m": spec}, roles={"prime_minister": RoleChainConfig(chain=["missing"])})
    with pytest.raises(ValidationError):
        ModelsConfig(models={"m": spec}, roles={"prime_minister": RoleChainConfig(chain=["m"])})


def test_load_config_resolves_relative_paths(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MODEL_KEY", "secret")
    (tmp_path / "models.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "models": {
                    "m": {
                        "provider": "openai_compatible",
                        "model_name": "m",
                        "base_url": "https://api.test/v1",
                        "api_key_envs": ["MODEL_KEY"],
                        "context_window": 1000,
                        "max_output_tokens": 100,
                    }
                },
                "roles": {
                    "prime_minister": {"chain": ["m"]},
                    "executor": {"chain": ["m"]},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "platform.json").write_text(
        json.dumps({"schema_version": 1, "kind": "none"}), encoding="utf-8"
    )
    (tmp_path / "agent.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "state_dir": "state",
                "models": "models.json",
                "platform": "platform.json",
            }
        ),
        encoding="utf-8",
    )
    loaded = load_config(tmp_path / "agent.json")
    assert loaded.state_dir == (tmp_path / "state").resolve()
    assert loaded.models is not None and "m" in loaded.models.models
    assert loaded.platform is not None and loaded.platform.kind == "none"


def test_scope_file_requires_explicit_authorization(tmp_path: Path):
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps({"schema_version": 1, "scope_id": "s", "authorized": False}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_scope(path)


def test_redaction_preserves_target_data_and_masks_operator_secrets(monkeypatch):
    monkeypatch.setenv("BENCHMARK_TOKEN", "operator-token-abc123")
    text = (
        "Authorization: Bearer target-secret\n"
        "BENCHMARK_TOKEN=operator-token-abc123\n"
        "api_key=sk-target flag{real-flag} password=hunter2 Cookie: sid=abc"
    )
    redacted = redact_text(text)
    # Operator secret is masked.
    assert "operator-token-abc123" not in redacted
    # Target data is preserved for this authorized lab.
    assert "target-secret" in redacted
    assert "sk-target" in redacted
    assert "hunter2" in redacted
    assert "flag{real-flag}" in redacted
    assert "sid=abc" in redacted

    url = "https://user:pass@host/path?token=abc&x=1"
    assert redact_url(url) == url

    nested = {"token": "target-token", "value": "FLAG{abc}", "n": 1}
    assert redact_obj(nested) == nested


def test_token_estimate_is_conservative_for_cjk():
    assert estimate_tokens("你好世界") == 4
    assert estimate_tokens("abcd" * 10) == 10


def test_model_preview_preserves_target_data():
    raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=target-session\r\n\r\nflag{preview-flag}"
    preview = decode_preview(raw, "text/plain", 1024)
    assert "target-session" in preview
    assert "flag{preview-flag}" in preview
    assert "target-session" in redact_text("Cookie: session=target-session")


def test_logging_formatter_masks_operator_secrets_only(monkeypatch):
    import io
    import logging

    from ctf_agent.logging import RedactingFormatter

    monkeypatch.setenv("BENCHMARK_TOKEN", "operator-log-secret-123")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(message)s"))
    logger = logging.getLogger("ctf-agent-redaction-test")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.info(
        "BENCHMARK_TOKEN=operator-log-secret-123 "
        "Authorization: Bearer target-secret "
        "flag{log-secret} password=hunter2"
    )
    output = stream.getvalue()
    assert "operator-log-secret-123" not in output
    assert "target-secret" in output
    assert "flag{log-secret}" in output
    assert "hunter2" in output
