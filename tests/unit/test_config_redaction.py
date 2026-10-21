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


def test_redaction_covers_flags_keys_and_urls():
    text = (
        "Authorization: Bearer top-secret\n"
        "BENCHMARK_TOKEN=abc123\n"
        "api_key=sk-123 flag{real-flag} password=hunter2"
    )
    redacted = redact_text(text)
    assert "top-secret" not in redacted
    assert "abc123" not in redacted
    assert "sk-123" not in redacted
    assert "hunter2" not in redacted
    assert "flag{real-flag}" not in redacted
    assert "flag{<redacted>}" in redacted

    url = redact_url("https://user:pass@host/path?token=abc&x=1")
    assert "user:pass" not in url
    assert "abc" not in url.split("token=")[1].split("&")[0]

    nested = redact_obj({"token": "secret", "value": "FLAG{abc}", "n": 1})
    assert nested["token"] == "<redacted>" or "secret" not in str(nested)
    assert "FLAG{abc}" not in str(nested)


def test_token_estimate_is_conservative_for_cjk():
    assert estimate_tokens("你好世界") == 4
    assert estimate_tokens("abcd" * 10) == 10


def test_model_preview_keeps_target_cookies_but_redacts_flags():
    raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=target-session\r\n\r\nflag{preview-flag}"
    preview = decode_preview(raw, "text/plain", 1024)
    assert "target-session" in preview
    assert "flag{preview-flag}" not in preview
    assert "flag{<redacted>}" in preview
    # Logs/exports use the strict default.
    assert "target-session" not in redact_text("Cookie: session=target-session")


def test_logging_formatter_redacts_before_output():
    import io
    import logging

    from ctf_agent.logging import RedactingFormatter

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(message)s"))
    logger = logging.getLogger("ctf-agent-redaction-test")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.info("Authorization: Bearer secret flag{log-secret} password=hunter2")
    output = stream.getvalue()
    assert "secret" not in output
    assert "flag{log-secret}" not in output
    assert "hunter2" not in output
