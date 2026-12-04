#!/usr/bin/env python3
"""Prepare hosted-mode runtime configs from platform-injected env vars.

The hosted sandbox cannot reach the public Internet; model endpoints must go
through the platform gateway (``<host>.tsecbench.gw`` over plain HTTP).  This
script rewrites the model base URLs, materialises ``models.hosted.json``, applies
env overrides to the schedule, and runs small preflight checks.  It never prints
secret values.

Provider layout:
  * primary / executor / deep-thinking: DeepSeek ``deepseek-flash``
  * external brain (advisor): CloudRouter ``glm-5.3``

Only two user keys are required: ``CTF_MODEL_API_KEY`` (DeepSeek) and
``ADVISOR_API_KEY`` (CloudRouter).  Base URLs and model names are baked
defaults and may be overridden by env vars.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

APP = Path(os.environ.get("HOSTED_APP_DIR", "/app")).resolve()
CONFIG = APP / "config"
MODELS_PATH = CONFIG / "models.hosted.json"
SCHEDULE_PATH = CONFIG / "schedule.hosted.json"
AGENT_PATH = CONFIG / "agent.hosted.json"

FAST_ALIAS = "fast"
DEEP_ALIAS = "deep"
ADVISOR_ALIAS = "advisor-model"

DEFAULT_PRIMARY_BASE = "https://api.deepseek.com/v1"
DEFAULT_ADVISOR_BASE = "https://console.cloudrouter.com.cn/v1"
DEFAULT_FAST = "deepseek-flash"
DEFAULT_DEEP = "deepseek-flash"
DEFAULT_ADVISOR = "glm-5.3"
DEFAULT_CONTEXT = 131072
DEFAULT_MAX_OUTPUT = 8192


def split_csv(name: str) -> list[str]:
    return [part.strip() for part in os.environ.get(name, "").split(",") if part.strip()]


def gateway_url(env_name: str, default: str) -> str:
    raw = (os.environ.get(env_name) or default).strip()
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise SystemExit(f"[hosted] invalid {env_name}: {raw!r}")
    host = parts.hostname
    netloc = host if host.endswith(".tsecbench.gw") else host + ".tsecbench.gw"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    path = parts.path or "/v1"
    return urlunsplit(("http", netloc, path, parts.query, parts.fragment))


def model_spec(
    name: str,
    base_url: str,
    key_env: str,
    *,
    thinking: bool = False,
    timeout_seconds: int | None = None,
) -> dict:
    spec: dict = {
        "provider": "openai_compatible",
        "model_name": name,
        "base_url": base_url,
        "api_key_envs": [key_env],
        "context_window": DEFAULT_CONTEXT,
        "max_output_tokens": DEFAULT_MAX_OUTPUT,
        "supports_structured_output": True,
        "supports_native_tools": True,
        "input_cost_per_1m": None,
        "output_cost_per_1m": None,
        "timeout_seconds": timeout_seconds or (180 if thinking else 120),
        "min_call_seconds": 3.0,
        "max_retries": 2,
        "temperature": 0.2,
        "data_policy": "benchmark-authorized",
    }
    if thinking:
        spec["enable_thinking"] = True
        budget = os.environ.get("THINKING_BUDGET_TOKENS", "").strip()
        if budget:
            spec["thinking_budget_tokens"] = int(budget)
        effort = os.environ.get("REASONING_EFFORT", "").strip()
        if effort in {"low", "medium", "high"}:
            spec["reasoning_effort"] = effort
    protocol = (os.environ.get("HOSTED_TOOL_PROTOCOL") or "auto").strip().lower()
    if protocol not in {"native", "text", "auto"}:
        protocol = "text"
    spec["tool_protocol"] = "native" if protocol in {"native", "auto"} else "text"
    return spec


def _advisor_key_env() -> str:
    return "ADVISOR_API_KEY" if os.environ.get("ADVISOR_API_KEY", "").strip() else "TELEAI_API_KEY"


def build_models() -> dict:
    primary_base = gateway_url("CTF_MODEL_BASE_URL", DEFAULT_PRIMARY_BASE)
    fast_name = os.environ.get("CTF_MODEL_NAME", DEFAULT_FAST).strip() or DEFAULT_FAST
    deep_name = os.environ.get("THINKING_MODEL_NAME", DEFAULT_DEEP).strip() or DEFAULT_DEEP
    models = {
        FAST_ALIAS: model_spec(fast_name, primary_base, "CTF_MODEL_API_KEY"),
        DEEP_ALIAS: model_spec(deep_name, primary_base, "CTF_MODEL_API_KEY", thinking=True),
    }

    def chain(*aliases: str) -> dict:
        return {"chain": list(aliases)}

    roles = {
        "prime_minister": chain(FAST_ALIAS),
        "executor": chain(FAST_ALIAS),
        "thinking_executor": chain(DEEP_ALIAS),
        "auditor": chain(FAST_ALIAS),
    }
    advisor_key = os.environ.get("ADVISOR_API_KEY", "").strip() or os.environ.get(
        "TELEAI_API_KEY", ""
    ).strip()
    if advisor_key:
        advisor_base = gateway_url(
            "ADVISOR_BASE_URL",
            os.environ.get("TELEAI_BASE_URL") or DEFAULT_ADVISOR_BASE,
        )
        advisor_name = (
            os.environ.get("ADVISOR_MODEL_NAME")
            or os.environ.get("TELEAI_MODEL_NAME")
            or DEFAULT_ADVISOR
        ).strip() or DEFAULT_ADVISOR
        models[ADVISOR_ALIAS] = model_spec(
            advisor_name, advisor_base, _advisor_key_env(), timeout_seconds=180
        )
        roles["advisor"] = chain(ADVISOR_ALIAS)
        roles["glm_executor"] = chain(ADVISOR_ALIAS)
    return {"schema_version": 1, "models": models, "roles": roles}


def _chat_ping(base_url: str, key: str, model: str, extra: dict | None = None) -> None:
    body = {
        "model": model,
        "messages": [{"role": "user", "content": "ping"}],
        "max_tokens": 16,
    }
    if extra:
        body.update(extra)
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    if not data.get("choices"):
        raise RuntimeError("response has no choices")


def _tools_ping(base_url: str, key: str, model: str, extra: dict | None = None) -> None:
    body = {
        "model": model,
        "messages": [
            {"role": "user", "content": "Call the echo tool with v=7 now. Do not answer in text."}
        ],
        "max_tokens": 128,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "echo",
                    "description": "echo an integer",
                    "parameters": {
                        "type": "object",
                        "properties": {"v": {"type": "integer"}},
                        "required": ["v"],
                    },
                },
            }
        ],
        "tool_choice": "auto",
    }
    if extra:
        body.update(extra)
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    message = (data.get("choices") or [{}])[0].get("message") or {}
    if not message.get("tool_calls"):
        raise RuntimeError("model did not return native tool_calls")


def _resolve_model(
    base_url: str, key: str, explicit: str, candidates: list[str]
) -> tuple[str, str]:
    names = [explicit] if explicit else candidates
    last = ""
    for name in dict.fromkeys(names):
        for attempt in range(1, 4):
            try:
                _chat_ping(base_url, key, name)
                print(f"[hosted] MODEL_OK: {name}", flush=True)
                return name, ""
            except urllib.error.HTTPError as exc:
                detail = exc.read()[:200].decode("utf-8", "replace")
                last = f"HTTP {exc.code}: {detail}"
                print(f"[hosted] MODEL_FAILED {name}: {last}", flush=True)
                if exc.code in {401, 403}:
                    raise SystemExit(f"[hosted] MODEL_AUTH_FAILED: {last}")
                break
            except Exception as exc:  # noqa: BLE001 - transient probe failure
                last = f"{type(exc).__name__}: {exc}"
                print(f"[hosted] MODEL_ATTEMPT {attempt}/3 {name} failed: {last}", flush=True)
                if attempt < 3:
                    time.sleep(5)
    return "", last


def preflight_model(models: dict) -> None:
    primary_key = os.environ.get("CTF_MODEL_API_KEY", "").strip()
    primary_base = models["models"][FAST_ALIAS]["base_url"]
    fast_explicit = os.environ.get("CTF_MODEL_NAME", "").strip()
    deep_explicit = os.environ.get("THINKING_MODEL_NAME", "").strip()
    fast_name, fast_err = _resolve_model(
        primary_base,
        primary_key,
        fast_explicit,
        [DEFAULT_FAST, "deepseek-chat", "deepseek-reasoner"],
    )
    if not fast_name:
        raise SystemExit(f"[hosted] MODEL_PREFLIGHT_FAILED: {fast_err}")
    deep_name, deep_err = _resolve_model(
        primary_base,
        primary_key,
        deep_explicit,
        [DEFAULT_DEEP, "deepseek-chat", "deepseek-reasoner"],
    )
    if not deep_name:
        print(f"[hosted] MODEL_DEEP_FAILED ({deep_err}); falling back to {fast_name}", flush=True)
        deep_name = fast_name
    models["models"][FAST_ALIAS]["model_name"] = fast_name
    models["models"][DEEP_ALIAS]["model_name"] = deep_name

    if ADVISOR_ALIAS in models["models"]:
        spec = models["models"][ADVISOR_ALIAS]
        key_env = (spec.get("api_key_envs") or ["ADVISOR_API_KEY"])[0]
        advisor_key = os.environ.get(key_env, "").strip()
        advisor_explicit = os.environ.get("ADVISOR_MODEL_NAME", "").strip()
        advisor_name, advisor_err = _resolve_model(
            spec["base_url"],
            advisor_key,
            advisor_explicit,
            [DEFAULT_ADVISOR, "glm-5.3-flash", "glm-5.4"],
        )
        if advisor_name:
            spec["model_name"] = advisor_name
            print(f"[hosted] ADVISOR_OK: {advisor_name} (auxiliary advisor only)", flush=True)
        else:
            print(
                f"[hosted] ADVISOR_DISABLED ({advisor_err}); no silent fallback to primary",
                flush=True,
            )
            models["models"].pop(ADVISOR_ALIAS, None)
            models["roles"].pop("advisor", None)
            models["roles"].pop("glm_executor", None)

    protocol = str(models["models"][FAST_ALIAS].get("tool_protocol", "native"))
    if protocol == "text":
        print("[hosted] MODEL_TOOLS_TEXT (fenced JSON protocol)", flush=True)
    else:
        try:
            _tools_ping(primary_base, primary_key, fast_name)
            print("[hosted] MODEL_TOOLS_NATIVE", flush=True)
        except Exception as exc:  # noqa: BLE001 - capability probe
            print(
                f"[hosted] MODEL_TOOLS_NATIVE_FAILED ({type(exc).__name__}: {exc})",
                flush=True,
            )
            if os.environ.get("HOSTED_TOOL_PROTOCOL", "").strip().lower() == "auto":
                for alias in (FAST_ALIAS, DEEP_ALIAS):
                    models["models"][alias]["tool_protocol"] = "text"
                protocol = "text"
                print("[hosted] MODEL_TOOLS_TEXT_FALLBACK", flush=True)
            else:
                raise SystemExit(
                    "[hosted] MODEL_TOOLS_FAILED: gateway does not pass native tool_calls; "
                    "set HOSTED_TOOL_PROTOCOL=text"
                )

    try:
        if protocol == "text":
            _chat_ping(primary_base, primary_key, deep_name, {"thinking": {"type": "enabled"}})
            print("[hosted] MODEL_THINKING_OK", flush=True)
        else:
            _tools_ping(primary_base, primary_key, deep_name, {"thinking": {"type": "enabled"}})
            print("[hosted] MODEL_THINKING_TOOLS_OK", flush=True)
    except Exception as exc:  # noqa: BLE001 - optional capability
        print(
            f"[hosted] MODEL_THINKING_UNSUPPORTED ({type(exc).__name__}); wave2=executor",
            flush=True,
        )
        models["models"][DEEP_ALIAS].pop("enable_thinking", None)
        os.environ["HOSTED_WAVE2_ROLE"] = "executor"
        try:
            if protocol == "text":
                _chat_ping(primary_base, primary_key, deep_name)
            else:
                _tools_ping(primary_base, primary_key, deep_name)
            print("[hosted] MODEL_DEEP_OK (no thinking)", flush=True)
        except Exception as exc2:  # noqa: BLE001 - capability probe
            raise SystemExit(
                f"[hosted] MODEL_DEEP_FAILED: {type(exc2).__name__}: {exc2}"
            )


def build_schedule(models: dict | None = None) -> dict:
    schedule = json.loads(SCHEDULE_PATH.read_text(encoding="utf-8"))
    schedule["max_active_instances"] = int(os.environ.get("HOSTED_SLOTS", "3"))
    schedule["total_wall_seconds"] = int(os.environ.get("HOSTED_TOTAL_WALL_SECONDS", "28800"))
    schedule["wave1_role"] = os.environ.get("HOSTED_WAVE1_ROLE", "executor").strip()
    schedule["wave2_role"] = os.environ.get("HOSTED_WAVE2_ROLE", "thinking_executor").strip()
    include_raw = os.environ.get("HOSTED_INCLUDE_CHALLENGES", "").strip()
    exclude = split_csv("HOSTED_EXCLUDE_CHALLENGES")
    if include_raw:
        # "all" / "*" clears the baked allowlist and runs every challenge.
        if include_raw.lower() in {"all", "*"}:
            schedule["include_challenges"] = []
        else:
            schedule["include_challenges"] = split_csv("HOSTED_INCLUDE_CHALLENGES")
    if exclude:
        schedule["exclude_challenges"] = exclude
    return schedule


def preflight_platform() -> None:
    base = os.environ.get("BENCHMARK_BASE_URL", "").strip().rstrip("/")
    token = os.environ.get("BENCHMARK_TOKEN", "").strip()
    if not base or not token:
        raise SystemExit("[hosted] BENCHMARK_BASE_URL/BENCHMARK_TOKEN missing")
    last = ""
    for attempt in range(1, 11):
        try:
            req = urllib.request.Request(
                base + "/openapi/v1/challenges", headers={"BENCHMARK_TOKEN": token}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                items = json.load(resp)
            total_flags = sum(int(c.get("flag_count") or 0) for c in items)
            correct = sum(int(c.get("correct_flag_count") or 0) for c in items)
            print(
                f"[hosted] platform OK: {len(items)} challenges, {correct}/{total_flags} flags",
                flush=True,
            )
            return
        except Exception as exc:  # noqa: BLE001 - preflight only
            last = f"{type(exc).__name__}: {exc}"
            print(f"[hosted] platform attempt {attempt}/10 failed: {last}", flush=True)
            if attempt < 10:
                time.sleep(10)
    raise SystemExit(f"[hosted] platform unreachable: {last}")


def preflight_sandbox() -> None:
    unshare = shutil.which("unshare")
    if not unshare:
        print("[hosted] SANDBOX_FAILED: unshare missing", flush=True)
        return
    try:
        proc = subprocess.run(
            [unshare, "--user", "--map-root-user", "true"],
            capture_output=True,
            timeout=15,
        )
        print(
            "[hosted] SANDBOX_OK" if proc.returncode == 0 else
            f"[hosted] SANDBOX_FAILED: exit={proc.returncode}",
            flush=True,
        )
    except Exception as exc:  # noqa: BLE001 - probe only
        print(f"[hosted] SANDBOX_FAILED: {type(exc).__name__}: {exc}", flush=True)


def main() -> int:
    if not os.environ.get("CTF_MODEL_API_KEY", "").strip():
        raise SystemExit("[hosted] CTF_MODEL_API_KEY missing")
    models = build_models()
    if os.environ.get("HOSTED_SKIP_PREFLIGHT", "0") != "1":
        preflight_model(models)

    MODELS_PATH.write_text(json.dumps(models, ensure_ascii=False, indent=2), encoding="utf-8")
    if "advisor" not in (models.get("roles") or {}):
        agent_cfg = json.loads(AGENT_PATH.read_text(encoding="utf-8"))
        if agent_cfg.get("slim_advisor_role") is not None:
            agent_cfg["slim_advisor_role"] = None
            AGENT_PATH.write_text(json.dumps(agent_cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    schedule = build_schedule(models)
    SCHEDULE_PATH.write_text(json.dumps(schedule, ensure_ascii=False, indent=2), encoding="utf-8")

    sys.path.insert(0, str(APP))
    from ctf_agent.config import load_config, load_scope  # noqa: PLC0415
    from ctf_agent.scheduler.config import load_schedule  # noqa: PLC0415

    load_config(AGENT_PATH)
    load_schedule(SCHEDULE_PATH)
    scope = load_scope(CONFIG / "scope.hosted.json")

    print(
        json.dumps(
            {
                "event": "hosted_config_ready",
                "models": {
                    alias: {
                        "base_url": spec["base_url"],
                        "model_name": spec["model_name"],
                        "tool_protocol": spec.get("tool_protocol", "native"),
                    }
                    for alias, spec in models["models"].items()
                },
                "roles": models["roles"],
                "scope_cidrs": scope.allowed_cidrs,
                "schedule": {
                    "slots": schedule["max_active_instances"],
                    "total_wall_seconds": schedule["total_wall_seconds"],
                    "wave1_role": schedule["wave1_role"],
                    "wave2_role": schedule["wave2_role"],
                    "include": schedule["include_challenges"],
                    "exclude": schedule["exclude_challenges"],
                },
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    preflight_sandbox()
    if os.environ.get("HOSTED_SKIP_PREFLIGHT", "0") != "1":
        preflight_platform()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
