"""Generic content discovery with a catch-all baseline.

``http.probe_paths`` is optimized for a fixed, small path list and returns
summaries.  This tool adds the missing controls for front controllers that
return the same page for every unknown path:

* a homepage baseline and a random missing-path baseline;
* body sha / length / content-type / redirect comparison;
* a wordlist selector instead of hand-written path tables;
* raw artifacts only for responses that differ from the baselines.

It is deliberately target-agnostic.  Callers supply the base URL and either a
path list or a wordlist name; no challenge-specific path is embedded here.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

from ..contracts import (
    ObservationSource,
    RetryPolicy,
    RiskLevel,
    ScopeCheck,
    SideEffectClass,
    ToolResult,
    ToolResultStatus,
    ToolSpec,
)
from ..cookies import get_jar
from ..redaction import redact_url
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .http_common import checked_headers as _checked_headers
from .http_common import cookie_header

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "wordlists"


def _load_words(name: str, offset: int, limit: int) -> list[str]:
    if not name:
        return []
    if name.endswith(".txt"):
        name = name[:-4]
    if "/" in name or "\\" in name:
        raise ValueError("wordlist name must not contain a path separator")
    path = DATA_DIR / f"{name}.txt"
    if not path.is_file():
        available = sorted(item.stem for item in DATA_DIR.glob("*.txt"))
        raise ValueError(f"unknown wordlist: {name}; available: {available}")
    words = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    return words[offset : offset + limit]


class HttpDiscoverTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.discover",
                planning={
                    "purpose": "surface-coverage",
                    "consumes": ["endpoint"],
                    "produces": "endpoint",
                    "estimated_calls": 2,
                },
                version="1",
                description=(
                    "对授权 base_url 做候选路径发现：先取首页与随机不存在路径基线，"
                    "再用 status/length/body sha/content-type/location 区分真实资源、"
                    "catch-all、403 目录和 404；只把与基线不同的候选落 artifact。"
                    "支持内置通用 wordlist 或显式 paths。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "base_url": {"type": "string", "pattern": "^https?://"},
                        "paths": {
                            "type": "array",
                            "maxItems": 300,
                            "items": {"type": "string", "minLength": 1},
                        },
                        "wordlist": {"type": "string", "minLength": 1},
                        "wordlist_offset": {"type": "integer", "minimum": 0},
                        "wordlist_limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 500,
                        },
                        "method": {"type": "string", "enum": ["GET", "HEAD"]},
                        "max_requests": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 500,
                        },
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                        "headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                    },
                    "required": ["base_url"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "results": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs", "results"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=20,
                max_output_bytes=1_048_576,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_discovery.py",
            )
        )

    def _fetch(
        self,
        client: httpx.Client,
        url: str,
        method: str,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[httpx.Response, bytes]:
        response = client.request(method, url, headers=headers, timeout=timeout)
        return response, response.content

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        base_url = str(args["base_url"]).strip()
        allowed, reason = ctx.scope_checker.check_url(base_url, ctx.scope)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        try:
            headers = _checked_headers(args.get("headers") or {})
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc), started_at=started
            )
        explicit_cookies = {
            str(k): str(v) for k, v in (args.get("cookies") or {}).items()
        }
        method = str(args.get("method") or "GET").upper()
        timeout = float(args.get("timeout_seconds") or self.spec().default_timeout_seconds)
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        max_requests = int(args.get("max_requests") or 200)
        paths = [str(item) for item in args.get("paths") or [] if str(item).strip()]
        wordlist = str(args.get("wordlist") or "").strip()
        if wordlist:
            try:
                paths.extend(
                    _load_words(
                        wordlist,
                        int(args.get("wordlist_offset") or 0),
                        int(args.get("wordlist_limit") or 200),
                    )
                )
            except (OSError, ValueError) as exc:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message=str(exc),
                    started_at=started,
                )
        # De-duplicate while preserving order.
        paths = list(dict.fromkeys(paths))
        if not paths:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="provide paths or a wordlist",
                started_at=started,
            )
        jar = get_jar(ctx)
        results: list[dict[str, Any]] = []
        artifact_refs: list[Any] = []
        try:
            with httpx.Client(
                trust_env=False,
                timeout=httpx.Timeout(timeout),
                follow_redirects=False,
            ) as client:
                def get(url: str) -> tuple[httpx.Response, bytes, bytes]:
                    req_headers = dict(headers)
                    cookie = cookie_header(jar, url, explicit_cookies)
                    if cookie:
                        req_headers.setdefault("Cookie", cookie)
                    response, body = self._fetch(
                        client, url, method, req_headers, timeout
                    )
                    raw = (
                        f"{response.http_version or 'HTTP/1.1'} "
                        f"{response.status_code} {response.reason_phrase}\r\n"
                    ).encode("iso-8859-1", errors="replace")
                    for name, value in response.headers.multi_items():
                        raw += f"{name}: {value}\r\n".encode(
                            "iso-8859-1", errors="replace"
                        )
                    raw += b"\r\n" + body
                    if jar is not None:
                        jar.observe(
                            str(response.url),
                            list(response.headers.get_list("set-cookie")),
                            status_code=response.status_code,
                            location=response.headers.get("location"),
                        )
                    return response, body, raw

                home_url = base_url.rstrip("/") + "/"
                random_path = "/zz-nonexist-" + secrets.token_hex(8)
                random_url = urljoin(home_url, random_path)
                home_response, home_body, _ = get(home_url)
                random_response, random_body, _ = get(random_url)

                def signature(response: httpx.Response, body: bytes) -> dict[str, Any]:
                    return {
                        "status": response.status_code,
                        "length": len(body),
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "content_type": response.headers.get("content-type"),
                        "location": response.headers.get("location", ""),
                    }

                home_sig = signature(home_response, home_body)
                random_sig = signature(random_response, random_body)
                sent = 2
                for path in paths:
                    if sent >= max_requests or ctx.should_cancel():
                        break
                    url = urljoin(home_url, path)
                    allowed, reason = ctx.scope_checker.check_url(url, ctx.scope)
                    if not allowed:
                        results.append(
                            {
                                "path": path,
                                "url": redact_url(url),
                                "error": f"scope: {reason}",
                            }
                        )
                        continue
                    sent += 1
                    try:
                        response, body, raw = get(url)
                    except httpx.TimeoutException:
                        results.append(
                            {"path": path, "url": redact_url(url), "error": "timeout"}
                        )
                        continue
                    except httpx.HTTPError as exc:
                        results.append(
                            {
                                "path": path,
                                "url": redact_url(url),
                                "error": redact_url(str(exc))[:300],
                            }
                        )
                        continue
                    sig = signature(response, body)
                    same_catchall = (
                        sig["status"] == random_sig["status"]
                        and sig["body_sha256"] == random_sig["body_sha256"]
                    )
                    same_home = (
                        sig["status"] == home_sig["status"]
                        and sig["body_sha256"] == home_sig["body_sha256"]
                    )
                    if same_catchall or same_home:
                        classification = "catch_all"
                    elif sig["status"] in {301, 302, 303, 307, 308}:
                        classification = "redirect"
                    elif sig["status"] in {401, 403} and sig["length"] <= 200:
                        classification = "auth_or_forbidden"
                    elif sig["status"] == 404:
                        classification = "not_found"
                    elif (
                        sig["body_sha256"] != random_sig["body_sha256"]
                        and sig["body_sha256"] != home_sig["body_sha256"]
                    ):
                        classification = "real_candidate"
                    else:
                        classification = "distinct"
                    item = {
                        "path": path,
                        "url": redact_url(url),
                        **sig,
                        "classification": classification,
                    }
                    if classification in {"real_candidate", "redirect"}:
                        ref = self._write_artifact(
                            ctx,
                            raw,
                            media_type=(
                                response.headers.get("content-type")
                                or "application/octet-stream"
                            ),
                            observation_source=ObservationSource.TARGET_DIRECT,
                            source_action_id=action_id or None,
                            max_output_bytes=self.spec().max_output_bytes,
                        )
                        artifact_refs.append(ref)
                        item["artifact_id"] = ref.artifact_id
                        item["raw_complete"] = ref.raw_complete
                        item["truncated"] = ref.truncated
                    results.append(item)
        except Exception as exc:
            return self._error(
                action_id,
                code="discover_error",
                message=redact_url(str(exc)),
                started_at=started,
            )
        counts: dict[str, int] = {}
        for item in results:
            key = str(item.get("classification") or item.get("error") or "unknown")
            counts[key] = counts.get(key, 0) + 1
        payload = {
            "base_url": redact_url(base_url),
            "home_baseline": home_sig,
            "missing_baseline": random_sig,
            "results": results,
            "counts": counts,
            "requests_sent": sent,
            "cancelled": ctx.should_cancel(),
        }
        preview_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        raw_complete = bool(artifact_refs) and all(
            getattr(ref, "raw_complete", False) for ref in artifact_refs
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview_bytes.decode("utf-8")[: self.spec().max_preview_bytes],
            artifact_refs=artifact_refs,
            metadata=payload,
            raw_complete=raw_complete,
        )
