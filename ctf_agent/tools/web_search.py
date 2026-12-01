"""Optional read-only public web search tool for online-allowed competitions.

Disabled by default (``AgentConfig.enable_web_search = False``).  When explicitly
enabled for competitions that permit public Internet reference lookup:
- Queries are strictly read-only against a configured public search provider.
- Code-level guards refuse private/loopback/link-local/reserved IPs, authorized
  target hosts, and reserved platform hosts (including across HTTP redirects).
- Queries containing private/target IPs or reserved platform hostnames are
  rejected so target/platform details are never leaked to external services.
- All outputs are truncated (<= 4KB), redacted, and stored as
  ``ObservationSource.LOCAL_DERIVATION`` (``advisory_only`` — never scanned by
  deterministic flag extraction).
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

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
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import BaseTool, ToolContext

MAX_RESULT_CHARS = 4096
DEFAULT_ENDPOINTS = {
    "deepseek": "https://api.deepseek.com/v1/tools/search",
    "duckduckgo_html": "https://html.duckduckgo.com/html/",
    "tavily": "https://api.tavily.com/search",
}
DEEPSEEK_FETCH_ENDPOINT = "https://api.deepseek.com/v1/tools/fetch"
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.\d{1,3}\.\d{1,3})\b"
)
_DDG_LINK_RE = re.compile(
    r'<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_DDG_SNIPPET_RE = re.compile(
    r'<(?:a|div)[^>]*class="result__snippet"[^>]*>(.*?)</(?:a|div)>',
    re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(_HTML_TAG_RE.sub(" ", text))).strip()


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _forbidden_hosts_from_ctx(ctx: ToolContext) -> set[str]:
    hosts: set[str] = set()
    for h in getattr(ctx.scope, "allowed_hosts", ()) or ():
        clean = str(h).strip().lower()
        if clean:
            hosts.add(clean)
    for h in getattr(ctx.scope, "allowed_pivot_hosts", ()) or ():
        clean = str(h).strip().lower()
        if clean:
            hosts.add(clean)
    reserved = getattr(ctx.scope_checker, "reserved_hosts", None) or set()
    for item in reserved:
        text = str(item).strip().lower()
        if not text:
            continue
        hosts.add(text)
        if ":" in text and not text.startswith("["):
            hosts.add(text.rsplit(":", 1)[0])
    return hosts


def validate_public_endpoint(
    url: str,
    *,
    forbidden_hosts: set[str],
    allow_local_for_test: bool = False,
) -> tuple[bool, str]:
    """Validate that a search endpoint URL is public HTTP(S) and never touches target/platform."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return False, f"unsupported scheme: {parsed.scheme or 'empty'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing host in search endpoint"
    if host in forbidden_hosts:
        return False, f"endpoint host is forbidden (target/platform): {host}"
    if host in {"localhost", "localhost.localdomain"} and not allow_local_for_test:
        return False, f"private/local host blocked: {host}"

    # Literal IP check
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host) and not allow_local_for_test:
            return False, f"non-public IP blocked: {host}"
        return True, "ok"
    except ValueError:
        pass

    # DNS resolution check (skipped only for explicit unit-test loopback flag)
    if not allow_local_for_test:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except OSError as exc:
            return False, f"dns resolution failed for {host}: {exc}"
        resolved_ips = {info[4][0] for info in infos if info and info[4]}
        if not resolved_ips:
            return False, f"dns returned no addresses for {host}"
        for ip_s in resolved_ips:
            if ip_s.lower() in forbidden_hosts:
                return False, f"resolved IP is forbidden (target/platform): {ip_s}"
            if _is_forbidden_ip(ip_s):
                return False, f"resolved non-public IP blocked: {ip_s}"
    return True, "ok"


def validate_public_fetch_url(
    url: str,
    *,
    forbidden_hosts: set[str],
    skip_dns_for_test: bool = False,
) -> tuple[bool, str]:
    """Validate a target URL passed to public fetch (never allows local/private/target/platform)."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return False, f"unsupported fetch_url scheme: {parsed.scheme or 'empty'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing host in fetch_url"
    if host in forbidden_hosts:
        return False, f"fetch_url host is forbidden (target/platform): {host}"
    if (
        host in {"localhost", "localhost.localdomain"}
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        return False, f"private/local fetch_url host blocked: {host}"
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host):
            return False, f"non-public fetch_url IP blocked: {host}"
        return True, "ok"
    except ValueError:
        pass
    if not skip_dns_for_test:
        return validate_public_endpoint(
            url,
            forbidden_hosts=forbidden_hosts,
            allow_local_for_test=False,
        )
    return True, "ok"


def validate_query(query: str, *, forbidden_hosts: set[str]) -> tuple[bool, str]:
    clean = str(query or "").strip()
    if not clean:
        return False, "query must not be empty"
    if len(clean) > 200:
        return False, "query exceeds 200 characters"
    if _PRIVATE_IP_RE.search(clean):
        return False, "query must not contain private or loopback IP addresses"
    lowered = clean.lower()
    for host in forbidden_hosts:
        if len(host) >= 4 and host in lowered:
            return False, f"query must not reference target or platform host: {host}"
    return True, "ok"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, forbidden_hosts: set[str], allow_local_for_test: bool):
        super().__init__()
        self._forbidden = forbidden_hosts
        self._allow_local = allow_local_for_test

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        ok, reason = validate_public_endpoint(
            resolved,
            forbidden_hosts=self._forbidden,
            allow_local_for_test=self._allow_local,
        )
        if not ok:
            raise urllib.error.URLError(f"redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _parse_duckduckgo_html(body: str, *, max_results: int) -> list[dict[str, str]]:
    links = _DDG_LINK_RE.findall(body)
    snippets = _DDG_SNIPPET_RE.findall(body)
    items: list[dict[str, str]] = []
    for idx, (href, raw_title) in enumerate(links[:max_results]):
        title = _strip_html(raw_title)[:180]
        snippet = _strip_html(snippets[idx])[:320] if idx < len(snippets) else ""
        url = html.unescape(href).strip()
        if "uddg=" in url:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if qs.get("uddg"):
                url = qs["uddg"][0]
        items.append({"title": title, "url": url[:260], "snippet": snippet})
    return items


def _parse_json_results(data: Any, *, max_results: int) -> list[dict[str, str]]:
    raw_items: list[Any] = []
    if isinstance(data, dict):
        for key in ("results", "items", "web_results", "data"):
            val = data.get(key)
            if isinstance(val, list):
                raw_items = val
                break
            if isinstance(val, dict):
                for sub_key in ("results", "items", "web_results"):
                    sub_val = val.get(sub_key)
                    if isinstance(sub_val, list):
                        raw_items = sub_val
                        break
                if raw_items:
                    break
    elif isinstance(data, list):
        raw_items = data
    out: list[dict[str, str]] = []
    for entry in raw_items[:max_results]:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or entry.get("name") or "").strip()[:180]
        url = str(entry.get("url") or entry.get("link") or "").strip()[:260]
        snippet = str(
            entry.get("content")
            or entry.get("snippet")
            or entry.get("summary")
            or entry.get("description")
            or ""
        ).strip()[:320]
        if title or snippet:
            out.append({"title": title, "url": url, "snippet": snippet})
    return out


def _parse_fetch_content(raw_body: str) -> tuple[str, str]:
    """Extract (title, markdown_body) from DeepSeek Fetch JSON or plain Markdown response."""
    text = raw_body.strip()
    if not text:
        return "", ""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return "", text
    if isinstance(parsed, dict):
        container: dict[str, Any] = parsed
        if isinstance(parsed.get("data"), dict):
            container = parsed["data"]
        title = str(container.get("title") or parsed.get("title") or "").strip()[:180]
        for key in ("markdown", "content", "text", "body"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return title, val.strip()
        for key in ("markdown", "content", "text", "body"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return title, val.strip()
    return "", text


class WebSearchTool(BaseTool):
    """Opt-in public read-only search and fetch for online-allowed competitions."""

    def __init__(
        self,
        *,
        provider: str = "duckduckgo_html",
        endpoint: str | None = None,
        fetch_endpoint: str | None = None,
        api_key_env: str | None = None,
        timeout_seconds: float = 12.0,
        allow_local_for_test: bool = False,
    ) -> None:
        self.provider = str(provider or "duckduckgo_html").strip()
        self.endpoint = (
            str(endpoint).strip()
            if endpoint
            else DEFAULT_ENDPOINTS.get(self.provider, DEFAULT_ENDPOINTS["duckduckgo_html"])
        )
        if fetch_endpoint:
            self.fetch_endpoint = str(fetch_endpoint).strip()
        elif self.provider == "deepseek" and endpoint and self.endpoint.rstrip("/").endswith("/search"):
            self.fetch_endpoint = self.endpoint.rstrip("/")[:-len("/search")] + "/fetch"
        else:
            self.fetch_endpoint = DEEPSEEK_FETCH_ENDPOINT
        self.api_key_env = str(api_key_env).strip() if api_key_env else None
        self.timeout_seconds = max(1.0, min(60.0, float(timeout_seconds)))
        self._allow_local_for_test = bool(allow_local_for_test)
        super().__init__(
            ToolSpec(
                tool_id="web.search",
                version="1",
                description=(
                    "可选只读公网技术检索（仅在允许联网的比赛中显式开启，advisory_only）："
                    "按组件名/版本号/文档关键词查询公开资料，或在 provider=deepseek 时用 fetch_url 读取单页公开文档。"
                    "严禁包含内网 IP、靶机或平台域名，结果不参与提旗。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "query": {
                            "type": "string",
                            "minLength": 2,
                            "maxLength": 200,
                            "description": "公开技术检索关键词",
                        },
                        "fetch_url": {
                            "type": "string",
                            "minLength": 8,
                            "maxLength": 500,
                            "description": "可选：仅 provider=deepseek 时读取单个公开技术文档 URL（返回 Markdown 摘要）",
                        },
                        "max_results": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 8,
                            "default": 5,
                        },
                    },
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["public_reference"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=int(self.timeout_seconds) + 2,
                max_output_bytes=MAX_RESULT_CHARS + 512,
                max_preview_bytes=MAX_RESULT_CHARS,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(retryable=True, max_retries=1),
                requires_authorization=False,
                sandbox_profile="public-readonly",
                contract_test_ref="tests/contracts/test_web_search.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        query = str(args.get("query") or "").strip()
        fetch_url = str(args.get("fetch_url") or "").strip()
        max_results = max(1, min(8, int(args.get("max_results", 5) or 5)))

        forbidden_hosts = _forbidden_hosts_from_ctx(ctx)
        if fetch_url:
            return self._execute_fetch(
                fetch_url=fetch_url,
                forbidden_hosts=forbidden_hosts,
                action_id=action_id,
                started=started,
                ctx=ctx,
            )

        q_ok, q_reason = validate_query(query, forbidden_hosts=forbidden_hosts)
        if not q_ok:
            return self._error(
                action_id,
                code="query_rejected",
                message=q_reason,
                started_at=started,
            )

        ep_ok, ep_reason = validate_public_endpoint(
            self.endpoint,
            forbidden_hosts=forbidden_hosts,
            allow_local_for_test=self._allow_local_for_test,
        )
        if not ep_ok:
            return self._error(
                action_id,
                code="endpoint_blocked",
                message=ep_reason,
                started_at=started,
            )

        headers = {"User-Agent": "ctf-agent-web-search/1.0"}
        data_bytes: bytes | None = None
        req_url = self.endpoint

        if self.provider == "deepseek":
            key_env = self.api_key_env or "CTF_MODEL_API_KEY"
            api_key = os.environ.get(key_env, "").strip()
            if not api_key:
                return self._error(
                    action_id,
                    code="missing_api_key",
                    message=f"search API key env is unset: {key_env}",
                    started_at=started,
                )
            headers["Authorization"] = f"Bearer {api_key}"
            headers["Content-Type"] = "application/json"
            data_bytes = json.dumps(
                {
                    "query": query,
                    "max_results": max_results,
                }
            ).encode("utf-8")
        elif self.provider == "tavily":
            api_key = os.environ.get(self.api_key_env or "TAVILY_API_KEY", "").strip()
            if not api_key:
                return self._error(
                    action_id,
                    code="missing_api_key",
                    message=f"search API key env is unset: {self.api_key_env or 'TAVILY_API_KEY'}",
                    started_at=started,
                )
            headers["Content-Type"] = "application/json"
            data_bytes = json.dumps(
                {
                    "api_key": api_key,
                    "query": query,
                    "max_results": max_results,
                    "search_depth": "basic",
                }
            ).encode("utf-8")
        elif self.provider == "custom_json":
            sep = "&" if "?" in self.endpoint else "?"
            req_url = f"{self.endpoint}{sep}q={urllib.parse.quote_plus(query)}&limit={max_results}"
            if self.api_key_env:
                token = os.environ.get(self.api_key_env, "").strip()
                if token:
                    headers["Authorization"] = f"Bearer {token}"
        else:
            # duckduckgo_html default
            sep = "&" if "?" in self.endpoint else "?"
            req_url = f"{self.endpoint}{sep}q={urllib.parse.quote_plus(query)}"

        raw_body, err = self._perform_http(
            req_url=req_url,
            data_bytes=data_bytes,
            headers=headers,
            forbidden_hosts=forbidden_hosts,
            action_id=action_id,
            started=started,
        )
        if err is not None:
            return err

        if self.provider in {"deepseek", "tavily", "custom_json"}:
            try:
                parsed = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                return self._error(
                    action_id,
                    code="invalid_search_response",
                    message=f"search endpoint returned non-JSON response: {exc}",
                    started_at=started,
                )
            results = _parse_json_results(parsed, max_results=max_results)
        else:
            results = _parse_duckduckgo_html(raw_body, max_results=max_results)

        lines = [f"[web.search advisory_only] query={query!r} hits={len(results)}"]
        for i, item in enumerate(results, 1):
            lines.append(f"{i}. {redact_text(item['title'])}")
            if item["url"]:
                lines.append(f"   url: {redact_text(item['url'])}")
            if item["snippet"]:
                lines.append(f"   {redact_text(item['snippet'])}")
        if not results:
            lines.append("(no public results parsed)")
        full_text = "\n".join(lines)
        rendered = full_text[:MAX_RESULT_CHARS]
        encoded = rendered.encode("utf-8")
        ref = self._write_artifact(
            ctx,
            encoded,
            media_type="text/plain",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=len(full_text) > MAX_RESULT_CHARS,
        )
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=rendered,
            artifact_refs=[ref],
            metadata={
                "advisory_only": True,
                "mode": "search",
                "query": query,
                "result_count": len(results),
                "provider": self.provider,
            },
            raw_complete=not (len(full_text) > MAX_RESULT_CHARS),
        )

    def _execute_fetch(
        self,
        *,
        fetch_url: str,
        forbidden_hosts: set[str],
        action_id: str,
        started: Any,
        ctx: ToolContext,
    ) -> ToolResult:
        if self.provider != "deepseek":
            return self._error(
                action_id,
                code="fetch_unsupported",
                message=f"fetch_url requires web_search_provider='deepseek' (current: {self.provider})",
                started_at=started,
            )
        u_ok, u_reason = validate_public_fetch_url(
            fetch_url,
            forbidden_hosts=forbidden_hosts,
            skip_dns_for_test=self._allow_local_for_test,
        )
        if not u_ok:
            return self._error(
                action_id,
                code="fetch_url_blocked",
                message=u_reason,
                started_at=started,
            )
        ep_ok, ep_reason = validate_public_endpoint(
            self.fetch_endpoint,
            forbidden_hosts=forbidden_hosts,
            allow_local_for_test=self._allow_local_for_test,
        )
        if not ep_ok:
            return self._error(
                action_id,
                code="endpoint_blocked",
                message=ep_reason,
                started_at=started,
            )
        key_env = self.api_key_env or "CTF_MODEL_API_KEY"
        api_key = os.environ.get(key_env, "").strip()
        if not api_key:
            return self._error(
                action_id,
                code="missing_api_key",
                message=f"search API key env is unset: {key_env}",
                started_at=started,
            )
        headers = {
            "User-Agent": "ctf-agent-web-search/1.0",
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        data_bytes = json.dumps({"url": fetch_url}).encode("utf-8")
        raw_body, err = self._perform_http(
            req_url=self.fetch_endpoint,
            data_bytes=data_bytes,
            headers=headers,
            forbidden_hosts=forbidden_hosts,
            action_id=action_id,
            started=started,
        )
        if err is not None:
            return err
        title, body = _parse_fetch_content(raw_body)
        lines = [f"[web.search fetch advisory_only] url={redact_text(fetch_url)}"]
        if title:
            lines.append(f"title: {redact_text(title)}")
        lines.append(redact_text(body) if body else "(empty public page content)")
        full_text = "\n".join(lines)
        rendered = full_text[:MAX_RESULT_CHARS]
        encoded = rendered.encode("utf-8")
        ref = self._write_artifact(
            ctx,
            encoded,
            media_type="text/plain",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=len(full_text) > MAX_RESULT_CHARS,
        )
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=rendered,
            artifact_refs=[ref],
            metadata={
                "advisory_only": True,
                "mode": "fetch",
                "fetch_url": fetch_url,
                "provider": self.provider,
            },
            raw_complete=not (len(full_text) > MAX_RESULT_CHARS),
        )

    def _perform_http(
        self,
        *,
        req_url: str,
        data_bytes: bytes | None,
        headers: dict[str, str],
        forbidden_hosts: set[str],
        action_id: str,
        started: Any,
    ) -> tuple[str, ToolResult | None]:
        opener = urllib.request.build_opener(
            _SafeRedirectHandler(
                forbidden_hosts=forbidden_hosts,
                allow_local_for_test=self._allow_local_for_test,
            )
        )
        req = urllib.request.Request(req_url, data=data_bytes, headers=headers)
        try:
            with opener.open(req, timeout=self.timeout_seconds) as resp:
                return resp.read(262_144).decode("utf-8", errors="replace"), None
        except TimeoutError:
            return "", self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="search_timeout",
                message="public web search timed out",
                started_at=started,
            )
        except urllib.error.URLError as exc:
            reason = str(exc.reason or exc)
            if "redirect blocked" in reason:
                return "", self._error(
                    action_id,
                    code="redirect_blocked",
                    message=reason,
                    started_at=started,
                )
            return "", self._error(
                action_id,
                code="search_network_error",
                message=redact_text(f"web search failed: {reason}")[:240],
                started_at=started,
            )
        except Exception as exc:
            return "", self._error(
                action_id,
                code="search_error",
                message=redact_text(f"web search failed: {exc}")[:240],
                started_at=started,
            )
