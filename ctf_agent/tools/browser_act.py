"""Authorized headless-browser capability (Playwright).

The browser is optional: if Playwright/Chromium is not installed the tool
returns a structured ``browser_unavailable`` error and the rest of the agent
continues.  Every routed request is checked by ``ScopeChecker``; denied
requests are aborted.  Authorized request/response bytes are archived as
``TARGET_DIRECT`` artifacts and summarized as wire transactions, so browser
traffic has the same evidence and deterministic flag-extraction rules as
``http.request`` and ``workbench.run``.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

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
from ..graph.wire import build_wire_transaction_from_http
from ..jsonutil import sha256_hex
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import BaseTool, ToolContext

_MAX_TX_PER_SESSION = 256
_MAX_TX_PER_ACTION = 64
_MAX_BODY_BYTES = 1_048_576
_MAX_DOM_CHARS = 6000


class BrowserUnavailable(RuntimeError):
    pass


def _default_playwright_loader() -> Any:
    from playwright.sync_api import sync_playwright  # type: ignore

    return sync_playwright


@dataclass
class _BrowserSession:
    key: str
    playwright: Any
    browser: Any
    context: Any
    page: Any
    lock: threading.RLock = field(default_factory=threading.RLock)
    transactions: list[dict[str, Any]] = field(default_factory=list)
    tx_by_action: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    artifacts_by_action: dict[str, list[Any]] = field(default_factory=dict)
    denied: list[dict[str, str]] = field(default_factory=list)
    poll_index: int = 0

    def close(self) -> None:
        for item in (self.page, self.context, self.browser, self.playwright):
            try:
                if item is not None:
                    item.close() if item is not self.playwright else item.stop()
            except Exception:
                pass


class BrowserActTool(BaseTool):
    def __init__(self, *, playwright_loader: Callable[[], Any] | None = None) -> None:
        super().__init__(
            ToolSpec(
                tool_id="browser.act",
                version="1",
                description=(
                    "受授权的无头浏览器（Playwright Chromium）。支持 goto/click/fill/submit/eval_js/wait/"
                    "dom_summary/storage/network_log/close。每个路由请求都经 ScopeChecker 校验，"
                    "被拒请求直接 abort；授权的请求/响应完整归档为 TARGET_DIRECT，并产出 wire_transactions。"
                    "Playwright 不可用时返回 browser_unavailable，不影响其他工具。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "goto",
                                "click",
                                "fill",
                                "submit",
                                "eval_js",
                                "wait",
                                "dom_summary",
                                "storage",
                                "network_log",
                                "close",
                            ],
                        },
                        "url": {"type": "string", "maxLength": 2048},
                        "selector": {"type": "string", "maxLength": 500},
                        "text": {"type": "string", "maxLength": 20000},
                        "script": {"type": "string", "maxLength": 12000},
                        "ms": {"type": "integer", "minimum": 0, "maximum": 60000},
                        "session": {"type": "string", "maxLength": 80},
                        "max_items": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                    "required": ["action"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string"},
                        "url": {"type": "string"},
                        "summary": {"type": "object"},
                    },
                    "required": ["action"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_v4_tools.py",
            )
        )
        self._loader = playwright_loader or _default_playwright_loader
        self._sessions: dict[str, _BrowserSession] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    def _session_key(self, ctx: ToolContext, args: dict[str, Any]) -> str:
        worker = str(ctx.options.get("worker_id") or "default")
        name = str(args.get("session") or "default")
        return f"{ctx.run_id}:{worker}:{name}"

    def _get_session(self, ctx: ToolContext, args: dict[str, Any]) -> _BrowserSession:
        key = self._session_key(ctx, args)
        with self._lock:
            session = self._sessions.get(key)
            if session is not None:
                return session
            try:
                loader = self._loader()
                playwright = loader().start()
                launch_args = ["--no-sandbox", "--disable-dev-shm-usage"]
                try:
                    # Playwright >=1.49 defaults headless=True to the headless
                    # shell; channel="chromium" uses the full browser installed
                    # by ``playwright install chromium --no-shell``.
                    browser = playwright.chromium.launch(
                        headless=True, channel="chromium", args=launch_args
                    )
                except Exception:
                    browser = playwright.chromium.launch(
                        headless=True, args=launch_args
                    )
                context = browser.new_context(
                    ignore_https_errors=bool(ctx.scope.allow_insecure_tls),
                    user_agent=(
                        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
                    ),
                )
                page = context.new_page()
                session = _BrowserSession(
                    key=key,
                    playwright=playwright,
                    browser=browser,
                    context=context,
                    page=page,
                )
                action_id = str(ctx.options.get("action_id") or "")
                context.route("**/*", self._make_route_handler(ctx, session, action_id))
                self._sessions[key] = session
                return session
            except BrowserUnavailable:
                raise
            except Exception as exc:
                raise BrowserUnavailable(str(exc)) from exc

    def _make_route_handler(self, ctx: ToolContext, session: _BrowserSession, action_id: str):
        def handler(route: Any) -> None:
            try:
                request = route.request
                url = str(request.url)
                ok, reason = ctx.scope_checker.check_url(url, ctx.scope)
                if not ok:
                    session.denied.append({"url": redact_text(url)[:240], "reason": str(reason)[:120]})
                    try:
                        route.abort()
                    except Exception:
                        pass
                    return
                body = b""
                try:
                    body = request.post_data_buffer or b""
                except Exception:
                    body = b""
                if len(body) > _MAX_BODY_BYTES:
                    body = body[:_MAX_BODY_BYTES]
                response = route.fetch(timeout=30000)
                response_body = b""
                try:
                    response_body = response.body()
                except Exception:
                    response_body = b""
                if len(response_body) > _MAX_BODY_BYTES:
                    response_body = response_body[:_MAX_BODY_BYTES]
                request_headers = {str(k): str(v) for k, v in request.headers.items()}
                response_headers = {str(k): str(v) for k, v in response.headers.items()}
                up_raw = self._raw_request(request.method, url, request_headers, body)
                down_raw = self._raw_response(response.status, url, response_headers, response_body)
                up_ref = self._write_artifact(
                    ctx,
                    up_raw,
                    media_type="application/http-request",
                    observation_source=ObservationSource.TARGET_DIRECT,
                    source_action_id=action_id or None,
                    max_output_bytes=self.spec().max_output_bytes,
                )
                down_ref = self._write_artifact(
                    ctx,
                    down_raw,
                    media_type=str(response_headers.get("content-type") or "application/octet-stream"),
                    observation_source=ObservationSource.TARGET_DIRECT,
                    source_action_id=action_id or None,
                    max_output_bytes=self.spec().max_output_bytes,
                )
                tx = build_wire_transaction_from_http(
                    method=request.method,
                    url=url,
                    request_headers=request_headers,
                    request_body=body,
                    status_code=int(response.status),
                    response_headers=response_headers,
                    response_body=response_body,
                    artifact_id=down_ref.artifact_id,
                    source="browser_act",
                )
                tx.up_artifact_id = up_ref.artifact_id
                tx_dict = tx.to_dict()
                with session.lock:
                    session.transactions.append(tx_dict)
                    if len(session.transactions) > _MAX_TX_PER_SESSION:
                        del session.transactions[: len(session.transactions) - _MAX_TX_PER_SESSION]
                    session.tx_by_action.setdefault(action_id, []).append(tx_dict)
                    session.artifacts_by_action.setdefault(action_id, []).extend([up_ref, down_ref])
                route.fulfill(response=response)
            except Exception:
                try:
                    route.abort()
                except Exception:
                    pass

        return handler

    @staticmethod
    def _raw_request(method: str, url: str, headers: dict[str, str], body: bytes) -> bytes:
        sp = urlsplit(url)
        path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        lines = [f"{method} {path} HTTP/1.1"]
        for key, value in headers.items():
            if key.lower() in {"host", "content-length"}:
                continue
            lines.append(f"{key}: {value}")
        lines.append(f"Host: {sp.hostname or ''}")
        lines.append(f"Content-Length: {len(body)}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + body

    @staticmethod
    def _raw_response(status: int, url: str, headers: dict[str, str], body: bytes) -> bytes:
        lines = [f"HTTP/1.1 {int(status)}"]
        for key, value in headers.items():
            if key.lower() in {"content-length", "transfer-encoding"}:
                continue
            lines.append(f"{key}: {value}")
        lines.append(f"Content-Length: {len(body)}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + body

    def _dom_summary(self, session: _BrowserSession, max_items: int) -> dict[str, Any]:
        script = """
        (() => {
          const lim = %d;
          const forms = Array.from(document.forms).slice(0, 20).map(f => ({
            action: f.action || '', method: (f.method || 'GET').toUpperCase(),
            fields: Array.from(f.elements).map(e => e.name).filter(Boolean).slice(0, 40)
          }));
          const links = Array.from(document.querySelectorAll('a[href]'))
            .map(a => a.href).slice(0, lim);
          const scripts = Array.from(document.querySelectorAll('script[src]'))
            .map(s => s.src).slice(0, 50);
          const inputs = Array.from(document.querySelectorAll('input,textarea,select'))
            .slice(0, 80).map(e => ({name: e.name || '', type: e.type || e.tagName}));
          return {
            title: document.title || '', url: location.href,
            forms, links, scripts, inputs,
            text: document.body ? document.body.innerText.slice(0, 4000) : ''
          };
        })()
        """ % max(1, min(100, max_items))
        try:
            data = session.page.evaluate(script)
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        return data

    def _storage(self, session: _BrowserSession) -> dict[str, Any]:
        cookies = []
        try:
            for item in session.context.cookies():
                cookies.append(
                    {
                        "name": str(item.get("name") or "")[:80],
                        "domain": str(item.get("domain") or "")[:120],
                        "path": str(item.get("path") or "/")[:120],
                        "http_only": bool(item.get("httpOnly")),
                        "secure": bool(item.get("secure")),
                    }
                )
        except Exception:
            pass
        local = {}
        try:
            local = session.page.evaluate(
                "(() => { const o={}; for (let i=0;i<localStorage.length;i++){const k=localStorage.key(i); o[k]=(localStorage.getItem(k)||'').length;} return o; })()"
            )
        except Exception:
            local = {}
        return {"cookies": cookies[:40], "local_storage_keys": local if isinstance(local, dict) else {}}

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        action = str(args.get("action") or "").strip().lower()
        if not action:
            return self._error(action_id, code="invalid_arguments", message="action required", started_at=started)
        if action == "close":
            key = self._session_key(ctx, args)
            with self._lock:
                session = self._sessions.pop(key, None)
            if session is not None:
                session.close()
            return self._ok(action_id, started, {"action": "close", "closed": bool(session)})
        if action == "network_log":
            session = self._sessions.get(self._session_key(ctx, args))
            if session is None:
                return self._error(action_id, code="no_session", message="browser session not started", started_at=started)
            with session.lock:
                extra_refs = [ref for refs in session.artifacts_by_action.values() for ref in refs]
                session.artifacts_by_action.clear()
                extra_wire = list(session.transactions)
            return self._ok(
                action_id,
                started,
                {
                    "action": action,
                    "transactions": self._tx_view(session),
                    "denied": session.denied[-20:],
                },
                extra_refs=extra_refs,
                extra_wire=extra_wire,
            )
        try:
            session = self._get_session(ctx, args)
        except BrowserUnavailable as exc:
            return self._error(
                action_id,
                code="browser_unavailable",
                message=f"Playwright/Chromium unavailable: {exc}",
                started_at=started,
            )
        try:
            with session.lock:
                page = session.page
                if action == "goto":
                    url = str(args.get("url") or "").strip()
                    if not url:
                        return self._error(action_id, code="invalid_arguments", message="url required", started_at=started)
                    ok, reason = ctx.scope_checker.check_url(url, ctx.scope)
                    if not ok:
                        return self._error(action_id, code="scope_rejected", message=str(reason), started_at=started)
                    page.goto(url, wait_until="domcontentloaded", timeout=30000)
                    if int(args.get("ms") or 0) > 0:
                        page.wait_for_timeout(min(60000, int(args["ms"])))
                elif action == "click":
                    selector = str(args.get("selector") or "").strip()
                    if not selector:
                        return self._error(action_id, code="invalid_arguments", message="selector required", started_at=started)
                    page.click(selector, timeout=15000)
                elif action == "fill":
                    selector = str(args.get("selector") or "").strip()
                    if not selector:
                        return self._error(action_id, code="invalid_arguments", message="selector required", started_at=started)
                    page.fill(selector, str(args.get("text") or ""), timeout=15000)
                elif action == "submit":
                    selector = str(args.get("selector") or "").strip()
                    if selector:
                        page.press(selector, "Enter", timeout=15000)
                    else:
                        page.evaluate("() => { const f=document.querySelector('form'); if(f) f.submit(); }")
                elif action == "eval_js":
                    script = str(args.get("script") or "").strip()
                    if not script:
                        return self._error(action_id, code="invalid_arguments", message="script required", started_at=started)
                    result = page.evaluate(script)
                    return self._ok(
                        action_id,
                        started,
                        {"action": action, "result": _bounded_json(result)},
                    )
                elif action == "wait":
                    page.wait_for_timeout(min(60000, max(0, int(args.get("ms") or 0))))
                elif action == "dom_summary":
                    summary = self._dom_summary(session, int(args.get("max_items") or 60))
                    return self._ok(action_id, started, {"action": action, "summary": summary}, session=session, include_action_wire=True)
                elif action == "storage":
                    return self._ok(action_id, started, {"action": action, "storage": self._storage(session)}, session=session, include_action_wire=True)
                else:
                    return self._error(action_id, code="invalid_action", message=f"unknown action: {action}", started_at=started)
                summary = self._dom_summary(session, int(args.get("max_items") or 60))
                return self._ok(
                    action_id,
                    started,
                    {
                        "action": action,
                        "url": str(getattr(page, "url", "") or ""),
                        "summary": summary,
                    },
                    session=session,
                    include_action_wire=True,
                )
        except Exception as exc:
            return self._error(
                action_id,
                code="browser_error",
                message=redact_text(str(exc)),
                started_at=started,
            )

    def close_all(self, run_id: str) -> int:
        """Force-close all browser sessions for a run (run-end safety net)."""
        with self._lock:
            keys = [key for key in self._sessions if key.startswith(f"{run_id}:")]
            sessions = [self._sessions.pop(key) for key in keys]
        for session in sessions:
            try:
                session.close()
            except Exception:
                pass
        return len(sessions)

    def _tx_view(self, session: _BrowserSession) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in session.transactions[:_MAX_TX_PER_ACTION]:
            out.append(
                {
                    "method": item.get("method"),
                    "path": item.get("raw_path"),
                    "normalized_path": item.get("normalized_path"),
                    "status": item.get("status_code"),
                    "length": item.get("body_length"),
                    "hash": item.get("body_sha256"),
                    "query_keys": item.get("query_keys"),
                    "body_keys": item.get("body_keys"),
                    "categories": item.get("test_categories"),
                    "technologies": item.get("technologies"),
                    "errors": item.get("error_indicators"),
                    "artifact_id": item.get("down_artifact_id"),
                    "up_artifact_id": item.get("up_artifact_id"),
                }
            )
        return out

    def _ok(
        self,
        action_id: str,
        started: Any,
        payload: dict[str, Any],
        *,
        session: _BrowserSession | None = None,
        include_action_wire: bool = False,
        extra_refs: list[Any] | None = None,
        extra_wire: list[dict[str, Any]] | None = None,
    ) -> ToolResult:
        refs: list[Any] = list(extra_refs or [])
        wire: list[dict[str, Any]] = list(extra_wire or [])
        if session is not None:
            with session.lock:
                refs = list(session.artifacts_by_action.get(action_id) or [])
                if include_action_wire:
                    wire = list(session.tx_by_action.get(action_id) or [])
                if include_action_wire:
                    session.tx_by_action.pop(action_id, None)
                    session.artifacts_by_action.pop(action_id, None)
        if not wire:
            wire = _collect_tx(payload)
        preview = json.dumps(payload, ensure_ascii=False)
        if len(preview) > self.spec().max_preview_bytes:
            preview = preview[: self.spec().max_preview_bytes - 1] + "…"
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=refs[-64:],
            metadata={"browser": payload, "wire_transactions": wire[-_MAX_TX_PER_ACTION:]},
            raw_complete=all(bool(getattr(ref, "raw_complete", False)) for ref in refs) if refs else True,
        )


def _collect_tx(payload: dict[str, Any]) -> list[dict[str, Any]]:
    tx = payload.get("transactions")
    return tx if isinstance(tx, list) else []


def _bounded_json(value: Any, limit: int = 6000) -> Any:
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(value)
    if len(text) <= limit:
        return value
    return text[:limit] + "…"
