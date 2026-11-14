"""Deterministic surface extraction from an artifact (HTML, JS, JSON)."""
from __future__ import annotations

import json
import re
from typing import Any, Iterable
from urllib.parse import urljoin, urlsplit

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
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


_URL_RE = re.compile(r"""https?://[^\s"'<>()\\]+""", re.I)
_PATH_RE = re.compile(r"""(?<![\w.-])(/[A-Za-z0-9_./?=&%:-]{2,})""")
_HOST_PORT_RE = re.compile(
    r"""\b((?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+):(\d{1,5})\b"""
)
_HTML_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|data-url|data-endpoint)\s*=\s*["']([^"'#\s]+)""",
    re.I,
)
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|XMLHttpRequest\.open)\s*\(\s*['"`]([^'"`\s]+)""",
    re.I,
)
_BAD_PREFIXES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "#")
_STATIC_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".map",
)


def _clean(value: str) -> str:
    return value.strip().strip("'\"").rstrip(".,;)")


def _is_interesting_path(value: str) -> bool:
    path = urlsplit(value).path.lower()
    if not path or path == "/":
        return False
    return not path.endswith(_STATIC_EXTENSIONS)


def _iter_strings(value: Any, depth: int = 0) -> Iterable[str]:
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item, depth + 1)


class SurfaceExtractTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="surface.extract",
                planning={"purpose": "surface-extraction", "consumes": ["endpoint", "loot"],
                          "produces": "endpoint", "requires_artifact": True},
                version="1",
                description=(
                    "从 HTML/JS/JSON artifact 中确定性提取 endpoint、host 和 "
                    "host:port 服务，用于把结构化响应变成可推进的 surface 事实"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "base_url": {"type": "string", "pattern": "^https?://"},
                        "max_items": {"type": "integer", "minimum": 1, "maximum": 300},
                    },
                    "required": ["artifact_id"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "endpoints": {"type": "array"},
                        "hosts": {"type": "array"},
                        "services": {"type": "array"},
                        "count": {"type": "integer"},
                    },
                    "required": ["endpoints", "hosts", "services"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.ARTIFACT_REF,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=262144,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=True, max_retries=1, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        artifact_id = str(args["artifact_id"])
        base_url = str(args.get("base_url") or "")
        max_items = max(1, min(int(args.get("max_items", 100)), 300))
        try:
            data = ctx.artifact_reader.read(artifact_id, 0, 1_000_000)
            ref = ctx.artifact_reader.get_ref(artifact_id)
        except Exception as exc:
            return self._error(
                action_id,
                code="artifact_access_error",
                message=str(exc),
                started_at=started,
            )
        text = data.decode("utf-8", errors="replace")

        endpoints: list[str] = []
        hosts: list[str] = []
        services: list[dict[str, Any]] = []
        seen_endpoints: set[str] = set()
        seen_hosts: set[str] = set()
        seen_services: set[tuple[str, int]] = set()

        def add_endpoint(value: str) -> None:
            value = _clean(value)
            if not value or value.lower().startswith(_BAD_PREFIXES):
                return
            if base_url:
                value = urljoin(base_url, value)
            if not (value.startswith("http://") or value.startswith("https://")):
                return
            if not _is_interesting_path(value):
                return
            if value in seen_endpoints:
                return
            seen_endpoints.add(value)
            endpoints.append(value)

        def add_host(value: str) -> None:
            value = _clean(value).lower().strip(".")
            if not value or not re.match(r"^[a-z0-9.-]+$", value):
                return
            if value in {"localhost", "127.0.0.1"} or "." in value or "-" in value:
                if value not in seen_hosts:
                    seen_hosts.add(value)
                    hosts.append(value)

        # JSON bodies: walk string values so structured service lists become
        # host/service facts instead of staying buried in prose.
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
        if parsed is not None:
            for value in _iter_strings(parsed):
                for match in _URL_RE.finditer(value):
                    add_endpoint(match.group(0))
                for match in _HOST_PORT_RE.finditer(value):
                    host, port = match.group(1).lower(), int(match.group(2))
                    if host not in seen_hosts:
                        seen_hosts.add(host)
                        hosts.append(host)
                    if 0 < port < 65536 and (host, port) not in seen_services:
                        seen_services.add((host, port))
                        services.append({"host": host, "port": port})

            def walk(node: Any, depth: int = 0) -> None:
                if depth > 8:
                    return
                if isinstance(node, dict):
                    host = node.get("host") or node.get("hostname")
                    port = node.get("port")
                    if isinstance(host, str) and re.match(
                        r"^[A-Za-z0-9._-]+$", host.strip()
                    ):
                        value = host.strip().lower()
                        if value not in seen_hosts:
                            seen_hosts.add(value)
                            hosts.append(value)
                        if isinstance(port, int) and 0 < port < 65536:
                            if (value, port) not in seen_services:
                                seen_services.add((value, port))
                                services.append({"host": value, "port": port})
                    for item in node.values():
                        walk(item, depth + 1)
                elif isinstance(node, list):
                    for item in node:
                        walk(item, depth + 1)

            walk(parsed)

        for pattern in (_URL_RE, _HTML_ATTR_RE, _JS_CALL_RE):
            for match in pattern.finditer(text):
                add_endpoint(match.group(1) if pattern is not _URL_RE else match.group(0))
        for match in _PATH_RE.finditer(text):
            add_endpoint(match.group(1))
        for match in _HOST_PORT_RE.finditer(text):
            host, port = match.group(1).lower(), int(match.group(2))
            if host not in seen_hosts:
                seen_hosts.add(host)
                hosts.append(host)
            if 0 < port < 65536 and (host, port) not in seen_services:
                seen_services.add((host, port))
                services.append({"host": host, "port": port})

        endpoints = endpoints[:max_items]
        hosts = hosts[:max_items]
        services = services[:max_items]
        payload = {
            "artifact_id": artifact_id,
            "parent_source": ref.observation_source.value,
            "base_url": base_url or None,
            "endpoints": endpoints,
            "hosts": hosts,
            "services": services,
            "count": len(endpoints) + len(hosts) + len(services),
        }
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        result_ref = self._write_artifact(
            ctx,
            payload_bytes,
            media_type="application/json",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=payload_bytes.decode("utf-8")[: self.spec().max_preview_bytes],
            artifact_refs=[result_ref],
            metadata=payload,
            raw_complete=result_ref.raw_complete,
        )
