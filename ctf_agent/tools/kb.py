"""Offline methodology knowledge base (read-only)."""
from __future__ import annotations

import json
import re
from pathlib import Path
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
from ..timeutil import utc_now
from .base import BaseTool, ToolContext

_KB_ROOT = Path(__file__).resolve().parents[2] / "kb"
_MAX_FILE_BYTES = 262144


def _kb_root() -> Path:
    return _KB_ROOT


def _entries() -> list[dict[str, Any]]:
    root = _kb_root()
    if not root.exists():
        return []
    entries = []
    for path in sorted(root.rglob("*.md")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        title = ""
        tags: list[str] = []
        for line in text.splitlines()[:20]:
            if line.startswith("# ") and not title:
                title = line[2:].strip()
            match = re.match(r"(?:tags|标签)\s*[:：]\s*(.+)", line, re.I)
            if match:
                tags = [item.strip() for item in re.split(r"[,，\s]+", match.group(1)) if item.strip()]
        entries.append(
            {
                "id": path.relative_to(root).with_suffix("").as_posix(),
                "path": str(path),
                "title": title or path.stem,
                "tags": tags,
                "text": text[:_MAX_FILE_BYTES],
            }
        )
    return entries


class KbSearchTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="kb.search",
                version="1",
                description=(
                    "检索本地离线方法论知识库（通用 HTTP/认证/SSRF 等打法），"
                    "只返回条目摘要；需要完整内容时用 kb.read"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "query": {"type": "string", "minLength": 1, "maxLength": 200},
                        "tag": {"type": "string", "maxLength": 64},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 10},
                    },
                    "required": ["query"],
                },
                output_schema={
                    "type": "object",
                    "properties": {"entries": {"type": "array"}},
                    "required": ["entries"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=262144,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        query = str(args.get("query") or "").strip().lower()
        tag = str(args.get("tag") or "").strip().lower()
        limit = max(1, min(int(args.get("limit", 5)), 10))
        terms = [term for term in re.split(r"[\s,，]+", query) if term]
        scored = []
        for entry in _entries():
            if tag and tag not in {item.lower() for item in entry["tags"]}:
                continue
            haystack = (entry["title"] + "\n" + entry["text"]).lower()
            score = sum(haystack.count(term) for term in terms)
            if score <= 0:
                continue
            snippet_at = haystack.find(terms[0]) if terms else 0
            snippet = entry["text"][max(0, snippet_at - 120) : snippet_at + 400]
            scored.append(
                (
                    score,
                    {
                        "id": entry["id"],
                        "title": entry["title"],
                        "tags": entry["tags"],
                        "snippet": snippet.strip(),
                    },
                )
            )
        scored.sort(key=lambda item: (-item[0], item[1]["id"]))
        entries = [item[1] for item in scored[:limit]]
        payload = {"query": query, "tag": tag or None, "entries": entries}
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ref = self._write_artifact(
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
            artifact_refs=[ref],
            metadata=payload,
            raw_complete=ref.raw_complete,
        )


class KbReadTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="kb.read",
                version="1",
                description="读取本地知识库条目的完整内容（按 kb.search 返回的 id）",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"id": {"type": "string", "minLength": 1}},
                    "required": ["id"],
                },
                output_schema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["id", "content"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=262144,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=False
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        entry_id = str(args.get("id") or "").strip()
        root = _kb_root().resolve()
        candidate = (root / f"{entry_id}.md").resolve()
        if root not in candidate.parents or not candidate.is_file():
            return self._error(
                action_id,
                code="unknown_entry",
                message=f"unknown kb entry: {entry_id}",
                started_at=started,
            )
        try:
            content = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return self._error(
                action_id,
                code="kb_read_error",
                message=str(exc),
                started_at=started,
            )
        payload = {"id": entry_id, "content": content[:20000]}
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ref = self._write_artifact(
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
            artifact_refs=[ref],
            metadata=payload,
            raw_complete=ref.raw_complete,
        )
