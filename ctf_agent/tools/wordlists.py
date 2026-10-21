"""Read-only access to small curated local wordlists."""
from __future__ import annotations

import json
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


DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "wordlists"


class WordlistTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="wordlist.read",
                version="1",
                description="读取内置本地字典（路径/参数/用户名/口令/LFI/SQLi/SSTI/JWT/上传扩展名）；不要手写候选小表",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "name": {"type": "string", "minLength": 1},
                        "offset": {"type": "integer", "minimum": 0},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                    },
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "name": {"type": ["string", "null"]},
                        "words": {"type": "array"},
                        "total": {"type": "integer"},
                        "available": {"type": "array"},
                    },
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=131072,
                max_preview_bytes=16384,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def _available(self) -> dict[str, int]:
        result: dict[str, int] = {}
        if not DATA_DIR.is_dir():
            return result
        for path in sorted(DATA_DIR.glob("*.txt")):
            try:
                result[path.stem] = sum(
                    1
                    for line in path.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")
                )
            except OSError:
                continue
        return result

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        available = self._available()
        name = args.get("name")
        if not name:
            payload = {"name": None, "words": [], "total": 0, "available": sorted(available)}
            return self._result(action_id, started, payload)
        name = str(name).strip()
        if name.endswith(".txt"):
            name = name[:-4]
        if "/" in name or "\\" in name or name not in available:
            return self._error(
                action_id,
                code="wordlist_not_found",
                message=f"unknown wordlist: {name}; available: {sorted(available)}",
                started_at=started,
            )
        offset = max(0, int(args.get("offset", 0)))
        limit = max(1, min(int(args.get("limit", 100)), 1000))
        path = DATA_DIR / f"{name}.txt"
        words = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        payload = {
            "name": name,
            "words": words[offset : offset + limit],
            "total": len(words),
            "offset": offset,
            "available": sorted(available),
        }
        return self._result(action_id, started, payload)

    def _result(self, action_id: str, started, payload: dict[str, Any]) -> ToolResult:
        preview = json.dumps(payload, ensure_ascii=False)[: self.spec().max_preview_bytes]
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=0,
            preview=preview,
            artifact_refs=[],
            metadata=payload,
            raw_complete=False,
        )
