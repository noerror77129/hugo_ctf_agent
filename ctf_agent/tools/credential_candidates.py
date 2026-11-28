"""Build a bounded credential-candidate artifact from local wordlists/loot.

``credential.test`` deliberately reads candidates from an artifact rather than
plaintext tool arguments.  This tool bridges curated wordlists and target-side
username lists into that artifact without putting passwords in the model's
arguments or preview.
"""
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
from .credential_test import (
    _dedupe_pairs,
    _parse_passwords,
    _parse_usernames,
)
from .wordlists import DATA_DIR


class CredentialCandidatesTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="credential.candidates",
                planning={
                    "purpose": "credential-candidates",
                    "consumes": ["loot", "credential"],
                    "produces": "credential",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "把用户名列表/artifact 与口令字典/artifact 合成有界 credential "
                    "artifact（user:pass JSON），供 credential.test 使用；口令只写入"
                    "artifact，不进入参数或预览。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "usernames": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 100,
                        },
                        "usernames_artifact_id": {"type": "string"},
                        "username_wordlist": {"type": "string"},
                        "password_artifact_id": {"type": "string"},
                        "password_wordlist": {"type": "string"},
                        "max_pairs": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                        },
                    },
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "pair_count": {"type": "integer"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_workspace"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=5,
                max_output_bytes=262144,
                max_preview_bytes=4096,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="read-only",
                contract_test_ref="tests/contracts/test_credential_test.py",
            )
        )

    @staticmethod
    def _wordlist(name: str) -> list[str]:
        value = str(name or "").strip()
        if not value:
            return []
        if value.endswith(".txt"):
            value = value[:-4]
        if "/" in value or "\\" in value:
            raise ValueError("wordlist name must not contain path separators")
        path = DATA_DIR / f"{value}.txt"
        if not path.is_file():
            raise ValueError(f"unknown wordlist: {value}")
        return [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    @staticmethod
    def _artifact_text(ctx: ToolContext, artifact_id: str) -> str:
        raw = ctx.artifact_reader.read(str(artifact_id), 0, 65536)
        return raw.decode("utf-8", errors="replace")

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_credential_test"):
            return self._error(
                action_id,
                code="disabled",
                message="credential tools are disabled; set enable_credential_test=true",
                started_at=started,
            )
        try:
            usernames: list[str] = []
            if args.get("usernames_artifact_id"):
                usernames.extend(
                    _parse_usernames(
                        self._artifact_text(ctx, str(args["usernames_artifact_id"]))
                    )
                )
            if args.get("username_wordlist"):
                usernames.extend(self._wordlist(str(args["username_wordlist"])))
            usernames.extend(str(item) for item in args.get("usernames") or [])
            passwords: list[str] = []
            if args.get("password_artifact_id"):
                passwords.extend(
                    _parse_passwords(
                        self._artifact_text(ctx, str(args["password_artifact_id"]))
                    )
                )
            if args.get("password_wordlist"):
                passwords.extend(self._wordlist(str(args["password_wordlist"])))
        except (ValueError, OSError) as exc:
            return self._error(
                action_id,
                code="invalid_arguments",
                message=str(exc),
                started_at=started,
            )
        usernames = list(dict.fromkeys(item for item in usernames if item))
        passwords = list(dict.fromkeys(item for item in passwords if item))
        if not usernames or not passwords:
            return self._error(
                action_id,
                code="no_candidates",
                message="provide at least one username and one password source",
                started_at=started,
            )
        limit = min(int(args.get("max_pairs") or 100), 200)
        pairs = _dedupe_pairs(
            [(user, password) for user in usernames for password in passwords],
            limit,
        )
        payload = [
            {"username": user, "password": password}
            for user, password in pairs
        ]
        ref = self._write_artifact(
            ctx,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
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
            preview=(
                f"credential.candidates pairs={len(pairs)} "
                f"usernames={len(usernames)} passwords={len(passwords)}"
            ),
            artifact_refs=[ref],
            metadata={
                "pair_count": len(pairs),
                "username_count": len(usernames),
                "password_count": len(passwords),
                "credential_artifact_id": ref.artifact_id,
            },
            raw_complete=True,
        )
