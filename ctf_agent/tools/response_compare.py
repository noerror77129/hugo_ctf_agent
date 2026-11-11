"""Compare existing raw artifacts without sending requests or inferring gates."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from ..contracts import ObservationSource, RetryPolicy, RiskLevel, ScopeCheck, SideEffectClass, ToolResult, ToolResultStatus, ToolSpec
from ..errors import CtfAgentError
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


class ResponseCompareTool(BaseTool):
    def __init__(self):
        super().__init__(ToolSpec(
            tool_id='artifact.compare', version='1',
            description='比较已有完整产物的正文、长度和哈希；不发请求，不推断服务端验证顺序',
            input_schema={'type': 'object', 'additionalProperties': False,
                'properties': {'artifact_ids': {'type': 'array', 'minItems': 2, 'maxItems': 4,
                    'uniqueItems': True, 'items': {'type': 'string', 'minLength': 1}}},
                'required': ['artifact_ids']},
            output_schema={'type': 'object', 'properties': {'result': {'type': 'object'}}, 'required': ['result']},
            risk_level=RiskLevel.READ_ONLY, scope_tags=['local_workspace'], scope_check=ScopeCheck.ANALYSIS_ARTIFACTS,
            evidence_class=ObservationSource.LOCAL_DERIVATION, default_timeout_seconds=10,
            max_output_bytes=65536, max_preview_bytes=8192, side_effect_class=SideEffectClass.NONE,
            retry_policy=RetryPolicy(retryable=False, max_retries=0, idempotency_required=True),
            requires_authorization=False, sandbox_profile='read-only',
            contract_test_ref='tests/contracts/test_tool_contracts.py'))

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get('action_id', ''))
        items = []
        try:
            for artifact_id in args['artifact_ids']:
                ref = ctx.artifact_reader.get_ref(artifact_id)
                if ref.size_bytes > 1_048_576:
                    raise ValueError('artifact exceeds comparison limit')
                raw = ctx.artifact_reader.read(artifact_id, 0, 1_048_576)
                items.append({'artifact_id': artifact_id, 'size_bytes': len(raw),
                    'sha256': hashlib.sha256(raw).hexdigest(),
                    'complete': bool(ref.raw_complete and not ref.truncated),
                    'source': ref.observation_source.value})
            pairs = []
            for index, left in enumerate(items):
                for right in items[index + 1:]:
                    complete = left['complete'] and right['complete']
                    pairs.append({'left': left['artifact_id'], 'right': right['artifact_id'],
                        'body_equal': left['sha256'] == right['sha256'] if complete else None,
                        'reason': 'complete_body_hash' if complete else 'incomplete_input'})
            result = {'items': items, 'pairs': pairs,
                      'limitations': 'Only artifact bytes were compared. Status, headers, request conditions and server behavior are not inferred.'}
            payload = json.dumps(result, ensure_ascii=False).encode()
            ref = self._write_artifact(ctx, payload, media_type='application/json',
                observation_source=ObservationSource.LOCAL_DERIVATION, source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes)
            return ToolResult(action_id=action_id, tool_id=self.spec().tool_id, tool_version='1',
                status=ToolResultStatus.OK, started_at=started, finished_at=utc_now(),
                preview=payload.decode(), artifact_refs=[ref], metadata={'result': result}, raw_complete=True)
        except (ValueError, TypeError, OSError, CtfAgentError) as exc:
            return self._error(action_id, code='comparison_error', message=str(exc)[:500], started_at=started)
