"""Bounded offline analysis. Results remain local derivations, not target facts."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from typing import Any

from ..contracts import ObservationSource, RetryPolicy, RiskLevel, ScopeCheck, SideEffectClass, ToolResult, ToolResultStatus, ToolSpec
from ..errors import CtfAgentError
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .wordlists import DATA_DIR

_ALGS = {'HS256': 'sha256', 'HS384': 'sha384', 'HS512': 'sha512'}
_LIMIT = 262144


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text: str) -> bytes:
    if not isinstance(text, str) or '=' in text or len(text) % 4 == 1:
        raise ValueError('invalid unpadded base64url')
    try:
        raw = base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_', validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError('invalid base64url') from exc
    if _b64(raw) != text:
        raise ValueError('noncanonical base64url')
    return raw


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate JSON key')
        out[key] = value
    return out


def _jwt_parts(token: str, algorithm: str | None = None):
    parts = token.split('.')
    if len(parts) != 3:
        raise ValueError('expected a compact signed token with three segments')
    header = json.loads(_unb64(parts[0]), object_pairs_hook=_unique_object)
    claims = json.loads(_unb64(parts[1]), object_pairs_hook=_unique_object)
    signature = _unb64(parts[2])
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError('header and claims must be JSON objects')
    if header.get('crit') or header.get('b64') is False:
        raise ValueError('critical or unencoded JWT extensions are not supported')
    if algorithm is not None and (algorithm not in _ALGS or header.get('alg') != algorithm):
        raise ValueError('algorithm mismatch or unsupported algorithm')
    return parts, header, claims, signature


def _read_complete(ctx: ToolContext, artifact_id: str) -> bytes:
    ref = ctx.artifact_reader.get_ref(artifact_id)
    if not ref.raw_complete or ref.truncated or ref.size_bytes > _LIMIT:
        raise ValueError('artifact must be complete and within the input limit')
    return ctx.artifact_reader.read(artifact_id, 0, _LIMIT)


def _keys(ctx: ToolContext, args: dict[str, Any]) -> list[bytes]:
    artifact = args.get('key_artifact_id')
    name = args.get('wordlist')
    if bool(artifact) == bool(name):
        raise ValueError('provide exactly one key_artifact_id or wordlist')
    if artifact:
        data = _read_complete(ctx, str(artifact))
    else:
        available = {p.stem: p for p in DATA_DIR.glob('*.txt') if p.is_file()}
        if name not in available:
            raise ValueError('unknown curated wordlist')
        path = available[name]
        if path.stat().st_size > _LIMIT:
            raise ValueError('wordlist exceeds input limit')
        data = path.read_bytes()
    return [line.strip() for line in data.splitlines() if line.strip() and not line.lstrip().startswith(b'#')]


def _flask_serializer(key: bytes):
    try:
        from flask import Flask
        from flask.sessions import SecureCookieSessionInterface
    except ImportError as exc:
        raise RuntimeError('Flask analysis dependency unavailable; install the analysis extra') from exc
    app = Flask('ctf_local_analysis')
    app.secret_key = key
    return SecureCookieSessionInterface().get_signing_serializer(app)


class LocalAnalysisTool(BaseTool):
    def __init__(self):
        super().__init__(ToolSpec(
            tool_id='local.analysis', version='1',
            planning={'purpose': 'local-data-analysis',
                      'consumes': ['loot', 'session', 'credential'],
                      'produces': 'loot', 'requires_verified': False,
                      'requires_artifact': True},
            description='受限离线 base64url/HMAC/JWT 对称签名及 Flask 默认 session 验证、签名和候选匹配；不访问目标',
            input_schema={'type': 'object', 'additionalProperties': False,
                'properties': {
                    'operation': {'enum': ['base64url.encode', 'base64url.decode', 'hmac.compute', 'jwt.parse', 'jwt.verify', 'jwt.sign', 'jwt.find_key', 'flask.verify', 'flask.sign', 'flask.find_key']},
                    'data': {'type': 'string', 'maxLength': 65536},
                    'token': {'type': 'string', 'maxLength': 65536},
                    'payload': {'type': 'object'},
                    'algorithm': {'enum': ['HS256', 'HS384', 'HS512']},
                    'artifact_id': {'type': 'string', 'minLength': 1},
                    'key_artifact_id': {'type': 'string', 'minLength': 1},
                    'wordlist': {'type': 'string', 'maxLength': 100},
                    'key_index': {'type': 'integer', 'minimum': 0},
                    'offset': {'type': 'integer', 'minimum': 0},
                    'limit': {'type': 'integer', 'minimum': 1, 'maximum': 1000},
                }, 'required': ['operation']},
            output_schema={'type': 'object', 'properties': {'result': {'type': 'object'}}, 'required': ['result']},
            risk_level=RiskLevel.READ_ONLY, scope_tags=['local_workspace'], scope_check=ScopeCheck.ANALYSIS_ARTIFACTS,
            evidence_class=ObservationSource.LOCAL_DERIVATION, default_timeout_seconds=10,
            max_output_bytes=262144, max_preview_bytes=8192, side_effect_class=SideEffectClass.NONE,
            retry_policy=RetryPolicy(retryable=False, max_retries=0, idempotency_required=True),
            requires_authorization=False, sandbox_profile='read-only',
            contract_test_ref='tests/contracts/test_tool_contracts.py',
        ))

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get('action_id', ''))
        try:
            result = self._compute(args, ctx)
            payload = json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode()
            if len(payload) > self.spec().max_output_bytes:
                raise ValueError('result exceeds output limit')
            ref = self._write_artifact(ctx, payload, media_type='application/json',
                observation_source=ObservationSource.LOCAL_DERIVATION, source_action_id=action_id or None,
                max_output_bytes=self.spec().max_output_bytes)
            return ToolResult(action_id=action_id, tool_id=self.spec().tool_id, tool_version='1',
                status=ToolResultStatus.OK, started_at=started, finished_at=utc_now(),
                preview=payload[:8192].decode('utf-8', errors='replace'), artifact_refs=[ref],
                metadata={'operation': args['operation'], 'result': result,
                          'input_artifact_refs': [args[k] for k in ('artifact_id', 'key_artifact_id') if args.get(k)]},
                raw_complete=True)
        except (ValueError, TypeError, UnicodeError, RuntimeError, OSError, ImportError, CtfAgentError) as exc:
            return self._error(action_id, code='analysis_error', message=str(exc)[:500], started_at=started)

    def _compute(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        op = args['operation']
        data = (_read_complete(ctx, args['artifact_id']) if args.get('artifact_id')
                else str(args.get('token', args.get('data', ''))).encode())
        if args.get('artifact_id') and ('data' in args or 'token' in args):
            selected = str(args.get('token', args.get('data', ''))).encode()
            if not selected or selected not in data:
                raise ValueError('selected input not present in artifact')
            data = selected
        if op == 'base64url.encode':
            return {'value': _b64(data)}
        if op == 'base64url.decode':
            return {'value_base64': base64.b64encode(_unb64(data.decode('ascii'))).decode()}
        if op == 'jwt.parse':
            _, header, claims, _ = _jwt_parts(data.decode('utf-8'))
            return {'header': header, 'claims': claims, 'signature_verified': False}
        algorithm = args.get('algorithm')
        if op.startswith('jwt.') or op == 'hmac.compute':
            if algorithm not in _ALGS:
                raise ValueError('an explicit supported HMAC algorithm is required')
        keys = _keys(ctx, args)
        if op.endswith('.find_key'):
            offset, limit = int(args.get('offset', 0)), int(args.get('limit', 100))
            if offset > len(keys):
                raise ValueError('offset outside candidate list')
            token = data.decode('utf-8')
            if op == 'jwt.find_key':
                parts, _, _, signature = _jwt_parts(token, algorithm)
                signed = f'{parts[0]}.{parts[1]}'.encode('ascii')
            checked = 0
            for index in range(offset, min(len(keys), offset + limit)):
                remaining = ctx.remaining_seconds()
                if ctx.should_cancel() or (remaining is not None and remaining <= 0):
                    return {'matched': False, 'checked': checked, 'next_offset': index, 'complete': False, 'reason': 'cancelled_or_timeout'}
                if op == 'jwt.find_key':
                    match = hmac.compare_digest(hmac.new(keys[index], signed, _ALGS[algorithm]).digest(), signature)
                else:
                    from itsdangerous import BadSignature
                    try:
                        _flask_serializer(keys[index]).loads(token)
                        match = True
                    except BadSignature:
                        match = False
                checked += 1
                if match:
                    return {'matched': True, 'key_index': index, 'checked': checked, 'complete': True, 'expiration_checked': False, 'meaning': 'local signature match only; target acceptance unknown'}
            end = min(len(keys), offset + limit)
            return {'matched': False, 'checked': checked, 'next_offset': end, 'complete': end >= len(keys), 'meaning': 'local candidate check only'}
        index = int(args.get('key_index', 0))
        if index >= len(keys):
            raise ValueError('key_index outside candidate list')
        key = keys[index]
        if op == 'hmac.compute':
            return {'digest_hex': hmac.new(key, data, _ALGS[algorithm]).hexdigest()}
        if op == 'jwt.verify':
            parts, _, claims, signature = _jwt_parts(data.decode('utf-8'), algorithm)
            expected = hmac.new(key, f'{parts[0]}.{parts[1]}'.encode('ascii'), _ALGS[algorithm]).digest()
            return {'signature_valid': hmac.compare_digest(expected, signature), 'claims': claims,
                    'claims_validated': False, 'meaning': 'signature only; claims and target acceptance not checked'}
        if op == 'jwt.sign':
            if not isinstance(args.get('payload'), dict):
                raise ValueError('payload object required')
            header = _b64(json.dumps({'alg': algorithm, 'typ': 'JWT'}, separators=(',', ':')).encode())
            body = _b64(json.dumps(args['payload'], ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode())
            signed = f'{header}.{body}'.encode('ascii')
            return {'token': signed.decode() + '.' + _b64(hmac.new(key, signed, _ALGS[algorithm]).digest()), 'meaning': 'locally generated; target acceptance unknown'}
        if op == 'flask.sign':
            if not isinstance(args.get('payload'), dict):
                raise ValueError('payload object required')
            return {'token': _flask_serializer(key).dumps(args['payload']), 'meaning': 'locally generated; target acceptance unknown'}
        if op == 'flask.verify':
            from itsdangerous import BadSignature
            try:
                value = _flask_serializer(key).loads(data.decode('utf-8'))
            except BadSignature:
                return {'signature_valid': False, 'meaning': 'local signature only'}
            return {'signature_valid': True, 'value': value, 'expiration_checked': False, 'meaning': 'local signature only; target acceptance unknown'}
        raise ValueError('unknown operation')
