"""Bounded credential validation against an authorized SSH/HTTP service.

Passwords are never accepted as plaintext arguments and never appear in the
result preview or the attempts artifact.  Candidates come from artifacts
(``user:pass`` lines or a JSON list) and, for SSH/form testing, from separate
username/password artifacts.  A credential is reported as verified only when
the target-side authentication succeeds and a verification step (SSH ``id`` or
a protected HTTP response) confirms it.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import urlsplit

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
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


_MAX_ATTEMPTS = 50
_DEFAULT_SUCCESS_STATUS = [200, 201, 202, 204, 301, 302, 303]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _read_text(ctx: ToolContext, artifact_id: str, limit: int = 65536) -> str:
    raw = ctx.artifact_reader.read(str(artifact_id), 0, limit)
    return raw.decode("utf-8", errors="replace")


def _parse_credential_pairs(text: str) -> list[tuple[str, str]]:
    text = text.strip()
    if not text:
        return []
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        value = None
    pairs: list[tuple[str, str]] = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                user = str(item.get("username") or item.get("user") or "")
                password = str(item.get("password") or item.get("pass") or "")
                if user and password:
                    pairs.append((user, password))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]), str(item[1])))
            elif isinstance(item, str) and ":" in item:
                user, password = item.split(":", 1)
                if user:
                    pairs.append((user, password))
        return pairs
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            user, password = line.split(":", 1)
        elif "\t" in line:
            user, password = line.split("\t", 1)
        else:
            continue
        user = user.strip()
        password = password.strip()
        if user and password:
            pairs.append((user, password))
    return pairs


def _parse_usernames(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    try:
        value = json.loads(text)
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
    except (ValueError, TypeError):
        pass
    return [
        line.strip() for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _parse_passwords(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    try:
        value = json.loads(text)
        if isinstance(value, list):
            return [str(item) for item in value if str(item)]
    except (ValueError, TypeError):
        pass
    return [line.rstrip("\r\n") for line in text.splitlines() if line.strip()]


def _dedupe_pairs(pairs: list[tuple[str, str]], limit: int) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    result: list[tuple[str, str]] = []
    for user, password in pairs:
        key = (user.strip(), password)
        if not key[0] or not key[1] or key in seen:
            continue
        seen.add(key)
        result.append(key)
        if len(result) >= limit:
            break
    return result


class CredentialTestTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="credential.test",
                planning={
                    "purpose": "credential-validation",
                    "consumes": ["credential", "service", "loot"],
                    "produces": "credential",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "对授权 SSH/HTTP 服务做有界凭据验证；候选只从 artifact 读取，"
                    "密码不写入参数/预览/尝试记录。SSH 用 id 复核，HTTP 用受保护"
                    "页面/成功标记复核。默认拒绝未知 host key，paramiko 未安装时"
                    "fail-closed。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "protocol": {
                            "type": "string",
                            "enum": ["ssh", "http_form", "http_basic", "mysql", "postgres"],
                        },
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "HTTP login/protected URL",
                        },
                        "login_path": {"type": "string", "default": "/login"},
                        "database": {"type": "string", "maxLength": 128},
                        "username_field": {"type": "string", "default": "username"},
                        "password_field": {"type": "string", "default": "password"},
                        "extra_fields": {"type": "object"},
                        "credential_artifact_id": {"type": "string"},
                        "usernames_artifact_id": {"type": "string"},
                        "password_artifact_id": {"type": "string"},
                        "usernames": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 100,
                        },
                        "success_url": {"type": "string", "maxLength": 8192},
                        "success_marker": {"type": "string", "maxLength": 256},
                        "failure_marker": {"type": "string", "maxLength": 256},
                        "success_status": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 100, "maximum": 599},
                            "maxItems": 20,
                        },
                        "command": {"type": "string", "maxLength": 4096},
                        "allow_unknown_host_key": {"type": "boolean"},
                        "verify_tls": {"type": "boolean"},
                        "max_attempts": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": _MAX_ATTEMPTS,
                        },
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 60,
                        },
                    },
                    "required": ["protocol"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "verified_credentials": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "pivot"],
                scope_check=ScopeCheck.PIVOT_TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.EXTERNAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_credential_test.py",
            )
        )

    def _candidates(self, args: dict[str, Any], ctx: ToolContext) -> list[tuple[str, str]]:
        limit = min(int(args.get("max_attempts") or 10), _MAX_ATTEMPTS)
        pairs: list[tuple[str, str]] = []
        if args.get("credential_artifact_id"):
            pairs.extend(
                _parse_credential_pairs(
                    _read_text(ctx, str(args["credential_artifact_id"]))
                )
            )
        elif args.get("password_artifact_id"):
            passwords = _parse_passwords(
                _read_text(ctx, str(args["password_artifact_id"]))
            )
            usernames: list[str] = []
            if args.get("usernames_artifact_id"):
                usernames.extend(
                    _parse_usernames(
                        _read_text(ctx, str(args["usernames_artifact_id"]))
                    )
                )
            usernames.extend(str(item) for item in args.get("usernames") or [])
            for user in dict.fromkeys(usernames):
                for password in passwords:
                    pairs.append((user, password))
        else:
            raise ValueError(
                "provide credential_artifact_id or password_artifact_id "
                "(plaintext passwords in arguments are not accepted)"
            )
        return _dedupe_pairs(pairs, limit)

    def _scope_http(self, ctx: ToolContext, url: str) -> tuple[bool, str]:
        allowed, reason = ctx.scope_checker.check_url(url, ctx.scope)
        if allowed:
            return True, ""
        allowed, reason = ctx.scope_checker.check_pivot_url(url, ctx.scope)
        return allowed, reason

    def _scope_ssh(self, ctx: ToolContext, host: str, port: int) -> tuple[bool, str]:
        allowed, reason = ctx.scope_checker.check_pivot_tcp(host, port, ctx.scope)
        if allowed:
            return True, ""
        allowed, reason, _addresses = ctx.scope_checker.check_tcp(host, port, ctx.scope)
        return allowed, reason

    def _write_secret(self, ctx: ToolContext, password: str) -> Any:
        return self._write_artifact(
            ctx,
            password.encode("utf-8"),
            media_type="text/plain",
            observation_source=ObservationSource.LOCAL_DERIVATION,
            source_action_id=str(ctx.options.get("action_id", "")) or None,
            max_output_bytes=4096,
        )

    def _result(
        self,
        ctx: ToolContext,
        action_id: str,
        *,
        started: Any,
        attempts: list[dict[str, Any]],
        verified: list[dict[str, Any]],
        metadata: dict[str, Any],
    ) -> ToolResult:
        payload = {
            "schema_version": 1,
            "protocol": metadata.get("protocol"),
            "host": metadata.get("host"),
            "port": metadata.get("port"),
            "attempts": attempts,
            "verified_credentials": verified,
        }
        ref = self._write_artifact(
            ctx,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            media_type="application/json",
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )
        finished = utc_now()
        preview = (
            f"credential.test protocol={metadata.get('protocol')} "
            f"{metadata.get('host')}:{metadata.get('port')} "
            f"attempts={len(attempts)} verified={len(verified)}"
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=preview,
            artifact_refs=[ref],
            metadata={
                **metadata,
                "attempts_count": len(attempts),
                "verified_credentials": verified,
            },
            raw_complete=True,
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_credential_test"):
            return self._error(
                action_id,
                code="disabled",
                message="credential.test is disabled; set enable_credential_test=true",
                started_at=started,
            )
        protocol = str(args.get("protocol") or "")
        timeout = float(
            args.get("timeout_seconds") or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        try:
            candidates = self._candidates(args, ctx)
        except (ValueError, OSError) as exc:
            return self._error(
                action_id, code="invalid_credentials", message=str(exc), started_at=started
            )
        if not candidates:
            return self._error(
                action_id,
                code="no_credentials",
                message="no usable credential candidates in the provided artifacts",
                started_at=started,
            )
        if protocol == "ssh":
            return self._execute_ssh(args, ctx, started, action_id, candidates, timeout)
        if protocol in {"http_form", "http_basic"}:
            return self._execute_http(
                args, ctx, started, action_id, candidates, timeout, protocol
            )
        if protocol in {"mysql", "postgres"}:
            return self._execute_db(
                args, ctx, started, action_id, candidates, timeout, protocol
            )
        return self._error(
            action_id,
            code="invalid_protocol",
            message="protocol must be ssh, http_form or http_basic",
            started_at=started,
        )

    def _execute_ssh(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        started: Any,
        action_id: str,
        candidates: list[tuple[str, str]],
        timeout: float,
    ) -> ToolResult:
        host = str(args.get("host") or "").strip()
        port = int(args.get("port") or 22)
        if not host:
            return self._error(
                action_id, code="invalid_arguments", message="host is required",
                started_at=started,
            )
        allowed, reason = self._scope_ssh(ctx, host, port)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        try:
            paramiko = __import__("paramiko")
        except ImportError:
            return self._error(
                action_id,
                code="ssh_unavailable",
                message="paramiko is not installed; install the optional ssh extra",
                started_at=started,
            )
        command = str(args.get("command") or "id")
        attempts: list[dict[str, Any]] = []
        verified: list[dict[str, Any]] = []
        for username, password in candidates:
            if ctx.should_cancel():
                break
            if ctx.remaining_seconds() is not None and ctx.remaining_seconds() <= 1:
                break
            client = paramiko.SSHClient()
            try:
                if args.get("allow_unknown_host_key"):
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                else:
                    client.set_missing_host_key_policy(paramiko.RejectPolicy())
                client.connect(
                    hostname=host,
                    port=port,
                    username=username,
                    password=password,
                    timeout=timeout,
                    banner_timeout=timeout,
                    auth_timeout=timeout,
                    look_for_keys=False,
                    allow_agent=False,
                )
                _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
                output = (stdout.read() or b"") + (stderr.read() or b"")
                status = stdout.channel.recv_exit_status()
                if status != 0 and not output:
                    raise RuntimeError(f"verification command exited {status}")
                secret = self._write_secret(ctx, password)
                verified.append(
                    {
                        "username": username,
                        "secret_artifact_id": secret.artifact_id,
                        "protocol": "ssh",
                        "host": host,
                        "port": port,
                        "verification": "ssh_banner_and_auth",
                        "verification_command_exit": status,
                    }
                )
                attempts.append(
                    {
                        "username": username,
                        "password_sha256": _sha256(password),
                        "ok": True,
                        "exit_status": status,
                    }
                )
                break
            except Exception as exc:
                attempts.append(
                    {
                        "username": username,
                        "password_sha256": _sha256(password),
                        "ok": False,
                        "error": redact_text(f"{type(exc).__name__}: {exc}")[:300],
                    }
                )
            finally:
                try:
                    client.close()
                except Exception:
                    pass
        return self._result(
            ctx,
            action_id,
            started=started,
            attempts=attempts,
            verified=verified,
            metadata={"protocol": "ssh", "host": host, "port": port},
        )

    def _execute_http(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        started: Any,
        action_id: str,
        candidates: list[tuple[str, str]],
        timeout: float,
        protocol: str,
    ) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            host = str(args.get("host") or "").strip()
            port = int(args.get("port") or 80)
            login_path = str(args.get("login_path") or "/login")
            if not host:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="url or host is required",
                    started_at=started,
                )
            url = f"http://{host}:{port}{login_path}"
        allowed, reason = self._scope_http(ctx, url)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        success_url = str(args.get("success_url") or "").strip()
        success_marker = str(args.get("success_marker") or "")
        failure_marker = str(args.get("failure_marker") or "")
        success_status = set(args.get("success_status") or _DEFAULT_SUCCESS_STATUS)
        if not success_url and not success_marker:
            return self._error(
                action_id,
                code="verification_required",
                message=(
                    "provide success_url or success_marker; a bare 2xx/3xx "
                    "response is not proof of authentication"
                ),
                started_at=started,
            )
        username_field = str(args.get("username_field") or "username")
        password_field = str(args.get("password_field") or "password")
        extra_fields = args.get("extra_fields")
        if not isinstance(extra_fields, dict):
            extra_fields = {}
        verify_tls = bool(args.get("verify_tls", True))
        attempts: list[dict[str, Any]] = []
        verified: list[dict[str, Any]] = []
        for username, password in candidates:
            if ctx.should_cancel():
                break
            if ctx.remaining_seconds() is not None and ctx.remaining_seconds() <= 1:
                break
            try:
                with httpx.Client(
                    timeout=timeout,
                    follow_redirects=False,
                    verify=verify_tls,
                ) as client:
                    if protocol == "http_basic":
                        response = client.get(url, auth=(username, password))
                    else:
                        form = {str(k): str(v) for k, v in extra_fields.items()}
                        form[username_field] = username
                        form[password_field] = password
                        response = client.post(url, data=form)
                    ok, detail = self._http_success(
                        client,
                        response,
                        success_url=success_url,
                        success_marker=success_marker,
                        failure_marker=failure_marker,
                        success_status=success_status,
                        timeout=timeout,
                        verify_tls=verify_tls,
                    )
                    attempts.append(
                        {
                            "username": username,
                            "password_sha256": _sha256(password),
                            "ok": ok,
                            "status": response.status_code,
                            "detail": detail[:300],
                        }
                    )
                    if ok:
                        secret = self._write_secret(ctx, password)
                        verified.append(
                            {
                                "username": username,
                                "secret_artifact_id": secret.artifact_id,
                                "protocol": protocol,
                                "url": url,
                                "success_url": success_url or None,
                                "verification": detail[:300],
                                "cookies": dict(client.cookies),
                            }
                        )
                        break
            except Exception as exc:
                attempts.append(
                    {
                        "username": username,
                        "password_sha256": _sha256(password),
                        "ok": False,
                        "error": redact_text(f"{type(exc).__name__}: {exc}")[:300],
                    }
                )
        return self._result(
            ctx,
            action_id,
            started=started,
            attempts=attempts,
            verified=verified,
            metadata={"protocol": protocol, "host": urlsplit(url).hostname or "", "port": urlsplit(url).port or (443 if urlsplit(url).scheme == "https" else 80)},
        )

    def _execute_db(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        started: Any,
        action_id: str,
        candidates: list[tuple[str, str]],
        timeout: float,
        protocol: str,
    ) -> ToolResult:
        from .db_query import DbQueryTool

        host = str(args.get("host") or "").strip()
        try:
            port = int(args.get("port") or (3306 if protocol == "mysql" else 5432))
        except (TypeError, ValueError):
            port = 0
        if not host or port <= 0:
            return self._error(
                action_id, code="invalid_arguments",
                message="host and port are required for database protocols",
                started_at=started,
            )
        allowed, reason = self._scope_ssh(ctx, host, port)
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason, started_at=started
            )
        database = str(args.get("database") or "")
        attempts: list[dict[str, Any]] = []
        verified: list[dict[str, Any]] = []
        for username, password in candidates:
            if ctx.should_cancel():
                break
            try:
                DbQueryTool._query(
                    protocol, host, port, username, password, database,
                    "SELECT 1", timeout, 1,
                )
            except ImportError as exc:
                return self._error(
                    action_id, code="db_unavailable", message=str(exc),
                    started_at=started,
                )
            except Exception as exc:
                attempts.append({
                    "username": username,
                    "password_sha256": _sha256(password),
                    "ok": False,
                    "error": redact_text(f"{type(exc).__name__}: {exc}")[:300],
                })
                continue
            secret = self._write_secret(ctx, password)
            verified.append({
                "username": username,
                "secret_artifact_id": secret.artifact_id,
                "protocol": protocol,
                "host": host,
                "port": port,
                "database": database,
                "verification": "database SELECT 1",
            })
            attempts.append({
                "username": username,
                "password_sha256": _sha256(password),
                "ok": True,
            })
            break
        return self._result(
            ctx,
            action_id,
            started=started,
            attempts=attempts,
            verified=verified,
            metadata={"protocol": protocol, "host": host, "port": port},
        )

    @staticmethod
    def _http_success(
        client: httpx.Client,
        response: httpx.Response,
        *,
        success_url: str,
        success_marker: str,
        failure_marker: str,
        success_status: set[int],
        timeout: float,
        verify_tls: bool,
    ) -> tuple[bool, str]:
        def check(candidate: httpx.Response) -> tuple[bool, str]:
            body = candidate.text[:100000]
            if failure_marker and failure_marker in body:
                return False, "failure_marker present"
            if success_marker and success_marker not in body:
                return False, "success_marker missing"
            if candidate.status_code not in success_status:
                return False, f"status {candidate.status_code} not allowed"
            return True, f"status {candidate.status_code} verified"

        if success_url:
            protected = client.get(success_url)
            ok, detail = check(protected)
            if ok:
                return ok, f"protected page: {detail}"
            return False, f"login status {response.status_code}; {detail}"
        return check(response)
