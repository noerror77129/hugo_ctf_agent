"""Generic target-side privilege-escalation checklist.

Runs a fixed, low-risk enumeration script through an already-confirmed
target-side execution primitive and returns structured findings.  It does not
contain a target-specific exploit path; the planner still decides what to do
with a NOPASSWD entry, SUID binary or capability.
"""
from __future__ import annotations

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
from .target_command import run_primitive


CHECK_SCRIPT = (
    "echo SEPID; id 2>&1; "
    "echo SEPUNAME; uname -a 2>&1; "
    "echo SEPSUDO; (sudo -n -l 2>&1 || sudo -l 2>&1) | head -80; "
    "echo SEPSUID; find / -xdev -maxdepth 4 -perm -4000 -type f 2>/dev/null | head -80; "
    "echo SEPCAP; (command -v getcap >/dev/null && getcap -r / 2>/dev/null | head -80); "
    "echo SEPCRON; (crontab -l 2>&1; ls -la /etc/cron* 2>/dev/null); "
    "echo SEPWRITE; find / -xdev -maxdepth 4 -writable -type f 2>/dev/null | head -80; "
    "echo SEPENV; env 2>&1 | head -80; "
    "echo SEPEND"
)

_SECTIONS = {
    "SEPID": "id",
    "SEPUNAME": "uname",
    "SEPSUDO": "sudo",
    "SEPSUID": "suid",
    "SEPCAP": "cap",
    "SEPCRON": "cron",
    "SEPWRITE": "write",
    "SEPENV": "env",
    "=== ID ===": "id",
    "=== UNAME ===": "uname",
    "=== SUDO ===": "sudo",
    "=== SUID ===": "suid",
    "=== CAP ===": "cap",
    "=== CRON ===": "cron",
    "=== WRITE ===": "write",
    "=== ENV ===": "env",
}


def parse_privesc_output(text: str) -> list[dict[str, str]]:
    sections: dict[str, list[str]] = {name: [] for name in _SECTIONS.values()}
    current = None
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped in _SECTIONS:
            current = _SECTIONS[stripped]
            continue
        if stripped in {"SEPEND", "=== END ==="}:
            current = None
            continue
        if current:
            sections[current].append(line.rstrip())
    findings: list[dict[str, str]] = []
    for line in sections["id"]:
        if "uid=0(" in line or "uid=0 " in line:
            findings.append({"kind": "root", "detail": line.strip()[:300]})
            break
    for line in sections["sudo"]:
        if "NOPASSWD" in line:
            findings.append({"kind": "sudo_nopasswd", "detail": line.strip()[:300]})
    for line in sections["suid"]:
        value = line.strip()
        if value.startswith("/"):
            findings.append({"kind": "suid", "detail": value[:300]})
    for line in sections["cap"]:
        if "cap_" in line.lower():
            findings.append({"kind": "capability", "detail": line.strip()[:300]})
    for line in sections["cron"]:
        value = line.strip()
        if value and not value.startswith("no crontab"):
            findings.append({"kind": "cron", "detail": value[:300]})
    for line in sections["write"]:
        value = line.strip()
        if value.startswith("/"):
            findings.append({"kind": "writable", "detail": value[:300]})
    # Env is intentionally not turned into findings: values may contain
    # secrets.  The full artifact remains available for targeted review.
    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in findings:
        key = (item["kind"], item["detail"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
        if len(deduped) >= 100:
            break
    return deduped


class PrivescCheckTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="privesc.check",
                planning={
                    "purpose": "privilege-escalation",
                    "consumes": ["primitive", "loot"],
                    "produces": "loot",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "运行通用提权枚举（id/sudo -l/SUID/capabilities/cron/"
                    "可写文件/env），返回结构化 findings。mode=http 通过已确认的"
                    "目标侧执行原语；mode=ssh 通过 SSH 主机（密码从 artifact 读取）。"
                    "不包含题目特判。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "mode": {"type": "string", "enum": ["http", "ssh"]},
                        "ssh_host": {"type": "string", "maxLength": 253},
                        "ssh_port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "ssh_username": {"type": "string", "maxLength": 128},
                        "ssh_secret_artifact_id": {"type": "string"},
                        "ssh_allow_unknown_host_key": {"type": "boolean"},
                        "url": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 8192,
                            "description": "execution primitive URL template containing {cmd}",
                        },
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "encoding": {"type": "string", "enum": ["url", "base64"]},
                        "body_template": {"type": "string", "maxLength": 8192},
                        "headers": {"type": "object"},
                        "cookies": {"type": "object"},
                        "verify_tls": {"type": "boolean"},
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 0.1,
                            "maximum": 120,
                        },
                    },
                    "required": [],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "privesc_findings": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "target_execution"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_privesc_net.py",
            )
        )

    def _ssh_result(
        self,
        args: dict[str, Any],
        ctx: ToolContext,
        body: bytes,
        exit_status: int,
    ) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        findings = parse_privesc_output(body.decode("utf-8", "replace"))
        ref = self._write_artifact(
            ctx,
            body,
            media_type="text/plain",
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
        )
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=utc_now(),
            finished_at=utc_now(),
            duration_ms=0,
            preview=(
                f"privesc.check ssh findings={len(findings)} "
                f"exit={exit_status}"
            ),
            artifact_refs=[ref],
            metadata={
                "mode": "ssh",
                "privesc_findings": findings,
                "finding_count": len(findings),
                "exit_status": exit_status,
                "target_side_execution": True,
            },
            raw_complete=True,
        )

    def _execute_ssh(
        self, args: dict[str, Any], ctx: ToolContext
    ) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        host = str(args.get("ssh_host") or "").strip()
        username = str(args.get("ssh_username") or "").strip()
        secret_id = str(args.get("ssh_secret_artifact_id") or "").strip()
        try:
            port = int(args.get("ssh_port") or 22)
        except (TypeError, ValueError):
            port = 22
        if not host or not username or not secret_id:
            return self._error(
                action_id,
                code="invalid_arguments",
                message=(
                    "ssh mode requires ssh_host, ssh_username and "
                    "ssh_secret_artifact_id"
                ),
                started_at=utc_now(),
            )
        allowed, reason = ctx.scope_checker.check_pivot_tcp(host, port, ctx.scope)
        if not allowed:
            allowed, reason, _addresses = ctx.scope_checker.check_tcp(
                host, port, ctx.scope
            )
        if not allowed:
            return self._error(
                action_id, code="scope_rejected", message=reason,
                started_at=utc_now(),
            )
        try:
            paramiko = __import__("paramiko")
        except ImportError:
            return self._error(
                action_id,
                code="ssh_unavailable",
                message="paramiko is not installed; install the optional ssh extra",
                started_at=utc_now(),
            )
        try:
            raw = ctx.artifact_reader.read(secret_id, 0, 65536)
            password = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        except (OSError, KeyError) as exc:
            return self._error(
                action_id, code="invalid_credentials", message=str(exc),
                started_at=utc_now(),
            )
        timeout = float(
            args.get("timeout_seconds") or self.spec().default_timeout_seconds
        )
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))
        client = paramiko.SSHClient()
        try:
            if args.get("ssh_allow_unknown_host_key"):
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
            _stdin, stdout, stderr = client.exec_command(
                CHECK_SCRIPT, timeout=timeout
            )
            body = (stdout.read() or b"") + (stderr.read() or b"")
            exit_status = stdout.channel.recv_exit_status()
        except Exception as exc:
            return self._error(
                action_id,
                code="ssh_error",
                message=f"{type(exc).__name__}: {exc}"[:1000],
                started_at=utc_now(),
            )
        finally:
            try:
                client.close()
            except Exception:
                pass
        return self._ssh_result(args, ctx, body, exit_status)

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_privesc"):
            return self._error(
                action_id,
                code="disabled",
                message="privesc.check is disabled; set enable_privesc=true",
                started_at=utc_now(),
            )
        if str(args.get("mode") or "") == "ssh" or args.get("ssh_host"):
            return self._execute_ssh(args, ctx)
        if not args.get("url"):
            return self._error(
                action_id,
                code="invalid_arguments",
                message="http mode requires url; ssh mode requires ssh_host",
                started_at=utc_now(),
            )
        result, body = run_primitive(
            ctx, self.spec(), args, CHECK_SCRIPT,
            metadata={"check": "privesc"},
            frame_output=True,
        )
        if result.status.value != "ok":
            return result
        findings = parse_privesc_output(body)
        preview = (
            f"privesc.check findings={len(findings)} "
            f"kinds={sorted({item['kind'] for item in findings})}"
        )
        return result.model_copy(
            update={
                "preview": preview,
                "metadata": {
                    **result.metadata,
                    "privesc_findings": findings,
                    "finding_count": len(findings),
                },
            }
        )
