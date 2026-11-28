"""Pre-execution policy checks.

Every tool call passes through this module, including tools that declare
``requires_authorization=false``.
"""
from __future__ import annotations

import os
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from ..contracts import (
    BudgetState,
    PolicyDecision,
    Run,
    ScopeCheck,
    TaskDecision,
    TaskRecord,
    ToolCall,
    ToolSpec,
)
from ..interfaces import ToolCatalog
from ..ports import scan_ports
from .scope import ScopeChecker


class Prechecker:
    def __init__(
        self,
        scope_checker: ScopeChecker,
        *,
        known_artifact: Callable[[str], bool] | None = None,
        allowed_high_risk_tools: set[str] | None = None,
        local_command_allowlist: set[str] | None = None,
    ):
        self.scope_checker = scope_checker
        self.known_artifact = known_artifact or (lambda artifact_id: False)
        self.allowed_high_risk_tools = allowed_high_risk_tools or set()
        self.local_command_allowlist = local_command_allowlist or set()

    def precheck_decision(self, decision: TaskDecision, run: Run,
                          budget: BudgetState, catalog: ToolCatalog) -> PolicyDecision:
        if decision.kind.value == "act":
            if decision.target_scope_ref != run.scope.scope_id:
                return _deny("scope", "target_scope_ref does not match the run scope")
            if not decision.allowed_capabilities:
                return _deny("capability", "no capabilities declared")
            for tool_id in decision.allowed_capabilities:
                tool = catalog.get(tool_id)
                if tool is None:
                    return _deny("capability", f"unknown capability: {tool_id}")
                spec = tool.spec()
                if spec.requires_authorization and tool_id not in self.allowed_high_risk_tools:
                    return _deny("high_risk", f"high-risk capability is not enabled: {tool_id}")
            per_task = int(decision.max_tool_calls or 0)
            seconds = int(decision.max_seconds or 0)
            if per_task <= 0 or seconds <= 0:
                return _deny("limit", "task limits must be positive")
            if per_task > int(run.budget.max_tool_calls_per_task):
                return _deny("budget", "task tool-call limit exceeds the per-task budget")
            if per_task > budget.tool_calls_remaining:
                return _deny("budget", "task tool-call limit exceeds the remaining budget")
            if seconds > budget.wall_seconds_remaining:
                return _deny("budget", "task time limit exceeds the remaining wall clock")
            return PolicyDecision(allowed=True)
        if decision.kind.value == "inspect":
            if budget.inspect_decisions_remaining <= 0:
                return _deny("budget", "inspect budget exhausted")
            if len(decision.artifact_refs) > 5:
                return _deny("limit", "too many artifact refs in one inspect decision")
            if decision.limit_bytes < 1 or decision.limit_bytes > 65536:
                return _deny("limit", "inspect byte limit is invalid")
            if decision.offset_bytes < 0:
                return _deny("limit", "inspect offset is invalid")
            for artifact_id in decision.artifact_refs:
                if not self.known_artifact(artifact_id):
                    return _deny("artifact", f"unknown or inaccessible artifact: {artifact_id}")
            return PolicyDecision(allowed=True)
        if decision.kind.value == "finish":
            if not decision.reason:
                return _deny("limit", "finish decision requires a reason")
            return PolicyDecision(allowed=True)
        return _deny("schema", "unsupported decision kind")

    def precheck_call(self, call: ToolCall, spec: ToolSpec, task: TaskRecord,
                      run: Run, budget: BudgetState) -> PolicyDecision:
        if call.tool_id not in task.decision.allowed_capabilities:
            return _deny("capability", f"tool is not allowed for this task: {call.tool_id}")
        if spec.requires_authorization and call.tool_id not in self.allowed_high_risk_tools:
            return _deny("high_risk", f"high-risk tool is not enabled: {call.tool_id}")
        if budget.tool_calls_remaining <= 0:
            return _deny("budget", "tool-call budget exhausted")
        try:
            Draft202012Validator(spec.input_schema).validate(call.arguments)
        except ValidationError as exc:
            return _deny("schema", f"invalid arguments: {exc.message}")

        if spec.scope_check in {
            ScopeCheck.HTTP_URL,
            ScopeCheck.TCP,
            ScopeCheck.TCP_PORTS,
            ScopeCheck.PIVOT,
        } and ("authorized_target" not in spec.scope_tags):
            return _deny("scope", "network tools must declare the authorized_target scope tag")
        if spec.scope_check in {
            ScopeCheck.ARTIFACT_REF,
            ScopeCheck.ANALYSIS_ARTIFACTS,
            ScopeCheck.COMMAND_ARGV,
            ScopeCheck.LOCAL_PYTHON,
        } and "local_workspace" not in spec.scope_tags:
            return _deny("scope", "local tools must declare the local_workspace scope tag")
        if spec.scope_check == ScopeCheck.HTTP_URL:
            # Dual-transport tools (privesc.check, net.discover, target.session,
            # target.file, target.process) may run over SSH on a second-hop host
            # instead of an HTTP primitive URL.
            if (
                str(call.arguments.get("mode") or "") == "ssh"
                or (call.arguments.get("ssh_host") and not call.arguments.get("url"))
            ):
                ssh_host = str(call.arguments.get("ssh_host") or "").strip()
                if not ssh_host:
                    return _deny("scope", "SSH mode requires ssh_host")
                try:
                    ssh_port = int(call.arguments.get("ssh_port") or 22)
                except (TypeError, ValueError):
                    return _deny("schema", "SSH mode requires an integer ssh_port")
                allowed, reason = self.scope_checker.check_pivot_tcp(
                    ssh_host, ssh_port, run.scope
                )
                if not allowed:
                    allowed, reason, _addresses = self.scope_checker.check_tcp(
                        ssh_host, ssh_port, run.scope
                    )
                if not allowed:
                    return _deny("scope", reason)
                for key in ("ssh_secret_artifact_id", "ssh_private_key_artifact_id"):
                    ref = call.arguments.get(key)
                    if ref is not None and not self.known_artifact(str(ref)):
                        return _deny("artifact", f"unknown or inaccessible artifact: {ref}")
                return PolicyDecision(allowed=True)
            url = str(
                call.arguments.get("url")
                or call.arguments.get("base_url")
                or call.arguments.get("lfi_url_template")
                or ""
            )
            if not url:
                return _deny("scope", "network tool requires url or base_url")
            # Template tools keep their placeholders in the argument.  The
            # host/scheme/port are what matter for scope; substitute a benign
            # value so urlsplit can still authorize the endpoint.
            url = (
                url.replace("{payload}", "x")
                .replace("{log_path}", "x")
                .replace("{cmd}", "x")
                .replace("{target}", "x")
                .replace("{target_b64}", "x")
            )
            allowed, reason = self.scope_checker.check_url(url, run.scope)
            if not allowed:
                return _deny("scope", reason)
            for path in call.arguments.get("paths") or []:
                full = urljoin(url, str(path))
                allowed, reason = self.scope_checker.check_url(full, run.scope)
                if not allowed:
                    return _deny("scope", f"path out of scope: {path}: {reason}")
            if call.arguments.get("verify_tls") is False and not run.scope.allow_insecure_tls:
                return _deny("scope", "verify_tls=false is not authorized by the scope")
            headers = call.arguments.get("headers") or {}
            host_header = next(
                (value for key, value in headers.items() if str(key).lower() == "host"),
                None,
            )
            if host_header is not None:
                if "\r" in str(host_header) or "\n" in str(host_header):
                    return _deny("scope", "Host header must not contain CR/LF")
                parts = _host_header_parts(str(host_header), url)
                if parts is None:
                    return _deny("scope", "invalid Host header")
                if self.scope_checker.is_reserved_host(parts[0], parts[1]):
                    return _deny("scope", "Host header targets the reserved platform endpoint")
        elif spec.scope_check == ScopeCheck.TCP:
            host = str(call.arguments.get("host") or "").strip()
            if not host:
                return _deny("scope", "TCP tool requires host")
            try:
                port = int(call.arguments.get("port"))
            except (TypeError, ValueError):
                return _deny("schema", "TCP tool requires an integer port")
            if (
                call.arguments.get("tls")
                and call.arguments.get("verify_tls") is False
                and not run.scope.allow_insecure_tls
            ):
                return _deny("scope", "verify_tls=false is not authorized by the scope")
            allowed, reason, _addresses = self.scope_checker.check_tcp(host, port, run.scope)
            if not allowed:
                return _deny("scope", reason)
        elif spec.scope_check == ScopeCheck.TCP_PORTS:
            host = str(call.arguments.get("host") or "").strip()
            if not host:
                return _deny("scope", "TCP port scan requires host")
            ports = scan_ports(call.arguments)
            if not ports:
                return _deny("schema", "TCP port scan requires ports or ports_preset")
            for port in ports:
                allowed, reason, _addresses = self.scope_checker.check_tcp(
                    host, port, run.scope
                )
                if not allowed:
                    return _deny("scope", f"port {port}: {reason}")
        elif spec.scope_check == ScopeCheck.PIVOT_TCP:
            # Validate optional foothold relay URL (for target-side proxying)
            # and secret/candidate artifact references.
            via_url = str(call.arguments.get("via_url") or "").strip()
            if via_url:
                checked_via = (
                    via_url.replace("{cmd}", "x")
                    .replace("{target}", "x")
                    .replace("{target_b64}", "x")
                )
                allowed, reason = self.scope_checker.check_url(checked_via, run.scope)
                if not allowed:
                    return _deny("scope", f"pivot entry is out of scope: {reason}")
            for art_key in (
                "credential_artifact_id",
                "usernames_artifact_id",
                "password_artifact_id",
                "private_key_artifact_id",
            ):
                ref = call.arguments.get(art_key)
                if ref is not None and not self.known_artifact(str(ref)):
                    return _deny("artifact", f"unknown or inaccessible artifact: {ref}")
            protocol = str(call.arguments.get("protocol") or "").strip().lower()
            if protocol in {"http_form", "http_basic"}:
                url = str(call.arguments.get("url") or "").strip()
                if not url:
                    host = str(call.arguments.get("host") or "").strip()
                    if not host:
                        return _deny("scope", "HTTP credential tool requires url or host")
                    try:
                        port = int(call.arguments.get("port") or 80)
                    except (TypeError, ValueError):
                        return _deny("schema", "HTTP credential tool requires an integer port")
                    login_path = str(call.arguments.get("login_path") or "/login")
                    url = f"http://{host}:{port}{login_path}"
                allowed, reason = self.scope_checker.check_url(url, run.scope)
                if not allowed:
                    allowed, reason = self.scope_checker.check_pivot_url(url, run.scope)
                if not allowed:
                    return _deny("scope", reason)
                success_url = str(call.arguments.get("success_url") or "").strip()
                if success_url:
                    s_allowed, s_reason = self.scope_checker.check_url(
                        success_url, run.scope
                    )
                    if not s_allowed:
                        s_allowed, s_reason = self.scope_checker.check_pivot_url(
                            success_url, run.scope
                        )
                    if not s_allowed:
                        return _deny("scope", f"success_url out of scope: {s_reason}")
                if (
                    call.arguments.get("verify_tls") is False
                    and not run.scope.allow_insecure_tls
                ):
                    return _deny("scope", "verify_tls=false is not authorized by the scope")
            else:
                host = str(call.arguments.get("host") or "").strip()
                if not host:
                    return _deny("scope", "pivot TCP tool requires host")
                raw_port = call.arguments.get("port")
                if raw_port is None and protocol == "ssh":
                    port = 22
                elif raw_port is None and protocol == "mysql":
                    port = 3306
                elif raw_port is None and protocol == "postgres":
                    port = 5432
                else:
                    try:
                        port = int(raw_port)
                    except (TypeError, ValueError):
                        return _deny("schema", "pivot TCP tool requires an integer port")
                allowed, reason = self.scope_checker.check_pivot_tcp(
                    host, port, run.scope
                )
                if not allowed:
                    allowed, reason, _addresses = self.scope_checker.check_tcp(
                        host, port, run.scope
                    )
                if not allowed:
                    return _deny("scope", reason)
        elif spec.scope_check == ScopeCheck.PIVOT:
            via_url = str(call.arguments.get("via_url") or "")
            target_url = str(call.arguments.get("target_url") or "")
            if not via_url or not target_url:
                return _deny("scope", "pivot tool requires via_url and target_url")
            if any(char in via_url + target_url for char in "\r\n"):
                return _deny("scope", "pivot URLs must not contain CR/LF")
            checked_via = (
                via_url.replace("{target}", "x")
                .replace("{target_b64}", "x")
                .replace("{cmd}", "x")
            )
            allowed, reason = self.scope_checker.check_url(checked_via, run.scope)
            if not allowed:
                return _deny("scope", f"pivot entry is out of scope: {reason}")
            allowed, reason = self.scope_checker.check_pivot_url(target_url, run.scope)
            if not allowed:
                return _deny("scope", f"pivot target is out of scope: {reason}")
            if (
                call.arguments.get("verify_tls") is False
                and not run.scope.allow_insecure_tls
            ):
                return _deny("scope", "verify_tls=false is not authorized by the scope")
        elif spec.scope_check == ScopeCheck.ARTIFACT_REF:
            artifact_id = str(call.arguments.get("artifact_id", ""))
            if not self.known_artifact(artifact_id):
                return _deny("artifact", f"unknown or inaccessible artifact: {artifact_id}")
        elif spec.scope_check == ScopeCheck.ANALYSIS_ARTIFACTS:
            refs = []
            for name in ("artifact_id", "key_artifact_id"):
                if call.arguments.get(name) is not None:
                    refs.append(call.arguments[name])
            refs.extend(call.arguments.get("artifact_ids") or [])
            if any(not isinstance(ref, str) or not self.known_artifact(ref) for ref in refs):
                return _deny("artifact", "unknown or inaccessible analysis artifact")
        elif spec.scope_check == ScopeCheck.COMMAND_ARGV:
            argv = call.arguments.get("argv") or []
            if not isinstance(argv, list) or not argv:
                return _deny("schema", "argv is required")
            allowed, reason = self.scope_checker.check_command([str(item) for item in argv])
            if not allowed:
                return _deny("scope", reason)
            basename = os.path.basename(str(argv[0]))
            if basename not in self.local_command_allowlist:
                return _deny("sandbox", f"command is not in the local allowlist: {basename}")
        elif spec.scope_check == ScopeCheck.LOCAL_PYTHON:
            sources = [
                name
                for name in ("stdin", "stdin_base64", "stdin_artifact_id")
                if call.arguments.get(name) is not None
            ]
            if len(sources) > 1:
                return _deny("limit", "local.python accepts at most one stdin source")
            if "stdin_artifact_id" in sources:
                artifact_id = str(call.arguments.get("stdin_artifact_id", ""))
                if not self.known_artifact(artifact_id):
                    return _deny("artifact", f"unknown or inaccessible artifact: {artifact_id}")
            if "\x00" in str(call.arguments.get("code") or ""):
                return _deny("limit", "local.python code must not contain NUL bytes")
        elif spec.scope_check != ScopeCheck.NONE:
            # Fail closed: a new ScopeCheck variant must add an explicit branch
            # here instead of silently inheriting an allow decision.
            return _deny("scope", f"unsupported scope check: {spec.scope_check.value}")
        return PolicyDecision(allowed=True)


def _host_header_parts(value: str, url: str) -> tuple[str, int] | None:
    parsed = urlsplit(url)
    default_port = 443 if parsed.scheme == "https" else 80
    text = value.strip().lower().rstrip(".")
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            if not rest[1:].isdigit():
                return None
            return host, int(rest[1:])
        return host, default_port
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        return host, int(port_text)
    return text, default_port


def _deny(code: str, reason: str) -> PolicyDecision:
    return PolicyDecision(allowed=False, reason_code=code, reason=reason)
