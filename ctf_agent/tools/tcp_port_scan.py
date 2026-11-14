"""Bounded TCP connect port scan for an authorized host.

One call resolves the host once per port through the scope checker (the
same TOCTOU-safe path ``tcp.exchange`` uses) and attempts one TCP connect
per port, classifying it as open / closed / timeout.  The full result is
archived as a target-direct artifact; open ports become ``service`` facts
through the deterministic fact ingestion.  This makes the "other services
on the same host" dimension visible without any HTTP surface.
"""
from __future__ import annotations

import json
import socket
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
from ..ports import MAX_SCAN_PORTS, preset_ports, scan_ports
from ..timeutil import utc_now
from .base import BaseTool, ToolContext


class TcpPortScanTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="tcp.port_scan",
                planning={"purpose": "service-coverage", "consumes": ["host", "service", "endpoint"],
                          "produces": "service", "requires_raw_tcp": True,
                          "accepts_negative_endpoints": True},
                version="1",
                description=(
                    "对已授权主机做有界 TCP connect 端口探测（ports_preset=common "
                    "或显式 ports，每次最多 64 个），发现同主机非 HTTP 服务面；"
                    "开放端口会形成 service 事实"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "ports": {
                            "type": "array",
                            "items": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 65535,
                            },
                            "minItems": 1,
                            "maxItems": MAX_SCAN_PORTS,
                            "uniqueItems": True,
                        },
                        "ports_preset": {
                            "type": "string",
                            "enum": list(["common"]),
                        },
                        "connect_timeout_seconds": {
                            "type": "number",
                            "minimum": 0.5,
                            "maximum": 5,
                        },
                    },
                    "required": ["host"],
                    "anyOf": [{"required": ["ports"]}, {"required": ["ports_preset"]}],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "open_ports": {"type": "array"},
                        "scanned": {"type": "integer"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.TCP_PORTS,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=90,
                max_output_bytes=262144,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=False,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_tool_contracts.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        host = str(args["host"]).strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not host or "://" in host or any(char in host for char in "\x00\r\n /\\"):
            return self._error(
                action_id, code="invalid_host", message="invalid scan host",
                started_at=started,
            )
        ports = scan_ports(args)
        if not ports:
            return self._error(
                action_id,
                code="invalid_arguments",
                message="provide ports or ports_preset",
                started_at=started,
            )
        timeout = max(0.5, min(float(args.get("connect_timeout_seconds", 2.0)), 5.0))

        results: list[dict[str, Any]] = []
        skipped = 0
        for port in ports:
            remaining = ctx.remaining_seconds()
            if remaining is not None and remaining <= 0.5:
                results.append(
                    {"port": port, "state": "skipped_budget", "detail": None}
                )
                skipped += 1
                continue
            if ctx.should_cancel():
                results.append({"port": port, "state": "skipped_cancelled", "detail": None})
                skipped += 1
                continue
            per_port_timeout = (
                timeout if remaining is None else min(timeout, max(0.5, remaining))
            )
            allowed, reason, addresses = ctx.scope_checker.check_tcp(
                host, port, ctx.scope
            )
            if not allowed:
                # Fail fast like tcp.exchange: the precheck rejects partial
                # authorization up front, so reaching here means the whole
                # scan is outside the scope.
                return self._error(
                    action_id,
                    code="scope_rejected",
                    message=f"port {port}: {reason}",
                    started_at=started,
                    metadata={"host": host, "port": port},
                )
            results.append(
                _probe_port(host, port, addresses, per_port_timeout)
            )

        open_ports = [item["port"] for item in results if item["state"] == "open"]
        report = {
            "host": host,
            "requested_ports": len(ports),
            "results": results,
            "open_ports": open_ports,
        }
        body = json.dumps(report, ensure_ascii=False, indent=1).encode("utf-8")
        ref = self._write_artifact(
            ctx,
            body,
            media_type="application/json",
            observation_source=ObservationSource.TARGET_DIRECT,
            source_action_id=action_id or None,
            max_output_bytes=self.spec().max_output_bytes,
            truncated=skipped > 0,
        )
        counts: dict[str, int] = {}
        for item in results:
            counts[item["state"]] = counts.get(item["state"], 0) + 1
        preview = (
            f"host {host}: open={open_ports or '[]'}; "
            + ", ".join(f"{name}={count}" for name, count in sorted(counts.items()))
        )[: self.spec().max_preview_bytes]
        metadata = {
            "host": host,
            "results": results,
            "open_ports": open_ports,
            "scanned": len(ports),
            "skipped": skipped,
            "preset_ports": list(preset_ports(str(args.get("ports_preset") or ""))),
            "target_status": None,
        }
        status = ToolResultStatus.OK
        error_code = None
        error_message = None
        if skipped and skipped >= len(ports):
            status = ToolResultStatus.TIMEOUT
            error_code = "budget_exhausted"
            error_message = "scan budget exhausted before any port was probed"
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=status,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[ref],
            metadata=metadata,
            raw_complete=ref.raw_complete and skipped == 0,
            truncation_reason=(
                f"{skipped} ports skipped (budget/cancel)" if skipped else None
            ),
            error_code=error_code,
            error_message=error_message,
        )


def _probe_port(
    host: str,
    port: int,
    addresses: list[tuple[int, tuple]],
    timeout: float,
) -> dict[str, Any]:
    """Connect to the first checked sockaddr; one probe, one classification."""
    import time as _time

    deadline = _time.monotonic() + timeout
    for family, sockaddr in addresses:
        remaining = deadline - _time.monotonic()
        if remaining <= 0:
            return {"port": port, "state": "timeout", "detail": "connect deadline"}
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(max(0.1, remaining))
        try:
            sock.connect(sockaddr)
        except ConnectionRefusedError:
            sock.close()
            return {"port": port, "state": "closed", "detail": None}
        except socket.timeout:
            sock.close()
            return {"port": port, "state": "timeout", "detail": None}
        except OSError as exc:
            sock.close()
            return {"port": port, "state": "error", "detail": str(exc)[:120]}
        try:
            sock.close()
        except OSError:
            pass
        return {"port": port, "state": "open", "detail": str(sockaddr[0])}
    return {"port": port, "state": "error", "detail": "no authorized address"}
