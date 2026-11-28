"""Bounded read-only MySQL/PostgreSQL query tool.

Connections use credentials from environment/artifact only.  The default mode
is read-only (SELECT/SHOW/DESCRIBE/EXPLAIN/WITH); writing requires an explicit
authorized flag and remains scope-checked.
"""
from __future__ import annotations

import importlib
import json
import os
import re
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


_READ_ONLY = re.compile(
    r"(?is)^\s*(select|show|describe|desc|explain|with)\b"
)


def _password(ctx: ToolContext, args: dict[str, Any]) -> str:
    env_name = args.get("password_env")
    artifact_id = args.get("password_artifact_id")
    if bool(env_name) == bool(artifact_id):
        raise ValueError("provide exactly one of password_env/password_artifact_id")
    if env_name:
        value = os.environ.get(str(env_name), "")
        if not value:
            raise ValueError(f"environment variable is empty: {env_name}")
        return value
    raw = ctx.artifact_reader.read(str(artifact_id), 0, 65536)
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


def _read_only_query(query: str) -> bool:
    stripped = query.strip().rstrip(";").strip()
    if not stripped or ";" in stripped:
        return False
    return bool(_READ_ONLY.match(stripped))


def _jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return str(value)


class DbQueryTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="db.query",
                planning={
                    "purpose": "database-query",
                    "consumes": ["credential", "service"],
                    "produces": "loot",
                    "estimated_calls": 1,
                },
                version="1",
                description=(
                    "对授权 MySQL/PostgreSQL 执行有界只读查询；凭据只从 env/artifact "
                    "读取，默认拒绝写操作，结果落 artifact 并返回列/行摘要。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "engine": {"type": "string", "enum": ["mysql", "postgres"]},
                        "host": {"type": "string", "minLength": 1, "maxLength": 253},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "username": {"type": "string", "minLength": 1, "maxLength": 128},
                        "password_env": {"type": "string"},
                        "password_artifact_id": {"type": "string"},
                        "database": {"type": "string", "maxLength": 128},
                        "query": {"type": "string", "minLength": 1, "maxLength": 4096},
                        "max_rows": {"type": "integer", "minimum": 1, "maximum": 200},
                        "allow_write": {"type": "boolean"},
                        "timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 60},
                    },
                    "required": ["engine", "host", "username", "query"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "columns": {"type": "array"},
                        "row_count": {"type": "integer"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.HIGH,
                scope_tags=["authorized_target", "pivot"],
                scope_check=ScopeCheck.PIVOT_TCP,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=30,
                max_output_bytes=1_048_576,
                max_preview_bytes=8192,
                side_effect_class=SideEffectClass.POTENTIAL,
                retry_policy=RetryPolicy(
                    retryable=False, max_retries=0, idempotency_required=True
                ),
                requires_authorization=True,
                sandbox_profile="network-scoped",
                contract_test_ref="tests/contracts/test_db_query.py",
            )
        )

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        action_id = str(ctx.options.get("action_id", ""))
        if not ctx.options.get("enable_db"):
            return self._error(
                action_id,
                code="disabled",
                message="db.query is disabled; set enable_db=true",
                started_at=utc_now(),
            )
        engine = str(args.get("engine") or "")
        host = str(args.get("host") or "").strip()
        try:
            port = int(args.get("port") or (3306 if engine == "mysql" else 5432))
        except (TypeError, ValueError):
            port = 0
        username = str(args.get("username") or "")
        query = str(args.get("query") or "")
        if not host or not username or not query or port <= 0:
            return self._error(
                action_id, code="invalid_arguments",
                message="engine/host/username/query are required",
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
        if not args.get("allow_write") and not _read_only_query(query):
            return self._error(
                action_id,
                code="write_rejected",
                message="db.query is read-only unless allow_write=true",
                started_at=utc_now(),
            )
        try:
            password = _password(ctx, args)
        except (ValueError, OSError) as exc:
            return self._error(
                action_id, code="invalid_credentials", message=str(exc),
                started_at=utc_now(),
            )
        timeout = float(args.get("timeout_seconds") or self.spec().default_timeout_seconds)
        max_rows = min(int(args.get("max_rows") or 50), 200)
        database = str(args.get("database") or "")
        try:
            columns, rows = self._query(
                engine, host, port, username, password, database, query,
                timeout, max_rows,
            )
        except ImportError as exc:
            return self._error(
                action_id, code="db_unavailable", message=str(exc),
                started_at=utc_now(),
            )
        except Exception as exc:
            return self._error(
                action_id, code="db_error",
                message=f"{type(exc).__name__}: {exc}"[:1000],
                started_at=utc_now(),
            )
        payload = {
            "engine": engine,
            "host": host,
            "port": port,
            "database": database,
            "columns": columns,
            "rows": rows,
        }
        ref = self._write_artifact(
            ctx,
            json.dumps(payload, ensure_ascii=False, default=_jsonable).encode(),
            media_type="application/json",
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
                f"db.query {engine} {host}:{port} rows={len(rows)} "
                f"columns={columns[:8]}"
            ),
            artifact_refs=[ref],
            metadata={
                "engine": engine,
                "host": host,
                "port": port,
                "database": database,
                "columns": columns,
                "row_count": len(rows),
            },
            raw_complete=True,
        )

    @staticmethod
    def _query(
        engine: str,
        host: str,
        port: int,
        username: str,
        password: str,
        database: str,
        query: str,
        timeout: float,
        max_rows: int,
    ) -> tuple[list[str], list[list[Any]]]:
        if engine == "mysql":
            pymysql = importlib.import_module("pymysql")
            conn = pymysql.connect(
                host=host, port=port, user=username, password=password,
                database=database or None, connect_timeout=timeout,
                read_timeout=timeout, write_timeout=timeout,
                charset="utf8mb4",
            )
            try:
                cursor = conn.cursor()
                cursor.execute(query)
                columns = [str(item[0]) for item in (cursor.description or [])]
                rows = cursor.fetchmany(max_rows)
                return columns, [[_jsonable(value) for value in row] for row in rows]
            finally:
                conn.close()
        if engine == "postgres":
            try:
                psycopg = importlib.import_module("psycopg")
                conn = psycopg.connect(
                    host=host, port=port, user=username, password=password,
                    dbname=database or None, connect_timeout=timeout,
                )
            except ImportError:
                psycopg2 = importlib.import_module("psycopg2")
                conn = psycopg2.connect(
                    host=host, port=port, user=username, password=password,
                    dbname=database or None, connect_timeout=timeout,
                )
            try:
                cursor = conn.cursor()
                cursor.execute(query)
                columns = [str(item[0]) for item in (cursor.description or [])]
                rows = cursor.fetchmany(max_rows)
                return columns, [[_jsonable(value) for value in row] for row in rows]
            finally:
                conn.close()
        raise ValueError(f"unsupported engine: {engine}")
