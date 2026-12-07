"""Thread-safe tool execution, wire ingestion, and deterministic flag bridge for V4."""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

from ...contracts import (
    ActionStatus,
    ObservationSource,
    Run,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from ...errors import BudgetExhausted, PlatformError
from ...graph import AttackGraph, WireTransaction
from ...ids import new_id
from ...jsonutil import canonical_json, sha256_hex
from ...redaction import redact_text
from ...skills import SkillRegistry, get_kb, list_kb_names
from ...timeutil import utc_now
from ...cookies import OriginCookieJar
from ...tool_context import ToolContext
from ..slim_runner import (
    ScopedArtifactReader,
    ScopedArtifactSink,
    _KNOWLEDGE_SCHEMA,
    _VIRTUAL_KNOWLEDGE_TOOL_NAME,
    _collect_tainted_strings,
    _compact_tool_output,
    _detect_callback_ip,
)

logger = logging.getLogger(__name__)

_VIRTUAL_KNOWLEDGE_SENTINEL = object()

_SCANNABLE_SOURCES = frozenset(
    {
        ObservationSource.TARGET_DIRECT,
        ObservationSource.TARGET_SCRIPT,
        ObservationSource.ARTIFACT,
    }
)


def api_tool_name(tool_id: str) -> str:
    return tool_id.replace(".", "_")


def tool_schema_openai(spec: Any) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": api_tool_name(spec.tool_id),
            "description": spec.description,
            "parameters": spec.input_schema,
        },
    }


def strip_reasoning_content(messages: list[dict[str, Any]]) -> None:
    """Strip assistant.reasoning_content before appending a new user turn."""
    for msg in messages:
        if msg.get("role") == "assistant" and "reasoning_content" in msg:
            msg.pop("reasoning_content", None)


class V4ToolBridge:
    """Shared, thread-safe execution & trust boundary for concurrent V4 workers."""

    def __init__(
        self,
        *,
        board: Any,
        run: Run,
        task: Any,
        catalog: Any,
        scope_checker: Any,
        extractor: Any,
        submitter: Any | None,
        config: Any,
        graph: AttackGraph,
        solved_event: threading.Event,
        skills: SkillRegistry | None = None,
        extra_carryover_refs: set[str] | None = None,
    ) -> None:
        self.board = board
        self.run_id = run.run_id
        self.task = task
        self.task_id = task.task_id
        self.catalog = catalog
        self.scope_checker = scope_checker
        self.extractor = extractor
        self.submitter = submitter
        self.config = config
        self.graph = graph
        self.solved_event = solved_event
        self.skills = skills
        self._skills_enabled = bool(getattr(config, "slim_skills_enabled", True)) and skills is not None
        self._extra_carryover_refs: set[str] = {str(x).strip() for x in (extra_carryover_refs or set()) if str(x).strip()}

        self._lock = threading.RLock()
        self._tool_calls_count = 0
        self._accepted_new_flags = 0
        self._consecutive_rejections = 0
        self._seen_candidate_hashes: set[str] = set()
        self._callback_ip = _detect_callback_ip(run.target)
        self._cookies = OriginCookieJar()

        self.workspace_dir = Path(board.state_dir) / "workspaces" / run.run_id
        self.workspace_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.workspace_dir / "scans").mkdir(parents=True, exist_ok=True)
        run_meta = run.metadata if isinstance(run.metadata, dict) else {}
        self.handout_dir = str(run_meta.get("handout_dir") or "").strip() or None
        self.challenge_mode = str(
            run_meta.get("challenge_mode")
            or ("offline_handout" if not run.target else "online_blackbox")
        )
        self._session_key_val = str(run_meta.get("session_key") or "")
        self._max_result_chars = int(getattr(config, "slim_max_tool_result_chars", 6400) or 6400)
        self._max_result_lines = int(getattr(config, "slim_max_tool_result_lines", 90) or 90)

    @property
    def tool_calls_count(self) -> int:
        with self._lock:
            return self._tool_calls_count

    @property
    def accepted_new_flags(self) -> int:
        with self._lock:
            return self._accepted_new_flags

    def list_workspace_scripts(self, *, limit: int = 12) -> list[str]:
        """List non-empty solver/probe script files currently present in workspace."""
        exts = {".py", ".sh", ".js", ".rb", ".go", ".c", ".pl"}
        out: list[tuple[float, str]] = []
        try:
            root = self.workspace_dir.resolve()
            for p in root.rglob("*"):
                if not p.is_file() or p.suffix.lower() not in exts:
                    continue
                rel = p.relative_to(root).as_posix()
                if any(part.startswith(".") for part in p.relative_to(root).parts):
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                if st.st_size <= 0:
                    continue
                out.append((st.st_mtime, rel))
        except Exception:
            return []
        out.sort(key=lambda pair: pair[0], reverse=True)
        return [rel for _, rel in out[: max(1, int(limit))]]

    def workspace_file_exists(self, script_path: str) -> bool:
        """Verify that a claimed workspace script path resolves strictly inside workspace."""
        raw = str(script_path or "").strip()
        if not raw:
            return False
        try:
            root = self.workspace_dir.resolve()
            cand = Path(raw)
            if not cand.is_absolute():
                cand = (root / raw).resolve()
            else:
                cand = cand.resolve()
            cand.relative_to(root)
            return cand.is_file() and cand.stat().st_size > 0
        except Exception:
            return False

    def select_tools_for_role(self, allowlist: tuple[str, ...]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Build a focused tool view for a specialist worker role."""
        run = self.board.get_run(self.run_id)
        names: list[str] = []
        want_knowledge = False
        for tool_id in allowlist:
            if tool_id == _VIRTUAL_KNOWLEDGE_TOOL_NAME:
                want_knowledge = True
                continue
            if self.challenge_mode == "offline_handout" and not run.target:
                if tool_id in {"http.request", "http.probe", "http.compare", "browser.act", "oob.listen", "ssh.exec"}:
                    continue
            if tool_id == "ssh.exec" and not (getattr(self.config, "enable_ssh", False) and run.scope.allow_raw_tcp):
                continue
            if self.catalog.has(tool_id) and tool_id not in names:
                names.append(tool_id)
        if self.catalog.has("fixture.replay") and "fixture.replay" not in names:
            names.append("fixture.replay")
        tool_map: dict[str, Any] = {}
        schemas: list[dict[str, Any]] = []
        for tool_id in names:
            plugin = self.catalog.get(tool_id)
            if plugin is None:
                continue
            spec = plugin.spec()
            tool_map[api_tool_name(spec.tool_id)] = plugin
            tool_map[spec.tool_id] = plugin
            schemas.append(tool_schema_openai(spec))
        if want_knowledge and self._skills_enabled and self.skills is not None:
            tool_map[_VIRTUAL_KNOWLEDGE_TOOL_NAME] = _VIRTUAL_KNOWLEDGE_SENTINEL
            schemas.append(_KNOWLEDGE_SCHEMA)
        return tool_map, schemas

    def _handle_knowledge(self, worker_id: str, args: dict[str, Any]) -> tuple[str, bool, dict[str, Any]]:
        if not self._skills_enabled or self.skills is None:
            return (
                json.dumps(
                    {
                        "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                        "status": "tool_error",
                        "error_code": "knowledge_disabled",
                        "error_message": "knowledge skills are disabled in config",
                    },
                    ensure_ascii=False,
                ),
                False,
                {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "tool_error", "error_code": "knowledge_disabled"},
            )
        action = str(args.get("action") or "search").strip().lower()
        if action in {"skill", "kb"}:
            name = str(args.get("name") or "").strip()
            skill = self.skills.get(name) if action == "skill" else None
            if skill is not None:
                content = f"# {skill.name}\n{skill.description}\n\n{skill.body}"
                self.board.append_event(
                    self.run_id,
                    "v4_knowledge_queried",
                    {"worker_id": worker_id, "action": "skill", "name": skill.name, "hit": True},
                )
                return (
                    json.dumps(
                        {
                            "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                            "status": "ok",
                            "kind": "skill",
                            "advisory_only": True,
                            "name": skill.name,
                            "description": skill.description,
                            "content": content[:8000],
                        },
                        ensure_ascii=False,
                    ),
                    False,
                    {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "ok", "kind": "skill", "name": skill.name},
                )
            kb_entry = get_kb(name)
            if kb_entry is not None:
                self.board.append_event(
                    self.run_id,
                    "v4_knowledge_queried",
                    {"worker_id": worker_id, "action": "kb", "name": kb_entry["name"], "hit": True},
                )
                return (
                    json.dumps(
                        {
                            "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                            "status": "ok",
                            "kind": "kb",
                            "advisory_only": True,
                            "name": kb_entry["name"],
                            "description": kb_entry["description"],
                            "content": kb_entry["content"][:8000],
                        },
                        ensure_ascii=False,
                    ),
                    False,
                    {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "ok", "kind": "kb", "name": kb_entry["name"]},
                )
            return (
                json.dumps(
                    {
                        "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                        "status": "tool_error",
                        "error_code": "unknown_skill" if action == "skill" else "unknown_kb",
                        "error_message": f"no such {action}: {name}",
                        "available_skills": self.skills.names()[:40],
                        "available_kb": list_kb_names()[:40],
                    },
                    ensure_ascii=False,
                ),
                False,
                {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "tool_error", "error_code": "unknown_kb"},
            )
        query = str(args.get("query") or "").strip()
        if not query:
            return (
                json.dumps(
                    {
                        "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                        "status": "tool_error",
                        "error_code": "missing_query",
                        "error_message": "provide query for action='search' or name for action='skill'|'kb'",
                        "available_skills": self.skills.names()[:40],
                        "available_kb": list_kb_names()[:40],
                    },
                    ensure_ascii=False,
                ),
                False,
                {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "tool_error", "error_code": "missing_query"},
            )
        results = self.skills.search(query, limit=6)
        self.board.append_event(
            self.run_id,
            "v4_knowledge_queried",
            {"worker_id": worker_id, "action": "search", "query": query[:120], "hits": len(results)},
        )
        return (
            json.dumps(
                {
                    "tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME,
                    "status": "ok",
                    "advisory_only": True,
                    "query": query,
                    "results": results,
                },
                ensure_ascii=False,
            ),
            False,
            {"tool_id": _VIRTUAL_KNOWLEDGE_TOOL_NAME, "status": "ok", "hits": len(results)},
        )

    def _scope_precheck(self, tool_id: str, args: dict[str, Any], run: Run) -> tuple[bool, str]:
        if tool_id in {"http.request", "http.probe", "http.compare"}:
            urls: list[str] = []
            if args.get("url"):
                urls.append(str(args["url"]))
            if args.get("base_url"):
                urls.append(str(args["base_url"]))
            for req in args.get("requests") or []:
                if isinstance(req, dict) and req.get("url"):
                    urls.append(str(req["url"]))
            for u in urls:
                ok, reason = self.scope_checker.check_url(u, run.scope)
                if not ok:
                    return False, f"scope_rejected: {reason}"
        elif tool_id == "browser.act":
            u = str(args.get("url") or "").strip()
            if u:
                ok, reason = self.scope_checker.check_url(u, run.scope)
                if not ok:
                    return False, f"scope_rejected: {reason}"
        elif tool_id == "ssh.exec":
            host = str(args.get("host") or "").strip()
            port = int(args.get("port") or 22)
            if host:
                ok, reason, _ = self.scope_checker.check_tcp(host, port, run.scope)
                if not ok:
                    return False, f"scope_rejected: {reason}"
        return True, ""

    def _build_tool_context(self, run: Run, action_id: str, worker_id: str) -> ToolContext:
        rem = self.board.budget_state(self.run_id).wall_seconds_remaining
        options: dict[str, Any] = {
            "action_id": action_id,
            "worker_id": worker_id,
            "workspace": str(self.workspace_dir),
            "workspace_dir": str(self.workspace_dir),
            "enable_workbench": True,
            "workbench_network_mode": str(
                getattr(self.config, "slim_workbench_network_mode", "broker") or "broker"
            ),
            "workbench_allow_unsandboxed": bool(
                getattr(self.config, "slim_workbench_allow_unsandboxed", False)
            ),
            "workbench_max_connections": int(
                getattr(self.config, "slim_workbench_max_connections", 100_000) or 100_000
            ),
            "workbench_max_connections_per_call": int(
                getattr(self.config, "slim_workbench_max_connections_per_call", 512) or 512
            ),
            "workbench_max_connections_per_minute": int(
                getattr(self.config, "slim_workbench_max_connections_per_minute", 1500) or 1500
            ),
            "workbench_max_bytes": int(
                getattr(self.config, "slim_workbench_max_bytes", 134_217_728) or 134_217_728
            ),
            "target_url": run.target or "",
            "enable_ssh": bool(getattr(self.config, "enable_ssh", False)),
            "enable_pivot": bool(getattr(self.config, "enable_pivot", False)),
            "callback_ip": self._callback_ip,
        }
        if self.handout_dir:
            options["handout_dir"] = self.handout_dir
        return ToolContext(
            run_id=self.run_id,
            instance_id=run.instance_id,
            scope=run.scope,
            scope_checker=self.scope_checker,
            artifact_sink=ScopedArtifactSink(self.board, self.run_id, run.instance_id),
            artifact_reader=ScopedArtifactReader(
                self.board,
                self.run_id,
                set(run.carryover_refs) | self._extra_carryover_refs,
            ),
            logger=logger,
            cancel_event=self.solved_event,
            deadline_monotonic=time.monotonic() + max(0.1, float(rem)),
            cookie_jar=self._cookies,
            options=options,
        )

    def _ingest_wire_transactions(self, result: ToolResult, call_seq: int) -> str:
        meta = result.metadata if isinstance(result.metadata, dict) else {}
        raw_txs = meta.get("wire_transactions")
        if not isinstance(raw_txs, list) or not raw_txs:
            return ""
        totals = {"endpoints": 0, "coverage": 0, "anomalies": 0, "principals": 0, "hosts": 0}
        for item in raw_txs[:64]:
            if not isinstance(item, dict):
                continue
            try:
                tx = WireTransaction.from_dict(item)
                d = self.graph.ingest_transaction(tx, call_seq=call_seq)
                for k in totals:
                    totals[k] += d.get(k, 0)
            except Exception:
                continue
        parts = [f"+{v} {k}" for k, v in totals.items() if v > 0]
        return f"[graph_delta: {', '.join(parts)}]" if parts else ""

    def _extract_and_submit(self, result: ToolResult) -> tuple[list[str], bool]:
        """Deterministic host-side flag extraction & official platform reconciliation."""
        notices: list[str] = []
        completed_all = False
        with self._lock:
            run_fresh = self.board.get_run(self.run_id)
            is_offline = run_fresh.target is None
            tainted = set(self.board.tainted_hashes(self.run_id))
            meta = result.metadata if isinstance(result.metadata, dict) else {}
            workbench_had_network = (
                result.tool_id == "workbench.run"
                and not is_offline
                and (
                    int(meta.get("broker_connections_delta") or 0) > 0
                    or str(meta.get("network_mode") or "").lower() == "direct"
                )
            )
            ref_items: list[tuple[Any, bool, bool]] = []
            for ref in result.artifact_refs:
                if not ref.raw_complete or ref.truncated:
                    continue
                allow_offline_local = (
                    is_offline
                    and result.tool_id == "workbench.run"
                    and ref.observation_source == ObservationSource.LOCAL_DERIVATION
                )
                if ref.observation_source in _SCANNABLE_SOURCES or allow_offline_local:
                    ref_items.append((ref, allow_offline_local, False))
                elif workbench_had_network and ref.observation_source == ObservationSource.LOCAL_DERIVATION:
                    ref_items.append((ref, False, True))

            for ref, allow_offline_local, allow_networked_local in ref_items:
                if allow_networked_local and self._consecutive_rejections >= 3:
                    continue
                try:
                    raw = self.board.read_artifact(
                        ref.artifact_id,
                        run_id=self.run_id,
                        limit_bytes=min(int(ref.size_bytes), 4 * 1024 * 1024),
                    )
                except Exception:
                    continue
                found = self.extractor.extract(
                    run=run_fresh,
                    artifact=ref,
                    raw_bytes=raw,
                    source_class=ref.observation_source,
                    tainted_hashes=tainted,
                    strong_allowed=True,
                    allow_offline_local=allow_offline_local,
                    allow_networked_local=allow_networked_local,
                )
                if not found:
                    continue
                pending = []
                for cand in found:
                    if cand.value_sha256 in self._seen_candidate_hashes:
                        continue
                    self._seen_candidate_hashes.add(cand.value_sha256)
                    stored = self.board.add_candidate(cand)
                    if stored.status.value in {"accepted", "rejected", "duplicate", "echo_suppressed"}:
                        continue
                    pending.append(stored)
                if not pending:
                    continue
                if self.submitter is None:
                    notices.append(f"[flag_candidate extracted from {ref.artifact_id}]")
                    continue
                if len(pending) > 3:
                    pending = pending[:2]
                    notices.append("[batch_noise_guard: capped auto-submit to top 2 candidates]")
                for stored in pending:
                    if self._consecutive_rejections >= 6:
                        notices.append("[submission_circuit_open: >=6 consecutive rejections]")
                        return notices, False
                    if self.board.budget_state(self.run_id).submissions_remaining <= 0:
                        break
                    progress = self.board.get_progress(
                        run_fresh.platform,
                        run_fresh.challenge_id,
                        session_key=self._session_key_val,
                    )
                    try:
                        receipt = self.submitter.submit(run_fresh, stored, progress)
                    except PlatformError as exc:
                        notices.append(f"[submit_error: {exc.code}]")
                        continue
                    run_fresh = self.board.get_run(self.run_id)
                    self.graph.set_flag_progress(
                        run_fresh.official_correct_flag_count,
                        run_fresh.official_flag_count,
                    )
                    if receipt.status.value == "accepted":
                        self._consecutive_rejections = 0
                        self._accepted_new_flags += 1
                        notices.append(
                            f"[OFFICIAL FLAG ACCEPTED: {run_fresh.official_correct_flag_count}/{run_fresh.official_flag_count}]"
                        )
                        if run_fresh.official_is_completed or (
                            run_fresh.official_flag_count > 0
                            and run_fresh.official_correct_flag_count >= run_fresh.official_flag_count
                        ):
                            completed_all = True
                            self.solved_event.set()
                            return notices, True
                    elif receipt.status.value == "rejected":
                        self._consecutive_rejections += 1
                        notices.append("[OFFICIAL FLAG REJECTED]")
                    else:
                        notices.append(f"[OFFICIAL FLAG RECEIPT: {receipt.status.value}]")
        return notices, completed_all

    def execute(
        self,
        *,
        worker_id: str,
        tool_map: dict[str, Any],
        api_name: str,
        arguments_raw: str,
    ) -> tuple[str, bool, dict[str, Any]]:
        """Execute a single tool call safely under scope, ledger, wire-graph, and flag rules."""
        if self.solved_event.is_set():
            return "[cancelled: challenge already solved by sibling worker]", True, {}

        plugin = tool_map.get(api_name)
        if plugin is None:
            return (
                json.dumps(
                    {"status": "tool_error", "error_code": "unknown_tool", "message": f"tool not allowed for worker: {api_name}"},
                    ensure_ascii=False,
                ),
                False,
                {},
            )
        try:
            args = json.loads(arguments_raw) if arguments_raw.strip() else {}
            if not isinstance(args, dict):
                raise ValueError("arguments must be a JSON object")
        except Exception as exc:
            return (
                json.dumps(
                    {"status": "tool_error", "error_code": "invalid_json", "message": str(exc)},
                    ensure_ascii=False,
                ),
                False,
                {},
            )

        if plugin is _VIRTUAL_KNOWLEDGE_SENTINEL:
            return self._handle_knowledge(worker_id, args)

        spec = plugin.spec()
        run = self.board.get_run(self.run_id)
        ok_scope, scope_err = self._scope_precheck(spec.tool_id, args, run)
        if not ok_scope:
            self.board.append_event(
                self.run_id,
                "action_rejected",
                {"worker_id": worker_id, "tool_id": spec.tool_id, "reason": scope_err},
            )
            return (
                json.dumps(
                    {"tool_id": spec.tool_id, "status": "tool_error", "error_code": "scope_rejected", "message": scope_err},
                    ensure_ascii=False,
                ),
                False,
                {},
            )

        action_id = new_id("act")
        idem = sha256_hex(f"{self.run_id}:{worker_id}:{action_id}:{spec.tool_id}:{canonical_json(args)}")
        tool_call = ToolCall(
            action_id=action_id,
            run_id=self.run_id,
            task_id=self.task_id,
            tool_id=spec.tool_id,
            tool_version=spec.version,
            arguments=args,
            idempotency_key=idem,
        )
        budget_now = self.board.budget_state(self.run_id)
        try:
            self.board.reserve_action(self.task, tool_call, budget_now)
        except BudgetExhausted as exc:
            return (
                json.dumps(
                    {"tool_id": spec.tool_id, "status": "tool_error", "error_code": "budget_exhausted", "error_message": str(exc)},
                    ensure_ascii=False,
                ),
                False,
                {},
            )

        tainted_vals = _collect_tainted_strings(args)
        if tainted_vals:
            self.board.add_tainted_values(self.run_id, tainted_vals, first_action_id=action_id)

        self.board.start_action(action_id)
        with self._lock:
            self._tool_calls_count += 1
            call_seq = self._tool_calls_count

        ctx = self._build_tool_context(run, action_id, worker_id)
        try:
            result = plugin.execute(args, ctx)
        except Exception as exc:
            logger.exception("v4 tool execution failed: %s", spec.tool_id)
            now = utc_now()
            result = ToolResult(
                action_id=action_id,
                tool_id=spec.tool_id,
                tool_version=spec.version,
                status=ToolResultStatus.TOOL_ERROR,
                started_at=now,
                finished_at=now,
                duration_ms=0,
                preview=f"tool exception: {redact_text(str(exc))}",
                artifact_refs=[],
                metadata={"worker_id": worker_id},
                raw_complete=False,
                error_code="tool_exception",
                error_message=redact_text(str(exc)),
            )

        is_unknown = (
            result.status == ToolResultStatus.OUTCOME_UNKNOWN
            or bool((result.metadata or {}).get("outcome_unknown"))
        )
        if is_unknown:
            self.board.finish_action(action_id, result, ActionStatus.OUTCOME_UNKNOWN)
        else:
            self.board.finish_action(action_id, result, ActionStatus.OBSERVED)
            self.board.finish_action(action_id, result, ActionStatus.ASSESSED)

        delta_line = self._ingest_wire_transactions(result, call_seq)
        flag_notices, completed_all = self._extract_and_submit(result)

        run_after = self.board.get_run(self.run_id)
        official_summary = {
            "correct": run_after.official_correct_flag_count,
            "total": run_after.official_flag_count,
            "completed": run_after.official_is_completed,
        }
        out_text = _compact_tool_output(
            spec.tool_id,
            result,
            flag_notices,
            official_summary,
            notices=[delta_line] if delta_line else None,
            max_preview_chars=self._max_result_chars,
            max_preview_lines=self._max_result_lines,
        )
        return out_text, completed_all, {
            "tool_id": spec.tool_id,
            "status": result.status.value,
            "error_code": result.error_code,
            "artifact_ids": [r.artifact_id for r in result.artifact_refs],
        }
