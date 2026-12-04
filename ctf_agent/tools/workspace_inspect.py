"""Read-only IDE-grade workspace & handout inspection tool (tree / search / read).

Strictly ``LOCAL_DERIVATION`` (``advisory_only``): confined to the current run's
workspace directory and staged read-only handout directory, preventing path
traversal or symlink escapes while eliminating noisy truncated ``workbench.run``
cat/grep scripts.
"""
from __future__ import annotations

import fnmatch
import re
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
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import BaseTool, ToolContext

_NOISE_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", ".idea", ".vscode"})
_MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per scanned text file
_MAX_EXACT_COUNT_BYTES = 2 * 1024 * 1024  # Count exact total_lines only for <= 2 MiB files
_MAX_READ_LINES = 300
_MAX_READ_CHARS = 16_000
_MAX_SINGLE_LINE_CHARS = 4_000
_MAX_SEARCH_LINE_CHARS = 220


def _strip_workspace_prefix(raw_path: str) -> str:
    text = str(raw_path or "").strip().replace("\\", "/")
    if text in {"", ".", "./", "/workspace", "/workspace/"}:
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    while text.startswith("./"):
        text = text[2:]
    return text.rstrip("/")


def _resolve_confined_path(
    raw_path: str,
    *,
    workspace_root: Path | None,
    handout_root: Path | None,
) -> tuple[Path | None, str, str | None]:
    """Resolve ``raw_path`` strictly inside workspace_root or handout_root.

    Returns ``(resolved_path, display_prefix, error_message)``.
    """
    norm = _strip_workspace_prefix(raw_path)
    if "\x00" in norm:
        return None, "", "NUL byte not allowed in path"
    if norm.startswith("/"):
        return None, "", "absolute paths outside /workspace are forbidden"
    parts = [p for p in norm.split("/") if p]
    if any(p == ".." for p in parts):
        return None, "", "path traversal ('..') is forbidden"

    # Explicit handout/... mapping
    if parts and parts[0] == "handout":
        if handout_root is None or not handout_root.is_dir():
            return None, "", "handout directory is not available for this run"
        rel_parts = parts[1:]
        base = handout_root.resolve()
        candidate = (base.joinpath(*rel_parts) if rel_parts else base).resolve()
        try:
            candidate.relative_to(base)
        except ValueError:
            return None, "", "symlink or path escape outside handout directory"
        return candidate, "handout", None

    if workspace_root is None or not workspace_root.is_dir():
        return None, "", "workspace directory is not configured"
    base = workspace_root.resolve()
    candidate = (base.joinpath(*parts) if parts else base).resolve()
    # Allow following workspace/handout symlink directly into the official handout_root
    if handout_root is not None and handout_root.is_dir():
        h_base = handout_root.resolve()
        try:
            candidate.relative_to(h_base)
            return candidate, "handout", None
        except ValueError:
            pass
    try:
        candidate.relative_to(base)
    except ValueError:
        return None, "", "symlink or path escape outside workspace directory"
    return candidate, "", None


def _display_rel(path: Path, *, root: Path, prefix: str) -> str:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    if rel == ".":
        return prefix or "."
    return f"{prefix}/{rel}" if prefix else rel


def _is_binary_blob(head: bytes) -> bool:
    return b"\x00" in head[:1024]


class WorkspaceInspectTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="workspace.inspect",
                version="1",
                description=(
                    "只读精准检视当前工作区与 `handout/` 附件目录（advisory_only，不消耗网络也不截断刷屏）："
                    "支持三种模式："
                    "`tree`（查看目录结构与文件大小）、"
                    "`search`（按正则或关键词跨源码文件精准定位 `file:line: content`）、"
                    "`read`（按 `start_line`/`end_line` 带行号精准读取文件内容，单次最多 300 行）。"
                    "读源码/查配置/找路由与漏洞点时优先使用本工具，不要用 workbench.run 写脚本截断 cat/grep。"
                ),
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": ["tree", "search", "read"],
                            "description": "检视模式：tree / search / read",
                        },
                        "path": {
                            "type": "string",
                            "maxLength": 400,
                            "description": "相对路径（如 'handout', 'handout/_unpacked/src', 'handout/app.py', 'scans/out.txt'；留空表示工作区/附件根目录）",
                        },
                        "pattern": {
                            "type": "string",
                            "maxLength": 300,
                            "description": "search 模式的正则表达式或字面关键词",
                        },
                        "literal": {
                            "type": "boolean",
                            "default": False,
                            "description": "search 模式设为 true 时按纯字面量匹配（不解析正则元字符）",
                        },
                        "ignore_case": {
                            "type": "boolean",
                            "default": True,
                            "description": "search 模式是否忽略大小写（默认 true）",
                        },
                        "glob": {
                            "type": "string",
                            "maxLength": 120,
                            "description": "可选文件名过滤通配符（如 '*.py', '*.go', '*.java', '*.js'）",
                        },
                        "max_depth": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 10,
                            "default": 4,
                            "description": "tree 模式最大目录深度（默认 4）",
                        },
                        "max_results": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 250,
                            "default": 80,
                            "description": "tree/search 模式最大返回条数（默认 80）",
                        },
                        "start_line": {
                            "type": "integer",
                            "minimum": 1,
                            "default": 1,
                            "description": "read 模式起始行号（1-based，默认 1）",
                        },
                        "end_line": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "read 模式结束行号（含，默认 start_line + 149，单次上限 300 行）",
                        },
                    },
                    "required": ["mode"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.READ_ONLY,
                scope_tags=["local_state"],
                scope_check=ScopeCheck.NONE,
                evidence_class=ObservationSource.LOCAL_DERIVATION,
                default_timeout_seconds=10,
                max_output_bytes=32_768,
                max_preview_bytes=16_384,
                side_effect_class=SideEffectClass.NONE,
                retry_policy=RetryPolicy(retryable=False, max_retries=0),
                requires_authorization=False,
                sandbox_profile="in-process",
                contract_test_ref="tests/contracts/test_v3_single_agent_architecture.py",
            )
        )

    def _emit_ok(
        self,
        action_id: str,
        ctx: ToolContext,
        started,
        text: str,
        metadata: dict[str, Any],
    ) -> ToolResult:
        clean = redact_text(text)
        raw = clean.encode("utf-8", errors="replace")
        ref = ctx.artifact_sink.put_chunks(
            [raw],
            run_id=ctx.run_id,
            instance_id=ctx.instance_id,
            media_type="text/plain",
            source_tool=self.spec().tool_id,
            source_action_id=action_id or None,
            observation_source=ObservationSource.LOCAL_DERIVATION,
            max_bytes=self.spec().max_output_bytes,
            truncated=len(raw) > self.spec().max_output_bytes,
        )
        finished = utc_now()
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=finished,
            duration_ms=max(0, int((finished - started).total_seconds() * 1000)),
            preview=clean[: self.spec().max_preview_bytes],
            artifact_refs=[ref],
            metadata={"advisory_only": True, **metadata},
            raw_complete=len(raw) <= self.spec().max_output_bytes,
        )

    def _iter_confined_files(
        self,
        roots: list[tuple[Path, Path, str]],
        *,
        max_depth: int | None = None,
        glob_pat: str = "",
    ):
        """Yield ``(file_path, display_path, size_bytes)`` safely inside roots."""
        seen_real: set[Path] = set()
        for target, base_root, prefix in roots:
            base_resolved = base_root.resolve()
            if target.is_file():
                real = target.resolve()
                if real not in seen_real:
                    seen_real.add(real)
                    disp = _display_rel(real, root=base_resolved, prefix=prefix)
                    if not glob_pat or fnmatch.fnmatch(real.name, glob_pat) or fnmatch.fnmatch(disp, glob_pat):
                        try:
                            yield real, disp, real.stat().st_size
                        except OSError:
                            pass
                continue
            if not target.is_dir():
                continue
            target_resolved = target.resolve()
            stack: list[tuple[Path, int]] = [(target_resolved, 0)]
            while stack:
                cur, depth = stack.pop()
                try:
                    entries = sorted(cur.iterdir(), key=lambda p: p.name)
                except OSError:
                    continue
                dirs_to_push: list[tuple[Path, int]] = []
                for entry in entries:
                    if entry.name.startswith(".") and entry.name not in {".env", ".htaccess", ".slim_notes.md"}:
                        continue
                    if entry.is_symlink():
                        continue
                    if entry.is_dir():
                        if entry.name in _NOISE_DIRS:
                            continue
                        if max_depth is None or depth + 1 < max_depth:
                            dirs_to_push.append((entry, depth + 1))
                        continue
                    if not entry.is_file():
                        continue
                    real = entry.resolve()
                    try:
                        real.relative_to(base_resolved)
                    except ValueError:
                        continue
                    if real in seen_real:
                        continue
                    seen_real.add(real)
                    disp = _display_rel(real, root=base_resolved, prefix=prefix)
                    if glob_pat and not (
                        fnmatch.fnmatch(real.name, glob_pat) or fnmatch.fnmatch(disp, glob_pat)
                    ):
                        continue
                    try:
                        yield real, disp, real.stat().st_size
                    except OSError:
                        continue
                for d_item in reversed(dirs_to_push):
                    stack.append(d_item)

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        started = utc_now()
        action_id = str(ctx.options.get("action_id", ""))
        mode = str(args.get("mode") or "").strip().lower()
        raw_path = str(args.get("path") or "").strip()
        glob_pat = str(args.get("glob") or "").strip()
        ws_opt = ctx.options.get("workspace")
        hd_opt = ctx.options.get("handout_dir")
        ws_root = Path(str(ws_opt)).expanduser() if ws_opt else None
        hd_root = Path(str(hd_opt)).expanduser() if hd_opt else None

        if mode == "read":
            if not raw_path:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="read mode requires 'path'",
                    started_at=started,
                )
            resolved, prefix, err = _resolve_confined_path(
                raw_path, workspace_root=ws_root, handout_root=hd_root
            )
            if err or resolved is None:
                return self._error(
                    action_id,
                    code="path_denied",
                    message=err or "invalid path",
                    started_at=started,
                )
            if not resolved.is_file():
                return self._error(
                    action_id,
                    code="not_found",
                    message=f"file not found: {raw_path}",
                    started_at=started,
                )
            try:
                file_size = resolved.stat().st_size
                with resolved.open("rb") as fh:
                    head = fh.read(1024)
            except OSError as exc:
                return self._error(
                    action_id,
                    code="read_error",
                    message=str(exc),
                    started_at=started,
                )
            if _is_binary_blob(head):
                return self._error(
                    action_id,
                    code="binary_file",
                    message=f"{raw_path} is a binary file ({file_size} bytes); use workbench.run for binary inspection",
                    started_at=started,
                )
            start_line = max(1, int(args.get("start_line") or 1))
            req_end = args.get("end_line")
            end_line = int(req_end) if req_end is not None else start_line + 149
            end_line = max(start_line, min(end_line, start_line + _MAX_READ_LINES - 1))

            out_lines: list[str] = []
            char_count = 0
            truncated_chars = False
            has_more = False
            count_all = file_size <= _MAX_EXACT_COUNT_BYTES
            total_lines: int | None = 0 if count_all else None
            seen_lines = 0
            try:
                with resolved.open("r", encoding="utf-8", errors="replace") as fh:
                    for idx, raw_line in enumerate(fh, start=1):
                        seen_lines = idx
                        if idx < start_line:
                            continue
                        if idx > end_line:
                            has_more = True
                            if not count_all:
                                break
                            continue
                        if truncated_chars:
                            has_more = True
                            if not count_all:
                                break
                            continue
                        clean_line = raw_line.rstrip("\r\n")
                        if len(clean_line) > _MAX_SINGLE_LINE_CHARS:
                            clean_line = clean_line[:_MAX_SINGLE_LINE_CHARS] + "...[line truncated]"
                        formatted = f"{idx:5d} | {clean_line}"
                        if out_lines and char_count + len(formatted) + 1 > _MAX_READ_CHARS:
                            truncated_chars = True
                            has_more = True
                            if not count_all:
                                break
                            continue
                        out_lines.append(formatted)
                        char_count += len(formatted) + 1
            except OSError as exc:
                return self._error(
                    action_id,
                    code="read_error",
                    message=str(exc),
                    started_at=started,
                )
            if count_all:
                total_lines = seen_lines
            shown_end = start_line + len(out_lines) - 1 if out_lines else start_line - 1
            base_for_disp = hd_root if prefix == "handout" and hd_root else ws_root
            disp = _display_rel(resolved, root=base_for_disp or resolved.parent, prefix=prefix)
            total_label = str(total_lines) if total_lines is not None else "large_file"
            header = (
                f"[read] {disp} lines {start_line}-{shown_end} / {total_label} "
                f"({file_size} bytes)"
                + (" [char_cap_reached]" if truncated_chars else "")
                + (f" [more: start_line={shown_end + 1}]" if has_more else "")
            )
            body = header + "\n" + "\n".join(out_lines)
            return self._emit_ok(
                action_id,
                ctx,
                started,
                body,
                {
                    "mode": "read",
                    "path": disp,
                    "start_line": start_line,
                    "end_line": shown_end,
                    "total_lines": total_lines,
                    "has_more": has_more,
                    "streamed": True,
                },
            )

        # Resolve roots for tree / search
        roots: list[tuple[Path, Path, str]] = []
        if raw_path:
            resolved, prefix, err = _resolve_confined_path(
                raw_path, workspace_root=ws_root, handout_root=hd_root
            )
            if err or resolved is None:
                return self._error(
                    action_id,
                    code="path_denied",
                    message=err or "invalid path",
                    started_at=started,
                )
            if not resolved.exists():
                return self._error(
                    action_id,
                    code="not_found",
                    message=f"path not found: {raw_path}",
                    started_at=started,
                )
            base_root = hd_root if prefix == "handout" and hd_root else ws_root
            assert base_root is not None
            roots.append((resolved, base_root, prefix))
        else:
            if hd_root is not None and hd_root.is_dir():
                roots.append((hd_root, hd_root, "handout"))
            if ws_root is not None and ws_root.is_dir():
                roots.append((ws_root, ws_root, ""))
        if not roots:
            return self._error(
                action_id,
                code="workspace_unavailable",
                message="no workspace or handout directory configured",
                started_at=started,
            )

        max_results = max(1, min(250, int(args.get("max_results") or 80)))

        if mode == "tree":
            max_depth = max(1, min(10, int(args.get("max_depth") or 4)))
            rows: list[str] = []
            total_seen = 0
            for _, disp, size in self._iter_confined_files(
                roots, max_depth=max_depth, glob_pat=glob_pat
            ):
                total_seen += 1
                if len(rows) < max_results:
                    rows.append(f"{disp} ({size}B)")
            header = (
                f"[tree] path={raw_path or '.'} shown={len(rows)}/{total_seen}"
                + (f" glob={glob_pat}" if glob_pat else "")
            )
            body = header + ("\n" + "\n".join(rows) if rows else "\n(empty)")
            return self._emit_ok(
                action_id,
                ctx,
                started,
                body,
                {"mode": "tree", "shown": len(rows), "total": total_seen},
            )

        if mode == "search":
            pattern_str = str(args.get("pattern") or "")
            if not pattern_str:
                return self._error(
                    action_id,
                    code="invalid_arguments",
                    message="search mode requires non-empty 'pattern'",
                    started_at=started,
                )
            flags = re.IGNORECASE if bool(args.get("ignore_case", True)) else 0
            try:
                regex = re.compile(
                    re.escape(pattern_str) if bool(args.get("literal", False)) else pattern_str,
                    flags,
                )
            except re.error as exc:
                return self._error(
                    action_id,
                    code="invalid_regex",
                    message=f"invalid regex pattern: {exc}",
                    started_at=started,
                )

            matches: list[str] = []
            files_scanned = 0
            files_matched = 0
            truncated = False
            for fpath, disp, size in self._iter_confined_files(
                roots, max_depth=None, glob_pat=glob_pat
            ):
                if size <= 0 or size > _MAX_SEARCH_FILE_BYTES:
                    continue
                try:
                    blob = fpath.read_bytes()
                except OSError:
                    continue
                if _is_binary_blob(blob):
                    continue
                files_scanned += 1
                file_hit = False
                for line_no, line in enumerate(
                    blob.decode("utf-8", errors="replace").splitlines(), start=1
                ):
                    if regex.search(line):
                        file_hit = True
                        snippet = line.strip()
                        if len(snippet) > _MAX_SEARCH_LINE_CHARS:
                            snippet = snippet[: _MAX_SEARCH_LINE_CHARS - 3] + "..."
                        matches.append(f"{disp}:{line_no}: {snippet}")
                        if len(matches) >= max_results:
                            truncated = True
                            break
                if file_hit:
                    files_matched += 1
                if truncated:
                    break
            header = (
                f"[search] pattern={pattern_str!r} hits={len(matches)} "
                f"files_matched={files_matched} files_scanned={files_scanned}"
                + (" [truncated]" if truncated else "")
            )
            body = header + ("\n" + "\n".join(matches) if matches else "\n(no matches)")
            return self._emit_ok(
                action_id,
                ctx,
                started,
                body,
                {
                    "mode": "search",
                    "hits": len(matches),
                    "files_matched": files_matched,
                    "files_scanned": files_scanned,
                    "truncated": truncated,
                },
            )

        return self._error(
            action_id,
            code="invalid_arguments",
            message=f"unsupported mode: {mode!r}",
            started_at=started,
        )
