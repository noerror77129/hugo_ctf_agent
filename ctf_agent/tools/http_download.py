"""Bounded file download with artifact provenance and optional materialization.

Unlike ``http.request`` (which returns a model-facing preview and caps the
whole exchange at 1 MiB), this tool archives the target file body itself and
can copy it into the per-run workspace for local processing.  Every redirect
hop is scope-checked and credentials are not forwarded across origins.
"""
from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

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
from ..cookies import get_jar
from ..redaction import decode_preview, redact_url
from ..timeutil import utc_now
from .base import BaseTool, ToolContext
from .http_common import (
    REDIRECT_STATUSES,
    carry_set_cookie,
    checked_headers,
    cookie_header,
    origin_of,
    strip_credentials,
)


_MAX_BYTES = 64 * 1024 * 1024
_DEFAULT_BYTES = 16 * 1024 * 1024
_MAX_REDIRECTS = 5
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_CONTENT_DISPOSITION_NAME = re.compile(
    r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", re.IGNORECASE
)


def _safe_filename(value: str) -> str:
    name = Path(str(value).replace("\\", "/")).name
    name = _SAFE_NAME.sub("_", name).strip("._")
    if not name:
        name = "download.bin"
    return name[:80]


def _choose_filename(args: dict[str, Any], content_disposition: str, url: str) -> str:
    explicit = str(args.get("filename") or "").strip()
    if explicit:
        return _safe_filename(explicit)
    if content_disposition:
        match = _CONTENT_DISPOSITION_NAME.search(content_disposition)
        if match:
            return _safe_filename(unquote(match.group(1)))
    path_name = Path(urlsplit(url).path).name
    if path_name:
        return _safe_filename(unquote(path_name))
    return "download.bin"


def _file_chunks(path: Path):
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            yield chunk


def _unique_target(directory: Path, name: str, suffix: str) -> Path:
    candidate = directory / name
    if not candidate.exists():
        return candidate
    stem = candidate.stem or "download"
    ext = candidate.suffix
    return directory / f"{stem}-{suffix}{ext}"


class HttpDownloadTool(BaseTool):
    def __init__(self) -> None:
        super().__init__(
            ToolSpec(
                tool_id="http.download",
                planning={"purpose": "artifact-acquisition", "consumes": ["endpoint"],
                          "produces": "loot"},
                version="1",
                description="下载已授权目标的完整文件，按上限流式落盘并保存 sha256；可选 materialize 到 run workspace",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "url": {"type": "string", "minLength": 1, "pattern": "^https?://"},
                        "headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "follow_redirects": {"type": "boolean"},
                        "verify_tls": {"type": "boolean"},
                        "max_bytes": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": _MAX_BYTES,
                        },
                        "filename": {"type": "string", "minLength": 1, "maxLength": 128},
                        "materialize": {"type": "boolean"},
                    },
                    "required": ["url"],
                },
                output_schema={
                    "type": "object",
                    "properties": {
                        "preview": {"type": "string"},
                        "artifact_refs": {"type": "array"},
                        "status_code": {"type": ["integer", "null"]},
                        "sha256": {"type": "string"},
                        "size_bytes": {"type": "integer"},
                        "workspace_path": {"type": ["string", "null"]},
                        "truncated": {"type": "boolean"},
                    },
                    "required": ["preview", "artifact_refs"],
                },
                risk_level=RiskLevel.NETWORK,
                scope_tags=["authorized_target"],
                scope_check=ScopeCheck.HTTP_URL,
                evidence_class=ObservationSource.TARGET_DIRECT,
                default_timeout_seconds=60,
                max_output_bytes=_MAX_BYTES,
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
        url = str(args["url"]).strip()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return self._error(
                action_id,
                code="invalid_url",
                message="URL must be http(s)",
                started_at=started,
            )
        if not ctx.scope.allow_insecure_tls and args.get("verify_tls") is False:
            return self._error(
                action_id,
                code="insecure_tls_not_authorized",
                message="verify_tls=false is not authorized by the scope",
                started_at=started,
            )
        try:
            headers = checked_headers(args.get("headers") or {})
        except ValueError as exc:
            return self._error(
                action_id, code="invalid_arguments", message=str(exc), started_at=started
            )
        cookies = {str(k): str(v) for k, v in (args.get("cookies") or {}).items()}
        follow = bool(args.get("follow_redirects", True))
        verify = bool(args.get("verify_tls", True))
        materialize = bool(args.get("materialize", False))
        try:
            max_bytes = int(args.get("max_bytes", _DEFAULT_BYTES))
        except (TypeError, ValueError):
            return self._error(
                action_id,
                code="invalid_arguments",
                message="max_bytes must be an integer",
                started_at=started,
            )
        max_bytes = max(1, min(max_bytes, _MAX_BYTES, self.spec().max_output_bytes))

        workspace_text = str(ctx.options.get("workspace") or "").strip()
        if not workspace_text:
            return self._error(
                action_id,
                code="workspace_not_configured",
                message="http.download requires a run workspace",
                started_at=started,
            )
        workspace = Path(workspace_text).expanduser()
        workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        workspace_resolved = workspace.resolve()
        download_dir = workspace / "downloads"
        download_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        download_dir_resolved = download_dir.resolve()
        if workspace_resolved != download_dir_resolved and workspace_resolved not in download_dir_resolved.parents:
            return self._error(
                action_id,
                code="workspace_not_configured",
                message="download directory escapes the run workspace",
                started_at=started,
            )

        timeout = float(ctx.options.get("timeout_seconds") or self.spec().default_timeout_seconds)
        remaining = ctx.remaining_seconds()
        if remaining is not None:
            timeout = max(0.1, min(timeout, remaining))

        temp_path = download_dir / f".tmp-{secrets.token_hex(8)}"
        current_url = url
        redirects: list[dict[str, Any]] = []
        session_restored = False
        final_url = url
        status_code: int | None = None
        reason = ""
        media_type = "application/octet-stream"
        content_length: int | None = None
        content_encoding: str | None = None
        response_headers: dict[str, str] = {}
        total = 0
        truncated = False
        cancelled = False
        redirect_limit_hit = False
        finished = False
        jar = get_jar(ctx)

        try:
            with httpx.Client(
                verify=verify,
                timeout=httpx.Timeout(timeout),
                trust_env=False,
                follow_redirects=False,
            ) as client:
                for hop in range(_MAX_REDIRECTS + 1):
                    if ctx.should_cancel():
                        cancelled = True
                        break
                    allowed, reason_text = ctx.scope_checker.check_url(current_url, ctx.scope)
                    if not allowed:
                        return self._error(
                            action_id,
                            code="scope_rejected",
                            message=reason_text,
                            started_at=started,
                            metadata={"url": redact_url(current_url), "redirects": redirects},
                        )
                    client.cookies.clear()
                    request_headers = dict(headers)
                    request_headers.setdefault("Accept-Encoding", "identity")
                    cookie_value = cookie_header(jar, current_url, cookies)
                    if cookie_value:
                        request_headers.setdefault("Cookie", cookie_value)
                    with client.stream(
                        "GET", current_url, headers=request_headers
                    ) as response:
                        set_cookie_headers = list(response.headers.get_list("set-cookie"))
                        location = response.headers.get("location")
                        if jar is not None:
                            session_restored = (
                                jar.observe(
                                    current_url,
                                    set_cookie_headers,
                                    status_code=response.status_code,
                                    location=location,
                                )
                                or session_restored
                            )
                        if (
                            follow
                            and response.status_code in REDIRECT_STATUSES
                            and location
                        ):
                            next_url = urljoin(current_url, location)
                            redirects.append(
                                {
                                    "status": response.status_code,
                                    "from": redact_url(current_url),
                                    "to": redact_url(next_url),
                                }
                            )
                            if hop >= _MAX_REDIRECTS:
                                redirect_limit_hit = True
                                break
                            if origin_of(next_url) != origin_of(current_url):
                                strip_credentials(headers)
                                cookies.clear()
                            else:
                                carry_set_cookie(cookies, set_cookie_headers)
                            current_url = next_url
                            continue

                        final_url = current_url
                        status_code = response.status_code
                        reason = response.reason_phrase
                        media_type = response.headers.get(
                            "content-type", "application/octet-stream"
                        )
                        content_encoding = response.headers.get("content-encoding")
                        length_text = response.headers.get("content-length")
                        try:
                            content_length = int(length_text) if length_text else None
                        except ValueError:
                            content_length = None
                        response_headers = {
                            key: value
                            for key, value in response.headers.multi_items()
                            if key.lower() != "set-cookie"
                        }
                        preview_buffer = bytearray()
                        fd = os.open(
                            temp_path,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600,
                        )
                        try:
                            with os.fdopen(fd, "wb") as handle:
                                for chunk in response.iter_raw():
                                    if ctx.should_cancel():
                                        cancelled = True
                                        truncated = True
                                        break
                                    if not chunk:
                                        continue
                                    room = max_bytes - total
                                    if room <= 0:
                                        truncated = True
                                        break
                                    piece = chunk if len(chunk) <= room else chunk[:room]
                                    handle.write(piece)
                                    total += len(piece)
                                    if len(preview_buffer) < self.spec().max_preview_bytes:
                                        preview_buffer.extend(
                                            piece[
                                                : self.spec().max_preview_bytes
                                                - len(preview_buffer)
                                            ]
                                        )
                                    if len(chunk) > room:
                                        truncated = True
                                        break
                                handle.flush()
                                os.fsync(handle.fileno())
                        except BaseException:
                            try:
                                os.unlink(temp_path)
                            except OSError:
                                pass
                            raise
                        finished = True
                        break
                if redirect_limit_hit:
                    return self._error(
                        action_id,
                        code="too_many_redirects",
                        message=f"exceeded {_MAX_REDIRECTS} redirects",
                        started_at=started,
                        metadata={
                            "redirects": redirects,
                            "status_code": status_code,
                            "url": redact_url(current_url),
                        },
                    )
                if not finished and not cancelled:
                    return self._error(
                        action_id,
                        code="no_response",
                        message="no final response produced",
                        started_at=started,
                        metadata={"redirects": redirects},
                    )
        except httpx.TimeoutException as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="timeout",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )
        except httpx.HTTPError as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="http_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )
        except Exception as exc:
            return self._error(
                action_id,
                status=ToolResultStatus.OUTCOME_UNKNOWN,
                code="tool_error",
                message=redact_url(str(exc)),
                started_at=started,
                metadata={"outcome_unknown": True},
            )
        finally:
            if not finished or cancelled:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if cancelled:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return self._error(
                action_id,
                status=ToolResultStatus.TIMEOUT,
                code="cancelled",
                message="download cancelled",
                started_at=started,
                metadata={
                    "cancelled": True,
                    "bytes_read": total,
                    "truncated": True,
                    "redirects": redirects,
                },
            )

        if not temp_path.is_file():
            return self._error(
                action_id,
                code="no_response",
                message="download produced no body file",
                started_at=started,
            )

        content_length_mismatch = (
            content_length is not None
            and not truncated
            and content_length != total
        )
        if content_length_mismatch:
            # A short/long body means the capture is not the complete declared
            # representation; never let FlagExtractor treat it as complete.
            truncated = True
        try:
            ref = ctx.artifact_sink.put_chunks(
                _file_chunks(temp_path),
                run_id=ctx.run_id,
                instance_id=ctx.instance_id,
                media_type=media_type,
                source_tool=self.spec().tool_id,
                source_action_id=action_id or None,
                observation_source=ObservationSource.TARGET_DIRECT,
                max_bytes=self.spec().max_output_bytes,
                truncated=truncated,
            )
        except Exception as exc:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return self._error(
                action_id,
                code="artifact_write_error",
                message=str(exc),
                started_at=started,
            )

        content_disposition = next(
            (
                value
                for key, value in response_headers.items()
                if key.lower() == "content-disposition"
            ),
            "",
        )
        chosen_name = _choose_filename(args, content_disposition, final_url)
        workspace_path = None
        sandbox_path = None
        materialize_error = None
        materialized = False
        if materialize:
            if truncated or cancelled:
                materialize_error = (
                    "download is truncated; increase max_bytes before materializing"
                )
            else:
                target = _unique_target(download_dir_resolved, chosen_name, ref.sha256[:8])
                try:
                    os.replace(temp_path, target)
                    materialized = True
                    workspace_path = str(target.relative_to(workspace_resolved))
                    sandbox_path = "/workspace/" + workspace_path
                except OSError as exc:
                    materialize_error = str(exc)
        if not materialized:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

        preview_body = decode_preview(
            bytes(preview_buffer),
            media_type,
            self.spec().max_preview_bytes,
        )
        summary = (
            f"GET {redact_url(url)} -> {status_code} "
            f"({total} bytes, sha256 {ref.sha256[:12]})"
        )
        if sandbox_path:
            summary += f" materialized={sandbox_path}"
        if materialize_error:
            summary += f" materialize_error={materialize_error}"
        preview = f"{summary}\n{preview_body}"[: self.spec().max_preview_bytes]

        final_cookies: dict[str, str] = {}
        if jar is not None:
            final_cookies.update(jar.values(final_url))
        final_cookies.update(cookies)
        metadata = {
            "method": "GET",
            "url": redact_url(url),
            "final_url": redact_url(final_url),
            "status_code": status_code,
            "reason": reason,
            "content_type": media_type,
            "content_encoding": content_encoding,
            "content_length": content_length,
            "content_length_mismatch": content_length_mismatch,
            "bytes_read": total,
            "sha256": ref.sha256,
            "redirects": redirects,
            "cookies": final_cookies,
            "session_restored": session_restored,
            "truncated": truncated,
            "filename": chosen_name,
            "workspace_path": workspace_path,
            "sandbox_path": sandbox_path,
            "materialize_error": materialize_error,
            "response_headers": response_headers,
        }
        return ToolResult(
            action_id=action_id,
            tool_id=self.spec().tool_id,
            tool_version=self.spec().version,
            status=ToolResultStatus.OK,
            started_at=started,
            finished_at=utc_now(),
            duration_ms=int((utc_now() - started).total_seconds() * 1000),
            preview=preview,
            artifact_refs=[ref],
            metadata=metadata,
            raw_complete=ref.raw_complete,
            truncation_reason=ref.truncation_reason,
        )
