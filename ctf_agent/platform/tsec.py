"""TSecBench platform adapter.

Contract source: docs/CHALLENGES_API.md.  Authentication is the
``BENCHMARK_TOKEN`` header; business errors are ``{code, message, detail}``.
Submission retry semantics are deliberately conservative: transport/5xx
failures become ``transient_error`` and are reconciled by the submitter.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import httpx

from ..contracts import (
    ChallengeInfo,
    HandoutEntry,
    InstanceInfo,
    SubmitResponse,
    SubmissionStatus,
)
from ..errors import PlatformError
from ..jsonutil import sha256_hex
from ..redaction import redact_text
from ..timeutil import utc_now
from .base import normalize_addr


class TsecClient:
    name = "tsec"
    submit_idempotent = True

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.transport = transport

    @property
    def session_key(self) -> str:
        """Non-secret fingerprint of (base_url, token) to isolate per-account progress."""
        return "tsec-" + sha256_hex(f"tsec|{self.base_url}|{self.token}")[:24]

    def _request(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                 json_body: dict[str, Any] | None = None) -> tuple[int, Any, httpx.Headers]:
        headers = {
            "BENCHMARK_TOKEN": self.token,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(
                timeout=httpx.Timeout(self.timeout),
                transport=self.transport,
                trust_env=False,
            ) as client:
                response = client.request(
                    method, f"{self.base_url}{path}", params=params, json=json_body, headers=headers
                )
        except httpx.TimeoutException as exc:
            raise PlatformError("platform request timed out", code="timeout") from exc
        except httpx.HTTPError as exc:
            raise PlatformError(redact_text(str(exc)), code="transport_error") from exc
        try:
            payload = response.json()
        except ValueError:
            payload = None
        return response.status_code, payload, response.headers

    @staticmethod
    def _business_error(payload: Any) -> tuple[str, str, dict[str, Any]]:
        if isinstance(payload, dict):
            detail = payload.get("detail")
            return (
                str(payload.get("code") or ""),
                str(payload.get("message") or ""),
                detail if isinstance(detail, dict) else {},
            )
        return "", "", {}

    def list_challenges(self) -> list[ChallengeInfo]:
        status, payload, _ = self._request("GET", "/openapi/v1/challenges")
        if status >= 400:
            code, message, _ = self._business_error(payload)
            raise PlatformError(message or f"list_challenges failed with HTTP {status}", code=code or "platform_error")
        if isinstance(payload, dict):
            payload = payload.get("data") or payload.get("challenges") or []
        if not isinstance(payload, list):
            raise PlatformError("list_challenges returned an unexpected payload", code="invalid_response")
        return [self._parse_challenge(item) for item in payload if isinstance(item, dict)]

    def start(self, challenge_id: str) -> InstanceInfo:
        status, payload, _ = self._request(
            "POST", "/openapi/v1/challenges/start", params={"unique_code": challenge_id}
        )
        if status >= 400:
            code, message, _ = self._business_error(payload)
            raise PlatformError(message or f"start failed with HTTP {status}", code=code or "platform_error")
        data = payload if isinstance(payload, dict) else {}
        normalized = _parse_container_addrs(data.get("container_addr"))
        now = utc_now()
        instance_id = "inst-" + sha256_hex(
            f"{challenge_id}|{'|'.join(sorted(normalized))}|{now.isoformat()}"
        )[:16]
        return InstanceInfo(
            challenge_id=challenge_id,
            instance_id=instance_id,
            container_addr=normalized,
            started_at=now,
            raw=data,
        )

    def hint(self, challenge_id: str) -> str | None:
        status, payload, _ = self._request(
            "GET", "/openapi/v1/challenges/hint", params={"unique_code": challenge_id}
        )
        if status >= 400:
            code, message, _ = self._business_error(payload)
            raise PlatformError(message or f"hint failed with HTTP {status}", code=code or "platform_error")
        if isinstance(payload, dict):
            hint = payload.get("hint")
            return None if hint is None else str(hint)
        return None

    def submit(self, challenge_id: str, flag: str) -> SubmitResponse:
        status, payload, headers = self._request(
            "POST",
            "/openapi/v1/challenges/submit",
            json_body={"unique_code": challenge_id, "flag": flag},
        )
        request_id = headers.get("x-request-id")
        data = payload if isinstance(payload, dict) else {}
        if status < 400:
            correct = bool(data.get("correct", False))
            return SubmitResponse(
                status=SubmissionStatus.ACCEPTED if correct else SubmissionStatus.REJECTED,
                correct=correct,
                awarded=_float(data.get("awarded")),
                cumulative_score=_float_or_none(data.get("cumulative_score")),
                correct_flag_count=_int_or_none(data.get("correct_flag_count")),
                total_flag_count=_int_or_none(data.get("total_flag_count") or data.get("flag_count")),
                matched_flag_index=_int_or_none(data.get("matched_flag_index")),
                request_id=request_id,
                raw_status_code=status,
                raw=data,
            )
        code, message, detail = self._business_error(payload)
        if status == 409 and (code == "duplicate" or "duplicate" in message.lower()):
            return SubmitResponse(
                status=SubmissionStatus.DUPLICATE,
                correct=True,
                correct_flag_count=_int_or_none(detail.get("correct_flag_count")),
                total_flag_count=_int_or_none(detail.get("total_flag_count")),
                matched_flag_index=_int_or_none(detail.get("matched_flag_index")),
                request_id=request_id,
                raw_status_code=status,
                error_code="duplicate",
                error_message=message,
                raw=data,
            )
        if status == 422:
            return SubmitResponse(
                status=SubmissionStatus.REJECTED,
                correct=False,
                request_id=request_id,
                raw_status_code=status,
                error_code=code or "validation_error",
                error_message=message or "platform rejected the submission shape",
                raw=data,
            )
        transient = status == 429 or status >= 500
        return SubmitResponse(
            status=SubmissionStatus.TRANSIENT_ERROR if transient else SubmissionStatus.UNKNOWN,
            correct=False,
            request_id=request_id,
            raw_status_code=status,
            error_code=code or f"http_{status}",
            error_message=message or f"submit failed with HTTP {status}",
            transient=transient,
            raw=data,
        )

    def close(self, challenge_id: str) -> bool:
        try:
            status, payload, _ = self._request(
                "POST", "/openapi/v1/challenges/close", params={"unique_code": challenge_id}
            )
        except PlatformError:
            return False
        if status >= 400:
            return False
        return bool(payload.get("closed", False)) if isinstance(payload, dict) else False

    def list_files(
        self,
        challenge_id: str,
        *,
        path: str = "",
        max_depth: int = 4,
        max_entries: int = 128,
    ) -> list[HandoutEntry]:
        """List official handout files for a challenge via /openapi/v1/challenges/files.

        Returns an empty list gracefully if the platform does not expose /files (404/405).
        """
        collected: list[HandoutEntry] = []

        def _walk(subpath: str, depth: int) -> None:
            if depth > max_depth or len(collected) >= max_entries:
                return
            params: dict[str, Any] = {"unique_code": challenge_id}
            if subpath:
                params["path"] = subpath
            try:
                status, payload, _ = self._request(
                    "GET", "/openapi/v1/challenges/files", params=params
                )
            except PlatformError:
                if depth == 0:
                    return
                raise
            if status in {404, 405, 501}:
                return
            if status >= 400:
                code, message, _ = self._business_error(payload)
                raise PlatformError(
                    message or f"list_files failed with HTTP {status}",
                    code=code or "platform_error",
                )
            raw_entries: list[Any] = []
            if isinstance(payload, dict):
                for key in ("entries", "files", "data", "items"):
                    val = payload.get(key)
                    if isinstance(val, list):
                        raw_entries = val
                        break
            elif isinstance(payload, list):
                raw_entries = payload
            for item in raw_entries:
                if len(collected) >= max_entries:
                    break
                if not isinstance(item, dict):
                    continue
                etype = str(item.get("type") or item.get("entry_type") or "file").strip().lower()
                epath = str(item.get("path") or item.get("name") or "").strip().lstrip("/")
                ename = str(item.get("name") or (epath.rsplit("/", 1)[-1] if epath else "")).strip()
                if not epath or not ename:
                    continue
                if etype in {"dir", "directory", "folder"}:
                    _walk(epath, depth + 1)
                else:
                    collected.append(
                        HandoutEntry(
                            name=ename,
                            path=epath,
                            size_bytes=max(0, _int(item.get("size") or item.get("size_bytes"))),
                            sha256=str(item.get("sha256") or "").strip(),
                            entry_type="file",
                        )
                    )

        _walk(path.strip().lstrip("/"), 0)
        return collected

    def download_file(
        self,
        challenge_id: str,
        remote_path: str,
        dest_path: str | Path,
        *,
        max_bytes: int = 268_435_456,
    ) -> tuple[int, str]:
        """Stream a handout file directly to disk with strict size capping and SHA-256."""
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_suffix(dst.suffix + ".part")
        headers = {"BENCHMARK_TOKEN": self.token}
        params = {"unique_code": challenge_id, "path": remote_path}
        digest = hashlib.sha256()
        total = 0
        try:
            with httpx.Client(
                timeout=httpx.Timeout(max(self.timeout, 60.0)),
                transport=self.transport,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                with client.stream(
                    "GET",
                    f"{self.base_url}/openapi/v1/challenges/files",
                    params=params,
                    headers=headers,
                ) as response:
                    if response.status_code >= 400:
                        raise PlatformError(
                            f"download_file failed with HTTP {response.status_code} for {remote_path}",
                            code=f"http_{response.status_code}",
                        )
                    with tmp.open("wb") as handle:
                        for chunk in response.iter_bytes(chunk_size=65536):
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > max_bytes:
                                raise PlatformError(
                                    f"handout file exceeds max_bytes ({max_bytes}): {remote_path}",
                                    code="handout_too_large",
                                )
                            handle.write(chunk)
                            digest.update(chunk)
            tmp.replace(dst)
        except httpx.TimeoutException as exc:
            tmp.unlink(missing_ok=True)
            raise PlatformError("download_file timed out", code="timeout") from exc
        except httpx.HTTPError as exc:
            tmp.unlink(missing_ok=True)
            raise PlatformError(redact_text(str(exc)), code="transport_error") from exc
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return total, digest.hexdigest()

    def _parse_challenge(self, item: dict[str, Any]) -> ChallengeInfo:
        return ChallengeInfo(
            challenge_id=str(item.get("unique_code") or ""),
            description=str(item.get("description") or ""),
            difficulty=str(item.get("difficulty") or ""),
            level=_int(item.get("level")),
            total_score=_int(item.get("total_score")),
            flag_count=_int(item.get("flag_count")),
            correct_flag_count=_int(item.get("correct_flag_count")),
            is_completed=bool(item.get("is_completed", False)),
            container_status=str(item.get("container_status") or ""),
            container_addr=_parse_container_addrs(item.get("container_addr")),
            raw=item,
        )


def _parse_container_addrs(raw: Any) -> list[str]:
    if not raw:
        return []
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            norm = normalize_addr(part)
            if norm and norm not in out:
                out.append(norm)
    return out


def _int(value: Any) -> int:
    return int(_int_or_none(value) or 0)


def _float(value: Any) -> float:
    return float(_float_or_none(value) or 0.0)


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
