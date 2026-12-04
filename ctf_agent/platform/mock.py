"""Scriptable offline platform used by M0 and tests."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..contracts import (
    ChallengeInfo,
    HandoutEntry,
    InstanceInfo,
    SubmitResponse,
    SubmissionStatus,
)
from ..errors import PlatformError
from ..ids import new_id
from ..timeutil import utc_now


class MockPlatform:
    name = "mock"

    def __init__(
        self,
        challenges: list[ChallengeInfo] | None = None,
        *,
        accepted: set[str] | None = None,
        rejected: set[str] | None = None,
        transient: set[str] | None = None,
        unknown: set[str] | None = None,
        start_addresses: list[str] | None = None,
        submit_idempotent: bool = True,
        list_error: str | None = None,
        session_key: str = "",
        files: dict[str, dict[str, bytes]] | None = None,
        offline_challenges: set[str] | None = None,
    ):
        self.submit_idempotent = submit_idempotent
        self.session_key = str(session_key or "").strip()
        self.challenges: dict[str, ChallengeInfo] = {
            item.challenge_id: item for item in (challenges or [])
        }
        self.accepted = set(accepted or set())
        self.rejected = set(rejected or set())
        self.transient = set(transient or set())
        self.unknown = set(unknown or set())
        self.start_addresses = list(start_addresses or ["http://127.0.0.1:8080"])
        self.list_error = list_error
        self.files: dict[str, dict[str, bytes]] = {
            cid: dict(entries) for cid, entries in (files or {}).items()
        }
        self.offline_challenges: set[str] = set(offline_challenges or set())
        self.submissions: list[dict[str, Any]] = []
        self.started: list[str] = []
        self.closed: list[str] = []
        self.hints: dict[str, str] = {}
        self.scores: dict[str, float] = {}

    # -- test helpers --------------------------------------------------
    def add_challenge(self, challenge: ChallengeInfo) -> None:
        self.challenges[challenge.challenge_id] = challenge

    def set_progress(self, challenge_id: str, *, correct_flag_count: int | None = None,
                     flag_count: int | None = None, is_completed: bool | None = None) -> None:
        challenge = self.challenges[challenge_id]
        update: dict[str, Any] = {}
        if correct_flag_count is not None:
            update["correct_flag_count"] = correct_flag_count
        if flag_count is not None:
            update["flag_count"] = flag_count
        if is_completed is not None:
            update["is_completed"] = is_completed
        self.challenges[challenge_id] = challenge.model_copy(update=update)

    def accept(self, flag: str) -> None:
        self.accepted.add(flag)

    def reject(self, flag: str) -> None:
        self.rejected.add(flag)

    def make_transient(self, flag: str) -> None:
        self.transient.add(flag)

    # -- protocol ------------------------------------------------------
    def list_challenges(self) -> list[ChallengeInfo]:
        if self.list_error:
            raise PlatformError(self.list_error, code="platform_error")
        return [item.model_copy(deep=True) for item in self.challenges.values()]

    def start(self, challenge_id: str) -> InstanceInfo:
        challenge = self.challenges.get(challenge_id)
        if challenge is None:
            raise PlatformError(f"unknown challenge: {challenge_id}", code="challenge_not_found")
        self.started.append(challenge_id)
        instance_id = "inst-" + new_id("instance").split("-")[-1]
        if challenge_id in self.offline_challenges:
            updated = challenge.model_copy(
                update={"container_status": "none", "container_addr": []}
            )
            self.challenges[challenge_id] = updated
            return InstanceInfo(
                challenge_id=challenge_id,
                instance_id=instance_id,
                container_addr=[],
                started_at=utc_now(),
                raw={"container_status": "none", "container_addr": []},
            )
        updated = challenge.model_copy(
            update={"container_status": "available", "container_addr": list(self.start_addresses)}
        )
        self.challenges[challenge_id] = updated
        return InstanceInfo(
            challenge_id=challenge_id,
            instance_id=instance_id,
            container_addr=list(self.start_addresses),
            started_at=utc_now(),
        )

    def list_files(self, challenge_id: str, **kwargs: Any) -> list[HandoutEntry]:
        entries = self.files.get(challenge_id) or {}
        out: list[HandoutEntry] = []
        for rel_path, blob in sorted(entries.items()):
            clean = str(rel_path).strip().lstrip("/")
            name = clean.rsplit("/", 1)[-1]
            out.append(
                HandoutEntry(
                    name=name,
                    path=clean,
                    size_bytes=len(blob),
                    sha256=hashlib.sha256(blob).hexdigest(),
                    entry_type="file",
                )
            )
        return out

    def download_file(
        self,
        challenge_id: str,
        remote_path: str,
        dest_path: str | Path,
        *,
        max_bytes: int = 268_435_456,
    ) -> tuple[int, str]:
        entries = self.files.get(challenge_id) or {}
        clean = str(remote_path).strip().lstrip("/")
        if clean not in entries:
            raise PlatformError(f"handout file not found: {remote_path}", code="not_found")
        blob = entries[clean]
        if len(blob) > max_bytes:
            raise PlatformError(f"handout file too large: {remote_path}", code="handout_too_large")
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(blob)
        return len(blob), hashlib.sha256(blob).hexdigest()

    def hint(self, challenge_id: str) -> str | None:
        return self.hints.get(challenge_id)

    def submit(self, challenge_id: str, flag: str) -> SubmitResponse:
        record = {"challenge_id": challenge_id, "flag": flag, "at": utc_now().isoformat()}
        self.submissions.append(record)
        challenge = self.challenges.get(challenge_id)
        if challenge is None:
            record["status"] = SubmissionStatus.UNKNOWN.value
            return SubmitResponse(
                status=SubmissionStatus.UNKNOWN,
                error_code="challenge_not_found",
                error_message="unknown challenge",
            )
        if flag in self.transient:
            record["status"] = SubmissionStatus.TRANSIENT_ERROR.value
            return SubmitResponse(
                status=SubmissionStatus.TRANSIENT_ERROR,
                error_code="transient",
                error_message="scripted transient failure",
                transient=True,
                request_id=new_id("request"),
            )
        if flag in self.unknown:
            record["status"] = SubmissionStatus.UNKNOWN.value
            return SubmitResponse(
                status=SubmissionStatus.UNKNOWN,
                error_code="unknown",
                error_message="scripted unknown failure",
                request_id=new_id("request"),
            )
        if flag in self.accepted:
            record["status"] = SubmissionStatus.DUPLICATE.value
            return SubmitResponse(
                status=SubmissionStatus.DUPLICATE,
                correct=True,
                correct_flag_count=challenge.correct_flag_count,
                total_flag_count=challenge.flag_count,
                error_code="duplicate",
                request_id=new_id("request"),
            )
        if flag in self.rejected:
            record["status"] = SubmissionStatus.REJECTED.value
            return SubmitResponse(
                status=SubmissionStatus.REJECTED,
                correct=False,
                correct_flag_count=challenge.correct_flag_count,
                total_flag_count=challenge.flag_count,
                request_id=new_id("request"),
            )
        self.accepted.add(flag)
        correct = min(challenge.flag_count, challenge.correct_flag_count + 1) if challenge.flag_count else 1
        total = challenge.flag_count or 1
        award = (challenge.total_score / total) if total else 0.0
        self.scores[challenge_id] = self.scores.get(challenge_id, 0.0) + award
        self.challenges[challenge_id] = challenge.model_copy(
            update={
                "correct_flag_count": correct,
                "flag_count": total,
                "is_completed": correct >= total,
            }
        )
        record["status"] = SubmissionStatus.ACCEPTED.value
        return SubmitResponse(
            status=SubmissionStatus.ACCEPTED,
            correct=True,
            awarded=award,
            cumulative_score=self.scores[challenge_id],
            correct_flag_count=correct,
            total_flag_count=total,
            matched_flag_index=correct - 1,
            request_id=new_id("request"),
        )

    def close(self, challenge_id: str) -> bool:
        self.closed.append(challenge_id)
        challenge = self.challenges.get(challenge_id)
        if challenge is not None:
            self.challenges[challenge_id] = challenge.model_copy(
                update={"container_status": "stopped", "container_addr": []}
            )
        return True

    def submit_calls(self) -> int:
        return len(self.submissions)
