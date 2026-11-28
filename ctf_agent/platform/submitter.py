"""Submission ledger, dedupe cache and official-progress reconciliation."""
from __future__ import annotations

import json
from typing import Any

from ..contracts import (
    CandidateStatus,
    ChallengeProgress,
    Claim,
    ClaimStatus,
    ClaimStrength,
    FlagCandidate,
    ObservationSource,
    Run,
    SubmissionReceipt,
    SubmissionStatus,
    SubmitResponse,
)
from ..errors import ConfigError, PlatformError
from ..ids import new_id
from ..jsonutil import sha256_hex
from .base import challenge_code_from_run, platform_session_key


FATAL_PLATFORM_CODES = {"challenge_not_found", "task_not_found", "invalid_state"}


class SubmitterImpl:
    def __init__(self, board: Any, platform: Any):
        self.board = board
        self.platform = platform

    def _session_key(self, run: Run) -> str:
        meta_key = str((run.metadata or {}).get("platform_session") or "").strip()
        if meta_key:
            return meta_key
        return platform_session_key(self.platform)

    def submit(self, run: Run, candidate: FlagCandidate,
               progress: ChallengeProgress | None) -> SubmissionReceipt:
        if candidate.run_id != run.run_id or candidate.challenge_id != run.challenge_id:
            raise ConfigError("candidate does not belong to this run/challenge")
        if candidate.instance_id != run.instance_id:
            raise ConfigError("candidate does not belong to this instance")
        if candidate.status == CandidateStatus.ECHO_SUPPRESSED:
            return SubmissionReceipt(
                submission_id=new_id("submission"),
                run_id=run.run_id,
                candidate_id=candidate.candidate_id,
                platform=run.platform,
                challenge_id=run.challenge_id,
                instance_id=run.instance_id,
                status=SubmissionStatus.UNKNOWN,
                error_code="echo_suppressed",
                error_message="candidate was echoed from request input",
            )

        row, should_send = self.board.reserve_submission(run, candidate, progress=progress)
        status = SubmissionStatus(row["status"])
        if status in {SubmissionStatus.ACCEPTED, SubmissionStatus.REJECTED, SubmissionStatus.DUPLICATE}:
            receipt = self.board.terminal_receipt(
                run.platform, run.challenge_id, run.instance_id, row["dedupe_key"]
            )
            if receipt is not None:
                self._apply_receipt_progress(run, receipt)
                return receipt
        if not should_send:
            return self._reconcile(run, row)

        self.board.mark_attempted(row["submission_id"])
        try:
            response = self.platform.submit(run.challenge_id, candidate.normalized_value)
        except PlatformError as exc:
            response = SubmitResponse(
                status=SubmissionStatus.TRANSIENT_ERROR,
                error_code=exc.code,
                error_message=str(exc),
                transient=True,
            )
        raw_ref = self._store_platform_raw(run, response)
        receipt = self._receipt_from_response(run, candidate, row, response, raw_ref)
        self.board.store_receipt(receipt)
        self._apply_progress(run, response, receipt)
        if receipt.status == SubmissionStatus.ACCEPTED:
            self._verified_flag_claim(run, candidate, receipt, "platform_accepted")
        elif receipt.status == SubmissionStatus.DUPLICATE:
            self._verified_flag_claim(run, candidate, receipt, "platform_duplicate")
        if receipt.error_code in FATAL_PLATFORM_CODES:
            raise PlatformError(
                receipt.error_message or receipt.error_code or "platform rejected the run context",
                code=receipt.error_code or "platform_error",
            )
        if receipt.status in {SubmissionStatus.TRANSIENT_ERROR, SubmissionStatus.UNKNOWN}:
            row_after = dict(row)
            row_after["error_code"] = receipt.error_code
            return self._reconcile(run, row_after, prior=receipt)
        return receipt

    def reconcile_pending(self, run: Run) -> list[SubmissionReceipt]:
        results = []
        for row in self.board.pending_submissions(run.run_id):
            status = SubmissionStatus(row["status"])
            attempted = row.get("attempted_at") is not None
            if status == SubmissionStatus.PENDING and not attempted:
                candidate = (
                    self.board.get_candidate(row["candidate_id"])
                    if row.get("candidate_id")
                    else None
                )
                if candidate is not None and candidate.status.value not in {
                    "accepted",
                    "rejected",
                    "duplicate",
                    "echo_suppressed",
                }:
                    if self.board.budget_state(run.run_id).submissions_remaining <= 0:
                        break
                    results.append(self.submit(run, candidate, progress=None))
                    continue
            results.append(self._reconcile(run, row))
        return results

    # ------------------------------------------------------------------
    def _receipt_from_response(self, run: Run, candidate: FlagCandidate, row: dict[str, Any],
                               response: SubmitResponse, raw_ref: str | None) -> SubmissionReceipt:
        before = int(row.get("official_correct_before") or 0)
        new_flags = 0
        if response.status == SubmissionStatus.ACCEPTED:
            after = response.correct_flag_count
            if after is None:
                after = before + 1
            new_flags = max(0, int(after) - before)
        return SubmissionReceipt(
            submission_id=row["submission_id"],
            run_id=run.run_id,
            candidate_id=candidate.candidate_id,
            platform=run.platform,
            challenge_id=run.challenge_id,
            instance_id=run.instance_id,
            status=response.status,
            submitted_at=self.board.clock.now(),
            request_id=response.request_id,
            awarded=float(response.awarded or 0.0),
            cumulative_score=response.cumulative_score,
            correct_flag_count=(
                response.correct_flag_count
                if response.correct_flag_count is not None
                else before + new_flags if response.status == SubmissionStatus.ACCEPTED else None
            ),
            total_flag_count=response.total_flag_count,
            matched_flag_index=response.matched_flag_index,
            official_correct_before=before,
            new_flag_count=new_flags,
            raw_ref=raw_ref,
            raw_status_code=response.raw_status_code,
            error_code=response.error_code,
            error_message=response.error_message,
        )

    def _apply_receipt_progress(self, run: Run, receipt: SubmissionReceipt) -> None:
        if receipt.correct_flag_count is None and receipt.status != SubmissionStatus.ACCEPTED:
            return
        current_run = self.board.get_run(run.run_id)
        session_key = self._session_key(current_run)
        existing = self.board.get_progress(
            current_run.platform, current_run.challenge_id, session_key=session_key
        )
        same_run_existing = (
            existing if existing is not None and existing.last_run_id == current_run.run_id else None
        )
        flag_count = receipt.total_flag_count
        if flag_count is None:
            flag_count = (
                same_run_existing.flag_count
                if same_run_existing
                else current_run.official_flag_count
            )
        correct = (
            receipt.correct_flag_count if receipt.correct_flag_count is not None
            else receipt.official_correct_before + receipt.new_flag_count
        )
        is_completed = bool(current_run.official_is_completed)
        if flag_count and correct is not None:
            is_completed = is_completed or int(correct) >= int(flag_count)
        self.board.update_progress(
            current_run.run_id,
            ChallengeProgress(
                platform=current_run.platform,
                session_key=session_key,
                challenge_id=current_run.challenge_id,
                flag_count=int(flag_count or 0),
                correct_flag_count=int(correct or 0),
                is_completed=is_completed,
                container_status=same_run_existing.container_status if same_run_existing else "",
                container_addr=same_run_existing.container_addr if same_run_existing else [],
                raw={},
            ),
            observed_at=receipt.submitted_at,
        )

    def _apply_progress(self, run: Run, response: SubmitResponse,
                        receipt: SubmissionReceipt) -> None:
        if response.status not in {
            SubmissionStatus.ACCEPTED,
            SubmissionStatus.DUPLICATE,
            SubmissionStatus.REJECTED,
        }:
            return
        current_run = self.board.get_run(run.run_id)
        session_key = self._session_key(current_run)
        existing = self.board.get_progress(
            current_run.platform, current_run.challenge_id, session_key=session_key
        )
        same_run_existing = (
            existing if existing is not None and existing.last_run_id == current_run.run_id else None
        )
        flag_count = response.total_flag_count
        correct = response.correct_flag_count
        if flag_count is None:
            flag_count = (
                same_run_existing.flag_count
                if same_run_existing
                else current_run.official_flag_count
            )
        if correct is None:
            if response.status == SubmissionStatus.ACCEPTED:
                correct = receipt.official_correct_before + 1
            elif same_run_existing is not None:
                correct = same_run_existing.correct_flag_count
            else:
                correct = current_run.official_correct_flag_count
        # Completion is determined ONLY by this session's response or this run's
        # own already-verified state — never by a stale cross-session cache row.
        raw_completed = bool(
            isinstance(response.raw, dict) and response.raw.get("is_completed")
        )
        is_completed = bool(current_run.official_is_completed) or raw_completed
        if flag_count and correct is not None:
            is_completed = is_completed or int(correct) >= int(flag_count)
        progress = ChallengeProgress(
            platform=current_run.platform,
            session_key=session_key,
            challenge_id=current_run.challenge_id,
            flag_count=int(flag_count or 0),
            correct_flag_count=int(correct or 0),
            is_completed=is_completed,
            container_status=same_run_existing.container_status if same_run_existing else "",
            container_addr=same_run_existing.container_addr if same_run_existing else [],
            raw=response.raw,
        )
        self.board.update_progress(
            current_run.run_id, progress, observed_at=receipt.submitted_at
        )

    def _reconcile(self, run: Run, row: dict[str, Any],
                   prior: SubmissionReceipt | None = None) -> SubmissionReceipt:
        current_run = self.board.get_run(run.run_id)
        session_key = self._session_key(current_run)
        try:
            challenges = self.platform.list_challenges()
        except PlatformError:
            challenges = []
        found = next(
            (item for item in challenges if item.challenge_id == current_run.challenge_id), None
        )
        before = int(row.get("official_correct_before") or 0)
        if found is not None:
            progress = ChallengeProgress(
                platform=current_run.platform,
                session_key=session_key,
                challenge_id=current_run.challenge_id,
                flag_count=found.flag_count,
                correct_flag_count=found.correct_flag_count,
                is_completed=found.is_completed,
                container_status=found.container_status,
                container_addr=found.container_addr,
                raw=found.raw,
            )
            stored = self.board.update_progress(
                current_run.run_id, progress, authoritative=True
            )
            delta = max(0, int(stored.correct_flag_count) - before)
            if delta > 0:
                receipt = SubmissionReceipt(
                    submission_id=row["submission_id"],
                    run_id=run.run_id,
                    candidate_id=row.get("candidate_id") or "",
                    platform=run.platform,
                    challenge_id=run.challenge_id,
                    instance_id=run.instance_id,
                    status=SubmissionStatus.UNKNOWN,
                    submitted_at=self.board.clock.now(),
                    request_id=(prior.request_id if prior else None),
                    correct_flag_count=stored.correct_flag_count,
                    total_flag_count=stored.flag_count,
                    official_correct_before=before,
                    new_flag_count=delta,
                    raw_ref=(prior.raw_ref if prior else row.get("raw_ref")),
                    raw_status_code=(prior.raw_status_code if prior else row.get("raw_status_code")),
                    error_code="progress_reconciled",
                    error_message="official progress rose, but this candidate could not be attributed",
                )
                self.board.store_receipt(receipt)
                return receipt
        if prior is not None:
            return prior
        return SubmissionReceipt(
            submission_id=row["submission_id"],
            run_id=run.run_id,
            candidate_id=row.get("candidate_id") or "",
            platform=run.platform,
            challenge_id=run.challenge_id,
            instance_id=run.instance_id,
            status=SubmissionStatus.UNKNOWN,
            submitted_at=self.board.clock.now(),
            official_correct_before=before,
            error_code=row.get("error_code") or "not_confirmed",
            error_message=row.get("error_message") or "submission outcome remains unknown",
        )

    def _store_platform_raw(self, run: Run, response: SubmitResponse) -> str | None:
        data = json.dumps(response.model_dump(mode="json"), ensure_ascii=False).encode("utf-8")
        try:
            ref = self.board.artifacts.put_bytes(
                data,
                run_id=run.run_id,
                instance_id=run.instance_id,
                media_type="application/json",
                source_tool=f"platform.{self.platform.name}",
                source_action_id=None,
                observation_source=ObservationSource.MODEL_TEXT,
                max_bytes=65536,
            )
            return ref.artifact_id
        except Exception:
            return None

    def _verified_flag_claim(self, run: Run, candidate: FlagCandidate,
                             receipt: SubmissionReceipt, basis: str) -> None:
        text = (
            f"平台已接受候选 {candidate.candidate_id} "
            f"(sha256 {candidate.value_sha256[:12]})"
        )
        self.board.add_claim(
            Claim(
                claim_id=new_id("claim"),
                run_id=run.run_id,
                action_id=candidate.action_id,
                claim_type="flag_accepted",
                text=text,
                status=ClaimStatus.VERIFIED,
                observation_source=candidate.source_class,
                strength=ClaimStrength.STRONG,
                evidence_refs=[
                    ref for ref in (candidate.evidence_ref, receipt.raw_ref) if ref
                ],
                target_ref=run.target,
                verification_basis=basis,
                claim_hash=sha256_hex(f"{basis}|{candidate.candidate_id}"),
            )
        )
