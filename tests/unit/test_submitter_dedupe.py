"""Submission dedupe, terminal caches and progress reconciliation."""
from __future__ import annotations

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import (
    ClaimStatus,
    FlagCandidate,
    ObservationSource,
    SubmissionStatus,
)
from ctf_agent.ids import new_id
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.platform.mock import MockPlatform
from ctf_agent.platform.submitter import SubmitterImpl
from helpers import make_platform, make_run


def _candidate(board: Blackboard, run, value: str,
               source: ObservationSource = ObservationSource.TARGET_DIRECT) -> FlagCandidate:
    candidate = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=source,
        strong=True,
        action_id="act-1",
        evidence_ref="art-1",
    )
    return board.add_candidate(candidate)


def test_accepted_candidate_is_submitted_once_and_verified(board: Blackboard):
    run = make_run(board)
    platform = make_platform()
    submitter = SubmitterImpl(board, platform)
    candidate = _candidate(board, run, "flag{accepted}")

    first = submitter.submit(run, candidate, progress=None)
    assert first.status == SubmissionStatus.ACCEPTED
    assert first.new_flag_count == 1
    assert platform.submit_calls() == 1
    assert board.get_progress("mock", run.challenge_id).correct_flag_count == 1
    assert any(
        claim.claim_type == "flag_accepted"
        and claim.status == ClaimStatus.VERIFIED
        and claim.verification_basis == "platform_accepted"
        for claim in board.list_claims(run.run_id)
    )

    second = submitter.submit(run, candidate, progress=None)
    assert second.status == SubmissionStatus.ACCEPTED
    assert platform.submit_calls() == 1


def test_rejected_candidate_is_terminal(board: Blackboard):
    run = make_run(board)
    platform = make_platform(rejected={"flag{wrong}"})
    submitter = SubmitterImpl(board, platform)
    candidate = _candidate(board, run, "flag{wrong}")
    first = submitter.submit(run, candidate, progress=None)
    assert first.status == SubmissionStatus.REJECTED
    second = submitter.submit(run, candidate, progress=None)
    assert second.status == SubmissionStatus.REJECTED
    assert platform.submit_calls() == 1


def test_duplicate_is_not_a_new_flag(board: Blackboard):
    run = make_run(board)
    platform = make_platform(accepted={"flag{already}"})
    submitter = SubmitterImpl(board, platform)
    candidate = _candidate(board, run, "flag{already}")
    receipt = submitter.submit(run, candidate, progress=None)
    assert receipt.status == SubmissionStatus.DUPLICATE
    assert receipt.new_flag_count == 0
    assert platform.submit_calls() == 1
    assert not any(
        claim.claim_type == "flag_accepted"
        and claim.verification_basis == "platform_accepted"
        for claim in board.list_claims(run.run_id)
    )


def test_unknown_submission_reconciles_without_resend(board: Blackboard):
    run = make_run(board)
    platform = make_platform(transient={"flag{unknown}"})
    submitter = SubmitterImpl(board, platform)
    candidate = _candidate(board, run, "flag{unknown}")
    first = submitter.submit(run, candidate, progress=None)
    assert first.status == SubmissionStatus.TRANSIENT_ERROR
    assert platform.submit_calls() == 1

    second = submitter.submit(run, candidate, progress=None)
    assert second.status in {SubmissionStatus.UNKNOWN, SubmissionStatus.TRANSIENT_ERROR}
    assert platform.submit_calls() == 1


def test_progress_reconciliation_records_delta_without_fabricating_acceptance(board: Blackboard):
    run = make_run(board)
    platform = make_platform(transient={"flag{reconcile}"})
    submitter = SubmitterImpl(board, platform)
    candidate = _candidate(board, run, "flag{reconcile}")
    submitter.submit(run, candidate, progress=None)
    platform.set_progress(run.challenge_id, correct_flag_count=1)
    receipt = submitter.submit(run, candidate, progress=None)
    assert receipt.status == SubmissionStatus.UNKNOWN
    assert receipt.error_code == "progress_reconciled"
    assert receipt.new_flag_count == 1
    assert platform.submit_calls() == 1
    assert not any(
        claim.claim_type == "flag_accepted" for claim in board.list_claims(run.run_id)
    )


def test_pending_reservation_is_sent_once_after_restart(board: Blackboard):
    run = make_run(board)
    platform = make_platform()
    candidate = _candidate(board, run, "flag{pending}")
    row, should_send = board.reserve_submission(run, candidate, progress=None)
    assert should_send is True
    submitter = SubmitterImpl(board, platform)
    receipt = submitter.submit(run, candidate, progress=None)
    assert receipt.status == SubmissionStatus.ACCEPTED
    assert platform.submit_calls() == 1


def test_reconcile_pending_sends_unattempted_reservation_on_restart(board: Blackboard):
    run = make_run(board)
    platform = make_platform()
    candidate = _candidate(board, run, "flag{reconcile-pending}")
    row, should_send = board.reserve_submission(run, candidate, progress=None)
    assert should_send is True
    submitter = SubmitterImpl(board, platform)
    receipts = submitter.reconcile_pending(run)
    assert receipts and receipts[0].status == SubmissionStatus.ACCEPTED
    assert platform.submit_calls() == 1


def test_attempted_pending_is_not_blindly_resent(board: Blackboard):
    run = make_run(board)
    platform = make_platform()
    candidate = _candidate(board, run, "flag{attempted}")
    row, should_send = board.reserve_submission(run, candidate, progress=None)
    assert should_send is True
    board.mark_attempted(row["submission_id"])
    submitter = SubmitterImpl(board, platform)
    receipt = submitter.submit(run, candidate, progress=None)
    assert receipt.status == SubmissionStatus.UNKNOWN
    assert platform.submit_calls() == 0
