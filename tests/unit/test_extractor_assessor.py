"""Deterministic extractor and assessor rules."""
from __future__ import annotations

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import build_catalog
from ctf_agent.contracts import (
    ClaimStatus,
    ClaimStrength,
    FailureClass,
    ObservationSource,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from ctf_agent.jsonutil import sha256_hex
from ctf_agent.platform.extractor import RegexFlagExtractor
from ctf_agent.policy.assessor import Assessor
from helpers import make_run


def _context(board: Blackboard, run, *, source=ObservationSource.TARGET_DIRECT,
             body: bytes = b"hay needle flag{direct}", truncated: bool = False,
             status_code: int = 200):
    ref = board.artifacts.put_bytes(
        body,
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id="act-1",
        observation_source=source,
        max_bytes=1024,
        truncated=truncated,
    )
    call = ToolCall(
        action_id="act-1",
        run_id=run.run_id,
        task_id="task-1",
        tool_id="fixture.replay",
        tool_version="1",
        arguments={"fixture_id": "x"},
        idempotency_key="idem-1",
    )
    result = ToolResult(
        action_id="act-1",
        tool_id="fixture.replay",
        tool_version="1",
        status=ToolResultStatus.OK,
        preview="preview",
        artifact_refs=[ref],
        metadata={"status_code": status_code},
        raw_complete=not truncated,
    )
    spec = build_catalog(profile="test").get("fixture.replay").spec()
    return ref, call, result, spec


def _assessor(board: Blackboard) -> Assessor:
    return Assessor(
        artifact_lookup=lambda artifact_id: (
            board.get_artifact_ref(artifact_id)
            if _exists(board, artifact_id)
            else None
        ),
        artifact_taint=board.get_artifact_tainted,
        taint_store=board,
    )


def _exists(board: Blackboard, artifact_id: str) -> bool:
    try:
        board.get_artifact_ref(artifact_id)
        return True
    except Exception:
        return False


def test_extractor_strong_weak_truncated_and_echo(board: Blackboard):
    run = make_run(board)
    extractor = RegexFlagExtractor()
    ref, _, _, _ = _context(board, run, body=b"a flag{one} b CTF{two}")
    found = extractor.extract(
        run=run,
        artifact=ref,
        raw_bytes=b"a flag{one} b CTF{two}",
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
    )
    assert [item.normalized_value for item in found] == ["flag{one}", "CTF{two}"]
    assert all(item.strong for item in found)
    assert found[0].offset_bytes == 2
    many = extractor.extract(
        run=run,
        artifact=ref,
        raw_bytes=b" ".join(f"flag{{candidate-{index}}}".encode() for index in range(25)),
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
    )
    assert len(many) == 25
    assert many[-1].normalized_value == "flag{candidate-24}"

    script_ref, _, _, _ = _context(
        board, run, source=ObservationSource.TARGET_SCRIPT, body=b"flag{weak}"
    )
    weak = extractor.extract(
        run=run,
        artifact=script_ref,
        raw_bytes=b"flag{weak}",
        source_class=ObservationSource.TARGET_SCRIPT,
        tainted_hashes=set(),
    )
    assert weak and weak[0].strong is False

    truncated_ref, _, _, _ = _context(
        board, run, body=b"flag{hidden}", truncated=True
    )
    assert extractor.extract(
        run=run,
        artifact=truncated_ref,
        raw_bytes=b"flag{hidden}",
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
    ) == []

    echoed = extractor.extract(
        run=run,
        artifact=ref,
        raw_bytes=b"a flag{one}",
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes={sha256_hex("flag{one}")},
    )
    assert echoed[0].status.value == "echo_suppressed"
    assert echoed[0].strong is False

    local_ref, _, _, _ = _context(
        board, run, source=ObservationSource.LOCAL_DERIVATION, body=b"flag{model-printed}"
    )
    assert extractor.extract(
        run=run,
        artifact=local_ref,
        raw_bytes=b"flag{model-printed}",
        source_class=ObservationSource.LOCAL_DERIVATION,
        tainted_hashes=set(),
    ) == []


def test_assessor_classifies_sources_and_truncation(board: Blackboard):
    run = make_run(board)
    assessor = _assessor(board)
    ref, call, result, spec = _context(board, run)
    assessment = assessor.assess(run, call, spec, result)
    assert assessment.observation_source == ObservationSource.TARGET_DIRECT
    assert assessment.strength == ClaimStrength.STRONG
    assert assessment.raw_complete and assessment.flag_scan_eligible

    script_ref, call2, result2, spec2 = _context(
        board, run, source=ObservationSource.TARGET_SCRIPT, body=b"stdout"
    )
    assessment2 = assessor.assess(run, call2, spec2, result2)
    assert assessment2.strength == ClaimStrength.WEAK

    trunc_ref, call3, result3, spec3 = _context(
        board, run, body=b"partial", truncated=True
    )
    assessment3 = assessor.assess(run, call3, spec3, result3)
    assert assessment3.strength == ClaimStrength.NONE
    assert assessment3.failure_class.value == "truncated_output"
    assert not assessment3.flag_scan_eligible


def test_assessor_taints_request_echo(board: Blackboard):
    import base64

    run = make_run(board)
    assessor = _assessor(board)
    ref, call, result, spec = _context(board, run, body=b"echo flag{echoed}")
    call.arguments = {"fixture_id": "x", "note": "flag{echoed}"}
    assessment = assessor.assess(run, call, spec, result)
    assert sha256_hex("flag{echoed}") in board.tainted_hashes(run.run_id)
    assert assessment.echo_value_hashes

    encoded = base64.b64encode(b"flag{encoded-echo}").decode()
    call2 = call.model_copy(update={"action_id": "act-encoded", "arguments": {"note": encoded}})
    assessor.assess(run, call2, spec, result)
    assert sha256_hex("flag{encoded-echo}") in board.tainted_hashes(run.run_id)

    call3 = call.model_copy(
        update={"action_id": "act-url", "arguments": {"note": "flag%7Burl-echo%7D"}}
    )
    assessor.assess(run, call3, spec, result)
    assert sha256_hex("flag{url-echo}") in board.tainted_hashes(run.run_id)

    hexed = b"flag{hex-echo}".hex()
    call4 = call.model_copy(
        update={"action_id": "act-hex", "arguments": {"note": hexed}}
    )
    assessor.assess(run, call4, spec, result)
    assert sha256_hex("flag{hex-echo}") in board.tainted_hashes(run.run_id)


def test_claim_verification_requires_exact_raw_match(board: Blackboard):
    run = make_run(board)
    assessor = _assessor(board)
    ref, call, result, spec = _context(board, run, body=b"raw needle flag{direct}", truncated=False)
    assessment = assessor.assess(run, call, spec, result)
    verified = assessor.build_claim_from_draft(
        run=run,
        task=_task(board, run),
        call=call,
        result=result,
        assessment=assessment,
        draft={"text": "the needle is present", "quoted_value": "needle"},
        raw_bytes=b"raw needle flag{direct}",
        tainted_hashes=set(),
    )
    assert verified.status == ClaimStatus.VERIFIED
    assert verified.verification_basis == "raw_exact_match"

    narrative = assessor.build_claim_from_draft(
        run=run,
        task=_task(board, run),
        call=call,
        result=result,
        assessment=assessment,
        draft={"text": "the target is vulnerable to file read"},
        raw_bytes=b"raw needle flag{direct}",
        tainted_hashes=set(),
    )
    assert narrative.status == ClaimStatus.HYPOTHESIS
    assert narrative.strength == ClaimStrength.NONE

    refuted = assessor.build_claim_from_draft(
        run=run,
        task=_task(board, run),
        call=call,
        result=result,
        assessment=assessment,
        draft={"text": "the needle is missing", "quoted_value": "absent"},
        raw_bytes=b"raw needle flag{direct}",
        tainted_hashes=set(),
    )
    assert refuted.status == ClaimStatus.REFUTED

    script_ref, script_call, script_result, script_spec = _context(
        board, run, source=ObservationSource.TARGET_SCRIPT, body=b"script needle"
    )
    script_assessment = assessor.assess(run, script_call, script_spec, script_result)
    script_claim = assessor.build_claim_from_draft(
        run=run,
        task=_task(board, run),
        call=script_call,
        result=script_result,
        assessment=script_assessment,
        draft={"text": "script saw needle", "quoted_value": "needle"},
        raw_bytes=b"script needle",
        tainted_hashes=set(),
    )
    assert script_claim.status != ClaimStatus.VERIFIED
    assert script_claim.strength == ClaimStrength.WEAK


def test_target_error_response_is_weak_and_not_verified(board: Blackboard):
    run = make_run(board)
    assessor = _assessor(board)
    ref, call, result, spec = _context(
        board, run, body=b"error page flag{error-page}", status_code=500
    )
    assessment = assessor.assess(run, call, spec, result)
    assert assessment.failure_class == FailureClass.TARGET_SERVER_ERROR
    assert assessment.strength == ClaimStrength.WEAK
    assert assessment.flag_scan_eligible is True

    claim = assessor.build_claim_from_draft(
        run=run,
        task=_task(board, run),
        call=call,
        result=result,
        assessment=assessment,
        draft={"text": "error page quotes it", "quoted_value": "flag{error-page}"},
        raw_bytes=b"error page flag{error-page}",
        tainted_hashes=set(),
    )
    assert claim.status == ClaimStatus.OBSERVED
    assert claim.strength == ClaimStrength.WEAK
    assert claim.verification_basis == "error_response_not_verified"

    found = RegexFlagExtractor().extract(
        run=run,
        artifact=ref,
        raw_bytes=b"error page flag{error-page}",
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
        strong_allowed=False,
    )
    assert found and found[0].strong is False


def test_extractor_skips_placeholder_and_short_values(board: Blackboard):
    run = make_run(board)
    ref, _, _, _ = _context(
        board, run, body=b"flag{...} CTF{<redacted>} flag{xx} flag{real}"
    )
    found = RegexFlagExtractor().extract(
        run=run,
        artifact=ref,
        raw_bytes=b"flag{...} CTF{<redacted>} flag{xx} flag{real}",
        source_class=ObservationSource.TARGET_DIRECT,
        tainted_hashes=set(),
    )
    assert [item.normalized_value for item in found] == ["flag{real}"]


def test_candidate_upgrade_from_unknown_reports_change(board: Blackboard):
    from ctf_agent.contracts import CandidateStatus, FlagCandidate
    from ctf_agent.ids import new_id

    run = make_run(board)
    value = "flag{upgrade-unknown}"
    weak = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_SCRIPT,
        strong=False,
        raw_ref="art-weak",
        evidence_ref="art-weak",
    )
    board.add_candidate(weak)
    board.update_candidate_status(weak.candidate_id, CandidateStatus.UNKNOWN)
    strong = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_DIRECT,
        strong=True,
        raw_ref="art-strong",
        evidence_ref="art-strong",
    )
    stored, changed = board.add_candidate_with_meta(strong)
    assert changed is True
    assert stored.candidate_id == weak.candidate_id
    assert stored.strong is True
    assert stored.status == CandidateStatus.UNKNOWN


def test_candidate_terminal_rejection_blocks_upgrade(board: Blackboard):
    from ctf_agent.contracts import CandidateStatus, FlagCandidate
    from ctf_agent.ids import new_id

    run = make_run(board)
    value = "flag{terminal-rejected}"
    weak = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_SCRIPT,
        strong=False,
        raw_ref="art-weak",
        evidence_ref="art-weak",
    )
    board.add_candidate(weak)
    board.update_candidate_status(weak.candidate_id, CandidateStatus.REJECTED)
    strong = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_DIRECT,
        strong=True,
        raw_ref="art-strong",
        evidence_ref="art-strong",
    )
    stored, changed = board.add_candidate_with_meta(strong)
    assert changed is False
    assert stored.strong is False
    assert stored.status == CandidateStatus.REJECTED


def test_candidate_strength_upgrade_updates_the_existing_row(board: Blackboard):
    from ctf_agent.contracts import FlagCandidate
    from ctf_agent.ids import new_id
    from ctf_agent.jsonutil import sha256_hex

    run = make_run(board)
    value = "flag{upgrade}"
    weak = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_SCRIPT,
        strong=False,
        raw_ref="art-weak",
        evidence_ref="art-weak",
    )
    board.add_candidate(weak)
    strong = FlagCandidate(
        candidate_id=new_id("candidate"),
        run_id=run.run_id,
        challenge_id=run.challenge_id,
        instance_id=run.instance_id,
        normalized_value=value,
        value_sha256=sha256_hex(value),
        source_class=ObservationSource.TARGET_DIRECT,
        strong=True,
        raw_ref="art-strong",
        evidence_ref="art-strong",
    )
    stored = board.add_candidate(strong)
    assert stored.candidate_id == weak.candidate_id
    assert stored.strong is True
    assert stored.source_class == ObservationSource.TARGET_DIRECT
    assert stored.raw_ref == "art-strong"


def _task(board: Blackboard, run):
    from ctf_agent.contracts import TaskDecision
    from ctf_agent.ids import new_id

    decision = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["fixture.replay"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    return board.create_task(run, decision, new_id("task"))

def test_assessor_taints_request_artifact_echo_values(board: Blackboard):
    run = make_run(board)
    assessor = _assessor(board)
    ref, call, result, spec = _context(board, run, body=b"echo flag{upload-echo}")
    result.metadata["request_echo_values"] = ["flag{upload-echo}"]
    assessor.assess(run, call, spec, result)
    assert sha256_hex("flag{upload-echo}") in board.tainted_hashes(run.run_id)

