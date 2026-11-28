"""Post-execution assessment and deterministic claim construction.

The assessor classifies the source of an observation, detects request echo,
and produces claims.  Model-authored claims can never become ``verified``
unless code finds the quoted value in the complete raw observation.
"""
from __future__ import annotations

import base64
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, unquote_plus

from ..contracts import (
    ArtifactRef,
    Assessment,
    Claim,
    ClaimStatus,
    ClaimStrength,
    FailureClass,
    ObservationSource,
    Run,
    ToolCall,
    ToolResult,
    ToolSpec,
    TaskRecord,
)
from ..ids import new_id
from ..jsonutil import sha256_hex
from ..redaction import DEFAULT_FLAG_PATTERN, redact_text, redact_url


FLAG_SCAN_SOURCES = {
    ObservationSource.TARGET_DIRECT,
    ObservationSource.TARGET_SCRIPT,
    ObservationSource.ARTIFACT,
}


def _request_field_names(arguments: dict[str, Any]) -> list[str]:
    names: set[str] = set()
    json_body = arguments.get("json")
    if isinstance(json_body, dict):
        names.update(str(key) for key in json_body)
    data = arguments.get("data")
    if isinstance(data, str):
        names.update(
            name for name, _value in parse_qsl(data, keep_blank_values=True)
        )
    multipart = arguments.get("multipart")
    if isinstance(multipart, dict):
        names.update(str(key) for key in multipart)
    params = arguments.get("params")
    if isinstance(params, dict):
        names.update(str(key) for key in params)
    headers = arguments.get("headers")
    if isinstance(headers, dict):
        names.update(str(key) for key in headers)
    return sorted(names)[:24]


def _string_variants(value: str) -> set[str]:
    variants = {value}
    try:
        variants.add(unquote(value))
        variants.add(unquote_plus(value))
        variants.add(unquote(unquote(value)))
    except Exception:
        pass
    if 0 < len(value) <= 1_000_000:
        try:
            raw = base64.b64decode(value, validate=True)
            if raw:
                variants.add(raw.decode("utf-8", errors="replace"))
                variants.add(raw.decode("latin-1", errors="replace"))
        except Exception:
            pass
        stripped = value.strip()
        if len(stripped) >= 8 and len(stripped) % 2 == 0:
            try:
                raw = bytes.fromhex(stripped)
                variants.add(raw.decode("utf-8", errors="replace"))
                variants.add(raw.decode("latin-1", errors="replace"))
            except ValueError:
                pass
    if "\\u" in value or "\\x" in value:
        try:
            variants.add(value.encode("utf-8").decode("unicode_escape"))
        except Exception:
            pass
    return variants


def _walk_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        result: list[str] = []
        for key, item in value.items():
            result.extend(_walk_strings(key))
            result.extend(_walk_strings(item))
        return result
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            result.extend(_walk_strings(item))
        return result
    return []


def _flag_values_from_inputs(arguments: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    for text in _walk_strings(arguments):
        for variant in _string_variants(text):
            for match in DEFAULT_FLAG_PATTERN.finditer(variant):
                values.add(match.group(0))
    return values


class Assessor:
    def __init__(
        self,
        *,
        artifact_lookup: Callable[[str], ArtifactRef | None],
        artifact_taint: Callable[[str], set[str]],
        taint_store: Any,
    ):
        self.artifact_lookup = artifact_lookup
        self.artifact_taint = artifact_taint
        self.taint_store = taint_store

    def assess(self, run: Run, call: ToolCall, spec: ToolSpec,
               result: ToolResult) -> Assessment:
        source = self._source(result, spec)
        refs = result.artifact_refs
        raw_complete = bool(result.raw_complete) and all(ref.raw_complete for ref in refs)
        target_status = result.metadata.get("status_code", result.metadata.get("target_status"))
        try:
            target_status = int(target_status) if target_status is not None else None
        except (TypeError, ValueError):
            target_status = None

        strength = self._strength(source, raw_complete, refs)
        failure = self._failure(result, raw_complete, target_status)
        notes: list[str] = []
        if (
            source == ObservationSource.TARGET_DIRECT
            and target_status is not None
            and target_status >= 400
        ):
            # A target error page is still an observation, but it cannot be
            # strong evidence for a successful claim.  Keep the response as a
            # weak candidate for the platform verifier without letting a
            # model quote it as verified.
            strength = ClaimStrength.WEAK
            notes.append("target error response; evidence capped at weak")

        echo_values = _flag_values_from_inputs(call.arguments)
        for value in result.metadata.get("request_echo_values") or []:
            for match in DEFAULT_FLAG_PATTERN.finditer(str(value)):
                echo_values.add(match.group(0))
        for ref in refs:
            if ref.parent_artifact_id:
                echo_values |= self.artifact_taint(ref.parent_artifact_id)
        if echo_values:
            self.taint_store.add_tainted_values(
                run.run_id, echo_values, first_action_id=call.action_id
            )
            notes.append("request input contained flag-like values; echoed candidates are suppressed")
        if refs:
            parent_sources = []
            for ref in refs:
                if ref.parent_artifact_id:
                    parent = self.artifact_lookup(ref.parent_artifact_id)
                    if parent is not None:
                        parent_sources.append(parent.observation_source.value)
            if parent_sources:
                notes.append(f"parent artifact sources: {sorted(set(parent_sources))}")

        # Flag scanning is per-artifact: a tool may return both a local
        # derivation (stdout/summary) and raw target captures.  The extractor
        # already skips non-scannable sources and truncated artifacts, so a
        # mixed action must not be rejected merely because its least-trusted
        # sibling is local.  Claim strength/verification still uses the
        # conservative whole-action source above.
        flag_scan_artifacts = [
            ref
            for ref in refs
            if ref.raw_complete
            and not ref.truncated
            and ref.observation_source in FLAG_SCAN_SOURCES
        ]
        eligible = bool(
            result.status.value == "ok" and flag_scan_artifacts
        )
        return Assessment(
            observation_source=source,
            strength=strength,
            failure_class=failure,
            raw_complete=raw_complete,
            target_status=target_status,
            notes=notes,
            flag_scan_eligible=eligible,
            echo_value_hashes=[sha256_hex(value) for value in sorted(echo_values)],
        )

    def _source(self, result: ToolResult, spec: ToolSpec) -> ObservationSource:
        sources = [ref.observation_source for ref in result.artifact_refs]
        if not sources:
            return spec.evidence_class
        # An action can emit several artifacts.  Use the least-trustworthy
        # source for the whole observation; a strong artifact must not make a
        # sibling weak artifact look verified.
        trust = {
            ObservationSource.MODEL_TEXT: 0,
            ObservationSource.LOCAL_DERIVATION: 1,
            ObservationSource.TARGET_SCRIPT: 2,
            ObservationSource.ARTIFACT: 3,
            ObservationSource.TARGET_DIRECT: 4,
        }
        return min(sources, key=lambda item: trust.get(item, 0))

    def _strength(self, source: ObservationSource, raw_complete: bool,
                  refs: list[ArtifactRef]) -> ClaimStrength:
        if not raw_complete:
            return ClaimStrength.NONE
        if source == ObservationSource.TARGET_DIRECT:
            return ClaimStrength.STRONG
        if source == ObservationSource.ARTIFACT:
            for ref in refs:
                if not ref.parent_artifact_id:
                    return ClaimStrength.WEAK
                parent = self.artifact_lookup(ref.parent_artifact_id)
                if parent is None:
                    return ClaimStrength.WEAK
                if parent.observation_source == ObservationSource.TARGET_DIRECT and parent.raw_complete:
                    return ClaimStrength.STRONG
            return ClaimStrength.WEAK
        if source in {ObservationSource.TARGET_SCRIPT, ObservationSource.LOCAL_DERIVATION}:
            return ClaimStrength.WEAK
        return ClaimStrength.NONE

    def _failure(self, result: ToolResult, raw_complete: bool,
                 target_status: int | None) -> FailureClass:
        if result.status.value == "timeout":
            return FailureClass.TIMEOUT
        if result.status.value == "outcome_unknown":
            return FailureClass.OUTCOME_UNKNOWN
        if result.metadata.get("outcome_unknown"):
            return FailureClass.OUTCOME_UNKNOWN
        if result.status.value == "tool_error":
            code = (result.error_code or "").lower()
            if code == "sandbox_unavailable":
                return FailureClass.SANDBOX_UNAVAILABLE
            if code == "scope_rejected":
                return FailureClass.SCOPE_REJECTED
            return FailureClass.TOOL_ERROR
        if not raw_complete:
            return FailureClass.TRUNCATED_OUTPUT
        if not result.artifact_refs:
            return FailureClass.INSUFFICIENT_EVIDENCE
        if target_status is not None and target_status >= 500:
            return FailureClass.TARGET_SERVER_ERROR
        if target_status is not None and target_status >= 400:
            return FailureClass.TARGET_NEGATIVE
        return FailureClass.NONE

    # ------------------------------------------------------------------
    # claims
    # ------------------------------------------------------------------
    def automatic_claim(self, run: Run, task: TaskRecord, call: ToolCall,
                        spec: ToolSpec, result: ToolResult,
                        assessment: Assessment) -> Claim | None:
        evidence = [ref.artifact_id for ref in result.artifact_refs]
        if result.status.value != "ok":
            text = f"{call.tool_id} failed: {result.error_code or result.status.value}"
            return self._claim(
                run=run, task=task, call=call, text=text, claim_type="tool_failure",
                status=ClaimStatus.UNKNOWN, source=ObservationSource.MODEL_TEXT,
                strength=ClaimStrength.NONE, evidence=evidence,
            )
        if not result.artifact_refs:
            return None
        ref = result.artifact_refs[0]
        metadata = result.metadata
        if call.tool_id == "http.request":
            redirects = metadata.get("redirects") or []
            fields = _request_field_names(call.arguments)
            text = (
                f"HTTP {metadata.get('method', '')} {redact_url(str(metadata.get('url', '')))} "
                f"-> {metadata.get('status_code')} "
                f"final={redact_url(str(metadata.get('final_url', '')))} "
                f"redirects={len(redirects)} fields={fields} "
                f"({metadata.get('bytes_read', 0)} bytes, sha256 {ref.sha256[:12]})"
            )
            claim_type = "http_observation"
        elif call.tool_id == "artifact.read":
            text = (
                f"读取 artifact {metadata.get('parent_artifact_id')} "
                f"[{metadata.get('offset_bytes')},+{metadata.get('bytes_read')}] "
                f"(sha256 {ref.sha256[:12]})"
            )
            claim_type = "artifact_observation"
        elif call.tool_id == "local.command":
            text = (
                f"本地命令 {metadata.get('argv', ['?'])[0]} exit={metadata.get('exit_code')} "
                f"(sha256 {ref.sha256[:12]})"
            )
            claim_type = "local_observation"
        elif call.tool_id == "http.download":
            text = (
                f"HTTP download {redact_url(str(metadata.get('url', '')))} "
                f"-> {metadata.get('status_code')} "
                f"file={metadata.get('filename')} "
                f"materialized={metadata.get('sandbox_path')} "
                f"({metadata.get('bytes_read', 0)} bytes, sha256 {ref.sha256[:12]})"
            )
            claim_type = "download_observation"
        elif call.tool_id == "http.probe_paths":
            results = metadata.get("results") or []
            hits = [
                f"{item.get('path')}={item.get('status')}"
                for item in results
                if isinstance(item, dict)
                and item.get("status") not in (None, 404)
            ][:10]
            text = (
                f"probe {redact_url(str(metadata.get('base_url', '')))} "
                f"-> {len(results)} paths; hits: {', '.join(hits) or 'none'}"
            )
            claim_type = "surface_observation"
        elif call.tool_id == "js.extract_endpoints":
            endpoints = [str(item) for item in (metadata.get("endpoints") or [])]
            text = (
                f"js.extract_endpoints -> {len(endpoints)} endpoints: "
                f"{', '.join(endpoints[:10]) or 'none'}"
            )
            claim_type = "surface_observation"
        elif call.tool_id == "tcp.exchange":
            text = (
                f"TCP {metadata.get('host')}:{metadata.get('port')} "
                f"-> {metadata.get('bytes_read', 0)} bytes "
                f"(sha256 {ref.sha256[:12]})"
            )
            claim_type = "tcp_observation"
        elif call.tool_id == "redis.command":
            text = (
                f"Redis {metadata.get('host')}:{metadata.get('port')} "
                f"commands={len(metadata.get('commands') or [])} "
                f"-> {metadata.get('bytes_read', 0)} bytes "
                f"(sha256 {ref.sha256[:12]})"
            )
            claim_type = "redis_observation"
        elif call.tool_id == "local.python":
            text = (
                f"local.python exit={metadata.get('exit_code')} "
                f"code_sha256 {str(metadata.get('code_sha256', ''))[:12]} "
                f"(sha256 {ref.sha256[:12]})"
            )
            claim_type = "local_observation"
        else:
            text = f"{call.tool_id} produced an observation (sha256 {ref.sha256[:12]})"
            claim_type = "tool_observation"
        status = (
            ClaimStatus.OBSERVED
            if assessment.raw_complete and assessment.strength != ClaimStrength.NONE
            else ClaimStatus.UNKNOWN
        )
        return self._claim(
            run=run, task=task, call=call, text=text, claim_type=claim_type,
            status=status, source=assessment.observation_source,
            strength=assessment.strength if assessment.raw_complete else ClaimStrength.NONE,
            evidence=evidence,
        )

    def build_claim_from_draft(
        self,
        *,
        run: Run,
        task: TaskRecord,
        call: ToolCall,
        result: ToolResult,
        assessment: Assessment,
        draft: dict[str, Any],
        raw_bytes: bytes | None,
        tainted_hashes: set[str],
    ) -> Claim:
        text = redact_text(str(draft.get("text", "")).strip())[:4000]
        claim_type = str(draft.get("claim_type", "executor_claim"))
        quoted = draft.get("quoted_value")
        quoted = str(quoted) if quoted is not None else None
        allowed_refs = {ref.artifact_id for ref in result.artifact_refs}
        draft_refs = [str(ref) for ref in (draft.get("evidence_refs") or [])]
        evidence = [ref for ref in draft_refs if ref in allowed_refs] or [
            ref.artifact_id for ref in result.artifact_refs
        ]
        source = assessment.observation_source
        strength = assessment.strength
        status = ClaimStatus.HYPOTHESIS
        basis = "executor_narrative_without_quote"
        if not text:
            status = ClaimStatus.UNKNOWN
            basis = "empty_claim"
        elif quoted is None:
            # A model narrative is not a raw observation.  It can guide the
            # planner, but only code-checked quotes or code-generated claims
            # may become observed/verified.
            status = ClaimStatus.HYPOTHESIS
            strength = (
                ClaimStrength.WEAK
                if source in {ObservationSource.TARGET_SCRIPT, ObservationSource.LOCAL_DERIVATION}
                else ClaimStrength.NONE
            )
        elif quoted is not None:
            quoted_hash = sha256_hex(quoted)
            if quoted_hash in tainted_hashes or self.taint_store.is_tainted(run.run_id, quoted):
                status = ClaimStatus.OBSERVED
                strength = ClaimStrength.WEAK
                basis = "quoted_value_was_request_input"
            elif source == ObservationSource.TARGET_DIRECT and assessment.raw_complete:
                if raw_bytes is not None and quoted.encode("utf-8") in raw_bytes:
                    if (
                        assessment.failure_class
                        in {FailureClass.TARGET_NEGATIVE, FailureClass.TARGET_SERVER_ERROR}
                        or (
                            assessment.target_status is not None
                            and assessment.target_status >= 400
                        )
                    ):
                        status = ClaimStatus.OBSERVED
                        strength = ClaimStrength.WEAK
                        basis = "error_response_not_verified"
                    else:
                        status = ClaimStatus.VERIFIED
                        basis = "raw_exact_match"
                else:
                    status = ClaimStatus.REFUTED
                    strength = ClaimStrength.NONE
                    basis = "quoted_value_not_found"
            elif source == ObservationSource.ARTIFACT and assessment.strength == ClaimStrength.STRONG:
                if raw_bytes is not None and quoted.encode("utf-8") in raw_bytes:
                    status = ClaimStatus.VERIFIED
                    basis = "carried_artifact_exact_match"
                else:
                    status = ClaimStatus.REFUTED
                    strength = ClaimStrength.NONE
                    basis = "quoted_value_not_found"
            else:
                status = ClaimStatus.OBSERVED
                strength = ClaimStrength.WEAK
                basis = "non_primary_source_cannot_verify"
        elif source in {ObservationSource.TARGET_SCRIPT, ObservationSource.LOCAL_DERIVATION}:
            strength = ClaimStrength.WEAK
        return self._claim(
            run=run, task=task, call=call, text=text, claim_type=claim_type,
            status=status, source=source, strength=strength, evidence=evidence,
            quoted_value=quoted, verification_basis=basis,
        )

    def _claim(
        self,
        *,
        run: Run,
        task: TaskRecord,
        call: ToolCall,
        text: str,
        claim_type: str,
        status: ClaimStatus,
        source: ObservationSource,
        strength: ClaimStrength,
        evidence: list[str],
        quoted_value: str | None = None,
        verification_basis: str | None = None,
    ) -> Claim:
        claim_hash = sha256_hex(
            "|".join(
                [
                    call.action_id,
                    claim_type,
                    text,
                    quoted_value or "",
                ]
            )
        )
        return Claim(
            claim_id=new_id("claim"),
            run_id=run.run_id,
            task_id=task.task_id,
            action_id=call.action_id,
            claim_type=claim_type,
            text=text,
            status=status,
            observation_source=source,
            strength=strength,
            evidence_refs=evidence,
            target_ref=run.target,
            verification_basis=verification_basis,
            quoted_value=quoted_value,
            claim_hash=claim_hash,
        )
