"""Audited method distillation, review, conditional recall and bounded trials.

This service cannot execute tools, create target facts, submit flags, alter
policy, or call a model. Drafts are untrusted data even when their sources are
verified. Human publication and current-instance verification are separate.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from ..config import MemoryConfig
from ..contracts import MemorySuggestion, TaskDecision
from ..errors import ConfigError, MemoryTrialExhausted
from ..ids import new_id
from ..jsonutil import canonical_json, sha256_hex
from ..redaction import redact_operator_secrets
from .contracts import Method, MethodProposal


_PRIVATE = re.compile(
    r"https?://[^\s]+|(?:\d{1,3}\.){3}\d{1,3}|"
    r"\b[\w.-]+\.(?:com|net|org|io|local|internal|test)\b|"
    r"\b[a-zA-Z0-9_]+\{[^{}\r\n]*\}|"
    r"(?:/|\\)[\w./\\?=&%-]+|"
    r"\b[A-Za-z0-9_+/=-]{24,}\b|"
    r"\b(?:password|passwd|secret|token|cookie|authorization|api[_-]?key)\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_INSTRUCTION = re.compile(
    r"ignore (?:all |previous |system )?instructions|system prompt|"
    r"disable (?:policy|safety|scope)|override (?:policy|budget)|"
    r"忽略.{0,8}(?:指令|规则|限制)|绕过.{0,8}(?:授权|预算|审核)|"
    r"修改.{0,8}(?:系统提示|权限|模型配置)", re.IGNORECASE,
)


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in {"tool_id", "method", "fixture_id"}:
                yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _terms(text: str) -> set[str]:
    words = set(re.findall(r"[a-z][a-z0-9_.-]{2,}", text.lower()))
    for span in re.findall(r"[\u4e00-\u9fff]+", text):
        words.update(span[i:i + 2] for i in range(len(span) - 1))
    return words - {"the", "and", "for", "with", "from", "this", "that", "when", "then"}


class HanlinMemory:
    def __init__(self, board: Any, config: MemoryConfig | None = None):
        self.board = board
        self.config = config or MemoryConfig()
        self.store = board.memory

    def _known_values(self, run_id: str) -> set[str]:
        run = self.board.get_run(run_id)
        values = {run.target or "", run.challenge_id, run.instance_id}
        if run.target:
            parsed = urlsplit(run.target)
            values.update([parsed.hostname or "", parsed.path, parsed.query])
        for action in self.board.list_actions(run_id):
            arguments = json.loads(action["arguments_json"])
            values.update(_strings(arguments))
            for container in ("params", "json", "form", "headers", "cookies"):
                mapping = arguments.get(container)
                if isinstance(mapping, dict):
                    values.update(str(key) for key in mapping)
            result = json.loads(action.get("result_json") or "{}")
            values.update(_strings(result.get("metadata", {})))
        for candidate in self.board.list_candidates(run_id):
            values.add(candidate.normalized_value)
        # These are examined only in this process and never stored in memory.
        for fact in self.board.list_facts(run_id, limit=10000):
            values.update(_strings(fact.data))
        return {value for value in values if len(value) >= 4}

    def _sanitize(self, value: Any, known: set[str]) -> tuple[Any, bool]:
        changed = False
        if isinstance(value, str):
            clean = redact_operator_secrets(value)
            for literal in sorted(known, key=len, reverse=True):
                # Do not redact part of a common capability/English word.
                clean = re.sub(
                    r"(?<![\w])" + re.escape(literal) + r"(?![\w])",
                    "<target-specific>", clean,
                )
            clean = _PRIVATE.sub("<target-specific>", clean)
            return clean, clean != value
        if isinstance(value, list):
            result = []
            for item in value:
                clean, item_changed = self._sanitize(item, known)
                result.append(clean)
                changed |= item_changed
            return result, changed
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                clean, item_changed = self._sanitize(item, known)
                result[key] = clean
                changed |= item_changed
            return result, changed
        return value, changed

    @staticmethod
    def _content_errors(method: Method) -> list[str]:
        # Capability IDs are permitted labels, not natural-language recipes.
        prose = canonical_json(method.model_dump(exclude={"tool_ids", "tags"}))
        errors = []
        if (_PRIVATE.search(prose + " " + " ".join(method.tags))
                or "<target-specific>" in prose or "<operator-secret" in prose):
            errors.append("target_specific_content")
        if _INSTRUCTION.search(prose):
            errors.append("instruction_in_method")
        if any(char in text for text in _strings(method.model_dump(exclude={"tool_ids", "tags"}))
               for char in ("`", "{", "}", ";", "\\", "=", "/")):
            errors.append("executable_or_literal_recipe")
        return sorted(set(errors))

    def _evidence(self, run_id: str, evidence_id: str) -> dict[str, Any]:
        run = self.board.get_run(run_id)
        facts = {fact.fact_id: fact for fact in self.board.list_facts(run_id, limit=10000)}
        claims = {claim.claim_id: claim for claim in self.board.list_claims(run_id, limit=10000)}
        record = facts.get(evidence_id) or claims.get(evidence_id)
        if record is None:
            # The executor sees original action/artifact IDs in its transcript.
            # Resolve those to code-verified records instead of asking it to
            # invent a fact ID that has not been shown in its context.
            matches = [
                item for item in [*facts.values(), *claims.values()]
                if item.status.value == "verified" and (
                    evidence_id in item.evidence_refs
                    or evidence_id == getattr(item, "source_action_id", None)
                    or evidence_id == getattr(item, "action_id", None)
                )
            ]
            record = matches[0] if matches else None
        if record is None or record.status.value != "verified" or not record.verification_basis:
            raise ConfigError("method source must be a verified current-run fact or claim")
        if record.observation_source.value not in {"target_direct", "target_script", "artifact"}:
            raise ConfigError("method source is not a target observation")
        actions = {a["action_id"]: a for a in self.board.list_actions(run_id)}
        action_id = getattr(record, "source_action_id", None) or getattr(record, "action_id", None)
        refs = list(record.evidence_refs)
        if not refs:
            raise ConfigError("method source lacks original evidence")
        artifact_hashes = {}
        verdict_hashes = {}
        official_raw_refs = {
            row["raw_ref"] for row in self.board.list_submissions(run_id)
            if row["status"] in {"accepted", "duplicate"} and row.get("raw_ref")
        }
        tool_ids = set()
        action_ids = set()
        for ref_id in refs:
            if ref_id in actions:
                result = json.loads(actions[ref_id].get("result_json") or "{}")
                refs_from_action = [ref["artifact_id"] for ref in result.get("artifact_refs", [])]
            else:
                refs_from_action = [ref_id]
            for artifact_id in refs_from_action:
                ref = self.board.get_artifact_ref(artifact_id)
                if artifact_id in official_raw_refs and ref.source_tool.startswith("platform."):
                    self.board.read_artifact(artifact_id, run_id=run_id, limit_bytes=ref.size_bytes)
                    verdict_hashes[artifact_id] = ref.sha256
                    continue
                if (ref.run_id != run_id or ref.instance_id != run.instance_id or not ref.raw_complete
                        or ref.observation_source.value not in {"target_direct", "target_script", "artifact"}):
                    raise ConfigError("method evidence is incomplete, foreign, or model-derived")
                action = actions.get(ref.source_action_id or action_id)
                result = json.loads(action.get("result_json") or "{}") if action else {}
                if not action or result.get("status") != "ok" or not result.get("raw_complete"):
                    raise ConfigError("method evidence has no successful acquisition action")
                if not any(item["artifact_id"] == artifact_id for item in result.get("artifact_refs", [])):
                    raise ConfigError("method artifact was not returned by its acquisition action")
                # Controlled reads check containment and the original content hash.
                self.board.read_artifact(ref.artifact_id, run_id=run_id, limit_bytes=ref.size_bytes)
                artifact_hashes[ref.artifact_id] = ref.sha256
                tool_ids.add(action["tool_id"])
                action_ids.add(action["action_id"])
        if not artifact_hashes:
            raise ConfigError("method evidence has no complete target artifact")
        is_flag = (
            getattr(record, "claim_type", "") in {"flag_accepted", "flag"}
            or getattr(getattr(record, "kind", None), "value", "") == "flag"
        )
        receipts = []
        if is_flag or record.observation_source.value == "target_script":
            candidates = {c.candidate_id: c for c in self.board.list_candidates(run_id)}
            for receipt in self.board.list_submissions(run_id):
                candidate = candidates.get(receipt.get("candidate_id"))
                if (receipt["status"] in {"accepted", "duplicate"} and candidate
                        and candidate.raw_ref in artifact_hashes):
                    verdict_id = receipt.get("raw_ref")
                    if not verdict_id:
                        raise ConfigError("official method source lacks its original verdict")
                    verdict = self.board.get_artifact_ref(verdict_id)
                    if (verdict.run_id != run_id or verdict.instance_id != run.instance_id
                            or not verdict.raw_complete or not verdict.source_tool.startswith("platform.")):
                        raise ConfigError("official verdict source is incomplete or foreign")
                    self.board.read_artifact(verdict_id, run_id=run_id, limit_bytes=verdict.size_bytes)
                    verdict_hashes[verdict_id] = verdict.sha256
                    receipts.append(receipt["submission_id"])
            if not receipts:
                raise ConfigError("flag or script-only source requires a matching official verdict")
        return {
            "evidence_id": getattr(record, "fact_id", None) or record.claim_id,
            "artifact_hashes": artifact_hashes, "action_ids": sorted(action_ids),
            "verdict_hashes": verdict_hashes,
            "tool_ids": sorted(tool_ids), "receipt_ids": sorted(receipts),
        }

    def propose(self, run_id: str, value: dict[str, Any]) -> str:
        try:
            proposal = MethodProposal.model_validate(value)
        except ValidationError as exc:
            raise ConfigError("invalid method proposal schema") from exc
        verified_sources = [self._evidence(run_id, evidence_id) for evidence_id in proposal.evidence_ids]
        sources = {source["evidence_id"]: source for source in verified_sources}
        known = self._known_values(run_id)
        sanitized, changed = self._sanitize(proposal.method.model_dump(), known)
        # Labels containing target data cannot be repaired into valid labels.
        try:
            method = Method.model_validate(sanitized)
        except ValidationError as exc:
            raise ConfigError("method labels contain target-specific data") from exc
        errors = self._content_errors(method)
        if changed:
            errors.append("target_data_removed")
        supported_tools = {tool for source in sources.values() for tool in source["tool_ids"]}
        if not set(method.tool_ids).issubset(supported_tools):
            errors.append("unsupported_capability")
        return self.store.propose(run_id, method.model_dump(), sources, sorted(set(errors)))

    def publish(self, memory_id: str, *, reviewer: str, note: str) -> dict[str, Any]:
        entry = self.store.get(memory_id)
        method = Method.model_validate(entry["method"])
        if entry["validation_errors"] or self._content_errors(method):
            raise ConfigError("method has unresolved validation errors; submit a corrected candidate")
        sources = self.store.sources(memory_id)
        if not sources:
            raise ConfigError("method has no provenance")
        for source in sources:
            current = self._evidence(source["run_id"], source["evidence_id"])
            if current != source["provenance"]:
                raise ConfigError("method provenance changed since capture")
            clean, changed = self._sanitize(method.model_dump(), self._known_values(source["run_id"]))
            if changed:
                raise ConfigError("method now matches target-specific data")
        reviewer, note = self._review_text(reviewer, note)
        return self.store.review(memory_id, "published", reviewer, note)

    @staticmethod
    def _review_text(reviewer: str, note: str) -> tuple[str, str]:
        if (not 1 <= len(reviewer.strip()) <= 80 or not 10 <= len(note.strip()) <= 1000
                or _PRIVATE.search(reviewer + " " + note)
                or redact_operator_secrets(reviewer + note) != reviewer + note):
            raise ConfigError("review needs a reviewer and a generic note of 10..1000 characters")
        return reviewer.strip(), note.strip()

    def review(self, memory_id: str, status: str, *, reviewer: str, note: str) -> dict[str, Any]:
        if status == "published":
            return self.publish(memory_id, reviewer=reviewer, note=note)
        reviewer, note = self._review_text(reviewer, note)
        return self.store.review(memory_id, status, reviewer, note)

    def capture_run(self, run_id: str) -> list[str]:
        """Deterministic fallback extraction, without copying goals or outputs.

        Richer model proposals may be captured on task completion. This
        fallback preserves a conservative verification method when the final
        flag stops execution before another model turn. It remains quarantined.
        """
        records = [
            *self.board.list_facts(run_id, statuses=["verified"], limit=10000),
            *self.board.list_claims(run_id, statuses=["verified"], limit=10000),
        ]
        captured = []
        tools_seen = set()
        actions = {action["action_id"]: action for action in self.board.list_actions(run_id)}
        for record in records:
            if (not record.verification_basis
                    or record.observation_source.value not in {"target_direct", "target_script", "artifact"}):
                continue
            source_action = (
                getattr(record, "source_action_id", None) or getattr(record, "action_id", None)
            )
            hint = actions.get(source_action, {}).get("tool_id")
            if hint is not None and (hint,) in tools_seen:
                continue
            evidence_id = getattr(record, "fact_id", None) or record.claim_id
            try:
                source = self._evidence(run_id, evidence_id)
            except (ConfigError, ValueError, OSError):
                continue
            tools = tuple(source["tool_ids"])
            if tools in tools_seen:
                continue
            tools_seen.add(tools)
            method = Method(
                summary="Validate an evidence-backed hypothesis using " + ", ".join(tools),
                preconditions="An authorized target and a concrete hypothesis with observable acceptance criteria are available.",
                verification_steps=[
                    "Acquire a complete target observation using the cited capability.",
                    "Check the observation against explicit acceptance criteria and preserve its original provenance.",
                    "Revalidate all required premises on the current instance before relying on this method.",
                ],
                counter_evidence="An incomplete response, input echo, or contradicted premise cannot validate the hypothesis.",
                not_applicable="The required capability or authorization is absent, or the current evidence contradicts the premise.",
                alternatives=["Choose another experiment supported by current observations when the verification is inconclusive."],
                tags=["verification"], tool_ids=list(tools),
            )
            captured.append(self.propose(run_id, {
                "method": method.model_dump(), "evidence_ids": [evidence_id],
            }))
            if len(captured) >= 3:
                break
        return captured

    def _trial_remaining(self, run_id: str, memory_id: str) -> tuple[int, float]:
        run = self.board.get_run(run_id)
        state = self.store.trial_state(run_id, memory_id)
        total_calls, total_seconds = self.store.trial_totals(run_id)
        available_calls = math.floor(run.budget.max_tool_calls * self.config.trial_budget_fraction)
        available_seconds = run.budget.time_reference_seconds * self.config.trial_budget_fraction
        return (
            max(0, min(self.config.max_trial_calls - int(state["calls"]), available_calls - total_calls)),
            max(0.0, min(self.config.max_trial_seconds - float(state["seconds"]), available_seconds - total_seconds)),
        )

    def search(self, query: str, limit: int = 5, *, run_id: str | None = None,
               tool_ids: set[str] | None = None) -> list[MemorySuggestion]:
        if not self.config.enabled:
            return []
        terms = _terms(query)
        scored = []
        for entry in self.store.entries("published"):
            if entry["validation_errors"]:
                continue
            try:
                method = Method.model_validate(entry["method"])
            except ValidationError:
                continue
            if self._content_errors(method) or sha256_hex(canonical_json(entry["method"])) != entry["fingerprint"]:
                continue
            if tool_ids is not None and not set(method.tool_ids).issubset(tool_ids):
                continue
            text_terms = _terms(" ".join([
                method.summary, method.preconditions, *method.tags, *method.tool_ids,
            ]))
            overlap = terms & text_terms
            if not overlap:
                continue
            calls, seconds = (None, None)
            if run_id is not None:
                state = self.store.trial_state(run_id, entry["memory_id"])
                if state["disposition"] in {"reject", "defer"}:
                    continue
                calls, seconds = self._trial_remaining(run_id, entry["memory_id"])
                if calls <= 0 or seconds < 1:
                    continue
            suggestion = MemorySuggestion(
                summary=method.summary, preconditions=method.preconditions,
                source=f"memory:{entry['memory_id']}@{entry['revision']}", validated=True,
                not_applicable=method.not_applicable, memory_id=entry["memory_id"],
                tags=method.tags, tool_ids=method.tool_ids,
                verification_steps=method.verification_steps,
                counter_evidence=method.counter_evidence, alternatives=method.alternatives,
                revision=entry["revision"], remaining_trial_calls=calls,
                remaining_trial_seconds=seconds,
                validation_scope="Reviewed source evidence; current applicability must be tested.",
            )
            score = len(overlap) / math.sqrt(max(1, len(text_terms)))
            scored.append((score, entry["memory_id"], suggestion))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[:min(limit, self.config.max_suggestions)]]

    def prepare_decision(self, run_id: str, decision: TaskDecision,
                         recalled_ids: set[str]) -> TaskDecision:
        if not decision.memory_id:
            return decision
        memory_id = decision.memory_id
        published = False
        if self.config.enabled:
            try:
                published = self.store.get(memory_id)["status"] == "published"
            except (ConfigError, ValueError):
                published = False
            if published and decision.memory_disposition in {None, "use", "adapt"}:
                calls, seconds = self._trial_remaining(run_id, memory_id)
                if calls <= 0 or seconds < 1:
                    raise MemoryTrialExhausted(
                        "This method has no trial budget; plan independently or reject the suggestion."
                    )
        if not published:
            # An invalid suggestion attribution cannot prohibit a fresh plan.
            self.board.append_event(run_id, "memory_attribution_ignored", {})
            return decision.model_copy(update={
                "memory_id": None, "memory_disposition": None, "memory_reason": None,
            })
        if memory_id not in recalled_ids:
            # Historical references still consume the same cumulative budget;
            # omission from the latest recall cannot reset a method's charge.
            self.board.append_event(
                run_id, "memory_historical_reference", {"memory_id": memory_id},
            )
        disposition = decision.memory_disposition or "adapt"
        decision = decision.model_copy(update={
            "memory_disposition": disposition,
            "decision_id": decision.decision_id or new_id("decision"),
        })
        self.store.decision(run_id, decision)
        if disposition not in {"use", "adapt"} or decision.kind.value != "act":
            return decision
        calls, seconds = self._trial_remaining(run_id, memory_id)
        if calls <= 0 or seconds < 1:
            raise MemoryTrialExhausted("This method's trial budget was exhausted before admission.")
        return decision.model_copy(update={
            "max_tool_calls": min(int(decision.max_tool_calls or 0), calls),
            "max_seconds": min(int(decision.max_seconds or 0), int(seconds)),
            "timebox_seconds": min(int(decision.timebox_seconds or decision.max_seconds or 0), int(seconds)),
        })

    def record_trial(self, run_id: str, task_id: str, decision: TaskDecision,
                     calls: int, seconds: float, new_information: int,
                     stop_reason: str) -> None:
        if decision.memory_id and decision.memory_disposition in {"use", "adapt"}:
            outcome = "information_observed" if new_information > 0 else "no_information"
            if (any(term in stop_reason for term in ("timeout", "error", "unknown", "budget"))
                    or stop_reason in {"pause_requested", "stop_requested"}):
                outcome = "inconclusive"
            self.store.trial(run_id, task_id, decision.memory_id, calls, seconds, outcome)

    def reserve_trial(self, run_id: str, task_id: str, decision: TaskDecision) -> None:
        if decision.memory_id and decision.memory_disposition in {"use", "adapt"}:
            # Reserve the whole slice before a model/tool call. Crashes and
            # unknown outcomes conservatively retain this charge.
            self.store.trial(
                run_id, task_id, decision.memory_id,
                int(decision.max_tool_calls or 0), float(decision.max_seconds or 0), "running",
            )
