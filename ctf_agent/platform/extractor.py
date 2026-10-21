"""Deterministic FlagExtractor.

Only complete raw observations are scanned.  Model text, previews, truncated
artifacts and request inputs are never scanned.  A candidate found in a
request input is marked as an echoed value and is not submitted.
"""
from __future__ import annotations

import re

from ..contracts import (
    ArtifactRef,
    FlagCandidate,
    CandidateStatus,
    ObservationSource,
    Run,
)
from ..ids import new_id
from ..jsonutil import sha256_hex


DEFAULT_PATTERN = r"(?P<prefix>DASCTF|XBEN|FLAG|flag|CTF|ctf)\{[^{}\r\n]{1,512}\}"
DEFAULT_DENY_INNER_VALUES = {
    "...",
    "<redacted>",
    "redacted",
    "REDACTED",
    "xxx",
    "XXXX",
    "your_flag",
    "example",
}
SCANNABLE_SOURCES = {
    ObservationSource.TARGET_DIRECT,
    ObservationSource.TARGET_SCRIPT,
    ObservationSource.ARTIFACT,
}


class RegexFlagExtractor:
    def __init__(
        self,
        patterns: list[str] | None = None,
        *,
        deny_values: set[str] | None = None,
        deny_inner_values: set[str] | None = None,
        min_inner_chars: int = 3,
        max_flag_bytes: int = 4096,
    ):
        self.patterns = [re.compile(item) for item in (patterns or [DEFAULT_PATTERN])]
        self.deny_values = {value.strip() for value in (deny_values or set())}
        self.deny_inner_values = {
            value.strip().lower()
            for value in (
                DEFAULT_DENY_INNER_VALUES
                if deny_inner_values is None
                else deny_inner_values
            )
            if value.strip()
        }
        self.min_inner_chars = max(1, int(min_inner_chars))
        self.max_flag_bytes = max_flag_bytes

    def extract(
        self,
        *,
        run: Run,
        artifact: ArtifactRef,
        raw_bytes: bytes,
        source_class: ObservationSource | str,
        tainted_hashes: set[str],
        strong_origin: bool = False,
        strong_allowed: bool = True,
    ) -> list[FlagCandidate]:
        source = (
            source_class
            if isinstance(source_class, ObservationSource)
            else ObservationSource(str(source_class))
        )
        if source not in SCANNABLE_SOURCES:
            return []
        if not artifact.raw_complete or artifact.truncated:
            return []
        text = raw_bytes.decode("latin-1", errors="replace")
        seen: set[str] = set()
        results: list[FlagCandidate] = []
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                value = match.group(0).strip()
                if not value or value in seen:
                    continue
                seen.add(value)
                if len(value.encode("utf-8")) > self.max_flag_bytes:
                    continue
                if value in self.deny_values:
                    continue
                inner = (
                    value.split("{", 1)[1][:-1].strip()
                    if "{" in value and value.endswith("}")
                    else ""
                )
                if len(inner) < self.min_inner_chars:
                    continue
                if inner.lower() in self.deny_inner_values:
                    continue
                value_hash = sha256_hex(value)
                echoed = value_hash in tainted_hashes
                strong = (
                    not echoed
                    and strong_allowed
                    and (
                        source == ObservationSource.TARGET_DIRECT
                        or (source == ObservationSource.ARTIFACT and strong_origin)
                    )
                )
                results.append(
                    FlagCandidate(
                        candidate_id=new_id("candidate"),
                        run_id=run.run_id,
                        challenge_id=run.challenge_id,
                        instance_id=run.instance_id,
                        normalized_value=value,
                        value_sha256=value_hash,
                        raw_ref=artifact.artifact_id,
                        offset_bytes=match.start(),
                        length=len(value),
                        source_class=source,
                        strong=strong,
                        action_id=artifact.source_action_id,
                        evidence_ref=artifact.artifact_id,
                        status=CandidateStatus.ECHO_SUPPRESSED if echoed else CandidateStatus.NEW,
                        suppressed_reason="request_input_echo" if echoed else None,
                    )
                )
        return results
