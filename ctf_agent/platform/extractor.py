"""Deterministic FlagExtractor.

Only complete raw observations are scanned.  Model text, previews, truncated
artifacts and request inputs are never scanned.  A candidate found in a
request input is marked as an echoed value and is not submitted.
"""
from __future__ import annotations

import re
import zlib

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
_HTTP_STATUS_LINE_RE = re.compile(rb"HTTP/1\.[01]\s+\d{3}")
_DEFAULT_MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024


def _dechunk_http_body(body: bytes, max_bytes: int) -> bytes:
    """Deterministically decode HTTP/1.1 Transfer-Encoding: chunked body."""
    out = bytearray()
    pos = 0
    total = len(body)
    decoded_any = False
    while pos < total and len(out) < max_bytes:
        nl = body.find(b"\r\n", pos)
        if nl < 0:
            break
        size_token = body[pos:nl].split(b";", 1)[0].strip()
        if not size_token:
            break
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return bytes(out) if decoded_any else body
        pos = nl + 2
        if chunk_size <= 0:
            decoded_any = True
            break
        take = min(chunk_size, total - pos, max_bytes - len(out))
        if take > 0:
            out.extend(body[pos : pos + take])
            decoded_any = True
        pos += chunk_size + 2
    return bytes(out) if decoded_any else body


def _bounded_zlib_decompress(data: bytes, wbits: int, max_bytes: int) -> bytes | None:
    if not data or max_bytes <= 0:
        return None
    try:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(data, max_bytes)
        remaining = max_bytes - len(out)
        if remaining > 0 and not dec.unconsumed_tail:
            tail = dec.flush(remaining)
            if tail:
                out += tail[:remaining]
        return out if out else None
    except zlib.error:
        return None


def _decode_content_encoding(data: bytes, encoding: str, max_bytes: int) -> bytes | None:
    enc = encoding.strip().lower()
    if enc in {"gzip", "x-gzip"}:
        return _bounded_zlib_decompress(data, 16 + zlib.MAX_WBITS, max_bytes)
    if enc == "deflate":
        out = _bounded_zlib_decompress(data, zlib.MAX_WBITS, max_bytes)
        if out is not None:
            return out
        return _bounded_zlib_decompress(data, -zlib.MAX_WBITS, max_bytes)
    if enc == "br":
        try:
            import brotli  # type: ignore[import-not-found]
        except Exception:
            return None
        try:
            dec = brotli.Decompressor()
            out = bytearray()
            step = 65536
            for i in range(0, len(data), step):
                chunk = dec.process(data[i : i + step])
                if chunk:
                    room = max_bytes - len(out)
                    if room <= 0:
                        break
                    out.extend(chunk[:room])
                if len(out) >= max_bytes:
                    break
            return bytes(out) if out else None
        except Exception:
            return None
    return None


def _extract_http_decoded_views(
    raw_bytes: bytes, max_total_bytes: int
) -> list[tuple[int, bytes]]:
    """Return deterministic decoded views for HTTP chunked / compressed target streams.

    Only transport-level HTTP decoding (dechunk + gzip/deflate/br) is performed,
    with a strict upper bound on total decoded bytes to prevent zip-bomb OOM.
    """
    if not raw_bytes or max_total_bytes <= 0:
        return []
    views: list[tuple[int, bytes]] = []
    remaining_budget = max_total_bytes

    # Standalone raw gzip payload (e.g. direct .gz artifact body).
    if raw_bytes[:2] == b"\x1f\x8b":
        out = _decode_content_encoding(raw_bytes, "gzip", remaining_budget)
        if out:
            views.append((0, out))
            remaining_budget -= len(out)

    if b"HTTP/1." not in raw_bytes:
        return views

    starts = [m.start() for m in _HTTP_STATUS_LINE_RE.finditer(raw_bytes)]
    if not starts:
        return views

    for idx, start in enumerate(starts):
        if remaining_budget <= 0:
            break
        end = starts[idx + 1] if idx + 1 < len(starts) else len(raw_bytes)
        segment = raw_bytes[start:end]
        sep = segment.find(b"\r\n\r\n", 0, 65536)
        if sep < 0:
            continue
        header_block = segment[:sep].decode("latin-1", errors="ignore")
        body = segment[sep + 4 :]
        if not body:
            continue

        is_chunked = False
        content_encodings: list[str] = []
        for hline in header_block.split("\r\n")[1:]:
            if ":" not in hline:
                continue
            hname, hval = hline.split(":", 1)
            key = hname.strip().lower()
            if key == "transfer-encoding":
                tokens = [t.strip().lower() for t in hval.split(",") if t.strip()]
                if "chunked" in tokens:
                    is_chunked = True
            elif key == "content-encoding":
                for tok in hval.split(","):
                    t = tok.strip().lower()
                    if t and t != "identity":
                        content_encodings.append(t)

        if not is_chunked and not content_encodings:
            continue

        decoded = body
        if is_chunked:
            decoded = _dechunk_http_body(decoded, remaining_budget)
        for enc in reversed(content_encodings):
            nxt = _decode_content_encoding(decoded, enc, remaining_budget)
            if nxt is None:
                decoded = b""
                break
            decoded = nxt
        if decoded:
            clipped = decoded[:remaining_budget]
            views.append((start, clipped))
            remaining_budget -= len(clipped)
    return views


class RegexFlagExtractor:
    def __init__(
        self,
        patterns: list[str] | None = None,
        *,
        deny_values: set[str] | None = None,
        deny_inner_values: set[str] | None = None,
        min_inner_chars: int = 3,
        max_flag_bytes: int = 4096,
        max_decompressed_bytes: int = _DEFAULT_MAX_DECOMPRESSED_BYTES,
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
        self.max_decompressed_bytes = max(4096, int(max_decompressed_bytes))

    def _scan_view(
        self,
        *,
        blob: bytes,
        base_offset: int,
        is_raw_view: bool,
        run: Run,
        artifact: ArtifactRef,
        source: ObservationSource,
        tainted_hashes: set[str],
        strong_origin: bool,
        strong_allowed: bool,
        seen: set[str],
        results: list[FlagCandidate],
    ) -> None:
        # Prefer UTF-8 so non-ASCII candidate values are preserved.  Binary
        # target bodies fall back to the 1:1 Latin-1 mapping.
        try:
            text = blob.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            text = blob.decode("latin-1", errors="replace")
            encoding = "latin-1"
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
                # Brace-style candidates get the inner-value checks.  A
                # caller-supplied no-brace pattern is a valid configured
                # format and must not be rejected by a brace-only rule.
                if "{" in value:
                    if not value.endswith("}"):
                        continue
                    inner = value.split("{", 1)[1][:-1].strip()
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
                if is_raw_view:
                    offset = (
                        len(text[:match.start()].encode("utf-8"))
                        if encoding == "utf-8"
                        else match.start()
                    )
                else:
                    offset = base_offset
                results.append(
                    FlagCandidate(
                        candidate_id=new_id("candidate"),
                        run_id=run.run_id,
                        challenge_id=run.challenge_id,
                        instance_id=run.instance_id,
                        normalized_value=value,
                        value_sha256=value_hash,
                        raw_ref=artifact.artifact_id,
                        offset_bytes=offset,
                        length=len(value),
                        source_class=source,
                        strong=strong,
                        action_id=artifact.source_action_id,
                        evidence_ref=artifact.artifact_id,
                        status=CandidateStatus.ECHO_SUPPRESSED if echoed else CandidateStatus.NEW,
                        suppressed_reason="request_input_echo" if echoed else None,
                    )
                )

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
        allow_offline_local: bool = False,
        allow_networked_local: bool = False,
    ) -> list[FlagCandidate]:
        source = (
            source_class
            if isinstance(source_class, ObservationSource)
            else ObservationSource(str(source_class))
        )
        offline_local_ok = (
            bool(allow_offline_local)
            and source == ObservationSource.LOCAL_DERIVATION
            and not run.target
        )
        networked_local_ok = (
            bool(allow_networked_local)
            and source == ObservationSource.LOCAL_DERIVATION
            and bool(run.target)
        )
        if source not in SCANNABLE_SOURCES and not offline_local_ok and not networked_local_ok:
            return []
        if not artifact.raw_complete or artifact.truncated:
            return []
        seen: set[str] = set()
        results: list[FlagCandidate] = []
        self._scan_view(
            blob=raw_bytes,
            base_offset=0,
            is_raw_view=True,
            run=run,
            artifact=artifact,
            source=source,
            tainted_hashes=tainted_hashes,
            strong_origin=strong_origin,
            strong_allowed=strong_allowed,
            seen=seen,
            results=results,
        )
        for base_offset, decoded_blob in _extract_http_decoded_views(
            raw_bytes, self.max_decompressed_bytes
        ):
            self._scan_view(
                blob=decoded_blob,
                base_offset=base_offset,
                is_raw_view=False,
                run=run,
                artifact=artifact,
                source=source,
                tainted_hashes=tainted_hashes,
                strong_origin=strong_origin,
                strong_allowed=strong_allowed,
                seen=seen,
                results=results,
            )
        return results
