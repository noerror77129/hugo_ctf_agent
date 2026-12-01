"""Intra-campaign sanitized solved method cards (campaign playbooks).

Within a single competition / batch campaign (scoped strictly by ``campaign_id``),
when a challenge achieves verified official progress, we deterministically distill
a compact, hard-sanitized methodology card (<= 1.5KB) and store it as a normal
``LOCAL_DERIVATION`` Blackboard artifact.

Subsequent runs in the SAME campaign only see a compact 1-line index (<= 1KB) in
their initial prompt and may read a relevant card on demand via the existing
``artifact.read`` tool (zero new tools, zero cross-campaign carryover, zero flag /
IP / credential leakage).
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from ..contracts import ObservationSource, Run
from ..redaction import redact_text

MAX_PLAYBOOK_CHARS = 1500
MAX_INDEX_CHARS = 1000

# Flag-like wrappers (e.g. flag{...}, DASCTF{...}, NSSCTF{...}, TSec{...})
_FLAG_LIKE_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{1,20}\{[^\s{}]{4,160}\}")
# Concrete IPv4 (+ optional port)
_IPV4_PORT_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"
)
# Concrete URL origins (http(s)://hostname[:port]) -> generalized placeholder
_URL_ORIGIN_RE = re.compile(
    r"\bhttps?://[A-Za-z0-9._-]+(?::\d{1,5})?(?=[/?#\s\"'`,;)]|$)",
    re.IGNORECASE,
)
# Explicit secret/credential key-value assignments
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session(?:id)?|private[_-]?key)\b"
    r"(\s*[:=]\s*)(?:\"[^\"]{1,200}\"|'[^']{1,200}'|[^\s,;\"'`]{1,200})"
)
# Bearer / Basic auth headers
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{8,}")
# Long hex digests / tokens (32+ hex chars, e.g. MD5/SHA/UUID-without-dashes)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
# UUID-like values often embedded in flags or instance tokens
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# Whitespace normalizer for 1-line summary
_SPACE_RE = re.compile(r"\s+")


def sanitize_playbook_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Hard-scrub flags, candidate strings, IPs, tokens, and credentials."""
    if not text:
        return ""
    cleaned = redact_text(str(text))
    # Remove any concrete candidate/flag values observed in the run first.
    secrets = sorted(
        {str(s).strip() for s in extra_secrets if s and len(str(s).strip()) >= 4},
        key=len,
        reverse=True,
    )
    for secret in secrets:
        if secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED_FLAG]")
    cleaned = _FLAG_LIKE_RE.sub("[REDACTED_FLAG]", cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 <REDACTED>", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1\2<REDACTED>", cleaned)
    cleaned = _URL_ORIGIN_RE.sub("<TARGET_ORIGIN>", cleaned)
    cleaned = _IPV4_PORT_RE.sub("<TARGET_HOST>", cleaned)
    cleaned = _UUID_RE.sub("<REDACTED_ID>", cleaned)
    cleaned = _LONG_HEX_RE.sub("<REDACTED_HEX>", cleaned)
    return cleaned


def _summarize_ports_and_services(asset_summary: dict[str, Any] | None) -> list[str]:
    """Extract structural service/port clues without concrete host IPs."""
    if not isinstance(asset_summary, dict):
        return []
    ports: set[str] = set()
    for bucket in ("tested", "untested", "discovered_hosts", "services"):
        items = asset_summary.get(bucket)
        if not isinstance(items, list):
            continue
        for item in items[:20]:
            text = str(item)
            # Extract trailing :port if present
            m = re.search(r":(\d{1,5})\b", text)
            if m:
                ports.add(f":{m.group(1)}")
            for kw in ("http", "https", "ssh", "mysql", "redis", "ftp", "smb", "ws"):
                if kw in text.lower():
                    ports.add(kw)
    return sorted(ports)[:10]


def distill_campaign_playbook(
    *,
    source_challenge_id: str,
    goal: str,
    notes_text: str,
    asset_summary: dict[str, Any] | None = None,
    action_digests: list[str] | None = None,
    extra_secrets: Iterable[str] = (),
    max_chars: int = MAX_PLAYBOOK_CHARS,
) -> tuple[str, str]:
    """Distill a compact sanitized method card and its 1-line index summary."""
    clean_goal = sanitize_playbook_text(goal, extra_secrets=extra_secrets)
    clean_goal = _SPACE_RE.sub(" ", clean_goal).strip()[:160]
    clean_notes = sanitize_playbook_text(notes_text, extra_secrets=extra_secrets).strip()
    port_clues = _summarize_ports_and_services(asset_summary)

    clean_actions: list[str] = []
    for digest in (action_digests or [])[-8:]:
        item = sanitize_playbook_text(str(digest), extra_secrets=extra_secrets)
        item = _SPACE_RE.sub(" ", item).strip()
        if item:
            clean_actions.append(item[:140])

    # Build concise 1-line index summary (<= 140 chars)
    note_first = ""
    for line in clean_notes.splitlines():
        s = line.strip().lstrip("#-* ").strip()
        if s and len(s) >= 4:
            note_first = _SPACE_RE.sub(" ", s)[:75]
            break
    summary_parts = [f"ref={source_challenge_id}"]
    if port_clues:
        summary_parts.append("surface=" + ",".join(port_clues[:4]))
    if note_first:
        summary_parts.append(note_first)
    elif clean_goal:
        summary_parts.append(clean_goal[:65])
    summary_line = " | ".join(summary_parts)[:140]

    # Build bounded Markdown method card
    sections = [
        f"# 已解方法卡（参考来源：{source_challenge_id}，advisory_only）",
        "说明：本卡仅记录同场次已解题的脱敏方法论（已剥离 Flag、IP 与凭据）。套用前请先核实当前目标的架构与差异。",
    ]
    if clean_goal:
        sections.append(f"## 题目特征\n{clean_goal}")
    if port_clues:
        sections.append("## 服务/端口特征\n" + ", ".join(port_clues))
    if clean_notes:
        sections.append("## 核心排查与突破笔记\n" + clean_notes[:900])
    if clean_actions:
        sections.append("## 关键工具动作摘要\n" + "\n".join(f"- {a}" for a in clean_actions))

    card = "\n\n".join(sections).strip()
    if len(card) > max_chars:
        card = card[: max_chars - 16].rstrip() + "\n...(truncated)"
    return summary_line, card


def render_playbook_index(
    playbooks: list[dict[str, Any]], *, max_chars: int = MAX_INDEX_CHARS
) -> str:
    """Render a compact 1-line-per-card directory for initial prompt injection."""
    if not playbooks:
        return ""
    header = (
        "== 本场次已解方法卡目录（advisory_only，已脱敏）==\n"
        "仅在侦察后发现当前目标与下列某项技术栈/风格高度相似时，用 artifact.read(artifact_id=...) 按需查阅；"
        "严禁不经探测盲目套用："
    )
    lines = [header]
    used = len(header)
    for item in playbooks:
        art_id = str(item.get("artifact_id") or "").strip()
        summary = _SPACE_RE.sub(" ", str(item.get("summary") or "")).strip()[:120]
        if not art_id:
            continue
        entry = f"- {art_id} | {summary}"
        if used + len(entry) + 1 > max_chars:
            lines.append("... (更多已解方法卡已折叠)")
            break
        lines.append(entry)
        used += len(entry) + 1
    if len(lines) == 1:
        return ""
    return "\n".join(lines)


def record_solved_playbook(
    board: Any,
    *,
    campaign_id: str,
    run: Run,
    notes_text: str,
    asset_summary: dict[str, Any] | None = None,
    action_digests: list[str] | None = None,
) -> dict[str, Any] | None:
    """Distill and store a sanitized campaign playbook artifact for a solved run."""
    clean_campaign = str(campaign_id or "").strip()
    if not clean_campaign:
        return None
    extra_secrets: list[str] = []
    try:
        for cand in board.list_candidates(run.run_id, limit=200):
            if cand.normalized_value:
                extra_secrets.append(cand.normalized_value)
    except Exception:
        pass
    summary_line, card_md = distill_campaign_playbook(
        source_challenge_id=run.challenge_id,
        goal=run.goal,
        notes_text=notes_text,
        asset_summary=asset_summary,
        action_digests=action_digests,
        extra_secrets=extra_secrets,
    )
    ref = board.artifacts.put_chunks(
        [card_md.encode("utf-8")],
        run_id=run.run_id,
        instance_id=run.instance_id,
        media_type="text/markdown",
        source_tool="campaign.playbook",
        source_action_id=None,
        observation_source=ObservationSource.LOCAL_DERIVATION,
        max_bytes=4096,
    )
    row = board.upsert_campaign_playbook(
        clean_campaign,
        source_run_id=run.run_id,
        source_challenge_id=run.challenge_id,
        artifact_id=ref.artifact_id,
        summary=summary_line,
    )
    board.append_event(
        run.run_id,
        "campaign_playbook_recorded",
        {
            "campaign_id": clean_campaign,
            "artifact_id": ref.artifact_id,
            "size_bytes": ref.size_bytes,
        },
    )
    return row
