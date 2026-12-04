"""Deterministic cross-wave handoff card builder for unfinished challenges."""
from __future__ import annotations

import json
import re
from typing import Any

from ..redaction import redact_text

_MAX_HANDOFF_BYTES = 3500
_FLAG_LIKE_RE = re.compile(
    r"(?:flag|ctf|tsec|bctf|hctf|qwb|d3ctf|rctf|sctf|DASCTF|NSSCTF)\{[^}\r\n]{1,200}\}",
    re.IGNORECASE,
)


def _utf8_len(obj: Any) -> int:
    return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def _scrub(text: str, max_len: int) -> str:
    cleaned = redact_text(str(text or ""))
    cleaned = _FLAG_LIKE_RE.sub("[REDACTED_PRIOR_FLAG]", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 14)] + "...[truncated]"
    return cleaned


def build_challenge_handoff(
    *,
    challenge_id: str,
    source_run_id: str,
    attempt_number: int,
    wave: int,
    stop_reason: str,
    official_correct: int,
    official_total: int,
    rom_assets: dict[str, Any],
    workspace_files: list[dict[str, Any]],
    notes_text: str,
    recent_digests: list[str],
    prior_advisor_notes: list[str],
    recent_context: str = "",
    rejected_hypotheses: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble a bounded (<=3500 UTF-8 bytes), secret/flag-scrubbed handoff card."""
    notes_clean = _scrub(notes_text, 1200)
    fallback_ctx = _scrub(recent_context, 1000) if not notes_clean else ""
    unproven_clean = [
        _scrub(item, 200)
        for item in (rejected_hypotheses or [])[-6:]
        if str(item or "").strip()
    ]
    card: dict[str, Any] = {
        "schema_version": 1,
        "challenge_id": _scrub(challenge_id, 120),
        "source_run_id": _scrub(source_run_id, 80),
        "attempt_number": int(attempt_number),
        "wave": int(wave),
        "stop_reason": _scrub(stop_reason, 120),
        "official_progress": {
            "correct": int(official_correct),
            "total": int(official_total),
        },
        "rom_assets": {
            "entry_endpoint": rom_assets.get("entry_endpoint"),
            "touched_targets": list(rom_assets.get("touched_targets") or [])[:12],
            "untested_targets": list(rom_assets.get("untested_targets") or [])[:12],
            "discovered_private_hosts": list(
                rom_assets.get("discovered_private_hosts") or []
            )[:12],
        },
        "workspace_files": [
            _scrub(str(f.get("path")), 120)
            for f in (workspace_files or [])[:15]
            if f.get("path")
        ],
        "unproven_attempts": unproven_clean,
        "notes_excerpt": notes_clean,
        "recent_findings": fallback_ctx,
        "recent_actions": [_scrub(d, 140) for d in (recent_digests or [])[-10:]],
        "prior_advisor_notes": [
            _scrub(n, 350) for n in (prior_advisor_notes or [])[-2:]
        ],
    }
    if _utf8_len(card) > _MAX_HANDOFF_BYTES:
        card["notes_excerpt"] = _scrub(notes_text, 500)
        card["recent_findings"] = _scrub(recent_context, 450) if not notes_clean else ""
        card["recent_actions"] = [_scrub(d, 100) for d in (recent_digests or [])[-5:]]
        card["unproven_attempts"] = [_scrub(x, 140) for x in unproven_clean[-4:]]
        card["prior_advisor_notes"] = [
            _scrub(n, 200) for n in (prior_advisor_notes or [])[-1:]
        ]
    if _utf8_len(card) > _MAX_HANDOFF_BYTES:
        card["notes_excerpt"] = _scrub(notes_text, 240)
        card["recent_findings"] = _scrub(recent_context, 240) if not notes_clean else ""
        card["recent_actions"] = [_scrub(d, 80) for d in (recent_digests or [])[-3:]]
        card["unproven_attempts"] = [_scrub(x, 100) for x in unproven_clean[-3:]]
        card["workspace_files"] = card["workspace_files"][:8]
        card["prior_advisor_notes"] = []
    # Hard UTF-8 byte ceiling guarantee even under long CJK paths / extreme metadata
    while _utf8_len(card) > _MAX_HANDOFF_BYTES:
        if card["recent_actions"]:
            card["recent_actions"].pop(0)
        elif card["notes_excerpt"]:
            card["notes_excerpt"] = card["notes_excerpt"][: max(0, len(card["notes_excerpt"]) // 2 - 16)]
        elif card["recent_findings"]:
            card["recent_findings"] = card["recent_findings"][: max(0, len(card["recent_findings"]) // 2 - 16)]
        elif card["unproven_attempts"]:
            card["unproven_attempts"].pop(0)
        elif card["workspace_files"]:
            card["workspace_files"].pop()
        elif card["rom_assets"].get("touched_targets"):
            card["rom_assets"]["touched_targets"].pop()
        elif card["rom_assets"].get("untested_targets"):
            card["rom_assets"]["untested_targets"].pop()
        elif card["rom_assets"].get("discovered_private_hosts"):
            card["rom_assets"]["discovered_private_hosts"].pop()
        else:
            break
    return card


def render_handoff_prompt(
    handoff: dict[str, Any] | None,
    *,
    objective_only: bool = False,
) -> str:
    """Render a prior-attempt handoff card as an advisory-only initial prompt block."""
    if not handoff:
        return ""
    unproven = list(
        handoff.get("unproven_attempts")
        or handoff.get("rejected_hypotheses")
        or []
    )
    if objective_only:
        projected: dict[str, Any] = {
            "challenge_id": handoff.get("challenge_id"),
            "prior_wave": handoff.get("wave"),
            "prior_stop_reason": handoff.get("stop_reason"),
            "official_progress": handoff.get("official_progress"),
            "rom_assets": handoff.get("rom_assets"),
            "workspace_files": handoff.get("workspace_files") or [],
            "prior_unproven_attempts_advisory": unproven,
        }
        body = json.dumps(projected, ensure_ascii=False, indent=2)
        return (
            "== 同题前序轮次客观事实与未突破记录（advisory_only，已剥离前序主观猜测）==\n"
            "注意：新轮次容器可能已重启，目标 IP/端口/Cookie 以本轮 `target` 为准；"
            "`prior_unproven_attempts_advisory` 仅代表前序换路前未拿到进展（可能是姿势、参数或环境问题，**不代表漏洞不存在**），"
            "请优先探索其他全新切入点或未测资产，若发现新证据可重新验证：\n"
            f"{body}"
        )
    body = json.dumps(handoff, ensure_ascii=False, indent=2)
    return (
        "== 同题前序轮次结构化交接卡（advisory_only，代码确定性生成）==\n"
        "注意：新轮次容器实例可能已重启，目标 IP/端口/Cookie/动态状态均以本轮 `target` 为准；"
        "`unproven_attempts` 仅记录前序未拿到结果的尝试（不代表漏洞绝对不存在），请勿盲从前序主观假设，优先探索全新突破方向：\n"
        f"{body}"
    )
