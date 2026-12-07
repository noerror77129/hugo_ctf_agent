"""Role-tailored, strict UTF-8 byte-bounded projections of AttackGraph."""
from __future__ import annotations

from typing import Iterable

from .model import AttackGraph


def _clip_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    clipped = raw[: max(0, max_bytes - 16)].decode("utf-8", errors="ignore")
    return clipped.rstrip() + "\n...[clipped]"


def _join_within_bytes(lines: list[str], max_bytes: int) -> str:
    kept: list[str] = []
    used = 0
    for line in lines:
        need = len((line + "\n").encode("utf-8"))
        if used + need > max_bytes:
            break
        kept.append(line)
        used += need
    if not kept:
        return _clip_utf8("\n".join(lines), max_bytes)
    return _clip_utf8("\n".join(kept), max_bytes)


def render_orchestrator_view(
    graph: AttackGraph,
    *,
    max_bytes: int = 3000,
    workspace_scripts: Iterable[str] = (),
) -> str:
    """Compact strategic graph projection for Root Orchestrator decisions."""
    snap = graph.to_dict()
    prog = graph.progress_score()
    lines: list[str] = [
        (
            f"[GRAPH v{snap['version']} phase={snap['phase']} profile={snap['profile']} "
            f"flags={snap['flags_accepted']}/{snap['flags_total']} score={prog['score']}]"
        ),
        (
            f"COUNTS hosts={prog['hosts']} endpoints={prog['endpoints']} "
            f"(visited={prog['visited_endpoints']}) principals={prog['principals']} "
            f"coverage={prog['coverage_cells']} anomalies={prog['anomalies']} "
            f"verified_footholds={prog['verified_footholds']} "
            f"unverified_leads={prog.get('unverified_footholds', 0)}"
        ),
    ]
    tech = snap.get("technologies") or {}
    if tech:
        tstr = ", ".join(f"{k}={v}" if v != k else k for k, v in list(tech.items())[:10])
        lines.append(f"TECH: {tstr[:220]}")

    hosts = snap.get("hosts") or []
    if hosts:
        hparts = [
            f"{h['host']}:{','.join(str(p) for p in h.get('ports') or [])}"
            if h.get("ports")
            else h["host"]
            for h in hosts[:10]
        ]
        lines.append("HOSTS: " + "; ".join(hparts)[:300])

    footholds = snap.get("footholds") or []
    verified_fhs = [fh for fh in footholds if fh.get("verified")]
    candidate_fhs = [fh for fh in footholds if not fh.get("verified")]
    if verified_fhs:
        lines.append("VERIFIED_FOOTHOLDS:")
        for fh in verified_fhs[-5:]:
            sc = f" script={fh['script_path']}" if fh.get("script_path") else ""
            lines.append(f"- [verified] {fh['kind']} @ {fh['target']}: {fh['summary'][:120]}{sc}")
    if candidate_fhs:
        lines.append("UNVERIFIED_CANDIDATE_LEADS (need exploit_verify reproduction):")
        for fh in candidate_fhs[-4:]:
            sc = f" script={fh['script_path']}" if fh.get("script_path") else ""
            lines.append(f"- [unverified] {fh['kind']} @ {fh['target']}: {fh['summary'][:110]}{sc}")

    anomalies = graph.actionable_anomalies(limit=8)
    if anomalies:
        lines.append("ANOMALIES:")
        for an in anomalies:
            art = f" artifact={an['artifact_id']}" if an.get("artifact_id") else ""
            lines.append(f"- {an['kind']} @ {an['endpoint']}: {an['detail'][:100]}{art}")

    scripts = [str(s).strip() for s in workspace_scripts if str(s).strip()][:8]
    if scripts:
        lines.append("WORKSPACE_SCRIPTS: " + ", ".join(scripts)[:260])

    principals = snap.get("principals") or []
    if principals:
        pparts = [
            f"{p['label']}({'verified' if p.get('verified') else 'seen'})"
            for p in principals[-8:]
        ]
        lines.append("PRINCIPALS: " + "; ".join(pparts)[:260])

    endpoints = snap.get("endpoints") or []
    if endpoints:
        lines.append("KEY_ENDPOINTS:")
        # Prioritize parameterized, auth-bounded, or visited endpoints
        ranked = sorted(
            endpoints,
            key=lambda e: (
                bool(e.get("query_params") or e.get("body_params")),
                bool(e.get("auth_boundary")),
                not bool(e.get("discovered_only")),
                int(e.get("last_seen_call") or 0),
            ),
            reverse=True,
        )[:12]
        for ep in ranked:
            params = list(ep.get("query_params") or []) + list(ep.get("body_params") or [])
            pstr = "{" + ",".join(params[:6]) + "}" if params else ""
            st = ",".join(str(s) for s in (ep.get("statuses") or [])[:4]) or ("unvisited" if ep.get("discovered_only") else "-")
            auth = "[auth]" if ep.get("auth_boundary") else ""
            lines.append(f"- {ep['key']}{pstr} -> {st}{auth}")

    untested = graph.untested_surfaces(limit=8)
    if untested:
        lines.append("UNTESTED_GAPS:")
        for gap in untested:
            lines.append(f"- {gap['endpoint']} :: {gap['category']} ({gap['reason']})")

    hyps = snap.get("hypotheses") or []
    if hyps:
        lines.append("HYPOTHESES:")
        for h in hyps[-8:]:
            lines.append(
                f"- {h['hypothesis_id']} [{h['status']}] {h['category']} @ {h['target']}: {h['statement'][:90]}"
            )

    workers = snap.get("worker_summaries") or []
    if workers:
        lines.append("PRIOR_WORKERS:")
        for w in workers[-5:]:
            lines.append(
                f"- {w['worker_id']} ({w['role']}, {w['status']}, {w['steps']} steps): {w['summary'][:120]}"
            )

    return _join_within_bytes(lines, max(512, int(max_bytes)))


def render_worker_brief(
    graph: AttackGraph,
    *,
    focus_targets: Iterable[str] = (),
    hypothesis: str = "",
    max_bytes: int = 2600,
    workspace_scripts: Iterable[str] = (),
    kb_hints: Iterable[str] = (),
    artifact_focus: Iterable[str] = (),
) -> str:
    """Focused, byte-bounded graph slice for a Specialist Worker's initial prompt."""
    snap = graph.to_dict()
    focus = [str(f).strip().lower() for f in focus_targets if str(f).strip()]
    lines: list[str] = [
        f"[WORKER_GRAPH_SLICE phase={snap['phase']} flags={snap['flags_accepted']}/{snap['flags_total']}]"
    ]
    if hypothesis:
        lines.append(f"ASSIGNED_HYPOTHESIS: {hypothesis[:240]}")

    tech = snap.get("technologies") or {}
    if tech:
        lines.append("TECH: " + ", ".join(list(tech.keys())[:10]))

    hosts = snap.get("hosts") or []
    if len(hosts) > 1:
        hparts = [
            f"{h['host']}:{','.join(str(p) for p in h.get('ports') or [])}"
            if h.get("ports")
            else h["host"]
            for h in hosts[:8]
        ]
        lines.append("KNOWN_HOSTS: " + "; ".join(hparts)[:260])

    footholds = snap.get("footholds") or []
    verified_fhs = [fh for fh in footholds if fh.get("verified")]
    candidate_fhs = [fh for fh in footholds if not fh.get("verified")]
    if verified_fhs:
        lines.append("VERIFIED_FOOTHOLDS:")
        for fh in verified_fhs[-4:]:
            sc = f" script={fh['script_path']}" if fh.get("script_path") else ""
            lines.append(f"- [verified] {fh['kind']} @ {fh['target']}: {fh['summary'][:110]}{sc}")
    if candidate_fhs:
        lines.append("CANDIDATE_LEADS (unverified — reproduce before trusting):")
        for fh in candidate_fhs[-3:]:
            sc = f" script={fh['script_path']}" if fh.get("script_path") else ""
            lines.append(f"- [unverified] {fh['kind']} @ {fh['target']}: {fh['summary'][:100]}{sc}")

    anomalies = graph.actionable_anomalies(limit=6)
    if anomalies:
        lines.append("ACTIONABLE_ANOMALIES (inspect raw evidence via artifact.read):")
        for an in anomalies:
            art = f" artifact_id={an['artifact_id']}" if an.get("artifact_id") else ""
            lines.append(f"- {an['kind']} @ {an['endpoint']}: {an['detail'][:95]}{art}")

    art_refs = [str(a).strip() for a in artifact_focus if str(a).strip()][:5]
    if art_refs:
        lines.append("PRIORITY_ARTIFACTS (read with artifact.read): " + ", ".join(art_refs))

    scripts = [str(s).strip() for s in workspace_scripts if str(s).strip()][:8]
    if scripts:
        lines.append("EXISTING_WORKSPACE_SCRIPTS (inspect/reuse via workspace.inspect or workbench.run): " + ", ".join(scripts)[:260])

    kb_list = [str(k).strip() for k in kb_hints if str(k).strip()][:3]
    if kb_list:
        lines.append("RELEVANT_KB_CARDS (load on demand via knowledge(action='kb', name=...)): " + ", ".join(kb_list))

    endpoints = snap.get("endpoints") or []
    if endpoints:
        def _ep_match(ep: dict) -> tuple[bool, bool, int]:
            key_low = str(ep.get("key") or "").lower()
            matched = any(tok in key_low for tok in focus) if focus else False
            has_p = bool(ep.get("query_params") or ep.get("body_params"))
            return (matched, has_p, int(ep.get("last_seen_call") or 0))

        chosen = sorted(endpoints, key=_ep_match, reverse=True)[:10]
        lines.append("RELEVANT_ENDPOINTS:")
        for ep in chosen:
            params = list(ep.get("query_params") or []) + list(ep.get("body_params") or [])
            pstr = "{" + ",".join(params[:6]) + "}" if params else ""
            st = ",".join(str(s) for s in (ep.get("statuses") or [])[:4]) or "unvisited"
            lines.append(f"- {ep['key']}{pstr} -> {st}")

    workers = snap.get("worker_summaries") or []
    if workers:
        lines.append("PRIOR_WORKERS:")
        for w in workers[-3:]:
            lines.append(f"- {w['worker_id']} ({w['role']}, {w['status']}): {w['summary'][:110]}")

    principals = snap.get("principals") or []
    if principals:
        lines.append(
            "PRINCIPALS: " + "; ".join(p["label"] for p in principals[-6:])[:200]
        )

    return _join_within_bytes(lines, max(400, int(max_bytes)))
