"""Root Orchestrator for V4 Graph-Centric Specialist Architecture.

Runs 3-6 high-level strategic orchestration waves over an authoritative
wire-level AttackGraph, dispatching autonomous short-horizon Specialist Workers
(including 2-3 orthogonal parallel workers sharing a single target instance
slot) without context rot or mid-stream reasoning-chain breaks.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ...contracts import (
    RunStatus,
    TaskDecision,
)
from ...errors import ModelDeadlineExhausted, ModelError, ModelIncompatible, PlatformError
from ...graph import AttackGraph, render_orchestrator_view
from ...ids import new_id
from ...skills import SkillRegistry, list_kb_names
from ..handoff import build_challenge_handoff, render_handoff_prompt
from ..playbooks import record_solved_playbook, render_playbook_index
from ..slim_runner import RunOutcome, _detect_workbench_capabilities
from .contracts import (
    MissionBrief,
    OrchestratorPlan,
    VALID_WORKER_ROLES,
    V4Deps,
    WorkerReport,
)
from .tool_bridge import V4ToolBridge
from .worker import SpecialistWorker

logger = logging.getLogger(__name__)

_MIN_MODEL_SECONDS = 3.0
_JSON_OBJ_RE = re.compile(r"\{.*\}", re.S)

ORCHESTRATOR_SYSTEM_PROMPT = """你是 V4 授权靶场解题系统的顶层战略编排器（Root Orchestrator）。
你从不直接执行工具、不读原始 HTML/大日志；你只看宿主机从真实流量自动构建的 AttackGraph 投影与历史专职 Worker 的结构化战报。

你的职责是每波做出高信息密度的战略派发决策：
1. 分析 AttackGraph 中的主机/端口、端点与参数、认证边界（Cookie/JWT）、技术栈、异常（5xx/错误栈/长度跳变/状态翻转）、未覆盖缺口、已验证据点（VERIFIED_FOOTHOLDS）与未验证候选线索（UNVERIFIED_CANDIDATE_LEADS）。
2. 每次派发 1–3 个**严格正交互斥**的专职 Worker（共享同一个靶机实例槽位并行推进，避免重复工作）：
   - 合法 role：`recon_web`、`recon_whitebox`、`recon_offline`、`exploit_web`、`exploit_verify`、`exploit_binary`、`chain_pivot`、`synthesis_deep`
   - **最高优先级闭环**：只要图中已有确定性 `ANOMALIES`（含 `artifact=...`）或未验证 `UNVERIFIED_CANDIDATE_LEADS`，优先派发 `exploit_verify`（`model_tier="deep"`），在 `artifact_focus` 中给出对应 `artifact_id`，专注“复现 → 最小 PoC → 拿旗”，不要反复派浅侦察！
   - 若已有部分官方 Flag 或实证据点且还有剩余 Flag：优先派发 `chain_pivot` 深入内网/下一跳。
   - 若剩余有效时间紧张（≤7 分钟）或进入最后波次：收敛为 **1 个集中深挖 Worker**（`exploit_verify` 或 `synthesis_deep`，`model_tier="deep"`），不要把时间切碎给多个浅 Worker。
   - 若所有主要攻击面已系统覆盖且无新线索，可选择 `action="stop"` 提前释放比赛槽位。
3. 为每个 Worker 精准指定 1–2 个最匹配的 `skill_names`（仅从提供的可用技能名中选择）以及可选 1–2 张 `kb_hints`（从可用 KB 速查卡名中选择，供 Worker 按需用 `knowledge` 工具加载）。
4. 只输出一个合法 JSON 对象，禁止 Markdown 代码围栏与多余解释：
{
  "action": "dispatch",
  "rationale": "一句战略判断",
  "missions": [
    {
      "role": "exploit_verify",
      "category": "anomaly_poc",
      "objective": "清晰、可证伪的单一使命与复现/PoC 验证步骤",
      "target_focus": ["/api/orders", "POST /api/export"],
      "artifact_focus": ["art_xxx"],
      "skill_names": ["web-authz"],
      "kb_hints": ["business-logic-state-machine"],
      "max_steps": 24,
      "model_tier": "deep"
    }
  ]
}
若决定提前止损，输出：{"action": "stop", "rationale": "...", "stop_reason": "v4_orchestrator_exhausted", "missions": []}
"""


def _extract_json_obj(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    m = _JSON_OBJ_RE.search(raw)
    if m:
        try:
            obj = json.loads(m.group(0))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


class V4Orchestrator:
    """Drop-in V4 execution engine implementing `.run() -> RunOutcome`."""

    def __init__(self, deps: V4Deps, run_id: str) -> None:
        self.deps = deps
        self.board = deps.blackboard
        self.run_id = run_id
        self._run = self.board.get_run(run_id)
        self._skills = SkillRegistry()
        self._solved_event = threading.Event()
        self._task = self._ensure_session_task()

        run_meta = self._run.metadata if isinstance(self._run.metadata, dict) else {}
        self._challenge_mode = str(
            run_meta.get("challenge_mode")
            or ("offline_handout" if not self._run.target else "online_blackbox")
        )
        self._handout_has_attachments = bool(run_meta.get("handout_has_attachments"))
        self._handout_sample_flags = list(run_meta.get("handout_sample_flags") or [])
        self._campaign_id = str(
            run_meta.get("campaign_id") or run_meta.get("competition_id") or ""
        ).strip()
        self._handoff_scope_key = str(
            run_meta.get("competition_id") or self._campaign_id or "default"
        )
        self._attempt_wave = int(run_meta.get("wave") or 1)
        self._is_endgame_fresh = bool(run_meta.get("endgame_fresh_start")) or self._attempt_wave >= 3

        # Load same-campaign sanitized playbooks (advisory-only directory + artifact whitelist)
        self._campaign_playbooks: list[dict[str, Any]] = (
            self.board.list_campaign_playbooks(
                self._campaign_id, exclude_challenge_id=self._run.challenge_id
            )
            if self._campaign_id
            else []
        )
        self._campaign_playbook_ids: set[str] = {
            str(item.get("artifact_id") or "").strip()
            for item in self._campaign_playbooks
            if item.get("artifact_id")
        }
        self._playbook_index = render_playbook_index(self._campaign_playbooks)

        # Load cross-wave handoff (objective-only on Wave 2; omitted on Wave 3+ Fresh Start)
        self._handoff_block = ""
        if not self._is_endgame_fresh:
            loaded_handoff = self.board.get_challenge_handoff(
                self._handoff_scope_key, self._run.challenge_id
            )
            if loaded_handoff and loaded_handoff.get("source_run_id") != self.run_id:
                self._handoff_block = render_handoff_prompt(
                    loaded_handoff,
                    objective_only=bool(getattr(deps.config, "slim_handoff_objective_only", True)),
                )

        # Determine initial challenge profile & seed prior AttackGraph across retries
        profile = self._infer_profile(run_meta)
        self._graph = AttackGraph(profile=profile, phase="recon")
        self._prior_graph_seeded: dict[str, int] = {
            "hosts": 0,
            "services": 0,
            "endpoints": 0,
            "anomalies": 0,
            "footholds": 0,
        }
        self._prior_graph_source_run_id: str | None = None
        if not self._is_endgame_fresh:
            prior_pair = self.board.get_latest_challenge_attack_graph(
                self._run.challenge_id,
                competition_id=self._handoff_scope_key if self._handoff_scope_key != "default" else None,
                exclude_run_id=self.run_id,
            )
            if prior_pair is not None:
                self._prior_graph_source_run_id, prior_graph_dict = prior_pair
                self._prior_graph_seeded = self._graph.seed_from_prior(
                    prior_graph_dict, current_target=self._run.target
                )
        self._graph.set_flag_progress(
            self._run.official_correct_flag_count,
            self._run.official_flag_count,
        )
        if self._run.target:
            from urllib.parse import urlsplit

            sp = urlsplit(self._run.target)
            if sp.hostname:
                self._graph.observe_host(
                    sp.hostname,
                    sp.port or (443 if sp.scheme == "https" else 80),
                    source="target_spec",
                )

        self._bridge = V4ToolBridge(
            board=self.board,
            run=self._run,
            task=self._task,
            catalog=self.deps.catalog,
            scope_checker=self.deps.scope_checker,
            extractor=self.deps.extractor,
            submitter=self.deps.submitter,
            config=self.deps.config,
            graph=self._graph,
            solved_event=self._solved_event,
            skills=self._skills,
            extra_carryover_refs=self._campaign_playbook_ids,
        )
        self._verified_anomaly_targets: set[str] = set()

        # Roles (explicit, audited via ModelRouter; never silent fallback to weak undeclared models)
        roles_cfg = getattr(getattr(self.deps.models, "config", None), "roles", None) or {}
        self._fast_role = deps.initial_role if deps.initial_role in roles_cfg else "executor"
        if deps.thinking_role and deps.thinking_role in roles_cfg:
            self._deep_role = deps.thinking_role
        elif "thinking_executor" in roles_cfg:
            self._deep_role = "thinking_executor"
        else:
            self._deep_role = self._fast_role

        if deps.orchestrator_role and deps.orchestrator_role in roles_cfg:
            self._orch_role = deps.orchestrator_role
        elif getattr(deps.config, "v4_orchestrator_role", None) in roles_cfg:
            self._orch_role = str(getattr(deps.config, "v4_orchestrator_role"))
        else:
            self._orch_role = self._deep_role

        self._parallel_workers = max(1, min(4, int(getattr(deps.config, "v4_parallel_workers", 2) or 2)))
        self._max_waves = max(1, int(getattr(deps.config, "v4_max_waves", 4) or 4))
        self._recon_steps = max(4, int(getattr(deps.config, "v4_recon_max_steps", 14) or 14))
        self._worker_steps = max(6, int(getattr(deps.config, "v4_worker_max_steps", 18) or 18))

        caps = _detect_workbench_capabilities()
        cap_parts = [f"{k}=[{','.join(v[:8])}]" for k, v in caps.items() if v]
        self._capabilities_line = "; ".join(cap_parts)[:400]
        self._handout_brief = self._format_handout_brief(run_meta)
        self._worker_seq = 0
        self._hyp_seq = 0

    def _ensure_session_task(self):
        decision = TaskDecision(
            kind="act",
            direction="other",
            hypothesis="v4 orchestrated session",
            objective=self._run.goal or f"Solve {self._run.challenge_id}",
            expected_observation="official platform flag verification",
            allowed_capabilities=["workbench.run", "http.request", "workspace.inspect", "artifact.read"],
            target_scope_ref=self._run.scope.scope_id,
            max_tool_calls=max(1, int(self._run.budget.max_tool_calls)),
            max_seconds=max(
                60,
                int(
                    self._run.budget.max_wall_seconds
                    or self._run.budget.flag_idle_seconds
                    or 1800
                ),
            ),
        )
        return self.board.create_task(self._run, decision, new_id("v4"))

    def _infer_profile(self, meta: dict[str, Any]) -> str:
        goal_low = str(self._run.goal or "").lower()
        mode = self._challenge_mode
        if mode == "offline_handout" and not self._run.target:
            if any(k in goal_low for k in ("apk", "android", "dex")):
                return "android/offline"
            if any(k in goal_low for k in ("rsa", "aes", "cipher", "crypto", "ecc")):
                return "crypto/offline"
            if any(k in goal_low for k in ("elf", "pwn", "rop", "heap", "binary")):
                return "pwn/offline"
            return "rev/offline"
        if self._handout_has_attachments:
            return "web/whitebox"
        if any(k in goal_low for k in ("pwn", "nc ", "netcat", "buffer overflow")):
            return "pwn/online"
        return "web/blackbox"

    def _format_handout_brief(self, meta: dict[str, Any]) -> str:
        hmap = meta.get("handout_map")
        if not isinstance(hmap, dict) or not hmap:
            return ""
        raw = json.dumps(hmap, ensure_ascii=False)
        return "== 附件目录画像（handout/，优先用 workspace.inspect 阅读）==\n" + raw[:2400]

    def _sync_initial_progress(self) -> None:
        if self.deps.platform is None:
            return
        try:
            prog = self.deps.platform.get_progress(self._run.challenge_id)
            if prog is not None:
                self.board.update_official_progress(
                    self.run_id,
                    official_flag_count=int(getattr(prog, "flag_count", self._run.official_flag_count) or 0),
                    official_correct_flag_count=int(getattr(prog, "correct_flag_count", 0) or 0),
                    official_is_completed=bool(getattr(prog, "is_completed", False)),
                )
                self._run = self.board.get_run(self.run_id)
                self._graph.set_flag_progress(
                    self._run.official_correct_flag_count,
                    self._run.official_flag_count,
                )
                if self._run.official_is_completed:
                    self._solved_event.set()
        except Exception:
            pass

    def _next_worker_id(self, role: str) -> str:
        self._worker_seq += 1
        return f"w{self._worker_seq}-{role}"

    def _next_hyp_id(self) -> str:
        self._hyp_seq += 1
        return f"H{self._hyp_seq}"

    def _effective_remaining_seconds(self, budget: Any) -> float:
        """Return the tightest active remaining-time bound (wall / flag_idle / competition)."""
        bounds = [float(getattr(budget, "wall_seconds_remaining", 0.0) or 0.0)]
        for attr in ("flag_idle_seconds_remaining", "competition_seconds_remaining"):
            val = getattr(budget, attr, None)
            if val is not None:
                bounds.append(float(val))
        return max(0.0, min(bounds))

    def _suggest_kb_hints(self, query_text: str, *, limit: int = 2) -> list[str]:
        """Select up to `limit` relevant generic KB card names from current signals."""
        parts = [str(query_text or "").strip()]
        if self._graph.technologies:
            parts.append(" ".join(self._graph.technologies.keys()))
        if self._graph.profile and self._graph.profile != "unknown":
            parts.append(self._graph.profile.replace("/", " "))
        q = " ".join(p for p in parts if p).strip()
        if not q:
            return []
        hits = self._skills.search(q, limit=max(6, limit * 3))
        out: list[str] = []
        for item in hits:
            if item.get("kind") == "kb" and item.get("name"):
                name = str(item["name"])
                if name not in out:
                    out.append(name)
                if len(out) >= limit:
                    break
        return out

    def _build_recon_mission(self) -> MissionBrief:
        seeded_rich = (
            self._prior_graph_seeded.get("hosts", 0) >= 2
            or self._prior_graph_seeded.get("endpoints", 0) >= 3
            or self._prior_graph_seeded.get("anomalies", 0) >= 1
        )
        recon_steps = max(6, self._recon_steps // 2) if seeded_rich else self._recon_steps
        techs = list(self._graph.technologies.keys())
        fps = list(self._graph.technologies.values())
        if self._challenge_mode == "offline_handout" and not self._run.target:
            role = "recon_offline"
            skills = [
                s.name
                for s in self._skills.select(
                    profile=self._graph.profile,
                    technologies=techs,
                    fingerprints=fps,
                    goal=self._run.goal,
                    stage="recon",
                    role=role,
                    limit=2,
                )
            ]
            obj = "全面分析离线附件结构、文件类型与核心逻辑，定位突破口并写出初步验证脚本。"
        elif self._handout_has_attachments:
            role = "recon_whitebox"
            selected = [
                s.name
                for s in self._skills.select(
                    profile=self._graph.profile,
                    technologies=techs,
                    fingerprints=fps,
                    goal=self._run.goal,
                    stage="recon",
                    role=role,
                    limit=2,
                )
            ]
            skills = selected or ["source-audit", "web-surface"]
            obj = (
                "已继承前序拓扑/线索：快速核对当前实例可达性并聚焦 handout/ 未审计的关键路由、鉴权与危险 Sink。"
                if seeded_rich
                else "通读 handout/ 源码定位入口路由、鉴权逻辑、危险 Sink 与配置，并核对在线目标基础指纹。"
            )
        else:
            role = "recon_web"
            selected = [
                s.name
                for s in self._skills.select(
                    profile=self._graph.profile,
                    technologies=techs,
                    fingerprints=fps,
                    goal=self._run.goal,
                    stage="recon",
                    role=role,
                    limit=2,
                )
            ]
            skills = selected or ["web-surface", "web-spa-dom-graphql"]
            obj = (
                "已继承前序拓扑/端点：快速确认当前新实例存活、核心端口/端点映射及认证基线，尽快把时间留给异常验证与利用。"
                if seeded_rich
                else "全面测绘目标应用：抓取首页/JS/表单/API 路由、识别技术栈与认证边界、发现隐藏接口与次要端口。"
            )
        kb_hints = self._suggest_kb_hints(f"{self._run.goal} {' '.join(skills)}", limit=2)
        return MissionBrief(
            worker_id=self._next_worker_id(role),
            role=role,
            category="recon",
            objective=obj,
            skill_names=skills,
            kb_hints=kb_hints,
            max_steps=recon_steps,
            model_tier="fast",
            wave=0,
        )

    def _build_anomaly_verify_mission(
        self, wave: int, *, max_steps: int
    ) -> MissionBrief | None:
        """Build a focused `exploit_verify` mission for the highest-value unverified anomaly or lead."""
        anomalies = self._graph.actionable_anomalies(limit=6)
        target_an = None
        for an in anomalies:
            sig = f"{an.get('kind')}|{an.get('endpoint')}"
            if sig not in self._verified_anomaly_targets:
                target_an = an
                self._verified_anomaly_targets.add(sig)
                break
        if target_an is not None:
            ep = str(target_an.get("endpoint") or self._run.target or "target")
            kind = str(target_an.get("kind") or "anomaly")
            detail = str(target_an.get("detail") or "")[:140]
            art_id = str(target_an.get("artifact_id") or "").strip()
            query_text = f"{kind} {ep} {detail} {self._run.goal}"
            skills = [
                s.name
                for s in self._skills.select(
                    profile=self._graph.profile,
                    technologies=self._graph.technologies.keys(),
                    fingerprints=list(self._graph.technologies.values()),
                    goal=query_text,
                    stage="exploit",
                    role="exploit_verify",
                    limit=2,
                )
            ]
            kb_hints = self._suggest_kb_hints(query_text, limit=2)
            hid = self._next_hyp_id()
            wid = self._next_worker_id("exploit_verify")
            obj = (
                f"复现并打穿异常 `{kind}` @ `{ep}`（{detail}）：先用 artifact.read 查看原始响应并复查工作区脚本，"
                "构造最小复现请求与独立 PoC 脚本验证真实利用效果，持续迭代直到触发官方验旗或彻底证伪。"
            )
            self._graph.add_hypothesis(
                hypothesis_id=hid,
                category="anomaly_verify",
                target=ep[:120],
                statement=obj[:200],
                worker_id=wid,
                status="running",
                call=self._bridge.tool_calls_count,
            )
            return MissionBrief(
                worker_id=wid,
                role="exploit_verify",
                category="anomaly_verify",
                objective=obj,
                hypothesis_id=hid,
                target_focus=[ep],
                artifact_focus=[art_id] if art_id else [],
                skill_names=skills,
                kb_hints=kb_hints,
                max_steps=max_steps,
                model_tier="deep",
                wave=wave,
            )

        # Otherwise check unverified candidate footholds
        for fh in reversed(self._graph.footholds):
            if fh.verified:
                continue
            sig = f"lead|{fh.kind}|{fh.target}"
            if sig in self._verified_anomaly_targets:
                continue
            self._verified_anomaly_targets.add(sig)
            query_text = f"{fh.kind} {fh.target} {fh.summary} {self._run.goal}"
            skills = [
                s.name
                for s in self._skills.select(
                    profile=self._graph.profile,
                    technologies=self._graph.technologies.keys(),
                    fingerprints=list(self._graph.technologies.values()),
                    goal=query_text,
                    stage="exploit",
                    role="exploit_verify",
                    limit=2,
                )
            ]
            kb_hints = self._suggest_kb_hints(query_text, limit=2)
            hid = self._next_hyp_id()
            wid = self._next_worker_id("exploit_verify")
            obj = (
                f"复核并深化候选据点 `{fh.kind}` @ `{fh.target}`（{fh.summary[:120]}）："
                "先写出并运行最小可复现 PoC 脚本证明真实可控性，再沿该突破口提取 Flag 或明确证伪。"
            )
            self._graph.add_hypothesis(
                hypothesis_id=hid,
                category="lead_verify",
                target=fh.target[:120] or (self._run.target or "target"),
                statement=obj[:200],
                worker_id=wid,
                status="running",
                call=self._bridge.tool_calls_count,
            )
            return MissionBrief(
                worker_id=wid,
                role="exploit_verify",
                category="lead_verify",
                objective=obj,
                hypothesis_id=hid,
                target_focus=[fh.target] if fh.target else [],
                artifact_focus=[fh.artifact_id] if fh.artifact_id else [],
                skill_names=skills,
                kb_hints=kb_hints,
                max_steps=max_steps,
                model_tier="deep",
                wave=wave,
            )
        return None

    def _wave_budget_policy(self, wave: int, budget: Any) -> tuple[int, int, float, bool]:
        """Adapt worker concurrency and step cap to the tightest remaining-time bound."""
        eff_rem = self._effective_remaining_seconds(budget)
        configured_bounds = [float(self._run.budget.max_wall_seconds or 1800)]
        if self._run.budget.flag_idle_seconds:
            configured_bounds.append(float(self._run.budget.flag_idle_seconds))
        total_window = max(60.0, min(configured_bounds))
        tight_threshold = min(420.0, total_window * 0.35)
        tight_time = eff_rem <= tight_threshold or wave >= self._max_waves
        effective_parallel = 1 if tight_time else self._parallel_workers
        if tight_time:
            step_cap = max(8, min(32, max(self._worker_steps, int(eff_rem // 25))))
        elif effective_parallel == 1:
            step_cap = min(36, max(self._worker_steps, 28))
        else:
            step_cap = max(8, min(28, self._worker_steps))
        return effective_parallel, step_cap, eff_rem, tight_time

    def _fallback_plan(self, wave: int) -> OrchestratorPlan:
        """Deterministic orthogonal mission generator if Orchestrator model output fails."""
        self._run = self.board.get_run(self.run_id)
        budget = self.board.budget_state(self.run_id)
        effective_parallel, step_cap, _eff_rem, tight_time = self._wave_budget_policy(wave, budget)
        if self._run.official_correct_flag_count > 0 and self._run.official_flag_count > self._run.official_correct_flag_count:
            return OrchestratorPlan(
                action="dispatch",
                rationale="fallback_chain_pivot_after_partial_flag",
                missions=[
                    MissionBrief(
                        worker_id=self._next_worker_id("chain_pivot"),
                        role="chain_pivot",
                        category="chain_pivot",
                        objective="基于已获得的 Flag 与据点继续向内网/提权面深入推进剩余官方 Flag。",
                        skill_names=["chain-lateral-pivot", "chain-privesc"],
                        kb_hints=self._suggest_kb_hints("lateral pivot privilege host container", limit=2),
                        max_steps=step_cap,
                        model_tier="deep" if (wave >= 2 or tight_time) else "fast",
                        wave=wave,
                    )
                ],
            )

        # Priority closed loop: convert actionable anomalies / candidate leads into PoC via exploit_verify
        verify_mission = self._build_anomaly_verify_mission(wave, max_steps=step_cap)
        if verify_mission is not None and (effective_parallel == 1 or wave >= 2):
            return OrchestratorPlan(
                action="dispatch",
                rationale="deterministic_anomaly_verify_closed_loop",
                missions=[verify_mission],
            )

        gaps = self._graph.untested_surfaces(limit=6)
        missions: list[MissionBrief] = []
        if verify_mission is not None:
            missions.append(verify_mission)
        if self._challenge_mode == "offline_handout" and not self._run.target:
            skills = [s.name for s in self._skills.select(profile=self._graph.profile, goal=self._run.goal, stage="exploit", role="exploit_binary", limit=2)]
            missions.append(
                MissionBrief(
                    worker_id=self._next_worker_id("exploit_binary"),
                    role="exploit_binary",
                    category="offline_solve",
                    objective="围绕附件核心算法/保护机制做深度分析并运行确定性求解脚本。",
                    skill_names=skills,
                    kb_hints=self._suggest_kb_hints(f"{self._graph.profile} {self._run.goal}", limit=2),
                    max_steps=step_cap,
                    model_tier="deep",
                    wave=wave,
                )
            )
        else:
            # Build remaining orthogonal exploit missions up to effective_parallel
            templates = [
                ("authz_session", "exploit_web", ["web-authz", "web-jwt-oauth"], "系统验证认证边界、Cookie/JWT 签名与越权/IDOR/业务逻辑缺陷。"),
                ("injection_input", "exploit_web", ["web-sqli", "web-ssti"], "对带参数端点与表单系统验证注入/模板/路径/反序列化等输入处理缺陷。"),
                ("ssrf_proxy_upload", "exploit_web", ["web-ssrf", "web-lfi-upload"], "系统验证文件读写/上传解析链、反代路径归一化与 SSRF/内网服务探测。"),
            ]
            remaining_slots = max(0, effective_parallel - len(missions))
            for idx in range(min(remaining_slots, len(templates))):
                cat, role, sk, desc = templates[(idx + wave - 1) % len(templates)]
                focus = [g["endpoint"] for g in gaps[idx * 2 : (idx + 1) * 2]]
                hid = self._next_hyp_id()
                self._graph.add_hypothesis(
                    hypothesis_id=hid,
                    category=cat,
                    target=", ".join(focus[:2]) or (self._run.target or "target"),
                    statement=desc,
                    status="running",
                    call=self._bridge.tool_calls_count,
                )
                missions.append(
                    MissionBrief(
                        worker_id=self._next_worker_id(role),
                        role=role,
                        category=cat,
                        objective=desc,
                        hypothesis_id=hid,
                        target_focus=focus,
                        skill_names=sk,
                        kb_hints=self._suggest_kb_hints(f"{cat} {desc}", limit=2),
                        max_steps=step_cap,
                        model_tier="deep" if (wave >= self._max_waves or tight_time) else "fast",
                        wave=wave,
                    )
                )
        return OrchestratorPlan(action="dispatch", rationale="deterministic_fallback", missions=missions)

    def _plan_next_wave(self, wave: int) -> OrchestratorPlan:
        budget = self.board.budget_state(self.run_id)
        effective_parallel, step_cap, eff_rem, tight_time = self._wave_budget_policy(wave, budget)
        if budget.exhausted or eff_rem < _MIN_MODEL_SECONDS + 5.0:
            return OrchestratorPlan(action="stop", stop_reason=budget.exhausted_reason or "budget_exhausted")

        ws_scripts = self._bridge.list_workspace_scripts(limit=8)
        graph_view = render_orchestrator_view(
            self._graph, max_bytes=3000, workspace_scripts=ws_scripts
        )
        skill_names = ", ".join(self._skills.names())
        valid_kb_set = set(list_kb_names())
        kb_names = ", ".join(sorted(valid_kb_set)[:32])
        mode_note = (
            "（剩余有效时间紧张/收尾波次：请仅派发 1 个高专注 deep Worker 做复现与 PoC 闭环）"
            if tight_time
            else ""
        )
        user_prompt = (
            f"== 第 {wave}/{self._max_waves} 波战略派发{mode_note} ==\n"
            f"并发上限：最多 {effective_parallel} 个互斥专职 Worker（共享 1 个靶机实例槽位），单 Worker 步数上限 {step_cap}\n"
            f"剩余有效时间：{int(eff_rem)}s（墙钟 {int(budget.wall_seconds_remaining)}s） | 剩余工具调用：{budget.tool_calls_remaining}\n"
            f"题目目标：{self._run.goal}\n"
            f"可用技能名：{skill_names}\n"
            f"可用 KB 速查卡：{kb_names}\n\n"
            f"{graph_view}\n\n"
            "请输出严格 JSON 派发计划（或 stop）。"
        )
        try:
            resp = self.deps.models.complete(
                role=self._orch_role,
                messages=[
                    {"role": "system", "content": ORCHESTRATOR_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                purpose=f"v4_orchestrator_wave_{wave}",
                run_id=self.run_id,
                task_id=self._task.task_id,
                json_mode=False,
                cost_budget_active=budget.model_cost_budget_active,
                timeout_seconds=min(120.0, eff_rem),
                tools=None,
                tool_choice=None,
            )
        except (ModelDeadlineExhausted, ModelIncompatible, ModelError) as exc:
            self.board.append_event(
                self.run_id,
                "v4_orchestrator_plan_error",
                {"wave": wave, "error": getattr(exc, "code", None) or str(exc)[:120]},
            )
            return self._fallback_plan(wave)

        parsed = _extract_json_obj(resp.text or "")
        if not parsed:
            return self._fallback_plan(wave)

        action = str(parsed.get("action") or "dispatch").strip().lower()
        rationale = str(parsed.get("rationale") or "")[:240]
        if action == "stop":
            return OrchestratorPlan(
                action="stop",
                rationale=rationale,
                stop_reason=str(parsed.get("stop_reason") or "v4_orchestrator_stopped")[:80],
            )

        raw_missions = parsed.get("missions")
        if not isinstance(raw_missions, list) or not raw_missions:
            return self._fallback_plan(wave)

        missions: list[MissionBrief] = []
        seen_categories: set[str] = set()
        for item in raw_missions[:effective_parallel]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "exploit_web").strip()
            if role not in VALID_WORKER_ROLES:
                role = "exploit_web"
            cat = str(item.get("category") or role).strip()[:40]
            if cat in seen_categories and len(raw_missions) > 1:
                cat = f"{cat}_{len(missions) + 1}"
            seen_categories.add(cat)
            obj = str(item.get("objective") or "").strip()[:600]
            if not obj:
                continue
            focus = [str(x)[:160] for x in (item.get("target_focus") or [])][:6]
            art_focus = [str(x).strip()[:80] for x in (item.get("artifact_focus") or []) if str(x).strip()][:4]
            snames = [
                str(s).strip()
                for s in (item.get("skill_names") or [])
                if self._skills.get(str(s).strip()) is not None
            ][:2]
            if not snames:
                snames = [
                    s.name
                    for s in self._skills.select(
                        profile=self._graph.profile,
                        technologies=self._graph.technologies.keys(),
                        fingerprints=list(self._graph.technologies.values()),
                        goal=f"{cat} {obj}",
                        stage="exploit",
                        vuln_classes=[cat],
                        role=role,
                        limit=2,
                    )
                ]
            kb_hints = [
                str(k).strip()
                for k in (item.get("kb_hints") or [])
                if str(k).strip() in valid_kb_set
            ][:2]
            if not kb_hints:
                kb_hints = self._suggest_kb_hints(f"{cat} {obj} {' '.join(snames)}", limit=2)
            msteps = max(6, min(step_cap, int(item.get("max_steps") or step_cap)))
            tier = (
                "deep"
                if (
                    str(item.get("model_tier") or "").lower() == "deep"
                    or role in {"exploit_verify", "synthesis_deep"}
                    or tight_time
                )
                else "fast"
            )
            hid = self._next_hyp_id()
            wid = self._next_worker_id(role)
            self._graph.add_hypothesis(
                hypothesis_id=hid,
                category=cat,
                target=", ".join(focus[:2]) or (self._run.target or "target"),
                statement=obj[:200],
                worker_id=wid,
                status="running",
                call=self._bridge.tool_calls_count,
            )
            missions.append(
                MissionBrief(
                    worker_id=wid,
                    role=role,
                    category=cat,
                    objective=obj,
                    hypothesis_id=hid,
                    target_focus=focus,
                    skill_names=snames,
                    kb_hints=kb_hints,
                    artifact_focus=art_focus,
                    max_steps=msteps,
                    model_tier=tier,
                    wave=wave,
                )
            )
        if not missions:
            return self._fallback_plan(wave)
        return OrchestratorPlan(action="dispatch", rationale=rationale, missions=missions)

    def _run_missions(self, missions: list[MissionBrief]) -> list[WorkerReport]:
        def _exec_one(m: MissionBrief) -> WorkerReport:
            role_name = self._deep_role if m.model_tier == "deep" else self._fast_role
            include_handoff = m.wave <= 1 and bool(self._handoff_block)
            include_playbooks = m.wave <= 1 and bool(self._playbook_index)
            worker = SpecialistWorker(
                mission=m,
                bridge=self._bridge,
                models=self.deps.models,
                graph=self._graph,
                skills=self._skills,
                model_role=role_name,
                handout_brief=self._handout_brief,
                capabilities_line=self._capabilities_line,
                handoff_block=self._handoff_block if include_handoff else "",
                playbook_index=self._playbook_index if include_playbooks else "",
            )
            return worker.run()

        if len(missions) == 1:
            return [_exec_one(missions[0])]

        reports: list[WorkerReport] = []
        with ThreadPoolExecutor(max_workers=len(missions), thread_name_prefix="v4-worker") as pool:
            futs = [pool.submit(_exec_one, m) for m in missions]
            for fut in as_completed(futs):
                try:
                    reports.append(fut.result())
                except Exception as exc:
                    logger.exception("v4 parallel worker crashed")
                    reports.append(
                        WorkerReport(
                            worker_id="crashed",
                            role="unknown",
                            hypothesis_id="",
                            status="error",
                            steps=0,
                            tool_calls=0,
                            summary=f"worker exception: {exc}",
                            error_reason=type(exc).__name__,
                        )
                    )
        return reports

    def _persist_graph(self) -> None:
        try:
            self.board.save_attack_graph(self.run_id, self._graph.to_dict())
        except Exception:
            logger.exception("failed to persist attack graph for %s", self.run_id)

    def run(self) -> RunOutcome:
        if self._run.status == RunStatus.CREATED:
            self.board.transition(self.run_id, RunStatus.RUNNING, "v4_start")
        elif self._run.status == RunStatus.PAUSED:
            self.board.transition(self.run_id, RunStatus.RUNNING, "v4_resume")
        self._run = self.board.get_run(self.run_id)

        if self.deps.submitter is not None:
            self.deps.submitter.reconcile_pending(self._run)
            self._run = self.board.get_run(self.run_id)
        if not self.board.list_submissions(self.run_id):
            self._sync_initial_progress()
        if self._handout_sample_flags:
            self.board.add_tainted_values(self.run_id, self._handout_sample_flags)
        if self._prior_graph_source_run_id and any(self._prior_graph_seeded.values()):
            self.board.append_event(
                self.run_id,
                "v4_prior_graph_seeded",
                {
                    "source_run_id": self._prior_graph_source_run_id,
                    **self._prior_graph_seeded,
                },
            )

        final_status = RunStatus.STOPPED
        final_reason = "v4_completed_waves"

        try:
            if self._solved_event.is_set():
                final_status = RunStatus.COMPLETED
                final_reason = "official_completed"
            else:
                # Phase 1: Mandatory Recon Worker
                self._graph.set_phase("recon")
                recon_mission = self._build_recon_mission()
                recon_reports = self._run_missions([recon_mission])
                self._persist_graph()
                self.board.append_event(
                    self.run_id,
                    "v4_wave_completed",
                    {
                        "wave": 0,
                        "phase": "recon",
                        "workers": [r.to_dict() for r in recon_reports],
                        "progress": self._graph.progress_score(),
                    },
                )

                if self._solved_event.is_set():
                    final_status = RunStatus.COMPLETED
                    final_reason = "official_completed"
                else:
                    # Phase 2+: Strategic Orchestrator Waves (Parallel Orthogonal Exploit / Chain / Synthesis)
                    stagnant_waves = 0
                    for wave in range(1, self._max_waves + 1):
                        if self._solved_event.is_set():
                            final_status = RunStatus.COMPLETED
                            final_reason = "official_completed"
                            break
                        if self.board.stop_requested(self.run_id):
                            final_status = RunStatus.STOPPED
                            final_reason = "stop_requested"
                            break
                        budget = self.board.budget_state(self.run_id)
                        if budget.exhausted or budget.wall_seconds_remaining < _MIN_MODEL_SECONDS:
                            final_status = RunStatus.EXHAUSTED
                            final_reason = budget.exhausted_reason or "wall_clock"
                            break

                        self._run = self.board.get_run(self.run_id)
                        if (
                            self._run.official_correct_flag_count > 0
                            and self._run.official_flag_count > self._run.official_correct_flag_count
                        ):
                            self._graph.set_phase("chain_pivot")
                        elif wave >= self._max_waves:
                            self._graph.set_phase("synthesis")
                        else:
                            self._graph.set_phase("exploit")

                        before_prog = self._graph.progress_score()
                        plan = self._plan_next_wave(wave)
                        self.board.append_event(
                            self.run_id,
                            "v4_orchestrator_plan",
                            {
                                "wave": wave,
                                "phase": self._graph.phase,
                                "action": plan.action,
                                "rationale": plan.rationale,
                                "mission_count": len(plan.missions),
                                "roles": [m.role for m in plan.missions],
                            },
                        )
                        if plan.action == "stop" or not plan.missions:
                            final_status = RunStatus.STOPPED
                            final_reason = plan.stop_reason or "v4_orchestrator_stopped"
                            break

                        reports = self._run_missions(plan.missions)
                        self._persist_graph()
                        after_prog = self._graph.progress_score()
                        self.board.append_event(
                            self.run_id,
                            "v4_wave_completed",
                            {
                                "wave": wave,
                                "phase": self._graph.phase,
                                "workers": [r.to_dict() for r in reports],
                                "progress": after_prog,
                            },
                        )

                        if self._solved_event.is_set():
                            final_status = RunStatus.COMPLETED
                            final_reason = "official_completed"
                            break

                        # Objective progress check across wave (ignore unverified self-reported leads)
                        gained = (
                            after_prog["flags_accepted"] > before_prog["flags_accepted"]
                            or after_prog["verified_footholds"] > before_prog["verified_footholds"]
                            or after_prog["anomalies"] > before_prog["anomalies"]
                            or after_prog["coverage_cells"] >= before_prog["coverage_cells"] + 2
                            or after_prog["endpoints"] >= before_prog["endpoints"] + 2
                        )
                        if gained:
                            stagnant_waves = 0
                        else:
                            stagnant_waves += 1
                            if stagnant_waves >= 2 and wave >= 2:
                                final_status = RunStatus.EXHAUSTED
                                final_reason = "v4_no_objective_progress"
                                break
        finally:
            self._run = self.board.get_run(self.run_id)
            if self._run.status == RunStatus.RUNNING:
                self.board.transition(self.run_id, final_status, final_reason)
                self._run = self.board.get_run(self.run_id)
            self._persist_graph()

            if not self._run.official_is_completed:
                try:
                    run_meta = self._run.metadata or {}
                    snap = self._graph.to_dict()
                    card = build_challenge_handoff(
                        challenge_id=self._run.challenge_id,
                        source_run_id=self.run_id,
                        attempt_number=int(run_meta.get("attempt_number") or 1),
                        wave=int(run_meta.get("wave") or 1),
                        stop_reason=self._run.stop_reason or final_reason,
                        official_correct=self._run.official_correct_flag_count,
                        official_total=self._run.official_flag_count,
                        rom_assets={
                            "entry_endpoint": self._run.target,
                            "touched_targets": [s["key"] for s in snap.get("services") or []][:12],
                            "untested_targets": [],
                            "discovered_private_hosts": [h["host"] for h in snap.get("hosts") or []][:10],
                        },
                        workspace_files=[
                            {"path": p} for p in self._bridge.list_workspace_scripts(limit=15)
                        ],
                        notes_text="",
                        recent_digests=[w["summary"] for w in snap.get("worker_summaries") or []][-6:],
                        prior_advisor_notes=[],
                        rejected_hypotheses=[
                            f"{h['category']} @ {h['target']}"
                            for h in snap.get("hypotheses") or []
                            if h.get("status") == "exhausted"
                        ][-6:],
                    )
                    self.board.upsert_challenge_handoff(
                        self._handoff_scope_key,
                        self._run.challenge_id,
                        self.run_id,
                        card,
                    )
                except Exception:
                    logger.exception("failed to save v4 challenge handoff for %s", self.run_id)

            if self._campaign_id and (
                self._run.official_is_completed or self._bridge.accepted_new_flags > 0
            ):
                try:
                    snap = self._graph.to_dict()
                    record_solved_playbook(
                        self.board,
                        campaign_id=self._campaign_id,
                        run=self._run,
                        notes_text="\n".join(w["summary"] for w in snap.get("worker_summaries") or [] if w.get("summary")),
                        asset_summary={"services": [s["key"] for s in snap.get("services") or []][:10]},
                        action_digests=[w["summary"] for w in snap.get("worker_summaries") or []][-6:],
                    )
                except Exception:
                    logger.exception("failed to record v4 playbook for %s", self.run_id)

            for tool_id in ("browser.act", "session.pty", "oob.listen"):
                try:
                    plugin = self.deps.catalog.get(tool_id)
                    if plugin is not None and hasattr(plugin, "close_all"):
                        plugin.close_all(self.run_id)
                except Exception:
                    logger.exception("failed to clean up %s sessions for %s", tool_id, self.run_id)
            self.board.finish_task(
                self._task.task_id,
                summary=f"v4 session ended: {final_reason}",
                stop_reason=final_reason,
            )
            if self.deps.cleanup is not None:
                try:
                    self.deps.cleanup()
                except Exception:
                    pass

        self._run = self.board.get_run(self.run_id)
        return RunOutcome(
            run_id=self.run_id,
            status=self._run.status.value,
            reason=self._run.stop_reason or final_reason,
            accepted_new_flags=self._bridge.accepted_new_flags,
            tool_calls=self._bridge.tool_calls_count,
        )
