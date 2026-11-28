"""Prime-minister decision call, JSON parsing and one repair attempt."""
from __future__ import annotations

import ipaddress
import time
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from ..contracts import (
    BranchDirective,
    FactKind,
    RoundPlan,
    Run,
    Snapshot,
    TaskDecision,
)
from ..coverage import next_untouched_face
from ..errors import ModelFormatError
from ..jsonutil import parse_json_object
from ..redaction import redact_text, truncate_for_prompt
from ..prompts import (
    DECISION_CONTROL_SYSTEM,
    PM_BRANCH_SYSTEM,
    PM_SYSTEM,
    branch_plan_user_prompt,
    pm_user_prompt,
)


_FACE_CAPABILITIES: dict[str, list[str]] = {
    "input": ["http.request", "http.lfi_probe", "workbench.run", "artifact.read", "wordlist.read"],
    "service": [
        "net.discover", "tcp.port_scan", "tcp.exchange", "http.request",
        "artifact.read", "target.exec", "pivot.http", "pivot.forward",
        "target.file", "target.process", "ssh.exec", "credential.test",
    ],
    "files": ["http.lfi_probe", "http.request", "artifact.read", "workbench.run", "wordlist.read"],
    "auth": [
        "credential.candidates", "credential.test", "http.request",
        "artifact.read", "wordlist.read", "workbench.run", "ssh.exec",
        "ssh.session", "pivot.forward",
    ],
    "runtime": [
        "privesc.check", "target.session", "target.exec", "workbench.run",
        "http.request", "artifact.read",
    ],
    "echo": ["http.request", "workbench.run", "artifact.read", "target.exec", "pivot.http"],
}
_FACE_KIND: dict[str, FactKind] = {
    "input": FactKind.ENDPOINT,
    "service": FactKind.SERVICE,
    "files": FactKind.LOOT,
    "auth": FactKind.CREDENTIAL,
    "runtime": FactKind.PRIMITIVE,
    "echo": FactKind.LOOT,
}
_FACE_DIRECTION: dict[str, str] = {
    "input": "injection",
    "service": "recon",
    "files": "file-read",
    "auth": "auth",
    "runtime": "other",
    "echo": "file-read",
}


class PrimeMinister:
    def __init__(self, models: Any):
        self.models = models

    def decide(self, snapshot: Snapshot, run: Run,
               capabilities: list[dict[str, Any]]) -> TaskDecision:
        messages = [
            {"role": "system", "content": PM_SYSTEM + (
                DECISION_CONTROL_SYSTEM if "opportunities" in snapshot.working_state else ""
            )},
            {"role": "user", "content": pm_user_prompt(snapshot, run)},
        ]
        cost_budget_active = run.budget.max_model_cost is not None
        timeout_seconds = snapshot.budget.get("wall_seconds_remaining")
        deadline = (time.monotonic() + float(timeout_seconds)
                    if timeout_seconds is not None else None)
        response = self.models.complete(
            role="prime_minister",
            messages=messages,
            purpose="decision",
            run_id=run.run_id,
            json_mode=True,
            cost_budget_active=cost_budget_active,
            timeout_seconds=timeout_seconds,
        )
        try:
            return self._validate(response.text, run)
        except (ValueError, ValidationError) as first_error:
            repair_messages = messages + [
                {"role": "assistant", "content": response.text},
                {
                    "role": "user",
                    "content": (
                        "上一个输出不是合法的单一 JSON 决策，错误如下：\n"
                        f"{truncate_for_prompt(redact_text(str(first_error)), 2000)}\n"
                        "请只输出一个符合 schema 的 JSON 对象；不要 markdown 围栏，不要解释。"
                    ),
                },
            ]
            repaired = self.models.complete(
                role="prime_minister",
                messages=repair_messages,
                purpose="decision_repair",
                run_id=run.run_id,
                json_mode=True,
                cost_budget_active=cost_budget_active,
                timeout_seconds=(
                    max(0.0, deadline - time.monotonic()) if deadline is not None else None
                ),
            )
            try:
                return self._validate(repaired.text, run)
            except (ValueError, ValidationError) as second_error:
                raise ModelFormatError(
                    "prime minister output remained invalid after one repair",
                    details={
                        "error": truncate_for_prompt(redact_text(str(second_error)), 2000),
                        "raw": truncate_for_prompt(redact_text(repaired.text), 2000),
                    },
                ) from second_error

    def plan(self, snapshot: Snapshot, run: Run,
             capabilities: list[dict[str, Any]]) -> RoundPlan:
        """Emit a 1..3 branch round plan, with a deterministic coverage fallback.

        Branch mode is deliberately bounded: the planner still only proposes
        one falsifiable question per branch.  A malformed or empty planner
        response must not stop the run; the fallback dispatches the next
        untouched coverage face using generic tools from the current catalog.
        """
        messages = [
            {"role": "system", "content": PM_BRANCH_SYSTEM},
            {"role": "user", "content": branch_plan_user_prompt(snapshot, run)},
        ]
        cost_budget_active = run.budget.max_model_cost is not None
        timeout_seconds = snapshot.budget.get("wall_seconds_remaining")
        deadline = (time.monotonic() + float(timeout_seconds)
                    if timeout_seconds is not None else None)
        try:
            response = self.models.complete(
                role="prime_minister",
                messages=messages,
                purpose="round_plan",
                run_id=run.run_id,
                json_mode=True,
                cost_budget_active=cost_budget_active,
                timeout_seconds=timeout_seconds,
            )
        except Exception:
            return self._fallback_plan(snapshot, run, capabilities,
                                       reason="planner call failed")
        try:
            plan = self._validate_plan(response.text, capabilities)
            if plan.branches:
                plan = self._with_coverage(plan, snapshot, run, capabilities)
                plan = self._with_primitive(plan, snapshot, run, capabilities)
                plan = self._with_pivot(plan, snapshot, run, capabilities)
                plan = self._with_auth(plan, snapshot, run, capabilities)
                return self._with_privesc(plan, snapshot, run, capabilities)
            return self._fallback_plan(snapshot, run, capabilities,
                                       reason="planner returned an empty plan")
        except (ValueError, ValidationError) as first_error:
            repair_messages = messages + [
                {"role": "assistant", "content": response.text},
                {
                    "role": "user",
                    "content": (
                        "上一个输出不是合法的 RoundPlan JSON，错误如下：\n"
                        f"{truncate_for_prompt(redact_text(str(first_error)), 2000)}\n"
                        "请只输出一个符合 schema 的 kind=plan 对象；不要 markdown 围栏，"
                        "不要解释。branches 为 1–3 个独立分支。"
                    ),
                },
            ]
            try:
                repaired = self.models.complete(
                    role="prime_minister",
                    messages=repair_messages,
                    purpose="round_plan_repair",
                    run_id=run.run_id,
                    json_mode=True,
                    cost_budget_active=cost_budget_active,
                    timeout_seconds=(
                        max(0.0, deadline - time.monotonic())
                        if deadline is not None else None
                    ),
                )
                plan = self._validate_plan(repaired.text, capabilities)
                if plan.branches:
                    plan = self._with_coverage(plan, snapshot, run, capabilities)
                    plan = self._with_primitive(plan, snapshot, run, capabilities)
                    plan = self._with_pivot(plan, snapshot, run, capabilities)
                    return self._with_auth(plan, snapshot, run, capabilities)
                return self._fallback_plan(snapshot, run, capabilities,
                                           reason="planner repair returned an empty plan")
            except Exception:
                return self._fallback_plan(snapshot, run, capabilities,
                                           reason="planner repair failed")

    def _with_coverage(
        self,
        plan: RoundPlan,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> RoundPlan:
        """Mechanically ensure at least one untouched face is dispatched.

        The planner is asked to cover an untouched face, but a model can still
        return an all-exploit plan.  Coverage is a general methodology
        guarantee, so code injects a deterministic coverage branch when the
        plan omits it.  This is the same principle as the old project's
        exploration checklist: do not rely on the model's memory for "what has
        not been touched".
        """
        coverage = (snapshot.working_state or {}).get("coverage", {})
        untouched = list(coverage.get("untouched") or [])
        if not untouched:
            return plan
        if any(
            branch.coverage_face in untouched for branch in plan.branches
        ):
            return plan
        fallback = self._fallback_plan(
            snapshot, run, capabilities, reason="mechanical coverage injection"
        )
        if not fallback.branches:
            return plan
        branches = list(plan.branches)
        coverage_branch = fallback.branches[0]
        if len(branches) < 3:
            branches.append(coverage_branch)
        else:
            for index in range(len(branches) - 1, -1, -1):
                if not self._is_primitive_branch(branches[index]):
                    branches[index] = coverage_branch
                    break
            else:
                branches[-1] = coverage_branch
        notes = list(plan.notes) + [
            "injected deterministic coverage branch for untouched face "
            f"{coverage_branch.coverage_face}"
        ]
        return plan.model_copy(update={"branches": branches, "notes": notes})

    @staticmethod
    def _is_primitive_branch(branch: BranchDirective) -> bool:
        if "mechanical primitive" in (branch.doc or ""):
            return True
        return bool(
            set(branch.allowed_capabilities)
            & {"web.log_poison", "target.exec", "ssh.exec", "pivot.http"}
        )

    def _with_primitive(
        self,
        plan: RoundPlan,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> RoundPlan:
        """Mechanically keep a verified primitive on the table.

        A branch summary saying "the follow-up step failed" is not evidence
        that the exact primitive is dead.  When the planner ignores verified
        primitive facts, code injects a re-verify/use branch so a previous
        LFI/RCE foothold is not silently abandoned.
        """
        pivot = (snapshot.working_state or {}).get("pivot_capability") or {}
        primitive_count = int(
            pivot.get("verified_primitive_facts", 0) or 0
        )
        if primitive_count <= 0:
            return plan
        primitive_caps = {
            "http.lfi_probe", "web.log_poison", "target.exec", "ssh.exec",
            "pivot.http", "pivot.forward", "net.discover", "privesc.check",
            "target.session",
        }
        # A branch that merely has ssh.exec must not count as "using an LFI
        # primitive".  Match the required capability family to the verified
        # primitive type recorded in the fact graph.
        types = self._verified_primitive_types(snapshot)
        has_exec = (
            bool(types & {"rce", "ssh"})
            or int(pivot.get("execution_confirmed_actions") or 0) > 0
        )
        foothold = (snapshot.working_state or {}).get("foothold") or {}
        if has_exec and foothold.get("stage") in {
            "advance_internal_service", "escalate_or_pivot_next"
        }:
            # Do not re-inject entry-container discovery once internal
            # services are known; auth/privesc injection owns this stage.
            return plan
        # A verified LFI that has NOT yet been upgraded to RCE/SSH should not
        # be re-probed forever: force a log-poison upgrade branch.  Once RCE or
        # SSH execution is confirmed, never re-inject LFI→log-poison (doing so
        # loops forever and invalidates downstream pivot plans).
        if (
            "lfi" in types
            and not has_exec
            and not any(
                "web.log_poison" in branch.allowed_capabilities
                for branch in plan.branches
            )
        ):
            branch = self._primitive_branch(snapshot, run, capabilities)
            if branch is not None:
                # Put the upgrade first: sequential branch execution must not
                # let a broad coverage branch consume the round before it.
                branches = ([branch] + list(plan.branches))[:3]
                return plan.model_copy(update={
                    "branches": branches,
                    "notes": list(plan.notes) + [
                        "injected deterministic LFI→log-poison upgrade branch; "
                        "re-verification alone does not advance the exploit chain"
                    ],
                })
        required: set[str] = set()
        if has_exec:
            required.update({
                "target.exec", "ssh.exec", "pivot.http", "pivot.forward",
                "net.discover", "privesc.check", "target.session",
                "target.file", "target.process", "credential.test",
            })
        elif "lfi" in types:
            required.update({"http.lfi_probe", "web.log_poison"})
        required = required or primitive_caps
        if any(
            set(branch.allowed_capabilities) & required
            for branch in plan.branches
        ):
            return plan
        branch = (
            self._pivot_branch(snapshot, run, capabilities)
            if has_exec and pivot.get("authorized")
            else self._primitive_branch(snapshot, run, capabilities)
        )
        if branch is None:
            return plan
        # Primitive first for the same reason as the LFI upgrade branch.
        branches = ([branch] + list(plan.branches))[:3]
        notes = list(plan.notes) + [
            "injected deterministic primitive re-verify branch; "
            "a failed follow-up does not refute a verified primitive"
        ]
        return plan.model_copy(update={"branches": branches, "notes": notes})

    @staticmethod
    def _private_internal_services(
        snapshot: Snapshot, run: Run
    ) -> list[dict[str, Any]]:
        """Return non-entry private HTTP/SSH services from the asset ledger."""
        entry_host = str(
            urlsplit(str(getattr(run, "target", "") or "")).hostname or ""
        ).strip().lower()
        state = snapshot.working_state or {}
        assets = state.get("assets") or []
        services: list[dict[str, Any]] = []
        for item in assets:
            if not isinstance(item, dict) or item.get("kind") != "service":
                continue
            address = str(item.get("address") or "").strip().lower()
            port = int(item.get("port") or 0)
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not parsed.is_private or parsed.is_loopback:
                continue
            # Filter out network/broadcast endpoints (.0 / .255 on IPv4).
            if parsed.version == 4 and parsed.packed[-1] in {0, 255}:
                continue
            # Never treat the entry container's own HTTP surface as an
            # internal lateral-movement service.
            if entry_host and address == entry_host and port != 22:
                continue
            if port == 22 or port in {80, 443, 8080, 8000, 8443, 5000, 3000}:
                services.append(item)
        return services

    def _with_pivot(
        self,
        plan: RoundPlan,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> RoundPlan:
        """Force one internal-network branch after a confirmed execution primitive."""
        pivot = (snapshot.working_state or {}).get("pivot_capability") or {}
        if not isinstance(pivot, dict):
            return plan
        if not pivot.get("authorized") or not pivot.get("confirmed"):
            return plan
        foothold = (snapshot.working_state or {}).get("foothold") or {}
        if foothold.get("stage") in {
            "advance_internal_service", "escalate_or_pivot_next"
        }:
            # Discovery has already produced internal services.  Re-injecting
            # net.discover would starve the auth/relay/privesc branch.
            return plan
        types = self._verified_primitive_types(snapshot)
        if (
            not (types & {"rce", "ssh"})
            and int(pivot.get("execution_confirmed_actions") or 0) <= 0
        ):
            return plan
        # A broad "exploit" branch that happens to include pivot.http in its
        # capability list is not a pivot branch: without a dedicated objective
        # the executor keeps reading files on the entry container.  Require an
        # explicit pivot role/doc unless internal services have already been
        # discovered and the planner is already acting on them with lateral tools.
        internal_services = self._private_internal_services(snapshot, run)
        if any(
            branch.role == "pivot"
            or "internal-network/pivot" in (branch.doc or "")
            or (
                internal_services
                and branch.role in {"auth", "exploit", "service"}
                and bool(
                    set(branch.allowed_capabilities)
                    & {
                        "pivot.http", "pivot.forward", "ssh.exec",
                        "credential.test", "privesc.check", "target.session",
                    }
                )
            )
            for branch in plan.branches
        ):
            return plan
        branch = self._pivot_branch(snapshot, run, capabilities)
        if branch is None:
            return plan
        branches = ([branch] + list(plan.branches))[:3]
        return plan.model_copy(update={
            "branches": branches,
            "notes": list(plan.notes) + [
                "injected deterministic internal-network/pivot branch; "
                "a confirmed RCE should be followed by network discovery, not "
                "more file reads on the entry container"
            ],
        })

    def _with_auth(
        self,
        plan: RoundPlan,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> RoundPlan:
        """Force one credential-validation branch after internal services exist.

        A pivot branch that only discovers hosts leaves the panel/SSH door
        unopened.  When the asset ledger contains non-entry private SSH/HTTP
        services and no verified credential exists, inject a bounded auth
        branch (at most twice per run unless the planner schedules one itself).
        """
        state = snapshot.working_state or {}
        private_services = self._private_internal_services(snapshot, run)
        if not private_services:
            return plan
        if any(
            "credential.test" in branch.allowed_capabilities
            or "credential.candidates" in branch.allowed_capabilities
            for branch in plan.branches
        ):
            return plan
        authoritative = state.get("authoritative_state") or {}
        if any(
            isinstance(fact, dict) and fact.get("kind") == "credential"
            for fact in authoritative.get("verified_facts") or []
        ):
            return plan
        graph = snapshot.fact_graph or {}
        prior_auth_attempts = sum(
            1
            for item in (graph.get("intents") or [])
            if isinstance(item, dict)
            and str(item.get("direction") or "") == "auth"
            and str(item.get("expected_fact_kind") or "") == "credential"
            and str(item.get("status") or "") in {"failed", "expired"}
        )
        if prior_auth_attempts >= 2:
            return plan
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        required = {"credential.candidates", "credential.test"}
        if not required <= available:
            return plan
        caps = [
            item for item in (
                "credential.candidates", "credential.test", "pivot.forward",
                "pivot.http", "privesc.check", "ssh.exec", "target.exec",
                "http.request", "artifact.read", "wordlist.read",
                "target.session",
            ) if item in available
        ]
        fact_ids: list[str] = []
        for item in list(graph.get("frontier") or []) + list(graph.get("facts") or []):
            fact_id = str(item.get("fact_id") or item.get("id") or "")
            if fact_id and fact_id not in fact_ids:
                fact_ids.append(fact_id)
            if len(fact_ids) >= 4:
                break
        branch = BranchDirective(
            branch_id="auth",
            role="auth",
            direction="auth",
            hypothesis=(
                "内网面板/SSH 的候选凭据可以从当前 artifact 与本地字典构建，"
                "并应通过一次真实认证验证"
            ),
            objective=(
                "先读取现有 artifact/备份中的用户名列表或泄露凭据，用 wordlist.read "
                "读取 usernames/passwords；用 credential.candidates 生成有界 credential "
                "artifact；对攻击端不可直达的内网服务，先用 pivot.forward 通过已确认"
                "执行原语建立目标侧 TCP 中继，再对返回的 connect_host:connect_port "
                "用 credential.test 验证 SSH/HTTP 服务；若发现 MySQL/PostgreSQL，"
                "用 db.query 做有界只读查询。验证成功后用 "
                "privesc.check(mode=ssh) 或 ssh.exec 推进下一跳。不要写死账号或口令，"
                "候选必须来自 artifact/字典。"
            ),
            expected_observation=(
                "至少一个 verified credential 事实，或对内网 SSH/面板的完整"
                "认证成功响应；失败时记录尝试条件和错误，不扩大为整题不可解"
            ),
            from_fact_ids=fact_ids,
            expected_fact_kind=FactKind.CREDENTIAL,
            allowed_capabilities=caps,
            max_tool_calls=60,
            max_seconds=600,
            stop_on=["credential_verified", "hypothesis_rejected", "budget_exhausted"],
            coverage_face=None,
            doc="mechanical auth/credential injection",
        )
        branches = list(plan.branches)
        if len(branches) < 3:
            branches.append(branch)
        else:
            replaced = False
            for index in range(len(branches) - 1, -1, -1):
                if branches[index].coverage_face or branches[index].role == "coverage":
                    branches[index] = branch
                    replaced = True
                    break
            if not replaced:
                branches[-1] = branch
        return plan.model_copy(update={
            "branches": branches,
            "notes": list(plan.notes) + [
                "injected deterministic auth/credential branch; internal "
                "services exist but no credential has been verified"
            ],
        })

    def _with_privesc(
        self,
        plan: RoundPlan,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[list[str]] | list[dict[str, Any]],
    ) -> RoundPlan:
        """Inject a dedicated privesc branch when a credential is verified."""
        foothold = (snapshot.working_state or {}).get("foothold") or {}
        if foothold.get("stage") != "escalate_or_pivot_next":
            return plan
        if any(
            "privesc.check" in branch.allowed_capabilities
            for branch in plan.branches
        ):
            return plan
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        if "privesc.check" not in available:
            return plan
        caps = [
            item for item in (
                "privesc.check", "ssh.session", "ssh.exec", "target.exec",
                "artifact.read", "credential.test",
            ) if item in available
        ]
        graph = snapshot.fact_graph or {}
        fact_ids: list[str] = []
        for item in list(graph.get("frontier") or []) + list(graph.get("facts") or []):
            fact_id = str(item.get("fact_id") or item.get("id") or "")
            if fact_id and fact_id not in fact_ids:
                fact_ids.append(fact_id)
            if len(fact_ids) >= 4:
                break
        branch = BranchDirective(
            branch_id="priv",
            role="privesc",
            direction="other",
            hypothesis=(
                "已验证的凭据/会话可能在该主机上取得更高权限或读取剩余 flag"
            ),
            objective=(
                "使用已验证 credential 对应的 ssh.session/ssh.exec 进入主机，"
                "运行 privesc.check 的通用枚举（sudo -l/SUID/capabilities/"
                "cron/可写文件），只使用当前证据中的账号与主机，不写死答案。"
            ),
            expected_observation="至少一个新的 loot/flag 事实，或可复核的提权 finding",
            from_fact_ids=fact_ids,
            expected_fact_kind=FactKind.LOOT,
            allowed_capabilities=caps,
            max_tool_calls=60,
            max_seconds=600,
            stop_on=["objective_met", "hypothesis_rejected", "budget_exhausted"],
            coverage_face=None,
            doc="mechanical privesc injection after verified credential",
        )
        branches = list(plan.branches)
        if len(branches) < 3:
            branches.append(branch)
        else:
            for index in range(len(branches) - 1, -1, -1):
                if branches[index].coverage_face or branches[index].role == "coverage":
                    branches[index] = branch
                    break
            else:
                branches[-1] = branch
        return plan.model_copy(update={
            "branches": branches,
            "notes": list(plan.notes) + [
                "injected deterministic privesc branch after verified credential"
            ],
        })

    def _pivot_branch(
        self,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> BranchDirective | None:
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        caps = [
            item for item in (
                "net.discover", "target.exec", "artifact.read", "target.file",
                "target.process",
            ) if item in available
        ]
        if not caps:
            return None
        graph = snapshot.fact_graph or {}
        fact_ids: list[str] = []
        for item in list(graph.get("frontier") or []) + list(graph.get("facts") or []):
            fact_id = str(item.get("fact_id") or item.get("id") or "")
            if fact_id and fact_id not in fact_ids:
                fact_ids.append(fact_id)
            if len(fact_ids) >= 4:
                break
        return BranchDirective(
            branch_id="pvt",
            role="pivot",
            direction="recon",
            hypothesis=(
                "已有 RCE 立足点；剩余 flag 可能在目标自身暴露的私有内网，"
                "而不是入口容器的更多文件路径"
            ),
            objective=(
                "用 net.discover（scan_private=true）读取目标网络配置"
                "（/etc/hosts、ip addr、ip route、/proc/net/route、environ），"
                "对目标自身暴露的 RFC1918 内网做有界端口/HTTP 指纹；把发现的"
                "内部 host/service 写入黑板。本分支只负责发现，不在此分支验证"
                "凭据或提权。先验证可达性，不要使用未验证的诱饵地址，不要探测"
                "智能体本机或编排/平台/元数据面。若 target.exec 家族被策略锁定，"
                "改用 http.request 的已确认 c= 命令回显或 workbench.run 执行同一"
                "命令，不要退回继续读入口容器 flag 文件。"
            ),
            expected_observation=(
                "至少一个新的内网 host/service/endpoint 事实，或内网 HTTP/SSH "
                "的完整响应；无法连通时记录 transport 级 inconclusive"
            ),
            from_fact_ids=fact_ids,
            expected_fact_kind=FactKind.SERVICE,
            allowed_capabilities=caps,
            max_tool_calls=100,
            max_seconds=900,
            stop_on=["internal_service_found", "hypothesis_rejected", "budget_exhausted"],
            coverage_face=None,
            doc=(
                "mechanical internal-network/discovery injection; slim branch, "
                "discovery only"
            ),
        )

    @staticmethod
    def _verified_primitive_types(snapshot: Snapshot) -> set[str]:
        pivot = (snapshot.working_state or {}).get("pivot_capability") or {}
        if isinstance(pivot, dict) and pivot.get("primitive_types"):
            return {
                str(item).strip().lower()
                for item in pivot.get("primitive_types") or []
                if str(item).strip()
            }
        graph = snapshot.fact_graph or {}
        types: set[str] = set()
        for item in graph.get("facts") or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("kind") or "") != "primitive":
                continue
            if str(item.get("status") or "") != "verified":
                continue
            data = item.get("data")
            if isinstance(data, dict):
                value = str(data.get("primitive_type") or "").strip().lower()
                if value:
                    types.add(value)
        return types

    def _primitive_branch(
        self,
        snapshot: Snapshot,
        run: Run,
        capabilities: list[dict[str, Any]],
    ) -> BranchDirective | None:
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        caps = [
            item for item in (
                "http.lfi_probe", "web.log_poison", "http.request",
                "artifact.read", "workbench.run", "target.exec",
                "pivot.http", "ssh.exec",
            ) if item in available
        ]
        if not caps and available:
            caps = [sorted(available)[0]]
        if not caps:
            return None
        graph = snapshot.fact_graph or {}
        fact_ids: list[str] = []
        for item in list(graph.get("frontier") or []) + list(graph.get("facts") or []):
            fact_id = str(item.get("fact_id") or item.get("id") or "")
            if fact_id and fact_id not in fact_ids:
                fact_ids.append(fact_id)
            if len(fact_ids) >= 4:
                break
        next_candidates = list(
            (snapshot.working_state or {}).get("next_candidates") or []
        )
        return BranchDirective(
            branch_id="bp",
            role="exploit",
            direction="other",
            hypothesis=(
                "verified primitive 仍然有效；之前失败的是变体/后续步骤，"
                "不是原语本身"
            ),
            objective=(
                "先重放 verified primitive 的 exact request，确认 marker 仍在；"
                "若为 LFI，优先用 web.log_poison 尝试日志投毒升级 RCE；"
                "若已有执行原语，用 target.exec/pivot.http/ssh.exec 读取目标网络"
                "配置（interfaces/routes/hosts/environ）并做有界内网发现。"
                + (
                    f" 当前候选提示：{str(next_candidates[0])[:300]}"
                    if next_candidates else ""
                )
            ),
            expected_observation=(
                "exact request 仍返回相同 marker，或产生新的 primitive/"
                "loot/service/flag 事实"
            ),
            from_fact_ids=fact_ids,
            expected_fact_kind=FactKind.PRIMITIVE,
            required_markers=["uid=", "root:x:0:0", "flag{", "FLAG{"],
            allowed_capabilities=caps,
            max_tool_calls=100,
            max_seconds=900,
            stop_on=["primitive_reverified", "hypothesis_rejected", "budget_exhausted"],
            coverage_face=None,
            doc="mechanical primitive re-verify injection",
        )

    def _validate_plan(self, text: str, capabilities: list[dict[str, Any]]) -> RoundPlan:
        data = parse_json_object(text)
        data.setdefault("schema_version", 1)
        plan = RoundPlan.model_validate(data)
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        branches: list[BranchDirective] = []
        for branch in plan.branches:
            allowed = [item for item in branch.allowed_capabilities if item in available]
            if not allowed:
                face = str(branch.coverage_face or "")
                allowed = [
                    item for item in _FACE_CAPABILITIES.get(face, [])
                    if item in available
                ]
            if not allowed:
                allowed = [item for item in ("http.request", "artifact.read")
                           if item in available]
            if not allowed and available:
                allowed = [sorted(available)[0]]
            branches.append(branch.model_copy(update={"allowed_capabilities": allowed}))
        return plan.model_copy(update={"branches": branches})

    def _fallback_plan(self, snapshot: Snapshot, run: Run,
                       capabilities: list[dict[str, Any]],
                       *, reason: str) -> RoundPlan:
        available = {
            str(item.get("tool_id") or "") for item in capabilities
            if item.get("tool_id")
        }
        graph = snapshot.fact_graph or {}
        fact_ids: list[str] = []
        for item in list(graph.get("frontier") or []) + list(graph.get("facts") or []):
            fact_id = str(item.get("fact_id") or item.get("id") or "")
            if fact_id and fact_id not in fact_ids:
                fact_ids.append(fact_id)
            if len(fact_ids) >= 4:
                break
        coverage = (snapshot.working_state or {}).get("coverage", {})
        face = next_untouched_face(coverage)
        if face is not None:
            key = str(face.get("key") or "other")
            caps = [item for item in _FACE_CAPABILITIES.get(key, [])
                    if item in available]
            if not caps:
                caps = [item for item in ("http.request", "artifact.read")
                        if item in available]
            if not caps and available:
                caps = [sorted(available)[0]]
            branch = BranchDirective(
                branch_id="b0",
                role="coverage",
                direction=_FACE_DIRECTION.get(key, "recon"),
                hypothesis=f"{face.get('label', key)}尚未被本会话实际触碰，可能存在未验证的入口",
                objective=str(face.get("probe") or face.get("hint") or "覆盖未碰过的通用面"),
                expected_observation="完整目标响应 artifact，以及至少一个新的 endpoint/service/loot/credential/primitive 事实",
                from_fact_ids=fact_ids,
                expected_fact_kind=_FACE_KIND.get(key, FactKind.OTHER),
                allow_negative_observation=True,
                allowed_capabilities=caps,
                max_tool_calls=100,
                max_seconds=900,
                stop_on=["coverage_observed", "hypothesis_rejected", "budget_exhausted"],
                coverage_face=key,
                doc=f"deterministic coverage fallback: {reason}",
            )
        else:
            primitives = int(
                ((snapshot.working_state or {}).get("pivot_capability") or {})
                .get("verified_primitive_facts", 0)
            )
            next_candidates = list(
                (snapshot.working_state or {}).get("next_candidates") or []
            )
            if primitives > 0:
                caps = [
                    item for item in (
                        "http.request", "artifact.read", "workbench.run",
                        "target.exec", "pivot.http", "ssh.exec",
                    ) if item in available
                ]
                if not caps:
                    caps = [item for item in ("http.request", "artifact.read")
                            if item in available]
                branch = BranchDirective(
                    branch_id="b0",
                    role="exploit",
                    direction="other",
                    hypothesis="本 run 已有 verified primitive，先用 exact request 复测并推进，而不是重新发现",
                    objective=(str(next_candidates[0]) if next_candidates
                               else "重放 verified primitive 的 exact request，并沿其立足点做一步有界推进"),
                    expected_observation="exact request 仍返回相同 marker，或产生一个新的 loot/primitive/flag 事实",
                    from_fact_ids=fact_ids,
                    expected_fact_kind=FactKind.PRIMITIVE,
                    allowed_capabilities=caps,
                    max_tool_calls=100,
                    max_seconds=900,
                    stop_on=["primitive_reverified", "hypothesis_rejected", "budget_exhausted"],
                    coverage_face=None,
                    doc=f"deterministic primitive fallback: {reason}",
                )
            else:
                caps = [item for item in ("http.request", "artifact.read")
                        if item in available]
                if not caps and available:
                    caps = [sorted(available)[0]]
                branch = BranchDirective(
                    branch_id="b0",
                    role="recon",
                    hypothesis="当前表面仍存在未验证的输入、文件或服务面",
                    objective="获取一个完整目标原文并形成至少一个新的类型化事实",
                    expected_observation="完整 artifact + 新的 endpoint/service/loot 事实",
                    from_fact_ids=fact_ids,
                    expected_fact_kind=FactKind.ENDPOINT,
                    allowed_capabilities=caps,
                    max_tool_calls=100,
                    max_seconds=900,
                    stop_on=["new_fact", "hypothesis_rejected", "budget_exhausted"],
                    coverage_face=None,
                    doc=f"deterministic recon fallback: {reason}",
                )
        return RoundPlan(branches=[branch], notes=[f"fallback: {reason}"])

    def _validate(self, text: str, run: Run) -> TaskDecision:
        data = parse_json_object(text)
        data.setdefault("schema_version", 1)
        if data.get("kind") == "act":
            # The model may not choose a scope; the runner owns it.
            data["target_scope_ref"] = run.scope.scope_id
        data.pop("decision_id", None)
        return TaskDecision.model_validate(data)
