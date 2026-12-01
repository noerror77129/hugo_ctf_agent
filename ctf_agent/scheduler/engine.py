"""Deterministic non-LLM competition scheduler (M2).

Responsibilities (strictly separated from single-challenge solving):
- Enforce the platform's concurrent instance-slot hard limit via atomic DB leases
  reconciled against live platform state.
- Order challenges deterministically (value_first vs fixed_order baseline).
- Manage independent single-challenge attempts (Wave 1 cheap sweep -> park ->
  Wave 2 revisit / explicit model-role escalation), keeping every attempt record
  immutable and never backfilling later success into earlier failed attempts.
- Handle close failures via ``cleanup_pending`` (still occupying a slot until
  confirmed released), crash recovery reconciliation, and endgame clean shutdown.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from ..blackboard.store import Blackboard
from ..contracts import Budget, ChallengeInfo
from ..errors import PlatformError
from ..ids import new_id
from ..platform.base import normalize_addr, platform_session_key
from .config import ScheduleConfig

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AttemptSpec:
    competition_id: str
    challenge: ChallengeInfo
    attempt_number: int
    wave: int
    role: str
    budget: Budget
    instance_id: str
    target_addr: str
    all_targets: tuple[str, ...] = ()
    offline: bool = False


@dataclass(frozen=True)
class AttemptResult:
    challenge_id: str
    attempt_number: int
    wave: int
    role: str
    run_id: str
    instance_id: str
    status: str
    stop_reason: str
    baseline_flags: int
    official_flags_after: int
    official_flag_count: int
    new_flags: int
    completed: bool
    tokens: int = 0
    tool_calls: int = 0
    elapsed_seconds: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CompetitionReport:
    competition_id: str
    strategy: str
    status: str
    stop_reason: str
    elapsed_seconds: float
    total_challenges: int
    first_attempt_solved: int
    final_solved: int
    total_flags_gained: int
    total_net_score: int
    timeout_attempts: int
    total_tokens: int
    total_tool_calls: int
    max_concurrent_observed: int
    cleanup_pending_count: int
    attempts: list[dict[str, Any]] = field(default_factory=list)
    challenges: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CompetitionScheduler:
    """Non-LLM competition scheduler managing slots, waves, and clean teardown."""

    def __init__(
        self,
        *,
        board: Blackboard,
        platform: Any,
        config: ScheduleConfig,
        run_executor: Callable[[AttemptSpec], AttemptResult],
        available_roles: set[str] | None = None,
        competition_id: str | None = None,
        mono_clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ):
        self.board = board
        self.platform = platform
        self.config = config
        self.run_executor = run_executor
        self.available_roles = set(available_roles) if available_roles is not None else None
        self.competition_id = competition_id or new_id("comp")
        self._mono = mono_clock or time.monotonic
        self._sleep = sleep_fn or time.sleep
        self._active_run_ids: dict[str, str] = {}
        self._active_lock = threading.Lock()
        self._max_concurrent_observed = 0

    def _select_role(self, wave: int) -> tuple[str, str]:
        if wave <= 1:
            return self.config.wave1_role, "wave1_default_role"
        target = self.config.wave2_role
        if self.available_roles is not None and target not in self.available_roles:
            return self.config.wave1_role, f"wave2_role_unavailable:{target}"
        return target, "wave2_configured_role"

    def _budget_for_wave(self, wave: int, remaining_global: float) -> Budget:
        if wave <= 1:
            wall = min(int(self.config.wave1_wall_seconds), max(5, int(remaining_global)))
            idle = min(int(self.config.wave1_flag_idle_seconds), wall)
            return Budget(
                max_wall_seconds=wall,
                flag_idle_seconds=idle,
                max_model_tokens=int(self.config.wave1_max_model_tokens),
                max_model_tokens_per_flag=self.config.wave1_max_model_tokens_per_flag,
                max_tool_calls=int(self.config.wave1_max_tool_calls),
                max_tool_calls_per_task=int(self.config.wave1_max_tool_calls),
                max_submissions=int(self.config.max_submissions_per_attempt),
            )
        wall = min(int(self.config.wave2_wall_seconds), max(5, int(remaining_global)))
        idle = min(int(self.config.wave2_flag_idle_seconds), wall)
        return Budget(
            max_wall_seconds=wall,
            flag_idle_seconds=idle,
            max_model_tokens=int(self.config.wave2_max_model_tokens),
            max_model_tokens_per_flag=self.config.wave2_max_model_tokens_per_flag,
            max_tool_calls=int(self.config.wave2_max_tool_calls),
            max_tool_calls_per_task=int(self.config.wave2_max_tool_calls),
            max_submissions=int(self.config.max_submissions_per_attempt),
        )

    def _priority_key(
        self, info: ChallengeInfo, attempt_number: int, list_index: int
    ) -> tuple[float, float, int]:
        if self.config.strategy == "fixed_order":
            return (float(-attempt_number), float(-list_index), -list_index)
        total_flags = max(1, int(info.flag_count or 1))
        remaining_flags = max(1, total_flags - int(info.correct_flag_count or 0))
        est_score = (
            float(info.total_score)
            if int(info.total_score or 0) > 0
            else float(self.config.default_unknown_score)
        )
        remaining_value = est_score * (remaining_flags / total_flags)
        base_effort = float(
            self.config.wave1_wall_seconds
            if attempt_number == 1
            else self.config.wave2_wall_seconds
        )
        # Single-flag challenges get lower estimated effort so fast deterministic
        # wins are harvested first before multi-stage chains occupy slots.
        effort_factor = 0.55 if remaining_flags == 1 else 1.0 + 0.4 * (remaining_flags - 1)
        est_effort = max(1.0, base_effort * effort_factor)
        # Sweep all untouched Wave 1 challenges before revisiting parked Wave 2 ones.
        wave_bonus = 1000.0 if attempt_number == 1 else 0.0
        rate = wave_bonus + (remaining_value / est_effort)
        return (rate, float(-remaining_flags), -list_index)

    @staticmethod
    def _instance_status(inst: object) -> str:
        raw = getattr(inst, "raw", None)
        if isinstance(raw, dict):
            return str(raw.get("container_status") or "").strip().lower()
        return ""

    @staticmethod
    def _instance_addr(inst: object) -> str:
        addrs = getattr(inst, "container_addr", None)
        if isinstance(addrs, (list, tuple)) and addrs:
            return str(addrs[0] or "").strip()
        return str(getattr(inst, "addr", "") or "").strip()

    def _start_with_provisioning_wait(self, challenge_id: str, *, max_retries: int = 3):
        """Start a challenge and retry while the platform reports ``pending``.

        The solving API documents ``container_status: "pending"`` with an empty
        address right after ``start``; callers must retry until the environment
        is provisioned.  Treating a pending start as a missing target silently
        drops challenges whose containers take longer than one platform wait.
        """
        inst = self.platform.start(challenge_id)
        for _ in range(max_retries):
            if self._instance_addr(inst):
                break
            status = self._instance_status(inst)
            if status and status != "pending":
                break
            self._sleep(max(1.0, float(self.config.poll_interval_seconds)))
            inst = self.platform.start(challenge_id)
        return inst

    def _is_platform_running(self, info: ChallengeInfo) -> bool:
        status = str(info.container_status or "").strip().lower()
        addrs = info.container_addr or []
        has_addr = (
            any(str(a).strip() for a in addrs)
            if isinstance(addrs, (list, tuple))
            else bool(str(addrs).strip())
        )
        return status in {"running", "started", "active", "available", "pending"} or has_addr

    def _platform_has_handouts(self, challenge_id: str) -> bool:
        if not hasattr(self.platform, "list_files"):
            return False
        try:
            return bool(self.platform.list_files(challenge_id))
        except Exception:
            return False

    @staticmethod
    def _is_declared_offline(info: ChallengeInfo) -> bool:
        status = str(info.container_status or "").strip().lower()
        if status in {"none", "offline", "no_container", "static"}:
            return True
        raw = info.raw if isinstance(info.raw, dict) else {}
        if raw.get("has_container") is False or raw.get("need_container") is False:
            return True
        return False

    def _safe_list_challenges(self) -> list[ChallengeInfo]:
        return list(self.platform.list_challenges())

    def _filter_challenges(self, items: list[ChallengeInfo]) -> list[ChallengeInfo]:
        include = set(self.config.include_challenges)
        exclude = set(self.config.exclude_challenges)
        out: list[ChallengeInfo] = []
        for item in items:
            if include and item.challenge_id not in include:
                continue
            if item.challenge_id in exclude:
                continue
            out.append(item)
        return out

    def _try_close_lease(self, challenge_id: str, *, reason: str) -> bool:
        if not self.config.close_instances_on_finish:
            self.board.update_instance_lease(
                self.competition_id, challenge_id, state="released"
            )
            return True
        self.board.update_instance_lease(
            self.competition_id, challenge_id, state="stopping"
        )
        try:
            self.platform.close(challenge_id)
        except Exception as exc:
            self.board.update_instance_lease(
                self.competition_id, challenge_id, state="cleanup_pending"
            )
            self.board.record_schedule_decision(
                self.competition_id,
                challenge_id=challenge_id,
                action="close_failed",
                reason=reason,
                payload={"error": str(exc)[:200]},
                outcome="cleanup_pending",
            )
            return False
        self.board.update_instance_lease(
            self.competition_id, challenge_id, state="released"
        )
        self.board.record_schedule_decision(
            self.competition_id,
            challenge_id=challenge_id,
            action="close",
            reason=reason,
            outcome="released",
        )
        return True

    def _reconcile_cleanup_pending(self) -> int:
        pending = self.board.list_instance_leases(
            self.competition_id, states=("cleanup_pending",)
        )
        still_pending = 0
        for lease in pending:
            ok = self._try_close_lease(
                lease["challenge_id"], reason="retry_cleanup_pending"
            )
            if not ok:
                still_pending += 1
        return still_pending

    def _reconcile_on_start(self, live_challenges: dict[str, ChallengeInfo]) -> None:
        """Recover stale leases from an earlier crash before allocating new slots."""
        stale = self.board.list_instance_leases(
            self.competition_id,
            states=("reserving", "active", "stopping", "cleanup_pending"),
        )
        for lease in stale:
            cid = lease["challenge_id"]
            info = live_challenges.get(cid)
            if info is not None and self._is_platform_running(info):
                self._try_close_lease(cid, reason="crash_recovery_reconcile")
            else:
                self.board.update_instance_lease(
                    self.competition_id, cid, state="released"
                )
                self.board.record_schedule_decision(
                    self.competition_id,
                    challenge_id=cid,
                    action="reconcile_release",
                    reason="stale_lease_not_running_on_platform",
                    outcome="released",
                )

    def _count_external_running(
        self,
        live_challenges: dict[str, ChallengeInfo],
        active_cids: set[str],
        candidate_cids: set[str] | None = None,
    ) -> int:
        leased_occupied = {
            row["challenge_id"]
            for row in self.board.list_instance_leases(
                self.competition_id,
                states=("reserving", "active", "stopping", "cleanup_pending"),
            )
        }
        external = 0
        for cid, info in live_challenges.items():
            if cid in leased_occupied or cid in active_cids:
                continue
            # A running environment for a challenge this scheduler is about to
            # dispatch is adoptable, not external occupancy: platform.start is
            # idempotent and returns the existing instance.  Counting it as
            # external would let pre-existing environments block every slot.
            if candidate_cids and cid in candidate_cids:
                continue
            if self._is_platform_running(info):
                external += 1
        return external

    def _run_attempt_worker(self, spec: AttemptSpec) -> AttemptResult:
        t0 = self._mono()
        try:
            res = self.run_executor(spec)
            with self._active_lock:
                self._active_run_ids[spec.challenge.challenge_id] = res.run_id
            return res
        except Exception as exc:
            logger.exception(
                "scheduler worker failed for %s attempt %d",
                spec.challenge.challenge_id,
                spec.attempt_number,
            )
            return AttemptResult(
                challenge_id=spec.challenge.challenge_id,
                attempt_number=spec.attempt_number,
                wave=spec.wave,
                role=spec.role,
                run_id="",
                instance_id=spec.instance_id,
                status="failed",
                stop_reason="worker_exception",
                baseline_flags=spec.challenge.correct_flag_count,
                official_flags_after=spec.challenge.correct_flag_count,
                official_flag_count=spec.challenge.flag_count,
                new_flags=0,
                completed=False,
                elapsed_seconds=max(0.0, self._mono() - t0),
                error=str(exc)[:300],
            )

    def run(self) -> CompetitionReport:
        started_mono = self._mono()
        deadline = started_mono + float(self.config.total_wall_seconds)
        session_key = platform_session_key(self.platform)
        existing_comp = self.board.get_competition(self.competition_id)
        if existing_comp is None:
            self.board.create_competition(
                competition_id=self.competition_id,
                platform=getattr(self.platform, "name", "unknown"),
                session_key=session_key,
                config=self.config.model_dump(mode="json"),
            )

        initial_all = self._safe_list_challenges()
        live_map = {item.challenge_id: item for item in initial_all}
        self._reconcile_on_start(live_map)

        target_list = self._filter_challenges(initial_all)
        list_index = {item.challenge_id: idx for idx, item in enumerate(target_list)}
        initial_flags_by_cid = {
            item.challenge_id: int(item.correct_flag_count or 0) for item in target_list
        }
        attempts_done: dict[str, int] = {item.challenge_id: 0 for item in target_list}
        immutable_attempts: list[AttemptResult] = []
        active_futures: dict[str, tuple[Future[AttemptResult], AttemptSpec]] = {}
        offline_cids: set[str] = set()
        active_offline: set[str] = set()
        stop_reason = "all_challenges_resolved"
        endgame_logged = False

        with ThreadPoolExecutor(
            max_workers=max(
                1,
                int(self.config.max_active_instances)
                + int(self.config.max_offline_workers),
            ),
            thread_name_prefix="ctf-m2-worker",
        ) as pool:
            try:
                while True:
                    # 1. Harvest finished workers & release leases safely
                    finished_cids = [
                        cid for cid, (fut, _) in active_futures.items() if fut.done()
                    ]
                    for cid in finished_cids:
                        fut, spec = active_futures.pop(cid)
                        was_offline = cid in active_offline or spec.offline
                        active_offline.discard(cid)
                        with self._active_lock:
                            self._active_run_ids.pop(cid, None)
                        result = fut.result()
                        immutable_attempts.append(result)
                        if not was_offline:
                            if result.run_id:
                                self.board.update_instance_lease(
                                    self.competition_id,
                                    cid,
                                    state="stopping",
                                    run_id=result.run_id,
                                )
                            self._try_close_lease(
                                cid,
                                reason=f"attempt_{result.attempt_number}_{result.status}",
                            )
                        action = "completed" if result.completed else "park"
                        self.board.record_schedule_decision(
                            self.competition_id,
                            challenge_id=cid,
                            action=action,
                            reason=result.stop_reason or result.status,
                            payload={
                                "attempt_number": result.attempt_number,
                                "wave": result.wave,
                                "role": result.role,
                                "run_id": result.run_id,
                                "new_flags": result.new_flags,
                                "tokens": result.tokens,
                                "offline": was_offline,
                            },
                            outcome=result.status,
                        )

                    # 2. Retry any cleanup_pending leases before allocating new slots
                    self._reconcile_cleanup_pending()

                    # 3. Refresh authoritative platform snapshot
                    try:
                        refreshed = self._safe_list_challenges()
                        live_map = {item.challenge_id: item for item in refreshed}
                    except PlatformError as exc:
                        logger.warning("platform list_challenges transient error: %s", exc)

                    remaining_global = deadline - self._mono()
                    if remaining_global <= 0:
                        stop_reason = "global_deadline"
                        # Signal cooperative stop to any active single-challenge runs
                        with self._active_lock:
                            for rid in list(self._active_run_ids.values()):
                                if rid:
                                    try:
                                        self.board.request_stop(rid)
                                    except Exception:
                                        pass
                        if not active_futures:
                            break
                        self._sleep(self.config.poll_interval_seconds)
                        continue

                    if remaining_global <= float(self.config.endgame_buffer_seconds):
                        if not endgame_logged:
                            endgame_logged = True
                            self.board.record_schedule_decision(
                                self.competition_id,
                                action="endgame_freeze",
                                reason="endgame_buffer_reached",
                                payload={"remaining_seconds": round(remaining_global, 2)},
                            )
                        if not active_futures:
                            stop_reason = "endgame_buffer_reached"
                            break
                        self._sleep(self.config.poll_interval_seconds)
                        continue

                    # 4. Build eligible candidates (not completed, not active, not cleanup_pending, attempts < max)
                    occupied_leases = {
                        row["challenge_id"]
                        for row in self.board.list_instance_leases(
                            self.competition_id,
                            states=("reserving", "active", "stopping", "cleanup_pending"),
                        )
                    }
                    candidates: list[tuple[tuple[float, float, int], ChallengeInfo, int]] = []
                    for cid in list_index:
                        if cid in active_futures or cid in occupied_leases:
                            continue
                        info = live_map.get(cid)
                        if info is None:
                            continue
                        if info.is_completed or (
                            info.flag_count > 0 and info.correct_flag_count >= info.flag_count
                        ):
                            continue
                        next_attempt = attempts_done.get(cid, 0) + 1
                        if next_attempt > int(self.config.max_attempts_per_challenge):
                            continue
                        key = self._priority_key(info, next_attempt, list_index[cid])
                        candidates.append((key, info, next_attempt))

                    candidates.sort(key=lambda item: item[0], reverse=True)

                    # 5. Dispatch up to available slots (strictly honoring max_active_instances)
                    external_live = self._count_external_running(
                        live_map,
                        set(active_futures.keys()),
                        {candidate_info.challenge_id for _, candidate_info, _ in candidates},
                    )
                    dispatched_any = False
                    online_slots_full = False
                    for key, info, next_attempt in candidates:
                        cid = info.challenge_id
                        # Path A: Known pure-offline handout challenge (0 platform slots!)
                        if cid not in offline_cids and self._is_declared_offline(info) and self._platform_has_handouts(cid):
                            offline_cids.add(cid)
                        if cid in offline_cids:
                            if len(active_offline) >= int(self.config.max_offline_workers):
                                continue
                            wave = 1 if next_attempt == 1 else 2
                            role, role_reason = self._select_role(wave)
                            budget = self._budget_for_wave(wave, remaining_global)
                            inst_id = f"inst-offline-{cid[:12]}-a{next_attempt}"
                            spec = AttemptSpec(
                                competition_id=self.competition_id,
                                challenge=info,
                                attempt_number=next_attempt,
                                wave=wave,
                                role=role,
                                budget=budget,
                                instance_id=inst_id,
                                target_addr="",
                                all_targets=(),
                                offline=True,
                            )
                            attempts_done[cid] = next_attempt
                            self.board.record_schedule_decision(
                                self.competition_id,
                                challenge_id=cid,
                                action="retry_fresh" if next_attempt > 1 else "start_offline",
                                reason=f"{self.config.strategy}:{role_reason}:offline_handout",
                                priority=key[0],
                                payload={
                                    "attempt_number": next_attempt,
                                    "wave": wave,
                                    "role": role,
                                    "instance_id": inst_id,
                                    "wall_seconds": budget.max_wall_seconds,
                                    "offline": True,
                                },
                                outcome="active",
                            )
                            fut = pool.submit(self._run_attempt_worker, spec)
                            active_futures[cid] = (fut, spec)
                            active_offline.add(cid)
                            dispatched_any = True
                            continue

                        if online_slots_full:
                            continue

                        reserved = self.board.reserve_instance_lease(
                            self.competition_id,
                            cid,
                            max_slots=int(self.config.max_active_instances),
                            attempt_number=next_attempt,
                            external_occupied=external_live,
                        )
                        if not reserved:
                            online_slots_full = True
                            continue
                        try:
                            inst = self._start_with_provisioning_wait(cid)
                        except PlatformError as exc:
                            self.board.update_instance_lease(
                                self.competition_id, cid, state="released"
                            )
                            err_text = f"{exc.code or ''} {exc}".lower()
                            if (
                                any(
                                    k in err_text
                                    for k in ("no_container", "offline", "static", "not_dynamic", "no environment")
                                )
                                and self._platform_has_handouts(cid)
                            ):
                                offline_cids.add(cid)
                                if len(active_offline) < int(self.config.max_offline_workers):
                                    wave = 1 if next_attempt == 1 else 2
                                    role, role_reason = self._select_role(wave)
                                    budget = self._budget_for_wave(wave, remaining_global)
                                    inst_id = f"inst-offline-{cid[:12]}-a{next_attempt}"
                                    spec = AttemptSpec(
                                        competition_id=self.competition_id,
                                        challenge=info,
                                        attempt_number=next_attempt,
                                        wave=wave,
                                        role=role,
                                        budget=budget,
                                        instance_id=inst_id,
                                        target_addr="",
                                        all_targets=(),
                                        offline=True,
                                    )
                                    attempts_done[cid] = next_attempt
                                    self.board.record_schedule_decision(
                                        self.competition_id,
                                        challenge_id=cid,
                                        action="start_offline",
                                        reason=f"{self.config.strategy}:{role_reason}:offline_handout",
                                        priority=key[0],
                                        payload={
                                            "attempt_number": next_attempt,
                                            "wave": wave,
                                            "role": role,
                                            "instance_id": inst_id,
                                            "offline": True,
                                        },
                                        outcome="active",
                                    )
                                    fut = pool.submit(self._run_attempt_worker, spec)
                                    active_futures[cid] = (fut, spec)
                                    active_offline.add(cid)
                                    dispatched_any = True
                                continue
                            self.board.record_schedule_decision(
                                self.competition_id,
                                challenge_id=cid,
                                action="start_failed",
                                reason=exc.code or "platform_start_error",
                                priority=key[0],
                                payload={"attempt_number": next_attempt, "error": str(exc)[:200]},
                                outcome="failed",
                            )
                            # Likely hit platform active-instance cap; pause online dispatch this tick
                            online_slots_full = True
                            continue

                        raw_addrs: list[str] = []
                        addrs = getattr(inst, "container_addr", None)
                        if isinstance(addrs, (list, tuple)) and addrs:
                            raw_addrs = [normalize_addr(a) for a in addrs if str(a).strip()]
                        elif getattr(inst, "addr", None):
                            norm = normalize_addr(str(getattr(inst, "addr")))
                            if norm:
                                raw_addrs = [norm]
                        target_addr = raw_addrs[0] if raw_addrs else ""

                        # Auto-detect pure offline handout challenge (no container_addr + handouts exist)
                        if not target_addr and self._platform_has_handouts(cid):
                            self.board.update_instance_lease(
                                self.competition_id, cid, state="released"
                            )
                            offline_cids.add(cid)
                            if len(active_offline) < int(self.config.max_offline_workers):
                                wave = 1 if next_attempt == 1 else 2
                                role, role_reason = self._select_role(wave)
                                budget = self._budget_for_wave(wave, remaining_global)
                                inst_id = inst.instance_id or f"inst-offline-{cid[:12]}-a{next_attempt}"
                                spec = AttemptSpec(
                                    competition_id=self.competition_id,
                                    challenge=info,
                                    attempt_number=next_attempt,
                                    wave=wave,
                                    role=role,
                                    budget=budget,
                                    instance_id=inst_id,
                                    target_addr="",
                                    all_targets=(),
                                    offline=True,
                                )
                                attempts_done[cid] = next_attempt
                                self.board.record_schedule_decision(
                                    self.competition_id,
                                    challenge_id=cid,
                                    action="start_offline",
                                    reason=f"{self.config.strategy}:{role_reason}:offline_handout",
                                    priority=key[0],
                                    payload={
                                        "attempt_number": next_attempt,
                                        "wave": wave,
                                        "role": role,
                                        "instance_id": inst_id,
                                        "wall_seconds": budget.max_wall_seconds,
                                        "offline": True,
                                    },
                                    outcome="active",
                                )
                                fut = pool.submit(self._run_attempt_worker, spec)
                                active_futures[cid] = (fut, spec)
                                active_offline.add(cid)
                                dispatched_any = True
                            continue

                        self.board.update_instance_lease(
                            self.competition_id,
                            cid,
                            state="active",
                            instance_id=inst.instance_id,
                        )
                        wave = 1 if next_attempt == 1 else 2
                        role, role_reason = self._select_role(wave)
                        budget = self._budget_for_wave(wave, remaining_global)
                        spec = AttemptSpec(
                            competition_id=self.competition_id,
                            challenge=info,
                            attempt_number=next_attempt,
                            wave=wave,
                            role=role,
                            budget=budget,
                            instance_id=inst.instance_id,
                            target_addr=target_addr,
                            all_targets=tuple(raw_addrs),
                            offline=False,
                        )
                        attempts_done[cid] = next_attempt
                        self.board.record_schedule_decision(
                            self.competition_id,
                            challenge_id=cid,
                            action="retry_fresh" if next_attempt > 1 else "start",
                            reason=f"{self.config.strategy}:{role_reason}",
                            priority=key[0],
                            payload={
                                "attempt_number": next_attempt,
                                "wave": wave,
                                "role": role,
                                "instance_id": inst.instance_id,
                                "wall_seconds": budget.max_wall_seconds,
                            },
                            outcome="active",
                        )
                        fut = pool.submit(self._run_attempt_worker, spec)
                        active_futures[cid] = (fut, spec)
                        online_active = len(active_futures) - len(active_offline)
                        self._max_concurrent_observed = max(
                            self._max_concurrent_observed,
                            online_active + external_live,
                        )
                        dispatched_any = True

                    # 6. Check termination when no work running and no candidates dispatchable
                    if not active_futures:
                        pending_left = self._reconcile_cleanup_pending()
                        if not candidates:
                            stop_reason = (
                                "all_challenges_resolved"
                                if pending_left == 0
                                else "cleanup_pending_remaining"
                            )
                            break
                        if not dispatched_any and pending_left >= int(
                            self.config.max_active_instances
                        ):
                            stop_reason = "slots_blocked_by_cleanup_pending"
                            break
                    self._sleep(self.config.poll_interval_seconds)
            finally:
                # Wait for any lingering futures and close all owned leases
                for cid, (fut, spec) in list(active_futures.items()):
                    try:
                        res = fut.result(timeout=30.0)
                        immutable_attempts.append(res)
                    except Exception:
                        pass
                    if not spec.offline:
                        self._try_close_lease(cid, reason="final_teardown")
                self._reconcile_cleanup_pending()

        # Final authoritative platform reconciliation
        try:
            final_all = self._safe_list_challenges()
            live_map = {item.challenge_id: item for item in final_all}
        except PlatformError:
            pass

        challenge_rows: list[dict[str, Any]] = []
        first_attempt_solved = 0
        final_solved = 0
        total_flags_gained = 0
        total_net_score = 0
        for cid in list_index:
            info = live_map.get(cid)
            cid_attempts = [a for a in immutable_attempts if a.challenge_id == cid]
            if cid_attempts and cid_attempts[0].completed:
                first_attempt_solved += 1
            base = initial_flags_by_cid.get(cid, 0)
            after = int(info.correct_flag_count) if info is not None else base
            total_f = int(info.flag_count) if info is not None else 0
            completed = bool(
                info is not None
                and (info.is_completed or (total_f > 0 and after >= total_f))
            )
            if completed:
                final_solved += 1
            gained = max(0, after - base)
            total_flags_gained += gained
            score_val = int(info.total_score) if info is not None else 0
            if score_val > 0 and total_f > 0:
                total_net_score += int(round(score_val * (gained / total_f)))
            elif completed and score_val > 0:
                total_net_score += score_val
            challenge_rows.append(
                {
                    "challenge_id": cid,
                    "baseline_flags": base,
                    "final_flags": after,
                    "flag_count": total_f,
                    "flags_gained": gained,
                    "completed": completed,
                    "attempts": len(cid_attempts),
                    "total_score": score_val,
                }
            )

        timeout_attempts = sum(
            1
            for a in immutable_attempts
            if a.stop_reason in {"wall_clock", "flag_idle", "model_deadline"}
        )
        cleanup_left = len(
            self.board.list_instance_leases(
                self.competition_id, states=("cleanup_pending",)
            )
        )
        report = CompetitionReport(
            competition_id=self.competition_id,
            strategy=self.config.strategy,
            status="completed" if final_solved == len(list_index) else "finished",
            stop_reason=stop_reason,
            elapsed_seconds=round(max(0.0, self._mono() - started_mono), 3),
            total_challenges=len(list_index),
            first_attempt_solved=first_attempt_solved,
            final_solved=final_solved,
            total_flags_gained=total_flags_gained,
            total_net_score=total_net_score,
            timeout_attempts=timeout_attempts,
            total_tokens=sum(a.tokens for a in immutable_attempts),
            total_tool_calls=sum(a.tool_calls for a in immutable_attempts),
            max_concurrent_observed=self._max_concurrent_observed,
            cleanup_pending_count=cleanup_left,
            attempts=[a.to_dict() for a in immutable_attempts],
            challenges=challenge_rows,
        )
        self.board.update_competition(
            self.competition_id,
            status=report.status,
            stop_reason=report.stop_reason,
            summary=report.to_dict(),
            finished=True,
        )
        return report


def compare_with_baseline(
    *,
    scheduled_report: CompetitionReport,
    baseline_report: CompetitionReport,
) -> dict[str, Any]:
    """Compare M2 value_first multi-slot schedule against a simple baseline."""
    return {
        "scheduled": {
            "strategy": scheduled_report.strategy,
            "first_attempt_solved": scheduled_report.first_attempt_solved,
            "final_solved": scheduled_report.final_solved,
            "total_challenges": scheduled_report.total_challenges,
            "total_flags_gained": scheduled_report.total_flags_gained,
            "total_net_score": scheduled_report.total_net_score,
            "timeout_attempts": scheduled_report.timeout_attempts,
            "total_tokens": scheduled_report.total_tokens,
            "elapsed_seconds": scheduled_report.elapsed_seconds,
            "max_concurrent_observed": scheduled_report.max_concurrent_observed,
        },
        "baseline": {
            "strategy": baseline_report.strategy,
            "first_attempt_solved": baseline_report.first_attempt_solved,
            "final_solved": baseline_report.final_solved,
            "total_challenges": baseline_report.total_challenges,
            "total_flags_gained": baseline_report.total_flags_gained,
            "total_net_score": baseline_report.total_net_score,
            "timeout_attempts": baseline_report.timeout_attempts,
            "total_tokens": baseline_report.total_tokens,
            "elapsed_seconds": baseline_report.elapsed_seconds,
            "max_concurrent_observed": baseline_report.max_concurrent_observed,
        },
        "delta": {
            "final_solved_delta": scheduled_report.final_solved - baseline_report.final_solved,
            "flags_gained_delta": scheduled_report.total_flags_gained - baseline_report.total_flags_gained,
            "net_score_delta": scheduled_report.total_net_score - baseline_report.total_net_score,
            "elapsed_seconds_delta": round(
                scheduled_report.elapsed_seconds - baseline_report.elapsed_seconds, 3
            ),
        },
    }
