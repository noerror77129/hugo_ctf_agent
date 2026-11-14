"""Carried execution sessions (finalized plan §1, transcript-native §38).

An experiment is finished by one continuous execution session.  The session
now carries the *conversation itself* (append-only messages with a stable
prefix), not a rendered summary: when a task time slice ends and the planner
resumes the same intent, the next slice appends a fresh brief to the carried
transcript instead of rebuilding context from scratch.

Also carried: which actions ended with unknown external effects (a resumed
session must reconcile them, never blind-replay) and how many slices the
experiment has consumed.  Workspace files persist on disk independently.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CarriedSession:
    intent_id: str
    messages: list[dict[str, Any]] = field(default_factory=list)
    unknown_effect_actions: list[str] = field(default_factory=list)
    slices_completed: int = 0

    def checkpoint_entry(self) -> dict[str, Any]:
        """Header data for audits and the ledger (never auto-replayed)."""
        return {
            "kind": "session_resumed",
            "intent_id": self.intent_id,
            "carried_messages": len(self.messages),
            "slices_completed": self.slices_completed,
            "unknown_effect_actions": list(self.unknown_effect_actions[-10:]),
        }


class SessionStore:
    def __init__(self, *, max_messages: int = 600):
        self._lock = threading.Lock()
        self._sessions: dict[tuple[str, str], CarriedSession] = {}
        self._max_messages = max(20, int(max_messages))

    def load(self, run_id: str, intent_id: str) -> CarriedSession | None:
        with self._lock:
            session = self._sessions.get((run_id, intent_id))
            if session is None:
                return None
            return CarriedSession(
                intent_id=session.intent_id,
                messages=list(session.messages),
                unknown_effect_actions=list(session.unknown_effect_actions),
                slices_completed=session.slices_completed,
            )

    def save(
        self,
        run_id: str,
        intent_id: str,
        messages: list[dict[str, Any]],
        *,
        unknown_effect_actions: list[str] | None = None,
    ) -> CarriedSession:
        """Replace the carried transcript with the latest slice's view."""
        carried = [dict(item) for item in messages][-self._max_messages:]
        unknown = [str(item) for item in (unknown_effect_actions or [])][-20:]
        with self._lock:
            previous = self._sessions.get((run_id, intent_id))
            session = CarriedSession(
                intent_id=intent_id,
                messages=carried,
                unknown_effect_actions=unknown or (
                    list(previous.unknown_effect_actions) if previous else []
                ),
                slices_completed=(previous.slices_completed + 1) if previous else 1,
            )
            self._sessions[(run_id, intent_id)] = session
            return session

    def drop(self, run_id: str, intent_id: str) -> None:
        with self._lock:
            self._sessions.pop((run_id, intent_id), None)

    def alias(self, run_id: str, source_key: str, target_key: str) -> None:
        """Key an existing session under a second id.

        A fresh act's session is saved under its decision id (the executor
        does not know the intent id yet); the runner aliases it to the
        intent id once the intent exists, so the next slice's
        ``resume_intent_id`` lookup finds the carried transcript.
        """
        with self._lock:
            session = self._sessions.get((run_id, source_key))
            if session is None:
                return
            self._sessions[(run_id, target_key)] = CarriedSession(
                intent_id=target_key,
                messages=list(session.messages),
                unknown_effect_actions=list(session.unknown_effect_actions),
                slices_completed=session.slices_completed,
            )
