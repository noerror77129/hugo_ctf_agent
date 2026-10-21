"""Narrow context passed to tool plugins.

It deliberately exposes no database, model gateway, platform client or secret.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .contracts import Scope
from .interfaces import ArtifactReader, ArtifactSink, ScopeChecker


@dataclass
class ToolContext:
    run_id: str
    instance_id: str
    scope: Scope
    scope_checker: ScopeChecker
    artifact_sink: ArtifactSink
    artifact_reader: ArtifactReader
    logger: logging.Logger
    cancel_event: threading.Event | None = None
    deadline_monotonic: float | None = None
    cookie_jar: Any | None = None
    options: dict[str, Any] = field(default_factory=dict)

    def should_cancel(self) -> bool:
        return bool(self.cancel_event and self.cancel_event.is_set())

    def remaining_seconds(self) -> float | None:
        if self.deadline_monotonic is None:
            return None
        return max(0.0, self.deadline_monotonic - time.monotonic())

