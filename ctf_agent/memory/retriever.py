"""Legacy read-only method readers for explicit integrations.

Normal composition uses the reviewed Hanlin service with independent opt-ins.
These readers never publish methods. Suggestions are not observations about
the current target; the planner must treat them as hypotheses with premises.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..contracts import MemorySuggestion


class NullMemoryReader:
    def search(self, query: str, limit: int = 5) -> list[MemorySuggestion]:
        return []


class JsonlMemoryReader:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.items: list[dict[str, Any]] = []
        if self.path.is_file():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict) and value.get("summary"):
                    self.items.append(value)

    def search(self, query: str, limit: int = 5) -> list[MemorySuggestion]:
        terms = {term.lower() for term in re.findall(r"[\w一-鿿]+", query) if len(term) > 1}
        scored: list[tuple[int, dict[str, Any]]] = []
        for item in self.items:
            text = " ".join(
                str(item.get(key, ""))
                for key in ("summary", "preconditions", "tags", "not_applicable")
            ).lower()
            score = sum(1 for term in terms if term in text)
            if score:
                scored.append((score, item))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        result = []
        for _, item in scored[:limit]:
            result.append(
                MemorySuggestion(
                    summary=str(item.get("summary", "")),
                    preconditions=str(item.get("preconditions", "")),
                    source=str(item.get("source", "")),
                    validated=bool(item.get("validated", False)),
                    not_applicable=str(item.get("not_applicable", "")),
                )
            )
        return result
