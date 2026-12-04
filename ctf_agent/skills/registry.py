"""Deterministic skill selection and generic knowledge retrieval."""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

SKILL_ROOT = Path(__file__).resolve().parent
KB_ROOT = SKILL_ROOT.parents[1] / "kb"
MAX_SKILL_BODY = 8000
MAX_HINT_CHARS = 1200

_PROFILE_DEFAULTS = {
    "web": "web-surface",
    "android": "android-reverse",
    "pwn": "pwn-remote",
    "rev": "source-audit",
    "crypto": "crypto-classic",
    "misc": "misc-forensics",
    "sandbox": "sandbox-escape",
    "cloud": "cloud-iam-storage",
    "ai": "ai-app-security",
    "blockchain": "blockchain-contract",
}

_CATEGORY_PREFIX = {
    "web": "web",
    "android": "android",
    "pwn": "pwn",
    "rev": "source",
    "crypto": "crypto",
    "misc": "misc",
    "sandbox": "sandbox",
    "cloud": "cloud",
    "ai": "ai",
    "blockchain": "blockchain",
}

_WORD_RE = re.compile(r"[A-Za-z0-9_]{2,}|[一-鿿]{2,}")
_CJK_RE = re.compile(r"^[一-鿿]+$")
_SAFE_KB_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def _extract_query_terms(query: str) -> list[str]:
    """Extract normalized ASCII tokens and CJK terms (with 2-gram fallback for long CJK phrases)."""
    raw_terms = [t.lower() for t in _WORD_RE.findall(str(query or ""))]
    out: list[str] = []
    seen: set[str] = set()
    for term in raw_terms:
        if term not in seen:
            seen.add(term)
            out.append(term)
        if _CJK_RE.match(term) and len(term) >= 4:
            for i in range(0, len(term) - 1):
                bg = term[i : i + 2]
                if bg not in seen:
                    seen.add(bg)
                    out.append(bg)
                if len(out) >= 12:
                    return out
        if len(out) >= 12:
            return out
    return out


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    triggers: tuple[str, ...] = ()
    tech: tuple[str, ...] = ()
    stages: tuple[str, ...] = ()
    priority: int = 50
    body: str = ""
    path: str = ""

    def summary(self) -> str:
        return f"{self.name}: {self.description}"[:240]


def _split_list(value: str) -> tuple[str, ...]:
    return tuple(
        item.strip().lower()
        for item in re.split(r"[,;，；]", value or "")
        if item.strip()
    )


def _parse_skill(path: Path) -> Skill | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    meta: dict[str, str] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            frontmatter = parts[1]
            body = parts[2].lstrip("\n")
            for line in frontmatter.splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                key = key.strip().lower()
                if key:
                    meta[key] = value.strip()
    name = meta.get("name") or path.stem
    description = meta.get("description") or ""
    if not description:
        # Use the first non-heading line as a fallback description.
        for line in body.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                description = stripped[:200]
                break
    try:
        priority = int(meta.get("priority") or 50)
    except ValueError:
        priority = 50
    return Skill(
        name=name[:80],
        description=description[:240],
        triggers=_split_list(meta.get("triggers", "")),
        tech=_split_list(meta.get("tech", "")),
        stages=_split_list(meta.get("stages", "")),
        priority=max(0, min(100, priority)),
        body=body[:MAX_SKILL_BODY],
        path=str(path),
    )


class SkillRegistry:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root else SKILL_ROOT
        self._skills: dict[str, Skill] = {}
        for path in sorted(self.root.rglob("*.md")):
            if path.name.lower() == "readme.md":
                continue
            skill = _parse_skill(path)
            if skill and skill.name:
                self._skills[skill.name] = skill

    def names(self) -> list[str]:
        return sorted(self._skills)

    def get(self, name: str) -> Skill | None:
        text = str(name or "").strip()
        if text in self._skills:
            return self._skills[text]
        lower = text.lower()
        for skill in self._skills.values():
            if skill.name.lower() == lower:
                return skill
        return None

    def select(
        self,
        *,
        profile: str = "",
        technologies: Iterable[str] = (),
        goal: str = "",
        stage: str = "",
        limit: int = 2,
        vuln_classes: Iterable[str] = (),
        role: str = "",
        fingerprints: Iterable[str] = (),
    ) -> list[Skill]:
        category = str(profile or "").split("/", 1)[0].strip().lower()
        tech_text = " ".join(str(item).lower() for item in technologies or ())
        tech_text += " " + " ".join(str(item).lower() for item in fingerprints or ())
        goal_text = str(goal or "").lower()
        stage_text = str(stage or "").lower()
        role_text = str(role or "").strip().lower()
        class_terms = [str(item).lower() for item in vuln_classes or () if str(item).strip()]
        scored: list[tuple[float, Skill]] = []
        for skill in self._skills.values():
            score = skill.priority / 100.0
            prefix = skill.name.split("-", 1)[0].lower()
            expected = _CATEGORY_PREFIX.get(category, "")
            if expected and prefix == expected:
                score += 3.0
            if category == "rev" and skill.name == "source-audit":
                score += 1.0
            for trigger in skill.triggers:
                if trigger and trigger in goal_text:
                    score += 1.5
                if trigger and trigger in tech_text:
                    score += 1.0
            for tech in skill.tech:
                if tech and tech in tech_text:
                    score += 1.5
            if stage_text and stage_text in skill.stages:
                score += 1.0
            for term in class_terms:
                if term and (term in skill.name.lower() or any(term in t for t in skill.triggers)):
                    score += 2.5
            if role_text:
                if role_text == "chain_pivot":
                    score += 3.0 if skill.name.startswith("chain-") else -1.0
                elif role_text in {"recon_web", "recon_whitebox", "recon_offline"}:
                    if skill.name in {"web-surface", "web-spa-dom-graphql", "source-audit", "web-framework"}:
                        score += 2.0
                elif role_text == "exploit_binary":
                    score += 3.0 if skill.name == "pwn-remote" else -0.5
                elif role_text in {"exploit_web", "synthesis_deep"}:
                    score += 0.5 if skill.name.startswith("web-") else 0.0
            scored.append((score, skill))
        scored.sort(key=lambda item: (-item[0], item[1].name))
        selected = [skill for score, skill in scored if score >= 1.0][: max(1, limit)]
        if selected:
            return selected
        fallback_name = _PROFILE_DEFAULTS.get(category)
        fallback = self.get(fallback_name) if fallback_name else None
        return [fallback] if fallback else []

    def search(self, query: str, *, limit: int = 5) -> list[dict[str, str]]:
        terms = _extract_query_terms(query)
        if not terms:
            return []
        results: list[tuple[int, dict[str, str]]] = []
        for skill in self._skills.values():
            title_blob = f"{skill.name} {skill.description} {' '.join(skill.triggers)} {' '.join(skill.tech)}".lower()
            body_blob = skill.body.lower()
            score = 0
            for term in terms:
                if term in title_blob:
                    score += 2
                elif term in body_blob:
                    score += 1
            if score:
                snippet = _snippet(skill.body, terms)
                results.append(
                    (
                        score,
                        {
                            "name": skill.name,
                            "description": skill.description,
                            "snippet": snippet,
                            "path": skill.path,
                            "kind": "skill",
                        },
                    )
                )
        for kb_score, item in _search_kb_scored(query, limit=max(5, limit)):
            results.append((kb_score, item))
        results.sort(key=lambda item: (-item[0], item[1]["name"]))
        return [item for _score, item in results[: max(1, limit)]]


def _snippet(body: str, terms: list[str], *, max_chars: int = 220) -> str:
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    best = ""
    best_hits = 0
    for line in lines:
        lower = line.lower()
        hits = sum(1 for term in terms if term in lower)
        if hits > best_hits:
            best, best_hits = line, hits
    if not best:
        best = next((line for line in lines if not line.startswith("#")), "")
    return best[:max_chars]


def _first_steps(body: str, limit: int = 3) -> list[str]:
    steps: list[str] = []
    in_steps = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("##"):
            in_steps = any(
                word in stripped.lower()
                for word in ("step", "check", "步骤", "快速", "方法", "playbook")
            )
            continue
        if in_steps and stripped.startswith(("- ", "* ", "1.", "2.", "3.", "4.")):
            steps.append(stripped[:180])
            if len(steps) >= limit:
                break
    return steps


def render_skill_hint(skills: Iterable[Skill], *, max_chars: int = MAX_HINT_CHARS) -> str:
    items = list(skills)
    if not items:
        return ""
    lines = ["== 适用方法技能（通用方法论，不是题目答案；可用 knowledge 工具加载全文）=="]
    for skill in items:
        lines.append(f"- {skill.name}: {skill.description}")
        steps = _first_steps(skill.body, limit=2)
        for step in steps:
            lines.append(f"  {step}")
        lines.append(f"  加载: knowledge(action=\"skill\", name=\"{skill.name}\")")
    text = "\n".join(lines)
    if len(text) <= max_chars:
        return text
    return text[: max(0, max_chars - 1)] + "…"


def list_kb_names() -> list[str]:
    root = KB_ROOT
    if not root.is_dir():
        return []
    return sorted(
        path.stem
        for path in root.rglob("*.md")
        if path.name.lower() != "readme.md"
    )


def get_kb(name: str) -> dict[str, str] | None:
    """Safely load a generic KB quick-reference card by stem name."""
    raw = str(name or "").strip()
    if raw.lower().endswith(".md"):
        raw = raw[:-3]
    if not raw or not _SAFE_KB_NAME_RE.match(raw) or ".." in raw:
        return None
    root = KB_ROOT
    if not root.is_dir():
        return None
    target_lower = raw.lower()
    for path in sorted(root.rglob("*.md")):
        if path.name.lower() == "readme.md":
            continue
        if path.stem.lower() != target_lower:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        title = path.stem
        for line in text.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                break
        return {
            "name": path.stem,
            "description": title[:240],
            "content": text[:MAX_SKILL_BODY],
            "path": str(path),
            "kind": "kb",
        }
    return None


def _search_kb_scored(query: str, *, limit: int = 5) -> list[tuple[int, dict[str, str]]]:
    root = KB_ROOT
    if not root.is_dir():
        return []
    terms = _extract_query_terms(query)
    if not terms:
        return []
    results: list[tuple[int, dict[str, str]]] = []
    for path in sorted(root.rglob("*.md")):
        if path.name.lower() == "readme.md":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        title = path.stem
        tags_line = ""
        for line in lines[:5]:
            if line.startswith("# "):
                title = line[2:].strip()
            elif line.lower().startswith("tags:"):
                tags_line = line[5:].strip()
        header_blob = f"{path.stem} {title} {tags_line}".lower()
        body_blob = text.lower()
        score = 0
        for term in terms:
            if term in header_blob:
                score += 2
            elif term in body_blob:
                score += 1
        if not score:
            continue
        results.append(
            (
                score,
                {
                    "name": path.stem,
                    "description": title,
                    "snippet": _snippet(text, terms),
                    "path": str(path),
                    "kind": "kb",
                },
            )
        )
    results.sort(key=lambda item: (-item[0], item[1]["name"]))
    return results[: max(1, limit)]


def search_kb(query: str, *, limit: int = 5) -> list[dict[str, str]]:
    return [item for _score, item in _search_kb_scored(query, limit=limit)]


@lru_cache(maxsize=1)
def get_default_registry() -> SkillRegistry:
    return SkillRegistry()
