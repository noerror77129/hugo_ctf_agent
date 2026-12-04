"""Generic, read-only methodology skills.

Skills are plain Markdown files with a small YAML-like frontmatter.  They are
selected deterministically from the challenge profile, observed technologies,
stage and goal text, then injected as short hints or loaded on demand through
the ``knowledge`` tool.  They contain no challenge-specific endpoints, keys,
credentials or flags.
"""

from .registry import (
    Skill,
    SkillRegistry,
    get_default_registry,
    get_kb,
    list_kb_names,
    render_skill_hint,
    search_kb,
)

__all__ = [
    "Skill",
    "SkillRegistry",
    "get_default_registry",
    "get_kb",
    "list_kb_names",
    "render_skill_hint",
    "search_kb",
]
