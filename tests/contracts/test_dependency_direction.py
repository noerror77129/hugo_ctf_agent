"""Keep the trust boundaries from eroding through convenience imports."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2] / "ctf_agent"

FORBIDDEN = {
    "tools": {"blackboard", "core", "models", "platform", "executor", "policy"},
    "policy": {"tools", "core", "models", "platform", "executor", "blackboard"},
    "memory": {"blackboard", "core", "tools", "models", "platform", "executor", "policy"},
    "executor": {"blackboard", "tools", "models", "platform", "core"},
    "core": {"tools", "models", "platform", "executor"},
}


def _imports(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    result: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or ""))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                result.append((0, alias.name))
    return result


@pytest.mark.parametrize("package", sorted(FORBIDDEN))
def test_forbidden_imports(package: str):
    base = ROOT / package
    forbidden = FORBIDDEN[package]
    for path in base.rglob("*.py"):
        for level, module in _imports(path):
            if level >= 1:
                # `from ..blackboard...` inside ctf_agent/<package>
                first = module.split(".", 1)[0]
                if first in forbidden:
                    raise AssertionError(
                        f"{path.relative_to(ROOT)} imports forbidden module {module}"
                    )
            else:
                if module.startswith("ctf_agent."):
                    first = module.split(".", 1)[1].split(".", 1)[0]
                    if first in forbidden:
                        raise AssertionError(
                            f"{path.relative_to(ROOT)} imports forbidden module {module}"
                        )


def test_tools_do_not_import_blackboard_or_platform():
    for path in (ROOT / "tools").rglob("*.py"):
        for _, module in _imports(path):
            assert "blackboard" not in module, f"{path} imports {module}"
            assert "platform" not in module, f"{path} imports {module}"
