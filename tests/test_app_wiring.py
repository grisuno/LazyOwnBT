"""Static wiring tests for the legacy cmd2 shell (app.py).

The legacy shell imports heavy optional stacks (RAG, ML), so these tests
inspect its AST instead of importing it. They pin the integration of the
new defensive modules into the interactive CLI.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app.py"


def _tree() -> ast.Module:
    return ast.parse(APP.read_text(encoding="utf-8"))


def _class_methods(name: str) -> set[str]:
    for node in ast.walk(_tree()):
        if isinstance(node, ast.ClassDef) and node.name == name:
            return {child.name for child in node.body if isinstance(child, ast.FunctionDef)}
    return set()


def test_defense_commands_are_registered():
    methods = _class_methods("LazyOwnApp")
    assert {
        "do_auto_loop",
        "do_loop",
        "do_tasks",
        "do_drill",
        "do_detect",
        "do_honeypot",
    } <= methods


def test_defense_category_is_declared():
    names = set()
    for node in _tree().body:
        if isinstance(node, ast.Assign):
            names.update(
                target.id for target in node.targets if isinstance(target, ast.Name)
            )
    assert "defense_loop_category" in names


def test_commands_delegate_to_the_lazyownbt_cli():
    delegated = False
    for node in ast.walk(_tree()):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_run_lazyownbt_cli"
        ):
            delegated = True
            break
    assert delegated


def test_app_no_longer_imports_langchain_community():
    assert "langchain_community" not in APP.read_text(encoding="utf-8")


def test_ai_model_load_captures_version_warning():
    source = APP.read_text(encoding="utf-8")
    assert "catch_warnings" in source
    assert "ai_retrain" in source


def test_style_shim_emits_ansi_not_literal_names():
    source = APP.read_text(encoding="utf-8")
    assert "\\033[" in source
    assert "Style(**kwargs)" not in source
