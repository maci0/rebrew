"""Shared helper for the cached source-scan tests.

Each scan walks the tree with ``ast.parse`` under ``functools.cache``; the
test that pins "a second call does not parse" counted parses identically in
three files.

Also holds the one cached package-tree walk: several whole-package scans
(``rglob("*.py")`` over ``src/rebrew``) re-walked and re-read the same tree
per test in one process, though the tree is immutable within a run.
"""

from __future__ import annotations

import ast
from functools import cache
from pathlib import Path
from typing import Any, Protocol

lazy import pytest


class _CachedScan[T](Protocol):
    """A zero-argument ``functools.cache`` wrapper."""

    def __call__(self) -> T: ...
    def cache_clear(self) -> None: ...


def assert_scan_parses_once[T](monkeypatch: pytest.MonkeyPatch, scan: _CachedScan[T]) -> None:
    """Clear *scan*'s cache, count parses, assert the second call adds none."""
    scan.cache_clear()
    parses = 0
    real_parse = ast.parse

    def counting(source: str, *args: Any, **kwargs: Any) -> ast.AST:
        nonlocal parses
        parses += 1
        result: ast.AST = real_parse(source, *args, **kwargs)
        return result

    monkeypatch.setattr(ast, "parse", counting)
    first = scan()
    once = parses
    assert once > 0
    assert scan() is first
    assert parses == once


_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE_ROOT = _REPO_ROOT / "src" / "rebrew"


@cache
def package_py_files(root: Path = _PACKAGE_ROOT) -> tuple[Path, ...]:
    """Sorted ``*.py`` under *root* (``__pycache__`` excluded), walked once.

    Pre-filtered scans skip ``ast.parse`` for files whose text lacks their
    needle; callers needing that skip read via :func:`package_py_text`.
    """
    return tuple(path for path in sorted(root.rglob("*.py")) if "__pycache__" not in path.parts)


@cache
def package_py_text(path: Path) -> str:
    """Body of one packaged ``*.py`` file; whole-tree scans read each once."""
    return path.read_text(encoding="utf-8")


@cache
def read_test_file(path: Path) -> str:
    """Body of one ``tests/*.py`` file; whole-tree test scans read each once.

    The collection/gate audits (package metadata, pytest workers, fuzz
    harnesses) each re-read all ~535 test files; in one process the tree
    is immutable between them, so one read serves every audit.
    """
    return path.read_text(encoding="utf-8")
