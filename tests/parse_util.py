"""Shared helper for the cached source-scan tests.

Each scan walks the tree with ``ast.parse`` under ``functools.cache``; the
test that pins "a second call does not parse" counted parses identically in
three files.
"""

from __future__ import annotations

import ast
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
