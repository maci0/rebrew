"""Fixtures several test modules share."""

from __future__ import annotations

import dataclasses
import os
import sys
from types import ModuleType
from typing import Any

import pytest
import rich.console
from rich.default_styles import DEFAULT_STYLES
from rich.errors import StyleSyntaxError
from rich.markup import render as _render_markup
from rich.style import Style
lazy from rich.text import Text

_undo_patches = pytest.MonkeyPatch.undo


def _undo_with_copies(self: pytest.MonkeyPatch) -> None:
    """Undo the patches, also in the rebrew modules that took a patched name over from its module.

    ``from rebrew.x import y``, lazy or not, binds ``y`` once. A module that does so while a test
    has ``rebrew.x.y`` patched kept the fake, because pytest restores ``rebrew.x`` only, and every
    later test of the process met it. Which tests those are depends on how
    ``tools/coverage_shards.py`` splits the files. A patched number or text is not followed: a
    module may have an equal one of its own.
    """
    real: dict[tuple[str, str], Any] = {}
    fakes: list[tuple[tuple[str, str], Any]] = []
    for target, name, before in self._setattr:
        if isinstance(target, ModuleType) and target.__name__.partition(".")[0] == "rebrew":
            key = (target.__name__, name)
            if key in real:
                fakes.append((key, before))
            real.setdefault(key, before)
    fakes += [(key, vars(sys.modules[key[0]]).get(key[1])) for key in real if key[0] in sys.modules]
    _undo_patches(self)
    plain = (bool, int, float, str, bytes, tuple, type(None))
    for key, fake in fakes:
        if isinstance(fake, plain) or fake is real[key]:
            continue
        name = key[1]
        for namespace in _namespaces_with(name):
            if namespace.get(name) is fake:
                namespace[name] = real[key]


_modules: list[dict[str, Any]] = []
_modules_key: tuple[int, str, int] = (0, "", 0)
_named: dict[str, list[dict[str, Any]]] = {}


def _namespaces_with(name: str) -> list[dict[str, Any]]:
    """The loaded rebrew modules' namespaces that have *name*, looked up again only after an import.

    An import appends to ``sys.modules``, so its length and last entry change; walking all
    2,000 entries after every test took an eighth of the suite's CPU time.
    """
    global _modules, _modules_key
    last = next(reversed(sys.modules))
    key = (len(sys.modules), last, id(sys.modules[last]))
    if key != _modules_key:
        _modules = [
            vars(module)
            for name, module in list(sys.modules.items())
            if name.partition(".")[0] == "rebrew"
        ]
        _modules_key = key
        _named.clear()
    found = _named.get(name)
    if found is None:
        found = _named[name] = [namespace for namespace in _modules if name in namespace]
    return found


pytest.MonkeyPatch.undo = _undo_with_copies


def _render_markup_strictly(*args: Any, **kwargs: Any) -> Text:
    """Render console markup, and fail on a tag that is no style.

    Rich drops such a tag without a word, so a printed ``[rdi + 4]`` or ``[options]`` loses its
    brackets and what is in them. Text from outside goes through ``untrusted_ident``.
    """
    text = _render_markup(*args, **kwargs)
    for span in text.spans:
        if isinstance(span.style, str) and span.style not in DEFAULT_STYLES:
            try:
                Style.parse(span.style)
            except StyleSyntaxError as exc:
                msg = f"the console drops [{span.style}] from {args[0]!r}: escape the bracket"
                raise AssertionError(msg) from exc
    return text


rich.console.render_markup = _render_markup_strictly  # ty: ignore[invalid-assignment] -- passes every argument on


def pytest_configure(config: pytest.Config) -> None:
    # The machine's git config (commit signing through a program, hooks, an fsmonitor)
    # must not reach the suite's git runs or their outcome; a test that needs a global
    # config sets GIT_CONFIG_GLOBAL itself.
    os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
    config.addinivalue_line(
        "markers", "supervised: the compiling ops answer from their supervised children"
    )


@pytest.fixture
def compiling_ops_in_process(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Answer the compiling ops in the test's own process, where a patch of their internals
    applies (a supervised child is forked from the fork server, which no patch reaches).  A
    test marked ``supervised`` keeps their children (RFC 001 stage (c))."""
    if request.node.get_closest_marker("supervised") is not None:
        return
    from rebrew.ops import COMPILING_OPS, OPS

    for name in COMPILING_OPS:
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], ceilings=None))
