"""Defer a module wrap to first import, via a one-shot MetaPathFinder.

Shared by the suite plugins that must patch a module the moment it loads
(``pytest_ansi_env``, ``typer_command_cache``, ``reply_paths``): when the
target is already in ``sys.modules`` the wrap runs now; otherwise a finder
intercepts its first import, swaps in a loader that wraps after exec, and
removes itself. The insert runs under the caller's lock so concurrent first
imports cannot stack two finders; the ``finder_name`` check keys the
already-installed probe on this helper's own class.
"""

from __future__ import annotations

import importlib.abc
import importlib.util
import sys
from typing import Any, override
lazy import threading
lazy from collections.abc import Callable


class _WrappingLoader(importlib.abc.Loader):
    def __init__(self, orig_loader: Any, wrap: Callable[[Any], None]) -> None:
        self._orig_loader = orig_loader
        self._wrap = wrap

    @override
    def create_module(self, spec: Any) -> Any:
        return self._orig_loader.create_module(spec)

    @override
    def exec_module(self, module: Any) -> None:
        self._orig_loader.exec_module(module)
        self._wrap(module)


class _OneShotFinder(importlib.abc.MetaPathFinder):
    def __init__(self, fullname: str, wrap: Callable[[Any], None]) -> None:
        self._fullname = fullname
        self._wrap = wrap

    @override
    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
        if fullname != self._fullname:
            return None
        sys.meta_path.remove(self)
        spec = importlib.util.find_spec(fullname)
        if spec is None or spec.loader is None:
            return spec
        spec.loader = _WrappingLoader(spec.loader, self._wrap)
        return spec


def install_import_hook(
    fullname: str,
    wrap: Callable[[Any], None],
    *,
    lock: threading.Lock,
) -> None:
    """Wrap *fullname* now if loaded, else on its first import.

    Callers hold their own plugin state behind *lock*; the wrap callback
    stays responsible for its own installed-flag guard.
    """
    loaded = sys.modules.get(fullname)
    if loaded is not None:
        wrap(loaded)
        return
    with lock:
        if not any(
            isinstance(f, _OneShotFinder) and f._fullname == fullname for f in sys.meta_path
        ):
            sys.meta_path.insert(0, _OneShotFinder(fullname, wrap))
