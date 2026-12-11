"""Build each typer app's click command once per test process.

``typer.testing.CliRunner.invoke`` rebuilds the Click tree every call; one
suite run spent 51 of 592 CPU seconds building 214 apps 2,999 times. A build
is reused while command, group and callback objects keep their identities.
Loaded via pytest ``addopts``.
"""

from __future__ import annotations

import importlib.abc
import importlib.util
import sys
import threading
import weakref
from typing import Any, override

_BUILT: weakref.WeakKeyDictionary[Any, tuple[tuple[Any, ...], Any]] = weakref.WeakKeyDictionary()
_INSTALLED = False
#: ``WeakKeyDictionary`` is not safe for concurrent get/set; CliRunner.invoke
#: can run from worker threads (report pools, ops serve) in the same process.
_CACHE_LOCK = threading.Lock()


def _registrations(app: Any) -> tuple[Any, ...]:
    """The objects a build reads, compared by identity (none define ``__eq__``)."""
    import typer

    return (
        app.info,
        app.registered_callback,
        tuple(app.registered_commands),
        tuple(
            (group, _registrations(group.typer_instance))
            if isinstance(group.typer_instance, typer.Typer)
            else (group, None)
            for group in app.registered_groups
        ),
    )


def _cached_command(app: Any) -> Any:
    import typer.main

    registrations = _registrations(app)
    with _CACHE_LOCK:
        hit = _BUILT.get(app)
        if hit is not None and hit[0] == registrations:
            return hit[1]
    # Build outside the lock: get_command only reads the app, and two threads
    # racing a miss just each pay one build; the store still serializes.
    command = typer.main.get_command(app)
    with _CACHE_LOCK:
        hit = _BUILT.get(app)
        if hit is not None and hit[0] == registrations:
            return hit[1]
        _BUILT[app] = (registrations, command)
    return command


def _patch_typer_testing(testing_mod: Any) -> None:
    global _INSTALLED
    import typer.main

    # typer.testing's private module global is what CliRunner.invoke calls.
    # Install under the cache lock so a concurrent first import cannot observe
    # ``_INSTALLED`` before ``_get_command`` is swapped.
    with _CACHE_LOCK:
        if _INSTALLED:
            return
        testing_globals = vars(testing_mod)
        if testing_globals.get("_get_command") is not typer.main.get_command:
            raise RuntimeError(
                "typer.testing no longer builds commands through typer.main.get_command;"
                " update tests/typer_command_cache.py"
            )
        testing_globals["_get_command"] = _cached_command
        _INSTALLED = True


def _install_typer_hook() -> None:
    loaded = sys.modules.get("typer.testing")
    if loaded is not None:
        _patch_typer_testing(loaded)
        return

    class _TyperCacheFinder(importlib.abc.MetaPathFinder):
        @override
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
            if fullname != "typer.testing":
                return None
            sys.meta_path.remove(self)
            spec = importlib.util.find_spec(fullname)
            if spec is None or spec.loader is None:
                return spec
            orig_loader = spec.loader

            class _WrappingLoader(importlib.abc.Loader):
                @override
                def create_module(self, spec: Any) -> Any:
                    return orig_loader.create_module(spec)

                @override
                def exec_module(self, module: Any) -> None:
                    orig_loader.exec_module(module)
                    _patch_typer_testing(module)

            spec.loader = _WrappingLoader()
            return spec

    with _CACHE_LOCK:
        if not any(type(f).__name__ == "_TyperCacheFinder" for f in sys.meta_path):
            sys.meta_path.insert(0, _TyperCacheFinder())


_install_typer_hook()
