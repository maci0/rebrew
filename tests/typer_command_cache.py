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


def cached_command(app: Any) -> Any:
    """A private copy of *app*'s cached Click tree, for read-only walks.

    ``typer.main.get_command(app)`` rebuilds the composed umbrella (~90 ms)
    on every call; the cache builds it once. ``add_global_options`` mutates
    the tree it is given in place (params, epilog, wrapped ``invoke``), so a
    shared tree would leak its injected flags into a test that expects the
    raw tree. The copy clones each node shallowly (fresh ``params`` list,
    fresh ``commands`` dict) — ~4 ms for 262 nodes — and never the params
    themselves: ``add_global_options`` appends/copies params and retags
    panels on shared objects only on its first pass over a node, which the
    ``_rebrew_global_options`` flag on the copied node governs.
    """
    import copy

    def _clone(command: Any) -> Any:
        cloned = copy.copy(command)
        cloned.__dict__ = dict(command.__dict__)
        cloned.params = list(command.params)
        children = getattr(command, "commands", None)
        if children:
            cloned.commands = {name: _clone(child) for name, child in children.items()}
        return cloned

    return _clone(_cached_command(app))


def fresh_runner() -> Any:
    """A ``click.testing.CliRunner`` that invokes a freshly built tree.

    ``typer.testing.CliRunner.invoke`` rebuilds (and here, caches) the tree
    for a Typer app; invoking the composed umbrella that way shares one
    tree whose subcommands ``VersionedGroup.get_command`` mutates in place
    with injected global options, leaking them into later read-only walks.
    Click's runner on a ``fresh_command`` tree pays one build per invoke
    and mutates only that private tree.
    """
    from click.testing import CliRunner

    return CliRunner()


def fresh_command(app: Any) -> Any:
    """A freshly built Click tree for *app*, bypassing this module's cache."""
    import typer.main

    return typer.main.get_command(app)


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
