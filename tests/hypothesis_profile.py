"""Pytest plugin: the suite's hypothesis settings, with wall time taken out of every verdict.

The suite runs on shared, loaded hosts, where hypothesis's per-example ``deadline`` and its
``too_slow`` health check (input generation timed against wall clock) pass or fail by the
neighbours' load, not by the code.  Example counts stay what each test sets.

Defers importing ``hypothesis`` until a test actually imports it (~330 ms saved on every
non-Hypothesis pytest process) while registering and loading the ``rebrew`` profile before
any test or ``@given`` decorator runs.

Collects young garbage less often while a property runs: the engine's live test-case tree
makes every pass traverse it again, for little garbage.
"""

from __future__ import annotations

import gc
import importlib.abc
import importlib.util
import os
import sys
import threading
from typing import TYPE_CHECKING, Any, override

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator

#: Allocations between young collections inside a property (the suite's default is 20,000).
_PROPERTY_GC_THRESHOLD = 200_000

_CONFIGURED = False
#: Concurrent first imports must not each ``register_profile`` / ``load_profile``.
_CONFIGURE_LOCK = threading.Lock()


def _configure_hypothesis(hypothesis: Any) -> None:
    global _CONFIGURED
    with _CONFIGURE_LOCK:
        if _CONFIGURED:
            return
        # ``REBREW_HYPOTHESIS_SEED`` (any value) pins every property run to
        # hypothesis's derandomized sequence: a failing run replays
        # byte-for-byte from that one env seed, instead of drawing fresh OS
        # entropy per process (the default) whose only record is the
        # gitignored ``.hypothesis`` database on the machine that failed.
        # ``--hypothesis-seed N`` still wins per-invocation when given.
        hypothesis.settings.register_profile(
            "rebrew",
            deadline=None,
            derandomize=bool(os.environ.get("REBREW_HYPOTHESIS_SEED")),
            suppress_health_check=[hypothesis.HealthCheck.too_slow],
        )
        hypothesis.settings.load_profile("rebrew")
        _CONFIGURED = True


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> Generator[None, object, object]:
    """Raise the young GC threshold for one property, then restore it."""
    if not getattr(pyfuncitem.obj, "is_hypothesis_test", False):
        return (yield)
    before = gc.get_threshold()
    gc.set_threshold(_PROPERTY_GC_THRESHOLD, *before[1:])
    try:
        return (yield)
    finally:
        gc.set_threshold(*before)


def _install_hook() -> None:
    loaded = sys.modules.get("hypothesis")
    if loaded is not None:
        _configure_hypothesis(loaded)
        return

    class _HypothesisProfileFinder(importlib.abc.MetaPathFinder):
        @override
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
            if fullname != "hypothesis":
                return None
            sys.meta_path.remove(self)
            spec = importlib.util.find_spec(fullname)
            if spec is None or spec.loader is None:
                return spec
            orig_loader = spec.loader

            class _ProfileLoader(importlib.abc.Loader):
                @override
                def create_module(self, spec: Any) -> Any:
                    return orig_loader.create_module(spec)

                @override
                def exec_module(self, module: Any) -> None:
                    orig_loader.exec_module(module)
                    _configure_hypothesis(module)

            spec.loader = _ProfileLoader()
            return spec

    with _CONFIGURE_LOCK:
        if not any(type(f).__name__ == "_HypothesisProfileFinder" for f in sys.meta_path):
            sys.meta_path.insert(0, _HypothesisProfileFinder())


_install_hook()
