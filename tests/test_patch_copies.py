"""``conftest``: undoing a patch reaches the modules that copied the patched name."""

from __future__ import annotations

import sys
from types import ModuleType

import pytest


def _module(monkeypatch: pytest.MonkeyPatch, name: str, **names: object) -> ModuleType:
    module = ModuleType(name)
    vars(module).update(names)
    monkeypatch.setitem(sys.modules, name, module)
    return module


def test_a_module_loaded_under_a_patch_gets_the_real_name_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def real() -> None: ...

    source = _module(monkeypatch, "rebrew.copies_source", load=real, limit=5)
    own = _module(monkeypatch, "rebrew.copies_own", limit=7)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(source, "load", lambda: None)
        first = _module(monkeypatch, "rebrew.copies_first", load=source.load)
        patch.setattr(source, "load", lambda: None)
        second = _module(monkeypatch, "rebrew.copies_second", load=source.load)
        # The value it saves is the copied fake, so its own undo puts the fake back.
        patch.setattr(second, "load", lambda: None)
        patch.setattr(source, "limit", 7)
    assert source.load is first.load is second.load is real
    # An equal number of another module is that module's own.
    assert (source.limit, own.limit) == (5, 7)


def test_the_real_configuration_loader_outlives_a_faked_one() -> None:
    """The case that failed: ``named_snapshot`` first loaded while a test faked ``load_config``."""
    import rebrew.config

    real = rebrew.config.load_config
    kept = sys.modules.pop("rebrew.ops.named_snapshot", None)
    package = sys.modules.get("rebrew.ops")
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr("rebrew.config.load_config", lambda *_: None)
            import rebrew.ops.named_snapshot as loaded

            assert vars(loaded)["load_config"] is not real
        assert vars(loaded)["load_config"] is real
    finally:
        if kept is not None:
            sys.modules["rebrew.ops.named_snapshot"] = kept
            if package is not None:
                package.named_snapshot = kept
