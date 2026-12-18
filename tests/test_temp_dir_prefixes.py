"""Every shipped sandbox prefix is one the temp-dir sweep can see.

``temp_dirs.sweep_stale_temp_dirs`` removes only entries starting with a
declared prefix; an invented prefix makes sandboxes nothing reclaims. This
module reads the shipped callers, not a hand-copied list, so the suite
enforces the convention.
"""

from __future__ import annotations

import ast
from functools import cache
from pathlib import Path

import pytest
from parse_util import assert_scan_parses_once, package_py_files, package_py_text

from rebrew.compiler.temp_dirs import _TEMP_DIR_PREFIXES

_SRC = Path(__file__).resolve().parent.parent / "src" / "rebrew"

#: ``writable_temp_dir("x")`` and ``make_sandbox_dir("x")``: both the direct
#: callers and the toolchain modules that hand a prefix to
#: :func:`rebrew.compiler.dosbox.make_sandbox_dir`.
_SANDBOX_FACTORIES = frozenset({"writable_temp_dir", "make_sandbox_dir"})


@cache
def _shipped_prefixes() -> set[str]:
    """Return every literal prefix passed to a sandbox factory in ``src/``.

    Cached for the process. Both callers read the same tree, and the suite
    does not rewrite those sources between them.
    """
    found: set[str] = set()
    for path in package_py_files(_SRC):
        source = package_py_text(path)
        if not any(factory in source for factory in _SANDBOX_FACTORIES):
            continue  # no call to a factory; parsing every file dominated the cost
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name not in _SANDBOX_FACTORIES:
                continue
            if (
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                found.add(node.args[0].value)
            for kw in node.keywords:
                if (
                    kw.arg in ("prefix", "sandbox_prefix")
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    found.add(kw.value.value)
    return found


class TestSandboxPrefixSweep:
    def test_prefix_scan_parses_each_file_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A second call does not parse. The count does not move with load."""
        assert_scan_parses_once(monkeypatch, _shipped_prefixes)

    def test_every_shipped_prefix_is_swept(self) -> None:
        """No shipped caller creates a sandbox the sweep cannot reclaim."""
        undeclared = sorted(
            prefix for prefix in _shipped_prefixes() if not prefix.startswith(_TEMP_DIR_PREFIXES)
        )
        assert not undeclared, (
            "these prefixes create sandboxes no sweep can see; add them to "
            f"temp_dirs._TEMP_DIR_PREFIXES: {undeclared}"
        )

    def test_declared_prefixes_are_actually_used(self) -> None:
        """A declared prefix nothing creates is dead weight in the sweep."""
        shipped = _shipped_prefixes()
        unused = sorted(
            declared
            for declared in _TEMP_DIR_PREFIXES
            if not any(shipped_prefix.startswith(declared) for shipped_prefix in shipped)
        )
        assert not unused, f"declared prefixes no shipped caller uses: {unused}"


@pytest.mark.parametrize("prefix", sorted(_TEMP_DIR_PREFIXES))
class TestSweepRemovesEachPrefix:
    def test_abandoned_sandbox_is_removed(self, tmp_path: Path, prefix: str) -> None:
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        stale = tmp_path / f"{prefix}gone"
        stale.mkdir()
        _backdate(stale)
        kept = tmp_path / f"{prefix}fresh"
        kept.mkdir()

        assert sweep_stale_temp_dirs(tmp_path, age_s=60) == [stale]
        assert not stale.exists()
        assert kept.exists()

    def test_foreign_sibling_survives(self, tmp_path: Path, prefix: str) -> None:
        """The sweep stays off dirs it does not own, prefix or not."""
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        foreign = tmp_path / "someone-elses-build"
        foreign.mkdir()
        _backdate(foreign)

        assert sweep_stale_temp_dirs(tmp_path, age_s=60) == []
        assert foreign.exists()


def _backdate(path: Path) -> None:
    """Age *path*'s mtime past any sweep threshold."""
    import os

    old = 0.0
    os.utime(path, (old, old))


class TestCallerSuppliedPrefixes:
    """A per-run scratch root sweeps by the prefix its caller names."""

    def test_recent_empty_subdirectory_keeps_sandbox(self, tmp_path: Path) -> None:
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        sandbox = tmp_path / "rebrew_live"
        work = sandbox / "work"
        (work / "fresh").mkdir(parents=True)
        _backdate(work)
        _backdate(sandbox)

        assert sweep_stale_temp_dirs(tmp_path, age_s=60) == []
        assert (work / "fresh").is_dir()

    @pytest.mark.parametrize("bad_age", [float("nan"), float("inf"), -(10**9)])
    def test_nonfinite_or_negative_age_keeps_fresh_sandbox(
        self, tmp_path: Path, bad_age: float
    ) -> None:
        """NaN/negative thresholds must not sweep live sandboxes.

        NaN makes ``age < threshold`` always False, so a NaN ``age_s``
        swept every directory; a large negative threshold did the same
        past the 1h tolerance floor. Both fall back to the default age.
        """
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        fresh = tmp_path / "rebrew_fresh"
        fresh.mkdir()

        assert sweep_stale_temp_dirs(tmp_path, age_s=bad_age) == []
        assert fresh.is_dir()

    def test_caller_prefix_selects_what_is_removed(self, tmp_path: Path) -> None:
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        stale = tmp_path / "func_a-round1"
        stale.mkdir()
        _backdate(stale)
        foreign = tmp_path / "func_b-round1"
        foreign.mkdir()
        _backdate(foreign)

        assert sweep_stale_temp_dirs(tmp_path, age_s=60, prefixes=("func_a-",)) == [stale]
        assert not stale.exists()
        assert foreign.exists()


class TestSweepSkipsFreshRoots:
    def test_fresh_root_is_kept_without_a_walk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import temp_dirs

        fresh = tmp_path / f"{min(_TEMP_DIR_PREFIXES)}live"
        (fresh / "workdir").mkdir(parents=True)

        def _refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("walked a sandbox whose root is fresh")

        monkeypatch.setattr(temp_dirs, "_newest_mtime", _refuse)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path, age_s=60) == []
        assert fresh.exists()
