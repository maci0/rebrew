"""Full-suite worker injection. Subsets, coverage, and collection stay serial."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pytest_ansi_env import (
    _selection_paths,
    _warn_missing_test_extras,
    pytest_load_initial_conftests,
)

_ROOT = Path(__file__).resolve().parents[1]
#: Fails a wedged child pytest instead of hanging the suite; a healthy run takes about 2 s.
_CHILD_HANG_BOUND_SECONDS = 120


class _Plugins:
    def __init__(self, present: bool) -> None:
        self.present = present

    def has_plugin(self, name: str) -> bool:
        return self.present and name == "xdist"


def _early(paths: list[str], *, xdist: bool = True) -> Any:
    return SimpleNamespace(
        pluginmanager=_Plugins(xdist),
        known_args_namespace=SimpleNamespace(file_or_dir=paths),
    )


def _quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.delenv("SLIPCOVER_ENABLED", raising=False)


class TestSuiteWorkers:
    def test_bare_run_defaults_the_pinned_make_env(self) -> None:
        """Bare pytest inherits make test's TZ/LC_ALL/epoch defaults.

        The plugin writes them at import with ``setdefault``, so a contributor
        shell on a non-UTC timezone or locale compiles ``__DATE__`` the way CI
        does, while an explicit caller value still wins. A fresh interpreter
        proves both halves: unset names take the pin, preset names survive.
        In-process env cannot prove either (the import already ran, and any
        non-empty value satisfied the old ``== pin or env`` assert).
        """
        source = (_ROOT / "tests" / "pytest_ansi_env.py").read_text(encoding="utf-8")
        assert "os.environ.setdefault(_name, _value)" in source
        pins = (("TZ", "UTC"), ("LC_ALL", "C"), ("SOURCE_DATE_EPOCH", "315532800"))
        for name, value in pins:
            assert f'("{name}", "{value}")' in source
        code = (
            "import os, sys\n"
            f"sys.path.insert(0, {str(_ROOT / 'tests')!r})\n"
            "import pytest_ansi_env\n"
            "print('\\n'.join(os.environ[name] for name in ('TZ', 'LC_ALL', 'SOURCE_DATE_EPOCH')))\n"
        )
        unset = {k: v for k, v in os.environ.items() if k not in dict(pins)}
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=_CHILD_HANG_BOUND_SECONDS,
            env=unset,
            cwd=_ROOT,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == [value for _name, value in pins], result.stdout
        preset = {
            **unset,
            "TZ": "Europe/Warsaw",
            "LC_ALL": "de_DE.UTF-8",
            "SOURCE_DATE_EPOCH": "42",
        }
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=_CHILD_HANG_BOUND_SECONDS,
            env=preset,
            cwd=_ROOT,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == [
            "Europe/Warsaw",
            "de_DE.UTF-8",
            "42",
        ], result.stdout

    def test_unused_cache_home_costs_no_directory(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        cache = Path(os.environ["XDG_CACHE_HOME"])
        assert cache.parent == tmp_path_factory.getbasetemp()
        assert not cache.exists()

    def test_full_suite_injects_auto(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _quiet(monkeypatch)
        args = ["tests/", "-v", "--tb=short"]
        pytest_load_initial_conftests(_early(["tests/"]), None, args)
        assert args == ["-n", "auto", "--dist", "worksteal", "tests/", "-v", "--tb=short"]

    def test_bare_pytest_injects_auto(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _quiet(monkeypatch)
        args = ["-q"]
        pytest_load_initial_conftests(_early([]), None, args)
        assert args == ["-n", "auto", "--dist", "worksteal", "-q"]

    def test_file_node_collect_and_coverage_stay_serial(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _quiet(monkeypatch)
        for paths, args in (
            (["tests/test_core.py"], ["tests/test_core.py", "-q"]),
            (["tests/test_core.py::Test::test_one"], ["tests/test_core.py::Test::test_one"]),
            (["tests/metadata"], ["tests/metadata"]),
            (["tests/"], ["tests/", "--collect-only", "-q"]),
            (["tests/"], ["tests/", "--pdb"]),
            (["tests/"], ["tests/", "-n", "2"]),
            (["tests/"], ["tests/", "-nauto"]),
            (["tests/"], ["tests/", "-p", "no:xdist"]),
        ):
            original = list(args)
            pytest_load_initial_conftests(_early(paths), None, args)
            assert args == original, original

        args = ["tests/", "-q"]
        monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
        pytest_load_initial_conftests(_early(["tests/"]), None, args)
        assert args == ["tests/", "-q"]

        monkeypatch.delenv("PYTEST_XDIST_WORKER")
        monkeypatch.setenv("SLIPCOVER_ENABLED", "1")
        args = ["tests/", "-q"]
        pytest_load_initial_conftests(_early(["tests/"]), None, args)
        assert args == ["tests/", "-q"]

        monkeypatch.delenv("SLIPCOVER_ENABLED")
        args = ["tests/", "-q"]
        pytest_load_initial_conftests(_early(["tests/"], xdist=False), None, args)
        assert args == ["tests/", "-q"]

    def test_full_suite_serial_fallback_is_named(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # No xdist (or a one-CPU host) leaves the full suite serial; the
        # injection used to return silently, so a green serial run read
        # as the parallel full suite. Name the skip; a subset stays quiet.
        import pytest_ansi_env

        _quiet(monkeypatch)
        args = ["tests/", "-q"]
        pytest_load_initial_conftests(_early(["tests/"], xdist=False), None, args)
        assert args == ["tests/", "-q"]
        assert "SKIPPED-xdist:" in capsys.readouterr().out

        monkeypatch.setattr(pytest_ansi_env, "_cpu_count", lambda: 1)
        args = ["tests/", "-q"]
        pytest_load_initial_conftests(_early(["tests/"]), None, args)
        assert args == ["tests/", "-q"]
        assert "SKIPPED-xdist:" in capsys.readouterr().out

        args = ["tests/test_core.py", "-q"]
        pytest_load_initial_conftests(_early(["tests/test_core.py"], xdist=False), None, args)
        assert args == ["tests/test_core.py", "-q"]
        assert capsys.readouterr().out == ""


class TestMissingExtrasWarning:
    """Bare pytest without CI extras never reads as a full green run."""

    def _config(self, paths: list[str]) -> Any:
        return SimpleNamespace(known_args_namespace=SimpleNamespace(file_or_dir=paths))

    def test_full_suite_spellings_warn(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``tests/.`` collected the whole suite but normalized to neither
        # ``tests`` nor ``tests/``, so the full-suite warning and the
        # xdist injection both missed it.
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        monkeypatch.setattr(
            "pytest_ansi_env._missing_extras",
            lambda: [("angr", "'prove' extra (angr)")],
        )
        for paths in ([], ["tests"], ["tests/"], ["tests/."], ["./tests"]):
            capsys.readouterr()
            _warn_missing_test_extras(self._config(paths))
            assert "SKIPPED-tests: full-suite pytest without" in capsys.readouterr().out, paths

    def test_gated_single_file_names_its_skip(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A whole-module importorskip file (test_prove_strings.py) collects
        # zero tests without angr: ``-rs`` shows nothing because no test
        # was collected to skip. The plugin names the gate instead.
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        monkeypatch.setattr(
            "pytest_ansi_env._missing_extras",
            lambda: [
                ("angr", "'prove' extra (angr)"),
                ("resembl", "'similarity' group (resembl)"),
            ],
        )
        _warn_missing_test_extras(self._config(["tests/test_prove_strings.py"]))
        out = capsys.readouterr().out
        assert "SKIPPED-prove:" in out
        assert "SKIPPED-similarity:" not in out
        _warn_missing_test_extras(self._config(["tests/test_scoring.py::TestX"]))
        out = capsys.readouterr().out
        assert "SKIPPED-similarity:" in out
        assert "SKIPPED-prove:" not in out
        # declib gates whole binsync files the same way: name it, or a
        # venv without the binsync extra reads as a full green run.
        monkeypatch.setattr(
            "pytest_ansi_env._missing_extras",
            lambda: [("declib", "'binsync' extra (declib)")],
        )
        _warn_missing_test_extras(self._config(["tests/test_binsync_roundtrip.py"]))
        out = capsys.readouterr().out
        assert "SKIPPED-binsync:" in out
        assert "SKIPPED-prove:" not in out

    def test_binsync_file_names_declib_skip(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``test_binsync_cli.py`` importorskip("declib") at module scope
        # collects zero tests without the extra, so ``-rs`` shows nothing;
        # the plugin names the gate, as it does for prove.
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        monkeypatch.setattr(
            "pytest_ansi_env._missing_extras",
            lambda: [
                ("angr", "'prove' extra (angr)"),
                ("declib", "'binsync' extra (declib)"),
            ],
        )
        _warn_missing_test_extras(self._config(["tests/test_binsync_cli.py"]))
        out = capsys.readouterr().out
        assert "SKIPPED-binsync:" in out
        assert "SKIPPED-prove:" not in out

    def test_unrelated_single_file_stays_silent(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        monkeypatch.setattr(
            "pytest_ansi_env._missing_extras",
            lambda: [("angr", "'prove' extra (angr)")],
        )
        _warn_missing_test_extras(self._config(["tests/test_core.py"]))
        assert capsys.readouterr().out == ""

    def test_selection_paths_normalize_separators(self) -> None:
        assert _selection_paths(self._config(["tests\\test_prove.py"])) == ["tests/test_prove.py"]

    def test_gated_files_match_actual_gates(self) -> None:
        # ``_GATED_FILES`` is hand-copied: a new ``importorskip`` file added
        # without an entry collects zero tests without the extra and ``-rs``
        # stays silent, so a bare run reads as full green while CI (which
        # syncs the extras) runs the file. Derive the expected map from the
        # test sources' gate spellings and require exact equality;
        # ``test_binsync_init`` was listed without any declib gate and
        # named a skip its tests never take. Duplicated dict keys and
        # ``_MISSING_GROUPS`` entries are invisible to equality alone, so
        # it also fails on either: a shadowed entry silently drops the
        # files only the first copy named.
        import re

        import pytest_ansi_env

        source = Path(pytest_ansi_env.__file__).read_text(encoding="utf-8")
        missing_groups = pytest_ansi_env._MISSING_GROUPS
        modules = [module for module, _label, _skip in missing_groups]
        assert len(modules) == len(set(modules)), "duplicate _MISSING_GROUPS module"
        # Each ``_GATED_FILES`` key appears once in source (the dict literal).
        for module in modules:
            count = len(re.findall(rf'(?m)^    "{re.escape(module)}":', source))
            assert count == 1, f"_GATED_FILES repeats {module!r} ({count} keys)"

        probes = {
            module: re.compile(rf'(?:importorskip|find_spec)\(\s*["\']{re.escape(module)}["\']')
            for module in modules
        }
        from tools.coverage_shards import discover_test_files

        expected: dict[str, set[str]] = {module: set() for module in modules}
        for path in discover_test_files(_ROOT / "tests"):
            if path.name == Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8")
            for module, pattern in probes.items():
                if pattern.search(text):
                    expected[module].add(path.stem)
        # ``test_pytest_workers`` / ``test_package_metadata`` mention the
        # gate strings in prose and in ``_warn_missing_test_extras`` mocks;
        # they do not gate their own tests on the extras, so their prose
        # hits name no skip. Drop files whose only hit is prose: a file
        # that references this plugin's map by name is not itself gated.
        for module in modules:
            expected[module].discard("test_pytest_workers")
            expected[module].discard("test_package_metadata")
        actual = {module: set(files) for module, files in pytest_ansi_env._GATED_FILES.items()}
        assert actual == expected, (
            "_GATED_FILES drifted from the test gates; update"
            " tests/pytest_ansi_env.py _GATED_FILES to match:"
            f" expected={ {k: sorted(v) for k, v in expected.items()} }"
            f" actual={ {k: sorted(v) for k, v in actual.items()} }"
        )
        # A whole-module gate on a module absent from ``_MISSING_GROUPS``
        # derives nothing above (the probes only cover listed modules),
        # so it would collect zero tests without its dependency and read
        # as full green — ``test_drift`` on capstone did exactly this.
        # Per-test ``importorskip`` calls inside a body still collect
        # their test and ``-rs`` names them, so only column-0 calls count.
        import ast

        unlisted: set[str] = set()
        listed = set(modules)
        for path in discover_test_files(_ROOT / "tests"):
            if path.name == Path(__file__).name:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in tree.body:
                value: ast.expr | None = None
                if isinstance(node, ast.Expr | ast.Assign | ast.AnnAssign):
                    value = node.value
                if (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Attribute)
                    and value.func.attr == "importorskip"
                    and value.args
                    and isinstance(value.args[0], ast.Constant)
                    and isinstance(value.args[0].value, str)
                    and value.args[0].value.split(".", 1)[0] not in listed
                ):
                    unlisted.add(f"{path.name}: {value.args[0].value}")
        assert not unlisted, (
            "whole-module importorskip gates on modules missing from "
            "_MISSING_GROUPS (add the module there and to _GATED_FILES, "
            f"or move the gate into the test body): {sorted(unlisted)}"
        )


def test_the_frozen_graph_is_released_at_session_end(tmp_path: Path) -> None:
    """A pytest run under the suite's plugins leaves nanobind nothing to report at exit.

    Objects frozen after collection are never collected, not even at interpreter exit, so
    LIEF's nanobind types, functions and any instance collection held were still alive when
    nanobind checked and it printed a "leaked" report after every run (D-engines8-054).
    """
    test_file = tmp_path / "test_holds_lief.py"
    test_file.write_text(
        "import lief\n\nHELD = lief.ELF.ARCH.MIPS\n\n\ndef test_nothing() -> None:\n    pass\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-c",
            str(_ROOT / "pyproject.toml"),
            "--rootdir",
            str(_ROOT),
            str(test_file),
        ],
        capture_output=True,
        text=True,
        timeout=_CHILD_HANG_BOUND_SECONDS,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 passed" in result.stdout, result.stdout
    assert "nanobind: leaked" not in result.stdout + result.stderr, result.stderr
