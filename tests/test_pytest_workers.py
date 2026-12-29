"""Full-suite worker injection. Subsets, coverage, and collection stay serial."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import fork_workers
import pytest
from parse_util import read_test_file
from pytest_ansi_env import (
    _selection_paths,
    _warn_missing_test_extras,
    pytest_configure,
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


def _quiet(monkeypatch: pytest.MonkeyPatch, *, fork: bool = False) -> None:
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.delenv("SLIPCOVER_ENABLED", raising=False)
    monkeypatch.setattr("fork_workers.supported", lambda: fork)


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

    def test_full_suite_injects_two_workers_past_the_cpus(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import pytest_ansi_env

        _quiet(monkeypatch)
        monkeypatch.setattr(pytest_ansi_env, "_cpu_count", lambda: 2)
        args = ["tests/", "-v", "--tb=short"]
        pytest_load_initial_conftests(_early(["tests/"]), None, args)
        assert args == [
            "-n",
            "4",
            "--dist",
            "worksteal",
            "tests/",
            "-v",
            "--tb=short",
        ]

    def test_forking_hosts_collect_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pytest_ansi_env

        _quiet(monkeypatch, fork=True)
        monkeypatch.setattr(pytest_ansi_env, "_cpu_count", lambda: 2)
        args = ["tests/", "-v"]
        pytest_load_initial_conftests(_early(["tests/"], xdist=False), None, args)
        assert args == ["--fork-workers", "4", "tests/", "-v"]
        for explicit in (["-n", "2"], ["--fork-workers", "3"], ["--fork-workers=3"], ["--co"]):
            args = ["tests/", *explicit]
            pytest_load_initial_conftests(_early(["tests/"]), None, args)
            assert args == ["tests/", *explicit]

    def test_bare_pytest_injects_workers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pytest_ansi_env

        _quiet(monkeypatch)
        monkeypatch.setattr(pytest_ansi_env, "_cpu_count", lambda: 8)
        args = ["-q"]
        pytest_load_initial_conftests(_early([]), None, args)
        assert args == ["-n", "10", "--dist", "worksteal", "-q"]

    def test_unknown_cpu_count_falls_back_to_auto(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pytest_ansi_env

        _quiet(monkeypatch)
        monkeypatch.setattr(pytest_ansi_env, "_cpu_count", lambda: 0)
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
        # No xdist (or one CPU) leaves the full suite serial; name the skip so
        # a green serial run does not read as parallel. A subset stays quiet.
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


class TestOptimizedRefusal:
    """``python -O`` refuses test runs but not a collect-only listing."""

    def _run_child(self, *args: str) -> Any:
        env = {k: v for k, v in os.environ.items() if k != "PYTEST_XDIST_WORKER"}
        return subprocess.run(
            [
                sys.executable,
                "-O",
                "-m",
                "pytest",
                "tests/test_package_metadata.py::TestDeclaredScripts::test_only_unified_cli_is_installed",
                "-q",
                "-p",
                "no:xdist",
                "-p",
                "no:slipcover",
                "-p",
                "no:cacheprovider",
                *args,
            ],
            env=env,
            cwd=_ROOT,
            capture_output=True,
            text=True,
            timeout=_CHILD_HANG_BOUND_SECONDS,
            check=False,
        )

    def test_optimized_run_refused(self) -> None:
        result = self._run_child()
        assert result.returncode == 2, result.stdout + result.stderr
        assert "refusing to run tests under python -O" in result.stdout + result.stderr

    def test_collect_only_spellings_allowed_under_optimized(self) -> None:
        # Pytest accepts --collectonly/--collect-only/--co for the same
        # listing; the old argv scan refused the alias spellings while
        # allowing only the literal ``--collect-only``.
        for spelling in ("--collectonly", "--collect-only", "--co"):
            result = self._run_child(spelling)
            assert result.returncode == 0, (spelling, result.stdout, result.stderr)
            assert "1 test collected" in result.stdout + result.stderr, spelling

    def test_configure_reads_parsed_collectonly(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Unit pin: pytest_configure consults the parsed namespace, so a
        # future pytest alias needs no plugin edit.
        import pytest_ansi_env

        class _Cfg:
            known_args_namespace = SimpleNamespace(collectonly=True, file_or_dir=[])

        # ``sys.flags`` is read-only; point the plugin's ``sys`` import at a
        # namespace carrying every attribute the import machinery reads.
        import sys as _real_sys
        import types

        fake = types.SimpleNamespace(
            **{
                name: getattr(_real_sys.flags, name)
                for name in dir(_real_sys.flags)
                if not name.startswith("_")
            }
        )
        fake.optimize = 1
        monkeypatch.setattr("pytest_ansi_env.sys", fake, raising=False)
        pytest_configure(_Cfg())  # type: ignore[arg-type]
        assert {"--collectonly", "--collect-only", "--co"} <= pytest_ansi_env._SERIAL_FLAGS


class TestMissingExtrasWarning:
    """Bare pytest without CI extras never reads as a full green run."""

    def _config(self, paths: list[str]) -> Any:
        return SimpleNamespace(known_args_namespace=SimpleNamespace(file_or_dir=paths))

    def test_full_suite_spellings_warn(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``tests/.`` collected the whole suite but normalized to neither
        # ``tests`` nor ``tests/``, so the full-suite warning and the
        # worker injection both missed it.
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
        # zero tests without angr, so ``-rs`` shows nothing; the plugin names
        # the gate.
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
        # ``test_binsync_cli.py``'s module-scope importorskip("declib")
        # collects zero tests without the extra; the plugin names the gate.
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
        # ``_GATED_FILES`` is hand-copied: an unlisted ``importorskip`` file
        # collects zero tests without the extra and ``-rs`` stays silent, so a
        # bare run reads as full green while CI (with extras) runs it. Derive
        # the expected map from the sources' gate spellings and require
        # equality (``test_binsync_init`` was listed with no declib gate).
        # Equality misses duplicate dict keys and ``_MISSING_GROUPS`` entries,
        # so fail on those too: a shadowed entry drops the first copy's files.
        import re

        import pytest_ansi_env

        source = Path(pytest_ansi_env.__file__).read_text(encoding="utf-8")
        missing_groups = pytest_ansi_env._MISSING_GROUPS
        modules = [module for module, _label, _skip in missing_groups]
        assert len(modules) == len(set(modules)), "duplicate _MISSING_GROUPS module"
        # Each ``_GATED_FILES`` key appears once in source (the dict literal).
        # One combined scan; a pattern per module rescanned the source once
        # per gated module.
        key_probe = re.compile(
            r'(?m)^    "(' + "|".join(re.escape(module) for module in modules) + r')":'
        )
        counts: dict[str, int] = dict.fromkeys(modules, 0)
        for module in key_probe.findall(source):
            counts[module] += 1
        for module, count in counts.items():
            assert count == 1, f"_GATED_FILES repeats {module!r} ({count} keys)"

        # One combined probe: a regex search per module rescaned every test
        # file once per gated module. Group 1 names the module found.
        probe = re.compile(
            r'(?:importorskip|find_spec)\(\s*["\']('
            + "|".join(re.escape(module) for module in modules)
            + r')["\']'
        )
        from tools.coverage_shards import discover_test_files

        expected: dict[str, set[str]] = {module: set() for module in modules}
        # One pass per file: the gated scan, plus the ast.parse below only for
        # files that mention importorskip at all (the column-0 check needs a
        # tree; parsing the whole directory for the rare gated file is the
        # old two-pass shape).
        import ast

        unlisted: set[str] = set()
        listed = set(modules)
        for path in discover_test_files(_ROOT / "tests"):
            if path.name == Path(__file__).name:
                continue
            text = read_test_file(path)
            for module in probe.findall(text):
                expected[module].add(path.stem)
            if "importorskip" not in text:
                continue
            tree = ast.parse(text, filename=str(path))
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
        # ``test_pytest_workers`` / ``test_package_metadata`` mention the gate
        # strings in prose and ``_warn_missing_test_extras`` mocks but gate
        # nothing; drop them.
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
        # The probes cover only listed modules, so a whole-module gate on a
        # module absent from ``_MISSING_GROUPS`` collects zero tests without
        # it and reads as full green (``test_drift`` on capstone did). Only
        # column-0 calls count: a per-test ``importorskip`` still collects its
        # test and ``-rs`` names it.
        assert not unlisted, (
            "whole-module importorskip gates on modules missing from "
            "_MISSING_GROUPS (add the module there and to _GATED_FILES, "
            f"or move the gate into the test body): {sorted(unlisted)}"
        )


def test_junit_records_carry_build_mode(tmp_path: Path) -> None:
    """Every junit record names its build mode for later shard balancing.

    ``coverage_shards.recorded_weights`` runs in a later standard-mode
    process over records this suite wrote; unstamped or ``-O`` times
    must not balance those shards. The session stamp in
    ``pytest_ansi_env`` is what puts ``build_mode`` on the testsuite.
    """
    test_file = tmp_path / "test_stamp.py"
    test_file.write_text("def test_nothing() -> None:\n    pass\n", encoding="utf-8")
    record = tmp_path / "junit.xml"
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
            f"--junitxml={record}",
            str(test_file),
        ],
        capture_output=True,
        text=True,
        timeout=_CHILD_HANG_BOUND_SECONDS,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert '<property name="build_mode" value="standard" />' in record.read_text(encoding="utf-8")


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


def _suite(root: Path, body: str, *args: str) -> subprocess.CompletedProcess[str]:
    """A child full-suite run under the suite's config over one test file holding *body*."""
    (root / "tests").mkdir()
    (root / "tests" / "test_one.py").write_text(body, encoding="utf-8")
    env = {
        name: value
        for name, value in os.environ.items()
        if name not in {"PYTEST_XDIST_WORKER", "PYTEST_XDIST_TESTRUNUID", "SLIPCOVER_ENABLED"}
    }
    # Two CPUs, so the injection starts four workers instead of one per host CPU plus two.
    env["PYTHON_CPU_COUNT"] = "2"
    return subprocess.run(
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
            *args,
            "tests",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=_CHILD_HANG_BOUND_SECONDS,
        check=False,
    )


@pytest.mark.skipif(not fork_workers.supported(), reason="forked workers are Linux-only")
def test_forked_workers_report_like_a_serial_run(tmp_path: Path) -> None:
    """The injected arguments parse, and results, skips, output, warnings and crashes come back.

    One run covers them because each child pytest costs a second of start-up.
    """
    record = tmp_path / "junit.xml"
    result = _suite(
        tmp_path,
        """
import os, signal, warnings
import pytest

COLLECTED_BY = os.getpid()

@pytest.fixture(scope="session")
def worker():
    yield os.environ["PYTEST_XDIST_WORKER"]

@pytest.mark.parametrize("number", range(40))
def test_shares_the_collection(number, worker, tmp_path):
    assert os.getppid() == COLLECTED_BY
    assert f"popen-{worker}" in str(tmp_path)

def test_prints_and_fails():
    print("printed by the worker")
    assert 1 == 2, "compared in the worker"

def test_skips():
    pytest.skip("skipped in the worker")

def test_warns():
    warnings.warn("warned in the worker", RuntimeWarning)

def test_kills_its_worker():
    os.kill(os.getpid(), signal.SIGKILL)

def test_after_the_crash():
    pass
""",
        f"--junitxml={record}",
    )
    out = result.stdout
    assert result.returncode == 1, out + result.stderr
    assert "2 failed, 42 passed, 1 skipped, 1 warning" in out, out
    assert "printed by the worker" in out, out
    assert "compared in the worker" in out, out
    assert "skipped in the worker" in out, out
    assert "RuntimeWarning: warned in the worker" in out, out
    assert "died (signal SIGKILL) while running" in out, out
    xml = record.read_text(encoding="utf-8")
    assert xml.count("<testcase ") == 45
    assert '<property name="build_mode" value="standard" />' in xml


@pytest.mark.skipif(not fork_workers.supported(), reason="forked workers are Linux-only")
def test_forked_workers_stop_at_maxfail(tmp_path: Path) -> None:
    result = _suite(
        tmp_path,
        "import pytest\n\n\n@pytest.mark.parametrize('n', range(400))\n"
        "def test_fails(n):\n    assert False\n",
        "--maxfail=1",
        "--tb=no",
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "stopping after 1 failures" in result.stdout, result.stdout
    assert "\n1 failed in" in result.stdout, result.stdout
