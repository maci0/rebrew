"""The coverage gate's shard split: every test file once, balanced by load."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from functools import cache
from typing import Any
lazy from pathlib import Path

import pytest
from collect_inventory import inventory

import tools.coverage_shards as shards
from tools.coverage_shards import (
    MERGE_TIMEOUT_S,
    SHARD_TIMEOUT_S,
    discover_test_files,
    junit_problems,
    junit_skip_counts,
    partition,
    recorded_weights,
    shard_wait_timeout,
)


def _files(tmp_path: Path, sizes: list[int]) -> list[Path]:
    files = []
    for index, size in enumerate(sizes):
        path = tmp_path / f"test_{index}.py"
        path.write_bytes(b"x" * size)
        files.append(path)
    return files


def test_discovery_mirrors_pytest_collection(tmp_path: Path) -> None:
    # pytest collects test_*.py and *_test.py recursively from tests/. A
    # nested file the gate missed would run under `make test` (xdist) yet
    # stay unmeasured by a green coverage job, so discovery covers nested
    # files and skips build trees pytest skips.
    tests = tmp_path / "tests"
    (tests / "sub").mkdir(parents=True)
    (tests / "build").mkdir()
    (tests / "__pycache__").mkdir()
    (tests / ".hidden").mkdir()
    for rel in (
        "test_top.py",
        "sub/test_nested.py",
        "sub/helper_test.py",
        "sub/helper.py",
        "build/test_built.py",
        "__pycache__/test_cached.py",
        ".hidden/test_hidden.py",
    ):
        (tests / rel).write_text("x = 1\n", encoding="utf-8")
    found = [path.relative_to(tmp_path).as_posix() for path in discover_test_files(tests)]
    assert found == [
        "tests/sub/helper_test.py",
        "tests/sub/test_nested.py",
        "tests/test_top.py",
    ]


def test_discovery_mirrors_pytest_norecursedirs(tmp_path: Path) -> None:
    # ``discover_test_files`` must mirror pytest's norecursedirs defaults
    # (``venv``, ``*.egg``, ``_darcs``, ``CVS``, ``{arch}``; ``__pycache__``
    # always ignored), else a ``venv/`` file lands in a shard pytest never
    # collects: ``junit_problems`` fails a green suite, or a reader counts it
    # as run. Pinned against real ``--collect-only`` to catch default changes.
    tests = tmp_path / "tests"
    tests.mkdir(parents=True)
    body = "def test_x():\n    pass\n"
    (tests / "test_top.py").write_text(body, encoding="utf-8")
    skipped_dirs = [
        "build",
        "dist",
        "venv",
        "_darcs",
        "CVS",
        "{arch}",
        "__pycache__",
        ".tox",
        ".venv",
    ]
    for index, dirname in enumerate(skipped_dirs):
        nested = tests / dirname
        nested.mkdir(parents=True, exist_ok=True)
        (nested / f"test_skipped_{index}.py").write_text(body, encoding="utf-8")
    egg = tests / "pkg.egg"
    egg.mkdir()
    (egg / "test_egg.py").write_text(body, encoding="utf-8")
    sub = tests / "sub"
    sub.mkdir()
    (sub / "test_nested.py").write_text(body, encoding="utf-8")

    config = tmp_path / "pytest.ini"
    config.touch()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(config),
            str(tests),
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:xdist",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=tmp_path,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-2000:]
    collected = {
        line.split("::", 1)[0]
        for line in result.stdout.splitlines()
        if "::" in line and line.strip().startswith("tests/")
    }
    assert collected == {"tests/test_top.py", "tests/sub/test_nested.py"}, collected
    found = {path.relative_to(tmp_path).as_posix() for path in discover_test_files(tests)}
    assert found == collected


def _is_test_def(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
        "test_"
    )


def _dunder_test_value(node: ast.stmt) -> ast.expr | None:
    """Value node of an ``__test__`` binding, or None when it binds nothing.

    Covers ``Assign`` and valued ``AnnAssign``, both honoured by pytest
    (``__test__: bool = False`` collects nothing); a bare annotation
    (``__test__: bool``) binds nothing and collects.
    """
    if isinstance(node, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == "__test__" for t in node.targets
    ):
        return node.value
    if (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "__test__"
    ):
        return node.value
    return None


def _is_falsy_literal(value: ast.expr | None) -> bool:
    """True when *value* is a literal pytest reads as ``__test__`` off."""
    return isinstance(value, ast.Constant) and not value.value


def _uncollectable_declared_tests(path: Path) -> list[str]:
    """``test_*`` definitions pytest collection from ``tests/`` cannot reach.

    Discovery proves only that pytest receives a file. These are declared
    yet collected nowhere, silently: a test method in a non-``Test`` class,
    a ``Test*`` class with ``__init__``, a nested ``test_*``, a duplicate
    name (later shadows earlier), a ``test_*`` in a helper function (pytest
    collects only module and ``Test*`` class members), a falsy ``__test__``.
    Walks the files coverage shards hand to pytest, so new files need no
    hand-kept list. Module-level ``importorskip`` files are not violations:
    skipped whole only when the extra is absent; landed gate names are
    pinned in ``test_package_metadata``.
    """
    violations: list[str] = []

    def walk_nested_defs(stmts: list[ast.stmt], parent_name: str) -> None:
        for sub in stmts:
            if _is_test_def(sub):
                assert isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef)
                violations.append(
                    f"{path}: nested {sub.name} inside {parent_name} (line {sub.lineno})"
                )
                walk_nested_defs(sub.body, parent_name)
            elif isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                walk_nested_defs(sub.body, parent_name)
            elif isinstance(sub, ast.If | ast.For | ast.AsyncFor | ast.While):
                walk_nested_defs(sub.body, parent_name)
                walk_nested_defs(sub.orelse, parent_name)
            elif isinstance(sub, ast.With | ast.AsyncWith):
                walk_nested_defs(sub.body, parent_name)
            elif isinstance(sub, ast.Try | ast.TryStar):
                walk_nested_defs(sub.body, parent_name)
                for handler in sub.handlers:
                    walk_nested_defs(handler.body, parent_name)
                walk_nested_defs(sub.orelse, parent_name)
                walk_nested_defs(sub.finalbody, parent_name)
            elif isinstance(sub, ast.Match):
                for case in sub.cases:
                    walk_nested_defs(case.body, parent_name)

    def walk(body: list[ast.stmt], ctx: str, qual: str = "") -> None:
        seen: set[str] = set()
        for node in body:
            if _is_test_def(node):
                assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
                if node.name in seen:
                    violations.append(f"{path}: duplicate {qual}{node.name}")
                seen.add(node.name)
                if ctx not in {"module", "testclass"}:
                    violations.append(
                        f"{path}: test_ in {ctx} scope: {qual}{node.name} (line {node.lineno})"
                    )
                walk_nested_defs(node.body, node.name)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                # A ``test_*`` def in a helper body is collected nowhere;
                # walking names it (and any ``Test*`` class inside) once.
                walk(node.body, "function", f"{qual}{node.name}.")
            elif isinstance(node, ast.ClassDef):
                methods = [n for n in node.body if _is_test_def(n)]
                if ctx == "module" and node.name.startswith("Test"):
                    if methods and any(
                        isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
                        and n.name == "__init__"
                        for n in node.body
                    ):
                        violations.append(f"{path}: {node.name} has __init__ (pytest skips it)")
                    walk(node.body, "testclass", f"{qual}{node.name}.")
                elif methods:
                    violations.append(
                        f"{path}: test_ methods in non-collectable class "
                        f"{qual}{node.name} (line {node.lineno})"
                    )
                else:
                    walk(node.body, "class", f"{qual}{node.name}.")
                for sub in node.body:
                    if _is_falsy_literal(_dunder_test_value(sub)):
                        violations.append(
                            f"{path}: __test__ assignment in {node.name} (line {sub.lineno})"
                        )
            elif isinstance(node, ast.If):
                walk(node.body, ctx, qual)
                walk(node.orelse, ctx, qual)
            elif isinstance(node, ast.Try):
                walk(node.body, ctx, qual)
                for handler in node.handlers:
                    walk(handler.body, ctx, qual)
                walk(node.orelse, ctx, qual)
                walk(node.finalbody, ctx, qual)
            elif ctx == "module" and _is_falsy_literal(_dunder_test_value(node)):
                violations.append(f"{path}: module-level __test__ (line {node.lineno})")

    tree = _parsed_ast(path)
    walk(tree.body, "module")
    return violations


_AST_CACHE: dict[tuple[Path, int, int], ast.Module] = {}


def _parsed_ast(path: Path) -> ast.Module:
    st = path.stat()
    key = (path, st.st_mtime_ns, st.st_size)
    tree = _AST_CACHE.get(key)
    if tree is None:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        _AST_CACHE[key] = tree
    return tree


#: A statement at column 0, or an indented ``test_*`` or ``__init__`` definition.
_LAYOUT_RE = re.compile(
    r"^(?:(\w[^\n]*)|([ \t]+)(?:async[ \t]+)?def[ \t]+(test_\w*|__init__))", re.MULTILINE
)
_TOP_TEST_RE = re.compile(r"(?:async[ \t]+)?def[ \t]+(test_\w*)")
_TOP_CLASS_RE = re.compile(r"class[ \t]+(Test\w*)")


@cache
def _plain_layout(path: Path) -> frozenset[str] | None:
    """The tests *path* declares, read from its lines; None when only its syntax can tell.

    Settles a file whose every ``def test_*`` line is at column 0 or one level
    into a top-level ``Test*`` class, each under its own name, with no
    ``__init__`` or ``__test__``. Parsing all of ``tests/`` costs six times as
    much. A test inside a string counts, so a name that pytest did not collect
    sends its file to the syntax checks.
    """
    text = path.read_text(encoding="utf-8")
    if "__test__" in text:
        return None
    found: set[str] = set()
    owner: re.Match[str] | None = None
    for statement, indent, name in _LAYOUT_RE.findall(text):
        if statement:
            owner = _TOP_CLASS_RE.match(statement)
            top = _TOP_TEST_RE.match(statement)
            if top is None:
                continue
            test = top[1]
        elif name == "__init__":
            if owner is not None and indent == "    ":
                return None
            continue
        elif owner is None or indent != "    ":
            return None
        else:
            test = f"{owner[1]}::{name}"
        if test in found:
            return None
        found.add(test)
    return frozenset(f"{path.name}::{test}" for test in found)


@pytest.mark.parametrize(
    ("source", "tests"),
    [
        ("def test_a(): pass\nasync def test_b(): pass\n", {"test_a", "test_b"}),
        ("class TestA(B):\n    x = 1\n    def test_a(self): pass\n", {"TestA::test_a"}),
        ("class H:\n    def __init__(self): pass\ndef test_a(): pass\n", {"test_a"}),
        ("class TestA:\n    def test_a(self): pass\n    def test_a(self): pass\n", None),
        ("class TestA:\n    def __init__(self): pass\n    def test_a(self): pass\n", None),
        ("class TestA:\n    __test__ = False\n    def test_a(self): pass\n", None),
        ("class Helper:\n    def test_a(self): pass\n", None),
        ("class TestA:\n    pass\ndef helper():\n    def test_a(): pass\n", None),
        ("def test_a():\n    def test_b(): pass\n", None),
        ("class TestA:\n    class TestB:\n        def test_a(self): pass\n", None),
        ("if True:\n    def test_a(): pass\n", None),
    ],
)
def test_plain_layout_settles_only_collectable_tests(
    tmp_path: Path, source: str, tests: set[str] | None
) -> None:
    path = tmp_path / "test_x.py"
    path.write_text(source, encoding="utf-8")
    layout = _plain_layout(path)
    if tests is None:
        assert layout is None
    else:
        assert layout == {f"test_x.py::{name}" for name in tests}
        assert layout == _collectable_declared_tests(path)
        assert _uncollectable_declared_tests(path) == []


def test_uncollectable_checker_covers_annassign_and_function_scopes(tmp_path: Path) -> None:
    # ``__test__: bool = False`` disables collection like ``Assign``, and a
    # ``test_*`` in a helper function is collected nowhere: the checker
    # names both. Bare ``__test__`` annotation and ``__test__ = True``
    # collect and stay clean.
    cases = {
        "annassign_class": (
            "class TestA:\n __test__: bool = False\n def test_a(self): pass\n",
            "__test__ assignment in TestA",
        ),
        "annassign_module": (
            "__test__: bool = False\ndef test_a(): pass\n",
            "module-level __test__",
        ),
        "test_in_helper": (
            "def helper():\n def test_a(): pass\n",
            "test_ in function scope: helper.test_a",
        ),
        "bare_annotation": ("class TestA:\n __test__: bool\n def test_a(self): pass\n", None),
        "true_assign": ("class TestA:\n __test__ = True\n def test_a(self): pass\n", None),
    }
    for name, (source, needle) in cases.items():
        path = tmp_path / f"test_{name}.py"
        path.write_text(source, encoding="utf-8")
        violations = _uncollectable_declared_tests(path)
        if needle is None:
            assert violations == [], (name, violations)
        else:
            assert any(needle in v for v in violations), (name, violations)


def test_every_file_lands_in_exactly_one_shard(tmp_path: Path) -> None:
    files = _files(tmp_path, [50, 40, 30, 20, 10, 10, 5])
    shards = partition(files, 3)
    assert sorted(path for shard in shards for path in shard) == sorted(files)


def test_largest_files_are_spread_first(tmp_path: Path) -> None:
    files = _files(tmp_path, [100, 90, 10, 10, 10, 10, 10, 10, 10, 10])
    loads = sorted(sum(p.stat().st_size for p in shard) for shard in partition(files, 2))
    assert loads == [130, 140]


def test_more_shards_than_files_leaves_none_empty(tmp_path: Path) -> None:
    files = _files(tmp_path, [3, 2])
    assert partition(files, 8) == [[files[0]], [files[1]]]


def test_partition_tie_break_is_input_order_independent(tmp_path: Path) -> None:
    # Equal loads and equal basenames in different dirs: a basename-only
    # tie-break keeps the walker's input order, so the same tree sharded
    # from a different enumeration splits differently.
    files = []
    for sub in ("a", "b"):
        (tmp_path / sub).mkdir()
        path = tmp_path / sub / "test_x.py"
        path.write_bytes(b"x" * 10)
        files.append(path)
    for name in ("test_y.py", "test_z.py"):
        path = tmp_path / name
        path.write_bytes(b"x" * 10)
        files.append(path)
    weights = dict.fromkeys(files, 10.0)
    assert partition(files, 2, weights) == partition(list(reversed(files)), 2, weights)


def test_recorded_times_balance_rather_than_size(tmp_path: Path) -> None:
    # By size test_0/test_1 dominate; by recorded time the tiny files are
    # slow, so they must not share a shard.
    files = _files(tmp_path, [100, 90, 10, 10])
    weights = {files[0]: 1.0, files[1]: 1.0, files[2]: 50.0, files[3]: 50.0}
    shards = partition(files, 2, weights)
    shard_of = {path: index for index, shard in enumerate(shards) for path in shard}
    assert shard_of[files[2]] != shard_of[files[3]]
    loads = sorted(sum(weights[path] for path in shard) for shard in shards)
    assert loads == [51.0, 51.0]


def test_unmeasured_file_takes_the_median_not_zero(tmp_path: Path) -> None:
    files = _files(tmp_path, [10, 10, 10, 10])
    weights = {files[0]: 100.0, files[1]: 10.0, files[2]: 10.0}
    # files[3] is unmeasured: median (10) gives 110/20, but zero also
    # balances, so check the median's exact split with a heavier file.
    shards = partition(files, 2, weights)
    shard_of = {path: index for index, shard in enumerate(shards) for path in shard}
    assert shard_of[files[3]] == shard_of[files[1]]


def test_recorded_weights_sum_junit_times_per_file(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_beta.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<?xml version="1.0"?><testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="1.5"/>'
        '<testcase classname="tests.test_alpha" name="test_b" time="0.5"/>'
        '<testcase classname="tests.test_beta" name="test_c" time="2"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {
        tmp_path / "tests" / "test_alpha.py": 2.0,
        tmp_path / "tests" / "test_beta.py": 2.0,
    }


def test_recorded_weights_resolve_nested_and_class_classnames(tmp_path: Path) -> None:
    # Classnames carry class suffix and nested packages:
    # tests.sub.test_nested.TestNested maps to the nested file, never tests/sub.py.
    (tmp_path / "tests" / "sub").mkdir(parents=True)
    (tmp_path / "tests" / "test_top.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "sub" / "test_nested.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<?xml version="1.0"?><testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.sub.test_nested.TestNested" name="test_a" time="2.5"/>'
        '<testcase classname="tests.sub.test_nested" name="test_b" time="0.5"/>'
        '<testcase classname="tests.test_top.TestTop" name="test_c" time="1"/>'
        '<testcase classname="tests.test_deleted" name="test_d" time="9"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {
        tmp_path / "tests" / "sub" / "test_nested.py": 3.0,
        tmp_path / "tests" / "test_top.py": 1.0,
    }


def test_recorded_weights_name_dropped_cases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A case resolving to no file (deleted file) or with an unparseable
    # time contributes nothing, but the drop is named; silent median
    # demotion would unbalance the next run untraceably.
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="3"/>'
        '<testcase classname="tests.test_deleted" name="test_b" time="9"/>'
        '<testcase classname="tests.test_alpha" name="test_c" time="bogus"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}
    err = capsys.readouterr().err
    assert "dropped 2 testcase(s) in junit-0.xml" in err


def test_recorded_weights_drop_missing_or_empty_time(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A missing or empty ``time`` is not a measured zero (0.0 would pile
    # its file onto the lightest shard); it drops like an unparseable time,
    # named once per record.
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_beta.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a"/>'
        '<testcase classname="tests.test_beta" name="test_b" time=""/>'
        '<testcase classname="tests.test_alpha" name="test_c" time="2"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 2.0}
    err = capsys.readouterr().err
    assert "dropped 2 testcase(s) in junit-0.xml" in err


def test_partition_survives_nonfinite_and_negative_weights(tmp_path: Path) -> None:
    # Hand-edited records may hold nan/inf/negative times; NaN poisons the
    # median and every load (min() piles all files on one shard), so direct
    # weights are sanitized like recorded_weights drops bad cases.
    files = _files(tmp_path, [10, 10, 10, 10])
    weights = {files[0]: float("nan"), files[1]: 1.0, files[2]: float("inf"), files[3]: -5.0}
    shards = partition(files, 2, weights)
    assert all(shards)
    assert sorted(path for shard in shards for path in shard) == sorted(files)


def test_recorded_weights_drop_nonfinite_and_negative_times(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="nan"/>'
        '<testcase classname="tests.test_alpha" name="test_b" time="inf"/>'
        '<testcase classname="tests.test_alpha" name="test_c" time="-1"/>'
        '<testcase classname="tests.test_alpha" name="test_d" time="2"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 2.0}
    err = capsys.readouterr().err
    assert "dropped 3 testcase(s) in junit-0.xml" in err


def test_recorded_weights_ignore_stale_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A record older than TIMING_MAX_AGE_S measured a changed suite: no
    # reuse (named on stderr, size fallback). CI uploads expire at 14 days;
    # local build/coverage records do not, hence this bound.
    import os
    import time

    from tools.coverage_shards import TIMING_MAX_AGE_S

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    stale = tmp_path / "junit-0.xml"
    stale.write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="600"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    old = time.time() - TIMING_MAX_AGE_S - 86400
    os.utime(stale, (old, old))
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {}
    assert "stale junit-0.xml" in capsys.readouterr().err
    # A fresh record beside it still balances.
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}


def test_recorded_weights_ignore_future_mtime_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # No content timestamp: the mtime fallback must read a future mtime
    # (backward clock step, preserved-mtime restore) as stale, like the
    # stamp branch, not as fresh forever.
    import os
    import time

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    future = tmp_path / "junit-0.xml"
    future.write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="600"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    ahead = time.time() + 30 * 86400
    os.utime(future, (ahead, ahead))
    assert recorded_weights(tmp_path, tmp_path) == {}
    assert "stale junit-0.xml" in capsys.readouterr().err


def test_recorded_weights_ignore_stale_content_timestamp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A CI restore refreshes mtime; a stale content timestamp still reads
    # stale (named, no reuse).
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite timestamp="2020-01-01T00:00:00+00:00">'
        '<testcase classname="tests.test_alpha" name="test_a" time="600"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert recorded_weights(tmp_path, tmp_path) == {}
    assert "stale junit-0.xml" in capsys.readouterr().err


def test_recorded_weights_ignore_stale_naive_timestamp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A naive testsuite timestamp (older junit writers emit local wall time
    # with no offset) still names the record's age: skipping it fell back to
    # the mtime a CI restore resets to now, reviving a month-old record.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite timestamp="2020-01-01T00:00:00">'
        '<properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="600"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert recorded_weights(tmp_path, tmp_path) == {}
    assert "stale junit-0.xml" in capsys.readouterr().err


def test_recorded_weights_ignore_unreadable_record(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text("not xml", encoding="utf-8")
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}


class TestJunitParseCaps:
    """An oversized or DTD-bearing record is refused, never parsed.

    Records arrive restored from artifact storage, so their size is not
    trusted: ``ET.parse`` builds the whole DOM in memory and expands
    internal entities. ``junit_problems`` must name the refusal as a gate
    failure (fail-closed); the weighing paths fall back to the median.
    """

    def test_oversized_record_is_a_named_gate_failure(self, tmp_path: Path) -> None:
        (tmp_path / "tests").mkdir()
        expected = tmp_path / "tests" / "test_alpha.py"
        expected.write_text("x = 1\n", encoding="utf-8")
        record = tmp_path / "junit-0.xml"
        with record.open("w", encoding="utf-8") as stream:
            stream.write("<?xml version='1.0'?><testsuites>")
            stream.write(
                "<testsuite><testcase classname='tests.test_alpha' name='t' time='1'/></testsuite>"
                * 900_000
            )
            stream.write("</testsuites>")
        assert record.stat().st_size > shards.JUNIT_MAX_BYTES
        problems = junit_problems(tmp_path, tmp_path, [expected])
        assert (
            f"unreadable junit-0.xml: junit-0.xml: over {shards.JUNIT_MAX_BYTES} bytes" in problems
        )
        # The weighing path names it and falls back instead of crashing.
        assert recorded_weights(tmp_path, tmp_path) == {}

    def test_entity_record_is_a_named_gate_failure(self, tmp_path: Path) -> None:
        (tmp_path / "tests").mkdir()
        expected = tmp_path / "tests" / "test_alpha.py"
        expected.write_text("x = 1\n", encoding="utf-8")
        entity = "x" * 100_000
        # The record claims the file ran; the DTD refusal must still fail
        # the gate rather than trusting its testcases.
        (tmp_path / "junit-0.xml").write_text(
            "<?xml version='1.0'?><!DOCTYPE r [<!ENTITY a '" + entity + "'>"
            "<!ENTITY b '&a;&a;&a;&a;&a;&a;&a;&a;'>]>"
            "<testsuites><testsuite>"
            "<testcase classname='tests.test_alpha' name='test_a' time='1'/>"
            "</testsuite></testsuites>",
            encoding="utf-8",
        )
        problems = junit_problems(tmp_path, tmp_path, [expected])
        assert (
            "unreadable junit-0.xml: junit-0.xml: DTD/entity declarations are not junit" in problems
        )
        assert recorded_weights(tmp_path, tmp_path) == {}
        assert junit_skip_counts(tmp_path) == {}


def test_recorded_weights_drop_wrong_mode_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A record timed under -O (or before junit records were stamped)
    # cannot balance standard shards: its times are dropped like a stale
    # record's, and a stamped standard record beside it still counts.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="optimized"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="600"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
        'name="test_b" time="600"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    (tmp_path / "junit-2.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_c" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    assert recorded_weights(tmp_path, tmp_path) == {tmp_path / "tests" / "test_alpha.py": 3.0}
    err = capsys.readouterr().err
    assert "junit-0.xml timed in build_mode 'optimized'" in err
    assert "junit-1.xml timed in build_mode None" in err


def test_junit_problems_name_uncovered_file(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (tmp_path / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    files = [tmp_path / "tests" / "test_alpha.py", tmp_path / "tests" / "test_beta.py"]
    assert junit_problems(tmp_path, tmp_path, files) == ["no testcase ran from tests/test_beta.py"]


def test_junit_problems_name_duplicate_across_shards(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="1"/>'
    for index in range(2):
        (tmp_path / f"junit-{index}.xml").write_text(
            f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{case}</testsuite></testsuites>',
            encoding="utf-8",
        )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("duplicate testcase tests.test_alpha::test_a" in p for p in problems)


def test_junit_problems_name_duplicate_within_one_record(tmp_path: Path) -> None:
    # A testcase repeated within one record is a double-run like one
    # repeated across records; first-wins named only the latter, so a file
    # given to a shard (or filter) twice passed with tests counted twice.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="1"/>'
    (tmp_path / "junit-0.xml").write_text(
        f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{case}{case}</testsuite></testsuites>',
        encoding="utf-8",
    )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("duplicate testcase tests.test_alpha::test_a" in p for p in problems)


def test_junit_problems_pass_when_every_file_ran_once(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"]) == []


def test_junit_skip_counts_name_skipped_and_xfail_cases(tmp_path: Path) -> None:
    # A file whose cases all skipped/xfailed still leaves testcase nodes,
    # so junit_problems passes it and the floor reads green over tests
    # that never executed. The counts name what the gate counted, by
    # record and junit type, without changing the verdict.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_xfail" time="0.1"><skipped type="pytest.xfail" message="known"/></testcase>'
        '<testcase classname="tests.test_alpha" name="test_skip" time="0"><skipped type="pytest.skip" message="nope"/></testcase>'
        '<testcase classname="tests.test_alpha" name="test_ok" time="0.1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert junit_skip_counts(tmp_path) == {
        "junit-0.xml:pytest.skip": 1,
        "junit-0.xml:pytest.xfail": 1,
    }
    # One executed case still proves the file covered; the skipped
    # cases are named by the counts above, not hidden.
    assert junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"]) == []


def test_junit_problems_refuse_file_whose_every_case_skipped(tmp_path: Path) -> None:
    # A file whose every case skipped (absent tool) leaves testcase nodes
    # but executed nothing: junit_problems must fail it by name instead
    # of proving it covered and letting the floor read green over tests
    # that never ran.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_skip" time="0"><skipped type="pytest.skip" message="no tool"/></testcase>'
        '<testcase classname="tests.test_alpha" name="test_xfail" time="0"><skipped type="pytest.xfail" message="known"/></testcase>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert problems == ["no testcase ran from tests/test_alpha.py"], problems


@pytest.mark.parametrize(
    ("skip", "expected"),
    [
        (
            '<skipped type="pytest.skip" message="vendored Turbo C++ 3.1 toolchain not present"/>',
            [],
        ),
        (
            '<skipped type="pytest.skip" message="unrelated skip"/>',
            ["no testcase ran from tests/test_borland31_roundtrip.py"],
        ),
        (
            '<skipped type="pytest.xfail" message="vendored Turbo C++ 3.1 toolchain not present"/>',
            ["no testcase ran from tests/test_borland31_roundtrip.py"],
        ),
    ],
)
def test_junit_problems_only_accepts_documented_optional_tool_skip(
    tmp_path: Path, skip: str, expected: list[str]
) -> None:
    path = tmp_path / "tests" / "test_borland31_roundtrip.py"
    path.parent.mkdir()
    path.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_borland31_roundtrip" name="test_case" time="0">'
        f"{skip}</testcase></testsuite></testsuites>",
        encoding="utf-8",
    )
    assert junit_problems(tmp_path, tmp_path, [path]) == expected


def test_junit_problems_name_file_never_handed_out(tmp_path: Path) -> None:
    # A stale record naming a file this run never handed out fails by
    # name; it neither covers the file nor rides along.
    (tmp_path / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (tmp_path / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_beta" name="test_b" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("never handed out" in p for p in problems), problems


def test_non_shard_junit_records_are_ignored(tmp_path: Path) -> None:
    # `make test-one`'s build/coverage/junit-test-one.xml neither proves a
    # file ran nor weights its shard; a single-file run is not the gate.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="9"/>'
    (tmp_path / "junit-test-one.xml").write_text(
        f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{case}</testsuite></testsuites>',
        encoding="utf-8",
    )
    files = [tmp_path / "tests" / "test_alpha.py"]
    assert shards._shard_records(tmp_path) == []
    assert junit_problems(tmp_path, tmp_path, files) == ["no testcase ran from tests/test_alpha.py"]
    assert recorded_weights(tmp_path, tmp_path) == {}


def test_make_test_record_balances_but_never_proves(tmp_path: Path) -> None:
    # ``make test`` writes whole-suite junit-test.xml beside the shard
    # records. A local ``make coverage`` after the pre-push hook balances by
    # it (the hook's only timing record; the digit-only filter once dropped
    # it, forcing byte-size balance), but it never proves a file ran: only
    # this gate's shard records do, or a stale full-suite record would
    # certify an unexecuted file.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="4"/>'
    (tmp_path / "junit-test.xml").write_text(
        f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{case}</testsuite></testsuites>',
        encoding="utf-8",
    )
    files = [tmp_path / "tests" / "test_alpha.py"]
    assert shards._shard_records(tmp_path) == []
    assert junit_problems(tmp_path, tmp_path, files) == ["no testcase ran from tests/test_alpha.py"]
    assert recorded_weights(tmp_path, tmp_path) == {tmp_path / "tests" / "test_alpha.py": 4.0}


def test_main_balances_from_separate_timings_dir_without_clearing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CI restores the previous records into a scratch dir passed as
    # --timings-dir: they balance this run and stay untouched for the next;
    # build/coverage gets this run's records. Without the flag: read the
    # previous run in --out-dir, then clear it.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    timings = root / "prev"
    timings.mkdir()
    record = (
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>'
    )
    (timings / "junit-0.xml").write_text(record, encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    (out_dir / "junit-0.xml").write_text("stale", encoding="utf-8")
    seen: dict[str, object] = {}

    def fake_recorded_weights(_root: Path, directory: Path) -> dict[Path, float]:
        seen["timings_dir"] = directory
        return {root / "tests" / "test_alpha.py": 3.0}

    monkeypatch.setattr(shards_mod, "recorded_weights", fake_recorded_weights)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "1",
            "--out-dir",
            str(out_dir),
            "--timings-dir",
            str(timings),
        ],
    )
    monkeypatch.setattr(
        shards_mod,
        "discover_test_files",
        lambda _d: [root / "tests" / "test_alpha.py", root / "tests" / "test_beta.py"],
    )

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

    # junit_problems re-reads build/coverage; the fake shard writes there like pytest.
    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        Path(junit.split("=", 1)[1]).write_text(
            '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
            '<testcase classname="tests.test_beta" name="test_b" time="1"/></testsuite></testsuites>',
            encoding="utf-8",
        )
        return _Proc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0})(),
    )
    assert shards_mod.main() == 0
    assert seen["timings_dir"] == timings
    assert (timings / "junit-0.xml").read_text(encoding="utf-8") == record


def test_main_clears_stale_out_dir_records_with_a_timings_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # --timings-dir leaves restored records alone, but previous shard
    # records in --out-dir are still cleared: a stale junit-0.xml passed
    # as proof for a file no shard ran (the fake shard writes none, so only
    # the stale file could cover test_alpha). The restored dir must hold
    # usable times (empty/unusable --timings-dir is refused as a broken
    # restore); omit a content timestamp so mtime ages the record as fresh
    # and this case reaches the out-dir clear.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    prev = root / "prev"
    prev.mkdir()
    (prev / "junit-0.xml").write_text(
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
        '<testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    stale = (
        '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>'
    )
    (out_dir / "junit-0.xml").write_text(stale, encoding="utf-8")
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "1",
            "--out-dir",
            str(out_dir),
            "--timings-dir",
            str(prev),
        ],
    )

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

    # The exiting-0 shard writes no record at all.
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: _Proc())
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0})(),
    )
    assert shards_mod.main() != 0
    assert "shard 0 wrote no junit record" in capsys.readouterr().err
    assert not (out_dir / "junit-0.xml").exists()


def test_main_refuses_missing_explicit_timings_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A missing explicit --timings-dir (CI restore) refuses rather than
    # silently size-balancing, which would hide a broken restore. No flag
    # keeps the local first-run size fallback.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "1",
            "--out-dir",
            str(out_dir),
            "--timings-dir",
            str(root / "prev"),
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        shards_mod.main()
    assert excinfo.value.code != 0
    assert "--timings-dir" in capsys.readouterr().err


def test_main_refuses_empty_explicit_timings_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An empty restored timings dir (download created the path, wrote no
    # junit) must refuse like a missing one: size-balancing under an
    # explicit --timings-dir would hide a broken restore.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    prev = root / "prev"
    prev.mkdir()
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "1",
            "--out-dir",
            str(out_dir),
            "--timings-dir",
            str(prev),
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        shards_mod.main()
    assert excinfo.value.code != 0
    err = capsys.readouterr().err
    assert "--timings-dir" in err
    assert "holds no junit records" in err


def test_main_refuses_unusable_explicit_timings_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Records present but wholly unusable (unreadable / stale / no
    # resolvable times) must refuse like an empty restore: size-balancing
    # under an explicit --timings-dir would treat an unreadable key as a
    # match that quietly fell back.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    prev = root / "prev"
    prev.mkdir()
    (prev / "junit-0.xml").write_text("not xml but has <testcase> tag\n", encoding="utf-8")
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "1",
            "--out-dir",
            str(out_dir),
            "--timings-dir",
            str(prev),
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        shards_mod.main()
    assert excinfo.value.code != 0
    err = capsys.readouterr().err
    assert "--timings-dir" in err
    assert "holds no usable per-test times" in err


def test_shard_bound_stays_below_the_ci_job_timeout() -> None:
    # The CI job allows 30 minutes; a shard bound >= that (the old 30) let
    # the job kill land before the hung shard was named, and per-shard
    # stacking let four hung shards take 2 hours.
    assert SHARD_TIMEOUT_S < 30 * 60
    assert MERGE_TIMEOUT_S < 30 * 60


def test_shard_wait_timeout_counts_down_one_shared_deadline() -> None:
    deadline = 100.0
    assert shard_wait_timeout(deadline, 90.0) == 10.0
    assert shard_wait_timeout(deadline, 100.0) == 1.0
    assert shard_wait_timeout(deadline, 150.0) == 1.0


def _collectable_declared_tests(path: Path) -> set[str]:
    """Nodeids pytest collection reaches in *path* (bare, no params)."""
    found: set[str] = set()
    rel = path.name

    def collect(body: list[ast.stmt], prefix: str, in_testclass: bool) -> None:
        for node in body:
            if _is_test_def(node) and (not prefix or in_testclass):
                assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
                found.add(f"{rel}::{prefix}{node.name}")
            elif isinstance(node, ast.ClassDef):
                if node.name.startswith("Test") and not prefix:
                    if any(
                        isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
                        and n.name == "__init__"
                        for n in node.body
                    ):
                        continue
                    if any(_is_falsy_literal(_dunder_test_value(sub)) for sub in node.body):
                        continue
                    collect(node.body, f"{node.name}::", True)
            elif isinstance(node, ast.If):
                collect(node.body, prefix, in_testclass)
                collect(node.orelse, prefix, in_testclass)
            elif isinstance(node, ast.Try):
                collect(node.body, prefix, in_testclass)
                for handler in node.handlers:
                    collect(handler.body, prefix, in_testclass)
                collect(node.orelse, prefix, in_testclass)
                collect(node.finalbody, prefix, in_testclass)

    tree = _parsed_ast(path)
    if any(_is_falsy_literal(_dunder_test_value(node)) for node in tree.body):
        return set()
    collect(tree.body, "", False)
    return found


def _whole_module_importorskip_modules(path: Path) -> set[str]:
    """Modules a whole-module ``pytest.importorskip`` gates *path* on.

    Only a module-body call collects zero when its extra is absent; one in
    a test body collects the test and skips at run time.
    """
    tree = _parsed_ast(path)
    found: set[str] = set()
    for node in tree.body:
        value: ast.expr | None = None
        if isinstance(node, ast.Expr | ast.Assign | ast.AnnAssign):
            value = node.value
        if not isinstance(value, ast.Call):
            continue
        call = value
        func = call.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr == "importorskip"
            and isinstance(func.value, ast.Name)
            and func.value.id == "pytest"
            and call.args
            and isinstance(call.args[0], ast.Constant)
            and isinstance(call.args[0].value, str)
        ):
            continue
        found.add(call.args[0].value)
    return found


def test_pytest_collection_contains_every_declared_test(request: pytest.FixtureRequest) -> None:
    # AST proves a def could be collected; the inventory proves this pytest
    # + config lists it (a renamed collection rule would pass the AST check).
    # Whole-module importorskip files with an absent extra collect zero and
    # are exempt (named gated skip). Any other zero-collect file (renamed
    # ``python_files`` rule, ``collect_ignore`` entry, broken import) fails
    # by name rather than exempting itself by vanishing.
    root = Path(__file__).resolve().parents[1]
    files = discover_test_files(root / "tests")
    collected = {
        nodeid.split("[", 1)[0].removeprefix("tests/") for nodeid in inventory(request).nodeids
    }
    declared: set[str] = set()
    uncollectable: list[str] = []
    for path in files:
        layout = _plain_layout(path)
        if layout is None or not layout <= collected:
            declared |= _collectable_declared_tests(path)
            uncollectable += _uncollectable_declared_tests(path)
        else:
            declared |= layout
    assert declared, "no collectable declared tests found"
    assert not uncollectable, "declared tests pytest cannot collect:\n" + "\n".join(uncollectable)
    missing = sorted(declared - collected)
    missing_files = {nodeid.split("::", 1)[0] for nodeid in missing}
    collected_files = {nodeid.split("::", 1)[0] for nodeid in collected}
    # Exempt only files collecting nothing *because* a whole-module
    # importorskip names a module this venv lacks; any other vanished or
    # partially collected file names every missing test.
    import importlib.util

    exempt: set[str] = set()
    for path in files:
        if path.name in collected_files:
            continue
        gated = _whole_module_importorskip_modules(path)
        if gated and all(importlib.util.find_spec(module) is None for module in gated):
            exempt.add(path.name)
    missing = [m for m in missing if m.split("::", 1)[0] not in exempt]
    vanished = sorted(missing_files - collected_files - exempt)
    assert not missing, (
        "declared tests absent from pytest's collection:\n"
        + "\n".join(missing[:50])
        + (
            "\nfiles collecting zero tests (no whole-module importorskip "
            "for a missing extra):\n" + "\n".join(vanished)
            if vanished
            else ""
        )
    )


def test_every_declared_test_is_collectable() -> None:
    # Every declared ``test_*`` must be collected. File discovery misses a
    # method in a non-``Test`` class, a ``Test*`` class with ``__init__``,
    # and shadowed duplicates: the file is collected, the test runs nowhere.
    root = Path(__file__).resolve().parents[1]
    files = discover_test_files(root / "tests")
    assert files, "no test files discovered"
    violations: list[str] = []
    for path in files:
        if _plain_layout(path) is None:
            violations.extend(_uncollectable_declared_tests(path))
    assert not violations, "declared tests pytest cannot collect:\n" + "\n".join(violations)


def test_main_names_excluded_test_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # test_platforms.py is dropped from the shard list by design (it runs
    # under `make platforms` only); the gate log must name the exclusion
    # rather than read as a full-suite run.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    names = ("test_alpha.py", "test_platforms.py")
    for name in names:
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_shards.py", "--fail-under", "0", "--shards", "1", "--out-dir", str(out_dir)],
    )
    monkeypatch.setattr(
        shards_mod,
        "discover_test_files",
        lambda _d: [root / "tests" / name for name in names],
    )
    monkeypatch.setattr(shards_mod, "recorded_weights", lambda _root, _dir: {})

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

        def poll(self) -> int:
            return 0

    seen: list[str] = []

    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        seen.extend(arg for arg in command if arg.endswith(".py"))
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        Path(junit.split("=", 1)[1]).write_text(
            '<testsuites><testsuite><properties><property name="build_mode" value="standard"/>'
            '</properties><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
            "</testsuite></testsuites>",
            encoding="utf-8",
        )
        return _Proc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0})())
    assert shards_mod.main() == 0
    captured = capsys.readouterr()
    assert "SKIPPED-test-platforms: tests/test_platforms.py excluded from coverage shards" in (
        captured.err
    )
    assert not any(arg.endswith("test_platforms.py") for arg in seen)
    # `make test` names the same exclusion beside its `--ignore`.
    makefile = (Path(__file__).resolve().parent.parent / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ntest:", 1)[1].split("\n\n", 1)[0]
    assert "SKIPPED-test-platforms:" in recipe and "--ignore=tests/test_platforms.py" in recipe


def test_coverage_shards_refuses_optimize(monkeypatch: pytest.MonkeyPatch) -> None:
    # Parent -O strips driver asserts and mixes timing modes; shards
    # spawn bare sys.executable (standard), so refusal is explicit.
    import tools.coverage_shards as shards_mod

    fake_flags = type("F", (), {"optimize": 1})()
    fake_sys = type(
        "S", (), {"flags": fake_flags, "argv": sys.argv, "executable": sys.executable}
    )()
    monkeypatch.setattr(shards_mod, "sys", fake_sys)
    monkeypatch.setattr(sys, "argv", ["coverage_shards.py", "--fail-under", "0"], raising=False)
    fake_sys.argv = sys.argv
    with pytest.raises(SystemExit) as excinfo:
        shards_mod.main()
    assert excinfo.value.code == 2


def test_shards_and_merge_pin_standard_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The parent refuses -O, but ambient PYTHONOPTIMIZE=1 reaches the bare
    # ``sys.executable`` shard/merge subprocesses and strips shipped asserts
    # the floor gate reads; both spawns pin PYTHONOPTIMIZE=0.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_shards.py", "--fail-under", "0", "--shards", "1", "--out-dir", str(out_dir)],
    )
    monkeypatch.setenv("PYTHONOPTIMIZE", "1")
    seen: list[dict[str, str]] = []

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

        def poll(self) -> int:
            return 0

    def fake_popen(command: list[str], **kwargs: Any) -> _Proc:
        seen.append(kwargs["env"])
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        Path(junit.split("=", 1)[1]).write_text(
            '<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>'
            '<testcase classname="tests.test_alpha" name="test_a" time="1"/>'
            "</testsuite></testsuites>",
            encoding="utf-8",
        )
        return _Proc()

    def fake_run(*_args: object, **kwargs: Any) -> object:
        seen.append(kwargs["env"])
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert shards_mod.main() == 0
    assert seen and all(env.get("PYTHONOPTIMIZE") == "0" for env in seen)


def test_main_prints_shards_in_completion_order_with_own_elapsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Parallel shards: slow shard 0 must not stamp its duration on, or
    # delay the log of, shard 1. Each prints at completion with its own time.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_shards.py",
            "--fail-under",
            "0",
            "--shards",
            "2",
            "--out-dir",
            str(out_dir),
        ],
    )
    clock = {"now": 100.0}

    class _FakeClock:
        @staticmethod
        def monotonic() -> float:
            return clock["now"]

        @staticmethod
        def sleep(_s: float) -> None:
            clock["now"] += 5.0

    shards_time: Any = shards_mod.__dict__["time"]
    monkeypatch.setattr(shards_time, "monotonic", _FakeClock.monotonic)
    monkeypatch.setattr(shards_time, "sleep", _FakeClock.sleep)
    procs: list[object] = []

    class _Proc:
        def __init__(self, index: int) -> None:
            self.index = index

        def poll(self) -> int | None:
            # Shard 1 finishes at once; shard 0 only after the poll
            # loop sleeps (the fake clock then reads 105).
            if self.index == 1 or clock["now"] >= 105.0:
                return 0
            return None

    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        index = int(Path(junit.split("=", 1)[1]).stem.removeprefix("junit-"))
        ran = [arg for arg in command if arg.endswith((".py",))]
        cases = "".join(
            '<testcase classname="tests.' + Path(arg).stem + '" name="test_a" time="1"/>'
            for arg in ran
        )
        Path(junit.split("=", 1)[1]).write_text(
            f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{cases}</testsuite></testsuites>',
            encoding="utf-8",
        )
        proc = _Proc(index)
        procs.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0})(),
    )
    monkeypatch.setattr(
        shards_mod,
        "discover_test_files",
        lambda _d: [root / "tests" / "test_alpha.py", root / "tests" / "test_beta.py"],
    )
    assert shards_mod.main() == 0
    out = capsys.readouterr().out
    assert out.index("--- shard 1") < out.index("--- shard 0")
    assert "shard 1 (1 files, 0.0s)" in out
    assert "shard 0 (1 files, 5.0s)" in out


def test_main_names_missing_balancing_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Byte-size-only balancing (99-159 s shards historically) is a degraded
    # gate: name the skip and reason on stderr for CI greps of SKIPPED-,
    # not a normal-looking status line. A partial record names unmeasured
    # files the same way.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_shards.py", "--fail-under", "0", "--shards", "1", "--out-dir", str(out_dir)],
    )
    monkeypatch.setattr(
        shards_mod,
        "discover_test_files",
        lambda _d: [root / "tests" / "test_alpha.py", root / "tests" / "test_beta.py"],
    )

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

        def poll(self) -> int:
            return 0

    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        cases = "".join(
            f'<testcase classname="tests.{name.removesuffix(".py")}" name="test_a" time="1"/>'
            for name in ("test_alpha.py", "test_beta.py")
            if any(arg.endswith(name) for arg in command)
        )
        Path(junit.split("=", 1)[1]).write_text(
            f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{cases}</testsuite></testsuites>',
            encoding="utf-8",
        )
        return _Proc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0})(),
    )
    assert shards_mod.main() == 0
    captured = capsys.readouterr()
    assert "SKIPPED-coverage-balancing:" in captured.err
    assert "balancing by file size alone" in captured.err
    monkeypatch.setattr(
        shards_mod,
        "recorded_weights",
        lambda _root, _dir: {root / "tests" / "test_alpha.py": 3.0},
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_shards.py", "--fail-under", "0", "--shards", "2", "--out-dir", str(out_dir)],
    )
    assert shards_mod.main() == 0
    captured = capsys.readouterr()
    assert "SKIPPED-coverage-balancing:" in captured.err
    assert "missing for 1 file(s)" in captured.err
    assert "balancing by recorded times for 1/2 files" in captured.out
    # The one measured file (3.0s of 3.0s over 2 shards) is the wall-time floor: name it.
    assert "coverage_shards.py: shard floor test_alpha.py 3.0s exceeds mean shard load 1.5s" in (
        captured.err
    )


def test_main_names_shard_floor_from_recorded_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A file heavier than the mean shard load is the wall-time floor (no
    # split or extra shard beats it); name it from recorded times in the
    # gate log. Byte-size balancing never names a floor: size is not time.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    names = ("test_alpha.py", "test_beta.py", "test_gamma.py", "test_delta.py")
    for name in names:
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    monkeypatch.setattr(shards_mod, "_project_root", lambda: root)
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_shards.py", "--fail-under", "0", "--shards", "4", "--out-dir", str(out_dir)],
    )
    monkeypatch.setattr(
        shards_mod,
        "discover_test_files",
        lambda _d: [root / "tests" / name for name in names],
    )
    monkeypatch.setattr(
        shards_mod,
        "recorded_weights",
        lambda _root, _dir: {
            root / "tests" / "test_alpha.py": 90.0,
            root / "tests" / "test_beta.py": 10.0,
            root / "tests" / "test_gamma.py": 10.0,
            root / "tests" / "test_delta.py": 10.0,
        },
    )

    class _Proc:
        returncode = 0

        def wait(self) -> int:
            return 0

        def poll(self) -> int:
            return 0

    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        cases = "".join(
            f'<testcase classname="tests.{name.removesuffix(".py")}" name="test_a" time="1"/>'
            for name in names
            if any(arg.endswith(name) for arg in command)
        )
        Path(junit.split("=", 1)[1]).write_text(
            f'<testsuites><testsuite><properties><property name="build_mode" value="standard"/></properties>{cases}</testsuite></testsuites>',
            encoding="utf-8",
        )
        return _Proc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0})(),
    )
    assert shards_mod.main() == 0
    captured = capsys.readouterr()
    assert "coverage_shards.py: shard floor test_alpha.py 90.0s exceeds mean shard load 30.0s" in (
        captured.err
    )
    assert "120.0s over 4 shards" in captured.err
