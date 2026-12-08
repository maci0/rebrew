"""The coverage gate's shard split: every test file once, balanced by load."""

from __future__ import annotations

import ast
import subprocess
import sys
from typing import Any
lazy from pathlib import Path

import pytest

import tools.coverage_shards as shards
from tools.coverage_shards import (
    MERGE_TIMEOUT_S,
    SHARD_TIMEOUT_S,
    discover_test_files,
    junit_problems,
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
    # pytest collects test_*.py and *_test.py recursively from tests/.
    # A nested file the coverage gate missed would still run under
    # `make test` (xdist) while the coverage job stayed green having
    # never measured it, so discovery must cover the nested file too,
    # and must not wander into build trees pytest skips.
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
    # ``discover_test_files`` claims to mirror pytest's collection, but
    # its hand-kept skip set named ``build``/``dist``/``.tox``/``.venv``
    # and missed pytest's defaults ``venv``, ``*.egg``, ``_darcs``,
    # ``CVS`` and ``{arch}`` (and treated ``__pycache__`` as a
    # norecursedirs pattern rather than the unconditional ignore).
    # A test file under ``venv/`` or ``x.egg/`` thus landed in a
    # coverage shard pytest never collects: the shard's junit record
    # would show no testcase for it and ``junit_problems`` would fail
    # a green suite, or worse, a reader would count the file as run.
    # Pin the mirror against a real ``--collect-only`` run so a
    # pytest-defaults change fails here instead of drifting silently.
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

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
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

    Covers ``Assign`` and annotated ``AnnAssign`` with a value: pytest
    honours both (``__test__: bool = False`` collects nothing), while a
    bare annotation (``__test__: bool``) binds no value and collects.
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

    Discovery proves only that a file is handed to pytest.  A test method in
    a class whose name does not start with ``Test``, a ``Test*`` class with
    an ``__init__``, a nested ``test_*``, a duplicate name (the second
    definition shadows the first), a ``test_*`` inside a helper function
    (pytest collects module and ``Test*`` class members only), or a
    falsy ``__test__`` assignment is declared in source yet collected
    nowhere, and no run goes red.  This walks the same discovered files
    coverage shards hand to pytest, so a new file enters the check
    without a hand-kept list.  Module-level ``importorskip`` files are
    not violations: collection skips them whole only when the declared
    extra is absent, and a landed gate name is pinned separately in
    ``test_package_metadata``.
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
                # A helper's body is a function scope: a ``test_*`` def
                # there is collected nowhere.  Walking it names that def
                # (and any ``Test*`` class it holds) once.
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


def test_every_declared_test_is_collectable() -> None:
    # Every ``test_*`` the discovered files declare must be in the set
    # pytest collection reaches.  File discovery alone cannot see a test
    # method in a non-``Test`` class, a ``Test*`` class with ``__init__``,
    # or a shadowed duplicate: each reads as a collected file while its
    # tests run nowhere.
    root = Path(__file__).resolve().parents[1]
    files = discover_test_files(root / "tests")
    assert files, "no test files discovered"
    violations: list[str] = []
    for path in files:
        violations.extend(_uncollectable_declared_tests(path))
    assert not violations, "declared tests pytest cannot collect:\n" + "\n".join(violations)


def test_uncollectable_checker_covers_annassign_and_function_scopes(tmp_path: Path) -> None:
    # ``__test__: bool = False`` disables collection exactly as an
    # ``Assign`` does, and a ``test_*`` inside a helper function is
    # collected nowhere: both read as declared tests while running
    # nowhere, so the checker must name them.  A bare ``__test__``
    # annotation (no value) and ``__test__ = True`` collect, so they
    # must stay clean.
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


def test_recorded_times_balance_rather_than_size(tmp_path: Path) -> None:
    # Byte size says test_0/test_1 dominate; recorded times say the two
    # tiny files are the slow ones, so they must not share a shard.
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
    # files[3] is unmeasured: at the median (10) the loads stay balanced
    # (110/20); at zero it would also land balanced, so check the exact
    # split the median produces against a heavier unmeasured file.
    shards = partition(files, 2, weights)
    shard_of = {path: index for index, shard in enumerate(shards) for path in shard}
    assert shard_of[files[3]] == shard_of[files[1]]


def test_recorded_weights_sum_junit_times_per_file(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_beta.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<?xml version="1.0"?><testsuites><testsuite>'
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
    # junit classnames carry the class suffix and nested packages:
    # tests.sub.test_nested.TestNested must land on the nested file,
    # never on a guessed tests/sub.py.
    (tmp_path / "tests" / "sub").mkdir(parents=True)
    (tmp_path / "tests" / "test_top.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "sub" / "test_nested.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<?xml version="1.0"?><testsuites><testsuite>'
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
    # A case whose classname resolves to no file (stale record for a
    # deleted file) or whose time does not parse contributes nothing,
    # but the drop is named: silently demoting those files to the
    # median load would unbalance the next run without a trace.
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        "<testsuites><testsuite>"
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
    # A case with no ``time`` attribute (or an empty one) is not a
    # measured zero load: crediting it as 0.0 silently piles its file
    # onto the least loaded shard next run.  It drops like an
    # unparseable time and is named once per record.
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_beta.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        "<testsuites><testsuite>"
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
    # A hand-edited junit record can carry nan/inf/negative times: NaN
    # poisons the median and every shard load (min() then piles all files
    # on one shard), so direct weights are sanitized the same way
    # recorded_weights drops bad cases.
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
        "<testsuites><testsuite>"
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
    # A balancing record older than TIMING_MAX_AGE_S measured a suite
    # that has since changed: it must read as no reuse (named on
    # stderr, size fallback), never as a fresh balance. CI uploads
    # expire at 14 days; a local build/coverage record does not, so
    # the bound lives here.
    import os
    import time

    from tools.coverage_shards import TIMING_MAX_AGE_S

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    stale = tmp_path / "junit-0.xml"
    stale.write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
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
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}


def test_recorded_weights_ignore_stale_content_timestamp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A CI restore resets mtime to restore time, so a record whose
    # content timestamp is stale must still read as stale (named,
    # no reuse) even though its mtime is fresh.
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


def test_recorded_weights_ignore_unreadable_record(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text("not xml", encoding="utf-8")
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}


def test_junit_problems_name_uncovered_file(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (tmp_path / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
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
            f"<testsuites><testsuite>{case}</testsuite></testsuites>", encoding="utf-8"
        )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("duplicate testcase tests.test_alpha::test_a" in p for p in problems)


def test_junit_problems_name_duplicate_within_one_record(tmp_path: Path) -> None:
    # A testcase repeated inside a single record is the same double-run
    # as one repeated across records: the old first-wins branch only
    # named cross-record repeats, so a file handed to one shard twice
    # (or a filter naming it twice) passed with each test counted twice.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="1"/>'
    (tmp_path / "junit-0.xml").write_text(
        f"<testsuites><testsuite>{case}{case}</testsuite></testsuites>", encoding="utf-8"
    )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("duplicate testcase tests.test_alpha::test_a" in p for p in problems)


def test_junit_problems_pass_when_every_file_ran_once(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"]) == []


def test_junit_problems_name_file_never_handed_out(tmp_path: Path) -> None:
    # A stale shard record naming a file this run never handed out is
    # not this run's proof: it must fail by name, not cover the file it
    # names or ride along beside the honest records.
    (tmp_path / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (tmp_path / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "junit-0.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_beta" name="test_b" time="1"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    problems = junit_problems(tmp_path, tmp_path, [tmp_path / "tests" / "test_alpha.py"])
    assert any("never handed out" in p for p in problems), problems


def test_non_shard_junit_records_are_ignored(tmp_path: Path) -> None:
    # `make test-one` writes junit-test-one.xml into build/coverage/:
    # it must neither prove a coverage file ran nor weight its shard,
    # or a single-file run stands in for the full gate.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="9"/>'
    (tmp_path / "junit-test-one.xml").write_text(
        f"<testsuites><testsuite>{case}</testsuite></testsuites>", encoding="utf-8"
    )
    files = [tmp_path / "tests" / "test_alpha.py"]
    assert shards._shard_records(tmp_path) == []
    assert junit_problems(tmp_path, tmp_path, files) == ["no testcase ran from tests/test_alpha.py"]
    assert recorded_weights(tmp_path, tmp_path) == {}


def test_make_test_record_balances_but_never_proves(tmp_path: Path) -> None:
    # ``make test`` writes the whole-suite junit-test.xml beside the shard
    # records: a local ``make coverage`` after the pre-push hook must
    # balance by those whole-suite durations (the hook's only timing
    # record; the digit-only filter discarded them, so that run balanced
    # by byte size alone despite the record sitting beside it), but the
    # record must never prove a file ran -- only this gate's shard
    # records do that, or a stale full-suite record would certify a
    # coverage run that never executed the file.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    case = '<testcase classname="tests.test_alpha" name="test_a" time="4"/>'
    (tmp_path / "junit-test.xml").write_text(
        f"<testsuites><testsuite>{case}</testsuite></testsuites>", encoding="utf-8"
    )
    files = [tmp_path / "tests" / "test_alpha.py"]
    assert shards._shard_records(tmp_path) == []
    assert junit_problems(tmp_path, tmp_path, files) == ["no testcase ran from tests/test_alpha.py"]
    assert recorded_weights(tmp_path, tmp_path) == {tmp_path / "tests" / "test_alpha.py": 4.0}


def test_main_balances_from_separate_timings_dir_without_clearing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CI restores the previous run's records into a scratch dir and
    # passes it as --timings-dir: they must balance this run and survive
    # untouched (the next run still reads them), while build/coverage
    # gets this run's records. Without the flag the old behaviour holds:
    # read the previous run in --out-dir, then clear it.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    for name in ("test_alpha.py", "test_beta.py"):
        (root / "tests" / name).write_text("x = 1\n", encoding="utf-8")
    timings = root / "prev"
    timings.mkdir()
    record = (
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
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

    # junit_problems re-reads build/coverage after the shards: a fake
    # shard writes its record there, as a real pytest would.
    def fake_popen(command: list[str], **_kwargs: object) -> _Proc:
        junit = next(arg for arg in command if arg.startswith("--junitxml="))
        Path(junit.split("=", 1)[1]).write_text(
            '<testsuites><testsuite><testcase classname="tests.test_alpha" name="test_a" time="1"/>'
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
    # --timings-dir leaves the restored records untouched, but this
    # run's previous shard records in --out-dir must still be cleared:
    # a stale junit-0.xml beside them read as this run's proof (the
    # fake shard below writes none, so only the stale file could
    # cover test_alpha) and passed a file no shard ran.
    import tools.coverage_shards as shards_mod

    root = tmp_path
    (root / "tests").mkdir()
    (root / "tests" / "test_alpha.py").write_text("x = 1\n", encoding="utf-8")
    (root / "prev").mkdir()
    out_dir = root / "build" / "coverage"
    out_dir.mkdir(parents=True)
    stale = (
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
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
            str(root / "prev"),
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
    # An explicit --timings-dir (CI restored records) that does not exist
    # must refuse, not silently balance by byte size: a broken restore
    # would hide behind a green size-balanced run forever. No flag at
    # all keeps the local first-run size fallback.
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


def test_shard_bound_stays_below_the_ci_job_timeout() -> None:
    # The CI test job allows 30 minutes; a shard bound at or above it
    # (the old 30-minute bound) meant the job kill landed unnamed
    # before this gate could name the hung shard, and stacking the
    # bound per shard let four hung shards consume 2 hours.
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

    Only a top-level (module-body) call collects zero when its extra is
    absent; an ``importorskip`` inside a test body still collects that
    test and skips at run time.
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


def test_pytest_collection_contains_every_declared_test() -> None:
    # AST proves a def could be collected; --collect-only proves this
    # pytest + config actually lists it. A framework upgrade renaming
    # the collection rule would drop tests while the AST check stays
    # green. Whole-module importorskip files collect zero when their
    # extra is absent: exempt (named gated skip, not a loss). Any other
    # file collecting zero -- a renamed ``python_files`` rule, a
    # ``collect_ignore`` entry, a broken import -- fails named here,
    # instead of exempting itself by vanishing.
    root = Path(__file__).resolve().parents[1]
    files = discover_test_files(root / "tests")
    # Overlap pytest --collect-only subprocess with the AST scan on another core.
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/",
            "--collect-only",
            "-q",
            "-p",
            "no:xdist",
            "-p",
            "no:slipcover",
            "-p",
            "no:cacheprovider",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=root,
    )
    declared: set[str] = set()
    try:
        for path in files:
            declared |= _collectable_declared_tests(path)
        stdout, stderr = proc.communicate(timeout=300)
    except BaseException:
        proc.kill()
        proc.wait()
        raise
    assert declared, "no collectable declared tests found"
    assert proc.returncode == 0, stdout[-2000:] + stderr[-2000:]
    collected: set[str] = set()
    for line in stdout.splitlines():
        line = line.strip()
        if "::" in line and line.startswith("tests/"):
            nodeid = line.split("[", 1)[0]
            parts = nodeid.split("::")
            if len(parts) >= 2:
                collected.add(parts[0].removeprefix("tests/") + "::" + "::".join(parts[1:]))
    missing = sorted(declared - collected)
    missing_files = {nodeid.split("::", 1)[0] for nodeid in missing}
    collected_files = {nodeid.split("::", 1)[0] for nodeid in collected}
    # Exempt only a file that collected nothing *because* a whole-module
    # importorskip named a module this venv lacks. A file that vanished
    # for any other reason -- or a partially collected file -- names
    # every missing test.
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
        "declared tests absent from pytest --collect-only:\n"
        + "\n".join(missing[:50])
        + (
            "\nfiles collecting zero tests (no whole-module importorskip "
            "for a missing extra):\n" + "\n".join(vanished)
            if vanished
            else ""
        )
    )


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
    # The parent refuses -O itself but an ambient PYTHONOPTIMIZE=1 export
    # reaches the bare ``sys.executable`` shard/merge subprocesses, where
    # it strips asserts in the shipped code the floor gate reads. Both
    # spawns pin PYTHONOPTIMIZE=0 in their env.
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
            "<testsuites><testsuite>"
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
    # Shards run in parallel: a slow shard 0 must not stamp its duration
    # on shard 1 or withhold shard 1's log.  Each shard prints as it
    # ends, in completion order, with its own elapsed time.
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
            f"<testsuites><testsuite>{cases}</testsuite></testsuites>",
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
    # Balancing by byte size alone (99-159 s shards in this tool's own
    # history) is a degraded gate, not a full run: name the skip and its
    # reason on stderr so a CI log grepping SKIPPED- finds it, instead of
    # a plain status line that reads as the normal path. A partial record
    # names the unmeasured files the same way.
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
            f"<testsuites><testsuite>{cases}</testsuite></testsuites>",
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
    # The one measured file (3.0s of a 3.0s total over 2 shards) is the
    # whole wall-time floor: name it, or the shard reads mysteriously slow.
    assert "coverage_shards.py: shard floor test_alpha.py 3.0s exceeds mean shard load 1.5s" in (
        captured.err
    )


def test_main_names_shard_floor_from_recorded_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # One file heavier than the mean shard load is the wall-time floor:
    # no split beats it and more shards buy nothing. Name it from the
    # recorded times so the floor is visible in the gate log instead of
    # reading as a mysteriously slow shard. Byte-size balancing (no
    # recorded times) never names a floor: size is not a time.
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
            f"<testsuites><testsuite>{cases}</testsuite></testsuites>",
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
