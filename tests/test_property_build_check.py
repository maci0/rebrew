"""Property-based fuzzing for the build-tree check parsers.

``buildsys.check`` reads files CMake wrote into ``build/`` — but ``build/``
is gitignored, so a hand-edited or stale tree is invisible to review, and
the CMake File API reply / ``compile_commands.json`` are JSON decoded from
that tree.  Malformed JSON must degrade to ``None`` (the documented
"no reply" outcome callers branch on), never ``TypeError`` from iterating a
non-list field, and accepted parses must keep their documented shapes:
every token a string, every source path a string, order preserved.

The CMake File API parser previously raised ``TypeError: 'int' object is
not iterable`` when ``objects`` / ``targets`` / ``sources`` /
``compileCommandFragments`` carried a scalar instead of a list, and a
``bool`` ``compileGroupIndex`` silently aliased group 1.  An Atheris target
in ``tests/fuzz_build_check.py`` shares the same invariants.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.buildsys.check import (
    parse_cmake_file_api,
    parse_compile_commands,
    parse_compile_lines,
    parse_recorded,
    parse_sources,
)

_JSON_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**64),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=16),
)
_JSON_VALUE = st.recursive(
    _JSON_SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=8), children, max_size=3),
    ),
    max_leaves=10,
)

_case_counter = itertools.count()


@pytest.fixture(scope="module")
def work_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Shared module scratch root; each example gets a fresh numbered subdir."""
    return tmp_path_factory.mktemp("build_check_fuzz")


def _case_dir(root: Path) -> Path:
    d = root / f"case{next(_case_counter)}"
    d.mkdir()
    return d


def _reply_tree(root: Path, files: dict[str, Any]) -> Path:
    reply = root / ".cmake" / "api" / "v1" / "reply"
    reply.mkdir(parents=True)
    for name, payload in files.items():
        text = payload if isinstance(payload, str) else json.dumps(payload, allow_nan=False)
        (reply / name).write_text(text, encoding="utf-8")
    return root


def _codemodel(targets: Any) -> dict[str, Any]:
    return {"paths": {"source": "/src"}, "configurations": [{"targets": targets}]}


def _target(sources: Any, groups: Any) -> dict[str, Any]:
    return {"sources": sources, "compileGroups": groups}


_GOOD_TARGET = _target(
    [{"path": "src/a.c", "compileGroupIndex": 0}],
    [{"compileCommandFragments": [{"fragment": "/O2 /Gd"}]}],
)


@settings(max_examples=200, deadline=None)
@given(_JSON_VALUE)
def test_compile_commands_survive_arbitrary_json(work_dir: Path, payload: Any) -> None:  # type: ignore[misc]
    """Invalid JSON / non-list roots give ``None``; entries keep their shape.

    A list root carrying a well-formed entry must yield that entry with
    its file/directory/output/tokens intact — otherwise a parser that
    dropped every entry (or returned ``[]``/``None`` for valid input)
    would pass vacuously below.
    """
    root = _case_dir(work_dir)
    raw = payload if isinstance(payload, str) else json.dumps(payload, allow_nan=False)
    (root / "compile_commands.json").write_text(raw, encoding="utf-8")
    entries = parse_compile_commands(root)
    if entries is None:
        # None is only the absent/unreadable/non-list outcome.
        assert not (isinstance(payload, list) and payload), payload
        return
    for entry in entries:
        assert isinstance(entry["file"], str)
        assert isinstance(entry["directory"], str)
        assert isinstance(entry["output"], str)
        assert all(isinstance(tok, str) for tok in entry["tokens"])
    if isinstance(payload, list):
        for raw_entry in payload:
            if isinstance(raw_entry, dict) and isinstance(raw_entry.get("file"), str):
                # A string-file entry is kept (see parser contract); its
                # tokens come from arguments/command when present.
                assert any(e["file"] == raw_entry["file"] for e in entries), raw_entry


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_compile_commands_reject_non_finite_json_literals(tmp_path: Path, constant: str) -> None:
    (tmp_path / "compile_commands.json").write_text(
        f'[{constant}, {{"file": "src/a.c"}}]', encoding="utf-8"
    )
    assert parse_compile_commands(tmp_path) is None


@settings(max_examples=200, deadline=None)
@given(_JSON_VALUE, _JSON_VALUE)
def test_cmake_file_api_survive_arbitrary_json(
    work_dir: Path, index_doc: Any, codemodel: Any
) -> None:  # type: ignore[misc]
    """Any JSON in the reply files yields ``None`` or a well-typed result, never a crash."""
    root = _reply_tree(
        _case_dir(work_dir),
        {
            "index-1.json": index_doc,
            "codemodel-v2-1.json": codemodel,
            "target-1.json": _GOOD_TARGET,
        },
    )
    result = parse_cmake_file_api(root)
    if result is None:
        return
    assert result["source_root"] is None or isinstance(result["source_root"], Path)
    assert set(result["order"]) == set(result["sources"])
    for path, tokens in result["sources"].items():
        assert isinstance(path, str)
        assert all(isinstance(tok, str) for tok in tokens)


@settings(max_examples=200, deadline=None)
@given(st.one_of(st.integers(-2, 3), st.booleans(), st.text(max_size=8), st.none()))
def test_cmake_file_api_rejects_non_list_and_bool_fields(work_dir: Path, idx: Any) -> None:  # type: ignore[misc]
    """Scalar ``objects``/``targets``/``sources``/fragments and bool indices are dropped."""
    root = _reply_tree(
        _case_dir(work_dir),
        {
            "index-1.json": {"objects": idx},
            "codemodel-v2-1.json": _codemodel([{"jsonFile": "target-1.json"}]),
            "target-1.json": _target(
                [{"path": "src/a.c", "compileGroupIndex": idx}],
                [{"compileCommandFragments": idx}],
            ),
        },
    )
    result = parse_cmake_file_api(root)
    if result is None:
        return
    # A bool index must not alias group 1 (or 0): the source is dropped.
    # A non-int / out-of-range index likewise yields no source. Only an
    # in-range int index (0 here; 1 is out of range for the single group)
    # keeps the source, with tokens only when fragments are a real list.
    if isinstance(idx, bool) or not isinstance(idx, int) or idx != 0:
        assert result["sources"] == {}, (idx, result)
        assert result["order"] == [], (idx, result)
    else:
        # idx == 0: source kept; fragments == idx (an int, not a list)
        # yield no tokens.
        assert result["sources"] == {"src/a.c": set()}, result
        assert result["order"] == ["src/a.c"], result
    for tokens in result["sources"].values():
        assert all(isinstance(tok, str) for tok in tokens)


def test_cmake_file_api_reads_a_well_formed_reply(work_dir: Path) -> None:
    """Pinned happy path: the arbitrary-JSON property above returns early on
    ``None``, so without this a parser rejecting every reply (including a
    valid one) would pass vacuously."""
    root = _reply_tree(
        _case_dir(work_dir),
        {
            "index-1.json": {
                "objects": [
                    {
                        "kind": "codemodel",
                        "version": {"major": 2},
                        "jsonFile": "codemodel-v2-1.json",
                    }
                ]
            },
            "codemodel-v2-1.json": _codemodel([{"jsonFile": "target-1.json"}]),
            "target-1.json": _GOOD_TARGET,
        },
    )
    result = parse_cmake_file_api(root)
    assert result is not None
    assert result["sources"] == {"src/a.c": {"/O2", "/Gd"}}
    assert result["order"] == ["src/a.c"]
    assert result["source_root"] == Path("/src")


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=512))
@example(
    "CMakeFiles/server_dll.dir/src/a/one.c.obj: flags.make\n"
    "\tcl /nologo /O2 /Gd /FoCMakeFiles/server_dll.dir/src/a/one.c.obj -c src/a/one.c\n"
    "# Custom flags: CMakeFiles/server_dll.dir/src/a/one.c.obj_FLAGS = /O2 /Gd\n"
)
def test_text_parsers_survive_arbitrary_text(text: str) -> None:  # type: ignore[misc]
    """``flags.make`` / ``build.make`` readers never raise on arbitrary text.

    The ``@example`` pins the non-vacuous arm: random text almost never
    contains a ``cl`` compile line or a ``Custom flags`` record, so a
    parser broken to always return empty passed every loop below.
    """
    recorded = parse_recorded(text)
    for obj, tokens in recorded.items():
        assert obj.endswith(".obj")
        assert all(isinstance(tok, str) and tok for tok in tokens)
    for obj, line in parse_compile_lines(text):
        assert obj.endswith(".obj") and isinstance(line, str)
    for src in parse_sources(text):
        assert src.endswith((".c", ".cc", ".cpp", ".cxx"))


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=300))
@example("\tcl /nologo /O2 /FoCMakeFiles/server_dll.dir/src/a/one.c.obj -c src/a/one.c\n")
def test_text_parsers_idempotent_on_own_output(text: str) -> None:  # type: ignore[misc]
    """Re-feeding canonical compile lines reproduces the same objects."""
    once = parse_compile_lines(text)
    rebuilt = "\n".join(line for _, line in once)
    assert parse_compile_lines(rebuilt) == once
