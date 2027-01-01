"""Property-based fuzzing for the GA run log (``ga_runs.jsonl``) loader.

``.rebrew/ga_runs.jsonl`` is untrusted input — hand-edited, spliced across
projects by ``--seed-solutions-file``, or left torn by a crashed batch — and
``load_solutions`` derives the winning solution fingerprint from it.  A single
malformed record must never break seeding for the whole batch or crash the
caller.  The harnesses below feed arbitrary JSON values, structure-aware win
records, and raw log bytes, and assert:

* the loader never raises for any log content (malformed lines/records are
  skipped, per the documented contract);
* every surviving entry is a fully-typed ``SolutionEntry`` whose fields have
  the shapes downstream readers rely on (``find_similar`` arithmetic,
  ``seed_mutations`` splat, stale-check string compare);
* the newest win per ``(target, symbol)`` wins, and a win written through
  ``record_ga_run`` reads back unchanged (pair assertion across the
  persistence boundary).

The Atheris (libFuzzer) entry point sharing the loader invariants below
is ``tests/fuzz_ga_runs_log.py``; its seed corpus is
``tests/fixtures/ga_runs/ga_runs.jsonl``.
"""

from __future__ import annotations

import dataclasses
import itertools
import json
import math
import os
import threading
from typing import TYPE_CHECKING, Any
lazy from pathlib import Path

import pytest
from fuzz_harness import load_run_one_input
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.matcher.solutions import (
    _entry_from_record,
    load_solutions_file,
)

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_ga_runs_log import run_one_input as _ga_run_one_input
else:
    _ga_run_one_input = load_run_one_input("fuzz_ga_runs_log")

_MAX_EXAMPLES = 100

#: Any value a JSON document can carry, including broken-exporter shapes.
_json_scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**64),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=12),
)

_json_value = st.one_of(
    _json_scalar,
    st.lists(_json_scalar, max_size=3),
    st.dictionaries(st.text(max_size=6), _json_scalar, max_size=3),
)

_RECORD_KEYS = (
    "symbol",
    "cflags",
    "size",
    "source_file",
    "target",
    "score",
    "solved_at",
    "generations",
    "mutations",
    "source_sha",
    "matched",
    "ts",
    "va",
)


def _assert_well_typed(entry: Any) -> None:
    """The shapes ``find_similar`` / the seeding loop actually consume."""
    assert isinstance(entry.symbol, str) and entry.symbol
    assert isinstance(entry.cflags, str)
    assert isinstance(entry.source_file, str)
    assert isinstance(entry.target, str)
    assert isinstance(entry.size, int) and not isinstance(entry.size, bool)
    assert isinstance(entry.score, (int, float)) and not isinstance(entry.score, bool)
    # A stored NaN/inf score is a claim about a GA fitness that never
    # existed: ``record_ga_run`` writes it as null, so a surviving entry
    # with a non-finite score is a corrupted record, not a fingerprint.
    assert math.isfinite(entry.score)
    assert isinstance(entry.generations, int) and not isinstance(entry.generations, bool)
    assert isinstance(entry.solved_at, str)
    assert isinstance(entry.source_sha, str)
    assert isinstance(entry.mutations, tuple)
    assert all(isinstance(m, str) for m in entry.mutations)


@st.composite
def _record_with_valid_identity(draw: st.DrawFn) -> dict[str, Any]:  # type: ignore[misc]
    """A record whose required identity fields are always valid.

    Pure random keys almost never spell all of symbol/cflags/size/
    source_file, so the coercion of the *optional* fields would never be
    reached.  This strategy always supplies them, and draws every optional
    field from adversarial JSON values.
    """
    record: dict[str, Any] = {
        "symbol": draw(st.text(alphabet="_abc", min_size=1, max_size=8)),
        "cflags": draw(st.text(max_size=8)),
        "size": draw(st.integers(1, 0x100000)),
        "source_file": draw(st.text(alphabet="ab/c.", min_size=1, max_size=8)),
        "target": draw(st.text(alphabet="ABC", max_size=3)),
        "matched": True,
    }
    for key in ("score", "solved_at", "generations", "mutations", "source_sha"):
        if draw(st.booleans()):
            record[key] = draw(_json_value)
    return record


def _check_entry_from_record_never_raises(record: dict[str, Any]) -> None:  # type: ignore[misc]
    """Any record shape coerces to None or a fully-typed entry — never raises."""
    entry = _entry_from_record(record)
    if entry is not None:
        _assert_well_typed(entry)


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(_record_with_valid_identity())
def test_valid_identity_optional_fields_typed(record: dict[str, Any]) -> None:  # type: ignore[misc]
    """With valid identity, mistyped optional fields are rejected or coerced typed.

    A surviving entry must never carry a string ``generations``, a non-string
    ``solved_at``/``source_sha``, a non-string mutation, or a non-finite
    score: downstream readers do arithmetic/comparisons on them.
    """
    entry = _entry_from_record(record)
    # Identity is valid by construction, so a record with all optional
    # fields absent/valid must survive; otherwise an always-None
    # `_entry_from_record` passes vacuously via `if entry`. The only
    # legitimate None is a mistyped optional field; `_assert_well_typed`
    # pins the surviving shape.
    if entry is None:
        optional_keys = ("score", "solved_at", "generations", "mutations", "source_sha")
        assert any(k in record for k in optional_keys), record
        return
    _assert_well_typed(entry)
    # Identity fields round-trip unchanged: a coercion that dropped or
    # rewrote symbol/cflags/size/source_file would pass the type checks.
    assert entry.symbol == record["symbol"]
    assert entry.cflags == record["cflags"]
    assert entry.size == record["size"]
    assert entry.source_file == record["source_file"]


@st.composite
def _well_typed_record(draw: st.DrawFn) -> dict[str, Any]:  # type: ignore[misc]
    """A win record whose every field, optional ones included, has its documented type."""
    record: dict[str, Any] = {
        "symbol": draw(st.text(alphabet="_abc", min_size=1, max_size=8)),
        "cflags": draw(st.text(max_size=8)),
        "size": draw(st.integers(1, 0x100000)),
        "source_file": draw(st.text(alphabet="ab/c.", min_size=1, max_size=8)),
        "target": draw(st.text(alphabet="ABC", max_size=3)),
        "matched": True,
    }
    optional = {
        "score": st.one_of(
            st.floats(allow_nan=False, allow_infinity=False), st.integers(-(2**53), 2**53)
        ),
        "solved_at": st.text(max_size=8),
        "generations": st.integers(0, 10_000),
        "mutations": st.lists(st.text(max_size=6), max_size=3),
        "source_sha": st.text(alphabet="0123456789abcdef", max_size=8),
    }
    for key, values in optional.items():
        if draw(st.booleans()):
            record[key] = draw(values)
    return record


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(_well_typed_record())
def test_well_typed_record_survives_with_its_fields(record: dict[str, Any]) -> None:  # type: ignore[misc]
    """A record with every field well typed is a usable win, carried over verbatim."""
    entry = _entry_from_record(record)
    assert entry is not None, record
    _assert_well_typed(entry)
    assert (entry.symbol, entry.cflags, entry.size, entry.source_file, entry.target) == (
        record["symbol"],
        record["cflags"],
        record["size"],
        record["source_file"],
        record["target"],
    )
    assert entry.score == record.get("score", 0.0)
    assert entry.solved_at == record.get("solved_at", "")
    assert entry.generations == record.get("generations", 0)
    assert entry.mutations == tuple(record.get("mutations", ()))
    assert entry.source_sha == record.get("source_sha", "")


def _check_entry_from_record_malformed_fields_rejected(record: dict[str, Any]) -> None:  # type: ignore[misc]
    """A record whose required fields are mistyped returns None, not a half entry.

    The previous form asserted only necessary conditions on the *input*
    when an entry survived, so a survivor carrying a mistyped optional
    field (a string ``generations``, a bool/NaN ``score``, a bare-string
    ``mutations`` that splats per character) passed while poisoning
    ``find_similar`` arithmetic.  Pin the exact oracle instead: a survivor
    must have usable identity fields in the input, its optional values
    must survive verbatim (list ``mutations`` -> tuple, ``None`` score ->
    0.0, absent optionals -> defaults), and every other shape is ``None``.
    """
    entry = _entry_from_record(record)
    usable_identity = (
        isinstance(record.get("symbol"), str)
        and bool(record["symbol"])
        and isinstance(record.get("cflags"), str)
        and isinstance(record.get("source_file"), str)
        and isinstance(record.get("target", ""), str)
        and isinstance(record.get("size"), int)
        and not isinstance(record.get("size"), bool)
    )
    if entry is None:
        # Rejection is legitimate only for a missing/mistyped identity or a
        # mistyped optional field: with usable identity, the optional
        # oracle must fail.
        if usable_identity:
            assert (
                not _optional_fields_survive(record)
                or isinstance(record.get("generations", 0), bool)
                or not isinstance(record.get("generations", 0), int)
                or not isinstance(record.get("solved_at", ""), str)
                or not isinstance(record.get("source_sha", ""), str)
            ), record
        return
    assert usable_identity, record
    _assert_well_typed(entry)
    assert entry.symbol == record["symbol"]
    assert entry.cflags == record["cflags"]
    assert entry.source_file == record["source_file"]
    assert entry.target == record.get("target", "")
    assert entry.size == record["size"]
    assert entry.generations == record.get("generations", 0)
    assert entry.solved_at == record.get("solved_at", "")
    assert entry.source_sha == record.get("source_sha", "")
    raw_score = record.get("score", 0.0)
    assert entry.score == (0.0 if raw_score is None else raw_score)
    raw_mutations = record.get("mutations", ())
    assert entry.mutations == tuple(raw_mutations)


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(st.dictionaries(st.sampled_from(_RECORD_KEYS), _json_value, max_size=8))
def test_entry_from_drawn_record(record: dict[str, Any]) -> None:
    """Both record properties over the same drawn record."""
    _check_entry_from_record_never_raises(record)
    _check_entry_from_record_malformed_fields_rejected(record)


def _optional_fields_survive(record: dict[str, Any]) -> bool:
    """Whether *record*'s optional fields pass ``_entry_from_record``'s checks."""
    score = record.get("score", 0.0)
    if score is not None and (
        not isinstance(score, (int, float)) or isinstance(score, bool) or not math.isfinite(score)
    ):
        return False
    mutations = record.get("mutations", ())
    if isinstance(mutations, str):
        return False
    try:
        normalized = tuple(mutations)
    except TypeError:
        return False
    return all(isinstance(m, str) for m in normalized)


def test_entry_from_record_optional_coercions_are_exact() -> None:
    """Anchors for the oracle above: each coercion/rejection is pinned."""
    base = {"symbol": "_f", "cflags": "/O2", "size": 32, "source_file": "a.c", "target": "GAME"}
    scored = _entry_from_record({**base, "score": None})
    assert scored is not None and scored.score == 0.0
    mutated = _entry_from_record({**base, "mutations": ["a"]})
    assert mutated is not None and mutated.mutations == ("a",)
    for bad in (
        {"score": True},
        {"score": float("nan")},
        {"score": float("inf")},
        {"mutations": "abc"},
        {"mutations": [1]},
        {"mutations": 123},
        {"generations": "2"},
        {"generations": True},
        {"solved_at": 5},
        {"source_sha": 5},
        {"size": True},
        {"symbol": ""},
        {"target": 123},
    ):
        assert _entry_from_record({**base, **bad}) is None, bad
    assert _entry_from_record({k: v for k, v in base.items() if k != "size"}) is None


def test_entry_from_record_field_memo_races_once(monkeypatch: Any) -> None:
    """Concurrent first touch shares one memo build, not N racing builds."""
    from thread_util import join_all

    from rebrew.matcher import solutions as solutions_mod

    calls: list[int] = []
    calls_lock = threading.Lock()
    orig_fields = dataclasses.fields

    def counting_fields(cls: Any) -> Any:
        with calls_lock:
            calls.append(1)
        return orig_fields(cls)

    monkeypatch.setattr(dataclasses, "fields", counting_fields)
    monkeypatch.setattr(solutions_mod, "_SOLUTION_ENTRY_FIELDS", None)
    record = {
        "symbol": "_f",
        "cflags": "/O2",
        "size": 32,
        "source_file": "a.c",
        "target": "GAME",
    }
    barrier = threading.Barrier(8, timeout=30)

    def worker() -> None:
        barrier.wait()
        for _ in range(20):
            solutions_mod._entry_from_record(dict(record))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    join_all(threads)
    assert len(calls) <= 1


@pytest.fixture(scope="module")
def ga_fuzz_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("ga_runs_fuzz")


@pytest.fixture(scope="module")
def no_fsync() -> Any:
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(os, "fsync", lambda _fd: None)
        yield


_ga_case_counter = itertools.count()


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_log_bytes_never_raise(ga_fuzz_dir: Path, data: bytes) -> None:  # type: ignore[misc]
    """Raw log bytes — torn writes, garbage, empty — are skipped, never crash."""
    path = ga_fuzz_dir / f"raw_{next(_ga_case_counter)}.jsonl"
    path.write_bytes(data)
    entries = load_solutions_file(path)
    assert isinstance(entries, list)
    for entry in entries:
        _assert_well_typed(entry)
    # The Atheris twin (fuzz_ga_runs_log) drives this same shape through
    # run_one_input; keep the twin collected so harness drift fails here.
    _ga_run_one_input(data)


def test_ga_runs_seed_corpus_passes() -> None:
    """The committed ga_runs seed runs clean through the Atheris harness."""
    seed = Path(__file__).parent / "fixtures" / "ga_runs" / "ga_runs.jsonl"
    assert seed.is_file()
    _ga_run_one_input(seed.read_bytes())


def test_planted_win_survives_malformed_lines(ga_fuzz_dir: Path) -> None:
    """Non-vacuity anchor for ``test_arbitrary_log_bytes_never_raise``."""
    planted_path = ga_fuzz_dir / "ga_runs_planted.jsonl"
    planted_path.write_text(
        '{"symbol": "_f", "cflags": "/O2", "size": 4, "source_file": "src/f.c",'
        ' "target": "MAIN", "score": 1.5, "generations": 2, "solved_at": "",'
        ' "mutations": ["mut_a"], "source_sha": "", "matched": true}\nnot json\n',
        encoding="utf-8",
    )
    planted = load_solutions_file(planted_path)
    assert [(e.target, e.symbol, e.cflags, e.size, e.mutations) for e in planted] == [
        ("MAIN", "_f", "/O2", 4, ("mut_a",))
    ]


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(
    st.lists(st.dictionaries(st.sampled_from(_RECORD_KEYS), _json_value, max_size=6), max_size=8)
)
def test_jsonl_of_records_never_raises(  # type: ignore[misc]
    ga_fuzz_dir: Path, records: list[dict[str, Any]]
) -> None:
    """A JSONL log of arbitrary records loads; winners are well-typed and deduped."""
    path = ga_fuzz_dir / f"recs_{next(_ga_case_counter)}.jsonl"
    lines = [json.dumps(rec, default=str) if not isinstance(rec, str) else rec for rec in records]
    # Inject malformed lines between records.
    lines.insert(0, "not json at all {{{")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    entries = load_solutions_file(path)
    keys = [(e.target, e.symbol) for e in entries]
    assert len(keys) == len(set(keys)), "duplicate (target, symbol) survived dedup"
    assert keys == sorted(keys), "winners are not in (target, symbol) order"
    for entry in entries:
        _assert_well_typed(entry)


_WIN_CFLAGS = st.sampled_from(("/O2", "/Od /Gd", ""))
_WIN_MUTATIONS = st.lists(st.sampled_from(("mut_a", "mut_b")), max_size=3)


@st.composite
def _win_record(draw: st.DrawFn) -> dict[str, Any]:  # type: ignore[misc]
    """A well-formed win record (the shape ``record_ga_run`` writes)."""
    return {
        "ts": "2026-01-01T00:00:00+00:00",
        "target": draw(st.text(alphabet="ABC", max_size=4)),
        "va": str(draw(st.integers(0, 0xFFFFFFFF))),
        "symbol": draw(st.text(alphabet="_abc", min_size=1, max_size=8)),
        "matched": True,
        "score": draw(st.floats(min_value=0.0, max_value=100.0, allow_nan=False)),
        "generations": draw(st.integers(0, 1000)),
        "cflags": draw(_WIN_CFLAGS),
        "size": draw(st.integers(1, 0x100000)),
        "source_file": draw(st.text(alphabet="ab/c.", min_size=1, max_size=10)),
        "mutations": draw(_WIN_MUTATIONS),
    }


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(st.lists(_win_record(), min_size=1, max_size=6))
def test_newest_win_per_key_wins(ga_fuzz_dir: Path, records: list[dict[str, Any]]) -> None:  # type: ignore[misc]
    """Dedup keeps the last record per (target, symbol), in sorted key order."""
    path = ga_fuzz_dir / f"newest_{next(_ga_case_counter)}.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
    entries = load_solutions_file(path)
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        latest[(rec["target"], rec["symbol"])] = rec
    assert [(e.target, e.symbol) for e in entries] == sorted(latest)
    for entry in entries:
        _assert_well_typed(entry)
        assert entry.cflags == latest[(entry.target, entry.symbol)]["cflags"]
        assert entry.size == latest[(entry.target, entry.symbol)]["size"]


@pytest.mark.usefixtures("no_fsync")
@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(_win_record())
def test_write_then_read_round_trips(ga_fuzz_dir: Path, rec: dict[str, Any]) -> None:  # type: ignore[misc]
    """Pair assertion across the persistence boundary: a written win reads back.

    One record per example: ``record_ga_run`` drops a repeat of the previous
    record (a replay is a duplicate, not a new run), so a list of records
    sharing a key does not accumulate — the file holds exactly the wins
    written, newest per key.
    """
    from rebrew.matcher.solutions import record_ga_run

    root = ga_fuzz_dir / f"rt_{next(_ga_case_counter)}"
    (root / ".rebrew").mkdir(parents=True)
    record_ga_run(
        root,
        target=rec["target"],
        va=rec["va"],
        symbol=rec["symbol"],
        matched=True,
        score=rec["score"],
        generations=rec["generations"],
        cflags=rec["cflags"],
        size=rec["size"],
        source_file=rec["source_file"],
        mutations=list(rec["mutations"]),
        solved_at=rec["ts"],
    )
    entries = load_solutions_file(root / ".rebrew" / "ga_runs.jsonl")
    assert [(e.target, e.symbol) for e in entries] == [(rec["target"], rec["symbol"])]
    entry = entries[0]
    _assert_well_typed(entry)
    assert entry.cflags == rec["cflags"]
    assert entry.size == rec["size"]
    assert entry.generations == rec["generations"]
    assert entry.mutations == tuple(rec["mutations"])
