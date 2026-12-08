"""Property-based fuzzing of the Ghidra/discovery JSON loaders.

Ghidra export JSON and rizin ``afl`` output are untrusted input: hand-edited
after an export, written by a third-party tool, or left behind by a crashed
run.  These harnesses assert the invariants callers rely on, so a malformed
payload surfaces as the documented load error instead of an ``AttributeError``
or a silently mis-typed field.
"""

import itertools
import json
import warnings
from typing import Any
lazy from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.catalog.loaders import load_function_structure, load_ghidra_data_labels, parse_rizin_afl
from rebrew.catalog.models import FunctionEntry, GhidraDataLabel

#: Any value a JSON document can carry, including the ones a broken exporter emits.
_json_value = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**64),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=12),
    st.lists(st.integers(), max_size=3),
    st.dictionaries(st.text(max_size=6), st.integers(), max_size=3),
)

_json_entry = st.dictionaries(st.text(max_size=8), _json_value, max_size=6)

# A Ghidra entry with its real keys.  Purely random keys almost never spell
# "label"/"state", so the field-level cases below are what reach the coercion.
_known_entry = st.fixed_dictionaries(
    {},
    optional={
        "va": _json_value,
        "size": _json_value,
        "label": _json_value,
        "state": _json_value,
        "name": _json_value,
        "tool_name": _json_value,
        "ghidra_name": _json_value,
    },
)

#: Half arbitrary keys, half real export keys.
_entry = st.one_of(_json_entry, _known_entry)

#: A loadable label row (nonzero va, positive size) whose ``label`` is not a
#: string: the shape that reached ``_classify_ghidra_label`` and raised
#: ``AttributeError`` on ``.lower()``.  The generic strategies above almost
#: never land on it, so it is spelled out here.
_bad_label_entry = st.builds(
    lambda va, size, label: {"va": va, "size": size, "label": label},
    st.integers(min_value=1, max_value=0xFFFFFFFF),
    st.integers(min_value=1, max_value=0xFFFF),
    st.one_of(
        st.integers(),
        st.floats(allow_nan=True, allow_infinity=True),
        st.booleans(),
        st.lists(st.integers(), min_size=1, max_size=3),
        st.dictionaries(st.text(max_size=4), st.integers(), min_size=1, max_size=3),
    ),
)

# The loaders look for a fixed filename, and they memoize a decode per path
# (stat-fingerprinted), so each example gets its own directory under one
# temporary root: a rewritten file alone would not defeat the cache.
_case_counter = itertools.count()


@pytest.fixture(scope="module")
def work_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Shared module scratch root; each example gets a fresh numbered subdir."""
    return tmp_path_factory.mktemp("catalog_loaders_fuzz")


def _case_dir(root: Path) -> Path:
    d = root / f"case{next(_case_counter)}"
    d.mkdir()
    return d


def _write_json(directory: Path, name: str, payload: Any) -> Path:
    path = directory / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@settings(max_examples=200, deadline=None)
@given(st.lists(st.one_of(_entry, _bad_label_entry), max_size=8))
def test_ghidra_data_labels_survive_arbitrary_json(
    work_dir: Path, entries: list[dict[str, Any]]
) -> None:  # type: ignore[misc]
    """Every surviving entry is a fully typed label; nothing raises.

    A non-string ``label`` previously reached ``_classify_ghidra_label`` and
    raised ``AttributeError`` on ``.lower()``.
    """
    src = _case_dir(work_dir)
    _write_json(src, "ghidra_data_labels.json", entries)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        labels = load_ghidra_data_labels(src)

    for va, gdl in labels.items():
        assert isinstance(gdl, GhidraDataLabel)
        assert va == gdl.va != 0
        assert gdl.size > 0
        assert isinstance(gdl.label, str)
        assert isinstance(gdl.state, str)
        assert gdl.state in ("data", "thunk")
        assert (gdl.state == "thunk") == gdl.label.lower().startswith("thunk_")


@settings(max_examples=200, deadline=None)
@given(st.lists(_bad_label_entry, min_size=1, max_size=8))
def test_ghidra_data_labels_reject_non_string_label(
    work_dir: Path, entries: list[dict[str, Any]]
) -> None:  # type: ignore[misc]
    """A loadable row whose ``label`` is not a string is dropped, not a crash.

    ``GhidraDataLabel.from_dict`` promised ``label: str`` while passing the raw
    JSON value through, so ``_classify_ghidra_label`` raised ``AttributeError``
    on ``.lower()`` for a hand-edited or half-written export.
    """
    src = _case_dir(work_dir)
    _write_json(src, "ghidra_data_labels.json", entries)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        labels = load_ghidra_data_labels(src)

    # Every row here is loadable (va > 0, size > 0) but carries a
    # non-string label, so `_coerce_str` must drop it to "" (never
    # stringify it: 123 -> "123" would reach `_classify_ghidra_label` and
    # render as a real label) and the loader must keep the row with that
    # empty label and default state (mirrors the unit test
    # `test_non_string_label_does_not_crash` in test_catalog_loaders.py).
    # Only `isinstance(str)` would also pass if the label were kept raw
    # (non-string labels are checked by isinstance, but a stringified
    # non-empty label would pass too) — pin the exact coercion instead.
    for gdl in labels.values():
        assert gdl.label == "", gdl
        assert gdl.state == "data", gdl
    # Non-finite float labels (inf/-inf/NaN) are written by `json.dumps`
    # as bare `Infinity`/`NaN`, which strict msgspec decoding rejects for
    # the whole document — the loader then returns {} with a corrupt
    # warning. That document-level outcome is legitimate, not a dropped
    # row: assert the finite-label rows exactly when no non-finite label
    # is present, and only the per-survivor coercion above otherwise.

    def _finite(label: Any) -> bool:
        import math

        return not isinstance(label, float) or math.isfinite(label)

    if all(_finite(e["label"]) for e in entries):
        seen: set[Any] = set()
        expected: set[Any] = set()
        for e in entries:
            if e["va"] not in seen:
                seen.add(e["va"])
                expected.add(e["va"])
        assert {gdl.va for gdl in labels.values()} == expected


@settings(max_examples=200, deadline=None)
@given(st.lists(_entry, max_size=8))
def test_function_structure_survive_arbitrary_json(
    work_dir: Path, entries: list[dict[str, Any]]
) -> None:  # type: ignore[misc]
    """Decodable entries are fully typed; unusable ones raise the documented ValueError."""
    path = _write_json(_case_dir(work_dir), "function_structure.json", entries)
    try:
        loaded = load_function_structure(path)
    except ValueError:
        # A corrupt document, or an entry with no usable va/size: the
        # documented contract, which cached_function_list handles.
        return
    for entry in loaded:
        assert isinstance(entry, FunctionEntry)
        assert isinstance(entry.va, int) and isinstance(entry.size, int)
        assert entry.va >= 0 and entry.size >= 0
        assert isinstance(entry.name, str) and isinstance(entry.tool_name, str)


@settings(max_examples=200, deadline=None)
@given(st.lists(_entry, max_size=8))
def test_function_entry_from_dict_types_hold(entries: list[dict[str, Any]]) -> None:  # type: ignore[misc]
    """A dict that decodes at all produces a fully typed FunctionEntry.

    Type alone is vacuous here (as in ``GhidraDataLabel`` above): a
    ``from_dict`` that always returned ``va=0, size=0, name=""`` satisfies
    every isinstance check while dropping a real function.  Each field is
    pinned to the documented coercion: ``va``/``size`` parse via
    :class:`try_parse_int` (ints and integral floats pass, bools and
    non-integral floats fail) and reject negatives; ``name`` falls back
    ``name`` -> ``ghidra_name`` -> ``tool_name`` on falsy values and
    ``tool_name`` falls back ``tool_name`` -> ``ghidra_name``, each coerced
    to ``""`` when the chosen value is not a string.
    """
    from rebrew.utils import try_parse_int

    def _coerce(value: Any) -> str:
        return value if isinstance(value, str) else ""

    for d in entries:
        va, size = try_parse_int(d.get("va")), try_parse_int(d.get("size"))
        if va is None or size is None or va < 0 or size < 0:
            with pytest.raises(ValueError):
                FunctionEntry.from_dict(d)
            continue
        entry = FunctionEntry.from_dict(d)
        assert type(entry.va) is int and type(entry.size) is int, d
        assert (entry.va, entry.size) == (va, size), d
        assert entry.name == _coerce(
            d.get("name") or d.get("ghidra_name") or d.get("tool_name", "")
        ), d
        assert entry.tool_name == _coerce(d.get("tool_name") or d.get("ghidra_name", "")), d


def test_function_entry_from_dict_keeps_valid_values() -> None:
    """A well-formed export row survives verbatim (anchors the property above)."""
    assert FunctionEntry.from_dict(
        {"va": 0x1000, "size": 16, "name": "_f", "tool_name": "FUN_1000"}
    ) == FunctionEntry(va=0x1000, size=16, name="_f", tool_name="FUN_1000")
    assert FunctionEntry.from_dict({"va": "0x1000", "size": "16", "ghidra_name": "g_f"}) == (
        FunctionEntry(va=0x1000, size=16, name="g_f", tool_name="g_f")
    )
    # Falsy `name` falls through to `ghidra_name`; a non-string name coerces
    # to "" rather than falling through (123 is truthy, so the chain picks it).
    assert FunctionEntry.from_dict({"va": 1, "size": 2, "name": "", "ghidra_name": "G"}).name == "G"
    assert FunctionEntry.from_dict({"va": 1, "size": 2, "name": 123, "ghidra_name": "G"}).name == ""


@settings(max_examples=200, deadline=None)
@given(st.lists(_entry, max_size=8))
def test_ghidra_data_label_from_dict_types_hold(entries: list[dict[str, Any]]) -> None:  # type: ignore[misc]
    """from_dict never raises, and coerces each field to its exact value.

    Type alone is vacuous here: a ``from_dict`` that always returned
    ``va=0, size=0, label="", state="data"`` satisfies every isinstance
    check while dropping a real label.  Each field is therefore pinned to
    the documented coercion: parseable ints (bools and non-integral floats
    excluded) pass through, a string label passes through, and a known
    grid state passes through — everything else falls back.
    """
    from rebrew.catalog.models import GHIDRA_LABEL_STATES
    from rebrew.utils import try_parse_int

    for d in entries:
        gdl = GhidraDataLabel.from_dict(d)
        assert type(gdl.va) is int and type(gdl.size) is int
        assert gdl.va == (try_parse_int(d.get("va")) or 0), d
        assert gdl.size == (try_parse_int(d.get("size")) or 0), d
        label = d.get("label")
        assert gdl.label == (label if isinstance(label, str) else ""), d
        state = d.get("state")
        expected_state = (
            state if isinstance(state, str) and state in GHIDRA_LABEL_STATES else "data"
        )
        assert gdl.state == expected_state, d


def test_ghidra_data_label_from_dict_keeps_valid_values() -> None:
    """A well-formed export row survives verbatim (anchors the property above)."""
    assert GhidraDataLabel.from_dict(
        {"va": 0x1000, "size": 16, "label": "g_x", "state": "thunk"}
    ) == GhidraDataLabel(va=0x1000, size=16, label="g_x", state="thunk")
    assert GhidraDataLabel.from_dict(
        {"va": "0x1000", "size": "16", "label": "g_y", "state": "data"}
    ) == GhidraDataLabel(va=0x1000, size=16, label="g_y", state="data")


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_parse_rizin_afl_output_shape(text: str) -> None:  # type: ignore[misc]
    """Parsed rows are (va, size, name) with a non-negative va/size and a usable name."""
    rows = parse_rizin_afl(text)
    for va, size, name in rows:
        assert isinstance(va, int) and va >= 0
        assert isinstance(size, int) and size >= 0
        assert isinstance(name, str) and name
    # A placeholder name (`->`, `loc`, `sub.*`) is normalized, never kept.
    assert all(n not in ("->", "loc") and not n.startswith("sub.") for _, _, n in rows)


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_parse_rizin_afl_is_idempotent(text: str) -> None:  # type: ignore[misc]
    """Re-parsing the parser's own canonical output reproduces the same rows."""
    once = parse_rizin_afl(text)
    rebuilt = "\n".join(f"0x{va:08x} {size} {name}" for va, size, name in once)
    assert parse_rizin_afl(rebuilt) == once
