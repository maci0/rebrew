"""Property drive-through for the recompile-discovery Atheris harness.

Same harness body as ``tests/fuzz_recompile_discovery.py`` (Hypothesis
in CI, libFuzzer locally).  Generated shapes mirror
``tests/test_recompile_client.py`` and ``tests/test_property_recompile_client.py``:
JSON-ish bodies with drawn feature/compiler fields (wrong types,
unknown names, non-admitted statuses), arbitrary bytes, and the three
HTTP statuses the harness selects, so the shared ``run_one_input``
assertions (``RecompileError`` only, closed feature set, admitted-only
ids, re-serve pair) execute over generated inputs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_recompile_discovery import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_recompile_discovery")


_FIXTURES = Path(__file__).parent / "fixtures" / "recompile"
_SEEDS = (_FIXTURES / "features.json", _FIXTURES / "compilers.json")

_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(max_value=10**6),
    st.sampled_from(["", "msvc-6.0", "admitted", "unavailable", "include-bundles", "pe-runner"]),
    st.text(max_size=16),
)
_ROW = st.dictionaries(
    st.sampled_from(["id", "execution_status", "name"]),
    _SCALAR,
    max_size=3,
)
_BODY = st.one_of(
    st.dictionaries(
        st.sampled_from(["features", "compilers", "detail"]),
        st.one_of(_SCALAR, st.lists(_SCALAR, max_size=4), st.lists(_ROW, max_size=3)),
        max_size=3,
    ),
    st.lists(_ROW, max_size=4),
    st.lists(_SCALAR, max_size=4),
    _SCALAR,
)


def _encode(body: object) -> bytes:
    return json.dumps(body, default=str).encode()


@st.composite
def _discovery_input(draw: st.DrawFn) -> bytes:
    """Selector byte (status) + JSON-ish body, as the harness consumes."""
    return bytes([draw(st.integers(0, 2))]) + _encode(draw(_BODY))


@settings(max_examples=60, deadline=None)
@given(mutated_strategy(list(_SEEDS), 256)())
@example(b"\x00" + _SEEDS[0].read_bytes())
@example(b"\x01" + _SEEDS[1].read_bytes())
def test_mutated_seeds_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: discovery never raises outside RecompileError."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(_discovery_input())
@example(b'\x00[{"id": "", "execution_status": "admitted"}]')
def test_drawn_bodies_keep_the_closed_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Drawn JSON shapes: features stay known, ids stay admitted-only."""
    _run_one_input(data)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: only RecompileError may escape the readers."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("recompile", _run_one_input, glob="*.json")
