"""Property drive-through for the coverage-input Atheris harness.

Same harness body as ``tests/fuzz_coverage_input.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_coverage_input.py``: the committed v6.24.0
envelope seeds behind both selector parities (envelope vs verification
records) with drawn byte patches and an optional truncation, plus
arbitrary small bytes, so the shared ``run_one_input`` assertions
(``CoverageInputError`` only, canonical round-trip and digest agreement)
execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_seed
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_coverage_input import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_coverage_input")


_COMPAT = Path(__file__).parent / "fixtures" / "coverage_input_compat" / "v6.24.0"
_SEEDS = tuple(sorted(p.read_bytes() for p in _COMPAT.rglob("envelope.json")))
_MUTATE_SPAN = 1024


@st.composite
def _mutated_envelopes(draw: st.DrawFn) -> bytes:
    """A seed envelope behind a drawn selector, with patches/truncation."""
    data = mutated_seed(draw, _SEEDS, span_limit=_MUTATE_SPAN)
    selector = draw(st.sampled_from([b"\x00", b"\x01"]))
    return selector + data


@settings(max_examples=50, deadline=None)
@given(_mutated_envelopes())
def test_generated_envelopes(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted values round-trip."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond ``CoverageInputError``."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness (both selectors)."""
    assert _SEEDS, "coverage_input_compat seed corpus must not be empty"
    for seed in _SEEDS:
        _run_one_input(b"\x00" + seed)
        _run_one_input(b"\x01" + seed)
