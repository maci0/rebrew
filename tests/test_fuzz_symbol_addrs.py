"""Property drive-through for the symbol-addrs Atheris harness.

Same harness body as ``tests/fuzz_symbol_addrs.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_parsers.py``: the committed splat symbol seeds with
drawn byte patches and an optional truncation, plus arbitrary small
bytes, so the shared ``run_one_input`` assertions (never raise, accepted
rows keep their strip/non-negative shape, render/parse round-trips)
execute over generated interchange text.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_symbol_addrs import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_symbol_addrs")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "splat_config").glob("*.txt")))
_MUTATE_SPAN = 1024

_mutated_texts = mutated_strategy(_SEEDS, _MUTATE_SPAN)


@settings(max_examples=100, deadline=None)
@given(_mutated_texts())
def test_generated_texts(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: never raise; accepted rows keep their shape."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented shape."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("splat_config", _run_one_input, glob="*.txt")
