"""Property drive-through for the LLM-seed Atheris harness.

Same harness body as ``tests/fuzz_llm_seed.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes: the committed provider-envelope /
fenced-markdown seeds behind drawn byte patches and an optional
truncation, plus arbitrary small bytes, so the shared ``run_one_input``
assertions (empty results only, seed shape invariants, determinism)
execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_seed
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_llm_seed import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_llm_seed")


_SEEDS_DIR = Path(__file__).parent / "fixtures" / "llm_seed"
_SEEDS = tuple(sorted(p.read_bytes() for p in _SEEDS_DIR.iterdir() if p.is_file()))
_MUTATE_SPAN = 512


@st.composite
def _mutated_seeds(draw: st.DrawFn) -> bytes:
    """A seed file with drawn patches and an optional truncation."""
    return mutated_seed(draw, _SEEDS, span_limit=_MUTATE_SPAN)


@settings(max_examples=50, deadline=None)
@given(_mutated_seeds())
def test_generated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented empty results only, accepted seeds shaped."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented empty results."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    assert _SEEDS, "llm_seed seed corpus must not be empty"
    for seed in _SEEDS:
        _run_one_input(seed)
