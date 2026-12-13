"""Property drive-through for the decomp.me Atheris harness.

Same harness body as ``tests/fuzz_decompme.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_decompme.py``: the committed ``decompme`` seeds under
drawn byte patches (surface byte, status selector, then the reply /
ledger body — slug and claim-token shapes included), plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (only
``DecompmeError`` escapes, identifier shapes hold, ledger entries
round-trip) execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_decompme import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_decompme")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "decompme").glob("*")))
_MUTATE_SPAN = 128


@settings(max_examples=50, deadline=None)
@given(mutated_strategy(_SEEDS, _MUTATE_SPAN)())
def test_generated_replies(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: hostile replies/ledgers refuse cleanly, never raise raw."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: only ``DecompmeError``/degrade-to-empty escape."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("decompme", _run_one_input)
