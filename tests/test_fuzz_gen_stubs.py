"""Property drive-through for the gen-stubs linker harness.

Same harness body as ``tests/fuzz_gen_stubs.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_gen_stubs.py``: the committed linker-output seed with
drawn byte patches and an optional truncation, plus arbitrary small
bytes, so the shared ``run_one_input`` assertions (quote-free symbols,
total decoration helpers, paste-safe extern decls, library-CSV pair)
execute over generated build logs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_gen_stubs import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_gen_stubs")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "gen_stubs_linker").glob("*")))
_MUTATE_SPAN = 1024

_mutated_logs = mutated_strategy(_SEEDS, _MUTATE_SPAN)


@settings(max_examples=75, deadline=None)
@given(_mutated_logs())
def test_generated_logs(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented shapes only, paste-safe decls."""
    _run_one_input(data)


@settings(max_examples=75, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented shapes."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("gen_stubs_linker", _run_one_input)
