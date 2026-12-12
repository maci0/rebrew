"""Property drive-through for the HTTP-body Atheris harness.

Same harness body as ``tests/fuzz_http_body.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror ``tests/test_utils.py``
TestDecodeHttpBody: the committed ``http_body`` seeds under drawn
selector mutations (charset token and header casing), plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (no escape,
declaration-independent BOM decode, UTF-8 fallback for unusable
charsets) execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_http_body import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_http_body")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "http_body").glob("*")))
_MUTATE_SPAN = 64


@settings(max_examples=50, deadline=None)
@given(mutated_strategy(_SEEDS, _MUTATE_SPAN)())
def test_generated_bodies(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: hostile charsets never raise; BOMs outrank them."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the replacement-semantics contract."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("http_body", _run_one_input)
