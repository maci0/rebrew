"""Property drive-through for the verify-cache Atheris harness.

Same harness body as ``tests/fuzz_verify_cache.py`` (Hypothesis in CI,
libFuzzer locally). Generated shapes mirror the committed cache seeds with
drawn byte patches and an optional truncation, plus arbitrary small bytes,
so the shared ``run_one_input`` assertions (documented ``ValueError`` /
``TypeError`` only, clamped percents, ``to_dict``/``from_dict`` round trip)
execute over generated caches.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_verify_cache import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_verify_cache")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "verify_cache").glob("*.toml")))
_MUTATE_SPAN = max((len(seed.read_bytes()) for seed in _SEEDS), default=1)
_mutated_caches = mutated_strategy(_SEEDS, _MUTATE_SPAN)


@settings(max_examples=100, deadline=None)
@given(_mutated_caches())
def test_generated_caches(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted parses consistent."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented error family."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("verify_cache", _run_one_input, glob="*.toml")
