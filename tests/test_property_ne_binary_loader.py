"""Property drive-through for the NE binary-loader Atheris harness.

Same harness body as ``tests/fuzz_ne_binary_loader.py`` (Hypothesis in
CI, libFuzzer locally).  Generated shapes mirror the other NE twins:
the committed ``mini_ne.exe`` / ``ne_segment_loader/segment_calls.exe``
seeds under drawn byte patches and an optional truncation, plus
arbitrary small bytes, so the shared ``run_one_input`` assertions
(``NeParseError`` only, loader geometry, sweep bounds, re-load pair)
execute over generated inputs.  A pinned well-formed seed runs
unsuppressed so an always-refusing loader cannot pass vacuously.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_ne_binary_loader import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_ne_binary_loader")

_SEEDS = [
    Path(__file__).parent / "fixtures" / "mini_ne.exe",
    Path(__file__).parent / "fixtures" / "ne_segment_loader" / "segment_calls.exe",
]
_MUTATE_SPAN = 1024


@settings(max_examples=50, deadline=None)
@given(mutated_strategy(_SEEDS, _MUTATE_SPAN)())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: ``NeParseError`` only, accepted loads consistent."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: loader fails documented or keeps geometry."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """The committed seeds run clean, and at least one loads + sweeps."""
    import tempfile

    from rebrew.formats.ne_loader import enumerate_ne_functions, load_ne_binary

    accepted = 0
    for seed in _SEEDS:
        blob = seed.read_bytes()
        assert blob, f"{seed.name} seed must not be empty"
        _run_one_input(blob)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seed.exe"
            path.write_bytes(blob)
            info = load_ne_binary(path)
            accepted += bool(enumerate_ne_functions(info))
    assert accepted, "no seed produced functions; harness would pass vacuously"
