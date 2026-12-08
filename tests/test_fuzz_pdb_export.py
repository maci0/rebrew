"""Property drive-through for the PDB-export Atheris harness.

Same harness body as ``tests/fuzz_pdb_export.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_pdb_export.py``: the committed PE seeds with drawn byte
patches in the header span and an optional truncation (the CodeView
record surface), plus arbitrary C type spellings drawn from tokens that
reach real ``TypeTable`` branches, so the shared ``run_one_input``
assertions (documented ``none``/self-consistent identity, 32-bit-bounded
type sizes, deterministic re-parse) execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_pdb_export import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_pdb_export")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "pdb_export").glob("*")))
_MUTATE_SPAN = 0x400
_TYPE_TOKENS = st.sampled_from(
    [
        "int",
        "char ",
        "unsigned ",
        "long ",
        "const ",
        "void",
        "*",
        "[",
        "]",
        "(",
        ")",
        "999999999999",
        " ",
        "struct Foo",
        "x",
    ]
)


_mutated_images = mutated_strategy(_SEEDS, _MUTATE_SPAN, prefix=b"\x00")


@st.composite
def _type_spellings(draw: st.DrawFn) -> bytes:
    """A C type spelling (odd selector byte) from branch-reaching tokens."""
    tokens = draw(st.lists(_TYPE_TOKENS, max_size=12))
    selector = draw(st.sampled_from([1, 3]))
    return bytes([selector]) + "".join(tokens).encode()


@settings(max_examples=100, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: hostile records read as ``none`` or a bounded identity."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(_type_spellings())
def test_generated_type_spellings(data: bytes) -> None:  # type: ignore[misc]
    """Generated spellings: untyped or 32-bit-bounded, never raising."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: both surfaces hold their invariants."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("pdb_export", _run_one_input, glob="*", prefix=b"\x00")
