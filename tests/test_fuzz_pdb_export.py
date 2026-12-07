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

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_pdb_export import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_pdb_export", Path(__file__).with_name("fuzz_pdb_export.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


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


@st.composite
def _mutated_images(draw: st.DrawFn) -> bytes:
    """A seed image (selector byte 0) with drawn patches and truncation."""
    seed = draw(st.sampled_from(_SEEDS)).read_bytes()
    data = bytearray(seed)
    span = min(_MUTATE_SPAN, len(data))
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=span - 1), st.binary(min_size=1, max_size=4)
            ),
            max_size=10,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    return b"\x00" + bytes(data)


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
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(_type_spellings())
def test_generated_type_spellings(data: bytes) -> None:  # type: ignore[misc]
    """Generated spellings: untyped or 32-bit-bounded, never raising."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: both surfaces hold their invariants."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "pdb_export"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "pdb_export seed corpus must not be empty"
    for seed in seeds:
        _drive(b"\x00" + seed.read_bytes())
