"""Property drive-through for the PDB-catalog Atheris harness.

Same harness body as ``tests/fuzz_pdb_catalog.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_symbols.py`` and ``tests/test_property_catalog_loaders.py``:
the committed PDB/rizin/function-structure/labels seeds behind each
selector (``P``/``R``/``F``/``G``/bare) with drawn byte patches and an
optional truncation, plus arbitrary small bytes, so the shared
``run_one_input`` assertions (documented failures only, accepted rows
keep their shape and re-parse identically) execute over generated
inputs.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_pdb_catalog import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_pdb_catalog", Path(__file__).with_name("fuzz_pdb_catalog.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "pdb_catalog").glob("*")))
_SELECTORS = (b"P", b"R", b"F", b"G", b"")
_MUTATE_SPAN = 1024


@st.composite
def _mutated_seeds(draw: st.DrawFn) -> bytes:
    """A seed behind a drawn selector, with patches and truncation."""
    seed = draw(st.sampled_from(_SEEDS)).read_bytes()
    data = bytearray(seed)
    span = min(_MUTATE_SPAN, len(data)) or 1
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
    return draw(st.sampled_from(_SELECTORS)) + bytes(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_seeds())
def test_generated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented failures only, accepted rows consistent."""
    _drive(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented failures."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness (each selector)."""
    corpus = Path(__file__).parent / "fixtures" / "pdb_catalog"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "pdb_catalog seed corpus must not be empty"
    for seed in seeds:
        raw = seed.read_bytes()
        for selector in _SELECTORS:
            _drive(selector + raw)
