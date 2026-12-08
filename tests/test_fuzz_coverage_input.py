"""Property drive-through for the coverage-input Atheris harness.

Same harness body as ``tests/fuzz_coverage_input.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_coverage_input.py``: the committed v6.24.0
envelope seeds behind both selector parities (envelope vs verification
records) with drawn byte patches and an optional truncation, plus
arbitrary small bytes, so the shared ``run_one_input`` assertions
(``CoverageInputError`` only, canonical round-trip and digest agreement)
execute over generated inputs.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_coverage_input import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_coverage_input", Path(__file__).with_name("fuzz_coverage_input.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_COMPAT = Path(__file__).parent / "fixtures" / "coverage_input_compat" / "v6.24.0"
_SEEDS = tuple(sorted(p.read_bytes() for p in _COMPAT.rglob("envelope.json")))
_MUTATE_SPAN = 1024


@st.composite
def _mutated_envelopes(draw: st.DrawFn) -> bytes:
    """A seed envelope behind a drawn selector, with patches/truncation."""
    seed = draw(st.sampled_from(_SEEDS))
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
    selector = draw(st.sampled_from([b"\x00", b"\x01"]))
    return selector + bytes(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_envelopes())
def test_generated_envelopes(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted values round-trip."""
    _drive(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond ``CoverageInputError``."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness (both selectors)."""
    assert _SEEDS, "coverage_input_compat seed corpus must not be empty"
    for seed in _SEEDS:
        _drive(b"\x00" + seed)
        _drive(b"\x01" + seed)
