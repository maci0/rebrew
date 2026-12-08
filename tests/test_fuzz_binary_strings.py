"""Property drive-through for the binary-strings Atheris harness.

Same harness body as ``tests/fuzz_binary_strings.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_binary_strings.py``: the committed binary seeds
with drawn byte patches and an optional truncation (the first drawn byte
selects the scan length), plus arbitrary small bytes, so the shared
``run_one_input`` assertions (scanners never raise, entries well-formed
and VA-ordered, truncation only drops, ``string_refs`` keys stay in the
string set) execute over generated inputs.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_binary_strings import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_binary_strings", Path(__file__).with_name("fuzz_binary_strings.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEEDS = (
    (Path(__file__).parent / "fixtures" / "mini_pe.exe").read_bytes(),
    (Path(__file__).parent / "fixtures" / "mini_ne.exe").read_bytes(),
    (Path(__file__).parent / "fixtures" / "mini.elf").read_bytes(),
)
_MUTATE_SPAN = 1024


@st.composite
def _mutated_images(draw: st.DrawFn) -> bytes:
    """A seed image (length byte prepended) with drawn patches/truncation."""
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
    return bytes([draw(st.integers(min_value=0, max_value=255))]) + bytes(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: scanners/iter_strings/string_refs stay consistent."""
    _drive(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the harness's documented paths."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    for seed in _SEEDS:
        assert seed, "binary-strings seed corpus must not be empty"
        _drive(b"\x04" + seed)
