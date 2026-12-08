"""Property drive-through for the NE-slice Atheris harness.

Same harness body as ``tests/fuzz_ne_slice.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_ne_slice.py``: the committed ``mini_ne.exe`` seed
with drawn byte patches and an optional truncation, plus arbitrary
small bytes, so the shared ``run_one_input`` assertions
(``NeParseError`` only, accepted slices keep geometry and account for
every fixup site) execute over generated inputs.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_ne_slice import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_ne_slice", Path(__file__).with_name("fuzz_ne_slice.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEED = (Path(__file__).parent / "fixtures" / "mini_ne.exe").read_bytes()
_MUTATE_SPAN = 512


@st.composite
def _mutated_images(draw: st.DrawFn) -> bytes:
    """The seed image with drawn patches and an optional truncation."""
    data = bytearray(_SEED)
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
    return bytes(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: ``NeParseError`` only, accepted slices consistent."""
    _drive(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: chain walks terminate, slices fail documented."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """The committed seed runs clean through the harness."""
    assert _SEED, "mini_ne.exe seed must not be empty"
    _drive(_SEED)
