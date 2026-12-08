"""Property drive-through for the binary-loader Atheris harness.

Same harness body as ``tests/fuzz_binary_loader.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror ``tests/fuzz_pe_image.py``:
the committed PE/ELF/NE/MZ seeds with drawn byte patches in the header
span and an optional truncation, plus arbitrary small bytes, so the
shared ``run_one_input`` assertions (documented ``ValueError`` only,
format/sniff agreement, self-consistent section geometry, byte-exact
section reads, deterministic re-parse) execute over generated images.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_binary_loader import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_binary_loader", Path(__file__).with_name("fuzz_binary_loader.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


#: Committed shapes spanning every loader branch: PE32, ELF32 (x86, MIPS,
#: relocatable ARM), NE and plain MZ executables.
_SEED_NAMES = (
    "mini_pe.exe",
    "mini.elf",
    "mini_ne.exe",
    "tc16_hello.exe",
    "mini_mips32.elf",
    "thumb_arm.o",
)
_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / name) for name in _SEED_NAMES))
#: Mutations land in the headers the sniff/dispatch branches on (MZ
#: ``e_lfanew``, PE/ELF/Mach-O headers), which is where routing happens.
_MUTATE_SPAN = 0x800


@st.composite
def _mutated_images(draw: st.DrawFn) -> bytes:
    """A seed image with drawn byte patches and an optional truncation."""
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
    return bytes(data)


@settings(max_examples=60, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted parses consistent."""
    _drive(data)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented ``ValueError``."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    assert _SEEDS, "binary_loader seed corpus must not be empty"
    for seed in _SEEDS:
        assert seed.is_file(), f"binary_loader seed missing: {seed}"
        _drive(seed.read_bytes())
