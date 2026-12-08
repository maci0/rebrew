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

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_binary_loader import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_binary_loader")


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


_mutated_images = mutated_strategy(_SEEDS, _MUTATE_SPAN)


@settings(max_examples=60, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted parses consistent."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented ``ValueError``."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    assert _SEEDS, "binary_loader seed corpus must not be empty"
    for seed in _SEEDS:
        assert seed.is_file(), f"binary_loader seed missing: {seed}"
        _run_one_input(seed.read_bytes())
