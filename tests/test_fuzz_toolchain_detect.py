"""Property drive-through for the toolchain-detect Atheris harness.

Same harness body as ``tests/fuzz_toolchain_detect.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror ``tests/test_toolchain_detect.py``:
the committed binary seeds under drawn mutations in the header span (where
the PE/Rich/NE/MZ parsers branch), plus arbitrary small bytes, so the shared
``run_one_input`` assertions (never raises, closed family/confidence sets,
packed/packer coherence, in-file wrapper sites, run-to-run identical
verdict) execute over generated inputs.  Pinned seed examples keep the
accepted path exercised: pure random bytes essentially never parse, so
without them a harness that refused every mutated image would pass unseen.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_toolchain_detect import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_toolchain_detect")


_FIXTURES = Path(__file__).parent / "fixtures"
_SEED_NAMES = (
    "mini_pe.exe",
    "mini.elf",
    "mini_ne.exe",
    "tc16_hello.exe",
    "tc16_hello_pklite.exe",
    "tc16_hello_lzexe.exe",
)
_SEEDS = tuple((_FIXTURES / name).read_bytes() for name in _SEED_NAMES)
#: Mutations land in the header span, where the parsers branch.
_HEADER_SPAN = 0x400

_mutated_image = mutated_strategy(list(_SEEDS), _HEADER_SPAN, max_patches=8)


@settings(max_examples=40, deadline=None)
@given(_mutated_image())
@example(_SEEDS[0])
@example(_SEEDS[4])
@example(_SEEDS[5])
def test_generated_images_keep_the_documented_verdict_shape(blob: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: detection never raises and stays deterministic."""
    _run_one_input(blob)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=1024))
@example(_SEEDS[0])
@example(_SEEDS[3])
def test_arbitrary_bytes_keep_the_documented_verdict_shape(blob: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: the closed-set and determinism invariants still hold."""
    _run_one_input(blob)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    for name in _SEED_NAMES:
        path = _FIXTURES / name
        assert path.is_file(), f"toolchain_detect seed corpus has no file: {name}"
        _run_one_input(path.read_bytes())
