"""Hypothesis twin for ``tests/fuzz_lib_inspect.py`` (library inspect).

Same harness body as ``tests/fuzz_lib_inspect.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror ``tests/fuzz_arch_coff.py``:
the committed ``mini.lib``/``mini.obj`` seeds with drawn byte patches and
an optional truncation, plus arbitrary small bytes, so the shared
``run_one_input`` assertions (documented failures only, self-consistent
rows, deterministic re-read) execute over generated inputs.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_lib_inspect import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_lib_inspect")


_SEEDS = [
    (Path(__file__).parent / "fixtures" / name).read_bytes() for name in ("mini.lib", "mini.obj")
]
_MUTATE_SPAN = 512


_mutated_images = mutated_strategy(_SEEDS, _MUTATE_SPAN)


@settings(max_examples=50, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented failures only, accepted rows consistent."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: import/COFF/archive inspection never raises wrong-type."""
    _run_one_input(data)


@pytest.mark.parametrize("name_type", [0, 1, 2, 3])
def test_every_import_name_type_passes(name_type: int) -> None:
    """The harness demanded an undecorated name whatever the member's name type."""
    strings = b"__f@8\0K.dll\0"
    header = struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, 0x14C, 0, len(strings), 7, name_type << 2)
    _run_one_input(header + strings)


def test_seed_corpus_passes() -> None:
    """The committed seeds run clean through the harness."""
    assert _SEEDS and all(_SEEDS), "mini.lib/mini.obj seeds must not be empty"
    for seed in _SEEDS:
        _run_one_input(seed)
