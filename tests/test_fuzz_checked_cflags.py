"""Property drive-through for the checked-cflags Atheris harness.

Same harness body as ``tests/fuzz_checked_cflags.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_checked_cflags.py``: the committed ``checked_cflags``
seeds under drawn mutations (which land on the option spellings the
refusal regexes branch on), plus arbitrary small bytes, so the shared
``run_one_input`` assertions (``OpsError`` only, idempotent accepted
output, NFC bound, plain tokens) execute over generated inputs.
Pinned seed examples keep the accepted path exercised: pure random
bytes essentially never survive the token gate, so without them a
harness that refused every flag string would pass unseen.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_checked_cflags import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_checked_cflags")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "checked_cflags").glob("*.txt")))
_MUTATE_SPAN = 64
# Every seed reaches the gate behind a selector byte; the reference
# spellings ride along so mutations start from accepted and refused
# shapes alike.
_FLAG_SEEDS: tuple[bytes, ...] = (
    _SEEDS[0].read_bytes() if _SEEDS else b"-O2 /MT",
    b"\x00/O1 /Gd",
    b"\x00/Foout.obj -o out.o",
    b"\x01-O2 --sysroot=/tmp /fp:precise",
)


@settings(max_examples=60, deadline=None)
@given(mutated_strategy(list(_FLAG_SEEDS), _MUTATE_SPAN)())
@example(_FLAG_SEEDS[1])
def test_generated_flag_strings(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: only ``OpsError`` escapes; accepted output is stable."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
@example(_FLAG_SEEDS[1])
@example(_FLAG_SEEDS[2])
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: NULs, surrogates and over-long input stay refused."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(st.text(max_size=400).map(lambda t: b"\x00" + t.encode("utf-8", "surrogatepass")))
def test_generated_text(data: bytes) -> None:  # type: ignore[misc]
    """Unicode text (NFD, controls, lone surrogates) behind selector 0."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("checked_cflags", _run_one_input, prefix=b"\x00")
