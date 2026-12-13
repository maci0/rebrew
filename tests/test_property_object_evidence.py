"""Property drive-through for the object-evidence Atheris harness.

Same harness body as ``tests/fuzz_object_evidence.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes: the committed COFF seeds under
drawn mutations (which land on the header/section/symbol/relocation
spans the parser branches on), plus arbitrary small bytes, each behind
a drawn symbol/size selector, so the shared ``run_one_input``
assertions (``ValueError`` only, accepted shape holds, determinism)
execute over generated inputs.  Pinned seed examples keep the accepted
path exercised: pure random bytes essentially never parse, so without
them a harness that refused every object would pass unseen.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_object_evidence import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_object_evidence")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "object_evidence").glob("*")))
_SEEDS_BYTES: tuple[bytes, ...] = tuple(s.read_bytes() for s in _SEEDS)
#: Selector bytes: symbol index + size byte, as the harness draws them.
_SELECTORS = (b"\x00\x03", b"\x01\x08", b"\x01\x07")
_MUTATE_SPAN = 0x80


@st.composite
def _with_selector(draw: st.DrawFn, strategy: st.SearchStrategy[bytes]) -> bytes:
    """Prefix a drawn symbol/size selector to drawn object bytes."""
    return draw(st.sampled_from(_SELECTORS)) + draw(strategy)


@settings(max_examples=50, deadline=None)
@given(_with_selector(mutated_strategy(list(_SEEDS_BYTES), _MUTATE_SPAN)()))
@example(b"\x00\x03" + _SEEDS_BYTES[0])
@example(b"\x01\x08" + _SEEDS_BYTES[-1])
def test_generated_objects_keep_the_documented_shape(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: only ``ValueError`` escapes; accepted shape holds."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(_with_selector(st.binary(max_size=1024)))
@example(b"\x00\x03" + _SEEDS_BYTES[0])
def test_arbitrary_bytes_keep_the_documented_shape(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the documented refusal."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("object_evidence", _run_one_input, prefix=b"\x01\x08")
