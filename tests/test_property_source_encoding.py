"""Property drive-through for the source-encoding Atheris harness.

Same harness body as ``tests/fuzz_source_encoding.py`` (Hypothesis
in CI, libFuzzer locally).  Generated shapes mirror
``tests/test_utils.py::TestSourceEncoding``: the committed
``source_encoding`` seeds under drawn byte patches, BOM-prefixed
arbitrary payloads (the BOM-8 + legacy fall-through that named a
Shift-JIS payload ``shift_jis`` over the full bytes), plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (strict
decode + re-encode under the detected name, UTF-8-safe binary names)
execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_source_encoding import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_source_encoding")


_FIXTURES = Path(__file__).parent / "fixtures" / "source_encoding"
_SEEDS = tuple(_FIXTURES.iterdir())
_MUTATE_SPAN = 512


_mutated_seeds = mutated_strategy(list(_SEEDS), _MUTATE_SPAN)

_bom_prefixes = st.binary(min_size=3, max_size=3).filter(
    lambda b: b in (b"\xef\xbb\xbf", b"\xff\xfe\x00", b"\xfe\xff\x00")
)


@st.composite
def _bom_fixtures(draw: st.DrawFn) -> bytes:
    prefix = draw(st.one_of(st.just(b"\xef\xbb\xbf"), st.just(b"\xff\xfe"), st.just(b"\xfe\xff")))
    return prefix + draw(st.binary(max_size=128))


@settings(max_examples=50, deadline=None)
@given(_mutated_seeds())
def test_mutated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated legacy seeds: detected name strictly decodes the input."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(_bom_fixtures())
def test_bom_prefixed_payloads(data: bytes) -> None:  # type: ignore[misc]
    """BOM + arbitrary payload: detected name strictly decodes full bytes."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never an undetectable strict-decode crash."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("source_encoding", _run_one_input)
