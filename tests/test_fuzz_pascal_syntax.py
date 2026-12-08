"""Property drive-through for the Delphi-scanner Atheris harness.

Same harness body as ``tests/fuzz_pascal_syntax.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_address_comment_formats.py``: the committed ``.pas`` seeds
with drawn byte patches and an optional truncation, keyword/comment
token soup, plus arbitrary small bytes, so the shared ``run_one_input``
assertions (documented ``ValueError`` only, masking geometry,
deterministic anchors) execute over generated sources.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_pascal_syntax import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_pascal_syntax", Path(__file__).with_name("fuzz_pascal_syntax.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "pascal_syntax").glob("*")))
_TOKENS = (
    b"unit U;\n",
    b"interface\n",
    b"implementation\n",
    b"procedure Run; far;\nbegin end;\n",
    b"function F(a: Integer): Integer; begin end;\n",
    b"constructor TForm.Create; begin end;\n",
    b"{ ADDRESS: MAIN 0x1000 }\n",
    b"(* ADDRESS: MAIN 0x2000 *)\n",
    b"// ADDRESS: MAIN 0x3000\n",
    b"'{ ADDRESS: WRONG 0x9999 }'\n",
    b"'a''b'\n",
    b"{$IFDEF X}\n",
    b"{ unterminated",
    b"(* unterminated",
    b"'unterminated",
    b"\x00\xff",
    b"end.\n",
)


@st.composite
def _token_sources(draw: st.DrawFn) -> bytes:
    """Keyword/comment token soup biased toward the scanner's branches."""
    return b"".join(draw(st.sampled_from(_TOKENS)) for _ in range(draw(st.integers(0, 12))))


@st.composite
def _mutated_seeds(draw: st.DrawFn) -> bytes:
    """A committed seed with drawn byte patches and an optional truncation."""
    seed = draw(st.sampled_from(_SEEDS)).read_bytes()
    data = bytearray(seed)
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=len(data) - 1),
                st.binary(min_size=1, max_size=4),
            ),
            max_size=10,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    return bytes(data)


@settings(max_examples=100, deadline=None)
@given(_mutated_seeds())
def test_mutated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented ``ValueError`` only, consistent geometry."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(_token_sources())
def test_token_sources(data: bytes) -> None:  # type: ignore[misc]
    """Token soup: masking, comment spans, and anchor binding invariants."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the documented ``ValueError``."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "pascal_syntax"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "pascal_syntax seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
