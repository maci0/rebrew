"""Property drive-through for the struct-recovery Atheris harness.

Same harness body as ``tests/fuzz_struct_recover.py`` (Hypothesis in CI,
libFuzzer locally).  The generated shapes mirror
``tests/test_property_struct_recover.py``: decompiler statements with
oversized indexes plus hostile noise, so the shared ``run_one_input``
assertions (in-range evidence, cap monotonicity, renderer coverage)
execute over generated text as well as arbitrary bytes.
"""

from __future__ import annotations

import string
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_struct_recover import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_struct_recover")


_IDENT = st.builds(
    str.__add__,
    st.sampled_from(string.ascii_letters + "_"),
    st.text(string.ascii_letters + string.digits + "_", max_size=12),
)
_DIGITS = st.text(string.digits, min_size=1, max_size=10)
_HEX = st.text(string.hexdigits, min_size=1, max_size=10)
_PRIM = st.sampled_from(("int", "short", "char", "undefined4", "double"))
_STMT = st.one_of(
    st.builds(lambda v, p: f"{p} *{v};", _IDENT, _PRIM),
    st.builds(lambda v, o: f"{v}->field_{o};", _IDENT, _HEX),
    st.builds(lambda v, p, o: f"*({p} *)({v} + 0x{o});", _IDENT, _PRIM, _HEX),
    st.builds(lambda v, p, i: f"*({p} *)&{v}[{i}];", _IDENT, _PRIM, _DIGITS),
    st.builds(lambda v, t: f"({t} *){v};", _IDENT, _IDENT),
    st.builds(lambda o: f"((PlayerInfo *)raw)->field_{o};", _HEX),
)
_DECOMP = st.lists(_STMT, max_size=6).map("\n".join)


@settings(max_examples=100, deadline=None)
@given(_DECOMP.map(lambda t: t.encode("utf-8", "surrogateescape")))
def test_decompiler_shapes(text: bytes) -> None:  # type: ignore[misc]
    """Generated decompiler text: evidence in range, renderer covers it."""
    _run_one_input(text)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: clean evidence or documented ValueError only."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("struct_recover", _run_one_input, glob="*.c")
