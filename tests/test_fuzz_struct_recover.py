"""Property drive-through for the struct-recovery Atheris harness.

Same harness body as ``tests/fuzz_struct_recover.py`` (Hypothesis in CI,
libFuzzer locally).  The generated shapes mirror
``tests/test_property_struct_recover.py``: decompiler statements with
oversized indexes plus hostile noise, so the shared ``run_one_input``
assertions (in-range evidence, cap monotonicity, renderer coverage)
execute over generated text as well as arbitrary bytes.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_struct_recover import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_struct_recover", Path(__file__).with_name("fuzz_struct_recover.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_IDENT = st.from_regex(r"\A[A-Za-z_][A-Za-z0-9_]{0,12}\Z", fullmatch=True)
_DIGITS = st.from_regex(r"\A[0-9]{1,10}\Z", fullmatch=True)
_HEX = st.from_regex(r"\A[0-9a-fA-F]{1,10}\Z", fullmatch=True)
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
    _drive(text)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: clean evidence or documented ValueError only."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "struct_recover"
    seeds = sorted(corpus.glob("*.c"))
    assert seeds, "struct_recover seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
