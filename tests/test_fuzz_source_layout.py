"""Property drive-through for the source-layout Atheris harness.

Same harness body as ``tests/fuzz_source_layout.py`` (Hypothesis in
CI, libFuzzer locally).  Generated shapes mirror
``tests/test_split.py`` / ``tests/test_c_conditionals.py``: the
committed ``source_layout`` seeds under drawn byte patches, plus
structure-aware top-level soup (functions, storage declarations,
preamble, comments, ``#if`` regions) and arbitrary small bytes, so
the shared ``run_one_input`` assertions (sorted/disjoint/in-bounds
spans, closed kinds, comment attachment, byte-preserving mask)
execute over generated sources.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_source_layout import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_source_layout")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "source_layout").glob("*")))
_MUTATE_SPAN = 512


@st.composite
def _source_soup(draw: st.DrawFn) -> bytes:
    """Near-valid top-level soup so span/attachment paths run."""
    chunks: list[str] = []
    for _ in range(draw(st.integers(min_value=0, max_value=4))):
        kind = draw(st.sampled_from(["function", "storage", "extern", "comment", "pp", "junk"]))
        if kind == "function":
            chunks.append(
                f"int f{draw(st.integers(min_value=0, max_value=9))}(void) {{ return 1; }}"
            )
        elif kind == "storage":
            chunks.append(f"int v{draw(st.integers(min_value=0, max_value=9))};")
        elif kind == "extern":
            chunks.append("extern int y;")
        elif kind == "comment":
            chunks.append(draw(st.sampled_from(["/* c */", "// line", "/* multi\nline */"])))
        elif kind == "pp":
            chunks.append(
                "#ifdef X\nint in_pp(void) { return 2; }\n#endif"
                if draw(st.booleans())
                else "#define M 1"
            )
        else:
            chunks.append(draw(st.text(max_size=32)))
    if not chunks:
        return draw(st.binary(max_size=200))
    return "\n".join(chunks).encode("utf-8", "surrogateescape")


_mutated = mutated_strategy(_SEEDS, _MUTATE_SPAN)
_structured = _source_soup()


@settings(max_examples=100, deadline=None)
@given(_mutated())
def test_generated_sources(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: spans stay sorted, disjoint and in-bounds."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(_structured)
def test_structured_sources(data: bytes) -> None:  # type: ignore[misc]
    """Structure-aware soup: attachment/pp ownership stays consistent."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the sorted-span contract."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("source_layout", _run_one_input, glob="*")
