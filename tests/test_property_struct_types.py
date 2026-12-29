"""Property drive-through for the struct-types Atheris harness.

Same harness body as ``tests/fuzz_struct_types.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror ``tests/test_types.py``:
the committed ``struct_types`` seeds under drawn byte patches in the
declaration span, structure-aware struct soup (scalar/array/pointer/
junk fields, pack pragmas, nested and self-embedding structs), plus
arbitrary small bytes, so the shared ``run_one_input`` assertions
(documented map shape only, self-consistent geometry, deterministic
re-parse in both packed and unpacked modes) execute over generated
layouts.
"""

from __future__ import annotations

import string
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_struct_types import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_struct_types")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "struct_types").glob("*")))
_MUTATE_SPAN = 512

_C_ID = st.builds(
    str.__add__,
    st.sampled_from(string.ascii_letters + "_"),
    st.text(string.ascii_letters + string.digits + "_", max_size=12),
)
_C_TYPE = st.sampled_from(
    ["char", "short", "int", "long", "float", "double", "void *", "int *", "char *"]
)


@st.composite
def _struct_source(draw: st.DrawFn) -> bytes:
    """Near-valid typedef/struct soup so layout paths run."""
    n = draw(st.integers(min_value=0, max_value=4))
    chunks: list[str] = []
    for _ in range(n):
        name = draw(_C_ID)
        fields: list[str] = []
        for _ in range(draw(st.integers(min_value=0, max_value=5))):
            kind = draw(st.sampled_from(["scalar", "array", "ptr", "junk", "nested"]))
            fname = draw(_C_ID)
            if kind == "scalar":
                fields.append(f"{draw(_C_TYPE)} {fname};")
            elif kind == "array":
                fields.append(f"char {fname}[{draw(st.integers(min_value=-2, max_value=16))}];")
            elif kind == "ptr":
                fields.append(f"int *{fname};")
            elif kind == "nested":
                fields.append(f"{name} {fname};")
            else:
                fields.append(draw(st.text(max_size=24)))
        body = " ".join(fields)
        if draw(st.booleans()):
            chunks.append(f"typedef struct {{ {body} }} {name};")
        else:
            chunks.append(f"struct {name} {{ {body} }};")
        if draw(st.booleans()):
            chunks.append(f"#pragma pack({draw(st.sampled_from(['push,1', 'pop', '2', '999']))})")
        if draw(st.booleans()):
            chunks.append(draw(st.text(max_size=40)))
    if not chunks:
        return draw(st.text(max_size=200)).encode()
    prefix = b"P" if draw(st.booleans()) else b""
    return prefix + "\n".join(chunks).encode()


_mutated = mutated_strategy(_SEEDS, _MUTATE_SPAN)
_structured = _struct_source()


@settings(max_examples=100, deadline=None)
@given(_mutated())
def test_generated_layouts(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: shaped maps only, accepted layouts consistent."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(_structured)
def test_structured_sources(data: bytes) -> None:  # type: ignore[misc]
    """Structure-aware soup: pack/nested/self-embed shapes stay consistent."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the shaped-map contract."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("struct_types", _run_one_input, glob="*")
