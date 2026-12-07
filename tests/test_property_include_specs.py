"""Property drive-through for the include-scanner Atheris harness.

Same harness body as ``tests/fuzz_include_specs.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror the scanner's lexer: plain
quote/angle/next directives, trigraph and digraph spellings, includes
hidden in line/block comments and string literals, line splices, macro
and unterminated forms, plus arbitrary small text, so the shared
``run_one_input`` assertions (only well-formed ``(kind, name)`` pairs,
cached and direct scans agree, deterministic rescan) execute over
mixed shapes.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_include_specs import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_include_specs", Path(__file__).with_name("fuzz_include_specs.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "include_specs").glob("*")))

#: Fragments that drive the masking lexer: comment openers/closers, string
#: and char literals, angle brackets, trigraph/digraph prefixes, splices.
_TOKENS = [
    b"#",
    b"include",
    b"include_next",
    b'"hdr.h"',
    b"<hdr.h>",
    b"MACRO_H",
    b"/*",
    b"*/",
    b"//",
    b'"',
    b"'",
    b"<",
    b">",
    b"??=",
    b"%:",
    b"\\\n",
    b"\n",
    b" ",
    b"\t",
    b"x",
]


@st.composite
def _include_shaped_text(draw: st.DrawFn) -> bytes:
    """Source shaped from include/comment/literal tokens with splices."""
    parts = [draw(st.sampled_from(_TOKENS)) for _ in range(draw(st.integers(max_value=24)))]
    return b"\n".join(parts)


@settings(max_examples=100, deadline=None)
@given(_include_shaped_text())
def test_include_shaped_text(data: bytes) -> None:  # type: ignore[misc]
    """Lexer-shaped text: documented specs only, cache/direct agree."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond the harness's own assertions."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "include_specs"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "include_specs seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
