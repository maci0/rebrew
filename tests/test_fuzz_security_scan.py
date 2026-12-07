"""Property drive-through for the security-scan Atheris harness.

Same harness body as ``tests/fuzz_security_scan.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_security_scan.py``: rule callees in a function body
plus hostile noise, so the shared ``run_one_input`` assertions (rule-backed,
on-line, deterministic findings) execute over generated sources.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.security_scan import _RULES

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_security_scan import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_security_scan", Path(__file__).with_name("fuzz_security_scan.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_CALLEES = tuple(sorted({entry.name for rule in _RULES for entry in rule.functions}))
_HOSTILE = ("", "/*", '"unterminated', "{", "}", "\x00", "#define ")
_ARGS = ("", "(a)", "(a, b)", '(a, "%s")', "(a, 4)", "()", "(a, b, c, d)")


@st.composite
def _sources(draw: st.DrawFn) -> bytes:
    body = "".join(
        f"    {_CALLEES[i % len(_CALLEES)]}{_ARGS[j % len(_ARGS)]};\n"
        for i, j in draw(st.lists(st.tuples(st.integers(0, 64), st.integers(0, 64)), max_size=6))
    )
    noise = "".join(draw(st.sampled_from(_HOSTILE)) for _ in range(draw(st.integers(0, 3))))
    text = f"{noise}\nvoid fuzzed(char *a, char *b) {{\n{body}{noise}}}\n"
    return text.encode("utf-8", "surrogateescape")


@settings(max_examples=100, deadline=None)
@given(_sources())
def test_generated_sources(data: bytes) -> None:  # type: ignore[misc]
    """Generated C shapes: findings rule-backed and on real lines."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise, findings stay well-formed."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "security_scan"
    seeds = sorted(corpus.glob("*.c"))
    assert seeds, "security_scan seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
