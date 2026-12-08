"""Property drive-through for the security-scan Atheris harness.

Same harness body as ``tests/fuzz_security_scan.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_security_scan.py``: rule callees in a function body
plus hostile noise, so the shared ``run_one_input`` assertions (rule-backed,
on-line, deterministic findings) execute over generated sources.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.security_scan import _RULES

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_security_scan import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_security_scan")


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
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise, findings stay well-formed."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("security_scan", _run_one_input, glob="*.c")
