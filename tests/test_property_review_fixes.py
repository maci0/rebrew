"""Property drive-through for the review-fixes Atheris harness.

Same harness body as ``tests/fuzz_review_fixes.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror real clang-tidy exports
and unified diffs against a staged ``a.c``, plus arbitrary bytes, so
the shared ``run_one_input`` assertions (local ``.c`` only, staged
bytes untouched, deterministic re-plan) execute over generated
proposals.  ``_tidy`` only raises ``ValueError`` by contract and
``_patch`` converts every git rejection to ``ValueError``; any other
exception escaping ``run_one_input`` fails here.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_review_fixes import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_review_fixes", Path(__file__).with_name("fuzz_review_fixes.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


@st.composite
def _tidy_exports(draw: st.DrawFn) -> bytes:
    """Clang-tidy YAML shapes: typed fields drawn hostile, valid skeleton kept."""
    offset = draw(st.integers(min_value=-2, max_value=64))
    length = draw(st.integers(min_value=-1, max_value=64))
    path = draw(st.sampled_from(["a.c", "../evil.c", "/abs.c", "b.h", "sub/a.c", "", "a.c "]))
    text = draw(st.sampled_from(["X", "", "return 1;", "\x00", "héllo"]))
    doc = (
        "Diagnostics:\n"
        "  - DiagnosticMessage:\n"
        "      Replacements:\n"
        f"        - FilePath: {path!r}\n"
        f"          Offset: {offset}\n"
        f"          Length: {length}\n"
        f"          ReplacementText: {text!r}\n"
        "    Notes: []\n"
        "    BuildDirectory: ''\n"
    )
    return doc.encode("utf-8", "surrogateescape")


@st.composite
def _patches(draw: st.DrawFn) -> bytes:
    """Marker-prefixed unified diffs: hunks drawn hostile, skeleton kept."""
    head = draw(
        st.sampled_from(
            [
                "--- a/a.c\n+++ b/a.c\n",
                "--- a/../evil.c\n+++ b/../evil.c\n",
                "--- a/a.c\n+++ b/b.c\n",
                "--- a/a.h\n+++ b/a.h\n",
            ]
        )
    )
    body = draw(
        st.sampled_from(
            [
                "@@ -1 +1 @@\n-int f(void){return 0;}\n+int f(void){return 1;}\n",
                "@@ -1,99 +1,99 @@\n-int f(void){return 0;}\n+int f(void){return 1;}\n",
                "@@ -1 +1 @@\n-int f(void){return 9;}\n+int f(void){return 1;}\n",
                "",
                "garbage\n",
            ]
        )
    )
    return b"P" + (head + body).encode("utf-8", "surrogateescape")


@settings(max_examples=60, deadline=None)
@given(_tidy_exports())
def test_tidy_exports(data: bytes) -> None:  # type: ignore[misc]
    """Generated YAML: ValueError or deterministic local edits only."""
    _drive(data)


@settings(max_examples=40, deadline=None)
@given(_patches())
def test_patch_proposals(data: bytes) -> None:  # type: ignore[misc]
    """Generated diffs: ValueError or deterministic local edits only."""
    _drive(data)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: neither surface raises past ValueError."""
    _drive(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "review_fixes"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "review_fixes seed corpus must not be empty"
    for seed in seeds:
        if seed.is_file():
            _drive(seed.read_bytes())
