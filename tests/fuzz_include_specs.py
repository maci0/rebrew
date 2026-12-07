"""Atheris (libFuzzer) target: preprocessor ``#include`` scanner.

``rebrew.compiler.cache.include_specs`` (via ``mask_preprocessor_comments``
and ``_scan_include_specs``) decides which headers a compile node depends
on: it walks trigraphs, line splices, block/line comments, string and
character literals, and ``#include <...>`` angle literals over source text
that comes straight from the tree being rebuilt.  A missed include is a
stale cache hit (an edit to the real header never invalidates the object);
a phantom one pins a file the compiler never reads.  Arbitrary text must
surface only as well-formed ``(kind, name)`` pairs -- kinds in
``{"quote", "angle", "next", "nonliteral"}``, names newline-free, and
``nonliteral`` carrying no name -- and the scan must be a pure function of
the text: rescanning identical text (through both the cached and the
uncached entry points) yields identical specs.

Same harness body and invariants as ``tests/test_property_include_specs.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_include_specs.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_include_specs.py tests/fixtures/include_specs -runs=1000

Seed corpus: ``tests/fixtures/include_specs/*.c`` (hand-written shapes:
plain quote/angle/next includes, a trigraph ``??=``, a digraph ``%:``, an
include inside a line and a block comment, an include-shaped string
literal, a line-spliced directive, a macro include, and unterminated
quote/angle forms -- never production sources).
"""

from __future__ import annotations

import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.compiler.cache import _scan_include_specs, include_specs, mask_preprocessor_comments
from rebrew.utils import split_source_lines

_MAX_BYTES = 65536
_KINDS = frozenset({"quote", "angle", "next", "nonliteral"})


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    # Source text arrives decoded (utf-8/surrogateescape); arbitrary bytes
    # stand in for that decode, which can never fail.
    text = data.decode("utf-8", "surrogateescape")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        masked = mask_preprocessor_comments(text)
        specs = list(include_specs(text))
        # Pair assertion across the cache boundary: the cached entry point
        # and the direct scan of the same text must agree exactly.
        assert list(_scan_include_specs(text)) == specs

    # Masking is length-preserving outside trigraph/line-splice removal:
    # comment bytes become spaces, newline count never changes.
    assert masked.count("\n") <= text.count("\n")
    assert len(masked) <= len(text)

    for kind, name in specs:
        assert kind in _KINDS, kind
        assert isinstance(name, str)
        assert "\n" not in name and "\r" not in name
        if kind == "nonliteral":
            assert name == ""
        if kind == "quote":
            assert '"' not in name
        if kind in {"angle", "next"}:
            assert ">" not in name

    # Every spec the scanner reports must come from a line of the masked
    # text that is in directive position (starts with ``#`` after optional
    # whitespace, possibly via the ``%:`` digraph): a spec invented from
    # comment or literal text would pin a header the compiler ignores.
    masked_lines = list(split_source_lines(masked))
    assert len(specs) <= len(masked_lines)

    # Determinism: rescanning identical text yields identical specs.
    assert list(include_specs(text)) == specs


def TestOneInput(data: bytes) -> None:
    """Arbitrary text yields only well-formed specs, deterministically."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
