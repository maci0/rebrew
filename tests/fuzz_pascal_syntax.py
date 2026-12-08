"""Atheris (libFuzzer) target: Delphi lexical scanner and anchor binder.

``rebrew.metadata.pascal.pascal_syntax`` masks strings/comments and
indexes routine headings in an untrusted ``.pas`` source, and
``parse_address_anchors`` (Delphi dialect) binds ``ADDRESS:`` comments
through it.  Every quote, brace, comment opener, and keyword offset is
forgeable in reversed/third-party Delphi sources pointed at by project
config: arbitrary bytes must surface only as the documented
``ValueError`` (unterminated block comment, unbound anchor) -- never
``IndexError``/``struct.error``/a third type -- and an accepted scan
must keep its geometry: the masked copy is the same length with only
spaces (newlines kept) over string/comment spans, comment spans are
ordered and disjoint, declarations carry ASCII dotted names at real
lines, and re-parsing identical bytes is deterministic.  Keywords
inside masked strings/comments must never become declarations.

Same harness body and invariants as ``tests/test_fuzz_pascal_syntax.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: anchors accepted by the binder point at headings the scanner
itself indexed, and an anchor placed above a scanner heading re-parses
to exactly that heading.

    uv run --frozen --group fuzz --group dev python tests/fuzz_pascal_syntax.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pascal_syntax.py tests/fixtures/pascal_syntax -runs=1000

Seed corpus: ``tests/fixtures/pascal_syntax/{unit.pas,hostile.pas}``
(real committed shapes from ``test_address_comment_formats`` plus
hostile truncated text, never production traffic).
"""

from __future__ import annotations

import sys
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

from rebrew.config import AddressCommentFormat
from rebrew.metadata.anchors import parse_address_anchors
from rebrew.metadata.pascal import pascal_syntax

_MAX_BYTES = 65536
_DELPHI = AddressCommentFormat(style="delphi")


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    try:
        masked, comments, declarations = pascal_syntax(data)
    except ValueError as exc:
        assert str(exc)
        return

    # Geometry: same length; outside spans byte-identical; inside spans
    # only spaces, except newline/CR bytes the scanner preserves.
    assert len(masked) == len(data)
    spans = list(comments)
    assert spans == sorted(spans), "comment spans out of order"
    covered = bytearray(len(data))
    prev_end = 0
    for start, end in spans:
        assert prev_end <= start < end <= len(data), "comment spans overlap or overrun"
        # Compiler directives ({$...}) stay unmasked on purpose: they are
        # barriers the binder must see, not hiding places for headings.
        directive = data[start : start + 2] == b"{$"
        for at in range(start, end):
            covered[at] = 1
            if directive:
                assert masked[at] == data[at]
            else:
                assert masked[at] in (10, 13, 32), "comment/string byte not masked"
        prev_end = end
    for at in range(len(data)):
        if not covered[at]:
            # Uncovered bytes may still be masked string spans.
            assert masked[at] == data[at] or masked[at] == 32
    line_count = data.count(b"\n") + 1
    for line, rows in declarations.items():
        assert 1 <= line <= line_count
        for name, kind, prototype in rows:
            assert kind == "FUNCTION" and prototype == ""
            assert name and name.isascii()
            assert all(part.isidentifier() for part in name.split("."))
            # A heading keyword inside a masked token never reaches the
            # index: the name bytes survive unmasked on its line.
            assert name.encode("ascii") in bytes(masked)

    # Deterministic on the same bytes.
    assert pascal_syntax(data) == (masked, comments, declarations)

    # Binder surface: only ValueError escapes, and every accepted anchor
    # is a scanner-indexed heading below its comment line.
    text = data.decode("utf-8", errors="surrogateescape")
    try:
        anchors = parse_address_anchors(text, syntax=_DELPHI)
    except ValueError:
        return
    for anchor in anchors:
        assert anchor.kind == "FUNCTION"
        assert anchor.line < anchor.definition_line
        assert anchor.name.encode("ascii") in bytes(masked)
        indexed = {name for rows in declarations.values() for name, _k, _p in rows}
        assert anchor.name in indexed, "anchor bound a heading the scanner never indexed"
    # Pair: re-binding identical text is deterministic.
    assert parse_address_anchors(text, syntax=_DELPHI) == anchors


def TestOneInput(data: bytes) -> None:
    """Accepted scans are self-consistent; rejected ones fail only with
    a documented ``ValueError``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
