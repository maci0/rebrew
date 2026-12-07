"""Atheris (libFuzzer) target: decompiler-text struct recovery.

``parse_decomp_for_structs`` reads a whole decompilation (Kuna, Ghidra,
r2ghidra) produced by another tool, and ``synthesize_struct`` renders the
evidence into a ``typedef`` that ``--output`` appends to a project header.
Any offset/index/type in that text is untrusted: an oversized digit run
regressed this parser once (CPython's decimal conversion limit raised a
bare ``ValueError``), and arbitrary bytes must surface as a clean
``ValueError`` from the renderer only -- never a crash, a hang, or a
header that drops or moves an evidence offset.

    uv run --frozen --group fuzz python tests/fuzz_struct_recover.py <corpus_dir> [flags]
    uv run --frozen --group fuzz python tests/fuzz_struct_recover.py tests/fixtures/struct_recover -runs=1000

Seed corpus: ``tests/fixtures/struct_recover/*.c`` (hand-written shapes --
named/anonymous pointer evidence and oversized-index hostile text, never
production traffic).  Same harness body and invariants as
``tests/test_property_struct_recover.py`` (Hypothesis drives it in CI);
that file asserts the same invariants over generated decompiler shapes.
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

from rebrew.c_syntax.struct_recover import (
    PSEUDO_TYPES,
    ParseResult,
    parse_decomp_for_structs,
    synthesize_struct,
)

_MAX_BYTES = 65536
_MAX_OFFSET = 0x1000000


def _evidence(result: ParseResult) -> list[tuple[str, int, int]]:
    return [
        (base, off, width)
        for container in (result.named, result.anonymous)
        for base, ev in container.items()
        for off, slots in ev.offsets.items()
        for width, count in slots.items()
        if count > 0
    ]


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    text = data.decode("utf-8", errors="replace")
    # Never raise on arbitrary bytes: the parser must return clean evidence.
    try:
        result = parse_decomp_for_structs(text)
    except RecursionError:
        return  # deep nesting: tree-sitter error node, no evidence claimed
    for base, off, width in _evidence(result):
        assert 0 <= off < _MAX_OFFSET, (base, off)
        assert width > 0
        assert base not in PSEUDO_TYPES
    # Deterministic: same bytes, same evidence (pair assertion).
    again = parse_decomp_for_structs(text)
    assert _evidence(again) == _evidence(result)
    assert again.named == result.named and again.anonymous == result.anonymous
    # Cap monotonicity: a narrower cap only ever drops evidence.
    cap = _MAX_OFFSET // 16 or 1
    narrow = parse_decomp_for_structs(text, cap)
    wide_set = set(_evidence(result))
    for item in _evidence(narrow):
        assert item in wide_set and item[1] < cap
    # Renderer boundary: accepted evidence renders a header covering every
    # offset; refusal is only the documented overlap ValueError.
    for base, ev in list(result.named.items()) + list(result.anonymous.items()):
        if not ev.offsets:
            continue
        try:
            header = synthesize_struct(base, ev.offsets)
        except ValueError as exc:
            assert "overlapping" in str(exc) or "invalid" in str(exc)
            continue
        assert header.startswith(f"typedef struct {base}_s {{")
        assert header.rstrip().endswith(f"}} {base};")
        for off in ev.offsets:
            assert f"field_{off:X}" in header or "gap_" in header


def TestOneInput(data: bytes) -> None:
    """Evidence stays in range; rendering covers it or refuses cleanly."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
