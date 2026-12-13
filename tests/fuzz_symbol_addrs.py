"""Atheris (libFuzzer) target: splat-style symbol interchange text.

``rebrew.symbol_addrs.parse_symbol_addrs`` reads a foreign project's
``symbol_addrs`` files (see ``buildsys.splat_config.load_symbols``): names,
types, and sizes from that file land in project metadata and then in
generated stubs, so a hostile file seeds wrong identities rather than
merely wrong sizes.  Arbitrary bytes must never raise, and every accepted
row must keep its documented shape: non-negative VA/size, stripped
name/kind/detail, a kind with no whitespace.

Same harness body and invariants as ``tests/test_property_parsers.py``
(``test_parse_symbol_addrs_*``; Hypothesis drives it in CI; this file is
the coverage-guided libFuzzer entry point for local/OSSFuzz runs).  Pair
assertion across the write/read boundary: a well-formed row list rendered
through ``format_symbol`` / ``format_bare_csv`` must parse back exactly.

    uv run --frozen --group fuzz --group dev python tests/fuzz_symbol_addrs.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_symbol_addrs.py tests/fixtures/splat_config -runs=1000

Seed corpus: tests/fixtures/splat_config/{symbol_addrs.txt,
undefined_funcs_auto.txt,undefined_syms_auto.txt} (real committed shapes,
never production traffic).
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.symbol_addrs import (
    SymbolRow,
    format_bare_csv,
    format_csv,
    format_symbol,
    parse_symbol_addrs,
)

_MAX_BYTES = 65536

#: Smallest real interchange: one rich line and one bare CSV line.
_MINIMAL = b"foo = 0x00001000; // type:func size:0x2A\n0x00002000,bar\n"


def _assert_row_shape(row: SymbolRow) -> None:
    """Invariants on a row the parser accepted from arbitrary text."""
    assert isinstance(row, SymbolRow)
    assert row.va is None or (
        isinstance(row.va, int) and not isinstance(row.va, bool) and row.va >= 0
    )
    assert isinstance(row.name, str) and row.name and row.name == row.name.strip(), row.name
    assert isinstance(row.kind, str) and row.kind and not any(c.isspace() for c in row.kind), (
        row.kind
    )
    if row.size is not None:
        assert isinstance(row.size, int) and not isinstance(row.size, bool) and row.size >= 0
    assert isinstance(row.detail, str) and row.detail == row.detail.strip(), row.detail


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    text = data.decode("utf-8", errors="replace")
    rows = parse_symbol_addrs(text)
    assert isinstance(rows, list)
    for row in rows:
        _assert_row_shape(row)
    # Deterministic on the same bytes (pair assertion across a re-read).
    assert parse_symbol_addrs(text) == rows

    # Non-vacuity: the planted pair must come back exactly, and a
    # well-formed rendered row must round-trip through both writers.
    planted = parse_symbol_addrs(_MINIMAL.decode("ascii"))
    assert planted == [
        SymbolRow(va=0x1000, name="foo", kind="func", size=0x2A),
        SymbolRow(va=0x2000, name="bar", kind="func", size=None),
    ]
    well_formed = SymbolRow(
        va=0x1000, name="a_b", kind="u32", size=0x10, detail="import from X.dll"
    )
    assert parse_symbol_addrs(format_symbol(well_formed) + "\n") == [well_formed]
    assert parse_symbol_addrs(format_bare_csv([well_formed])) == [
        SymbolRow(va=well_formed.va, name=well_formed.name)
    ]
    # The dump writer must stay formula-safe and re-parseable; its columns
    # carry va/name/kind/size (detail is not a dump column).
    dump = format_csv([well_formed], {})
    dumped = parse_symbol_addrs(dump)
    assert dumped == [
        SymbolRow(
            va=well_formed.va, name=well_formed.name, kind=well_formed.kind, size=well_formed.size
        )
    ]


def TestOneInput(data: bytes) -> None:
    """Arbitrary bytes: documented shape only, never a wrong-type raise."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
