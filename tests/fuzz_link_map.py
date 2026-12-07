"""Atheris (libFuzzer) target: MSVC link-map parser.

``rebrew.data.ownership.parse_link_map`` reads ``.map`` files from unreviewed
links on nearly every data/verify path: ``i``-flagged import rows must never
surface, DLL members surface only with ``include_imports``, a drive-qualified
project object must never be misread as an archive member, a row's section
must be the segment-table row covering its offset, and arbitrary bytes must
never raise.

Same harness body and invariants as ``tests/test_property_link_map.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertions across the trust
boundary: re-parsing identical text is deterministic, and default rows are a
subsequence of the import-inclusive rows.

    uv run --frozen --group fuzz --group dev python tests/fuzz_link_map.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_link_map.py tests/fixtures/link_map -runs=1000

Seed corpus: tests/fixtures/link_map/server.txt (real committed shape built
from the Publics/Segment-table layout in test_data_library_ownership, never
production traffic).  The first byte selects the decode: ``S`` surrogateescape
(the ``enrich_library_owners`` path), anything else strict UTF-8.
"""

from __future__ import annotations

import sys
from pathlib import Path, PureWindowsPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.data.ownership import LinkSymbol, parse_link_map

_MAX_BYTES = 65536


def _assert_rows_well_formed(rows: list[LinkSymbol], *, include_imports: bool) -> None:
    for row in rows:
        assert isinstance(row.name, str) and row.name
        assert "\n" not in row.name and "\r" not in row.name
        assert isinstance(row.va, int) and not isinstance(row.va, bool)
        assert row.va >= 0
        assert isinstance(row.library, str)
        assert isinstance(row.member, str)
        assert isinstance(row.object, str)
        assert isinstance(row.section, str)
        assert "$" not in row.section
        if row.library:
            assert PureWindowsPath(row.library).name == row.library
            assert PureWindowsPath(row.member).name == row.member
        if row.member.casefold().endswith(".dll"):
            assert include_imports
        if row.common:
            assert not row.library and not row.member and not row.object
        if row.library or row.common:
            assert not row.object
        assert isinstance(row.is_function, bool)


def TestOneInput(data: bytes) -> None:
    """Never raise; deterministic; import filter is a subsequence relation."""
    if len(data) > _MAX_BYTES:
        return
    surrogateescape = data[:1] == b"S"
    if surrogateescape:
        data = data[1:]
    if not data:
        return
    try:
        text = data.decode("utf-8", errors="surrogateescape" if surrogateescape else "strict")
    except UnicodeDecodeError:
        return
    rows = parse_link_map(text)
    _assert_rows_well_formed(rows, include_imports=False)
    # Pair: re-parsing identical text is deterministic.
    assert parse_link_map(text) == rows
    with_imports = parse_link_map(text, include_imports=True)
    _assert_rows_well_formed(with_imports, include_imports=True)
    # Pair across the import filter: default rows are a subsequence.
    it = iter(with_imports)
    for row in rows:
        for candidate in it:
            if candidate == row:
                break
        else:  # pragma: no cover - subsequence invariant
            raise AssertionError("default rows must be a subsequence of import rows")


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
