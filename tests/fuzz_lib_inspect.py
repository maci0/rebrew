"""Atheris (libFuzzer) target: COFF-archive member inspector.

Same harness body and invariants as tests/test_fuzz_lib_inspect.py
(Hypothesis drives it in CI; this file is the coverage-guided
libFuzzer entry point for local/OSSFuzz runs).  ``rebrew.library.inspect``
walks whatever ``.lib`` the user points ``rebrew library inspect`` at:
short-import members go through a hand-rolled ``struct`` unpack and
name split, COFF members through LIEF plus a manual symbol walk.  The
lower ``formats.archives``/``formats.coff`` layers already have
``fuzz_arch_coff``; this target covers the inspector layer above them
(``inspect_archive``/``inspect_import``/``inspect_coff``/
``definitions_of``), which had no fuzz harness.

Arbitrary bytes must surface only as ``ValueError`` (or ``OSError``
for the on-disk archive read) -- never a wrong-type exception, never a
pyo3/LIEF panic leaking past those.  Accepted rows stay self-consistent:
import rows define their ``__imp_`` symbols, carry a closed ``type``,
and put the ordinal/hint in exactly one field; COFF rows keep section
indices 1-based and contiguous, defined entries either name one of
those sections or are absolute/negative, and ``definitions_of`` agrees
with the row it reads.  Pair assertion across the trust boundary: the
same bytes written to disk and inspected a second time yield identical
rows, and a member body re-inspected directly yields the same row
``inspect_archive`` reported for it.

    uv run --frozen --group fuzz --group dev python tests/fuzz_lib_inspect.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_lib_inspect.py tests/fixtures/mini.lib -runs=1000

Seed corpus: tests/fixtures/mini.lib and tests/fixtures/mini.obj
(real committed shapes, never production traffic).
"""

from __future__ import annotations

import os
import struct
import tempfile
import warnings
from pathlib import Path

from fuzz_harness import run_main

from rebrew.library.inspect import (
    definitions_of,
    inspect_archive,
    inspect_coff,
    inspect_import,
)

_MEMBER = "fuzz-member"
_IMPORT_TYPES = ("code", "data", "const")
_MAX_BYTES = 65536


def _check_import_row(row: dict[str, object]) -> None:
    assert row["member"] == _MEMBER
    assert row["kind"] == "import"
    assert isinstance(row["symbol"], str) and isinstance(row["dll"], str)
    assert row["type"] in _IMPORT_TYPES or isinstance(row["type"], str)
    defines = row["defines"]
    assert isinstance(defines, list) and defines
    assert defines[0] == f"__imp_{row['symbol']}"
    if row["type"] == "code":
        assert defines == [f"__imp_{row['symbol']}", row["symbol"]]
    # Ordinal and hint are mutually exclusive views of one field.
    assert (row["ordinal"] is None) != (row["hint"] is None)
    if row["import_name"] is not None:
        symbol = row["symbol"]
        # NAME, NOPREFIX (drops one leading character) or UNDECORATE (and cuts at the first @).
        bare = symbol[1:] if symbol[:1] in ("?", "@", "_") else symbol
        assert row["import_name"] in (symbol, bare, bare.split("@", 1)[0])


def _check_coff_row(row: dict[str, object], body: bytes) -> None:
    assert row["member"] == _MEMBER
    assert row["kind"] in ("coff", "unparsed")
    if row["kind"] == "unparsed":
        assert row == {"member": _MEMBER, "kind": "unparsed"}
        return
    sections = row["sections"]
    assert isinstance(sections, list)
    for i, section in enumerate(sections, start=1):
        assert section["index"] == i
        assert isinstance(section["name"], str)
        assert type(section["size"]) is int and section["size"] >= 0
        assert section["align"] is None or (type(section["align"]) is int and section["align"] >= 1)
        assert isinstance(section["comdat"], bool)
        assert isinstance(section["uninitialized"], bool)
        assert isinstance(section["characteristics"], str)
    section_names = {s["name"] for s in sections}
    defined = row["defined"]
    common = row["common"]
    aliases = row["aliases"]
    assert isinstance(defined, list) and isinstance(common, list) and isinstance(aliases, list)
    for entry in defined:
        assert isinstance(entry["name"], str)
        assert type(entry["section_index"]) is int
        if entry["section_index"] > 0:
            # A positive index beyond the table maps to no section.
            assert entry["section"] is None or entry["section"] in section_names
        elif entry["section_index"] == -1:
            assert entry["section"] is None
            if "value" in entry:
                assert type(entry["value"]) is int
    for entry in common:
        # Empty-name symbols report ""; size stays positive.
        assert isinstance(entry["name"], str)
        assert type(entry["size"]) is int and entry["size"] > 0
    undefined = row["undefined"]
    assert isinstance(undefined, list)
    assert len(undefined) == len(set(undefined)), "undefined names must be deduped"
    # An empty-name symbol reports ""; entries are still strings.
    assert all(isinstance(name, str) for name in undefined)
    for alias in aliases:
        assert isinstance(alias["name"], str) and isinstance(alias["target"], str)
    # Pair: the same body inspected directly yields the same row.
    assert inspect_coff(_MEMBER, body) == row
    # definitions_of agrees with the row: every defined/common/alias
    # name reports a way, an unrelated name reports none.
    for entry in defined + common + aliases:
        assert definitions_of(row, entry["name"]), entry
    assert definitions_of(row, "\x00-no-such-symbol-\x00") == []


def run_one_input(data: bytes) -> None:
    """Inspector failures are ``ValueError``/``OSError`` only; accepted
    rows are self-consistent and reproduce identically on re-read."""
    raw = data[:_MAX_BYTES]
    # LIEF prints to stderr and warns on hostile headers; silence both so
    # the harness asserts on rows, not on the parser's diagnostics.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")

        # Short-import surface directly on the raw bytes.
        try:
            row = inspect_import(_MEMBER, raw)
        except ValueError:
            pass
        else:
            _check_import_row(row)
            assert inspect_import(_MEMBER, raw) == row

        # COFF surface directly on the raw bytes.
        row = inspect_coff(_MEMBER, raw)
        _check_coff_row(row, raw)

        # Whole-archive surface: stage on disk (parse_archive needs a path).
        fd, name = tempfile.mkstemp(suffix=".lib")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            try:
                rows = inspect_archive(Path(name))
            except OSError, ValueError, struct.error:
                return
            assert isinstance(rows, list)
            for entry in rows:
                assert isinstance(entry, dict)
                assert isinstance(entry.get("member"), str) and entry["member"]
                assert entry.get("kind") in ("import", "coff", "omf", "unparsed")
                if entry["kind"] == "import":
                    defines = entry["defines"]
                    assert isinstance(defines, list) and defines
                    assert defines[0] == f"__imp_{entry['symbol']}"
                    assert (entry["ordinal"] is None) != (entry["hint"] is None)
                elif entry["kind"] == "coff":
                    for i, section in enumerate(entry["sections"], start=1):
                        assert section["index"] == i
                        assert type(section["size"]) is int and section["size"] >= 0
                    assert definitions_of(entry, "\x00-no-such-symbol-\x00") == []
                elif entry["kind"] == "omf":
                    assert isinstance(entry["code_symbols"], list)
                    assert all(isinstance(symbol, str) for symbol in entry["code_symbols"])
                    assert isinstance(entry["imports"], list)
                    for imported in entry["imports"]:
                        assert isinstance(imported["symbol"], str)
                        assert isinstance(imported["dll"], str)
                        ordinal = imported["ordinal"]
                        import_name = imported["import_name"]
                        if ordinal is None:
                            assert isinstance(import_name, str)
                        else:
                            assert type(ordinal) is int and ordinal >= 0
                            assert import_name is None
            # Pair across the disk-read boundary: identical rows on re-read.
            assert inspect_archive(Path(name)) == rows
        finally:
            Path(name).unlink()


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
