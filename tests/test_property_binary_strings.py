"""Property-based fuzz tests for the binary string / xref scanners.

``rebrew.binary.analysis.iter_strings`` scans whatever binary the user
points a CLI at (``rebrew binary strings``, dashboard, coverage report):
ASCII / UTF-16LE runs in data sections and Pascal strings in NE segments.
``string_refs`` then disassembles the code sections (capstone) and maps
references onto those string VAs.  Both walk untrusted section bytes, so
the harness holds them to: never raise an unhandled exception, every
reported entry lands inside its section and decodes to exactly the bytes
at that VA, results are sorted and deterministic, and a reference map
never points outside the target string set (pair assertions across the
extract -> disassemble boundary).  Truncation can only shrink the string
set to a subset of the full parse at the same VAs.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from bin_util import PROBE_TEXT_VA, make_pe
from hypothesis import event, given, settings
from hypothesis import strategies as st

from rebrew.binary.analysis import (
    StringEntry,
    _scan_ascii,
    _scan_pascal,
    _scan_utf16,
    iter_strings,
    string_refs,
)
from rebrew.formats.binary_loader import load_binary

_SETTINGS = settings(max_examples=150, deadline=None)
_SECTION_VA = PROBE_TEXT_VA
_KINDS = frozenset({"ascii", "utf16", "pascal"})


def _check_entries(entries: list[StringEntry], raw: bytes, va: int) -> None:
    """Invariants scanned entries must keep for the raw bytes *raw* at *va*."""
    for entry in entries:
        assert isinstance(entry.kind, str)
        assert entry.kind in _KINDS
        assert isinstance(entry.section, str) and entry.section
        assert isinstance(entry.text, str)
        assert "\x00" not in entry.text
        assert isinstance(entry.size, int) and entry.size > 0
        offset = entry.va - va
        assert 0 <= offset < len(raw) or not raw
        if entry.kind == "ascii":
            assert raw[offset : offset + entry.size].decode("ascii") == entry.text
            assert len(entry.text) == entry.size
            assert all(0x20 <= ord(char) <= 0x7E for char in entry.text)
        elif entry.kind == "utf16":
            chunk = raw[offset : offset + entry.size]
            assert chunk[::2].decode("ascii") == entry.text
            assert entry.size == 2 * len(entry.text)
        else:
            assert raw[offset] == len(entry.text)
            assert entry.size == 1 + len(entry.text)
            assert raw[offset + 1 : offset + entry.size].decode("ascii", "replace") == entry.text


class TestScanHelpersFuzz:
    @_SETTINGS
    @given(st.binary(max_size=256), st.integers(min_value=1, max_value=8))
    def test_scanners_never_raise_and_keep_shape(self, raw: bytes, min_len: int) -> None:  # type: ignore[misc]
        """The three run scanners surface any bytes cleanly, in VA order."""
        for scanner in (_scan_ascii, _scan_utf16, _scan_pascal):
            entries = scanner(raw, _SECTION_VA, ".rdata", min_len)
            _check_entries(entries, raw, _SECTION_VA)
            assert [entry.va for entry in entries] == sorted(entry.va for entry in entries)
            assert scanner(raw, _SECTION_VA, ".rdata", min_len) == entries

    @_SETTINGS
    @given(st.binary(max_size=128), st.integers(min_value=1, max_value=8))
    def test_ascii_utf16_roundtrip_at_reported_va(self, raw: bytes, min_len: int) -> None:  # type: ignore[misc]
        """An ascii/utf16 entry re-read at its VA reproduces its text (pair check)."""
        for scanner in (_scan_ascii, _scan_utf16):
            entries = scanner(raw, _SECTION_VA, ".rdata", min_len)
            event("entries" if entries else "empty")
            for entry in entries:
                assert len(entry.text) >= min_len
                chunk = raw[entry.va - _SECTION_VA : entry.va - _SECTION_VA + entry.size]
                if entry.kind == "ascii":
                    assert chunk.decode("ascii") == entry.text
                else:
                    assert chunk[::2].decode("ascii") == entry.text

    @_SETTINGS
    @given(st.binary(max_size=128))
    def test_truncation_yields_subset(self, raw: bytes) -> None:  # type: ignore[misc]
        """Truncating a buffer can only drop or shorten entries, never move one.

        A truncated ascii run keeps its starts: the cut run's text is a
        prefix of the full run's text, and a run wholly inside the cut is
        reproduced exactly."""
        full = _scan_ascii(raw, _SECTION_VA, ".rdata", 4)
        if not raw:
            return
        cut = len(raw) // 2
        truncated = _scan_ascii(raw[:cut], _SECTION_VA, ".rdata", 4)
        event("entries" if truncated else "empty")
        by_va = {entry.va: entry.text for entry in full}
        for entry in truncated:
            assert entry.va in by_va, f"invented entry at {entry.va:#x}: {entry}"
            assert by_va[entry.va].startswith(entry.text)

    def test_truncation_of_known_string_keeps_its_start(self) -> None:
        """Non-vacuous anchor: a run cut mid-text keeps its VA and a text prefix."""
        raw = b"\x00\x00Hello World\x00ignored-tail-bytes"
        full = _scan_ascii(raw, _SECTION_VA, ".rdata", 4)
        assert full[0].va == _SECTION_VA + 2
        assert full[0].text == "Hello World"
        truncated = _scan_ascii(raw[:10], _SECTION_VA, ".rdata", 4)
        assert [(e.va, e.text) for e in truncated] == [(_SECTION_VA + 2, "Hello Wo")]

    def test_ascii_utf16_roundtrip_known_entries(self) -> None:
        """Non-vacuous anchor: known ascii and utf16 runs round-trip at their VAs."""
        ascii_raw = b"\x00\x00Hello World\x00\x00"
        entries = _scan_ascii(ascii_raw, _SECTION_VA, ".rdata", 4)
        assert [(e.va, e.text) for e in entries] == [(_SECTION_VA + 2, "Hello World")]
        utf16_raw = b"\x00\x00" + "Hello".encode("utf-16le") + b"\x00\x00"
        entries = _scan_utf16(utf16_raw, _SECTION_VA, ".rdata", 4)
        assert [(e.va, e.text) for e in entries] == [(_SECTION_VA + 2, "Hello")]


class TestIterStringsFuzz:
    @_SETTINGS
    @given(st.binary(max_size=512), st.integers(min_value=0, max_value=16))
    def test_iter_strings_on_mutated_pe_never_raises(self, blob: bytes, min_len: int) -> None:  # type: ignore[misc]
        """Fuzzed bytes in the code section yield well-formed, sorted strings
        (or a clean load refusal), never an unhandled exception."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "target.exe"
            path.write_bytes(make_pe(blob))
            try:
                info = load_binary(path)
            except ValueError, OSError:
                return
            entries = iter_strings(info, min_len=min_len, section_names=[".text"])
            event("strings" if entries else "empty")
            assert [entry.va for entry in entries] == sorted(entry.va for entry in entries)
            for entry in entries:
                assert entry.kind in _KINDS
                assert entry.size > 0
                assert "\x00" not in entry.text
            assert iter_strings(info, min_len=min_len, section_names=[".text"]) == entries

    @_SETTINGS
    @given(st.binary(max_size=256))
    def test_string_refs_stay_inside_target_set(self, blob: bytes) -> None:  # type: ignore[misc]
        """``string_refs`` keys are exactly string VAs; its values are sorted."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "target.exe"
            path.write_bytes(make_pe(blob))
            try:
                info = load_binary(path)
            except ValueError, OSError:
                return
            entries = iter_strings(info, section_names=[".text"])
            refs = string_refs(info, entries)
            assert set(refs) <= {entry.va for entry in entries}
            for va, xrefs in refs.items():
                assert va in {entry.va for entry in entries}
                assert [xref.from_va for xref in xrefs] == sorted(xref.from_va for xref in xrefs)
                assert all(xref.to_va == va for xref in xrefs)

    def test_spliced_string_and_push_are_paired(self) -> None:
        """Known-good pair: a pushed string VA resolves back through string_refs."""
        code = b"\x68" + (_SECTION_VA + 6).to_bytes(4, "little") + b"\xc3" + b"Hello World\x00"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "target.exe"
            path.write_bytes(make_pe(code))
            info = load_binary(path)
            entries = iter_strings(info, section_names=[".text"])
            assert any(entry.text == "Hello World" for entry in entries)
            refs = string_refs(info, entries)
            assert refs.get(_SECTION_VA + 6)
