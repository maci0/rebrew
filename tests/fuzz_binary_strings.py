"""Atheris (libFuzzer) target: binary string / xref scanners.

Same harness body and invariants as ``tests/test_property_binary_strings.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_binary_strings.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_binary_strings.py tests/fixtures/mini_pe.exe -runs=1000

``binary.analysis.iter_strings`` scans whatever binary a CLI is pointed
at: ASCII / UTF-16LE runs in data sections and Pascal strings in NE
segments; ``string_refs`` disassembles the code sections and maps
references onto those string VAs.  Arbitrary bytes must never raise an
unhandled exception, every entry must land inside its section and
decode to exactly the bytes at that VA, results must be sorted and
deterministic, and a reference map must never point outside the target
set.  Pair assertions across the extract -> disassemble boundary:
re-reading an entry's bytes at its reported VA reproduces its text.

Seed corpus: tests/fixtures/{mini_pe.exe,mini_ne.exe,mini.elf,
tc16_hello.exe} (real committed shapes, never production traffic).
The first byte selects the minimum length; the rest is mutated image
bytes fed through the section scanners and, when they parse, the full
``iter_strings`` / ``string_refs`` path.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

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
from bin_util import PROBE_TEXT_VA, make_pe

from rebrew.binary.analysis import (
    StringEntry,
    _scan_ascii,
    _scan_pascal,
    _scan_utf16,
    iter_strings,
    string_refs,
)
from rebrew.formats.binary_loader import load_binary

_SECTION_VA = PROBE_TEXT_VA
_KINDS = frozenset({"ascii", "utf16", "pascal"})


def _check_entries(entries: list[StringEntry], raw: bytes, va: int) -> None:
    """Invariants scanned entries must keep for the raw bytes at *va*."""
    for entry in entries:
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


def run_one_input(data: bytes) -> None:
    """The scanners must never raise; whatever they return is well-formed.

    Pair assertions across the trust boundary: an entry re-read at its
    reported VA reproduces its text, truncating the buffer can only drop
    ascii entries, and ``string_refs`` keys stay inside the string set
    ``iter_strings`` reported for the same image.
    """
    if not data:
        return
    min_len = 1 + (data[0] % 8)
    raw = data[1:]
    for scanner in (_scan_ascii, _scan_utf16, _scan_pascal):
        entries = scanner(raw, _SECTION_VA, ".rdata", min_len)
        _check_entries(entries, raw, _SECTION_VA)
        assert [entry.va for entry in entries] == sorted(entry.va for entry in entries)
        assert scanner(raw, _SECTION_VA, ".rdata", min_len) == entries
    # Truncation can only drop or shorten ascii entries, never move one:
    # a truncated run keeps its start and a prefix of the full text.
    full = _scan_ascii(raw, _SECTION_VA, ".rdata", 4)
    cut = len(raw) // 2
    truncated = _scan_ascii(raw[:cut], _SECTION_VA, ".rdata", 4)
    by_va = {entry.va: entry.text for entry in full}
    for entry in truncated:
        assert entry.va in by_va
        assert by_va[entry.va].startswith(entry.text)

    # Full path: the same bytes as a .text section through iter_strings
    # and string_refs (bounded blob, so disassembly stays cheap).
    blob = raw[:1024]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "target.exe"
        path.write_bytes(make_pe(blob))
        try:
            info = load_binary(path)
        except ValueError, OSError:
            return
        entries = iter_strings(info, min_len=min_len, section_names=[".text"])
        assert [entry.va for entry in entries] == sorted(entry.va for entry in entries)
        for entry in entries:
            assert entry.kind in _KINDS
            assert entry.size > 0
            assert "\x00" not in entry.text
        assert iter_strings(info, min_len=min_len, section_names=[".text"]) == entries
        refs = string_refs(info, entries)
        assert set(refs) <= {entry.va for entry in entries}
        for va, xrefs in refs.items():
            assert [xref.from_va for xref in xrefs] == sorted(xref.from_va for xref in xrefs)
            assert all(xref.to_va == va for xref in xrefs)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
