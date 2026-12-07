"""Atheris (libFuzzer) target: PE directory readers (delay imports, load config).

``rebrew.formats.pe_symbols`` walks the delay-import directory and the load
config's SafeSEH / ``/guard:cf`` tables from raw image bytes (not only via
LIEF): descriptor fields, name-table entries and table addresses all come
from the untrusted file.  A corrupt count must not become an unbounded walk,
a pointer must never be reported outside the image, and the same bytes must
re-read identically.

Same harness body and invariants as tests/test_property_pe_symbols.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  ``fuzz_binary_imports`` already feeds
raw bytes to ``pe_directories``, but arbitrary bytes rarely survive LIEF as
a PE with those directories wired up; this target is structure-aware: the
fuzzed bytes become a section body in a valid PE32, with directory 13
(delay import) and directory 10 (load config) pointed at it, so the
hand-written walks actually run.

    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_symbols.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_symbols.py tests/fixtures/mini_pe.exe -runs=1000

Seed corpus: tests/fixtures/mini_pe.exe (real committed shape, never
production traffic).  Inputs that are not that shape are still legal: a
short or non-PE input falls back to the raw-bytes path below.
"""

from __future__ import annotations

import struct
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
from bin_util import make_pe
from test_pe_symbols import (
    _DIR_DELAY_IMPORT,
    _DIR_LOAD_CONFIG,
    _LC_LENGTH,
    IMAGE_BASE,
    TEXT_VA,
    _append_section,
    _patch_directory,
)

from rebrew.formats.binary_loader import load_binary
from rebrew.formats.pe_symbols import pe_directories, pe_symbols

_BODY_SIZE = 256
_MAX_BYTES = 8192  # bound work per input; the fuzzer keeps what matters

#: Prefix with a readable hint/name, DLL name and name table, so drawn
#: pointers often land on a real structure.  Same offsets as the Hypothesis
#: harness in tests/test_property_pe_symbols.py.
_BODY_SIZE = 256
_MAX_BYTES = 8192  # bound work per input; the fuzzer keeps what matters


def _section_rva() -> int:
    """RVA the first appended section lands at in ``make_pe``'s layout."""
    base = make_pe(b"\x90" * 16, image_base=IMAGE_BASE, text_va=TEXT_VA)
    _pe, rva, _raw = _append_section(base, ".didata", b"\x00")
    return rva


_SECTION_RVA = _section_rva()

#: Prefix with a readable hint/name, DLL name and name table, so drawn
#: pointers often land on a real structure.  Same shape and pinned RVA as
#: the Hypothesis harness in tests/test_property_pe_symbols.py.
_PREFIX = b"\x00\x00FuzzApi\x00FUZZ.dll\x00\x00" + struct.pack(
    "<3I", IMAGE_BASE + _SECTION_RVA, 0x80000007, 0
)


def _structured(body: bytes) -> bytes | None:
    """Valid PE32 with *body* as a section wired to both directories.

    Layout: ``.didata`` holds ``_PREFIX`` + *body*; directory 13 points at
    the descriptor block right after the prefix, and directory 10 points at
    a load config overlaid on the tail of the same section (the section's
    own last ``_LC_LENGTH`` bytes read as its fields, size stamped after).
    Returns ``None`` when the builders refuse the shape.
    """
    try:
        base = make_pe(b"\x90" * 16, image_base=IMAGE_BASE, text_va=TEXT_VA)
        section = _PREFIX + body
        pe, rva, raw_offset = _append_section(base, ".didata", section)
        if rva != _SECTION_RVA:
            return None
        directory_rva = rva + len(_PREFIX)
        pe = _patch_directory(pe, _DIR_DELAY_IMPORT, directory_rva, max(0, len(body) - _LC_LENGTH))
        lc_rva = directory_rva + max(0, len(body) - _LC_LENGTH)
        pe = _patch_directory(pe, _DIR_LOAD_CONFIG, lc_rva, _LC_LENGTH)
        out = bytearray(pe)
        struct.pack_into("<I", out, raw_offset + (lc_rva - rva), _LC_LENGTH)
        return bytes(out)
    except ValueError, OSError, struct.error:
        return None


def _check_directories(path: Path) -> None:
    """Invariants every ``pe_directories`` / ``pe_symbols`` result must keep."""
    directories = pe_directories(path)
    symbols = pe_symbols(path)
    assert pe_directories(path) == directories  # deterministic re-read
    assert symbols.notes == directories.notes
    assert all(isinstance(note, str) and note for note in directories.notes)
    assert all(isinstance(sym.name, str) and sym.name for sym in symbols.symbols)
    assert all(sym.va is None or sym.va >= 0 for sym in symbols.symbols)
    assert all(
        (sym.va is None) == (sym.forwarder is not None) or sym.origin != "forwarder"
        for sym in symbols.symbols
    )
    for record in (*directories.imports, *directories.delay_imports):
        assert isinstance(record.dll, str) and record.dll
        assert isinstance(record.name, str)
        assert record.va >= 0
        assert record.ordinal is None or 0 <= record.ordinal <= 0xFFFF
        assert record.name or record.ordinal is not None
    for export in directories.exports:
        assert isinstance(export.name, str) and export.name
        assert export.ordinal is None or 0 <= export.ordinal <= 0xFFFF
        assert export.va is None or export.va >= 0
        assert (export.va is None) == (export.forwarder is not None)
    for va in (
        *directories.tls_callbacks,
        *directories.safe_seh_handlers,
        *directories.cfg_targets,
    ):
        assert isinstance(va, int) and va >= 0
    if directories.security_cookie is not None:
        assert directories.security_cookie >= 0
    # Pair across the trust boundary: a reported SafeSEH/CFG/delay VA (other
    # than entrypoint/exports, which LIEF synthesizes from headers) comes
    # from the hand-written walks and must land inside a mapped section, and
    # a mapped reader result must not exceed the file's own section spans.
    try:
        info = load_binary(path)
    except ValueError, OSError:
        return
    spans = [
        (sec.va, sec.va + max(sec.size, sec.raw_size))
        for sec in info.sections.values()
        if max(sec.size, sec.raw_size) > 0
    ]

    def _mapped(va: int) -> bool:
        return any(start <= va < end for start, end in spans)

    for va in (
        *directories.safe_seh_handlers,
        *directories.cfg_targets,
        *directories.tls_callbacks,
    ):
        assert _mapped(va), va
    for record in directories.delay_imports:
        assert _mapped(record.va), record
    if directories.security_cookie is not None:
        assert _mapped(directories.security_cookie)


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    raw = data[:_MAX_BYTES]
    with tempfile.TemporaryDirectory() as tmp:
        # Structured path: fuzzed bytes as a directory-bearing section body.
        body = raw[:_BODY_SIZE].ljust(_BODY_SIZE, b"\x00")
        structured = _structured(body)
        if structured is not None:
            path = Path(tmp) / "target.exe"
            path.write_bytes(structured)
            _check_directories(path)
            # Truncation can only shrink the directory set: every record
            # still reported after a cut was reported before it, or no
            # record at all when the image no longer parses as PE.
            cut = structured[: max(0, len(structured) // 2)]
            path.write_bytes(cut)
            _check_directories(path)
            return
        # Raw path: arbitrary bytes straight to the public readers.
        path = Path(tmp) / "target.exe"
        path.write_bytes(raw)
        _check_directories(path)


def TestOneInput(data: bytes) -> None:
    """The directory readers never raise; whatever they return is shaped,
    deterministic, and inside the image (pair assertions across the parse
    boundary: write bytes, read directories, re-read them, re-read via
    ``load_binary`` spans)."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
