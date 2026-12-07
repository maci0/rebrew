"""Atheris (libFuzzer) target: layout-package extractor and text package loader.

``rebrew.buildsys.layout_meta.extract_layout`` walks a reference PE the user
points ``rebrew build layout`` at (LIEF import/export/relocation walks plus
hand-rolled region arithmetic), and ``load_package`` reads the generated
``layout/<target>/`` text package that ``rebrew build postlink --layout``
feeds to its fixers, which write into the built image.  Both are untrusted:
the PE is whatever the user downloaded, the package is hand-editable plain
text.  Arbitrary bytes must surface only as the documented ``ValueError``
(or the text layer's ``UnicodeDecodeError`` / ``OSError`` for a missing
file) -- never ``struct.error``, ``IndexError`` or a third type -- and an
accepted layout must be self-consistent and round-trip through
``write_package`` / ``load_package`` identically.

Same harness body and invariants as ``tests/test_property_layout_meta.py``
and the forged-package cases in ``tests/test_postlink.py`` (Hypothesis
drives them in CI; this file is the coverage-guided libFuzzer entry point
for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_layout_meta.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_layout_meta.py tests/fixtures/layout_meta -runs=1000

Seed corpus: ``tests/fixtures/layout_meta/{fuzz.dll,truncated.dll}``
(built by ``test_postlink.make_full_pe`` -- a PE carrying real imports, an
export directory and a relocation block -- never production traffic).  The
first byte selects the view: ``P`` drives the text-package loader on the
remaining bytes, anything else drives ``extract_layout``.
"""

from __future__ import annotations

import sys
import tempfile
import warnings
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

from rebrew.buildsys.gen_layout import fmt_layout_toml
from rebrew.buildsys.layout_meta import (
    LayoutMetadata,
    extract_layout,
    load_package,
    write_package,
)
from rebrew.formats.pe_headers import pe_header

_MAX_BYTES = 65536
_PACKAGE_FILES = (
    "rebrew-layout.toml",
    "header.hex",
    "iat.hex",
    "prefix.hex",
    "bookkeeping.hex",
    "data.hex",
    "reloc.hex",
    "operands.txt",
    "calls.txt",
)


def _assert_extracted(data: bytes, meta: LayoutMetadata) -> None:
    """Self-consistency a postlink fixer relies on without re-checking."""
    assert meta.target == "fuzz.dll"
    assert data.startswith(meta.header), "stored header is not a prefix of the file"
    assert len(meta.header) <= len(data)
    _entry, nsec, _optsz, _opt, _base = pe_header(data)
    assert len(meta.sections) == nsec
    text = meta.section(".text")
    text_len = len(data[text.raw_ptr : text.raw_ptr + text.raw])
    assert all(off < text_len for off in meta.operands), "operand offset past .text raw end"
    assert all(off < text_len for off in meta.calls), "call offset past .text raw end"
    assert all(e["va"] >= meta.image_base for e in meta.exports)
    assert len(meta.reloc) <= len(data)
    for imp in meta.imports:
        assert isinstance(imp.dll, str) and imp.dll
        assert 0 <= imp.iat_va <= 0xFFFFFFFF


def _assert_package_round_trip(meta: LayoutMetadata) -> None:
    """Pair across persistence: write then read returns the same layout."""
    with tempfile.TemporaryDirectory() as tmp:
        pkg = Path(tmp)
        write_package(meta, pkg, fmt_toml=lambda m: fmt_layout_toml(m, [], []))
        loaded = load_package(pkg)
        assert loaded.header == meta.header
        assert loaded.iat == meta.iat
        assert loaded.prefix == meta.prefix
        assert loaded.bookkeeping == meta.bookkeeping
        assert loaded.data == meta.data
        assert loaded.reloc == meta.reloc
        assert loaded.operands == meta.operands
        assert loaded.calls == meta.calls
        assert loaded.image_base == meta.image_base
        assert loaded.exp_rva == meta.exp_rva
        assert loaded.export_stamp == meta.export_stamp
        assert [s.as_dict() for s in loaded.sections] == [s.as_dict() for s in meta.sections]
        assert [i.as_dict() for i in loaded.imports] == [i.as_dict() for i in meta.imports]


def _drive_package(data: bytes) -> None:
    """Lay *data* out as a text package; only documented errors may escape.

    The TOML text reaches ``tomlkit.parse``, whose subclasses of
    ``ValueError`` are clean rejections; undecodable text and a missing
    sparse-map file are the text layer's ``UnicodeDecodeError`` /
    ``OSError`` (the latter only when the file is actually absent here).
    """
    with tempfile.TemporaryDirectory() as tmp:
        pkg = Path(tmp)
        for name in _PACKAGE_FILES:
            (pkg / name).write_bytes(data)
        try:
            loaded = load_package(pkg)
        except (ValueError, UnicodeDecodeError, OSError) as exc:
            assert str(exc) or isinstance(exc, OSError)
            return
        # Accepted: every field stays in the range the fixers write into.
        for section in loaded.sections:
            assert section.va <= 0xFFFFFFFF
            assert section.vs <= 0xFFFFFFFF
            assert section.raw <= 0xFFFFFFFF
            assert section.raw_ptr <= 0xFFFFFFFF
            assert section.chars <= 0xFFFFFFFF
        assert loaded.image_base <= 0xFFFFFFFF
        assert all(0 <= off <= 0xFFFFFFFF for off in loaded.operands)
        assert all(0 <= val <= 0xFFFFFFFF for val in loaded.operands.values())
        for off, (rel32, pre, suf, opcode) in loaded.calls.items():
            assert 0 <= off <= 0xFFFFFFFF
            assert 0 <= rel32 <= 0xFFFFFFFF
            assert 0 <= pre <= 0xFFFF and 0 <= suf <= 0xFFFF
            assert opcode is None or opcode in (0xE8, 0xE9)
        # Pair: re-reading the same bytes is deterministic.
        assert load_package(pkg) == loaded


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    if data[:1] == b"P":
        _drive_package(data[1:])
        return
    with warnings.catch_warnings():
        # LIEF emits enum RuntimeWarnings for forged header fields; the
        # walk must still surface only ValueError.
        warnings.simplefilter("ignore", RuntimeWarning)
        try:
            meta = extract_layout(data, "fuzz.dll")
        except ValueError as exc:
            assert str(exc)
            return
        except UnicodeDecodeError:
            return
    _assert_extracted(data, meta)
    # Pair: re-extracting the same bytes is deterministic.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        again = extract_layout(data, "fuzz.dll")
    assert again.header == meta.header
    assert again.sections == meta.sections
    assert again.operands == meta.operands
    assert again.calls == meta.calls
    _assert_package_round_trip(meta)


def TestOneInput(data: bytes) -> None:
    """Extractor/loader fail only with documented errors; accepted layouts
    are self-consistent and round-trip byte-for-field."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
