"""Atheris (libFuzzer) target: PE32 image walk and LINK-option derivation.

``rebrew.formats.pe_image.parse_pe`` is the hand-rolled PE32 walk behind
``rebrew build layout`` and ``rebrew build sweep-link-flags``: it reads a
reference binary the user points the CLI at, so every offset, count, and RVA
in it is untrusted.  On top of the LIEF parse it re-reads the section table
byte-for-byte and enforces its own table caps, then
``derive_link_options`` renders the parsed header fields straight into
linker flags.  Arbitrary bytes must surface only as the documented
``ValueError`` -- never ``struct.error``, ``IndexError`` or a third type --
and an accepted parse must keep its geometry: the header block fits the
file, sections and tables stay inside their caps, and re-parsing the same
bytes (and re-deriving the same options) is deterministic.

Same harness body and invariants as ``tests/test_property_pe_image.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_image.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_image.py tests/fixtures/pe_image -runs=1000

Seed corpus: ``tests/fixtures/pe_image/{mini_pe.exe,export_fuzz.dll}``
(real committed shapes -- a minimal import-carrying PE and the
``test_postlink.make_full_pe`` image with real imports, an export
directory and a relocation block -- never production traffic).
"""

from __future__ import annotations

import sys
import warnings
from pathlib import Path
from typing import Any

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

from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE
from rebrew.formats.pe_image import (
    _MAX_EXPORT_ENTRIES,
    _MAX_IMPORT_SLOTS,
    derive_link_options,
    parse_pe,
)

_MAX_BYTES = 65536
_Parsed = tuple[list[Any], list[dict[str, Any]], list[Any], dict[str, Any]]


def _parse(data: bytes) -> _Parsed | None:
    """``parse_pe`` over *data*; ``None`` when it rejects the image."""
    with warnings.catch_warnings():
        # LIEF emits enum RuntimeWarnings for forged header fields; the walk
        # must still surface only ValueError.
        warnings.simplefilter("ignore", RuntimeWarning)
        try:
            return parse_pe(data)
        except ValueError as exc:
            assert str(exc)
            return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    parsed = _parse(data)
    if parsed is None:
        return
    sections, exports, imports, pe = parsed

    # The header block the parser claims to have read must fit the file: a
    # section table that overruns the image is exactly the forged case the
    # truncation guard exists for.
    assert pe["header_size"] <= len(data)
    # The signature sits where ``e_lfanew`` points, which is the contract
    # ``pe_lfanew`` enforces.  Not ``find``, the first ``PE\0\0`` anywhere: a
    # mutation drops a decoy one before the real header all the time, and
    # demanding the parser follow the decoy asserts the opposite of the guard
    # that rejects such an image.
    assert data[pe["e_lfanew"] : pe["e_lfanew"] + 4] == b"PE\0\0"
    # ``sections_at`` stops at the end of the image, so a forged
    # NumberOfSections cannot inflate the list past the bytes the file holds.
    assert len(sections) * SECTION_ENTRY_SIZE <= len(data)

    for section in sections:
        assert isinstance(section.name, str)
        assert section.raw_ptr + section.raw_size >= section.raw_ptr
    for export in exports:
        assert isinstance(export["ordinal"], int)
        assert isinstance(export["va"], int)
        assert export["name"] is None or isinstance(export["name"], str)
        assert export["va"] >= pe["image_base"]
    for imp in imports:
        assert isinstance(imp.dll, str) and imp.dll
        assert imp.name is None or isinstance(imp.name, str)
        assert imp.ordinal is None or 0 <= imp.ordinal <= 0xFFFF
        assert (imp.name is None) != (imp.ordinal is None)
    assert len(exports) <= _MAX_EXPORT_ENTRIES
    assert len(imports) <= _MAX_IMPORT_SLOTS

    # reloc_va is derived (image_base + reloc_rva) only when the reloc RVA
    # lands in a section, so it is None or an int -- never a str or a float.
    assert pe["reloc_va"] is None or isinstance(pe["reloc_va"], int)
    if pe["reloc_va"] is not None:
        assert pe["reloc_va"] == pe["image_base"] + pe["reloc_rva"]

    # LINK options are deltas rendered from the parsed fields: every option
    # is a flag, none is emitted twice, derivation is deterministic.
    options, link_toml = derive_link_options(pe)
    assert all(option.startswith("/") for option in options)
    assert len(options) == len(set(options)), "a field emitted the same LINK option twice"
    assert link_toml.startswith("[link]\n")
    assert link_toml.endswith("\n")
    assert derive_link_options(pe) == (options, link_toml)

    # Pair assertion across a re-read: parsing identical bytes twice yields
    # the identical image and the identical derivation.
    again = _parse(data)
    assert again is not None
    assert again[0] == sections
    assert again[1] == exports
    assert again[2] == imports
    assert again[3] == pe


def TestOneInput(data: bytes) -> None:
    """Accepted parses are self-consistent; rejected ones fail only with
    a documented ``ValueError``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
