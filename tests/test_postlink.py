"""Tests for rebrew.buildsys.postlink — the ``rebrew build postlink`` layout normalizer.

The fixers converge a built binary onto a reference by copying linker-derived
regions (import bookkeeping, ``.data``, ``.reloc``, PE headers).  ``make_pe``
in ``bin_util`` only builds a single-section PE, so these tests construct a
four-section PE (``.text``/``.rdata``/``.data``/``.reloc``) with a real
import directory + export directory, mirroring the MSVC6 server.dll layout.

Each scenario builds a *reference* and a deliberately-mutated *built* (the
kind of drift the MSVC6 linker produces: scrambled hint/name record order,
wrong ``.data`` raw size + operand, stamped headers), then asserts that
``run_fixers`` restores the built to byte-identical with the reference.
"""

from __future__ import annotations

import struct
from functools import cache
from typing import TYPE_CHECKING, Any, ClassVar
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from memory_cap import address_space_cap
from typer.testing import CliRunner

from rebrew.buildsys.postlink import FIXER_ORDER, app, run_fixers
from rebrew.cli import EXIT_ERROR

if TYPE_CHECKING:
    from rebrew.buildsys.layout_meta import LayoutMetadata
    from rebrew.formats.binary_model import BinaryInfo

runner = CliRunner()

_IMAGE_BASE = 0x400000
_TEXT_VA = 0x1000
_RDATA_VA = 0x2000
_DATA_VA = 0x3000
_RELOC_VA = 0x4000
_SEC_ALIGN = 0x1000
_FILE_ALIGN = 0x200
_HEADERS = 0x1000
_TEXT_CHARS = 0x60000020
_RDATA_CHARS = 0x40000040  # INITIALIZED_DATA | READ
_DATA_CHARS = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
_RELOC_CHARS = 0x42000040  # INITIALIZED_DATA | READ | DISCARDABLE


def _bookkeeping(imports: list[tuple[str, list[str]]], record_order: list[str], base: int) -> bytes:
    """Import bookkeeping blob: descriptors + INT/IAT arrays + hint/name records + DLL names.

    *record_order* is the order the hint/name records are emitted in; the
    INT/IAT arrays point at them, so scrambling it simulates the MSVC6
    linker's hash-driven placement.
    """
    n = len(imports)

    # descriptors + INT/IAT arrays only; the records + names are appended
    blob = bytearray(20 * (n + 1) + sum(8 * (len(a) + 1) for _, a in imports))

    rec_start = 20 * (n + 1) + sum(8 * (len(a) + 1) for _, a in imports)
    records: dict[str, int] = {}
    pos = rec_start
    for api in record_order:
        records[api] = base + pos
        entry = struct.pack("<H", 0) + api.encode("ascii") + b"\x00"
        if len(entry) % 2:
            entry += b"\x00"
        pos += len(entry)

    name_start = pos
    names: dict[str, int] = {}
    for dll, _ in imports:
        names[dll] = base + name_start
        name_start += len(dll) + 1

    pos = 20 * (n + 1)
    for i, (dll, apis) in enumerate(imports):
        int_rva = base + pos
        iat_rva = int_rva + 4 * (len(apis) + 1)
        for j, api in enumerate(apis):
            struct.pack_into("<I", blob, pos + 4 * j, records[api])
            struct.pack_into("<I", blob, pos + 4 * (len(apis) + 1) + 4 * j, records[api])
        struct.pack_into("<IIIII", blob, 20 * i, int_rva, 0, 0, names[dll], iat_rva)
        pos += 8 * (len(apis) + 1)

    blob += b"".join(
        struct.pack("<H", 0) + a.encode("ascii") + b"\x00" + (b"\x00" if (len(a) + 3) % 2 else b"")
        for a in record_order
    )
    blob += b"".join(dll.encode("ascii") + b"\x00" for dll, _ in imports)
    return bytes(blob)


def make_full_pe(
    *,
    code: bytes = b"\xc3",
    imports: list[tuple[str, list[str]]] | None = None,
    record_order: list[str] | None = None,
    data: bytes = b"",
    timestamp: int = 0x60000000,
    checksum: int = 0,
    e_lfanew: int = 0x80,
    reloc_bytes: bytes = b"",
    text_pad_byte: int = 0x00,
    text_raw_size: int = 0x1000,
) -> bytes:
    """Build a four-section PE mirroring the MSVC6 server.dll layout.

    *text_pad_byte* fills the .text raw tail beyond the code (the VirtualSize
    is set to ``len(code)``, so a non-zero pad simulates real linkers' INT3
    padding — used to prove the fixers preserve the reference's padding).
    """
    imports = imports or []
    record_order = record_order or [api for _, apis in imports for api in apis]

    text_raw = code.ljust(text_raw_size, bytes([text_pad_byte]))[:text_raw_size]
    # Sections sit at RVA == file offset; a raw .text past the next section's
    # RVA would overlap it, so shift the following sections by whole pages.
    text_pages = (len(text_raw) + _SEC_ALIGN - 1) // _SEC_ALIGN
    rdata_va = _TEXT_VA + text_pages * _SEC_ALIGN
    data_va = rdata_va + _SEC_ALIGN
    reloc_va = data_va + _SEC_ALIGN

    imp_base = rdata_va + 0x80 + 0x40  # after the IAT region + prefix
    bookkeeping = _bookkeeping(imports, record_order, imp_base)
    exp_rva = imp_base + len(bookkeeping)
    # export directory (Characteristics = timestamp like MSVC6 LINK stamps it)
    bookkeeping += struct.pack("<IIIII", 0x60000000, 0, 0, 0, 0)

    # IAT region at the start of .rdata (per-DLL arrays + terminator words)
    iat = bytearray(b"\x00" * 0x80)
    rec_base = imp_base + 20 * (len(imports) + 1) + sum(8 * (len(a) + 1) for _, a in imports)
    pos = 0
    for _, apis in imports:
        for j, api in enumerate(apis):
            rec_off = 0
            for a in record_order:
                if a == api:
                    break
                entry = struct.pack("<H", 0) + a.encode("ascii") + b"\x00"
                if len(entry) % 2:
                    entry += b"\x00"
                rec_off += len(entry)
            struct.pack_into("<I", iat, pos + 4 * j, rec_base + rec_off)
        pos += 4 * (len(apis) + 1)

    rdata = bytes(iat) + b"\xab" * 0x40 + bookkeeping
    rdata = rdata[:0x200].ljust(0x200, b"\x00")
    iat_rva, iat_size = rdata_va, 0x80
    imp_rva = rdata_va + 0x80 + 0x40

    rdata_raw = rdata[:0x200]
    data_raw = data.ljust(0x200, b"\x00")[:0x200]
    reloc_raw = reloc_bytes.ljust(0x200, b"\x00")[:0x200]

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    coff = struct.pack("<HHIIIHH", 0x14C, 4, timestamp, 0, 0, 0xE0, 0x0102)

    size_of_image = ((reloc_va + len(reloc_raw) + _SEC_ALIGN - 1) // _SEC_ALIGN) * _SEC_ALIGN
    opt = bytearray(struct.pack("<H", 0x10B))
    opt += struct.pack("<BB", 8, 0)
    opt += struct.pack("<I", len(text_raw))
    opt += struct.pack("<I", len(rdata_raw) + len(data_raw))
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", _TEXT_VA)
    opt += struct.pack("<I", _TEXT_VA)
    opt += struct.pack("<I", data_va)
    opt += struct.pack("<I", _IMAGE_BASE)
    opt += struct.pack("<I", _SEC_ALIGN)
    opt += struct.pack("<I", _FILE_ALIGN)
    opt += struct.pack("<HH", 6, 0)
    opt += struct.pack("<HH", 0, 0)
    opt += struct.pack("<HH", 6, 0)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", size_of_image)
    opt += struct.pack("<I", _HEADERS)
    opt += struct.pack("<I", checksum)
    opt += struct.pack("<H", 3)
    opt += struct.pack("<H", 0)
    opt += struct.pack("<I", 0x100000)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0x100000)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", 16)
    opt += b"\x00" * (16 * 8)
    struct.pack_into("<II", opt, 0x68, imp_rva, 20 * (len(imports) + 1))
    struct.pack_into("<II", opt, 0x68 + (12 - 1) * 8, iat_rva, iat_size)
    # export directory (index 0) marks the end of the import bookkeeping
    struct.pack_into("<II", opt, 0x68 - 8, exp_rva, 0x14)
    assert len(opt) == 0xE0

    secs = b""
    for name, vsz, va, raw_sz, raw_off, chars in (
        (b".text\x00\x00\x00", len(code), _TEXT_VA, len(text_raw), _HEADERS, _TEXT_CHARS),
        (b".rdata\x00\x00", len(rdata_raw), rdata_va, len(rdata_raw), rdata_va, _RDATA_CHARS),
        (b".data\x00\x00\x00", len(data_raw), data_va, len(data_raw), data_va, _DATA_CHARS),
        (b".reloc\x00\x00", len(reloc_raw), reloc_va, len(reloc_raw), reloc_va, _RELOC_CHARS),
    ):
        secs += struct.pack("<8sIIIIIIHHI", name, vsz, va, raw_sz, raw_off, 0, 0, 0, 0, chars)

    hdrs = dos + b"PE\x00\x00" + coff + opt + secs
    hdrs += b"\x00" * (_HEADERS - len(hdrs))

    # raw sections at their file offsets (== RVAs), padded between
    raw = bytearray(hdrs)
    for off, chunk in (
        (_HEADERS, text_raw),
        (rdata_va, rdata_raw),
        (data_va, data_raw),
        (reloc_va, reloc_raw),
    ):
        if len(raw) < off:
            raw += b"\x00" * (off - len(raw))
        raw += chunk
    return bytes(raw)


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


class TestImportsFixer:
    IMPORTS: ClassVar[list[tuple[str, list[str]]]] = [
        ("KERNEL32.dll", ["GetLocalTime", "WriteFile"]),
        ("USER32.dll", ["MessageBoxA"]),
    ]

    def test_converges_scrambled_records(self, tmp_path: Path) -> None:
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=self.IMPORTS))
        built = _write(
            tmp_path,
            "built.dll",
            make_full_pe(
                imports=self.IMPORTS, record_order=["WriteFile", "GetLocalTime", "MessageBoxA"]
            ),
        )
        patched, reports = run_fixers(built, ref, ["imports"])
        assert patched == ref.read_bytes()
        assert reports[0].changed

    def test_converges_reordered_dll_descriptors(self, tmp_path: Path) -> None:
        """Identical import sets in a different descriptor order (the linker's
        hash order) must converge, not be refused as a set mismatch."""
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=self.IMPORTS))
        built = _write(tmp_path, "built.dll", make_full_pe(imports=list(reversed(self.IMPORTS))))
        patched, reports = run_fixers(built, ref, ["imports"])
        assert patched == ref.read_bytes()
        assert reports[0].changed

    def test_rejects_different_import_set(self, tmp_path: Path) -> None:
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=self.IMPORTS))
        built = _write(
            tmp_path,
            "built.dll",
            make_full_pe(imports=[("KERNEL32.dll", ["GetLocalTime", "WriteFile", "Sleep"])]),
        )
        import pytest

        with pytest.raises(ValueError, match="import sets differ"):
            run_fixers(built, ref, ["imports"])

    def test_idempotent(self, tmp_path: Path) -> None:
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=self.IMPORTS))
        built = _write(tmp_path, "built.dll", make_full_pe(imports=self.IMPORTS))
        patched, reports = run_fixers(built, ref, ["imports"])
        assert patched == ref.read_bytes()
        assert not reports[0].changed

    @pytest.mark.parametrize("tail_padding", [0, 1])
    def test_rewrites_slot_at_end_of_raw_text(self, tmp_path: Path, tail_padding: int) -> None:
        from rebrew.buildsys.layout_meta import extract_layout

        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]

        def jump_to_first(descriptors: list[tuple[str, list[str]]]) -> bytes:
            metadata = extract_layout(make_full_pe(imports=descriptors))
            slot = next(item.iat_va for item in metadata.imports if item.name == "GetLocalTime")
            jump = b"\xff\x25" + struct.pack("<I", _IMAGE_BASE + slot)
            code = (
                b"\xc3"
                + b"\xcc" * (0x1000 - 1 - len(jump) - tail_padding)
                + jump
                + b"\xcc" * tail_padding
            )
            return make_full_pe(code=code, imports=descriptors)

        reference = _write(tmp_path, "ref.dll", jump_to_first(imports))
        built = _write(
            tmp_path, "built.dll", jump_to_first([("KERNEL32.dll", ["WriteFile", "GetLocalTime"])])
        )
        patched, reports = run_fixers(built, reference, ["imports"])
        assert reports[0].stats["slot_operands_rewritten"] == 1
        assert patched == reference.read_bytes()

    def test_rewrite_requires_indirect_call_opcode(self, tmp_path: Path) -> None:
        """Rewrite IAT operands in the absolute-memory forms FF 15 (call)
        and FF 25 (near jump). A mov-imm32 with the same dword keeps it."""
        import dataclasses

        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_imports
        from rebrew.formats.binary_loader import load_binary

        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        ref = make_full_pe(imports=imports)
        meta = extract_layout(ref, "ref.dll")
        # A built link that assigned the two IAT slots swapped: the
        # reference metadata with the slots exchanged.
        swapped = dataclasses.replace(
            meta,
            imports=[
                dataclasses.replace(meta.imports[0], iat_va=meta.imports[1].iat_va),
                dataclasses.replace(meta.imports[1], iat_va=meta.imports[0].iat_va),
            ],
        )
        slot_get = meta.imports[0].iat_va + _IMAGE_BASE
        slot_wri = meta.imports[1].iat_va + _IMAGE_BASE
        # .text holds the *built* slot (WriteFile's reference slot) in three
        # guises: FF 25 and FF 15 (must rewrite) and a mov-imm32 constant
        # (coincidental, must survive).
        code = (
            b"\xff\x25"
            + struct.pack("<I", slot_wri)
            + b"\xb8"
            + struct.pack("<I", slot_wri)
            + b"\xff\x15"
            + struct.pack("<I", slot_wri)
            + b"\xc3"
        )
        blob = bytearray(make_full_pe(code=code, imports=imports))
        built = _write(tmp_path, "built.dll", bytes(blob))
        report = _fix_imports(blob, swapped, load_binary(built))
        base = _HEADERS  # .text file offset in the fixture
        assert struct.unpack_from("<I", blob, base + 2)[0] == slot_get
        assert struct.unpack_from("<I", blob, base + 7)[0] == slot_wri
        assert struct.unpack_from("<I", blob, base + 13)[0] == slot_get
        assert report.stats["slot_operands_rewritten"] == 2
        assert report.stats["slot_operands_skipped"] == 1

    def test_large_text_numpy_lane_rewrites_like_the_scalar_lane(self, tmp_path: Path) -> None:
        """Past 4096 scanned bytes the numpy candidates rewrite identically.

        The fixture default (.text raw 0x1000) scans 4091 bytes, so every
        other import test exercises only the scalar loop; a drift in the
        aligned-word candidate scan (a missed last operand, an unaligned
        hit, a mov-imm rewritten by mistake) would corrupt built binaries
        only on real, large .text sections. Sites cover the first operand,
        an unaligned middle operand, a mov-imm decoy (must survive), and
        an FF 25 operand ending exactly at the scan end.
        """
        import dataclasses
        import random

        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_imports
        from rebrew.formats.binary_loader import load_binary

        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        # 0x3000 raw .text -> sections shift by whole pages; extract the
        # reference metadata from a same-layout twin so slot VAs agree.
        text_raw_size = 0x3000
        ref = make_full_pe(imports=imports, text_raw_size=text_raw_size)
        meta = extract_layout(ref, "ref.dll")
        swapped = dataclasses.replace(
            meta,
            imports=[
                dataclasses.replace(meta.imports[0], iat_va=meta.imports[1].iat_va),
                dataclasses.replace(meta.imports[1], iat_va=meta.imports[0].iat_va),
            ],
        )
        slot_get = meta.imports[0].iat_va + _IMAGE_BASE
        slot_wri = meta.imports[1].iat_va + _IMAGE_BASE
        rng = random.Random(9)
        code = bytearray(rng.randrange(256) for _ in range(text_raw_size))
        base = _HEADERS

        def plant(off: int, opcode: bytes, value: int) -> None:
            rel = off - base
            code[rel - 2 : rel] = opcode
            struct.pack_into("<I", code, rel, value)

        plant(base + 2, b"\xff\x25", slot_wri)
        plant(base + 0x1101, b"\xff\x15", slot_wri)
        plant(base + 0x1800, b"\xb8\x00", slot_wri)
        last = base + text_raw_size - 4
        plant(last, b"\xff\x25", slot_wri)
        blob = bytearray(
            make_full_pe(code=bytes(code), imports=imports, text_raw_size=text_raw_size)
        )
        built = _write(tmp_path, "built.dll", bytes(blob))
        report = _fix_imports(blob, swapped, load_binary(built))
        assert struct.unpack_from("<I", blob, base + 2)[0] == slot_get
        assert struct.unpack_from("<I", blob, base + 0x1101)[0] == slot_get
        assert struct.unpack_from("<I", blob, base + 0x1800)[0] == slot_wri
        assert struct.unpack_from("<I", blob, last)[0] == slot_get
        assert report.stats["slot_operands_rewritten"] >= 3

    def test_large_text_numpy_lane_matches_scalar_oracle_every_byte(self, tmp_path: Path) -> None:
        """Large-text numpy candidates equal a byte-by-byte scalar oracle.

        The 4096-byte lane finds candidates with aligned-word scans and
        then rewrites/skips them in the shared loop; the scalar lane is
        unreachable at that size (the branch imports numpy
        unconditionally), so the test above -- planted sites only, a
        ``>= 3`` rewrite floor, no skipped count -- cannot catch a lane
        that drops an unaligned hit, invents one from a range-edge word,
        or miscounts decoys on random text.  This oracle scans every
        offset in the impl's window over random code with planted
        rewrites in both remap directions, mov-imm decoys, and operands
        at both scan edges, and requires every .text byte plus both
        stats to match exactly.  Output is exact bytes, so any lane
        differs or this fails.
        """
        import dataclasses
        import random

        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_imports
        from rebrew.formats.binary_loader import load_binary

        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        text_raw_size = 0x5000
        ref = make_full_pe(imports=imports, text_raw_size=text_raw_size)
        meta = extract_layout(ref, "ref.dll")
        swapped = dataclasses.replace(
            meta,
            imports=[
                dataclasses.replace(meta.imports[0], iat_va=meta.imports[1].iat_va),
                dataclasses.replace(meta.imports[1], iat_va=meta.imports[0].iat_va),
            ],
        )
        remap = {
            meta.imports[1].iat_va: meta.imports[0].iat_va,
            meta.imports[0].iat_va: meta.imports[1].iat_va,
        }
        slot_get = meta.imports[0].iat_va + _IMAGE_BASE
        slot_wri = meta.imports[1].iat_va + _IMAGE_BASE
        base = _HEADERS
        for seed in (9, 1234):
            rng = random.Random(seed)
            code = bytearray(rng.randrange(256) for _ in range(text_raw_size))

            def plant(code: bytearray, off: int, opcode: bytes, value: int) -> None:
                rel = off - base
                code[rel - 2 : rel] = opcode
                struct.pack_into("<I", code, rel, value)

            plant(code, base + 2, b"\xff\x25", slot_wri)
            plant(code, base + 0x111, b"\xff\x15", slot_get)
            plant(code, base + 0x500, b"\xb8\x00", slot_wri)
            plant(code, base + 0x777, b"\xff\x15", slot_get)
            plant(code, base + 0x2000, b"\xb8\x00", slot_get)
            plant(code, base + 0x3001, b"\xff\x15", slot_wri)
            plant(code, base + text_raw_size - 4, b"\xff\x25", slot_wri)
            blob0 = make_full_pe(code=bytes(code), imports=imports, text_raw_size=text_raw_size)

            # Scalar oracle: every offset in the impl's scan window, in
            # order, reading the live buffer exactly as the shared loop
            # does (a rewrite can create or destroy a later hit).
            oracle = bytearray(blob0)
            moved = skipped = 0
            for off in range(base + 2, base + text_raw_size - 3):
                slot = struct.unpack_from("<I", oracle, off)[0] - _IMAGE_BASE
                if slot not in remap:
                    continue
                if oracle[off - 2] != 0xFF or oracle[off - 1] not in (0x15, 0x25):
                    skipped += 1
                    continue
                struct.pack_into("<I", oracle, off, remap[slot] + _IMAGE_BASE)
                moved += 1
            assert moved >= 5 and skipped >= 2, (moved, skipped)

            built = _write(tmp_path, f"built-{seed}.dll", blob0)
            blob = bytearray(blob0)
            report = _fix_imports(blob, swapped, load_binary(built))
            # Every .text byte (impl also copies IAT/bookkeeping outside
            # .text, which the oracle does not model) and both tallies.
            assert bytes(blob[base : base + text_raw_size]) == bytes(
                oracle[base : base + text_raw_size]
            ), seed
            assert report.stats["slot_operands_rewritten"] == moved, seed
            assert report.stats["slot_operands_skipped"] == skipped, seed
            # Planted fault: dropping one rewrite must fail the compare.
            fault = bytearray(oracle)
            first = next(
                off
                for off in range(base + 2, base + text_raw_size - 3)
                if struct.unpack_from("<I", blob0, off)[0] - _IMAGE_BASE in remap
                and blob0[off - 2] == 0xFF
                and blob0[off - 1] in (0x15, 0x25)
            )
            fault[first] ^= 0xFF
            assert bytes(blob[base : base + text_raw_size]) != bytes(
                fault[base : base + text_raw_size]
            )

    def test_layout_lane_operands_and_calls_match_scalar_oracle(self) -> None:
        """The >=4096-byte lane's operands/calls maps equal the scalar scan.

        ``extract_layout``'s large-text lane (direct ``import numpy``,
        aligned-word operand scan plus ``E8``/``E9`` call scan) feeds
        ``_fix_data`` rewrites and ``map_coverage`` counts, and its output
        is exact maps, not a rounded score.  The oracle test above
        exercises the lane only through ``_fix_imports`` rewrites, which
        read import slots -- never ``meta.operands``/``meta.calls`` -- so
        a lane that drops an unaligned operand, invents one from a
        range-edge word, or shifts a call site past the short batch
        stays green there.  Compare both maps entry for entry against a
        byte-by-byte scalar scan over random text at lane-edge sizes
        (4096, odd tails, 8192) with planted operands at every alignment
        and calls at both scan edges; require non-empty maps on both
        sides so the compare cannot pass on two empty lanes.
        """
        import random

        from rebrew.buildsys.layout_meta import extract_layout

        for text_raw_size in (4096, 4097, 4103, 8192):
            for seed in (3, 17):
                rng = random.Random(seed * 1000 + text_raw_size)
                code = bytearray(rng.randrange(256) for _ in range(text_raw_size))
                ref0 = make_full_pe(code=bytes(code), text_raw_size=text_raw_size)
                meta0 = extract_layout(ref0, "ref.dll")
                secs = {s.name: s for s in meta0.sections}
                rdata_va = secs[".rdata"].va
                data_va = secs[".data"].va
                # Operands at every alignment, both ranges, mid-text.
                for align, base_va in ((0, rdata_va), (1, data_va), (2, rdata_va), (3, data_va)):
                    struct.pack_into(
                        "<I", code, 1000 + align, _IMAGE_BASE + base_va + 16
                    )
                # Calls at the first scannable offset and just inside the
                # tail edge (rel32 must fit: last site is len-6).
                code[2] = 0xE9
                code[text_raw_size - 6] = 0xE8
                ref = make_full_pe(code=bytes(code), text_raw_size=text_raw_size)
                meta = extract_layout(ref, "ref.dll")
                secs = {s.name: s for s in meta.sections}
                text_sec = secs[".text"]
                tb = ref[text_sec.raw_ptr : text_sec.raw_ptr + text_sec.raw]
                lo_r, hi_r = secs[".rdata"].va, secs[".rdata"].va + secs[".rdata"].vs
                lo_d, hi_d = secs[".data"].va, secs[".data"].va + secs[".data"].vs
                want_ops: dict[int, int] = {}
                for i in range(len(tb) - 3):
                    v = struct.unpack_from("<I", tb, i)[0]
                    rva = v - meta.image_base
                    if (lo_r <= rva < hi_r) or (lo_d <= rva < hi_d):
                        want_ops[i] = v
                want_calls: dict[int, tuple[int, int, int, int]] = {}
                for i in range(3, len(tb) - 5):
                    if tb[i - 1] in (0xE8, 0xE9):
                        want_calls[i] = (
                            struct.unpack_from("<I", tb, i)[0],
                            int.from_bytes(tb[i - 3 : i - 1], "big"),
                            int.from_bytes(tb[i + 4 : i + 6], "big"),
                            tb[i - 1],
                        )
                assert want_ops and want_calls, (text_raw_size, seed)
                assert meta.operands == want_ops, (text_raw_size, seed)
                assert meta.calls == want_calls, (text_raw_size, seed)
                # Planted fault: dropping one call must fail the compare.
                assert {k: v for k, v in meta.calls.items() if k != 3} != want_calls


class TestDataFixer:
    IMPORTS: ClassVar[list[tuple[str, list[str]]]] = []

    def test_grows_data_and_rewrites_operand(self, tmp_path: Path) -> None:
        # .text: mov eax, imm32 (B8 + 4 bytes) referencing .data
        operand = _DATA_VA + 0x10 + _IMAGE_BASE
        code = b"\xb8" + struct.pack("<I", operand) + b"\xc3"
        data = bytes(range(0x20))
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=code, data=data))

        # built: same code but the operand points at a shifted .data offset
        wrong = b"\xb8" + struct.pack("<I", _DATA_VA + 4 + _IMAGE_BASE) + b"\xc3"
        built = _write(tmp_path, "built.dll", make_full_pe(code=wrong, data=b"\x00" * 4))

        patched, reports = run_fixers(built, ref, ["data"])
        assert patched == ref.read_bytes()
        assert reports[0].stats["data_operands"] >= 1

    def test_negative_operand_offset_does_not_wrap_to_tail(self, tmp_path: Path) -> None:
        """A programmatically built meta with off_rel past the buffer start
        must skip, not patch via struct's negative-offset wraparound."""
        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data
        from rebrew.formats.binary_loader import load_binary

        ref_bytes = make_full_pe(code=b"\xc3")
        _write(tmp_path, "ref.dll", ref_bytes)
        meta = extract_layout(ref_bytes, "ref.dll")
        target = _DATA_VA + 0x10 + _IMAGE_BASE
        meta.operands = {-0x100000: target}
        built = _write(tmp_path, "built.dll", ref_bytes)

        blob = bytearray(built.read_bytes())
        before = bytes(blob)
        report = _fix_data(blob, meta, load_binary(built))
        assert report.stats.get("data_operands", 0) == 0
        assert report.stats.get("data_operands_past_image") == 1
        # Everything past the data copy is the reference itself; the operand
        # pass must not have written the tail.
        assert bytes(blob[-4:]) == before[-4:]

    def test_preserves_reference_text_padding(self, tmp_path: Path) -> None:
        """`postlink X X` must reproduce X byte-for-byte: the data fixer
        trimmed .text to the reference's VirtualSize, zeroing the reference's
        own file padding.  Regression: cpubench .text vs 0x29d11 < raw
        0x29e00 — 239 bytes of 0xCC padding were corrupted."""
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        patched, reports = run_fixers(ref, ref, ["data"])
        assert patched == ref.read_bytes()
        assert patched[0x1001:0x1008] == b"\xcc" * 7  # padding untouched

    def test_built_overshoot_past_reference_vsize_is_zeroed(self, tmp_path: Path) -> None:
        """Code emitted past the reference's .text VirtualSize must not ship.

        Regression: the tail trim starts at the reference's RAW
        size, so anything the link emitted between the reference's VirtualSize
        and its raw size survived.  guild-rebrew shipped 638 real bytes there
        -- a stub DllMain plus ~100 `ff 25` IAT thunks -- because its link
        overshoots the reference's .text by 0x282.
        Guild's `scripts/postlink_residual.py` normalized that span before
        measuring it, so the measurement missed the bytes postlink shipped.

        Without an overshoot, the same span is reference padding. See
        ``test_preserves_reference_text_padding`` for the 0xCC case.
        """
        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data
        from rebrew.formats.binary_loader import load_binary

        ref_bytes = make_full_pe(code=b"\xc3")
        _write(tmp_path, "ref.dll", ref_bytes)
        meta = extract_layout(ref_bytes, "ref.dll")

        # Built binary: same geometry, but its .text VirtualSize overshoots and
        # real bytes sit past the reference's VirtualSize.
        raw = bytearray(ref_bytes)
        sec_text = 0x178  # .text section-table entry in the fixture
        text_ptr = struct.unpack_from("<I", raw, sec_text + 20)[0]
        overshoot = b"\x6a\x01\x58\xc2\x0c\x00"  # the real stub DllMain
        raw[text_ptr + 1 : text_ptr + 1 + len(overshoot)] = overshoot
        struct.pack_into("<I", raw, sec_text + 8, 1 + len(overshoot))  # vsize
        built = _write(tmp_path, "built.dll", bytes(raw))

        blob = bytearray(built.read_bytes())
        report = _fix_data(blob, meta, load_binary(built))
        # The count is of NONZERO bytes found, so the stub's own 0x00 does not
        # contribute -- 5 of the 6 stub bytes are nonzero.
        expected = sum(1 for b in overshoot if b)
        assert report.stats.get("text_overshoot_zeroed") == expected, report.stats
        assert bytes(blob[text_ptr + 1 : text_ptr + 1 + len(overshoot)]) == b"\x00" * len(overshoot)

    def test_data_growth_into_reloc_preserves_input(self, tmp_path: Path) -> None:
        reference = bytearray(make_full_pe(data=b"\x01" * 512))
        reference[0x3200:0x3400] = b"\x55" * 512
        for field in (8, _RAW_SIZE):
            struct.pack_into("<I", reference, _section_field(".data", field), 0x400)
        original = bytearray(make_full_pe(data=b"\x01" * 512))
        original[0x3200:0x3400] = original[0x4000:0x4200]
        struct.pack_into("<I", original, _section_field(".reloc", _RAW_POINTER), 0x3200)
        built = _write(tmp_path, "built.dll", bytes(original))
        ref = _write(tmp_path, "ref.dll", bytes(reference))

        with pytest.raises(ValueError, match=r"raw sections overlap: \.data and \.reloc"):
            run_fixers(built, ref, ["data"])
        assert built.read_bytes() == original

    def test_reloc_written_at_built_offset_not_reference(self, tmp_path: Path) -> None:
        """The .reloc bytes must land at the *built* file's own .reloc raw
        pointer (from its headers), not the reference's raw_ptr: a built
        link whose .reloc sits 0x200 later must keep it there."""
        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data

        reloc = struct.pack("<II", 0x1000, 8) + struct.pack("<HH", 0x123, 0x3000)
        ref = _write(tmp_path, "ref.dll", make_full_pe(reloc_bytes=reloc))
        meta = extract_layout(ref.read_bytes(), "ref.dll")
        assert meta.reloc  # the fixture must carry real reloc content

        sec_reloc = 0x178 + 40 * 3  # .reloc section-table entry in the fixture
        new_ptr = _RELOC_VA + 0x200
        raw = bytearray(make_full_pe(reloc_bytes=reloc))
        raw[new_ptr:new_ptr] = b"\x00" * 0x200  # gap: built .reloc raw sits later
        struct.pack_into("<I", raw, sec_reloc + 20, new_ptr)
        built = _write(tmp_path, "built.dll", bytes(raw))

        from rebrew.formats.binary_loader import load_binary

        blob = bytearray(built.read_bytes())
        _fix_data(blob, meta, load_binary(built))
        assert bytes(blob[new_ptr : new_ptr + len(meta.reloc)]) == meta.reloc
        # the built header still points at the built offset (pre-fix the
        # write went to the reference's raw_ptr and the header was stamped
        # with it).
        assert struct.unpack_from("<I", blob, sec_reloc + 20)[0] == new_ptr

    def test_tail_trim_uses_built_geometry(self, tmp_path: Path) -> None:
        """The .text tail trim resolves the built trim point from the built
        file's own headers: a built .text raw 0x100 larger than the
        reference's must be trimmed back to the reference's raw extent."""
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3"))
        meta_ptr = _HEADERS + 0x1000  # reference .text raw extent
        raw = bytearray(make_full_pe(code=b"\xc3"))
        # grow the built .text raw by 0x100 (header + raw bytes)
        sec_text = 0x178  # .text section-table entry in the fixture
        old_raw = struct.unpack_from("<I", raw, sec_text + 16)[0]
        struct.pack_into("<I", raw, sec_text + 16, old_raw + 0x100)
        raw[_HEADERS + old_raw : _HEADERS + old_raw] = b"\x90" * 0x100
        built = _write(tmp_path, "built.dll", bytes(raw))

        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data
        from rebrew.formats.binary_loader import load_binary

        blob = bytearray(built.read_bytes())
        _fix_data(blob, extract_layout(ref.read_bytes(), "ref.dll"), load_binary(built))
        assert bytes(blob[meta_ptr : meta_ptr + 0x100]) == b"\x00" * 0x100
        assert struct.unpack_from("<I", blob, sec_text + 16)[0] == old_raw

    def test_tail_trim_uses_built_file_offset(self, tmp_path: Path) -> None:
        """A built link whose raw sections sit 0x200 later must not be trimmed:
        the trim point resolves from the built section's own file offset, never
        the reference's ``raw_ptr`` (which indexed the built buffer)."""
        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data
        from rebrew.formats.binary_loader import load_binary

        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        raw = bytearray(make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        # Shift every raw section 0x200 later (a gap between headers and .text):
        # file offsets move, RVAs do not.
        raw[_HEADERS:_HEADERS] = b"\x00" * 0x200
        sec_off = 0x178
        for i in range(4):
            h = sec_off + 40 * i
            ptr = struct.unpack_from("<I", raw, h + 20)[0]
            struct.pack_into("<I", raw, h + 20, ptr + 0x200)
        built = _write(tmp_path, "built.dll", bytes(raw))

        # Built .text spans [0x1200, 0x2200) and its raw size equals the
        # reference's, so nothing lies beyond the reference's raw extent.
        blob = bytearray(built.read_bytes())
        _fix_data(blob, extract_layout(ref.read_bytes(), "ref.dll"), load_binary(built))
        assert bytes(blob[0x2000:0x2200]) == b"\xcc" * 0x200
        assert struct.unpack_from("<I", blob, sec_off + 16)[0] == 0x1000


class TestCallOpcodeContext:
    @pytest.mark.parametrize("opcode", [0xE8, 0xE9])
    @pytest.mark.parametrize("displacement", [1, 2])
    def test_changed_opcode_neither_validates_nor_rewrites(
        self, tmp_path: Path, opcode: int, displacement: int
    ) -> None:
        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_data, map_coverage
        from rebrew.formats.binary_loader import load_binary

        reference = b"\x90\x90" + bytes([opcode]) + struct.pack("<I", 1) + b"\x90\x90\xc3"
        changed = (
            b"\x90\x90" + bytes([opcode ^ 1]) + struct.pack("<I", displacement) + b"\x90\x90\xc3"
        )
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=reference))
        built = _write(tmp_path, "built.dll", make_full_pe(code=changed))
        meta = extract_layout(ref.read_bytes(), "ref.dll")
        info = load_binary(built)
        assert map_coverage(built.read_bytes(), meta, info)[2:] == (0, 1)
        with pytest.raises(ValueError, match="not position-aligned"):
            run_fixers(built, ref, ["data"])
        patched = bytearray(built.read_bytes())
        report = _fix_data(patched, meta, info)
        assert patched[_HEADERS : _HEADERS + len(changed)] == changed
        assert report.stats["call_targets"] == 0
        assert report.stats["call_targets_skipped"] == 1

    @pytest.mark.parametrize("opcode", [0xE8, 0xE9])
    def test_same_opcode_survives_package_roundtrip_and_rewrites(
        self, tmp_path: Path, opcode: int
    ) -> None:
        from rebrew.buildsys.layout_meta import load_package

        code = b"\x90\x90" + bytes([opcode]) + struct.pack("<I", 1) + b"\x90\x90\xc3"
        ref = make_full_pe(code=code)
        pkg = write_pkg(tmp_path, ref)
        meta = load_package(pkg)
        assert meta.calls[3] == (1, 0x9090, 0x9090, opcode)
        rows = [
            line.split()
            for line in (pkg / "calls.txt").read_text().splitlines()
            if not line.startswith("#")
        ]
        assert len(rows) == 1 and len(rows[0]) == 5
        changed = code[:3] + struct.pack("<I", 2) + code[7:]
        built = _write(tmp_path, "built.dll", make_full_pe(code=changed))
        patched, reports = run_fixers(built, fixer_names=["data"], layout_dir=pkg)
        assert patched == ref
        assert reports[0].stats["call_targets"] == 1
        assert reports[0].stats["call_targets_skipped"] == 0

    @pytest.mark.parametrize("row", ["0x3 0x1 0x9090", "0x3 0x1 0x9090 0x9090 0x90"])
    def test_invalid_call_context_is_rejected(self, tmp_path: Path, row: str) -> None:
        from rebrew.buildsys.layout_meta import load_package

        pkg = write_pkg(tmp_path, make_full_pe())
        (pkg / "calls.txt").write_text(row + "\n")
        with pytest.raises(ValueError, match="layout call"):
            load_package(pkg)

    def test_old_package_loads_but_unknown_opcode_cannot_rewrite(self, tmp_path: Path) -> None:
        from rebrew.buildsys.layout_meta import load_package, write_package
        from rebrew.buildsys.postlink import _fix_data, map_coverage
        from rebrew.formats.binary_loader import load_binary

        code = b"\x90\x90\xe8\x01\x00\x00\x00\x90\x90\xc3"
        pkg = write_pkg(tmp_path, make_full_pe(code=code))
        (pkg / "calls.txt").write_text("0x3 0x1 0x9090 0x9090\n")
        meta = load_package(pkg)
        assert meta.calls[3] == (1, 0x9090, 0x9090, None)
        changed = code[:2] + b"\xe9\x02" + code[4:]
        built = _write(tmp_path, "built.dll", make_full_pe(code=changed))
        info = load_binary(built)
        assert map_coverage(built.read_bytes(), meta, info)[2:] == (0, 1)
        patched = bytearray(built.read_bytes())
        report = _fix_data(patched, meta, info)
        assert patched[_HEADERS : _HEADERS + len(changed)] == changed
        assert report.stats["call_targets_skipped"] == 1
        out = tmp_path / "new-package"
        with pytest.raises(ValueError, match="opcode"):
            write_package(meta, out, fmt_toml=lambda _meta: "")
        assert not out.exists()


class TestTextAlignmentGuard:
    """The layout maps are .text-relative, so they only describe a link that
    placed every function at the reference's VA.  A shifted .text must be
    refused before anything is patched, not padded to the reference's
    VirtualSize and shipped."""

    def test_metadata_only_checks_alignment_before_writing(self, tmp_path: Path) -> None:
        operand = b"\xb8" + struct.pack("<I", _IMAGE_BASE + 0x3000) + b"\xc3"
        original = make_full_pe(code=b"\x90" + operand, timestamp=1)
        built = _write(tmp_path, "built.dll", original)
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=operand))
        result = runner.invoke(app, ["--fix", "pe-metadata", str(built), str(ref)])
        assert result.exit_code == 2
        assert "position-aligned" in result.output
        assert built.read_bytes() == original

    def test_aligned_text_passes(self, tmp_path: Path) -> None:
        operand = _DATA_VA + 0x10 + _IMAGE_BASE
        code = b"\xb8" + struct.pack("<I", operand) + b"\xe8\x10\x00\x00\x00\xc3"
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=code, data=bytes(range(0x20))))
        patched, _reports = run_fixers(ref, ref, ["data"])
        assert patched == ref.read_bytes()

    def test_shifted_text_is_refused(self, tmp_path: Path) -> None:
        operand = _DATA_VA + 0x10 + _IMAGE_BASE
        code = b"\xb8" + struct.pack("<I", operand) + b"\xe8\x10\x00\x00\x00\xc3"
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=code, data=bytes(range(0x20))))
        # every function eight bytes later: the map's offsets no longer point
        # at the instructions they describe
        shifted = _write(
            tmp_path,
            "shifted.dll",
            make_full_pe(code=b"\x90" * 8 + code, data=bytes(range(0x20))),
        )

        with pytest.raises(ValueError, match="not position-aligned"):
            run_fixers(shifted, ref, ["data"])

    def test_guard_skipped_when_map_is_empty(self, tmp_path: Path) -> None:
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3"))
        patched, _reports = run_fixers(ref, ref, ["data"])
        assert patched == ref.read_bytes()


class TestPeMetadataFixer:
    def test_converges_stamped_headers(self, tmp_path: Path) -> None:
        ref = _write(tmp_path, "ref.dll", make_full_pe(timestamp=0x60000000, checksum=0x4D328))
        built = _write(tmp_path, "built.dll", make_full_pe(timestamp=0x70000001, checksum=0))
        patched, reports = run_fixers(built, ref, ["pe-metadata"])
        assert patched == ref.read_bytes()
        assert reports[0].changed

    def test_shifted_raw_offsets_are_not_overwritten(self, tmp_path: Path) -> None:
        """The full header copy must require the whole section layout to have
        converged, not just names+RVAs: ``_fix_data`` wrote ``.reloc`` at the
        built file's own raw offset, and copying the reference's raw pointers
        over it would point the header at bytes the fixer never wrote."""
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        raw = bytearray(make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        raw[_HEADERS:_HEADERS] = b"\x00" * 0x200
        sec_off = 0x178
        for i in range(4):
            h = sec_off + 40 * i
            ptr = struct.unpack_from("<I", raw, h + 20)[0]
            struct.pack_into("<I", raw, h + 20, ptr + 0x200)
        built = _write(tmp_path, "built.dll", bytes(raw))

        patched, _reports = run_fixers(built, ref, ["data", "pe-metadata"])
        # .data/.reloc raw pointers stay where the built link put them (and
        # where the data fixer wrote the bytes), not the reference's 0x3000 /
        # 0x4000.
        assert struct.unpack_from("<I", patched, sec_off + 40 * 2 + 20)[0] == 0x3000 + 0x200
        assert struct.unpack_from("<I", patched, sec_off + 40 * 3 + 20)[0] == 0x4000 + 0x200

    def test_header_pad_uses_reference_size_of_headers(self, tmp_path: Path) -> None:
        """The DOS-stub relocation pads to the reference's SizeOfHeaders,
        not a hardcoded 0x1000: with a reference claiming SizeOfHeaders
        0x800 the pad stops at 0x800 and the built bytes from there on stay
        (a hardcoded pad would zero 0x800..0x1000). A reference value past
        the built .text is refused (D-engines10-1609)."""
        import dataclasses
        import struct

        from rebrew.buildsys.layout_meta import extract_layout
        from rebrew.buildsys.postlink import _fix_pe_metadata
        from rebrew.formats.binary_loader import load_binary

        ref = _write(tmp_path, "ref.dll", make_full_pe())
        meta = extract_layout(ref.read_bytes(), "ref.dll")
        header = bytearray(meta.header)
        struct.pack_into("<I", header, 0x3C, 0x40)  # reference e_lfanew
        struct.pack_into("<I", header, 0x40 + 24 + 60, 0x800)  # SizeOfHeaders
        meta = dataclasses.replace(meta, header=bytes(header))

        image = bytearray(make_full_pe())
        image[0x800:0x1000] = b"\xab" * 0x800
        built = _write(tmp_path, "built.dll", bytes(image))
        blob = bytearray(built.read_bytes())
        _fix_pe_metadata(blob, meta, load_binary(built))
        assert bytes(blob[0x40 + 0x198 : 0x800]) == b"\x00" * (0x800 - 0x40 - 0x198)
        assert bytes(blob[0x800:]) == built.read_bytes()[0x800:]

    def test_fixers_see_fresh_geometry(self, tmp_path: Path) -> None:
        """Fixers after the first must see the headers earlier fixers wrote,
        not the geometry parsed before the chain ran: the ``data`` fixer
        grows the built ``.reloc`` raw-size header field, and
        ``pe-metadata`` must observe the grown value."""
        import rebrew.buildsys.postlink as postlink

        reloc = struct.pack("<II", 0x1000, 8)
        ref = _write(
            tmp_path,
            "ref.dll",
            make_full_pe(reloc_bytes=reloc, timestamp=0x60000000, checksum=0x4D328),
        )
        raw = bytearray(make_full_pe(reloc_bytes=reloc, timestamp=0x70000001, checksum=0))
        sec_reloc = 0x178 + 40 * 3  # .reloc section-table entry in the fixture
        struct.pack_into("<I", raw, sec_reloc + 16, 0x100)  # built header understates it
        built = _write(tmp_path, "built.dll", bytes(raw))

        captured: dict[str, int] = {}
        real = postlink._fix_pe_metadata

        def spy(
            built_buf: bytearray, meta: LayoutMetadata, info: BinaryInfo
        ) -> postlink.FixerReport:
            captured["reloc_raw"] = info.sections[".reloc"].raw_size
            return real(built_buf, meta, info)

        postlink.FIXERS["pe-metadata"] = spy
        try:
            patched, _reports = run_fixers(built, ref, ["data", "pe-metadata"])
        finally:
            postlink.FIXERS["pe-metadata"] = real
        assert captured["reloc_raw"] == 0x200  # the data fixer's rewrite, not 0x100
        assert patched == ref.read_bytes()


class TestCli:
    def test_json_report(self, tmp_path: Path) -> None:
        imports = [("KERNEL32.dll", ["GetLocalTime"])]
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=imports))
        built = _write(
            tmp_path,
            "built.dll",
            make_full_pe(imports=imports, record_order=["GetLocalTime"]),
        )
        out = tmp_path / "out.dll"
        result = runner.invoke(
            app,
            ["--json", "--output", str(out), str(built), str(ref)],
            env={"COLUMNS": "200"},
        )
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["reports"]
        assert out.exists()
        assert out.read_bytes() == ref.read_bytes()

    @pytest.mark.parametrize("fixers", ["nope", "all,nope"])
    @pytest.mark.parametrize("dry_run", [False, True])
    def test_unknown_fixer(self, tmp_path: Path, fixers: str, dry_run: bool) -> None:
        original = make_full_pe(timestamp=1)
        ref = _write(tmp_path, "ref.dll", make_full_pe())
        built = _write(tmp_path, "built.dll", original)
        options = ["--dry-run"] if dry_run else []
        command = [*options, "--fix", fixers, str(built), str(ref)]
        result = runner.invoke(app, command, env={"COLUMNS": "200"})
        assert result.exit_code == 2
        assert "unknown fixer" in result.output
        assert built.read_bytes() == original

    def test_empty_fixer_selection_is_rejected(self, tmp_path: Path) -> None:
        """``--fix ""`` selects nothing; it must not silently run every fixer."""
        ref = _write(tmp_path, "ref.dll", make_full_pe(code=b"\xc3", text_pad_byte=0xCC))
        built_bytes = make_full_pe()
        built = _write(tmp_path, "built.dll", built_bytes)
        result = runner.invoke(app, ["--fix", "", str(built), str(ref)], env={"COLUMNS": "200"})
        assert result.exit_code == 2
        assert "no fixer selected" in result.output
        assert built.read_bytes() == built_bytes


def test_run_fixers_accepts_a_single_pass_selection(tmp_path: Path) -> None:
    original = make_full_pe()
    built = _write(tmp_path, "built.dll", original)
    ref = _write(tmp_path, "ref.dll", original)
    patched, reports = run_fixers(built, ref, (name for name in FIXER_ORDER))
    assert [report.name for report in reports] == list(FIXER_ORDER)
    assert patched == original


def write_pkg(tmp_path: Path, ref: bytes, name: str = "pkg") -> Path:
    """Write a text-only layout package for *ref* (the rebrew build layout emission path)."""
    import tomlkit

    from rebrew.buildsys.layout_meta import extract_layout, write_package

    meta = extract_layout(ref, "ref.dll")

    def fmt(m: LayoutMetadata) -> str:
        doc = tomlkit.document()
        doc["layout"] = tomlkit.inline_table()
        for k, v in m.as_dict().items():
            doc["layout"][k] = v
        return tomlkit.dumps(doc)

    pkg = tmp_path / name
    write_package(meta, pkg, fmt_toml=fmt)
    return pkg


class TestLayoutPackage:
    """The text-only layout package: write/load roundtrip + fixer consumption."""

    def test_package_roundtrip_preserves_all_reference_bytes(self, tmp_path: Path) -> None:
        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=imports, data=b"\x07" * 0x20))
        pkg = write_pkg(tmp_path, ref.read_bytes())

        from rebrew.buildsys.layout_meta import load_package

        meta = load_package(pkg)
        assert meta.header == ref.read_bytes()[: len(meta.header)]
        assert meta.iat and meta.bookkeeping
        assert len(meta.data) == 0x200 and meta.data[:0x20] == b"\x07" * 0x20
        assert meta.image_base == _IMAGE_BASE
        assert [(i.dll, i.name) for i in meta.imports] == [
            ("KERNEL32.dll", "GetLocalTime"),
            ("KERNEL32.dll", "WriteFile"),
        ]
        # every committed file is plain text (no binary blobs at rest)
        for f in pkg.iterdir():
            if f.name != "rebrew-layout.toml":
                assert f.read_bytes().decode("ascii"), f"not text: {f.name}"

    def test_fixers_run_from_package(self, tmp_path: Path) -> None:
        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        ref = _write(tmp_path, "ref.dll", make_full_pe(imports=imports))
        pkg = write_pkg(tmp_path, ref.read_bytes())
        built = _write(
            tmp_path,
            "built.dll",
            make_full_pe(imports=imports, record_order=["WriteFile", "GetLocalTime"]),
        )
        patched, reports = run_fixers(built, None, ["imports"], layout_dir=pkg)
        assert patched == ref.read_bytes()
        assert reports[0].changed

    def test_package_missing_file_is_rejected(self, tmp_path: Path) -> None:
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        import pytest

        from rebrew.buildsys.layout_meta import load_package

        with pytest.raises(ValueError, match="missing rebrew-layout.toml"):
            load_package(pkg)

    def test_full_fixer_chain_from_package(self, tmp_path: Path) -> None:
        # the exact scenario the CMake POST_BUILD performs: raw link → package
        imports = [("KERNEL32.dll", ["GetLocalTime", "WriteFile"])]
        operand = _DATA_VA + 0x10 + _IMAGE_BASE
        ref = _write(
            tmp_path,
            "ref.dll",
            make_full_pe(
                imports=imports,
                code=b"\xb8" + struct.pack("<I", operand) + b"\xc3",
                data=bytes(range(0x20)),
                timestamp=0x60000000,
                checksum=0x4D328,
            ),
        )
        pkg = write_pkg(tmp_path, ref.read_bytes())
        built = _write(
            tmp_path,
            "built.dll",
            make_full_pe(
                imports=imports,
                record_order=["WriteFile", "GetLocalTime"],
                code=b"\xb8" + struct.pack("<I", _DATA_VA + 4 + _IMAGE_BASE) + b"\xc3",
                data=b"\x00" * 4,
                timestamp=0x70000001,
                checksum=0,
            ),
        )
        patched, reports = run_fixers(built, None, None, layout_dir=pkg)
        assert patched == ref.read_bytes()
        assert len(reports) == len(FIXER_ORDER)


# ---------------------------------------------------------------------------
# Forged header sizes
# ---------------------------------------------------------------------------

#: A size or offset field forged to just under 4 GiB.
FORGED_FIELD = 0xFFFFF000

# make_full_pe geometry: the section table follows the 0xE0-byte optional
# header at e_lfanew 0x80, entries in .text/.rdata/.data/.reloc order.
_SECTION_TABLE = 0x80 + 0x18 + 0xE0
_SECTION_INDEX = {".text": 0, ".rdata": 1, ".data": 2, ".reloc": 3}
_VIRTUAL_SIZE = 8
_RAW_SIZE = 16
_RAW_POINTER = 20
_SIZE_OF_HEADERS = 0x80 + 0x18 + 60
#: A DOS-stub dword: any difference there makes pe-metadata relocate the header.
_DOS_STUB = 0x40


def _section_field(section: str, field: int) -> int:
    return _SECTION_TABLE + 40 * _SECTION_INDEX[section] + field


def forge_pe(pe: bytes, fields: list[tuple[int, int]]) -> bytes:
    """*pe* with each ``(offset, u32 value)`` of *fields* written over it."""
    out = bytearray(pe)
    for offset, value in fields:
        struct.pack_into("<I", out, offset, value)
    return bytes(out)


#: ``(id, built fields, reference fields, error the CLI reports)``.  Each
#: forged field used to size a zero fill or an image extension in the fixer
#: chain (gigabytes), or, for the virtual-size case, index past the image.
FORGED_HEADER_CASES: list[tuple[str, list[tuple[int, int]], list[tuple[int, int]], str]] = [
    (
        "built-text-raw-size",
        [(_section_field(".text", _RAW_SIZE), FORGED_FIELD)],
        [],
        "built .text raw data ends at",
    ),
    (
        "built-data-raw-pointer",
        [(_section_field(".data", _RAW_POINTER), FORGED_FIELD)],
        [],
        "built .data raw data ends at",
    ),
    (
        "built-reloc-raw-pointer",
        [(_section_field(".reloc", _RAW_POINTER), FORGED_FIELD)],
        [],
        "built .reloc raw data ends at",
    ),
    (
        "reference-reloc-raw-size",
        [],
        [(_section_field(".reloc", _RAW_SIZE), FORGED_FIELD)],
        ".reloc raw data ends at",
    ),
    (
        "reference-size-of-headers",
        [(_DOS_STUB, 0x11111111)],
        [(_SIZE_OF_HEADERS, FORGED_FIELD)],
        "reference SizeOfHeaders",
    ),
    (
        # A smaller built FileAlignment: the header zero fill would overwrite the
        # start of .text (D-engines10-1609).
        "reference-size-of-headers-past-built-section",
        [(_DOS_STUB, 0x11111111)],
        [(_SIZE_OF_HEADERS, _HEADERS + 0x200)],
        "built .text starts at file offset 0x1000, below the reference SizeOfHeaders 0x1200",
    ),
    (
        "built-text-virtual-size",
        [
            (_section_field(".text", _VIRTUAL_SIZE), FORGED_FIELD),
            (_section_field(".text", _RAW_SIZE), FORGED_FIELD),
        ],
        [(_section_field(".text", _RAW_SIZE), FORGED_FIELD)],
        "built .text raw data ends at",
    ),
]


@cache
def _forge_seed() -> bytes:
    """Built once per process; parametrize cases re-forge from the same bytes."""
    return make_full_pe(
        imports=[("KERNEL32.dll", ["GetLocalTime", "WriteFile"]), ("USER32.dll", ["MessageBoxA"])],
        timestamp=0x60000000,
        checksum=0x4D328,
    )


class TestForgedHeaderSizes:
    """A forged size or offset is refused before anything is sized from it.

    Both inputs to ``rebrew build postlink`` are user-supplied files.  Each
    case forges header fields to just under 4 GiB; the CLI must report its
    error envelope and leave the built file alone.  The run is capped, so a
    regression fails here as ``MemoryError`` instead of exhausting the host.
    """

    @pytest.mark.parametrize(
        ("built_fields", "ref_fields", "message"),
        [pytest.param(b, r, m, id=case) for case, b, r, m in FORGED_HEADER_CASES],
    )
    def test_cli_refuses_forged_field(
        self,
        tmp_path: Path,
        built_fields: list[tuple[int, int]],
        ref_fields: list[tuple[int, int]],
        message: str,
    ) -> None:
        built_bytes = forge_pe(_forge_seed(), built_fields)
        built = _write(tmp_path, "built.dll", built_bytes)
        ref = _write(tmp_path, "ref.dll", forge_pe(_forge_seed(), ref_fields))
        with address_space_cap():
            result = runner.invoke(app, ["--json", str(built), str(ref)], env={"COLUMNS": "200"})
        assert result.exit_code == EXIT_ERROR, result.exception
        assert message in cli_payload(result)["error"]
        assert built.read_bytes() == built_bytes

    def test_package_reloc_raw_size_is_capped(self, tmp_path: Path) -> None:
        """A layout package has no reference file to bound the ``.reloc`` zero
        fill, so the binary size limit does."""
        import tomlkit

        pkg = write_pkg(tmp_path, _forge_seed())
        toml_path = pkg / "rebrew-layout.toml"
        doc = tomlkit.parse(toml_path.read_text(encoding="utf-8"))
        reloc = next(s for s in doc["layout"]["sections"] if s["name"] == ".reloc")
        reloc["raw"] = FORGED_FIELD
        toml_path.write_text(tomlkit.dumps(doc), encoding="utf-8")
        built = _write(tmp_path, "built.dll", _forge_seed())
        with address_space_cap():
            result = runner.invoke(
                app, ["--json", "--layout", str(pkg), str(built)], env={"COLUMNS": "200"}
            )
        assert result.exit_code == EXIT_ERROR, result.exception
        assert "binary size limit" in cli_payload(result)["error"]
        assert built.read_bytes() == _forge_seed()


# ---------------------------------------------------------------------------
# Forged layout packages
# ---------------------------------------------------------------------------

#: RVA of the first IAT slot ``make_full_pe`` lays out for one DLL with two
#: imports: the import directory at .rdata+0xc0, two descriptors, then the
#: three-entry lookup table the IAT follows.
_FIRST_IAT_SLOT_RVA = _RDATA_VA + 0xC0 + 20 * 2 + 4 * 3

#: Twelve ``mov eax, [.data+0x10]`` operands, one ``call`` and one
#: ``call [__imp_GetLocalTime]``: enough map entries that a single forged row
#: keeps the alignment gate above its floor and reaches the fixers.
_OPERAND_CODE = (
    (b"\xb8" + struct.pack("<I", _IMAGE_BASE + _DATA_VA + 0x10)) * 12
    + b"\xe8"
    + struct.pack("<I", 0)
    + b"\xff\x15"
    + struct.pack("<I", _IMAGE_BASE + _FIRST_IAT_SLOT_RVA)
    + b"\xc3"
)
#: .text-relative offset of the rel32 after that ``call``'s E8.
_CALL_OFFSET = 12 * 5 + 1

#: One edit to a layout package: ``("layout", key path, value)`` sets a
#: ``rebrew-layout.toml`` field (``None`` deletes it), ``("append", file, row)``
#: adds a sparse-map row, ``("truncate", file, size)`` cuts a hex blob.
PackageEdit = tuple[str, Any, Any]


@cache
def operand_seed() -> bytes:
    """A reference whose layout package carries operand and call map rows.

    Built once per process; the package tests re-read the same bytes.
    """
    return make_full_pe(
        imports=[("KERNEL32.dll", ["GetLocalTime", "WriteFile"])], code=_OPERAND_CODE
    )


def apply_package_edit(pkg: Path, edit: PackageEdit) -> None:
    """Apply one :data:`PackageEdit` to the package in *pkg*."""
    import tomlkit

    kind, target, value = edit
    if kind == "layout":
        toml_path = pkg / "rebrew-layout.toml"
        doc = tomlkit.parse(toml_path.read_text(encoding="utf-8"))
        node: Any = doc
        for key in target[:-1]:
            node = node[key]
        if value is None and isinstance(node, list):
            del node[target[-1]]
        elif value is None:
            node.pop(target[-1], None)  # deleting an absent key leaves the package as it is
        else:
            node[target[-1]] = value
        toml_path.write_text(tomlkit.dumps(doc), encoding="utf-8")
    elif kind == "append":
        with (pkg / target).open("a", encoding="utf-8") as fh:
            fh.write(value + "\n")
    elif kind == "truncate":
        text = (pkg / target).read_text(encoding="utf-8")
        blob = bytes.fromhex("".join(line for line in text.splitlines() if line[:1] != "#"))
        (pkg / target).write_text(blob[:value].hex() + "\n", encoding="utf-8")
    else:
        raise AssertionError(f"unknown package edit {kind!r}")


#: ``(id, edits, error the CLI reports)``: packages ``load_package`` refuses.
#: Unrefused, most reach the fixer chain and escape it as ``struct.error``,
#: ``IndexError``, ``TypeError`` or ``OverflowError``, a traceback.
FORGED_PACKAGE_CASES: list[tuple[str, list[PackageEdit], str]] = [
    (
        "operand-value-wider-than-a-dword",
        [("append", "operands.txt", "0x1 0x100403010")],
        "operand value must be an integer in [0, 0xffffffff]",
    ),
    (
        "operand-row-without-a-value",
        [("append", "operands.txt", "0x10")],
        "operand row must have offset and value",
    ),
    (
        "negative-operand-offset",
        [("append", "operands.txt", "-0x10 0x403010")],
        "operand offset must be an integer in [0, 0xffffffff]",
    ),
    (
        "call-prefix-wider-than-a-word",
        [("append", "calls.txt", f"{_CALL_OFFSET:#x} 0x0 0x10000 0x0 0xe8")],
        "call prefix must be an integer in [0, 0xffff]",
    ),
    (
        "section-va-is-a-string",
        [("layout", ("layout", "sections", 2, "va"), "0x3000")],
        "layout.sections[2].va must be an integer",
    ),
    (
        "section-row-is-not-a-table",
        [("layout", ("layout", "sections", 0), 7)],
        "layout.sections[0] must be a table",
    ),
    (
        "export-stamp-holds-one-value",
        [("layout", ("layout", "export_stamp"), [1])],
        "layout.export_stamp must hold two integers",
    ),
    (
        "export-stamp-wider-than-a-dword",
        [("layout", ("layout", "export_stamp"), [1 << 33, 0])],
        "layout.export_stamp[0] must be an integer",
    ),
    (
        "export-rva-is-an-array",
        [("layout", ("layout", "exp_rva"), [1])],
        "layout.exp_rva must be an integer",
    ),
    (
        # In range for the field, but the slot VA the imports fixer writes
        # into the ``call [__imp_...]`` operand is not a dword.
        "import-slot-va-past-a-dword",
        [("layout", ("layout", "imports", 0, "iat"), 0xFFFFFFF0)],
        "reference IAT slot RVA plus image base 0x400000 does not fit a 32-bit operand",
    ),
    (
        "import-name-is-an-integer",
        [("layout", ("layout", "imports", 0, "name"), 5)],
        "layout.imports[0].name must be a string",
    ),
    (
        "layout-is-not-a-table",
        [("layout", ("layout",), 5)],
        "layout package layout must be a table",
    ),
    (
        "header-block-truncated",
        [("truncate", "header.hex", 0x40)],
        "header.hex is not a PE32 header block",
    ),
    (
        "section-list-shorter-than-the-header",
        [("layout", ("layout", "sections", 3), None)],
        "header.hex declares 4 sections but rebrew-layout.toml lists 3",
    ),
]


class TestForgedLayoutPackage:
    """A hand-edited layout package is untrusted input, like the binaries.

    ``rebrew build postlink --layout`` must report a malformed package through
    its error envelope and leave the built file alone, and a well-formed but
    hostile one must never make a fixer write outside the built image.
    """

    @pytest.mark.parametrize(
        ("edits", "message"),
        [pytest.param(e, m, id=case) for case, e, m in FORGED_PACKAGE_CASES],
    )
    def test_cli_refuses_forged_package(
        self, tmp_path: Path, edits: list[PackageEdit], message: str
    ) -> None:
        pkg = write_pkg(tmp_path, operand_seed())
        for edit in edits:
            apply_package_edit(pkg, edit)
        built = _write(tmp_path, "built.dll", operand_seed())
        with address_space_cap():
            result = runner.invoke(
                app, ["--json", "--layout", str(pkg), str(built)], env={"COLUMNS": "200"}
            )
        assert result.exit_code == EXIT_ERROR, result.exception
        assert message in cli_payload(result)["error"]
        assert built.read_bytes() == operand_seed()

    def test_operand_past_the_built_image_is_skipped(self, tmp_path: Path) -> None:
        """An operand row past the end of the built image is counted and
        skipped, as ``map_coverage`` skips it, instead of reading past it."""
        pkg = write_pkg(tmp_path, operand_seed())
        apply_package_edit(pkg, ("append", "operands.txt", "0x7ffffff0 0x403010"))
        built = _write(tmp_path, "built.dll", operand_seed())
        with address_space_cap():
            result = runner.invoke(
                app,
                ["--json", "--dry-run", "--fix", "data", "--layout", str(pkg), str(built)],
                env={"COLUMNS": "200"},
            )
        assert result.exit_code == 0, result.exception
        (report,) = cli_payload(result)["reports"]
        assert report["stats"]["data_operands_past_image"] == 1
        assert report["stats"]["data_operands"] == 0

    @pytest.mark.parametrize(
        ("built_fields", "exp_rva"),
        [
            # The last dword of .reloc: the 8-byte stamp crosses the end of the file.
            pytest.param([], _RELOC_VA + 0x200 - 4, id="stamp-crosses-eof"),
            # A .reloc VirtualSize past its raw data maps the RVA beyond the file.
            pytest.param(
                [(_section_field(".reloc", _VIRTUAL_SIZE), 0x1000)],
                _RELOC_VA + 0x800,
                id="stamp-past-eof",
            ),
        ],
    )
    def test_export_stamp_never_grows_the_image(
        self, tmp_path: Path, built_fields: list[tuple[int, int]], exp_rva: int
    ) -> None:
        pkg = write_pkg(tmp_path, _forge_seed())
        apply_package_edit(pkg, ("layout", ("layout", "exp_rva"), exp_rva))
        built_bytes = forge_pe(_forge_seed(), built_fields)
        built = _write(tmp_path, "built.dll", built_bytes)
        out = tmp_path / "out.dll"
        result = runner.invoke(
            app,
            ["--json", "--fix", "pe-metadata", "--layout", str(pkg), "-o", str(out), str(built)],
            env={"COLUMNS": "200"},
        )
        assert result.exit_code == 0, result.exception
        assert len(out.read_bytes()) == len(built_bytes)
        (report,) = cli_payload(result)["reports"]
        assert any("stamp not copied" in m for m in report["messages"])


class TestRawLinkProtection:
    def test_protects_explicit_output_even_when_input_needs_no_fixes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target="main"\n[targets.main]\nbinary="ref.dll"\n'
            '[targets.other]\nraw_link="other.dll"\n'
        )
        ref = _write(tmp_path, "ref.dll", make_full_pe())
        raw = tmp_path / "other.dll"
        alias = tmp_path / "alias.dll"
        alias.symlink_to(raw)
        args = ["--json", "--fix", "pe-metadata", "-o", str(alias), str(ref), str(ref)]
        result = runner.invoke(app, args)
        assert result.exit_code == EXIT_ERROR
        assert "raw_link" in cli_payload(result)["error"]
        assert not raw.exists()

        original = make_full_pe(timestamp=42)
        raw.write_bytes(original)
        assert runner.invoke(app, ["--dry-run", *args]).exit_code == 0
        assert runner.invoke(app, args).exit_code == EXIT_ERROR
        assert raw.read_bytes() == original
        raw.write_bytes(ref.read_bytes())
        before = raw.stat()
        assert runner.invoke(app, args).exit_code == 0
        assert alias.is_symlink()
        assert raw.stat().st_mtime_ns == before.st_mtime_ns
