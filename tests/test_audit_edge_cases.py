"""Edge cases for relocation matching, IAT construction, binding exports,
and catalog scan failures.
"""

lazy from pathlib import Path

import pytest

from rebrew.compare.coff_reloc import smart_reloc_compare
from rebrew.metadata.bindings import __all__ as annotation_all

# ---------------------------------------------------------------------------
# smart_reloc_compare edge cases
# ---------------------------------------------------------------------------


class TestSmartRelocCompareEdgeCases:
    def test_both_empty(self) -> None:
        """Empty inputs are a vacuous match — zero length, zero mismatches."""
        matched, count, total, valid, invalid = smart_reloc_compare(b"", b"")
        assert matched is True
        assert count == 0
        assert total == 0
        assert valid == []
        assert invalid == []

    def test_single_byte_match(self) -> None:
        matched, count, total, valid, invalid = smart_reloc_compare(b"\x90", b"\x90")
        assert matched is True
        assert count == 1
        assert valid == []
        assert invalid == []

    def test_single_byte_mismatch(self) -> None:
        matched, count, total, valid, invalid = smart_reloc_compare(b"\x90", b"\x91")
        assert matched is False
        assert count == 0
        assert valid == []
        assert invalid == []

    def test_length_mismatch_shorter_obj(self) -> None:
        """When obj is shorter than target, non-matching bytes remain."""
        matched, count, total, valid, invalid = smart_reloc_compare(b"\x90", b"\x90\x91")
        assert matched is False  # length mismatch
        assert count == 1  # shared prefix byte
        assert total == 2
        assert valid == []
        assert invalid == []

    def test_length_mismatch_longer_obj(self) -> None:
        """When obj is longer than target, non-matching bytes remain."""
        matched, count, total, valid, invalid = smart_reloc_compare(b"\x90\x91", b"\x90")
        assert matched is False
        assert count == 1  # shared prefix byte
        assert total == 2
        assert valid == []
        assert invalid == []

    def test_reloc_masking_with_dict(self) -> None:
        """COFF relocation dict format: {offset: symbol_name}.

        Fail closed: with no VA map the symbol is unresolvable, so the slot
        is invalid (mismatch), never silently masked."""
        obj = b"\x90\x00\x00\x00\x00\x91"
        tgt = b"\x90\x01\x02\x03\x04\x91"
        matched, count, total, valid, invalid = smart_reloc_compare(
            obj, tgt, coff_relocs={1: "_some_func"}
        )
        assert matched is False
        assert valid == []
        assert invalid == [1]

    def test_reloc_masking_with_dict_validated(self) -> None:
        """The same dict entry masks once the symbol resolves in the VA map."""
        import struct

        obj = b"\x90\x00\x00\x00\x00\x91"
        tgt = b"\x90\x01\x02\x03\x04\x91"
        va = struct.unpack("<I", tgt[1:5])[0]
        matched, count, total, valid, invalid = smart_reloc_compare(
            obj, tgt, coff_relocs={1: "_some_func"}, name_to_va={"_some_func": va}
        )
        assert matched is True
        assert len(valid) == 1
        assert valid[0] == 1

    def test_reloc_masking_with_list(self) -> None:
        """COFF relocation list format: [offset, ...]."""
        obj = b"\x90\x00\x00\x00\x00\x91"
        tgt = b"\x90\x01\x02\x03\x04\x91"
        matched, count, total, valid, invalid = smart_reloc_compare(obj, tgt, coff_relocs=[1])
        assert matched is True
        assert len(valid) == 1

    @pytest.mark.parametrize(
        ("relocs", "expected_valid", "expected_count"),
        [
            ([0], [0], 4),
            ([4], [4], 4),
            ([5], [], 0),
            ([6], [], 0),
            ([7], [], 0),
            ([8], [], 0),
            ([-1], [], 0),
            ([100], [], 0),
        ],
    )
    def test_plain_offset_tail_matches_scalar_mask(
        self, relocs: list[int], expected_valid: list[int], expected_count: int
    ) -> None:
        """Only a whole 4-byte slot inside the prefix masks; tail/negative mask nothing."""
        matched, count, total, valid, invalid = smart_reloc_compare(
            b"\x01" * 8, b"\x02" * 8, relocs
        )
        assert (matched, count, total, valid, invalid) == (
            False,
            expected_count,
            8,
            expected_valid,
            [],
        )

    def test_zero_span_fallback(self) -> None:
        """Without COFF relocs, zero-span detection kicks in (aligned slot)."""
        obj = b"\x90\x90\x90\x90\x00\x00\x00\x00\x91\x91\x91\x91"
        tgt = b"\x90\x90\x90\x90\x01\x02\x03\x04\x91\x91\x91\x91"
        matched, count, total, valid, invalid = smart_reloc_compare(obj, tgt)
        assert matched is True
        assert valid == [4]

    def test_zero_span_unaligned_not_masked(self) -> None:
        """An unaligned zero dword is coincidental data, not a reloc slot —
        the aligned-only rule must mismatch instead of masking."""
        obj = b"\x90\x00\x00\x00\x00\x91"
        tgt = b"\x90\x01\x02\x03\x04\x91"
        matched, count, total, valid, invalid = smart_reloc_compare(obj, tgt)
        assert matched is False
        assert valid == []

    def test_zero_span_numpy_lanes_match_scalar(self) -> None:
        """The ``<u4`` zero-dword scan equals a scalar aligned walk, byte for byte.

        ``smart_reloc_compare`` with no relocs nominates aligned zero
        dwords in *obj* whose target dword is nonzero, then masks those
        4-byte windows. The existing zero-span tests cover one hit and
        one unaligned miss in 12/6-byte buffers; a lane drift in the
        ``flatnonzero(...) * 4`` offsets (stale length, overlapping
        windows, tail past ``min_len // 4``) would mask wrong bytes on
        real functions only. Scalar oracle: walk offsets
        ``range(0, min_len - 3, 4)``, take ``obj == 0`` and
        ``tgt != 0`` slots, mask them, count marks as matches.
        """
        import random
        import struct

        def _scalar(obj: bytes, tgt: bytes) -> tuple[bool, int, int, list[int], list[int]]:
            min_len = min(len(obj), len(tgt))
            max_len = max(len(obj), len(tgt))
            valid: list[int] = []
            if min_len >= 4 and b"\x00" * 4 in obj[:min_len]:
                for i in range(0, min_len - 4 + 1, 4):
                    if obj[i : i + 4] == b"\x00" * 4 and tgt[i : i + 4] != b"\x00" * 4:
                        valid.append(i)
            mask = [False] * min_len
            for r in valid:
                for k in range(r, min(r + 4, min_len)):
                    mask[k] = True
            count = sum(1 for i in range(min_len) if mask[i] or obj[i] == tgt[i])
            matched = count == min_len and len(obj) == len(tgt)
            return matched, count, max_len, valid, []

        rng = random.Random(31)
        cases: list[tuple[bytes, bytes]] = []
        # Planted aligned hits at first/middle/last aligned offsets,
        # a zero dword whose target is also zero (not a reloc), a
        # target-zero dword at an aligned obj-nonzero slot, and an
        # unaligned zero run that must not be nominated.
        for n in (4, 5, 8, 12, 33, 64, 65):
            obj = bytearray(rng.randrange(256) for _ in range(n))
            tgt = bytearray(obj)
            for off in (0, 4, n - n % 4 - 4 if n >= 8 else 0):
                if 0 <= off + 4 <= n:
                    obj[off : off + 4] = b"\x00" * 4
                    tgt[off : off + 4] = struct.pack(
                        "<I", (0x11111111 * (off // 4 + 1)) & 0xFFFFFFFF
                    )
            if n >= 12:
                obj[4:8] = b"\x00" * 4
                tgt[4:8] = b"\x00" * 4  # both zero: no mask
                tgt[8:12] = b"\x00" * 4  # obj nonzero here: no mask
            if n >= 6:
                obj[1:5] = b"\x00" * 4
                tgt[1:5] = b"\x01\x02\x03\x04"  # unaligned: no mask
            cases.append((bytes(obj), bytes(tgt)))
        # Unequal lengths: mask/count clamp to the shorter prefix.
        cases.append((b"\x00" * 8 + b"\x99", b"\x01\x02\x03\x04" * 2))
        cases.append((b"\x01\x02\x03\x04" * 2, b"\x00" * 8 + b"\x99"))
        # Random buffers with planted aligned zero dwords.
        for _ in range(40):
            n = rng.choice([4, 8, 16, 20, 40, 63])
            obj = bytearray(rng.randrange(256) for _ in range(n))
            tgt = bytearray(rng.randrange(256) for _ in range(n))
            for _slot in range(rng.randrange(4)):
                if n >= 4:
                    off = 4 * rng.randrange(n // 4)
                    obj[off : off + 4] = b"\x00" * 4
            cases.append((bytes(obj), bytes(tgt)))
        for obj, tgt in cases:
            got = smart_reloc_compare(obj, tgt)
            want = _scalar(obj, tgt)
            assert got == want, (obj.hex(), tgt.hex())

    def test_dir32_addend_matches_symbol_plus_offset(self) -> None:
        """DIR32 with non-zero addend: actual must equal symbol_va + addend."""
        import struct

        g_var = 0x10020000
        addend = 4
        obj = b"\xa1" + struct.pack("<I", addend) + b"\xc3"
        tgt = b"\xa1" + struct.pack("<I", (g_var + addend) & 0xFFFFFFFF) + b"\xc3"
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj, tgt, coff_relocs={1: "_g_var"}, name_to_va={"g_var": g_var}
        )
        assert matched is True
        assert valid == [1]
        assert invalid == []

    def test_dir32_wrong_symbol_is_invalid(self) -> None:
        """DIR32 pointing at a different catalog VA is rejected."""
        import struct

        g_a, g_b = 0x10020000, 0x10020010
        obj = b"\xa1" + struct.pack("<I", 0) + b"\xc3"
        # PE has g_b's absolute address; obj reloc claims g_a.
        tgt = b"\xa1" + struct.pack("<I", g_b) + b"\xc3"
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs={1: "_g_a"},
            name_to_va={"g_a": g_a, "g_b": g_b},
        )
        assert matched is False
        assert invalid == [1]
        assert valid == []

    def test_dir32_iat_slot_masked_despite_wrong_catalog(self) -> None:
        """DIR32 whose target value lands in the IAT region is masked even
        when the catalog maps the symbol to a different VA (swapped ordinal
        import names — the guild-rebrew WS2_32 regression)."""
        import struct

        iat_slot = 0x10024178
        wrong_va = 0x1002417C  # catalog thinks the symbol lives here
        obj = b"\xff\x15" + struct.pack("<I", 0) + b"\xc3"  # call [0]
        tgt = b"\xff\x15" + struct.pack("<I", iat_slot) + b"\xc3"  # call [iat]
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs={2: "__imp__WSAStartup@8"},
            name_to_va={"__imp__WSAStartup@8": wrong_va},
            iat_region={iat_slot},
        )
        assert matched is True
        assert valid == [2]
        assert invalid == []

    def test_dir32_iat_slot_still_rejected_outside_region(self) -> None:
        """The IAT masking must not leak: the same value without the region
        (or a different region) is still validated as a wrong symbol."""
        import struct

        g_a, g_b = 0x10020000, 0x10020010
        obj = b"\xa1" + struct.pack("<I", 0) + b"\xc3"
        tgt = b"\xa1" + struct.pack("<I", g_b) + b"\xc3"
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs={1: "_g_a"},
            name_to_va={"g_a": g_a, "g_b": g_b},
            iat_region={0x99999999},  # g_b not in the IAT region
        )
        assert matched is False
        assert invalid == [1]

    def test_rel32_not_rejected_as_wrong_absolute(self) -> None:
        """REL32 displacements must not be compared as absolute VAs."""
        import struct

        callee = 0x10001000
        # Typical near-call displacement (small signed value as uint32).
        disp = 0xFFFFFFFC
        obj = b"\xe8" + struct.pack("<I", 0) + b"\xc3"
        tgt = b"\xe8" + struct.pack("<I", disp) + b"\xc3"
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj, tgt, coff_relocs={1: "_callee"}, name_to_va={"callee": callee}
        )
        assert matched is True
        assert valid == [1]
        assert invalid == []

    def test_typed_dir32_record(self) -> None:
        """CoffRelocRecord DIR32 validates symbol_va + addend."""
        import struct

        from rebrew.matcher.parsers import CoffRelocRecord

        g_var = 0x10020000
        addend = 4
        obj = b"\xa1" + struct.pack("<I", addend) + b"\xc3"
        tgt = b"\xa1" + struct.pack("<I", (g_var + addend) & 0xFFFFFFFF) + b"\xc3"
        rec = CoffRelocRecord(offset=1, type=0x0006, symbol="_g_var")
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj, tgt, coff_relocs=[rec], name_to_va={"g_var": g_var}
        )
        assert matched is True
        assert valid == [1]
        assert invalid == []

    def test_typed_dir32_record_iat_slot_masked(self) -> None:
        """The typed CoffRelocRecord branch (the preferred path) must also
        mask DIR32 values landing in the IAT region — same as the dict path."""
        import struct

        from rebrew.matcher.parsers import CoffRelocRecord

        iat_slot = 0x10024178
        obj = b"\xff\x15" + struct.pack("<I", 0) + b"\xc3"
        tgt = b"\xff\x15" + struct.pack("<I", iat_slot) + b"\xc3"
        rec = CoffRelocRecord(offset=2, type=0x0006, symbol="__imp__WSACleanup@0")
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs=[rec],
            name_to_va={"__imp__WSACleanup@0": 0x1002417C},  # catalog swapped
            iat_region={iat_slot},
        )
        assert matched is True
        assert valid == [2]
        assert invalid == []

    def test_typed_rel32_with_section_va(self) -> None:
        """CoffRelocRecord REL32 validates against PC-relative expected value."""
        import struct

        from rebrew.matcher.parsers import CoffRelocRecord

        section_va = 0x10001000
        callee = 0x10002000
        offset = 1
        addend = 0
        pc = section_va + offset + 4
        expected = (callee + addend - pc) & 0xFFFFFFFF
        obj = b"\xe8" + struct.pack("<I", addend) + b"\xc3"
        tgt = b"\xe8" + struct.pack("<I", expected) + b"\xc3"
        rec = CoffRelocRecord(offset=offset, type=0x0014, symbol="_callee")
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs=[rec],
            name_to_va={"callee": callee},
            section_va=section_va,
        )
        assert matched is True
        assert valid == [1]
        assert invalid == []

    def test_typed_rel32_wrong_target_invalid(self) -> None:
        import struct

        from rebrew.matcher.parsers import CoffRelocRecord

        section_va = 0x10001000
        callee = 0x10002000
        wrong = 0x10003000
        offset = 1
        pc = section_va + offset + 4
        pe_disp = (wrong - pc) & 0xFFFFFFFF
        obj = b"\xe8" + struct.pack("<I", 0) + b"\xc3"
        tgt = b"\xe8" + struct.pack("<I", pe_disp) + b"\xc3"
        rec = CoffRelocRecord(offset=offset, type=0x0014, symbol="_callee")
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs=[rec],
            name_to_va={"callee": callee},
            section_va=section_va,
        )
        assert matched is False
        assert invalid == [1]
        assert valid == []


# ---------------------------------------------------------------------------
# rebrew.metadata.bindings export completeness
# ---------------------------------------------------------------------------


class TestAnnotationAllExports:
    def test_all_exports_are_importable(self) -> None:
        """Every name in __all__ must be importable from rebrew.metadata.bindings."""
        import rebrew.metadata.bindings as mod

        # An empty __all__ would make the loop vacuous and pass while
        # exporting nothing; the core-names test below pins members, this
        # pins that the collection itself is non-empty.
        assert annotation_all, "__all__ is empty; export loop would be vacuous"
        for name in annotation_all:
            assert hasattr(mod, name), f"{name} is in __all__ but does not exist"

    def test_all_contains_core_names(self) -> None:
        """Critical public names must appear in __all__."""
        required = {
            "SourceBinding",
            "FUNCTION_KINDS",
            "DATA_KINDS",
            "read_source_bindings",
            "library_bindings_for_file",
            "source_bindings",
            "remove_binding_field",
            "set_binding_field",
            "grow_function_extent",
        }
        missing = required - set(annotation_all)
        assert not missing, f"Missing from __all__: {missing}"


class TestIatRegionBuild:
    """build_iat_region merges import-table slots AND configured jmp-stubs."""

    def test_configured_thunks_included(self, tmp_path: Path, monkeypatch) -> None:
        from types import SimpleNamespace

        from rebrew.compare.coff_reloc import build_iat_region

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            iat_thunks=[0x1001A160, 0x1001A166, 0x10023840],
        )
        (tmp_path / "x.dll").write_bytes(b"MZ" + b"\x00" * 62)  # not a real PE
        region = build_iat_region(cfg)
        # configured stubs survive although the PE parse fails/returns nothing
        assert 0x1001A160 in region
        assert 0x10023840 in region

    def test_empty_cfg_defaults(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compare.coff_reloc import build_iat_region

        cfg = SimpleNamespace(target_binary=tmp_path / "nope.dll", iat_thunks=None)
        assert build_iat_region(cfg) == set()

    def test_real_pe_import_slots(self) -> None:
        """A real PE's import-address slots are included (LIEF path), not
        just the configured jmp-stubs."""
        from pathlib import Path
        from types import SimpleNamespace

        from rebrew.compare.coff_reloc import build_iat_region

        pe = Path(__file__).resolve().parent / "fixtures" / "mini_pe.exe"
        assert pe.exists()
        cfg = SimpleNamespace(target_binary=pe, iat_thunks=[])
        region = build_iat_region(cfg)
        # mini_pe.exe imports GetTickCount at IAT slot 0x104c (image base 0x400000)
        assert 0x40104C in region
        assert 0x104C not in region  # must be canonicalized to an absolute VA

    @pytest.mark.parametrize("image_base", [0x400000, 0x140000000])
    def test_import_slots_preserve_address_width(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, image_base: int
    ) -> None:
        from types import SimpleNamespace

        import lief

        from rebrew.compare.coff_reloc import build_iat_region
        from rebrew.formats.binary_loader import iat_slot_vas

        binary = tmp_path / "imports.exe"
        binary.write_bytes(b"MZ")
        pe = SimpleNamespace(
            imagebase=image_base,
            imports=[SimpleNamespace(entries=[SimpleNamespace(iat_address=0x104C)])],
        )
        monkeypatch.setattr(lief, "is_pe", lambda path: True)
        monkeypatch.setattr(lief.PE, "parse", lambda path: pe)
        expected = {image_base + 0x104C}
        assert iat_slot_vas(binary) == expected
        assert iat_slot_vas(binary) == expected
        cfg = SimpleNamespace(target_binary=binary, iat_thunks=[])
        assert build_iat_region(cfg) == expected

    def test_dir32_jmp_stub_masked(self) -> None:
        """call [jmp_stub] vs recompiled call [__imp__] — masked by position."""
        import struct

        from rebrew.compare.coff_reloc import smart_reloc_compare

        stub = 0x1001A160
        obj = b"\xff\x15" + struct.pack("<I", 0) + b"\xc3"
        tgt = b"\xff\x15" + struct.pack("<I", stub) + b"\xc3"
        matched, _, _, valid, invalid = smart_reloc_compare(
            obj,
            tgt,
            coff_relocs={2: "__imp__CreateFileA@28"},
            name_to_va={"__imp__CreateFileA@28": 0x99999999},
            iat_region={stub},
        )
        assert matched is True
        assert valid == [2]
        assert invalid == []


class TestCatalogScanFailClosed:
    """build_name_to_va must fail closed: a scan failure raises
    CatalogScanError (never an empty map), and smart_reloc_compare marks
    typed/dict relocs invalid without a usable map instead of masking."""

    def test_scan_failure_raises(self) -> None:
        from types import SimpleNamespace

        from rebrew.compare.coff_reloc import CatalogScanError, build_name_to_va

        with pytest.raises(CatalogScanError, match="global/function scan failed"):
            build_name_to_va(SimpleNamespace())  # no reversed_dir attr

    def test_typed_reloc_unusable_map_mismatches(self) -> None:
        import struct

        from rebrew.matcher.parsers import CoffRelocRecord

        obj = b"\xa1" + struct.pack("<I", 4) + b"\xc3"
        tgt = b"\xa1" + struct.pack("<I", 0x10020004) + b"\xc3"
        rec = CoffRelocRecord(offset=1, type=0x0006, symbol="_g_var")
        for bad_map in (None, {}):
            matched, _, _, valid, invalid = smart_reloc_compare(
                obj, tgt, coff_relocs=[rec], name_to_va=bad_map
            )
            assert matched is False
            assert valid == []
            assert invalid == [1]

    def test_dict_reloc_unusable_map_mismatches(self) -> None:
        import struct

        obj = b"\xa1" + struct.pack("<I", 4) + b"\xc3"
        tgt = b"\xa1" + struct.pack("<I", 0x10020004) + b"\xc3"
        for bad_map in (None, {}):
            matched, _, _, valid, invalid = smart_reloc_compare(
                obj, tgt, coff_relocs={1: "_g_var"}, name_to_va=bad_map
            )
            assert matched is False
            assert invalid == [1]

    def test_plain_offsets_still_mask_without_map(self) -> None:
        """Plain-offset (symbol-less) masks carry no claims and still mask."""
        obj = b"\x90\x00\x00\x00\x00\x91"
        tgt = b"\x90\x01\x02\x03\x04\x91"
        matched, _, _, valid, invalid = smart_reloc_compare(obj, tgt, coff_relocs=[1])
        assert matched is True
        assert valid == [1]
        assert invalid == []
