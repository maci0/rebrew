"""Tests for near-miss selection in rebrew.matching.batch and dispatch scanning in rebrew.data.scan."""

import re
import struct
from typing import override
lazy from pathlib import Path

import pytest
from source_util import write_source

from rebrew.data.scan import DispatchEntry, DispatchTable, find_dispatch_tables
from rebrew.matching.batch import find_near_miss


def _make_c(d, name, va, status, blocker="", skip=False) -> None:
    """Create a C source file with annotations and metadata TOML entry."""
    fields = {"status": status, "size": 100, "cflags": "/O2 /Gd"}
    if blocker:
        fields["blocker"] = blocker
        m = re.match(r"(\d+)B", blocker)
        if m:
            fields["blocker_delta"] = int(m.group(1))
    if skip:
        fields["skip"] = "reason"
    write_source(
        d / f"{name}.c",
        f"/* ADDRESS: SERVER 0x{va:08x} */\nint __cdecl {name}(void) {{ return 0; }}",
        metadata_dir=d,
        metadata_fields={f"SERVER.0x{va:08x}": fields},
    )


# ---------------------------------------------------------------------------
# Near-miss selection
# ---------------------------------------------------------------------------


class TestFindNearMiss:
    def test_finds_near_miss(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "Near1", 0x10001000, "NEAR_MATCHING", "2B diff")
        _make_c(tmp_path, "Near2", 0x10002000, "NEAR_MATCHING", "5B diff")
        _make_c(tmp_path, "Far", 0x10003000, "NEAR_MATCHING", "50B diff")
        _make_c(tmp_path, "Stub", 0x10004000, "STUB", "2B diff")

        results = find_near_miss(tmp_path, max_delta=10)
        names = [r.filepath.stem for r in results]
        assert "Near1" in names
        assert "Near2" in names
        assert "Far" not in names
        assert "Stub" not in names

    def test_sorted_by_delta(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "Big", 0x10001000, "NEAR_MATCHING", "8B diff")
        _make_c(tmp_path, "Small", 0x10002000, "NEAR_MATCHING", "1B diff")
        _make_c(tmp_path, "Mid", 0x10003000, "NEAR_MATCHING", "3B diff")
        _make_c(tmp_path, "Tie", 0x10004000, "NEAR_MATCHING", "3B diff")
        results = find_near_miss(tmp_path, max_delta=10)
        # More than two keys, so a sort that handles the first pair and mangles
        # the rest fails; the tie pins that equal deltas keep their input order.
        assert [r.filepath.stem for r in results] == ["Small", "Mid", "Tie", "Big"]


# ---------------------------------------------------------------------------
# Dispatch table detection
# ---------------------------------------------------------------------------


class TestDispatchTable:
    def test_dataclass_properties(self) -> None:
        entries = [
            DispatchEntry(target_va=0x10001000, name="func_a", status="RELOC"),
            DispatchEntry(target_va=0x10002000, name="", status=""),
            DispatchEntry(target_va=0x10003000, name="func_c", status="EXACT"),
        ]
        table = DispatchTable(va=0x1002C000, section=".data", entries=entries)
        assert table.num_entries == 3
        assert table.resolved == 2
        # Floored 6dp: 2/3 is 0.666666, not round(2/3, 6) == 0.666667.
        assert table.coverage == 0.666666

    def test_coverage_does_not_round_up_to_perfect(self) -> None:
        """199/200 is 99.5%: nearest percent claimed 100%; floor keeps 99%."""
        entries = [
            DispatchEntry(target_va=0x10001000 + i, name="fn", status="EXACT") for i in range(199)
        ]
        entries.append(DispatchEntry(target_va=0x20000000, name="", status=""))
        table = DispatchTable(va=0x1002C000, section=".data", entries=entries)
        assert table.resolved == 199
        assert table.coverage == 0.995
        assert table.to_dict()["coverage"] == "99%"

    def test_to_dict(self) -> None:
        table = DispatchTable(
            va=0x1002C000,
            section=".rdata",
            entries=[DispatchEntry(target_va=0x10001000, name="f", status="RELOC")],
        )
        d = table.to_dict()
        assert d["va"] == "0x1002c000"
        assert d["num_entries"] == 1
        assert d["resolved"] == 1


class TestFindDispatchTables:
    def _make_binary(self, text_va, text_size, data_va, data_offset, pointers) -> bytes:
        """Build a minimal binary with .text and .data sections."""
        binary = bytearray(data_offset + len(pointers) * 4 + 256)
        # Write function pointers into the data section
        for i, ptr in enumerate(pointers):
            struct.pack_into("<I", binary, data_offset + i * 4, ptr)
        return bytes(binary)

    def test_detects_table(self) -> None:
        text_va = 0x10001000
        text_size = 0x10000
        data_va = 0x10020000
        data_offset = 0x1000

        # 4 pointers into .text
        ptrs = [text_va + 0x100, text_va + 0x200, text_va + 0x300, text_va + 0x400]
        binary = self._make_binary(text_va, text_size, data_va, data_offset, ptrs)

        sections = {
            ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0x1000},
            ".data": {
                "va": data_va,
                "size": len(ptrs) * 4 + 256,
                "file_offset": data_offset,
                "raw_size": len(ptrs) * 4 + 256,
            },
        }

        known = {text_va + 0x100: {"name": "func_a", "status": "RELOC"}}
        tables = find_dispatch_tables(binary, sections, known, min_entries=3)

        assert len(tables) == 1
        tbl = tables[0]
        assert tbl.num_entries == 4
        assert tbl.resolved == 1
        assert tbl.entries[0].name == "func_a"

    def test_no_text_section(self) -> None:
        tables = find_dispatch_tables(b"\x00" * 100, {}, {})
        assert tables == []

    def test_image_endianness_decodes_pointer_table(self) -> None:
        """A big-endian table is found as big-endian, and a little-endian
        table on a BE-defaulting arch as little-endian.

        The image header's byte order wins over the arch default; without it a
        big-endian MIPS dispatch table reads as noise and is never reported.
        """
        from types import SimpleNamespace

        text_va = 0x10001000
        text_size = 0x10000
        data_va = 0x10020000
        data_offset = 0x1000
        ptrs = [text_va + 0x100, text_va + 0x200, text_va + 0x300]
        binary = bytearray(data_offset + len(ptrs) * 4 + 256)
        for i, ptr in enumerate(ptrs):
            struct.pack_into(">I", binary, data_offset + i * 4, ptr)
        sections = {
            ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0x1000},
            ".data": {
                "va": data_va,
                "size": len(ptrs) * 4 + 256,
                "file_offset": data_offset,
                "raw_size": len(ptrs) * 4 + 256,
            },
        }
        info = SimpleNamespace(
            format="elf", arch="mips32", endian="big", pointer_size=4, ne_segments=()
        )
        tables = find_dispatch_tables(bytes(binary), sections, {}, min_entries=3, info=info)
        assert len(tables) == 1
        assert {e.target_va for e in tables[0].entries} == set(ptrs)

    def test_arch_default_applies_when_header_is_silent(self) -> None:
        """An unknown byte order falls back to the arch, not always to
        little-endian: a big-endian MIPS table is still found."""
        from types import SimpleNamespace

        text_va = 0x10001000
        data_va = 0x10020000
        data_offset = 0x1000
        ptrs = [text_va + 0x100, text_va + 0x200, text_va + 0x300]
        binary = bytearray(data_offset + len(ptrs) * 4 + 256)
        for i, ptr in enumerate(ptrs):
            struct.pack_into(">I", binary, data_offset + i * 4, ptr)
        sections = {
            ".text": {"va": text_va, "size": 0x10000, "file_offset": 0, "raw_size": 0x1000},
            ".data": {
                "va": data_va,
                "size": len(ptrs) * 4 + 256,
                "file_offset": data_offset,
                "raw_size": len(ptrs) * 4 + 256,
            },
        }
        info = SimpleNamespace(
            format="elf", arch="mips32", endian="", pointer_size=4, ne_segments=()
        )
        tables = find_dispatch_tables(bytes(binary), sections, {}, min_entries=3, info=info)
        # Targets, not just "a table": a little-endian fallback would
        # byte-swap each big-endian pointer into a non-code VA and either
        # find nothing or invent entries pointing elsewhere.
        assert len(tables) == 1
        assert [e.target_va for e in tables[0].entries] == ptrs

    def test_min_entries_filter(self) -> None:
        text_va = 0x10001000
        text_size = 0x10000
        data_va = 0x10020000
        data_offset = 0x1000

        # Only 2 pointers, below min_entries=3
        ptrs = [text_va + 0x100, text_va + 0x200]
        binary = self._make_binary(text_va, text_size, data_va, data_offset, ptrs)

        sections = {
            ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0x1000},
            ".data": {"va": data_va, "size": 256, "file_offset": data_offset, "raw_size": 256},
        }

        tables = find_dispatch_tables(binary, sections, {}, min_entries=3)
        assert len(tables) == 0


class TestDispatchTableNumpyLanes:
    """At/above 16 KiB the scan takes numpy lanes; below it, scalar slots.

    The reference replays the documented slot rule (pointer into a code
    range, NE far pointers rebased with segment 0 rejected) on the same
    bytes. Boundary values (lo-1/lo/hi-1/hi), a short tail past the last
    full slot, both endiannesses, every pointer width, and NE single- and
    multi-range shapes must agree exactly -- a lane drift here invents or
    drops dispatch-table entries in data analysis.
    """

    @staticmethod
    def _flat(tables: list[DispatchTable], base_va: int, ptr_size: int) -> list[tuple[int, int]]:
        return [
            (t.va - base_va + j * ptr_size, e.target_va)
            for t in tables
            for j, e in enumerate(t.entries)
        ]

    def test_lanes_match_scalar_slot_rule_on_random_spans(self) -> None:
        import random

        rng = random.Random(11)
        text_va, text_size = 0x1000, 0x400
        for ptr_size, endian in ((2, "<"), (2, ">"), (4, "<"), (4, ">"), (8, "<"), (8, ">")):
            top = 1 << (8 * ptr_size)
            fmt = endian + {2: "H", 4: "I", 8: "Q"}[ptr_size]
            # At/above the 16384-byte lane threshold, plus a short tail.
            n_slots = 16384 // ptr_size + 17
            vals = []
            for _i in range(n_slots):
                kind = rng.randrange(6)
                if kind == 0:
                    vals.append(text_va - 1)
                elif kind == 1:
                    vals.append(text_va)
                elif kind == 2:
                    vals.append(text_va + text_size - 1)
                elif kind == 3:
                    vals.append(text_va + text_size)
                elif kind == 4:
                    vals.append(rng.randrange(text_va, text_va + text_size))
                else:
                    vals.append(rng.randrange(top))
            data = b"".join(struct.pack(fmt, v % top) for v in vals) + b"\xaa\xbb\xcc"
            binary = b"\x00" * 16 + data
            sections = {
                ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0},
                ".data": {
                    "va": 0x2000,
                    "size": len(data),
                    "file_offset": 16,
                    "raw_size": len(data),
                },
            }
            # Endianness comes from the image header/arch, not ptr_size.
            from types import SimpleNamespace

            info = SimpleNamespace(
                format="elf",
                arch="mips32" if endian == ">" else "x86",
                endian="big" if endian == ">" else "little",
                pointer_size=ptr_size,
                ne_segments=(),
            )
            tables = find_dispatch_tables(
                binary, sections, {}, min_entries=1, ptr_size=ptr_size, info=info
            )
            want = [
                (i * ptr_size, v)
                for i, v in enumerate(vals)
                if text_va <= v % top < text_va + text_size
            ]
            assert self._flat(tables, 0x2000, ptr_size) == want, (ptr_size, endian)

    def test_ne_lanes_match_scalar_rebase_on_random_spans(self) -> None:
        from types import SimpleNamespace

        from rebrew.formats.ne_loader import NeSegment

        # (code segment indices, data index) -- single- and multi-range shapes.
        for code_indices, data_index in (((1,), 2), ((1, 2), 3)):
            segments = [
                NeSegment(
                    index=i,
                    file_offset=0,
                    length=0x100,
                    flags=0,
                    min_allocation=0x100,
                    is_code=True,
                )
                for i in code_indices
            ]
            segments.append(
                NeSegment(index=data_index, file_offset=0, length=0, flags=1, min_allocation=0)
            )
            code_ranges = [(s.base_va, s.base_va + 0x100) for s in segments[:-1]]
            raw = [
                (0x10, code_indices[0]),
                (0xFF, code_indices[-1]),
                (0x100, code_indices[0]),
                (0x10, 0),
                (0x10, data_index),
                (0, 0),
            ] * 900
            data = b"".join(struct.pack("<HH", off, seg) for off, seg in raw) + b"\xaa"
            data_va = segments[-1].base_va
            sections = {
                **{
                    f"SEG{s.index}": {
                        "va": s.base_va,
                        "size": 0x100,
                        "file_offset": 0,
                        "raw_size": 0,
                    }
                    for s in segments[:-1]
                },
                f"SEG{data_index}": {
                    "va": data_va,
                    "size": len(data),
                    "file_offset": 0,
                    "raw_size": len(data),
                },
            }
            info = SimpleNamespace(
                format="ne",
                arch="x86_16",
                endian="little",
                pointer_size=4,
                ne_segments=segments,
            )
            tables = find_dispatch_tables(data, sections, {}, min_entries=1, ptr_size=4, info=info)
            want = []
            for i, (off, seg) in enumerate(raw):
                if seg == 0:
                    continue
                rebased = ((seg - 1) << 16) | off
                if any(lo <= rebased < hi for lo, hi in code_ranges):
                    want.append((i * 4, rebased))
            assert self._flat(tables, data_va, 4) == want, code_indices

    def test_chunked_lanes_match_scalar_across_chunk_seams(self) -> None:
        """Past 4M slots the scan lanes process the section in chunks.

        Hits planted on both sides of the first seam (slot 4_000_000) and
        in a short final chunk must match the scalar slot rule exactly --
        a seam off-by-one drops or double-counts the boundary slot.
        """
        from types import SimpleNamespace

        text_va, text_size = 0x1000, 0x100
        ptr_size = 4
        n_slots = 4_000_003
        data = bytearray(b"\x00" * (n_slots * ptr_size))
        hits = {
            0: text_va,
            3_999_999: text_va + 0x10,
            4_000_000: text_va + 0x20,
            4_000_001: text_va + text_size - 1,
            4_000_002: text_va + 0x30,
        }
        for slot, va in hits.items():
            struct.pack_into("<I", data, slot * ptr_size, va)
        sections = {
            ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0},
            ".data": {
                "va": 0x2000,
                "size": len(data),
                "file_offset": 0,
                "raw_size": len(data),
            },
        }
        info = SimpleNamespace(
            format="elf",
            arch="x86",
            endian="little",
            pointer_size=ptr_size,
            ne_segments=(),
        )
        tables = find_dispatch_tables(
            bytes(data), sections, {}, min_entries=1, ptr_size=ptr_size, info=info
        )
        want = sorted((slot * ptr_size, va) for slot, va in hits.items())
        assert self._flat(tables, 0x2000, ptr_size) == want

    def test_forced_vector_and_fallback_match_scalar_slot_rule(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy scalar lanes equal the slot rule exactly.

        ``find_dispatch_tables`` routes large sections through
        ``numpy_module`` so tests can force each form; the random and
        chunked cases above run whichever lane the process already
        selected, so a mask or rebase drift in the unused lane stays
        silent. Seeding the probe forces each form on a short large
        buffer with boundary hits and a short tail; dropping the first
        hit is a planted fault the compare must reject. Every lane
        width (2/4/8) and byte order is forced: the random-span test
        runs whichever lane the process selected, so on a numpy-less
        run it never exercises the vector dtype/byte-order mapping for
        the other widths.
        """
        import random
        from types import SimpleNamespace

        import rebrew.utils as utils

        text_va, text_size = 0x1000, 0x400
        cases = (
            (2, "<", "x86"),
            (2, ">", "mips32"),
            (4, "<", "x86"),
            (4, ">", "mips32"),
            (8, "<", "x86_64"),
            (8, ">", "mips64"),
        )
        for ptr_size, endian, arch in cases:
            rng = random.Random(37 + ptr_size + (0 if endian == "<" else 100))
            top = 1 << (8 * ptr_size)
            fmt = endian + {2: "H", 4: "I", 8: "Q"}[ptr_size]
            n_slots = 16384 // ptr_size + 17
            vals: list[int] = []
            for i in range(n_slots):
                kind = i % 7
                if kind == 0:
                    vals.append(text_va)
                elif kind == 1:
                    vals.append(text_va + text_size - 1)
                elif kind == 2:
                    vals.append(text_va - 1)
                elif kind == 3:
                    vals.append(text_va + text_size)
                elif kind == 4:
                    vals.append(rng.randrange(text_va, text_va + text_size))
                else:
                    vals.append(rng.randrange(top))
            for slot in (0, 1, n_slots - 2, n_slots - 1):
                vals[slot] = text_va + 4
            data = b"".join(struct.pack(fmt, v % top) for v in vals) + b"\xaa\xbb\xcc"
            sections = {
                ".text": {"va": text_va, "size": text_size, "file_offset": 0, "raw_size": 0},
                ".data": {
                    "va": 0x2000,
                    "size": len(data),
                    "file_offset": 0,
                    "raw_size": len(data),
                },
            }
            info = SimpleNamespace(
                format="elf",
                arch=arch,
                endian="big" if endian == ">" else "little",
                pointer_size=ptr_size,
                ne_segments=(),
            )
            want = [
                (i * ptr_size, v % top)
                for i, v in enumerate(vals)
                if text_va <= (v % top) < text_va + text_size
            ]

            monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
            monkeypatch.setattr(utils, "_NUMPY_MOD", None)
            scalar = self._flat(
                find_dispatch_tables(
                    data, sections, {}, min_entries=1, ptr_size=ptr_size, info=info
                ),
                0x2000,
                ptr_size,
            )
            assert scalar == want, (ptr_size, endian)

            np = pytest.importorskip("numpy")
            monkeypatch.setattr(utils, "_NUMPY_MOD", np)
            vector = self._flat(
                find_dispatch_tables(
                    data, sections, {}, min_entries=1, ptr_size=ptr_size, info=info
                ),
                0x2000,
                ptr_size,
            )
            assert vector == want, (ptr_size, endian)
            assert vector == scalar, (ptr_size, endian)
            # Planted fault: dropping the first hit must fail the lane compare.
            assert vector[1:] != scalar, (ptr_size, endian)

    def test_forced_ne_multi_range_lanes_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy NE multi-range lanes equal the scalar rebase rule.

        The NE random-span test runs whichever lane the process already
        selected, and the forced-lane test covers only the single-range
        non-NE shape, so the ``searchsorted`` multi-range branch (mask
        built from ``ends_arr[safe_idx]``, segment-0 rejection) can drift
        silently. Seeding the probe forces each form on a >=16 KiB NE
        section with two code ranges, segment-0 words, range edges, and
        a short tail; dropping the first hit is a planted fault the
        compare must reject.
        """
        import random
        from types import SimpleNamespace

        import rebrew.utils as utils
        from rebrew.formats.ne_loader import NeSegment

        np = pytest.importorskip("numpy")
        rng = random.Random(41)
        segments = [
            NeSegment(
                index=i,
                file_offset=0,
                length=0x100,
                flags=0,
                min_allocation=0x100,
                is_code=True,
            )
            for i in (1, 2)
        ]
        segments.append(NeSegment(index=3, file_offset=0, length=0, flags=1, min_allocation=0))
        code_ranges = [(s.base_va, s.base_va + 0x100) for s in segments[:-1]]
        # (offset, segment) far pointers: range edges, just past the end,
        # segment 0 (rejected), and a segment naming no code range.
        raw = [
            (0x00, 1),
            (0xFF, 2),
            (0x100, 1),
            (0x10, 0),
            (0x10, 3),
            (0x0000, 0xFFFF),
        ]
        raw += [(rng.randrange(0x200), rng.randrange(4)) for _ in range(4096)]
        data = b"".join(struct.pack("<HH", off, seg) for off, seg in raw) + b"\xaa\xbb"
        data_va = segments[-1].base_va
        sections = {
            **{
                f"SEG{s.index}": {
                    "va": s.base_va,
                    "size": 0x100,
                    "file_offset": 0,
                    "raw_size": 0,
                }
                for s in segments[:-1]
            },
            "SEG3": {
                "va": data_va,
                "size": len(data),
                "file_offset": 0,
                "raw_size": len(data),
            },
        }
        info = SimpleNamespace(
            format="ne",
            arch="x86_16",
            endian="little",
            pointer_size=4,
            ne_segments=segments,
        )
        want = []
        for i, (off, seg) in enumerate(raw):
            if seg == 0:
                continue
            rebased = ((seg - 1) << 16) | off
            if any(lo <= rebased < hi for lo, hi in code_ranges):
                want.append((i * 4, rebased))

        def _scan() -> list[tuple[int, int]]:
            tables = find_dispatch_tables(data, sections, {}, min_entries=1, ptr_size=4, info=info)
            return self._flat(tables, data_va, 4)

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        scalar = _scan()
        assert scalar == want

        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        vector = _scan()
        assert vector == want
        assert vector == scalar
        # Planted fault: dropping the first hit must fail the lane compare.
        assert vector[1:] != scalar

    def test_overflow_code_ranges_stay_on_scalar_lane(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Out-of-uint64 code ranges must match the scalar walk, lane forced or not.

        ``code_ranges`` come from untrusted section headers: an end at or
        past 2**64 (or a negative start) overflows the uint64 lanes, so
        the scan keeps those ranges on the scalar lane. Forcing numpy on
        must not invent or drop hits around the boundary -- the wrapped
        lane would read ``hi == 2**64`` as 0 and drop every hit.
        """
        from types import SimpleNamespace

        import rebrew.utils as utils

        np = pytest.importorskip("numpy")
        info = SimpleNamespace(
            format="elf",
            arch="x86",
            endian="little",
            pointer_size=4,
            ne_segments=(),
        )
        cases = (
            # (lo, hi, stored leading slots); trailing slots are zero and
            # count whenever the range holds 0.
            (0, 1 << 64, [0, 1, 0xFFFFFFFF]),
            (0, (1 << 64) + 0x1000, [0, 5]),
            (-0x1000, 0x1000, [0, 0x800]),
            (1 << 64, (1 << 64) + 0x1000, [0, 1]),
        )
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        for lo, hi, stored in cases:
            n_slots = 5000
            body = bytearray(b"\x00" * (n_slots * 4))
            for slot, val in enumerate(stored):
                struct.pack_into("<I", body, slot * 4, val)
            want_targets = [
                val for val in [*stored, *([0] * (n_slots - len(stored)))] if lo <= val < hi
            ]
            sections = {
                ".text": {"va": lo, "size": hi - lo, "file_offset": 0, "raw_size": 0},
                ".data": {
                    "va": 0x9000,
                    "size": len(body),
                    "file_offset": 0,
                    "raw_size": len(body),
                },
            }

            monkeypatch.setattr(utils, "_NUMPY_MOD", None)
            tables = find_dispatch_tables(
                bytes(body), sections, {}, min_entries=1, ptr_size=4, info=info
            )
            scalar = [e.target_va for t in tables for e in t.entries]
            assert scalar == want_targets, (lo, hi)
            monkeypatch.setattr(utils, "_NUMPY_MOD", np)
            tables = find_dispatch_tables(
                bytes(body), sections, {}, min_entries=1, ptr_size=4, info=info
            )
            vector = [e.target_va for t in tables for e in t.entries]
            assert vector == scalar, (lo, hi)


class TestNeDispatchTables:
    """find_dispatch_tables with an NE BinaryInfo finds far-pointer VMTs."""

    def test_ne_vmt_detected(self, tmp_path: Path) -> None:
        from bin_util import make_ne

        from rebrew.formats.binary_loader import load_binary

        # Code segment: 3 functions with push bp prologs; the dispatch scan
        # needs only pointer targets in the code segment range, not enumeration.
        code = (
            b"\x01\x00"
            + bytes.fromhex("55 8b ec 5d c3")  # fn @ 0x2
            + b"\x00" * 8
            + bytes.fromhex("55 8b ec 5d c3")  # fn @ 0x10
            + b"\x00" * 8
            + bytes.fromhex("55 8b ec 5d c3")  # fn @ 0x1e
            + b"\x00" * 8
        )
        # Data segment: a VMT of 4 far pointers (off, seg) -> synthetic VAs
        # 0x10002, 0x10010, 0x1001e, 0x10002.
        vmt = b"\x02\x00\x01\x00\x10\x00\x01\x00\x1e\x00\x01\x00\x02\x00\x01\x00"
        data = b"\x02\x00" + vmt + b"\x00" * 32
        raw = make_ne(segments=[(code, 0x00), (data, 0x01)], autodata=2)
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        info = load_binary(p)

        from rebrew.data.scan import find_dispatch_tables
        from rebrew.formats.binary_loader import section_dict

        sec_dict = section_dict(info)
        tables = find_dispatch_tables(info.data, sec_dict, {}, min_entries=3, info=info)
        assert len(tables) == 1
        assert tables[0].num_entries == 4
        targets = {e.target_va for e in tables[0].entries}
        # zero-based VA space: far pointers decode to (seg - 1) << 16 | off
        assert 0x0002 in targets and 0x0010 in targets and 0x001E in targets

    def test_ne_vmt_detected_markerless(self, tmp_path: Path) -> None:
        """Regression: an MSVC-style NE data segment (no [index\x00]
        marker — e.g. the 1991 SkiFree) must be scanned from offset 0, not
        skip 2 bytes like Borland segments."""
        from bin_util import make_ne

        from rebrew.formats.binary_loader import load_binary

        code = (
            b"\x01\x00"
            + bytes.fromhex("55 8b ec 5d c3")
            + b"\x00" * 8
            + bytes.fromhex("55 8b ec 5d c3")
            + b"\x00" * 8
            + bytes.fromhex("55 8b ec 5d c3")
            + b"\x00" * 8
        )
        # No 2-byte Borland marker before the VMT: the far pointers start at
        # the segment start.  A pointer value of 0x0001 (off=1, seg=0) at the
        # skipped position would decode to VA 1 (outside code), so an
        # unconditional skip would shift the scan and lose the table.
        vmt = b"\x00\x00\x02\x00\x10\x00\x01\x00\x1e\x00\x01\x00\x02\x00\x01\x00"
        data = vmt + b"\x00" * 32
        raw = make_ne(segments=[(code, 0x00), (data, 0x01)], autodata=2)
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        info = load_binary(p)

        from rebrew.data.scan import find_dispatch_tables
        from rebrew.formats.binary_loader import section_dict

        sec_dict = section_dict(info)
        tables = find_dispatch_tables(info.data, sec_dict, {}, min_entries=3, info=info)
        assert len(tables) == 1, tables
        targets = {e.target_va for e in tables[0].entries}
        # zero-based VA space: far pointers decode to (seg - 1) << 16 | off
        assert 0x0002 in targets and 0x0010 in targets and 0x001E in targets


class _CountedStart(int):
    """A code range start that counts the comparisons the scan makes against it."""

    compared = 0

    def _count(self, other: object, op: str) -> bool:
        _CountedStart.compared += 1
        return getattr(int(self), op)(other)

    @override
    def __le__(self, other: object) -> bool:
        return self._count(other, "__le__")

    @override
    def __lt__(self, other: object) -> bool:
        return self._count(other, "__lt__")

    @override
    def __ge__(self, other: object) -> bool:
        return self._count(other, "__ge__")

    @override
    def __gt__(self, other: object) -> bool:
        return self._count(other, "__gt__")


def test_ne_pointer_slots_are_tested_against_code_ranges_by_search() -> None:
    """Each data slot costs about log2(code segments) range comparisons, not one per code segment.

    An NE file sets its code segment count (up to 65,535 table entries), so a per-slot walk of every
    range made the scan slots x segments in the shared worker.
    """
    from types import SimpleNamespace

    from rebrew.formats.ne_loader import NeSegment

    code_count, slots = 256, 1024
    segments = [
        NeSegment(index=i, file_offset=0, length=16, flags=0, min_allocation=16, is_code=True)
        for i in range(1, code_count + 1)
    ]
    data_index = code_count + 1
    segments.append(
        NeSegment(index=data_index, file_offset=0, length=slots * 4, flags=1, min_allocation=0)
    )
    sections: dict[str, dict[str, object]] = {
        f"SEG{s.index}": {
            "va": _CountedStart(s.base_va),
            "size": 16,
            "file_offset": 0,
            "raw_size": 16,
        }
        for s in segments[:-1]
    }
    sections[f"SEG{data_index}"] = {
        "va": segments[-1].base_va,
        "size": slots * 4,
        "file_offset": 0,
        "raw_size": slots * 4,
    }
    # Far pointers (segment:offset) into code segments 1, 2, 3, ... in turn.
    data = b"".join(struct.pack("<HH", 2, 1 + i % code_count) for i in range(slots))
    info = SimpleNamespace(format="ne", arch="x86_16", endian="little", ne_segments=segments)

    _CountedStart.compared = 0
    tables = find_dispatch_tables(data, sections, {}, min_entries=3, info=info)

    assert len(tables) == 1
    assert len(tables[0].entries) == slots
    # One sort of the ranges, then a binary search per slot; a walk of every range costs ~131,000.
    bound = code_count * code_count.bit_length() + slots * (code_count.bit_length() + 1)
    assert _CountedStart.compared <= bound
