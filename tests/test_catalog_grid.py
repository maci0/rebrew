"""Tests for catalog/grid.py — range merging and section/label lookup."""

from rebrew.catalog.grid import (
    _build_cells,
    _build_label_index,
    _build_section_index,
    _find_ghidra_data_label,
    _lookup_section,
    covered_bytes,
)
from rebrew.catalog.models import GhidraDataLabel


class TestLookupSection:
    def _idx(self) -> object:
        return _build_section_index(
            {
                ".text": {"va": 0x1000, "size": 0x100, "fileOffset": 0},
                ".data": {"va": 0x2000, "size": 0x200, "fileOffset": 0x100},
            }
        )

    def test_in_range(self) -> None:
        starts, info = self._idx()
        result = _lookup_section(0x1050, starts, info)
        assert result is not None
        name, file_off, text_off = result
        assert name == ".text"
        assert file_off == 0x50
        assert text_off == 0x50

    def test_second_section(self) -> None:
        starts, info = self._idx()
        # Nonzero fileOffset separates the file offset from the in-section offset.
        assert _lookup_section(0x2100, starts, info) == (".data", 0x200, 0x100)

    def test_end_is_exclusive(self) -> None:
        starts, info = self._idx()
        assert _lookup_section(0x10FF, starts, info) == (".text", 0xFF, 0xFF)
        # 0x1100 falls in the gap between .text and .data.
        assert _lookup_section(0x1100, starts, info) is None

    def test_below_first(self) -> None:
        starts, info = _build_section_index(
            {".text": {"va": 0x1000, "size": 0x100, "fileOffset": 0}}
        )
        assert _lookup_section(0x500, starts, info) is None

    def test_outer_tail_past_a_nested_section(self) -> None:
        starts, info = _build_section_index(
            {
                ".text": {"va": 0x1000, "size": 0x300, "fileOffset": 0},
                ".inner": {"va": 0x1100, "size": 0x20, "fileOffset": 0x100},
            }
        )
        assert _lookup_section(0x1200, starts, info)[0] == ".text"
        assert _lookup_section(0x1110, starts, info)[0] == ".inner"

    def test_above_last(self) -> None:
        starts, info = _build_section_index(
            {".text": {"va": 0x1000, "size": 0x100, "fileOffset": 0}}
        )
        assert _lookup_section(0x1200, starts, info) is None

    def test_crossing_and_equal_starts_restore_original_offsets(self) -> None:
        sections = {
            ".outer": {"va": 10, "size": 30, "fileOffset": 500},
            ".a": {"va": 12, "size": 8, "fileOffset": 300},
            ".z": {"va": 12, "size": 2, "fileOffset": 100},
            ".cross": {"va": 16, "size": 10, "fileOffset": 200},
            ".empty": {"va": 18, "size": 0, "fileOffset": 10},
        }
        starts, info = _build_section_index(sections)
        assert _lookup_section(12, starts, info) == (".z", 100, 0)
        assert _lookup_section(14, starts, info) == (".a", 302, 2)
        assert _lookup_section(20, starts, info) == (".cross", 204, 4)
        assert _lookup_section(26, starts, info) == (".outer", 516, 16)
        assert _lookup_section(40, starts, info) is None


class TestFindGhidraDataLabel:
    def _label(self, va: int, size: int) -> GhidraDataLabel:
        return GhidraDataLabel(va=va, size=size, label="x")

    def test_inside_region(self) -> None:
        idx = _build_label_index({0x5000: self._label(0x5000, 20)})
        result = _find_ghidra_data_label(0x500A, idx)
        assert result is not None
        assert result[0] == 0x5000

    def test_outside_region(self) -> None:
        idx = _build_label_index({0x5000: self._label(0x5000, 20)})
        assert _find_ghidra_data_label(0x5020, idx) is None

    def test_none_index(self) -> None:
        assert _find_ghidra_data_label(0x5000, None) is None

    def test_outer_tail_past_a_nested_label(self) -> None:
        idx = _build_label_index(
            {
                0x5000: self._label(0x5000, 0x300),
                0x5100: self._label(0x5100, 0x20),
            }
        )
        assert _find_ghidra_data_label(0x5200, idx)[0] == 0x5000
        assert _find_ghidra_data_label(0x5110, idx)[0] == 0x5100

    def test_before_first(self) -> None:
        idx = _build_label_index({0x5000: self._label(0x5000, 20)})
        assert _find_ghidra_data_label(0x1000, idx) is None

    def test_hole_between_an_outer_and_a_nested_label(self) -> None:
        # The second label starts at the exclusive end of the first.
        idx = _build_label_index(
            {
                0x5000: self._label(0x5000, 0x100),
                0x5100: self._label(0x5100, 0x20),
            }
        )
        assert _find_ghidra_data_label(0x5100, idx)[0] == 0x5100
        assert _find_ghidra_data_label(0x5150, idx) is None

    def test_visible_runs_match_latest_covering_label(self) -> None:
        from itertools import product

        for sizes in product(range(6), repeat=4):
            labels = {i: self._label(i, size) for i, size in enumerate(sizes, 1)}
            index = _build_label_index(labels)
            assert len(index[0]) <= 2 * len(labels) - 1
            for va in range(11):
                expected = next(
                    ((lo, dl) for lo, dl in reversed(labels.items()) if lo <= va < lo + dl.size),
                    None,
                )
                assert _find_ghidra_data_label(va, index) == expected

    def test_non_positive_extents_are_dropped_from_the_index(self) -> None:
        """A negative size would make ``va + size`` shrink a gap backwards."""
        starts, info, prefix = _build_label_index(
            {
                0: self._label(0, 4),
                0x5000: self._label(0x5000, -4),
                0x5100: self._label(0x5100, 0),
                0x5200: self._label(0x5200, 16),
            }
        )
        assert starts == [0x5200]
        assert [va for va, _ in info] == [0x5200]
        assert prefix == [0x5210]
        assert _find_ghidra_data_label(0x5208, (starts, info, prefix))[0] == 0x5200


class TestCoveredBytesCorruptSizes:
    """Registry/annotation sizes must be integer extents, not truncated floats."""

    def test_bool_and_float_sizes_do_not_invent_covered_bytes(self) -> None:
        # True is truthy and ``True < 0`` is false, so ``va + True`` used to
        # claim one invented byte; int(12.9) mixed a truncated float into the
        # span. Both must be skipped; only the real 16-byte row counts.
        by_va = {
            0x1000: [{"size": True, "is_function": True, "status": "STUB"}],
            0x1100: [{"size": 16, "is_function": True, "status": "EXACT"}],
            0x1200: [{"size": 12.9, "is_function": True, "status": "STUB"}],
            0x1300: [{"size": float("inf"), "is_function": True, "status": "STUB"}],
        }
        assert covered_bytes(by_va, {}) == 16

    def test_section_keeps_spans_crossing_either_boundary(self) -> None:
        by_va = {
            0x100: [{"size": 2, "status": "EXACT"}],
            0x112: [{"size": 1, "status": "EXACT"}],
            0x119: [{"size": 8, "status": "EXACT"}],
            0x120: [{"size": 5, "status": "EXACT"}],
        }

        assert covered_bytes(by_va, {0x112: 7}, (0x116, 10)) == 10
        assert covered_bytes(by_va, {}, (0x116, 0)) == 0

    def test_corrupt_registry_size_falls_back_then_skips(self) -> None:
        by_va = {
            0x1000: [{"size": 8, "is_function": True, "status": "EXACT"}],
            0x1100: [{"size": True, "is_function": True, "status": "STUB"}],
        }
        # Registry float is refused; annotation 8 is used. Registry True with
        # annotation True leaves nothing to claim.
        assert covered_bytes(by_va, {0x1000: 12.9, 0x1100: True}) == 8  # type: ignore[dict-item]


class TestBuildCells:
    def test_zero_or_negative_unit_bytes_returns_empty(self) -> None:
        segs = [(0, 100, "exact", [], None, None)]
        assert _build_cells(segs, 0, 10) == []
        assert _build_cells(segs, -1, 10) == []

    def test_zero_or_negative_columns_returns_empty(self) -> None:
        segs = [(0, 100, "exact", [], None, None)]
        assert _build_cells(segs, 10, 0) == []
        assert _build_cells(segs, 10, -5) == []

    def test_empty_or_negative_segment_skipped(self) -> None:
        segs = [(100, 100, "exact", [], None, None), (50, 40, "exact", [], None, None)]
        assert _build_cells(segs, 10, 10) == []
