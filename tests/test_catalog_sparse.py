"""Sparse section gaps retain individual cells and advance the grid column."""

lazy from pathlib import Path

import pytest

from rebrew.catalog.grid import build_coverage_data
from rebrew.formats.binary_model import BinaryInfo, SectionInfo


class TestSparseSections:
    @pytest.mark.parametrize(("section", "unit"), [(".rdata", 16), (".bss", 4096)])
    def test_unaligned_global_crosses_row_after_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, section: str, unit: int
    ) -> None:
        va = 0x402000
        start = 126 * unit + 3  # 127 gap cells leave one column in the second row.
        end = start + 3 * unit
        size = end + unit + 1
        raw = 0 if section == ".bss" else size
        info = BinaryInfo(
            tmp_path / "game.exe",
            "PE",
            sections={section: SectionInfo(section, va, size, 0, raw)},
            _data=bytes(raw),
        )
        globals_by_va = {va + start: {"name": "g_items", "size": end - start}}
        monkeypatch.setattr("rebrew.catalog.grid.get_globals", lambda *_: globals_by_va)

        data = build_coverage_data([], [], 0, src_dir=tmp_path, bin_info=info)
        grid = data["sections"][section]
        assert (grid["columns"], grid["unitBytes"]) == (64, unit)
        cells = grid["cells"]
        assert cells[127:129] == [
            {
                "start": start,
                "end": start + unit,
                "span": 1,
                "state": "unchecked",
                "functions": ["g_items"],
            },
            {
                "start": start + unit,
                "end": end,
                "span": 2,
                "state": "unchecked",
                "functions": ["g_items"],
            },
        ]
        gaps = cells[:127] + cells[129:]
        assert gaps == [
            {"start": off, "end": min(off + unit, hi), "span": 1, "state": "none", "functions": []}
            for lo, hi in ((0, start), (end, size))
            for off in range(lo, hi, unit)
        ]
        assert len({id(cell["functions"]) for cell in gaps}) == len(gaps)
