"""Tests for rebrew.catalog.grid.build_coverage_data: absorption, gap classification, cells."""

import hashlib
import struct
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
lazy from pathlib import Path

import pytest

from rebrew.catalog.grid import build_coverage_data
from rebrew.metadata.bindings import SourceBinding
from rebrew.utils import floor_pct

if TYPE_CHECKING:
    from rebrew.catalog.registry import RegistryEntry

TEXT_VA = 0x1000
TEXT_SIZE = 0x3000


def _blob() -> bytearray:
    """Synthetic .text: functions, jump table, back-jump stub, thunk, label regions.

    Blob offsets are section-relative (VA - TEXT_VA); file_offset of .text is 0.
    """
    blob = bytearray(b"\xcc" * TEXT_SIZE)

    def put(va: int, data: bytes) -> None:
        blob[va - TEXT_VA : va - TEXT_VA + len(data)] = data

    # fn_a at 0x1000, size 0x40 (ends 0x1040)
    put(0x1000, b"\x55\x8b\xec\x83\xec\x10\x5d\xc3")
    # jump table 0x1040-0x1060 (8 pointers into .text) → absorbed into fn_a
    put(
        0x1040,
        b"".join(
            struct.pack("<I", v)
            for v in (0x1005, 0x100A, 0x100F, 0x1014, 0x1019, 0x101E, 0x1023, 0x1028)
        ),
    )
    # fn_b at 0x1060, size 0x20 (ends 0x1080)
    put(0x1060, b"\x55\x8b\xec\x5d\xc3")
    # back-jump gap 0x1080-0x1090: short jmp back into fn_b → absorbed
    put(0x1080, b"\xeb\xe0" + b"\x01" * 14)
    # fn_c at 0x1090, size 0x20 (ends 0x10B0)
    put(0x1090, b"\x55\x8b\xec\x5d\xc3")
    # thunk region 0x10B0-0x1120 (0x70 bytes, not pointer-like) → NOT absorbed
    blob[0x10B0 - TEXT_VA : 0x1120 - TEXT_VA] = b"\x00" * 0x70
    # fn_d at 0x1120, size 0x20 (ends 0x1140)
    put(0x1120, b"\x55\x8b\xec\x5d\xc3")
    # mid-gap label region 0x1400-0x1450 (non-padding, non-pointer) → NOT absorbed
    blob[0x1400 - TEXT_VA : 0x1450 - TEXT_VA] = bytes(range(1, 0x51))
    # fn_o at 0x1500, size 0x20 (ends 0x1520)
    put(0x1500, b"\x55\x8b\xec\x5d\xc3")
    # label region 0x1520-0x1530 right at fn_o's end → absorbed into fn_o
    blob[0x1520 - TEXT_VA : 0x1530 - TEXT_VA] = b"\x11" * 0x10
    # small non-code gap 0x1530-0x1540 → absorbed via the catch-all
    blob[0x1530 - TEXT_VA : 0x1540 - TEXT_VA] = b"\x01" * 0x10
    # fn_e at 0x1540, size 0x20
    put(0x1540, b"\x55\x8b\xec\x5d\xc3")
    return blob


def _ann(
    va: int,
    name: str,
    status: str,
    size: int,
    kind: str = "FUNCTION",
) -> SourceBinding:
    return SourceBinding(
        va=va,
        name=name,
        symbol=f"_{name}",
        module="SERVER",
        status=status,
        size=size,
        cflags="/O2",
        kind=kind,
        filepath=f"src/SERVER/{name}.c",
    )


def _function_extents(data: dict) -> dict[str, int]:
    """Bytes of the ``.text`` cells of each function."""
    extents: dict[str, int] = {}
    for cell in data["sections"][".text"]["cells"]:
        for name in cell["functions"]:
            extents[name] = extents.get(name, 0) + cell["end"] - cell["start"]
    return extents


def _labels() -> dict:
    return {
        0x1400: SimpleNamespace(size=0x50, state="data", label="jpt_1400"),
        0x1520: SimpleNamespace(size=0x10, state="data", label="jpt_1520"),
    }


def _patch_binary(
    monkeypatch,
    blob: bytes,
    *,
    labels: dict | None = None,
    globals_dict: dict | None = None,
    sections_va: int = TEXT_VA,
    sections_size: int = TEXT_SIZE,
    load_binary_raises: bool = False,
) -> SimpleNamespace:
    """Monkeypatch binary/section/label loading so build_coverage_data is hermetic.

    The grid now derives sections from a single load_binary() result, so the
    fake BinaryInfo carries the full section set that sections_from_info() maps
    back into the {va, size, fileOffset} dict.
    """
    info = SimpleNamespace(
        image_base=sections_va,
        text_raw_offset=0,
        arch="x86_32",
        endian="little",
        # The image holds the 0x40 .data bytes its section table claims:
        # the grid walks only the bytes a section has in the file.
        data=bytes(blob) + bytes(0x40),
        sections={
            ".text": SimpleNamespace(
                va=sections_va, size=sections_size, file_offset=0, raw_size=sections_size
            ),
            ".data": SimpleNamespace(
                va=0x5000, size=0x40, file_offset=sections_size, raw_size=0x40
            ),
            ".bss": SimpleNamespace(va=0x5040, size=0x1000, file_offset=0, raw_size=0x1000),
        },
    )
    if load_binary_raises:

        def _boom(*_a: object, **_k: object) -> object:
            raise OSError("bad binary")

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", _boom)
    else:
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda p: info)
    monkeypatch.setattr(
        "rebrew.catalog.grid.load_ghidra_data_labels",
        lambda src: labels if labels is not None else {},
    )
    monkeypatch.setattr(
        "rebrew.catalog.grid.get_globals",
        lambda src, cfg=None: globals_dict if globals_dict is not None else {},
    )
    return info


class TestGenerateDataJsonGrid:
    def _entries(self) -> list[SourceBinding]:
        return [
            _ann(0x1000, "fn_a", "EXACT", 0x40),
            _ann(0x1060, "fn_b", "RELOC", 0x20),
            _ann(0x1090, "fn_c", "STUB", 0x20),
            _ann(0x1120, "fn_d", "NEAR_MATCHING", 0x20),
            _ann(0x1500, "fn_o", "STUB", 0x20),
            _ann(0x1540, "fn_e", "STUB", 0x20),
            _ann(0x1700, "fn_z", "STUB", 0),  # zero size → skipped
            _ann(0x2000, "g_global", "EXACT", 0, kind="GLOBAL"),
            _ann(0x9999, "fn_out", "STUB", 0x20),  # outside all sections
        ]

    def _registry(self) -> dict:
        return {
            0x1000: {"canonical_size": 0x40, "is_thunk": False},
            0x1060: {"canonical_size": 0x20, "is_thunk": False},
            0x1090: {"canonical_size": 0x20, "is_thunk": False},
            0x1120: {"canonical_size": 0x20, "is_thunk": False},
            0x10B0: {"canonical_size": 0x70, "is_thunk": True, "list_name": "thunk_x"},
        }

    def _run(
        self,
        monkeypatch,
        tmp_path: Path,
        *,
        labels: dict | None = None,
        globals_dict: dict | None = None,
    ) -> dict:
        blob = _blob()
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(
            monkeypatch,
            bytes(blob),
            labels=labels if labels is not None else _labels(),
            globals_dict=globals_dict or {0x5000: {"name": "g_x"}},
        )
        return build_coverage_data(
            self._entries(),
            [{"va": 0x1540, "size": 0x20}],
            text_size=TEXT_SIZE,
            bin_path=bin_path,
            registry=self._registry(),
            src_dir=tmp_path / "src",
            root_dir=tmp_path,
        )

    def test_managed_text_span_has_its_own_cell(self, monkeypatch, tmp_path: Path) -> None:
        blob = b"\x90" * 4 + b"\xcc" * 2 + b"SIGN" + b"\x90" * 6
        binary = tmp_path / "sample.dll"
        binary.write_bytes(blob)
        _patch_binary(monkeypatch, blob, sections_size=len(blob))
        row = {"section": ".text", "size": 4, "name": "signature", "storage_kind": "span"}
        monkeypatch.setattr(
            "rebrew.metadata.data.load_data_metadata",
            lambda *args, **kwargs: {("SERVER", 0x1006): row},
        )
        data = build_coverage_data(
            [_ann(0x1000, "first", "EXACT", 4), _ann(0x100A, "second", "EXACT", 6)],
            [],
            text_size=len(blob),
            bin_path=binary,
            metadata_dir=tmp_path,
        )
        cells = data["sections"][".text"]["cells"]
        assert [(c["start"], c["end"], c["state"]) for c in cells] == [
            (0, 4, "exact"),
            (4, 6, "padding"),
            (6, 10, "data"),
            (10, 16, "exact"),
        ]
        assert cells[2]["label"] == "signature"
        assert not cells[2].get("functions")
        assert data["summary"]["dataBytes"] == 4

    def test_cfg_is_forwarded_to_globals_scan(self, monkeypatch, tmp_path: Path) -> None:
        """Global discovery must receive the project config: without it
        iter_sources falls back to .c only and never appends cfg.shared_dir, so
        globals in .cpp/shared sources disappear from the coverage document."""
        blob = _blob()
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), labels={}, globals_dict={})
        seen: list[Any] = []
        monkeypatch.setattr(
            "rebrew.catalog.grid.get_globals",
            lambda src, cfg=None: (seen.append(cfg), {})[1],
        )
        probe_value = object()
        build_coverage_data(
            self._entries(),
            [],
            text_size=TEXT_SIZE,
            bin_path=bin_path,
            registry=self._registry(),
            src_dir=tmp_path / "src",
            root_dir=tmp_path,
            cfg=probe_value,
        )
        assert seen == [probe_value]

    def test_global_status_reaches_the_cell(self, monkeypatch, tmp_path: Path) -> None:
        """The rebrew-data.toml verdict must set the covering cell's state:
        hardcoding EXACT made a DRIFTing global count as an exact match in the
        per-section stats (build_db tallies cells by state)."""
        data = self._run(
            monkeypatch,
            tmp_path,
            globals_dict={0x5000: {"name": "g_x", "size": 4, "status": "DRIFT"}},
        )
        states = [c["state"] for c in data["sections"][".data"]["cells"]]
        assert "drift" in states

    def test_absent_global_status_is_unchecked(self, monkeypatch, tmp_path: Path) -> None:
        """No rebrew-data.toml verdict must not default to EXACT — that
        inflated exactMatches for never-verified globals."""
        data = self._run(
            monkeypatch,
            tmp_path,
            globals_dict={0x5000: {"name": "g_x", "size": 4, "status": ""}},
        )
        states = [c["state"] for c in data["sections"][".data"]["cells"]]
        assert "unchecked" in states
        assert "exact" not in states

    def _switch_split_run(self, monkeypatch, tmp_path: Path, status: str) -> dict:
        """Grid for one 0x100-byte function whose sweep size was cut to 0x40.

        Mirrors srv_LogWinsockError: rizin and Ghidra both end the function at
        the first switch-case label, so the case bodies (non-padding) would
        render as "none" gap cells.
        """
        blob = bytearray(b"\xcc" * TEXT_SIZE)
        blob[0x1000 - TEXT_VA : 0x1100 - TEXT_VA] = b"\x55\x8b\xec" + bytes(range(1, 0x100 - 3))
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), labels={}, globals_dict={})
        return build_coverage_data(
            [_ann(0x1000, "fn_sw", status, 0x100)],
            [{"va": 0x1000, "size": 0x40, "name": "fcn.1000"}],
            text_size=TEXT_SIZE,
            bin_path=bin_path,
            registry={0x1000: {"canonical_size": 0x40, "is_thunk": False}},
            src_dir=tmp_path / "src",
            root_dir=tmp_path,
        )

    def test_matched_annotation_outranks_truncated_sweep_size(self, monkeypatch, tmp_path) -> None:
        """A matched annotation's size was measured by `rebrew test`; a sweep
        size a jump-table split truncated must not shorten the cell."""
        data = self._switch_split_run(monkeypatch, tmp_path, "RELOC")
        assert data["functions"]["0x00001000"]["size"] == 0x100
        covering = [
            c
            for c in data["sections"][".text"]["cells"]
            if c["start"] < 0x1100 - TEXT_VA and c["end"] > 0x1040 - TEXT_VA
        ]
        assert covering and all(c["state"] == "reloc" for c in covering)

    def test_unmatched_annotation_does_not_outrank_sweep_size(self, monkeypatch, tmp_path) -> None:
        """Only a matched status is measured evidence; a STUB's size is a
        guess and must not widen the cell past the sweep's function."""
        data = self._switch_split_run(monkeypatch, tmp_path, "STUB")
        assert data["functions"]["0x00001000"]["size"] == 0x40

    @pytest.mark.parametrize(
        ("status", "kind", "expected"),
        [("RELOC", "FUNCTION", 0x40), ("STUB", "FUNCTION", 0x40), ("STUB", "LIBRARY", 0x100)],
    )
    def test_a_list_extent_past_the_function_is_not_its_size(
        self, monkeypatch, tmp_path: Path, status: str, kind: str, expected: int
    ) -> None:
        """The list said 1,680 bytes for a function whose next neighbor starts after 66."""
        blob = b"\x90" * TEXT_SIZE
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(blob)
        _patch_binary(monkeypatch, blob, labels={}, globals_dict={})
        data = build_coverage_data(
            [_ann(0x1000, "short", status, 0x40, kind), _ann(0x1040, "next", "EXACT", 0x40)],
            [{"va": 0x1000, "size": 0x100}, {"va": 0x1040, "size": 0x40}],
            text_size=TEXT_SIZE,
            bin_path=bin_path,
            registry={
                0x1000: {"canonical_size": 0x100, "is_thunk": False},
                0x1040: {"canonical_size": 0x40, "is_thunk": False},
            },
            src_dir=tmp_path / "src",
            root_dir=tmp_path,
        )
        assert data["functions"]["0x00001000"]["size"] == expected

    def test_zero_size_global_does_not_hang(self, monkeypatch, tmp_path: Path) -> None:
        """A zero-length global must not wedge the segment walk: `off + 0`
        never advanced the loop (it appended empty segments forever)."""
        import threading

        done = threading.Event()
        out: list[dict] = []

        def _build() -> None:
            out.append(
                self._run(monkeypatch, tmp_path, globals_dict={0x5000: {"name": "g0", "size": 0}})
            )
            done.set()

        worker = threading.Thread(target=_build, daemon=True)
        worker.start()
        assert done.wait(timeout=30), "build_coverage_data did not terminate on a 0-size global"
        cells = [c for sec in out[0]["sections"].values() for c in sec["cells"]]
        assert all(c["end"] > c["start"] for c in cells)  # no zero-length cells

    def test_absorption_and_summary(self, monkeypatch, tmp_path: Path) -> None:
        data = self._run(monkeypatch, tmp_path)
        fn = data["functions"]

        # A function's cells take in the bytes that follow it; its size does not.
        extents = _function_extents(data)
        # fn_a absorbed the 0x20 jump table (0x40 → 0x60).
        assert (fn["0x00001000"]["size"], extents["0x00001000"]) == (0x40, 0x60)
        # fn_b absorbed the 0x10 back-jump stub (0x20 → 0x30).
        assert (fn["0x00001060"]["size"], extents["0x00001060"]) == (0x20, 0x30)
        # fn_o absorbed the 0x10 label region AND the 0x10 catch-all gap
        # (0x20 → 0x40), across two absorption rounds.
        assert (fn["0x00001500"]["size"], extents["0x00001500"]) == (0x20, 0x40)
        # fn_e (funcs_by_va fallback size) is untouched.
        assert (fn["0x00001540"]["size"], extents["0x00001540"]) == (0x20, 0x20)

        # Zero-size and GLOBAL entries are absent from the functions map.
        assert "0x00001700" not in fn
        assert "0x00002000" not in fn

    def test_global_outside_sections_warns(self, monkeypatch, tmp_path: Path, caplog) -> None:
        """A data global whose VA falls outside every section must be surfaced
        because silently dropping it makes the catalog look complete while the
        global is missing from the coverage document."""
        import logging

        blob = _blob()
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(
            monkeypatch,
            bytes(blob),
            globals_dict={
                0x5000: {"name": "g_in_data"},
                0x9999: {"name": "g_outside"},
            },
        )
        with caplog.at_level(logging.WARNING, logger="rebrew.catalog.grid"):
            build_coverage_data(
                self._entries(),
                [{"va": 0x1540, "size": 0x20}],
                text_size=TEXT_SIZE,
                bin_path=bin_path,
                registry=self._registry(),
                src_dir=tmp_path / "src",
                root_dir=tmp_path,
            )
        assert any("outside every section" in r.message for r in caplog.records)
        assert any("0x00009999" in r.message for r in caplog.records)

    def test_status_counters(self, monkeypatch, tmp_path: Path) -> None:
        data = self._run(monkeypatch, tmp_path)
        fn = data["functions"]

        # Status counters: EXACT/RELOC/NEAR_MATCHING each 1, STUB = 4
        # (fn_c, fn_o, fn_e, fn_out; the dropped zero-size fn_z is tallied
        # nowhere).
        s = data["summary"]
        # totalFunctions reconciles with the emitted functions dict: fn_z
        # (zero size) is dropped; fn_out gets a fallback offset, so 7 of the
        # 8 function annotations land in the table.
        assert s["totalFunctions"] == 7
        assert len(fn) == 7
        assert s["exactMatches"] == 1
        assert s["relocMatches"] == 1
        assert s["provenMatches"] == 0
        assert s["nearMatchCount"] == 1
        assert s["stubCount"] == 4
        assert s["matchedFunctions"] == 2  # exact + reloc; NEAR_MATCHING is not matched
        # The dropped zero-size STUB (fn_z) is tallied nowhere: buckets sum
        # to the emitted total, never more.
        assert (
            s["exactMatches"]
            + s["relocMatches"]
            + s["provenMatches"]
            + s["nearMatchCount"]
            + s["stubCount"]
            == s["totalFunctions"]
        )

        # Summary coverage is cell-based (functions + padding + data + thunks).
        # Function cells: fn_a 0x60 + fn_b 0x30 + fn_c 0x20 + fn_d 0x20 +
        # fn_o 0x40 + fn_e 0x20 = 0x130.
        assert s["coveredBytes"] == s["paddingBytes"] + s["dataBytes"] + s["thunkBytes"] + 0x130
        assert s["coveragePercent"] == floor_pct(s["coveredBytes"], TEXT_SIZE, 2)
        assert s["textSize"] == TEXT_SIZE

        # SHA-256 of each function body was computed from the blob.
        assert fn["0x00001000"]["sha256"] != ""
        # Out-of-section function falls back to image_base-relative offsets.
        out = fn["0x00009999"]
        assert out["fileOffset"] == 0x9999 - TEXT_VA

    def test_duplicate_va_uses_same_status_for_function_cells_and_summary(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        blob = bytes(_blob())
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(blob)
        _patch_binary(monkeypatch, blob)
        entries = [_ann(TEXT_VA, "stub", "STUB", 0x40), _ann(TEXT_VA, "match", "EXACT", 0x40)]
        for bindings in (entries, list(reversed(entries))):
            data = build_coverage_data(bindings, [], TEXT_SIZE, bin_path)
            assert data["functions"]["0x00001000"]["status"] == "EXACT"
            assert data["sections"][".text"]["cells"][0]["state"] == "exact"
            assert data["summary"]["exactMatches"] == data["summary"]["matchedFunctions"] == 1

    def test_cells_classification(self, monkeypatch, tmp_path: Path) -> None:
        data = self._run(monkeypatch, tmp_path)
        text = data["sections"][".text"]
        cells = text["cells"]
        assert text["unitBytes"] == 64
        assert text["columns"] == 64

        by_state: dict[str, list] = {}
        for c in cells:
            by_state.setdefault(c["state"], []).append(c)

        # Thunk gap classified with label + parent function.
        thunk = by_state.get("thunk")
        assert thunk and thunk[0]["label"] == "thunk_x"
        assert thunk[0]["parent_function"] == "0x00001090"  # fn_c ends at thunk start
        # Data gap (Ghidra label) classified with label.
        data_cells = by_state.get("data")
        assert data_cells and data_cells[0]["label"] == "jpt_1400"
        # Padding gap classified. Presence-only checks also pass a single
        # mis-sized padding cell; pin the fixture's cell counts.
        assert len(by_state.get("padding", [])) == 6
        assert len(by_state.get("exact", [])) == 1
        assert len(by_state.get("reloc", [])) == 1
        assert len(by_state.get("stub", [])) == 3
        assert len(by_state.get("near_matching", [])) == 1
        assert len(by_state.get("thunk", [])) == 1
        assert len(by_state.get("data", [])) == 1

        # Byte accounting in the summary.
        s = data["summary"]
        assert s["thunkBytes"] == 0x70
        assert s["dataBytes"] == 0x50  # only the surviving mid-gap label
        # TEXT_SIZE (0x3000) minus function/data/thunk cells; ``> 0`` also
        # passes a scorer that counted every gap as one padding byte.
        assert s["paddingBytes"] == 11792

    def test_cells_column_wrap(self, monkeypatch, tmp_path: Path) -> None:
        """The long padding tail spans more than 64 columns → row wrap."""
        data = self._run(monkeypatch, tmp_path)
        cells = data["sections"][".text"]["cells"]
        # Cells stay within one row's column budget; spans never exceed 64.
        assert all(c["span"] <= 64 for c in cells)
        # The padding tail alone is > 4096 bytes → spans 65+ columns total.
        # ``> 64*64`` also passes a half-sized padding sum that still wraps.
        padding_cells = [c for c in cells if c["state"] == "padding"]
        assert sum(c["end"] - c["start"] for c in padding_cells) == 11792

    def test_bss_data_sections(self, monkeypatch, tmp_path: Path) -> None:
        data = self._run(monkeypatch, tmp_path)
        bss = data["sections"][".bss"]
        assert bss["unitBytes"] == 4096
        d = data["sections"][".data"]
        assert d["unitBytes"] == 16
        # The global at 0x5000 produced a cell in .data; without a
        # rebrew-data.toml verdict its state is UNCHECKED (not EXACT).
        # Presence-only also passes a second unchecked cell or a renamed global.
        assert d["cells"] == [
            {"start": 0, "end": 4, "span": 1, "state": "unchecked", "functions": ["g_x"]},
            {"start": 4, "end": 20, "span": 1, "state": "none", "functions": []},
            {"start": 20, "end": 36, "span": 1, "state": "none", "functions": []},
            {"start": 36, "end": 52, "span": 1, "state": "none", "functions": []},
            {"start": 52, "end": 64, "span": 1, "state": "none", "functions": []},
        ]

    def test_original_dll_path(self, monkeypatch, tmp_path: Path) -> None:
        data = self._run(monkeypatch, tmp_path)
        assert data["paths"]["originalDll"] == "/fake.dll"

    def test_original_dll_path_fallback_name(self, monkeypatch, tmp_path: Path) -> None:
        blob = bytes(_blob())
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(blob)
        _patch_binary(monkeypatch, blob)
        # root_dir does NOT contain bin_path → falls back to the bare name.
        data = build_coverage_data(
            self._entries(),
            [],
            text_size=TEXT_SIZE,
            bin_path=bin_path,
            registry=self._registry(),
            src_dir=tmp_path / "src",
            root_dir=tmp_path / "elsewhere",
        )
        assert data["paths"]["originalDll"] == "/fake.dll"

    def test_load_binary_failure_falls_back(self, monkeypatch, tmp_path: Path) -> None:
        """load_binary raising OSError → sections still fall back to .text."""
        blob = bytes(_blob())
        bin_path = tmp_path / "fake.dll"
        bin_path.write_bytes(blob)
        _patch_binary(monkeypatch, blob, load_binary_raises=True)
        data = build_coverage_data([self._entries()[0]], [], text_size=TEXT_SIZE, bin_path=bin_path)
        text = data["sections"][".text"]
        assert text["size"] == TEXT_SIZE
        # No binary data → no hashes, no absorption.
        assert data["functions"]["0x00001000"]["sha256"] == ""

    def test_function_at_section_end(self, monkeypatch, tmp_path: Path) -> None:
        """A function whose end lands exactly on sec_size is skipped in absorption."""
        size = 0x100
        blob = bytearray(b"\xcc" * size)
        blob[0xE0:0xF0] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc\xcc\xcc\xcc"
        bin_path = tmp_path / "end.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), sections_size=size)
        entries = [_ann(TEXT_VA + 0xE0, "fn_tail", "EXACT", 0x20)]
        data = build_coverage_data(entries, [], text_size=size, bin_path=bin_path)
        fn = data["functions"][f"0x{TEXT_VA + 0xE0:08x}"]
        assert fn["size"] == 0x20

    @pytest.mark.parametrize("next_function", [False, True])
    def test_function_digest_uses_backed_bytes_before_next_function(
        self, monkeypatch, tmp_path: Path, next_function: bool
    ) -> None:
        binary = tmp_path / "backed.exe"
        for fill in (b"\x01", b"\x02"):
            text = b"\xc3" * 16
            inventory = []
            expected = text[8:]
            if next_function:
                inventory.append({"va": TEXT_VA + 12, "size": 4, "name": "neighbor"})
                text = text[:12] + fill * 4
                expected = expected[:4]
            image = text + fill * 16
            binary.write_bytes(image)
            _patch_binary(monkeypatch, image, sections_size=len(text))
            data = build_coverage_data(
                [_ann(TEXT_VA + 8, "at_end", "STUB", 16)],
                inventory,
                len(text),
                binary,
            )
            function = data["functions"][f"0x{TEXT_VA + 8:08x}"]
            assert function["sha256"] == hashlib.sha256(expected).hexdigest()
            assert function["size"] == 16


class TestGenerateDataJsonNoBinary:
    """Without a binary: fallback .text section, 'none' gap states, no hashes."""

    def test_proven_has_its_own_bucket(self) -> None:
        """PROVEN is counted once, in its own bucket, never as RELOC."""
        from rebrew.catalog.grid import count_statuses

        entries = [
            _ann(TEXT_VA + 0x0, "fn_proven", "PROVEN", 0x40),
            _ann(TEXT_VA + 0x40, "fn_stub", "STUB", 0x20),
        ]
        by_va: dict[int, list[Any]] = {}
        for e in entries:
            by_va.setdefault(e.va, []).append(e)
        counters = count_statuses(by_va)
        assert counters["PROVEN"] == 1
        assert counters["RELOC"] == 0
        assert counters["STUB"] == 1

    def test_no_binary_fallback_section(self) -> None:
        entries = [
            _ann(0x0, "fn_a", "EXACT", 0x40),
            _ann(0x40, "fn_b", "STUB", 0x20),
        ]
        data = build_coverage_data(entries, [], text_size=0x200)
        text = data["sections"][".text"]
        assert text["va"] == 0
        assert text["size"] == 0x200
        # No binary → no function hashes.
        assert data["functions"]["0x00000000"]["sha256"] == ""
        # Gap between the two functions has no classification → state "none".
        states = {c["state"] for c in text["cells"]}
        assert "none" in states
        assert "exact" in states


class TestAbsorptionRegression:
    """Regression: an absorbed jump table must not re-absorb the next function."""

    def test_trusted_jump_table_is_identified_but_not_verified(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        size = 0x200
        blob = bytearray(b"\xcc" * size)
        blob[0:8] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        blob[0x40:0x60] = b"".join(
            struct.pack("<I", v)
            for v in (0x1005, 0x100A, 0x100F, 0x1014, 0x1019, 0x101E, 0x1023, 0x1028)
        )
        blob[0x60:0x68] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        bin_path = tmp_path / "reg.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), sections_va=0x1000, sections_size=size)
        entries = [_ann(0x1000, "fn_a", "EXACT", 0x40), _ann(0x1060, "fn_b", "STUB", 0x20)]
        data = build_coverage_data(entries, [], text_size=size, bin_path=bin_path, trusted=True)
        cells = data["sections"][".text"]["cells"]
        assert (
            sum(cell["end"] - cell["start"] for cell in cells if cell["state"] == "exact") == 0x40
        )
        assert (
            sum(cell["end"] - cell["start"] for cell in cells if cell["state"] == "unknown") == 0x20
        )
        assert data["functions"]["0x00001000"]["size"] == 0x40

    def test_absorbed_gap_does_not_eat_next_function(self, monkeypatch, tmp_path: Path) -> None:
        # fn_a (0x0-0x40) + jump table (0x40-0x60) + fn_b (0x60-0x80, small).
        # Round 1 absorbs the table into fn_a → fn_a end == fn_b start.
        # Round 2 must NOT absorb fn_b's body (bisect_left semantics).
        size = 0x200
        blob = bytearray(b"\xcc" * size)
        blob[0:8] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        blob[0x40:0x60] = b"".join(
            struct.pack("<I", v)
            for v in (0x1005, 0x100A, 0x100F, 0x1014, 0x1019, 0x101E, 0x1023, 0x1028)
        )
        blob[0x60:0x68] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        bin_path = tmp_path / "reg.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), sections_va=0x1000, sections_size=size)
        entries = [
            _ann(0x1000, "fn_a", "EXACT", 0x40),
            _ann(0x1060, "fn_b", "STUB", 0x20),
        ]
        data = build_coverage_data(entries, [], text_size=size, bin_path=bin_path)
        fn = data["functions"]
        extents = _function_extents(data)
        assert extents["0x00001000"] == 0x60  # absorbed exactly the table
        assert extents["0x00001060"] == 0x20  # fn_b untouched
        assert fn["0x00001000"]["size"] == 0x40  # what the comparison covered


class TestSingleBinaryParse:
    """The grid derives sections and layout from ONE load_binary() call."""

    def test_exactly_one_parse(self, monkeypatch, tmp_path: Path) -> None:
        size = 0x40
        blob = bytes(_blob()[:size])
        bin_path = tmp_path / "once.dll"
        bin_path.write_bytes(blob)
        calls: dict[str, int] = {"n": 0}

        def _counting_load(_p: object) -> object:
            calls["n"] += 1
            return SimpleNamespace(
                image_base=0x1000,
                text_raw_offset=0,
                arch="x86_32",
                endian="little",
                data=blob,
                sections={
                    ".text": SimpleNamespace(va=0x1000, size=size, file_offset=0, raw_size=size)
                },
            )

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", _counting_load)
        monkeypatch.setattr("rebrew.catalog.grid.load_ghidra_data_labels", lambda src: {})
        monkeypatch.setattr("rebrew.catalog.grid.get_globals", lambda src, cfg=None: {})
        entries = [_ann(TEXT_VA, "fn_a", "EXACT", 0x20)]
        data = build_coverage_data(entries, [], text_size=size, bin_path=bin_path)
        assert calls["n"] == 1
        assert data["sections"][".text"]["size"] == size

    def test_binary_directory_never_parses(self, monkeypatch, tmp_path: Path) -> None:
        def fail_parse(path: Path) -> None:
            raise AssertionError(f"parsed a directory: {path}")

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", fail_parse)
        data = build_coverage_data([], [], text_size=0, bin_path=tmp_path)
        assert data["summary"]["totalFunctions"] == 0

    def test_missing_binary_never_parses(self, monkeypatch, tmp_path: Path) -> None:
        calls: dict[str, int] = {"n": 0}
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: calls.__setitem__("n", calls["n"] + 1),
        )
        monkeypatch.setattr("rebrew.catalog.grid.load_ghidra_data_labels", lambda src: {})
        monkeypatch.setattr("rebrew.catalog.grid.get_globals", lambda src, cfg=None: {})
        entries = [_ann(TEXT_VA, "fn_a", "EXACT", 0x20)]
        build_coverage_data(entries, [], text_size=0x40, bin_path=tmp_path / "nope.dll")
        assert calls["n"] == 0

    def test_walk_extent_rejects_bool_and_truncated_float_size(self) -> None:
        """Corrupt section size must not invent a 1-byte or truncated walk."""
        from rebrew.catalog.grid import _walk_extent

        assert _walk_extent(".bss", {"size": True, "fileOffset": 0}, None) == (0, True)
        assert _walk_extent(".bss", {"size": 12.9, "fileOffset": 0}, None) == (0, True)
        assert _walk_extent(".bss", {"size": 64, "fileOffset": 0}, None) == (64, True)


class TestUnannotatedBoundaries:
    """Unannotated registry functions must bound absorption.

    A function in the registry (e.g. from the disassembler's function list)
    that has no .c annotation yet must NOT have its bytes absorbed into the
    preceding annotated function — otherwise the coverage document inflates the
    predecessor and hides a real, un-reversed function.
    """

    def test_unannotated_function_not_absorbed(self, monkeypatch, tmp_path: Path) -> None:

        size = 0x100
        blob = bytearray(b"\xcc" * size)
        # fn_a block (annotated, 0x0-0x40), fcn_mid block (unannotated, 0x40-0x60), fn_b block (annotated, 0x60-0x80)
        blob[0x00:0x08] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        blob[0x40:0x48] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        blob[0x60:0x68] = b"\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc"
        bin_path = tmp_path / "reg.dll"
        bin_path.write_bytes(bytes(blob))
        _patch_binary(monkeypatch, bytes(blob), sections_va=0x1000, sections_size=size)

        registry: dict[int, RegistryEntry] = {
            0x1000: {
                "detected_by": ["list"],
                "size_by_tool": {"list": 0x40},
                "list_name": "fn_a",
                "ghidra_name": "",
                "is_thunk": False,
                "is_export": False,
                "canonical_size": 0x40,
                "size_reason": "list (only source)",
            },
            0x1040: {
                "detected_by": ["list"],
                "size_by_tool": {"list": 0x20},
                "list_name": "fcn.10001040",
                "ghidra_name": "",
                "is_thunk": False,
                "is_export": False,
                "canonical_size": 0x20,
                "size_reason": "list (only source)",
            },
            0x1060: {
                "detected_by": ["list"],
                "size_by_tool": {"list": 0x20},
                "list_name": "fn_b",
                "ghidra_name": "",
                "is_thunk": False,
                "is_export": False,
                "canonical_size": 0x20,
                "size_reason": "list (only source)",
            },
        }
        entries = [
            _ann(0x1000, "fn_a", "EXACT", 0x40),
            _ann(0x1060, "fn_b", "STUB", 0x20),
        ]
        data = build_coverage_data(
            entries, [], text_size=size, bin_path=bin_path, registry=registry
        )
        fn = data["functions"]
        # fn_a must stay 0x40: the 0x40-0x60 unannotated function is a boundary.
        assert fn["0x00001000"]["size"] == 0x40
        assert fn["0x00001060"]["size"] == 0x20


class TestForgedSectionSizes:
    """A section header claiming gigabytes the file never holds.

    The cell walk steps 16 bytes per gap, so a ``.reloc`` VirtualSize of
    2 GiB built 134M segments and raised ``MemoryError`` under a 2 GiB
    address-space cap (recoverage's map runs in a 1 GiB pod).  Each case runs
    under :func:`memory_cap.address_space_cap`.
    """

    # make_full_pe: optional header at 0x98, section table at 0x178,
    # .text/.rdata/.data/.reloc entries 40 bytes apart.
    _SIZE_OF_IMAGE = 0x98 + 56

    @staticmethod
    def _field(index: int, offset: int) -> int:
        return 0x178 + 40 * index + offset

    def _pe(self, tmp_path: Path, fields: list[tuple[int, int]]) -> Path:
        from test_postlink import forge_pe, make_full_pe

        path = tmp_path / "forged.dll"
        path.write_bytes(forge_pe(make_full_pe(), fields))
        return path

    @pytest.mark.parametrize("raw_size", [0x200, 0x80000000], ids=["raw-held", "raw-forged"])
    def test_virtual_size_past_the_file_is_not_walked(self, tmp_path: Path, raw_size: int) -> None:
        from memory_cap import address_space_cap

        reloc_vs = self._field(3, 8)
        reloc_raw = self._field(3, 16)
        path = self._pe(
            tmp_path,
            [(reloc_vs, 0x80000000), (reloc_raw, raw_size), (self._SIZE_OF_IMAGE, 0x80005000)],
        )
        with address_space_cap():
            data = build_coverage_data([], [], text_size=0x1000, bin_path=path)
        reloc = data["sections"][".reloc"]
        assert reloc["size"] == 0x80000000
        assert reloc["unitBytes"] == 16
        assert reloc["cells"][-1]["end"] == 0x200  # the bytes the file holds

    def test_zero_fill_past_the_image_limit_is_refused(self, tmp_path: Path) -> None:
        from memory_cap import address_space_cap

        path = self._pe(
            tmp_path, [(self._field(2, 8), 0xFFFFF000), (self._SIZE_OF_IMAGE, 0xFFFFF000)]
        )
        with address_space_cap(), pytest.raises(ValueError, match="zero-fill bytes, past the"):
            build_coverage_data([], [], text_size=0x1000, bin_path=path)

    def test_zero_fill_at_the_image_limit_fits_the_cap(self, tmp_path: Path) -> None:
        """A ``.bss`` tail as large as the limit allows walks in 4 KiB cells."""
        from memory_cap import address_space_cap

        path = self._pe(
            tmp_path, [(self._field(2, 8), 0x80000000), (self._SIZE_OF_IMAGE, 0x80004000)]
        )
        with address_space_cap():
            data = build_coverage_data([], [], text_size=0x1000, bin_path=path)
        bss = data["sections"][".bss"]
        assert bss["unitBytes"] == 4096
        assert bss["cells"][-1]["end"] == 0x80000000 - 0x200

    def test_raw_size_zero_section_is_walked_as_zero_fill(self, tmp_path: Path) -> None:
        path = self._pe(tmp_path, [(self._field(3, 8), 0x3000), (self._field(3, 16), 0)])
        data = build_coverage_data([], [], text_size=0x1000, bin_path=path)
        reloc = data["sections"][".reloc"]
        assert reloc["unitBytes"] == 4096
        assert reloc["cells"][-1]["end"] == 0x3000
