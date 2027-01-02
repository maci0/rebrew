"""Tests for rebrew status overview command."""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest
from cache_util import cache_text
from cli_json import cli_payload
from hypothesis import given
from hypothesis import strategies as st
from source_util import write_source, write_store_fixture

from rebrew.status import (
    StatusReport,
    VerifyInfo,
    collect_status,
    compare_file_bytes,
    effective_status,
    find_built_image,
    linker_produced_match,
)


def _scalar_merge_claimed(claimed: list[tuple[int, int]]) -> list[tuple[int, int]]:
    spans = sorted(r for r in claimed if r[1] > r[0])
    out: list[tuple[int, int]] = []
    for start, end in spans:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def _make_cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    defaults: dict[str, Any] = {
        "root": tmp_path,
        "target_name": "test",
        "target_binary": tmp_path / "test.exe",
        "binary_format": "pe",
        "arch": "x86_32",
        "compiler_command": "gcc",
        "reversed_dir": tmp_path / "src",
        "metadata_dir": tmp_path,
        "bin_dir": tmp_path / "bin",
        "source_ext": ".c",
        "module": "TEST",
        "iat_thunks": [],
        "ignored_symbols": [],
        "library_modules": set(),
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


# ---------------------------------------------------------------------------
# StatusReport tests
# ---------------------------------------------------------------------------


class TestStatusReport:
    def test_empty_report_percentages(self) -> None:
        report = StatusReport()
        assert report.coverage_pct == 0.0
        assert report.matched_pct == 0.0
        assert report.byte_coverage_pct == 0.0

    def test_coverage_pct(self) -> None:
        report = StatusReport(total_functions=200, covered_functions=50)
        assert report.coverage_pct == 25.0

    def test_matched_pct(self) -> None:
        report = StatusReport(
            total_functions=100,
            status_counts={"EXACT": 20, "RELOC": 10, "NEAR_MATCHING": 30, "STUB": 40},
        )
        assert report.matched_pct == 30.0

    def test_matched_pct_excludes_proven(self) -> None:
        report = StatusReport(
            total_functions=100,
            status_counts={"EXACT": 10, "RELOC": 5, "PROVEN": 5, "STUB": 80},
            naked_matched=5,
        )
        assert report.matched_pct == 15.0
        assert report.decompiled_pct == 10.0

    def test_byte_coverage_pct(self) -> None:
        report = StatusReport(
            matched_bytes=1000,
            total_text_bytes=4000,
        )
        assert report.byte_coverage_pct == 25.0

    def test_byte_coverage_counts_alignment_fill(self) -> None:
        report = StatusReport(
            matched_bytes=1000,
            padding_bytes=500,
            total_text_bytes=2000,
        )
        assert report.accounted_text_bytes == 1500
        assert report.byte_coverage_pct == 75.0

    def test_byte_coverage_zero_text(self) -> None:
        report = StatusReport(matched_bytes=1000, total_text_bytes=0)
        assert report.byte_coverage_pct == 0.0


class TestStatusReportJson:
    def test_to_dict_minimal(self) -> None:
        report = StatusReport(target="server", binary="server.dll", arch="x86_32")
        d = report.to_dict()
        assert d["target"] == "server"
        assert d["binary"] == "server.dll"
        assert d["arch"] == "x86_32"
        assert d["functions"]["total"] == 0
        assert d["functions"]["covered"] == 0
        assert d["coverage_pct"] == 0.0
        assert d["matched_pct"] == 0.0
        assert "last_verify" not in d
        assert "matched_bytes" not in d  # excluded when total_text_bytes == 0

    def test_to_dict_with_bytes(self) -> None:
        report = StatusReport(
            target="t",
            binary="t.dll",
            arch="x86_32",
            matched_bytes=500,
            total_text_bytes=2000,
        )
        d = report.to_dict()
        assert d["matched_bytes"] == 500
        assert d["total_text_bytes"] == 2000
        assert d["byte_coverage_pct"] == 25.0

    def test_to_dict_with_verify_info(self) -> None:
        report = StatusReport(
            target="t",
            binary="t.dll",
            arch="x86_32",
            verify_info=VerifyInfo(
                timestamp="2026-03-09 00:00",
                passed=10,
                failed=2,
                total=12,
            ),
        )
        d = report.to_dict()
        assert "last_verify" in d
        assert d["last_verify"]["passed"] == 10
        assert d["last_verify"]["failed"] == 2
        assert d["last_verify"]["total"] == 12

    def test_to_dict_with_status_counts(self) -> None:
        report = StatusReport(
            target="t",
            binary="t.dll",
            arch="x86_32",
            total_functions=100,
            covered_functions=60,
            status_counts={"EXACT": 30, "RELOC": 10, "NEAR_MATCHING": 15, "STUB": 5},
        )
        d = report.to_dict()
        assert d["status"]["EXACT"] == 30
        assert d["status"]["RELOC"] == 10
        assert d["coverage_pct"] == 60.0
        assert d["matched_pct"] == 40.0


# ---------------------------------------------------------------------------
# collect_status tests
# ---------------------------------------------------------------------------


class TestCollectStatus:
    def test_target_binary_parsed_once_per_collection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One collect_status run parses the target binary once, not once per helper."""
        from bin_util import make_pe

        import rebrew.status.collect as collect_mod

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x90" * 0x30))
        (tmp_path / "src").mkdir()
        orig = collect_mod.target_binary
        calls: list[int] = []

        def counting(_cfg: object) -> object:
            calls.append(1)
            return orig(cfg)  # type: ignore[arg-type]

        monkeypatch.setattr(collect_mod, "target_binary", counting)
        collect_status(cfg)  # type: ignore[arg-type]
        assert len(calls) == 1

    def test_empty_project(self, tmp_path: Path) -> None:
        """Fresh project with no data → zeroed report."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        # No function_structure.json → load_data will raise, graceful degradation
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.target == "test"
        assert report.total_functions == 0
        assert report.covered_functions == 0
        assert report.status_counts == {}

    def test_with_function_data(self, tmp_path: Path) -> None:
        """Project with function list and source files → populated report."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()

        funcs = [
            {"va": 0x1000, "size": 100, "ghidra_name": "func_a"},
            {"va": 0x2000, "size": 200, "ghidra_name": "func_b"},
            {"va": 0x3000, "size": 50, "ghidra_name": "func_c"},
        ]
        (src / "function_structure.json").write_text(json.dumps(funcs), encoding="utf-8")

        # Source anchors bind addresses. Metadata fields live in rebrew-functions.toml.
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_b.c",
            "/* ADDRESS: TEST 0x2000 */\nvoid func_b(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x2000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\n["TEST.0x2000"]\nstatus = "NEAR_MATCHING"\n',
            encoding="utf-8",
        )

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.total_functions == 3
        assert report.covered_functions == 2
        assert report.status_counts.get("EXACT") == 1
        assert report.status_counts.get("NEAR_MATCHING") == 1
        assert report.source_files == 2

    def test_attributes_assigned_on_the_package_do_not_change_collection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """collect_status runs in process for concurrent ops reports, so it calls its own
        module's functions, not whatever a caller assigned on ``rebrew.status``
        (D-engines10-1008)."""
        import rebrew.status

        cfg = _make_cfg(tmp_path)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]), encoding="utf-8"
        )
        write_source(
            tmp_path / "src" / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        expected = collect_status(cfg)  # type: ignore[arg-type]

        def forbidden(*_args: object, **_kwargs: object) -> NoReturn:
            raise AssertionError("collect_status called an attribute assigned on rebrew.status")

        for name in (
            "attach_file_similarity",
            "compute_text_size",
            "initialized_data_ranges",
            "iter_sources",
            "load_cache_raw",
            "load_verify_details",
            "load_verify_info",
            "postlink_copied_ranges",
            "target_binary",
        ):
            monkeypatch.setattr(rebrew.status, name, forbidden)
        assert collect_status(cfg) == expected  # type: ignore[arg-type]

    def test_reuses_provided_scan_and_source_data(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A caller that already loaded the tree and rows pays for neither twice."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]),
            encoding="utf-8",
        )
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\n',
            encoding="utf-8",
        )

        from rebrew.naming import load_data
        from rebrew.source.discovery import scan_files

        tree = scan_files(src)
        loaded = load_data(cfg)  # type: ignore[arg-type]

        def repeated_work(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("collect_status repeated the source scan")

        monkeypatch.setattr("rebrew.source.discovery.scan_files", repeated_work)
        monkeypatch.setattr("rebrew.naming.load_data", repeated_work)

        report = collect_status(cfg, tree=tree, data=loaded)  # type: ignore[arg-type]
        assert report.source_files == 1
        assert report.covered_functions == 1
        assert report.status_counts.get("EXACT") == 1

    def test_naked_reconstruction_bucketed(self, tmp_path: Path) -> None:
        """A metadata ``source = "naked"`` EXACT function is byte-coverage but
        NOT decompiled: naked_matched counts it, decompiled_pct excludes it,
        and matched_pct still reflects byte-matching."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]),
            encoding="utf-8",
        )
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\n\n\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION", "size": 100, "source": "naked"}},
        )
        from rebrew.metadata.functions import update_source_status

        update_source_status(tmp_path, "EXACT", "TEST", 0x1000, clear_blockers=False)
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.naked_matched == 1
        assert report.status_counts.get("EXACT") == 1  # still byte-matched
        assert report.matched_pct == 100.0
        assert report.decompiled_pct == 0.0  # nothing decompiled yet
        assert report.to_dict()["naked_matched"] == 1
        assert report.to_dict()["decompiled_pct"] == 0.0

    def test_foreign_module_rows_excluded_from_progress(self, tmp_path: Path) -> None:
        """Shared-tree scans hold every target's rows; progress counts ours."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()

        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]),
            encoding="utf-8",
        )
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "other.c",
            "/* ADDRESS: OTHER 0x2000 */\nvoid other(void) {}\n",
            encoding="utf-8",
            metadata_fields={"OTHER.0x2000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\n["OTHER.0x2000"]\nstatus = "EXACT"\n',
            encoding="utf-8",
        )

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts.get("EXACT") == 1
        assert report.covered_functions == 1

    def test_library_rows_excluded_from_progress(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """LIBRARY attributions count separately, not as reversing progress."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {
                "filename": "a.c",
                "size": "100",
                "status": "EXACT",
                "module": "TEST",
                "kind": "FUNCTION",
            },
            0x2000: {
                "filename": "library_x.h",
                "size": "50",
                "status": "EXACT",
                "module": "TEST",
                "kind": "LIBRARY",
            },
            0x3000: {
                "filename": "other.h",
                "size": "50",
                "status": "EXACT",
                "module": "OTHER",
                "kind": "LIBRARY",
            },
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, {0x1000: "a.c", 0x2000: "library_x.h"}),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts.get("EXACT") == 1
        assert report.library_identified == 1
        assert report.covered_functions == 1

    def test_zero_extent_library_row_owns_unclaimed_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An identified LIBRARY row without a recorded SIZE owns the bytes up to
        the next known start, so they stop counting as NO_FUNCTION. The derived
        span never covers bytes another row already claims."""
        import json

        from bin_util import make_pe

        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x90" * 0x30))
        cfg.reversed_dir.mkdir()
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 1}]), encoding="utf-8"
        )
        existing = {
            0x401000: {
                "filename": "a.c",
                "size": "1",
                "status": "EXACT",
                "module": "TEST",
                "kind": "FUNCTION",
            },
            0x401010: {
                "filename": "library_x.h",
                "status": "STUB",
                "module": "TEST",
                "kind": "LIBRARY",
            },
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, {0x401000: "a.c", 0x401010: "library_x.h"}),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.library_identified == 1
        assert report.library_derived_bytes == 0x20
        assert report.status_bytes.get("LIBRARY") == 0x20
        assert report.matched_bytes == 0x21
        assert report.unattributed_bytes == 0

    @pytest.mark.parametrize("va", [0x400FF0, 0x402000])
    def test_an_import_stub_outside_text_owns_no_text_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, va: int
    ) -> None:
        """The stubs of an ELF file are in .plt, before .text. Without a function list
        the last of them took all of .text, and the project read as 100% covered."""
        from bin_util import make_pe

        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x55" * 0x30))
        existing = {va: {"filename": "library_c.h", "module": "TEST", "kind": "LIBRARY"}}
        monkeypatch.setattr(
            rebrew.naming, "load_data", lambda cfg, **kw: ([], existing, {va: "library_c.h"})
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.library_identified == 1
        assert report.library_derived_bytes == 0
        assert report.matched_bytes == 0

    def test_sourced_library_excluded_from_function_counts(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        write_source(
            cfg.reversed_dir / "game.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid game(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            cfg.reversed_dir / "gzread.c",
            "/* ADDRESS: TEST 0x2000 */\nint gzread(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x2000": {"kind": "LIBRARY"}},
        )
        report = collect_status(cfg)
        assert report.total_functions == report.covered_functions == 1
        assert report.library_identified == 1
        assert sum(report.status_counts.values()) == 1

    def test_proven_bytes_not_counted_as_matched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Game-code PROVEN bytes differ from the target; a LIBRARY row is linked bytes."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {"filename": "a.c", "size": "100", "status": "EXACT", "module": "TEST"},
            0x2000: {"filename": "b.c", "size": "40", "status": "PROVEN", "module": "TEST"},
            0x3000: {
                "filename": "library_x.h",
                "size": "50",
                "status": "PROVEN",
                "module": "TEST",
                "kind": "LIBRARY",
            },
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, {0x1000: "a.c", 0x2000: "b.c", 0x3000: "library_x.h"}),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts == {"EXACT": 1, "PROVEN": 1}
        assert report.matched_bytes == 150
        assert report.library_identified == 1
        assert report.matched_pct == 50.0

    def test_switch_arm_inside_a_matched_function_does_not_cut_it(self, tmp_path: Path) -> None:
        """A matched function's bytes are its annotated SIZE (what verify
        compared).  Discovery split it at a switch arm (inventory 0x28 + a
        case.* entry inside); neither the split nor the arm may shrink it."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps(
                [
                    {"va": 0x1000, "size": 0x28, "ghidra_name": "f"},
                    {"va": 0x1028, "size": 0x20, "ghidra_name": "case.0x1000.3"},
                ]
            ),
            encoding="utf-8",
        )
        write_source(
            src / "f.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid f(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\nsize = 128\n',
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.total_functions == 1
        assert report.matched_bytes == 128

    @pytest.mark.parametrize(("annotated", "discovered"), [(16, 64), (64, 16)])
    def test_library_row_counts_its_complete_extent(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        annotated: int,
        discovered: int,
    ) -> None:
        """Neither truncated discovery nor a short annotation hides library bytes."""
        import rebrew.naming
        from rebrew.catalog.models import FunctionEntry

        cfg = _make_cfg(tmp_path)
        existing = {0x1000: {"filename": "library_x.h", "size": str(annotated), "kind": "LIBRARY"}}
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: (
                [FunctionEntry(va=0x1000, size=discovered)],
                existing,
                {0x1000: "x"},
            ),
        )
        assert collect_status(cfg).matched_bytes == 0x40  # type: ignore[arg-type]

    def test_classify_text_gaps(self) -> None:
        """Bytes outside every span split into alignment fill and the rest."""
        from rebrew.status import classify_text_gaps

        text = b"\x55\xc3" + b"\xcc\xcc" + b"\xff\x25\x04\x10" + b"\x90\x55\xc3"
        # Functions at +0 (2 bytes) and +9 (2 bytes); +8 is a 0x90 fill byte.
        assert classify_text_gaps(text, 0x1000, [(0x1000, 2), (0x1009, 2)]) == (3, 4)

    @pytest.mark.parametrize(
        ("body", "annotated", "named", "exported", "expected"),
        [
            (b"\x90" * 15, False, False, False, 2),
            (b"\xcc" * 15, False, False, False, 2),
            (b"\x90" * 14 + b"\xc3", False, False, False, 3),
            (b"\x90" * 15, True, False, False, 3),
            (b"\xcc" * 15, False, True, False, 3),
            (b"\xcc" * 15, False, False, True, 3),
        ],
    )
    def test_inventory_alignment_is_padding_not_pending_functions(
        self,
        tmp_path: Path,
        body: bytes,
        annotated: bool,
        named: bool,
        exported: bool,
        expected: int,
    ) -> None:
        from bin_util import make_pe

        from rebrew.naming import load_data

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\xc3" + body + b"\xc3"))
        cfg.reversed_dir.mkdir()
        candidate = 0x401001
        if exported:
            cfg.dll_exports = {candidate: "trap"}
        inventory = [
            {"va": 0x401000, "size": 1},
            {"va": candidate, "size": 15, "name": "trap" if named else f"fcn.{candidate:08x}"},
            {"va": 0x401010, "size": 1},
        ]
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps(inventory), encoding="utf-8"
        )
        if annotated:
            (cfg.reversed_dir / "trap.c").write_text(
                f"/* ADDRESS: TEST {candidate:#x} */\nvoid trap(void) {{}}\n", encoding="utf-8"
            )
        functions, _, _ = load_data(cfg)
        assert len(functions) == expected
        report = collect_status(cfg)
        assert report.total_functions == expected
        assert report.padding_bytes == (15 if expected == 2 else 0)
        assert report.unmatched_bytes == (2 if expected == 2 else 17)

    def test_matched_bytes_stop_at_next_function(self, tmp_path: Path) -> None:
        """An inventory entry that runs into the next function counts only its
        own bytes: the unmatched neighbour is not byte-matched."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        # The discoverer missed 0x1020 and reports 0x1000 spanning both.
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 0x40, "ghidra_name": "a"}]), encoding="utf-8"
        )
        write_source(
            src / "a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "b.c",
            "/* ADDRESS: TEST 0x1020 */\nvoid b(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1020": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\n["TEST.0x1020"]\nstatus = "STUB"\n',
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts == {"EXACT": 1, "STUB": 1}
        assert report.matched_bytes == 0x20

    def test_last_verify_names_library_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """verify compiles library-attributed functions; status must say how
        many of the last run's passes those are, or 279 reads against 257."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {"filename": "a.c", "size": "16", "status": "EXACT", "module": "TEST"},
            0x2000: {"filename": "library_x.h", "size": "16", "kind": "LIBRARY"},
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, dict.fromkeys(existing, "x")),
        )
        rows = {
            f"0x{va:08x}": {"status": "EXACT", "va": f"0x{va:08x}", "passed": True}
            for va in existing
        }
        (tmp_path / ".rebrew").mkdir()
        (tmp_path / ".rebrew" / "verify_cache.toml").write_text(
            cache_text({"version": 2, "target": "test", "entries": rows}), encoding="utf-8"
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.verify_info is not None
        v = report.verify_info
        assert (v.passed, v.library_passed, v.library_total) == (2, 1, 1)
        assert report.to_dict()["last_verify"]["library_passed"] == 1
        assert report.to_dict()["last_verify"]["library_total"] == 1

    def test_inventory_entry_inside_a_function_is_not_counted(self, tmp_path: Path) -> None:
        """A discovered "function" inside an annotated one (a switch arm, a split
        body) is not a function: it is neither progress nor pending work, the
        same rule `rebrew todo` applies."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps(
                [
                    {"va": 0x1000, "size": 0x40, "ghidra_name": "f"},
                    {"va": 0x1020, "size": 0x20, "ghidra_name": "case.0x1000.3"},
                    {"va": 0x2000, "size": 0x20, "ghidra_name": "g"},
                ]
            ),
            encoding="utf-8",
        )
        write_source(
            src / "f.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid f(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "EXACT"\nsize = 64\n',
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.total_functions == 2  # f and the unstarted g; not the arm

    def test_library_size_spanning_a_neighbour_counts_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A library SIZE covering a whole .obj (the next function starts 8
        bytes in) must not count the neighbour's bytes a second time."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {"filename": "library_x.h", "size": "40", "kind": "LIBRARY"},
            0x1008: {"filename": "library_x.h", "size": "32", "kind": "LIBRARY"},
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, dict.fromkeys(existing, "library_x.h")),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.matched_bytes == 40

    def test_external_lib_rows_count_for_the_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A LIBRARY row whose module is one of the target's external_libs is the
        target's library code (guild-rebrew GOLDTL's 915 D3DX8 markers counted 0)."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        cfg.external_libs = {"LIBX": "libx.lib"}
        existing = {
            0x2000: {
                "filename": "library_x.h",
                "size": "50",
                "module": "LIBX",
                "kind": "LIBRARY",
            },
        }
        monkeypatch.setattr(
            rebrew.naming, "load_data", lambda cfg, **kw: ([], existing, {0x2000: "library_x.h"})
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.library_identified == 1

    @pytest.mark.parametrize(
        ("older", "current"), [("LIBC.SO", "libc.so.6"), ("LIBSTDC_6", "LIBSTDC++-6")]
    )
    @pytest.mark.parametrize("which", [0, 1])
    def test_both_names_of_a_library_are_one_module(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        older: str,
        current: str,
        which: int,
    ) -> None:
        """Versions up to 6.193.0 stored libc.so.6 as LIBC.SO; a project can have both."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        cfg.external_libs = {(older, current)[which]: "libc.a"}
        existing = {
            va: {"filename": "library_c.h", "size": "6", "module": module, "kind": "LIBRARY"}
            for va, module in ((0x2000, older), (0x2010, current), (0x2020, current))
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, dict.fromkeys(existing, "library_c.h")),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.library_identified == 3
        assert report.module_status == {current: {"LIBRARY": 3}}

    def test_library_rows_bucketed_in_module_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A LIBRARY row's leftover reversal STATUS never reaches the module table."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {"filename": "a.c", "size": "100", "status": "PROVEN", "module": "TEST"},
            0x2000: {
                "filename": "library_x.h",
                "size": "50",
                "status": "PROVEN",
                "module": "TEST",
                "kind": "LIBRARY",
            },
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, {0x1000: "a.c", 0x2000: "library_x.h"}),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.module_status["TEST"] == {"PROVEN": 1, "LIBRARY": 1}
        assert report.to_dict()["modules"]["TEST"]["PROVEN"] == 1

    def test_library_rows_identified_whatever_their_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A LIBRARY row is identified and its bytes are linked, whatever STATUS it carries."""
        import rebrew.naming

        cfg = _make_cfg(tmp_path)
        existing = {
            va: {
                "filename": "library_x.h",
                "size": "40",
                "module": "TEST",
                "kind": "LIBRARY",
                **({"status": status} if status else {}),
            }
            for va, status in ((0x1000, "EXACT"), (0x2000, "PROVEN"), (0x3000, ""))
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: ([], existing, dict.fromkeys(existing, "library_x.h")),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.library_identified == 3
        assert report.to_dict()["library_identified"] == 3
        assert report.matched_bytes == 120

    def test_verify_cache_loaded(self, tmp_path: Path) -> None:
        """Verify cache present → verify_info populated."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text("[]", encoding="utf-8")

        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        cache_data = {
            "version": 2,
            "target": "test",
            "entries": {
                "0x1000": {
                    "source_hash": "abc",
                    "mtime_ns": 0,
                    "status": "EXACT",
                    "va": "0x1000",
                    "size": 100,
                    "filepath": "a.c",
                    "name": "func_a",
                    "passed": True,
                },
                "0x2000": {
                    "source_hash": "def",
                    "mtime_ns": 0,
                    "status": "MISMATCH",
                    "va": "0x2000",
                    "size": 50,
                    "filepath": "b.c",
                    "name": "func_b",
                    "passed": False,
                },
            },
        }
        (cache_dir / "verify_cache.toml").write_text(cache_text(cache_data), encoding="utf-8")

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.verify_info is not None
        assert report.verify_info.passed == 1
        assert report.verify_info.failed == 1
        assert report.verify_info.total == 2

    def test_verify_cache_missing(self, tmp_path: Path) -> None:
        """No verify cache → verify_info is None."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text("[]", encoding="utf-8")

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.verify_info is None

    def test_verify_cache_null_result_is_skipped(self, tmp_path: Path) -> None:
        """A row without a verdict status is malformed; it must be skipped,
        not raise out of `rebrew status` (and `rebrew todo`, which shares
        this loader)."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text("[]", encoding="utf-8")
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "target": "test",
                    "entries": {"0x1000": {"result": None}},
                }
            ),
            encoding="utf-8",
        )

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.verify_info is not None
        assert report.verify_info.total == 0

    def test_corrupt_structure_json_degrades(self, tmp_path: Path) -> None:
        """A corrupt function_structure.json raises ValueError from the loader;
        collect_status must degrade to a zeroed report, not traceback."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text("[{broken", encoding="utf-8")

        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.total_functions == 0

    def test_sourced_function_without_a_verdict_is_stub(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_identity

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        (cfg.reversed_dir / "pending.c").write_text(
            "/* ADDRESS: TEST 0x1000 */\nvoid pending(void) {}\n"
        )
        record_function_identity(
            tmp_path,
            module="TEST",
            va=0x1000,
            file="src/pending.c",
            name="pending",
            symbol="_pending",
            kind="FUNCTION",
        )

        report = collect_status(cfg)
        assert report.total_functions == report.covered_functions == 1
        assert report.status_counts == {"STUB": 1}
        assert report.module_status == {"TEST": {"STUB": 1}}
        assert report.to_dict()["status"] == {"STUB": 1}

    def test_status_handles_annotated_vas_not_in_ghidra(self, tmp_path: Path) -> None:
        """When source annotations cover VAs that aren't in function_structure.json,
        total_functions must be the union so percentages stay <= 100%."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()

        # Ghidra knows only 2 functions
        funcs = [
            {"va": 0x1000, "size": 100, "ghidra_name": "func_a"},
            {"va": 0x2000, "size": 200, "ghidra_name": "func_b"},
        ]
        (src / "function_structure.json").write_text(json.dumps(funcs), encoding="utf-8")

        # Source tree has 4 annotated VAs: 2 inside Ghidra set, 2 outside it
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\n\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_b.c",
            "/* ADDRESS: TEST 0x2000 */\n\nvoid func_b(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x2000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_c.c",
            "/* ADDRESS: TEST 0x3000 */\n\nvoid func_c(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x3000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_d.c",
            "/* ADDRESS: TEST 0x4000 */\n\nvoid func_d(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x4000": {"kind": "FUNCTION"}},
        )

        report = collect_status(cfg)  # type: ignore[arg-type]

        # total must be the union (4), not just Ghidra's 2
        assert report.total_functions == 4
        assert report.covered_functions == 4

        from rebrew.utils import floor_pct

        # All percentages must be <= 100% (floor_pct, never round-up to 100.1)
        assert report.coverage_pct <= 100.0
        assert report.matched_pct <= 100.0
        for status, count in report.status_counts.items():
            pct = floor_pct(count, report.total_functions)
            assert pct <= 100.0, f"{status} pct {pct} > 100%"

    def test_verify_overrides_annotation_status(self, tmp_path: Path) -> None:
        """Verify results override optimistic annotation statuses."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()

        # 3 functions in structure
        funcs = [
            {"va": 0x1000, "size": 100, "ghidra_name": "func_a"},
            {"va": 0x2000, "size": 200, "ghidra_name": "func_b"},
            {"va": 0x3000, "size": 50, "ghidra_name": "func_c"},
        ]
        (src / "function_structure.json").write_text(json.dumps(funcs), encoding="utf-8")

        # func_a is RELOC via metadata (inline STATUS no longer parses);
        # func_b/func_c have no stored STATUS: STUB until the verify-cache
        # verdict below overlays them.
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_b.c",
            "/* ADDRESS: TEST 0x2000 */\nvoid func_b(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x2000": {"kind": "FUNCTION"}},
        )
        write_source(
            src / "func_c.c",
            "/* ADDRESS: TEST 0x3000 */\nvoid func_c(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x3000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "RELOC"\n["TEST.0x2000"]\nkind = "FUNCTION"\n["TEST.0x3000"]\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )

        # Cache: func_b NEAR_MATCHING, func_c COMPILE_ERROR. Their STUB status
        # is unearned, so cached verdicts decide; an earned RELOC would shield
        # func_c from COMPILE_ERROR.
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        cache_data = {
            "version": 2,
            "target": "test",
            "entries": {
                "0x1000": {
                    "source_hash": "a",
                    "filepath": "func_a.c",
                    "mtime_ns": 0,
                    "status": "RELOC",
                    "va": "0x1000",
                    "size": 100,
                    "passed": True,
                },
                "0x2000": {
                    "source_hash": "b",
                    "filepath": "func_b.c",
                    "mtime_ns": 0,
                    "status": "NEAR_MATCHING",
                    "va": "0x2000",
                    "size": 200,
                    "passed": False,
                },
                "0x3000": {
                    "source_hash": "c",
                    "filepath": "func_c.c",
                    "mtime_ns": 0,
                    "status": "COMPILE_ERROR",
                    "va": "0x3000",
                    "size": 50,
                    "passed": False,
                },
            },
        }
        (cache_dir / "verify_cache.toml").write_text(cache_text(cache_data), encoding="utf-8")

        report = collect_status(cfg)  # type: ignore[arg-type]
        # Only func_a should count as RELOC; b and c overridden by verify
        assert report.status_counts.get("RELOC") == 1
        assert report.status_counts.get("NEAR_MATCHING") == 1
        assert report.status_counts.get("COMPILE_ERROR") == 1
        from rebrew.utils import floor_pct

        # matched_pct should reflect only the 1 actual RELOC out of 3
        # (floor_pct: 2/3 is 66.6, not round()'s 66.7)
        assert report.matched_pct == floor_pct(1, 3)
        # The effective-status overlay is surfaced, not emergent.
        assert report.verify_overrides == 2  # func_b, func_c
        assert report.verify_missing_size == 0
        d = report.to_dict()
        assert d["verify_cache"] == {"overrides": 2, "missing_size": 0, "effective_matches": 0}

    def test_skip_status_not_overridden_by_verify_cache(self, tmp_path: Path) -> None:
        """User-parked SKIP wins over a stale verify-cache NEAR_MATCHING."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "parked"}]),
            encoding="utf-8",
        )
        write_source(
            src / "parked.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid parked(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nstatus = "SKIP"\n',
            encoding="utf-8",
        )
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "target": "test",
                    "entries": {
                        "0x1000": {
                            "source_hash": "a",
                            "filepath": "parked.c",
                            "mtime_ns": 0,
                            "status": "NEAR_MATCHING",
                            "va": "0x1000",
                            "size": 100,
                            "passed": False,
                            "match_percent": 80.0,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts.get("SKIP") == 1
        assert report.status_counts.get("NEAR_MATCHING", 0) == 0
        assert report.verify_overrides == 0

    def test_missing_size_overlay_surfaced(self, tmp_path: Path) -> None:
        """MISSING_SIZE overlays an unearned annotation as its own bucket;
        an earned EXACT is shielded from it by the same guard that keeps
        should_promote_status from demoting earned work to MISSING_SIZE."""
        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]),
            encoding="utf-8",
        )
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        # The annotation starts unearned (no stored STATUS): the cached
        # MISSING_SIZE is the whole verdict, so it surfaces in its bucket.
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "target": "test",
                    "entries": {
                        "0x1000": {
                            "source_hash": "a",
                            "filepath": "func_a.c",
                            "mtime_ns": 0,
                            "status": "MISSING_SIZE",
                            "va": "0x1000",
                            "size": 0,
                            "passed": False,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts.get("MISSING_SIZE") == 1
        assert report.verify_overrides == 1
        assert report.verify_missing_size == 1
        d = report.to_dict()
        assert d["verify_cache"] == {"overrides": 1, "missing_size": 1, "effective_matches": 0}


# ---------------------------------------------------------------------------
# Verify-cache helpers
# ---------------------------------------------------------------------------


class TestVerifyCacheHelpers:
    def test_metadata_edit_marks_summary_stale_without_rescanning_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        from rebrew.metadata.functions import update_field
        from rebrew.status.collect import load_verify_info

        self._write_cache(
            tmp_path,
            {"version": 2, "target": "T", "entries": {"0x1": {"status": "EXACT", "passed": True}}},
        )
        cfg = self._cfg(tmp_path)
        info = load_verify_info(cfg, sources=[])
        assert info is not None and not info.stale
        assert (info.passed, info.failed, info.total) == (1, 0, 1)
        update_field(tmp_path, 0x1, "cflags", "/Od", "T")
        cache_mtime = (tmp_path / ".rebrew" / "verify_cache.toml").stat().st_mtime_ns
        os.utime(tmp_path / "rebrew-functions.toml", ns=(cache_mtime + 1, cache_mtime + 1))

        def no_rescan(*args: Any, **kwargs: Any) -> list[Path]:
            raise AssertionError("status already supplied its source scan")

        monkeypatch.setattr("rebrew.status.collect.iter_sources", no_rescan)
        info = load_verify_info(cfg, sources=[])
        # Stale keeps cached verdicts readable; dropping entries (or
        # returning None) would pass a bare ``is not None and stale`` check.
        assert info is not None and info.stale
        assert (info.passed, info.failed, info.total) == (1, 0, 1)

    def test_source_rewrite_with_restored_mtime_marks_summary_stale(self, tmp_path: Path) -> None:
        """Change time, not only mtime, decides whether the summary is current."""
        import os

        from rebrew.status.collect import load_verify_info

        src = tmp_path / "func.c"
        src.write_text("int f(void) { return 0; }\n", encoding="utf-8")
        before = src.stat()
        self._write_cache(
            tmp_path,
            {"version": 2, "target": "T", "entries": {"0x1": {"status": "EXACT", "passed": True}}},
        )
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        # The cache was written after the source; move its mtime behind the
        # rewrite so only ctime can reveal that the source changed.
        cache_mtime = cache_path.stat().st_mtime_ns - 1_000_000_000
        os.utime(cache_path, ns=(cache_mtime, cache_mtime))
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        os.utime(src, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = src.stat()
        assert after.st_mtime_ns == before.st_mtime_ns
        assert after.st_ctime_ns > cache_mtime
        info = load_verify_info(self._cfg(tmp_path), sources=[src])
        assert info is not None and info.stale

    def _cfg(self, tmp_path: Path) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(
            root=tmp_path,
            target_name="T",
            reversed_dir=tmp_path,
            target_binary=tmp_path / "x.dll",
            metadata_dir=tmp_path,
            source_ext=".c",
        )

    def _write_cache(self, tmp_path: Path, payload: object) -> None:
        """Write a cache document, or literal text for a malformed one.

        A string is written verbatim: a TOML document always parses to a
        table, so the reader's corrupt-input cases have to state the bytes
        they want it to meet rather than go through the store's serializer.
        """
        d = tmp_path / ".rebrew"
        d.mkdir(exist_ok=True)
        text = payload if isinstance(payload, str) else cache_text(payload)  # type: ignore[arg-type]
        (d / "verify_cache.toml").write_text(text, encoding="utf-8")

    def test_verify_info_missing_file(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_info_corrupt_json(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        self._write_cache(tmp_path, "{not json")
        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_info_wrong_version(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        self._write_cache(tmp_path, {"version": 99, "entries": {"0x1": {}}})
        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_info_empty_entries(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        self._write_cache(tmp_path, {"version": 2, "entries": {}})
        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_info_counts(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "entries": {
                    "0x1": {"status": "EXACT", "passed": True},
                    "0x2": {"status": "STUB", "passed": False},
                    "0x3": "not-a-dict",  # skipped
                },
            },
        )
        info = load_verify_info(self._cfg(tmp_path))
        assert info is not None
        assert info.passed == 1
        assert info.failed == 1
        assert info.total == 2
        # Cache mtime is an explicit UTC instant, not local wall time, so a
        # host in a non-UTC TZ cannot misread the age, and the field stays
        # parseable by datetime.fromisoformat for JSON consumers.
        assert datetime.fromisoformat(info.timestamp).utcoffset() == timedelta(0)

    def test_verify_info_unstattable_cache_is_reported_stale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A cache that parsed but cannot be stat-ed reads as stale, not current."""
        from rebrew.status.collect import load_verify_info

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "entries": {"0x1": {"status": "EXACT", "passed": True}},
            },
        )
        real_stat = Path.stat
        # The loader's own read stats the file first, so fail only the SECOND
        # stat: the mtime probe under test, reached after the document parsed.
        state = {"seen": False}

        def _stat(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "verify_cache.toml":
                if state["seen"]:
                    raise PermissionError(13, "Permission denied", str(self))
                state["seen"] = True
            return real_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", _stat)
        info = load_verify_info(self._cfg(tmp_path))
        assert info is not None
        assert info.passed == 1
        assert info.timestamp == ""
        assert info.stale is True

    def test_verify_statuses_hex_and_decimal(self, tmp_path: Path) -> None:
        from rebrew.status import load_verify_statuses

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "entries": {
                    "0x1000": {
                        "status": "EXACT",
                    },
                    "zzz": {
                        "status": "EXACT",
                    },  # bad VA skipped
                    "4097": {
                        "status": "STUB",
                    },  # non-hex key skipped
                    "0x2000": {},  # no status skipped
                },
            },
        )
        statuses = load_verify_statuses(self._cfg(tmp_path))
        assert statuses == {0x1000: "EXACT"}

    @pytest.mark.parametrize("status", [5, ["EXACT"], True])
    def test_non_string_cached_status_is_skipped(self, tmp_path: Path, status: object) -> None:
        """``effective_status`` strips the cached status; a hand-edited
        non-string raised AttributeError out of ``rebrew status`` and ``todo``."""
        from rebrew.status import load_verify_details

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "entries": {"0x1": {"status": status}, "0x2": {"status": "EXACT"}},
            },
        )
        assert load_verify_details(self._cfg(tmp_path)) == {0x2: ("EXACT", False)}

    def test_verify_readers_follow_cache_version(self, tmp_path: Path, monkeypatch) -> None:
        """Both readers validate against CACHE_VERSION, not a baked-in literal."""
        import rebrew.verify.cache as vc
        from rebrew.status.collect import load_verify_details, load_verify_info

        monkeypatch.setattr(vc, "CACHE_VERSION", 99)
        self._write_cache(
            tmp_path,
            {"version": 99, "target": "T", "entries": {"0x1": {"status": "EXACT", "passed": True}}},
        )
        assert load_verify_info(self._cfg(tmp_path)) is not None
        assert load_verify_details(self._cfg(tmp_path)) == {0x1: ("EXACT", False)}

    def test_verify_readers_share_one_validated_read(self, tmp_path: Path) -> None:
        """A caller-supplied document feeds both readers without re-reading."""
        from rebrew.status.collect import load_cache_raw, load_verify_details, load_verify_info

        self._write_cache(
            tmp_path,
            {"version": 2, "target": "T", "entries": {"0x1": {"status": "EXACT", "passed": True}}},
        )
        raw = load_cache_raw(self._cfg(tmp_path))
        assert raw is not None
        assert load_verify_details(self._cfg(tmp_path), raw) == {0x1: ("EXACT", False)}
        assert load_verify_info(self._cfg(tmp_path), frozenset(), raw) is not None

    def test_verify_info_wrong_target_ignored(self, tmp_path: Path) -> None:
        """A cache written for another target must not be presented as ours."""
        from rebrew.status.collect import load_verify_info

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "OTHER",
                "entries": {
                    "0x1": {
                        "passed": True,
                    }
                },
            },
        )
        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_statuses_wrong_target_ignored(self, tmp_path: Path) -> None:
        from rebrew.status import load_verify_statuses

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "OTHER",
                "entries": {
                    "0x1": {
                        "status": "EXACT",
                    }
                },
            },
        )
        assert load_verify_statuses(self._cfg(tmp_path)) == {}

    def test_verify_info_stale_binary_id_ignored(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_verify_info

        bin_file = tmp_path / "x.dll"
        bin_file.write_bytes(b"MZ1")
        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "binary_id": "outdated_binary_digest",
                "entries": {"0x1": {"status": "EXACT", "passed": True}},
            },
        )
        cfg = self._cfg(tmp_path)
        cfg.target_binary = bin_file
        assert load_verify_info(cfg) is None

    def test_verify_statuses_stale_binary_id_ignored(self, tmp_path: Path) -> None:
        from rebrew.status import load_verify_statuses

        bin_file = tmp_path / "x.dll"
        bin_file.write_bytes(b"MZ1")
        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "binary_id": "outdated_binary_digest",
                "entries": {"0x1": {"status": "EXACT"}},
            },
        )
        cfg = self._cfg(tmp_path)
        cfg.target_binary = bin_file
        assert load_verify_statuses(cfg) == {}

    def test_verify_info_null_result_skipped_not_failed(self, tmp_path: Path) -> None:
        """Rows without a verdict status are skipped, never counted as failures."""
        from rebrew.status.collect import load_verify_info

        self._write_cache(
            tmp_path,
            {
                "version": 2,
                "target": "T",
                "entries": {
                    "0x1": {"result": None},  # skipped (no status)
                    "0x2": {"status": "COMPILE_ERROR"},  # real failure
                    "0x3": {"passed": False},  # skipped (no status)
                },
            },
        )
        info = load_verify_info(self._cfg(tmp_path))
        assert info is not None
        assert info.passed == 0
        assert info.failed == 1
        assert info.total == 1

    def test_verify_info_entries_list_no_crash(self, tmp_path: Path) -> None:
        """A malformed cache whose entries is a list is treated as absent."""
        from rebrew.status.collect import load_verify_info

        self._write_cache(tmp_path, {"version": 2, "target": "T", "entries": ["0x1", "0x2"]})
        assert load_verify_info(self._cfg(tmp_path)) is None

    def test_verify_statuses_entries_list_no_crash(self, tmp_path: Path) -> None:
        from rebrew.status import load_verify_statuses

        self._write_cache(tmp_path, {"version": 2, "target": "T", "entries": ["0x1"]})
        assert load_verify_statuses(self._cfg(tmp_path)) == {}

    def test_verify_statuses_missing_file(self, tmp_path: Path) -> None:
        from rebrew.status import load_verify_statuses

        assert load_verify_statuses(self._cfg(tmp_path)) == {}

    def test_compute_text_size_missing_binary(self, tmp_path: Path) -> None:
        from rebrew.status.collect import compute_text_size

        assert compute_text_size(self._cfg(tmp_path)) == 0

    def test_compute_text_size_available(self, tmp_path: Path, monkeypatch: object) -> None:
        from rebrew.status.collect import compute_text_size

        (tmp_path / "x.dll").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.binary.sections.get_text_section_size", lambda _p, **_kw: 0x1234
        )
        assert compute_text_size(self._cfg(tmp_path)) == 0x1234


class TestStatusBranches:
    @pytest.mark.parametrize("cache_text", ["{broken", "[1, 2]\n"])
    def test_verify_statuses_unreadable_cache(self, tmp_path: Path, cache_text: str) -> None:
        from rebrew.status import load_verify_statuses

        cache = tmp_path / ".rebrew"
        cache.mkdir()
        (cache / "verify_cache.toml").write_text(cache_text, encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        assert load_verify_statuses(cfg) == {}  # type: ignore[arg-type]

    def test_verify_statuses_non_dict_entry_skipped(self, tmp_path: Path) -> None:

        from rebrew.status import load_verify_statuses

        cache = tmp_path / ".rebrew"
        cache.mkdir()
        (cache / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "target": "T",
                    "entries": {
                        "0x1000": "junk",
                        "0x2000": {
                            "status": "EXACT",
                        },
                        "0x3000": {},  # no status → skipped
                    },
                }
            ),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(root=tmp_path, target_name="T")
        statuses = load_verify_statuses(cfg)  # type: ignore[arg-type]
        assert statuses == {0x2000: "EXACT"}

    def test_compute_text_size_import_error(self, tmp_path: Path, monkeypatch: object) -> None:
        from rebrew.status.collect import compute_text_size

        cfg = SimpleNamespace(target_binary=tmp_path / "fake.dll")
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 4)

        def _boom(*a: object, **k: object) -> object:
            raise ValueError("bad binary")

        monkeypatch.setattr("rebrew.binary.sections.get_text_section_size", _boom)
        assert compute_text_size(cfg) == 0  # type: ignore[arg-type]

    def test_collect_status_load_data_error_returns_zeroed(
        self, tmp_path: Path, monkeypatch: object
    ) -> None:
        from rebrew.status import collect_status

        cfg = SimpleNamespace(
            target_name="SERVER",
            target_binary=tmp_path / "fake.dll",
            arch="x86",
            reversed_dir=tmp_path / "src",
            root=tmp_path,
            source_ext=".c",
        )

        def _boom(*a: object, **k: object) -> object:
            raise OSError("no data")

        monkeypatch.setattr("rebrew.naming.load_data", _boom)
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.total_functions == 0
        assert report.covered_functions == 0
        assert report.status_counts == {}


class TestStatusCli:
    def test_json_output(self, tmp_path: Path, monkeypatch: object) -> None:

        from typer.testing import CliRunner

        from rebrew.status import StatusReport
        from rebrew.status.cli import app

        cfg = SimpleNamespace(
            root=tmp_path,
            target_name="SERVER",
            target_binary=tmp_path / "fake.dll",
            arch="x86",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.status.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.status.cli.collect_status",
            lambda cfg: StatusReport(target="SERVER", binary="fake.dll", arch="x86"),
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["target"] == "SERVER"

    def test_creates_the_include_closure_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.compiler.cache import header_dependency_hash
        from rebrew.status import StatusReport
        from rebrew.status.cli import app

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "x.h").write_text("int x;\n", encoding="utf-8")
        cfg = SimpleNamespace(
            root=tmp_path,
            target_name="SERVER",
            target_binary=tmp_path / "missing.dll",
            reversed_dir=tmp_path / "src",
        )

        def _collect(_cfg: Any) -> StatusReport:
            header_dependency_hash('#include "x.h"\n', str(tmp_path / "src"), [])
            return StatusReport(target="SERVER", binary="missing.dll", arch="x86")

        monkeypatch.setattr("rebrew.status.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.status.cli.collect_status", _collect)
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        assert (tmp_path / ".rebrew" / "include-closures.json").is_file()


class TestRenderTerminal:
    def _report(self, **kw: object) -> StatusReport:
        base: dict = {
            "target": "SERVER",
            "binary": "server.dll",
            "arch": "x86",
            "total_functions": 10,
            "covered_functions": 6,
            "source_files": 3,
            "status_counts": {
                "EXACT": 4,
                "RELOC": 1,
                "PROVEN": 1,
                "NEAR_MATCHING": 1,
                "STUB": 3,
            },
            "matched_bytes": 512,
            "total_text_bytes": 1024,
            "verify_info": VerifyInfo(timestamp="2026-08-07 06:00", passed=5, failed=1, total=6),
        }
        base.update(kw)
        return StatusReport(**base)

    def _capture(self, monkeypatch: pytest.MonkeyPatch) -> object:
        from io import StringIO

        from rich.console import Console

        import rebrew.status.render as status_mod

        buf = StringIO()
        monkeypatch.setattr(
            status_mod,
            "console",
            Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False),
        )
        return buf

    def test_full_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(self._report())
        out = buf.getvalue()
        assert "SERVER" in out
        assert "server.dll" in out
        assert "EXACT" in out
        assert "Last verify  5 of 6 matched, 1 failed" in out
        assert "3 source files" in out

    def test_binary_and_store_text_is_printed_not_read_as_markup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Section names come from the reference binary, the binary name and status
        spellings from the project: printed as text (D-engines10-1010)."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(
            self._report(
                target="[i]T[/i]",
                binary="original/[i]B.dll",
                status_counts={"[i]Z[/i]": 1},
                file_total_bytes=10,
                file_matched_bytes=5,
                file_sections={"[i]S[/i]": {"matched_bytes": 5, "total_bytes": 10}},
                data_unchecked=1,
                data_sections={"[i]D[/i]": {"verified": 0, "drift": 0, "unchecked": 1}},
            )
        )
        out = buf.getvalue()
        for literal in ("[i]T[/i]", "[i]B.dll", "[i]Z[/i]", "[i]S[/i]", "[i]D[/i]"):
            assert literal in out

    def test_headline_is_byte_matched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """One progress percentage: the .text share, pictured by the bar.
        Function progress is a count. PROVEN has its own line."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(self._report())
        out = buf.getvalue()
        assert "50.0% of virtual .text" in out
        assert "512 B / 1,024 B" in out
        assert "10 functions: 5 matched, 6 with source, 4 without source" in out
        assert "Count %" in out
        assert "(60.0%)" not in out
        assert "(50.0%)" not in out
        assert out.count("50.0% of virtual .text") == 1
        assert "1 PROVEN  behaves the same, but its bytes still differ" in out
        assert "blocked" not in out
        assert "reversed" not in out
        assert "Coverage" not in out

    def test_naked_line_is_a_function_count(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Naked reconstructions are a function count under the code account."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        report = self._report(naked_matched=2, naked_bytes=40)
        render_terminal(report)
        out = buf.getvalue()
        assert "3 of 10 functions decompiled" in out
        assert "2 more (40 B) match as inline assembly" in out
        assert "still need C bodies" in " ".join(out.split())
        assert "% decompiled" not in out
        assert report.decompiled_pct == 30.0

    def test_function_percent_is_not_a_second_headline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A project whose function share and byte share differ prints the
        byte share only. The function ratio stays a count."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(
            self._report(
                total_functions=341,
                covered_functions=262,
                status_counts={"EXACT": 22, "RELOC": 239, "COMPILE_ERROR": 1},
                status_bytes={
                    "EXACT": 1_436,
                    "RELOC": 76_271,
                    "COMPILE_ERROR": 0,
                    "LIBRARY": 61_143,
                    "NO_SOURCE": 757,
                },
                library_identified=314,
                matched_bytes=138_850,
                padding_bytes=1_740,
                unattributed_bytes=35,
                total_text_bytes=141_382,
            )
        )
        out = buf.getvalue()
        assert "99.4% of virtual .text" in out
        assert out.count("99.4% of virtual .text") == 1
        assert "140,590 B / 141,382 B" in out
        assert "341 functions: 261 matched, 262 with source, 79 without source" in out
        assert "314 library functions, counted in the share above" in out
        assert ".text %" not in out
        assert "Count %" not in out
        assert "76.8%" not in out
        assert "RELOC: same instructions, addresses not compared." in out
        library = next(
            line for line in out.splitlines() if line.replace("│", "").split()[:1] == ["LIBRARY"]
        )
        assert library.replace("│", "").split()[:3] == ["LIBRARY", "314", "61,143"]
        no_source = next(line for line in out.splitlines() if "NO_SOURCE" in line)
        assert no_source.replace("│", "").split()[:3] == ["NO_SOURCE", "79", "757"]
        for status, count, size in (
            ("EXACT", "22", "1,436"),
            ("RELOC", "239", "76,271"),
            ("COMPILE_ERROR", "1", "0"),
            ("PADDING", "", "1,740"),
            ("NO_FUNCTION", "", "35"),
        ):
            row = next(
                line
                for line in out.splitlines()
                if line.replace("│", "").split()[: len(status.split()) + bool(count)]
                == status.split() + ([count] if count else [])
            )
            cells = row.replace("│", "").split()
            assert cells[: len(status.split()) + bool(count) + 1] == (
                status.split() + ([count] if count else []) + [size]
            )

    def test_data_block_sits_with_functions(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Data is a block of its own: verified count, verdicts, sections.
        It does not add a second progress percentage."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        report = self._report()
        report.data_verified = 2
        report.data_unchecked = 2
        report.data_verified_bytes = 100
        report.data_total_bytes = 200
        report.data_sections = {
            ".rdata": {"verified": 0, "drift": 0, "unchecked": 1},
            ".data": {"verified": 2, "drift": 0, "unchecked": 1},
        }
        render_terminal(report)
        out = buf.getvalue()
        assert "50.0% of .data and .rdata verified" in out
        assert "100 B / 200 B" in out
        assert "2 of 4 symbols verified" in out
        assert "VERIFIED" in out
        assert "UNCHECKED" in out
        assert "DRIFT" not in out
        data_row = next(
            line
            for line in out.splitlines()
            if line.replace("│", "").split()[:5] == [".data", "2", "0", "1", "3"]
        )
        rdata_row = next(
            line
            for line in out.splitlines()
            if line.replace("│", "").split()[:5] == [".rdata", "0", "0", "1", "1"]
        )
        assert data_row.replace("│", "").split() == [".data", "2", "0", "1", "3"]
        assert rdata_row.replace("│", "").split() == [".rdata", "0", "0", "1", "1"]
        # .data before .rdata, the section order, not alphabetical.
        assert out.index(".data") < out.index(".rdata")
        assert "50.0% of virtual .text" in out

    def test_data_overlap_warning_identifies_byte_verdicts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        report = self._report()
        report.data_verified = 2
        report.data_verified_bytes = 100
        report.data_total_bytes = 200
        report.data_conflicting_verified_bytes = 12
        render_terminal(report)
        assert "12 B are both VERIFIED and DRIFT or UNCHECKED" in buf.getvalue()

    def test_status_rows_add_up_to_the_total(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Functions with no source get their own row, so the table sums to the
        headline total (259 + 4 + 20 = 283, not 263 of 283 unexplained)."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(
            self._report(
                total_functions=10,
                covered_functions=6,
                status_counts={"EXACT": 4, "NEAR_MATCHING": 2},
            )
        )
        out = buf.getvalue()
        assert "NO_SOURCE" in out
        row = next(line for line in out.splitlines() if "NO_SOURCE" in line)
        assert " 4 " in row

    def test_no_proven_line_without_proven(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(self._report(status_counts={"EXACT": 4, "STUB": 6}))
        out = buf.getvalue()
        assert "bytes still differ" not in out
        assert "blocked" not in out
        assert "Next: rebrew todo" in out

    def test_the_reloc_note_needs_a_reloc_row(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        for status, noted in (("RELOC", True), ("EXACT", False)):
            buf = self._capture(monkeypatch)
            render_terminal(
                self._report(
                    status_counts={status: 1},
                    status_bytes={status: 10},
                    matched_bytes=10,
                    total_text_bytes=20,
                )
            )
            assert ("addresses not compared" in buf.getvalue()) is noted

    def test_empty_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(StatusReport(target="X"))  # zeroed → no divide-by-zero
        out = buf.getvalue()
        assert "X" in out
        assert "0 of 0" not in out
        # Zero functions is a dead end for todo (nothing to list), so the
        # pointer names the command that creates the first bindings. The
        # non-empty branch keeps its todo pointer instead.
        assert "No functions yet" in out
        assert "rebrew intake" in out
        assert "rebrew todo" not in out

    def test_empty_report_with_load_error_keeps_only_the_cause(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed inventory read is unmeasured, not empty: intake would
        onboard a target whose counts were never read."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(StatusReport(target="X", load_error="bad toml"))
        out = buf.getvalue()
        assert "The function list did not load" in out
        assert "0 of 0" not in out
        assert "bad toml" in out
        assert "No functions yet" not in out
        assert "rebrew intake" not in out

    def test_other_statuses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        report = self._report(status_counts={"EXACT": 2, "COMPILE_ERROR": 3, "SIZE_MISMATCH": 1})
        render_terminal(report)
        out = buf.getvalue()
        assert "COMPILE_ERROR" in out
        assert "SIZE_MISMATCH" in out

    def test_no_verify_info(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(self._report(verify_info=None))
        out = buf.getvalue()
        assert "Last verify" not in out
        assert "SERVER" in out

    def test_no_inline_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(self._report())
        out = buf.getvalue()
        assert "SERVER" in out
        # Warning only emitted when inline_metadata_warning > 0.
        assert "inline STATUS" not in out

    def test_linked_file_and_code_account_stay_distinct(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The file percentage and the code account name different denominators."""
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(
            self._report(
                file_matched_bytes=267_806,
                file_total_bytes=286_720,
                file_built="build/server.dll",
                file_sections={
                    ".text": {"matched_bytes": 141_266, "total_bytes": 143_360},
                    ".reloc": {"matched_bytes": 53_248, "total_bytes": 69_632},
                },
                total_text_bytes=141_382,
                status_bytes={"EXACT": 1_436, "RELOC": 75_380, "NO_SOURCE": 20_894},
                status_counts={"EXACT": 22, "RELOC": 238},
                total_functions=309,
                covered_functions=260,
                matched_bytes=76_816,
                padding_bytes=2_489,
                unattributed_bytes=828,
            )
        )
        out = buf.getvalue()
        assert "Linked file: 93.4% equal at the same offset" in out
        assert "267,806 B / 286,720 B" in out
        assert "Code account  56.0% of virtual .text" in out
        assert "79,305 B / 141,382 B" in out
        assert ".text on disk is 143,360 B, including file alignment." in out
        assert "Code accounting uses the virtual size, 141,382 B." in out
        assert "Largest gap: 16,384 B in .reloc." in out
        assert "309 functions: 260 matched, 49 without source" in out
        assert "260 with source" not in out
        assert "Content anywhere" not in out
        reloc = next(
            line for line in out.splitlines() if line.replace("│", "").split()[:1] == ["RELOC"]
        )
        assert "%" not in reloc

    def test_ne_content_overlap_has_its_own_denominator(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.status import render_terminal

        buf = self._capture(monkeypatch)
        render_terminal(
            self._report(
                file_matched_bytes=19_154,
                file_total_bytes=830_208,
                file_built="bin/main/HOLIDAY.EXE",
                file_content_bytes=528_733,
                file_reference_bytes=672_992,
                file_content_window=16,
            )
        )
        out = buf.getvalue()
        assert "Linked file: 2.3% equal at the same offset" in out
        assert "Content anywhere: 78.5%" in out
        assert "528,733 B / 672,992 B in runs of 16 bytes or more" in out
        assert "Reference bytes found at any offset in the image." in out


class TestCollectStatusSizeFallback:
    """matched_bytes must not collapse to 0 when function_structure.json is
    missing but annotation-metadata SIZE exists."""

    def test_size_fallback_without_ghidra_sizes(self, tmp_path: Path) -> None:
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        # EXACT function with metadata SIZE but NO function_structure.json.
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\n\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION", "size": 100}},
        )
        from rebrew.metadata.functions import update_source_status

        update_source_status(tmp_path, "EXACT", "TEST", 0x1000, clear_blockers=False)
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.status_counts.get("EXACT") == 1
        # Size came from the annotation metadata, not Ghidra.
        assert report.matched_bytes == 100

    def test_nonintegral_float_size_reads_as_unknown_not_truncated(self, tmp_path: Path) -> None:
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        # Hand-edited TOML size=12.9: bare int() truncated to 12 matched bytes.
        write_source(
            src / "func_a.c",
            "/* ADDRESS: TEST 0x1000 */\n\nvoid func_a(void) {}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["TEST.0x1000"]\nkind = "FUNCTION"\nsize = 12.9\nstatus = "EXACT"\n',
            encoding="utf-8",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.matched_bytes == 0

    def test_bool_inventory_size_does_not_count_as_one_matched_byte(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``True`` is an int subclass; inventory size True must not store 1 byte."""
        import rebrew.naming
        from rebrew.catalog.models import FunctionEntry

        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {"filename": "f.c", "size": "64", "kind": "FUNCTION", "status": "EXACT"}
        }
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: (
                [FunctionEntry(va=0x1000, size=True)],  # type: ignore[arg-type]
                existing,
                {},
            ),
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        # Annotation size 64 still counts when inventory extent is refused.
        assert report.matched_bytes == 64
        # A bare bool inventory with no annotation size must not invent 1 byte.
        monkeypatch.setattr(
            rebrew.naming,
            "load_data",
            lambda cfg, **kw: (
                [FunctionEntry(va=0x1000, size=True)],  # type: ignore[arg-type]
                {0x1000: {"filename": "f.c", "kind": "FUNCTION", "status": "EXACT"}},
                {},
            ),
        )
        assert collect_status(cfg).matched_bytes == 0  # type: ignore[arg-type]


class TestCopiedSpanIndex:
    def test_matches_linear_scan(self) -> None:
        from rebrew.status.collect import copied_span_index, span_is_copied

        copied = [(0x2000, 0x2100), (0x1000, 0x1080), (0x3000, 0x3200)]
        contains = copied_span_index(copied)
        for va, size in [
            (0x1000, 0x80),
            (0x1040, 0x40),
            (0x1040, 0x41),
            (0x1080, 0x10),
            (0x2000, 0x100),
            (0x9000, 0x10),
            (0x1000, 0),
        ]:
            assert contains(va, size) == span_is_copied(va, size, copied)

    def test_overlapping_ranges_require_containment_by_one_range(self) -> None:
        from rebrew.status.collect import copied_span_index, span_is_copied

        copied = [(0, 100), (50, 60), (80, 110), (200, 300)]
        contains = copied_span_index(copied)
        for va, size in [(10, 5), (55, 20), (45, 60), (95, 10), (250, 10), (150, 5)]:
            assert contains(va, size) == span_is_copied(va, size, copied)

    def test_empty(self) -> None:
        from rebrew.status.collect import copied_span_index

        assert not copied_span_index([])(0x1000, 0x10)


class TestDataByteCoverage:
    def test_cut_range_drops_a_copied_span(self) -> None:
        from rebrew.status.collect import cut_range

        assert cut_range([(0x1000, 0x2000)], 0x1800, 0x2000) == [(0x1000, 0x1800)]
        assert cut_range([(0x1000, 0x2000)], 0x1000, 0x1100) == [(0x1100, 0x2000)]
        assert cut_range([(0x1000, 0x2000)], 0x1400, 0x1600) == [
            (0x1000, 0x1400),
            (0x1600, 0x2000),
        ]

    def test_overlap_counts_once_and_clips_to_the_range(self) -> None:
        from rebrew.status import data_byte_coverage

        covered, total = data_byte_coverage(
            [(0, 40), (30, 50), (90, 120)],
            [(0, 100)],
        )
        assert total == 100
        assert covered == 60

    @pytest.mark.parametrize("base", [1000, 1 << 65])
    def test_one_section_clips_overlapping_spans_in_both_lanes(self, base: int) -> None:
        from rebrew.status import data_byte_coverage

        spans = [(base - 4, base + 1), (base + 3, base + 6), (base + 4, base + 9)]
        for claims in (spans, spans * 1500):
            assert data_byte_coverage(claims, [(base, base + 7)]) == (5, 7)
            assert data_byte_coverage(claims, [(base + 1, base)]) == (0, 0)

    def test_many_to_many_intersections_match_byte_sets(self) -> None:

        from rebrew.status import data_byte_coverage

        rng = random.Random(73)
        for _ in range(100):
            spans, ranges = (
                [(lo, lo + rng.randrange(-3, 10)) for lo in rng.choices(range(-40, 40), k=16)]
                for _ in range(2)
            )
            claimed = {i for start, end in spans for i in range(start, end)}
            available = {i for start, end in ranges for i in range(start, end)}
            assert data_byte_coverage(spans, ranges) == (len(claimed & available), len(available))

    @pytest.mark.parametrize("base", [0, 1 << 65])
    def test_dense_intersections_with_holes(self, base: int) -> None:
        from rebrew.status import data_byte_coverage

        spans = [(base, base + 24), (base + 20, base + 40)] * 2048
        ranges = [(base - 1, base + 10), (base + 24, base + 41)] * 2048
        assert data_byte_coverage(spans, ranges) == (26, 28)

    def test_empty_range(self) -> None:
        from rebrew.status import data_byte_coverage

        assert data_byte_coverage([(0, 10)], []) == (0, 0)

    def test_image_without_an_import_directory_keeps_its_ranges(self, tmp_path: Path) -> None:
        """A static link has no import directory, so nothing may be cut from 0."""
        from bin_util import append_pe_section, make_pe

        from rebrew.status.collect import initialized_data_ranges

        pe = append_pe_section(
            append_pe_section(make_pe(b"\xc3"), ".data", b"\x01" * 16), ".rdata", b"\x02" * 16
        )
        target = tmp_path / "static.exe"
        target.write_bytes(pe)

        ranges = initialized_data_ranges(_make_cfg(tmp_path, target_binary=target))  # type: ignore[arg-type]

        assert len(ranges) == 2
        assert all(hi > lo for lo, hi in ranges)

    def test_data_directory_of_a_non_pe_is_absent(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_model import BinaryInfo
        from rebrew.status.collect import pe_data_directory

        not_pe = BinaryInfo(path=tmp_path / "notes.bin", format="elf")

        assert pe_data_directory(not_pe, "IAT") == (0, 0)

    def test_bool_iat_size_does_not_invent_a_one_byte_cut(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``True`` as an IAT size must not cut a 1-byte postlink range."""
        from rebrew.formats.binary_model import BinaryInfo, SectionInfo
        from rebrew.status import collect as status_collect

        info = BinaryInfo(path=tmp_path / "t.exe", format="pe")
        info.sections[".rdata"] = SectionInfo(
            name=".rdata", va=0x2000, size=0x100, file_offset=0x200, raw_size=0x100
        )
        monkeypatch.setattr(
            status_collect,
            "pe_data_directory",
            lambda _info, name: (0x2000, True) if name == "IAT" else (0, 0),
        )
        assert status_collect.postlink_copied_ranges(_make_cfg(tmp_path), info=info) == []


class TestDataVerdicts:
    def test_counts_status_values(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x1000, "name", "g_a", "TEST")
        set_data_field(tmp_path, 0x1000, "section", ".data", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "VERIFIED", "TEST")
        set_data_field(tmp_path, 0x2000, "name", "g_b", "TEST")
        set_data_field(tmp_path, 0x2000, "section", ".data", "TEST")
        set_data_field(tmp_path, 0x2000, "status", "DRIFT", "TEST")
        set_data_field(tmp_path, 0x3000, "name", "g_c", "TEST")
        set_data_field(tmp_path, 0x3000, "section", ".bss", "TEST")
        report = collect_status(cfg)
        assert report.data_verified == 1
        assert report.data_drift == 1
        assert report.data_unchecked == 1
        assert report.to_dict()["data"] == {
            "exact": 0,
            "verified": 1,
            "displaced": 0,
            "drift": 1,
            "unchecked": 1,
            "total": 3,
            "sections": {
                ".data": {"verified": 1, "drift": 1, "unchecked": 0},
                ".bss": {"verified": 0, "drift": 0, "unchecked": 1},
            },
        }

    def test_placement_verdicts_count_inside_their_byte_buckets(self, tmp_path: Path) -> None:
        """EXACT is a verified symbol at its reference VA; DISPLACED is drift the bytes cannot see."""
        from rebrew.metadata.data import set_data_field
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        for va, status in ((0x1000, "EXACT"), (0x2000, "VERIFIED"), (0x3000, "DISPLACED")):
            set_data_field(tmp_path, va, "name", f"g_{va:x}", "TEST")
            set_data_field(tmp_path, va, "section", ".bss", "TEST")
            set_data_field(tmp_path, va, "status", status, "TEST")
        data = collect_status(cfg).to_dict()["data"]
        assert (data["exact"], data["verified"], data["displaced"], data["drift"]) == (1, 2, 1, 1)
        assert data["total"] == 3

    def test_other_target_data_is_not_counted(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path, target_modules={"TEST", "GOLD"})
        set_data_field(tmp_path, 0x1000, "name", "g_ours", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "VERIFIED", "TEST")
        set_data_field(tmp_path, 0x401000, "name", "g_client", "GOLD")
        set_data_field(tmp_path, 0x401000, "status", "VERIFIED", "GOLD")
        set_data_field(tmp_path, 0x2000, "name", "g_crt", "MSVCRT")
        set_data_field(tmp_path, 0x2000, "status", "DRIFT", "MSVCRT")
        report = collect_status(cfg)
        assert report.data_verified == 1
        assert report.data_drift == 1
        assert report.data_unchecked == 0

    def test_postlink_copied_row_is_not_counted(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x1000, "name", "g_game", "TEST")
        set_data_field(tmp_path, 0x1000, "section", ".data", "TEST")
        set_data_field(tmp_path, 0x1000, "size", "4", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "VERIFIED", "TEST")
        set_data_field(tmp_path, 0x2000, "name", "g_iat", "TEST")
        set_data_field(tmp_path, 0x2000, "section", ".idata", "TEST")
        set_data_field(tmp_path, 0x2000, "size", "4", "TEST")
        set_data_field(tmp_path, 0x2000, "status", "DRIFT", "TEST")
        monkeypatch.setattr(
            "rebrew.status.collect.postlink_copied_ranges",
            lambda _cfg, _info=None: [(0x2000, 0x2010)],
        )
        report = collect_status(cfg)
        assert report.data_verified == 1
        assert report.data_drift == 0
        assert ".idata" not in report.data_sections


class TestEffectiveMatches:
    def test_effective_flag_counted(self, tmp_path: Path, monkeypatch) -> None:
        import json

        from rebrew.status import collect_status

        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "func_a"}]),
            encoding="utf-8",
        )
        write_source(
            src / "f.c",
            "/* ADDRESS: TEST 0x1000 */\n\nint f(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        cache = {
            "target": "test",
            "version": 2,
            "entries": {
                "0x00001000": {
                    "status": "NEAR_MATCHING",
                    "effective_match": True,
                }
            },
        }
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "verify_cache.toml").write_text(cache_text(cache), encoding="utf-8")
        report = collect_status(cfg)
        assert report.effective_matches == 1
        assert report.to_dict()["verify_cache"]["effective_matches"] == 1


class TestRenderTerminalBarClamping:
    def test_matched_overflow_clamps_the_bar(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """150 matched of 100 is 150%: the 40-cell bar must stay 40 cells.

        ``"█" * n`` does not raise for n > 40, so a render that merely
        returns is not evidence the overflow was clamped.
        """
        from rebrew.status import StatusReport, render_terminal

        buf = TestRenderTerminal()._capture(monkeypatch)
        report = StatusReport(
            target="test",
            binary="test.exe",
            arch="x86_32",
            total_functions=100,
            covered_functions=100,
            status_counts={"EXACT": 150},
            module_status={},
        )
        render_terminal(report)
        out = buf.getvalue()
        assert "150 of 100 functions matched (150.0%)" in out
        bar = next(
            "".join(ch for ch in line if ch in "█░")
            for line in out.splitlines()
            if "█" in line or "░" in line
        )
        assert bar.count("█") == 40
        assert "░" not in bar

    def test_function_bar_matches_the_matched_count(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """With no .text size the bar is matched/total, not covered/total.

        2 EXACT of 10 functions is 20%: 8 filled cells and 32 empty. A bar
        of the 10 covered functions would be solid.
        """
        from rebrew.status import StatusReport, render_terminal

        buf = TestRenderTerminal()._capture(monkeypatch)
        render_terminal(
            StatusReport(
                target="test",
                binary="test.exe",
                total_functions=10,
                covered_functions=10,
                total_text_bytes=0,
                status_counts={"EXACT": 2},
            )
        )
        out = buf.getvalue()
        assert "2 of 10 functions matched (20.0%)" in out
        bar = next(
            "".join(ch for ch in line if ch in "█░")
            for line in out.splitlines()
            if "█" in line or "░" in line
        )
        assert bar == "█" * 8 + "░" * 32


class TestEffectiveStatus:
    """The metadata/cache overlay that decides the status a function is reported with.

    A wrong overlay either parks a broken function behind STUB or serves a stale
    verdict for a source that has since been proven, so every branch is pinned.
    """

    @pytest.mark.parametrize("ann_status", ["", "  "])
    @pytest.mark.parametrize("cached", [None, "", "  ", "EXACT", "SIZE_MISMATCH"])
    def test_missing_status_is_stub_unless_cached(
        self, ann_status: str, cached: str | None
    ) -> None:
        assert effective_status(ann_status, cached) == ((cached or "").strip() or "STUB")

    @pytest.mark.parametrize("pinned", ["PROVEN", "SKIP"])
    def test_metadata_pin_beats_a_cached_verdict(self, pinned: str) -> None:
        assert effective_status(pinned, "NEAR_MATCHING") == pinned

    @pytest.mark.parametrize("cached", ["STUB", "MISSING_SIZE"])
    def test_stub_survives_when_no_written_body_was_measured(self, cached: str) -> None:
        assert effective_status("STUB", cached) == "STUB"

    @pytest.mark.parametrize("cached", ["SIZE_MISMATCH", "NEAR_MATCHING", "EXACT"])
    def test_measured_body_overrides_a_stub(self, cached: str) -> None:
        """A placeholder measures as STUB, so any other verdict is a written body."""
        assert effective_status("STUB", cached) == cached

    def test_stub_is_kept_when_uncached(self) -> None:
        assert effective_status("STUB", None) == "STUB"

    def test_uncached_falls_back_to_metadata(self) -> None:
        assert effective_status("NEAR_MATCHING", None) == "NEAR_MATCHING"

    def test_cached_verdict_overrides_metadata(self) -> None:
        assert effective_status("NEAR_MATCHING", "EXACT") == "EXACT"

    def test_hand_edited_spelling_uses_the_same_branches(self) -> None:
        """Lower case and the NEAR_MATCH alias take the canonical branch."""
        assert effective_status("stub", "missing_size") == "STUB"
        assert effective_status("stub", "size_mismatch") == "SIZE_MISMATCH"
        assert effective_status("proven", "EXACT") == "PROVEN"
        assert effective_status("skip", "RELOC") == "SKIP"
        assert effective_status("near_match", None) == "NEAR_MATCHING"
        assert effective_status("STUB", "near_match") == "NEAR_MATCHING"

    @pytest.mark.parametrize(
        "cached",
        ["INTERNAL_ERROR", "NOT_RUN", "COMPILE_ERROR", "EXTRACT_ERROR", "MISSING_SIZE"],
    )
    def test_earned_status_survives_a_cached_tooling_failure(self, cached: str) -> None:
        """A cached failure says the tool could not compare, not that the
        match stopped holding — the same guard should_promote_status
        applies to the persisted status, so status/todo never report an
        earned match erased by one broken run."""
        assert effective_status("EXACT", cached) == "EXACT"
        assert effective_status("RELOC", cached) == "RELOC"

    @pytest.mark.parametrize(
        "ann_status,cached,expected",
        [
            ("STUB", "INTERNAL_ERROR", "INTERNAL_ERROR"),
            ("NEAR_MATCHING", "COMPILE_ERROR", "COMPILE_ERROR"),
            ("STUB", "MISSING_SIZE", "STUB"),
            ("EXACT", "NEAR_MATCHING", "NEAR_MATCHING"),
        ],
    )
    def test_tooling_failure_still_overrides_an_unearned_status(
        self, ann_status: str, cached: str, expected: str
    ) -> None:
        """Only earned metadata shields against a cached failure; a cached
        byte verdict still replaces even an earned status."""
        assert effective_status(ann_status, cached) == expected

    @pytest.mark.parametrize(
        "ann_status,cached,expected",
        [
            ("STUB", "EXACTT", "STUB"),
            ("EXACT", "EXACTT", "EXACT"),
            ("EXACT", "UNKNOWN", "EXACT"),
            ("EXACTT", None, "STUB"),
            ("EXACTT", "EXACT", "EXACT"),
            ("", "UNKNOWN", "STUB"),
        ],
    )
    def test_unknown_spelling_is_not_a_verdict(
        self, ann_status: str, cached: str | None, expected: str
    ) -> None:
        """A hand-edited typo (UNKNOWN included) can neither masquerade as
        a status nor erase an earned one, mirroring data_status_bucket."""
        assert effective_status(ann_status, cached) == expected


class TestAccounting:
    def test_zero_operands_inside_unknown_code_are_not_padding(self) -> None:
        from rebrew.status import classify_text_gaps

        gap = b"\xcc\xff\x25\x00\x10\x00\x40\x90"
        assert classify_text_gaps(gap, 0x1000, []) == (2, 6)

    def test_text_bytes_reconcile_and_clip_to_section(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_pe

        from rebrew.catalog.models import FunctionEntry

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x55" * 24 + b"\xcc" * 8))
        existing = {
            0x400FF8: {"status": "EXACT", "size": "16"},  # half outside .text
            0x401008: {"status": "RELOC", "size": "8", "source": "naked"},
            0x401010: {"size": "4", "kind": "LIBRARY"},
            0x401020: {"status": "EXACT", "size": "100"},  # entirely outside
        }
        monkeypatch.setattr(
            "rebrew.naming.load_data",
            lambda *_a, **_kw: ([FunctionEntry(va=0x401014, size=4)], existing, {}),
        )
        report = collect_status(cfg)
        assert report.total_text_bytes == 32
        assert report.status_bytes == {"EXACT": 8, "RELOC": 8, "LIBRARY": 4, "NO_SOURCE": 4}
        assert report.naked_bytes == 8
        assert report.matched_bytes == 20
        assert report.unmatched_bytes == 4
        assert report.padding_bytes == 8
        assert report.unattributed_bytes == 0
        assert sum(report.status_bytes.values()) + report.padding_bytes == report.total_text_bytes
        assert report.to_dict()["accounted_text_bytes"] == 28

    # A range is credited whole or not at all, like a function: "AB" reproduces "A" by
    # chance, not the data (D-engines12-304).
    @pytest.mark.parametrize(("built_text", "matched"), [(None, 0), (b"AB", 0), (b"A0", 2)])
    def test_embedded_data_in_a_function_gap(
        self, tmp_path: Path, built_text: bytes | None, matched: int
    ) -> None:
        from bin_util import make_pe

        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path, raw_link=tmp_path / "built.exe")
        cfg.target_binary.write_bytes(make_pe(b"\xc3A0\x90"))
        if built_text is not None:
            cfg.raw_link.write_bytes(make_pe(b"\xc3" + built_text + b"\x90"))
        for field, value in (("section", ".text"), ("size", 3), ("storage_kind", "span")):
            set_data_field(tmp_path, 0x401000, field, value, "TEST")
        rows = {0x401000: {"status": "EXACT", "size": "1"}}
        report = collect_status(cfg, data=([], rows, {}))  # type: ignore[arg-type]
        assert report.embedded_data_bytes == 2
        assert report.embedded_data_matched_bytes == matched
        assert report.accounted_text_bytes == 2 + matched
        assert report.matched_bytes == report.padding_bytes == 1
        assert report.unattributed_bytes == 0
        assert report.unattributed_ranges == []

    @pytest.mark.parametrize(
        ("changed", "matched"), [(0, 8), (2, 6), (4, 10), (6, 0), (7, 3), (9, 7), (11, 7)]
    )
    def test_overlapping_embedded_items_keep_independent_credit(
        self, tmp_path: Path, changed: int, matched: int
    ) -> None:
        from bin_util import make_pe

        from rebrew.metadata.data import save_data_metadata

        cfg: Any = _make_cfg(tmp_path, raw_link=tmp_path / "built.exe")
        original = b"abcdefghijkl"
        cfg.target_binary.write_bytes(make_pe(original))
        cfg.raw_link.write_bytes(make_pe(original[:changed] + b"!" + original[changed + 1 :]))
        base = 0x401000
        # Three overlapping items cross a function at offsets [4, 6).
        save_data_metadata(
            tmp_path,
            {
                ("TEST", base + lo): {"section": ".text", "size": hi - lo, "storage_kind": "span"}
                for lo, hi in [(0, 9), (2, 7), (6, 12)]
            },
            expected_hash=None,
        )
        rows = {base + 4: {"status": "EXACT", "size": "2"}}
        report = collect_status(cfg, data=([], rows, {}))
        assert report.embedded_data_bytes == 10
        assert report.embedded_data_matched_bytes == matched

    def test_embedded_data_credit_is_per_item(self, tmp_path: Path) -> None:
        """A changed item does not withhold credit from a reproduced neighbour (D-engines12-304)."""
        from bin_util import make_pe

        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path, raw_link=tmp_path / "built.exe")
        cfg.target_binary.write_bytes(make_pe(b"\xc3A0B1\x90"))
        cfg.raw_link.write_bytes(make_pe(b"\xc3A0BX\x90"))
        for va, size in ((0x401000, 3), (0x401003, 2)):
            for field, value in (("section", ".text"), ("size", size), ("storage_kind", "span")):
                set_data_field(tmp_path, va, field, value, "TEST")
        rows = {0x401000: {"status": "EXACT", "size": "1"}}
        report = collect_status(cfg, data=([], rows, {}))  # type: ignore[arg-type]
        assert report.embedded_data_bytes == 4
        assert report.embedded_data_matched_bytes == 2

    def test_ne_gaps_span_every_code_segment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """NE has no `.text`: gaps are classified per code segment, data skipped."""
        from bin_util import make_ne

        cfg = _make_cfg(tmp_path, binary_format="ne", arch="x86_16")
        cfg.target_binary.write_bytes(
            make_ne(
                segments=[
                    (b"\x55" * 8 + b"\xcc" * 8, 0x0000),
                    (b"\x55" * 4 + b"\xab" * 4 + b"\x90" * 8, 0x0000),
                    (b"\xab" * 16, 0x0001),  # SEG_DATA
                ]
            )
        )
        existing = {
            0x00000: {"status": "EXACT", "size": "8"},
            0x10000: {"status": "EXACT", "size": "4"},
        }
        monkeypatch.setattr("rebrew.naming.load_data", lambda *_a, **_kw: ([], existing, {}))
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert "gap ranges" not in caplog.text
        assert report.total_text_bytes == 32
        assert report.matched_bytes == 12
        assert report.padding_bytes == 16
        assert report.unattributed_ranges == [(0x10004, 4)]
        assert report.unattributed_bytes == 4

    def test_ne_gaps_walk_each_span_once_not_once_per_segment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A tenant's segment count times its inventory is not the worker's cost (D-engines8-056)."""
        import hashlib

        from bin_util import make_ne

        from rebrew.formats.binary_loader import load_binary
        from rebrew.ops import dispatch
        from rebrew.ops.core import WorkerConfig
        from rebrew.status import collect

        project = tmp_path / "workspace" / "p"
        (project / "src" / "main").mkdir(parents=True)
        (tmp_path / "files").mkdir()
        data = make_ne(segments=[(bytes([0x90 + i % 7]) * 16, 0) for i in range(200)])
        (project / "ref.exe").write_bytes(data)
        (project / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "ref.exe"\n'
            'format = "ne"\narch = "x86_16"\n',
            encoding="utf-8",
        )
        code = [s for s in load_binary(project / "ref.exe").sections.values() if s.is_code]
        rows = [
            {"va": sec.va + 4 * k, "size": 2, "name": f"f_{sec.va + 4 * k:x}"}
            for sec in code
            for k in range(2)
        ]
        (project / "src" / "main" / "function_structure.json").write_text(
            json.dumps(rows), encoding="utf-8"
        )
        walked: list[int] = []
        classify = collect._unattributed_intervals

        def counted(
            text: bytes, text_va: int, intervals: list[tuple[int, int]], fill_bytes: bytes
        ) -> tuple[int, list[tuple[int, int]]]:
            walked.append(len(intervals))
            return classify(text, text_va, intervals, fill_bytes)

        monkeypatch.setattr(collect, "_unattributed_intervals", counted)
        body = json.dumps(
            {"project_dir": str(project), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        status, reply = dispatch(
            WorkerConfig(tmp_path / "files", tmp_path / "workspace"), "rebrew.coverage_report", body
        )
        assert status == 200, reply
        assert json.loads(reply)["summary"]["total_functions"] == len(rows) == 400
        # Each span lies in one segment, so the walk is the inventory, once.
        assert len(walked) == len(code) == 200
        assert sum(walked) == len(rows), sum(walked)

    def test_data_bytes_reconcile_with_conflicts_copied_ranges_and_bss(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path)
        # The second VERIFIED row aliases the first; other verdicts overlap it.
        for va, size, status in (
            (100, 20, "VERIFIED"),
            (104, 12, "VERIFIED"),
            (108, 8, "DRIFT"),
            (112, 16, "UNCHECKED"),
            (130, 4, "DRIFT"),
            (200, 16, "VERIFIED"),
        ):
            for key, value in {"name": f"g_{va}", "size": size, "status": status}.items():
                set_data_field(tmp_path, va, key, value, "TEST")
        monkeypatch.setattr(
            "rebrew.status.collect.initialized_data_ranges", lambda _cfg, _info=None: [(100, 132)]
        )
        monkeypatch.setattr(
            "rebrew.status.collect.postlink_copied_ranges", lambda _cfg, _info=None: [(130, 134)]
        )
        report = collect_status(cfg)
        assert report.data_total == 5  # copied import row excluded, BSS counted
        assert report.data_verified == 3
        assert report.data_bytes == {"drift": 8, "unchecked": 12, "verified": 8, "untracked": 4}
        assert sum(report.data_bytes.values()) == report.data_total_bytes == 32
        assert report.data_verified_bytes == 8
        assert report.data_conflicting_verified_bytes == 12
        assert report.to_dict()["data"]["bytes"] == report.data_bytes

    def test_hand_edited_data_status_shares_one_bucket(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A typo is unchecked and a spaced EXACT is verified, in status."""
        from rebrew.metadata.data import data_status_bucket

        assert data_status_bucket(" exact ") == "verified"
        assert data_status_bucket("drift") == "drift"
        assert data_status_bucket("DISPLACED") == "drift"
        assert data_status_bucket("TYPO") == "unchecked"
        assert data_status_bucket("") == "unchecked"
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["TEST.0x00000064"]\nname = "g_typo"\nsize = 4\nstatus = "TYPO"\n'
            '["TEST.0x00000068"]\nname = "g_spaced"\nsize = 4\nstatus = " exact "\n',
            encoding="utf-8",
        )
        (tmp_path / "src").mkdir()
        monkeypatch.setattr(
            "rebrew.status.collect.initialized_data_ranges", lambda _cfg, _info=None: []
        )
        monkeypatch.setattr(
            "rebrew.status.collect.postlink_copied_ranges", lambda _cfg, _info=None: []
        )
        monkeypatch.setattr("rebrew.naming.load_data", lambda *_a, **_kw: ([], {}, {}))
        report = collect_status(_make_cfg(tmp_path))
        assert report.load_error == ""
        assert report.data_exact == 1
        assert report.data_verified == 1
        assert report.data_unchecked == 1
        assert report.data_drift == 0

    def test_overlapping_data_ranges_do_not_inflate_denominator(self) -> None:
        from rebrew.status import data_byte_coverage

        assert data_byte_coverage([(0, 100)], [(0, 60), (40, 100)]) == (100, 100)

    @pytest.mark.parametrize("tail", ["shorter", "longer", "same"])
    def test_file_regions_reconcile_even_with_a_different_length(
        self, tmp_path: Path, tail: str
    ) -> None:
        from bin_util import append_pe_section, make_pe

        reference = append_pe_section(make_pe(b"\x55\xc3"), ".data", b"ABCDEFGH")
        cfg = _make_cfg(tmp_path, target_name="test.exe")
        cfg.target_binary.write_bytes(reference)
        built = bytearray(reference)
        built[0x200] ^= 1
        if tail == "shorter":
            del built[-400:]
        elif tail == "longer":
            built.extend(b"extra")
        build_dir = tmp_path / "build"
        build_dir.mkdir()
        (build_dir / "test.exe").write_bytes(built)
        report = collect_status(cfg)
        assert set(report.file_sections) == {".text", ".data", "headers / other"}
        assert report.data_total == 0
        assert report.data_bytes["untracked"] == report.data_total_bytes == 8
        assert report.file_sections[".text"]["total_bytes"] == 512  # raw section padding included
        assert (
            sum(s["matched_bytes"] for s in report.file_sections.values())
            == report.file_matched_bytes
        )
        assert (
            sum(s["total_bytes"] for s in report.file_sections.values()) == report.file_total_bytes
        )
        assert (
            report.to_dict()["file"]["unmatched_bytes"]
            == 1 + {"shorter": 400, "longer": 5, "same": 0}[tail]
        )

    @pytest.mark.parametrize("width", [120, 400])
    def test_section_counts_stay_visible_and_panel_stays_compact(
        self, monkeypatch: pytest.MonkeyPatch, width: int
    ) -> None:
        from io import StringIO

        from rich.console import Console

        from rebrew.status import render_terminal

        buf = StringIO()
        monkeypatch.setattr(
            "rebrew.status.render.console", Console(file=buf, width=width, highlight=False)
        )
        report = StatusReport(
            total_text_bytes=100,
            status_bytes={"EXACT": 20, "LIBRARY": 80},
            status_counts={"EXACT": 1},
            total_functions=1,
            covered_functions=1,
            library_identified=1,
            data_verified=212,
            data_drift=184,
            data_sections={".data": {"verified": 212, "drift": 184, "unchecked": 0}},
        )
        render_terminal(report)
        out = buf.getvalue()
        assert "…" not in out
        assert "Matched functions, identified libraries, and alignment padding." in out
        assert any(
            line.replace("│", "").split() == [".data", "212", "184", "0", "396"]
            for line in out.splitlines()
        )
        assert max(map(len, out.splitlines())) < 120


class TestFileSimilarity:
    @pytest.mark.parametrize(
        "target", ["server.dll", "Europa1400Gold_TL.exe", "Europa1400Gold.exe"]
    )
    def test_only_the_targets_own_build_is_scored(self, tmp_path: Path, target: str) -> None:
        ref = tmp_path / target
        ref.write_bytes(b"ABCDEFGH")
        build = tmp_path / "build"
        build.mkdir()
        (build / "server.dll").write_bytes(b"ABCDEFGH")
        cfg = _make_cfg(tmp_path, target_name=target, target_binary=ref)

        report = collect_status(cfg)  # type: ignore[arg-type]

        if target == "server.dll":
            assert report.file_built == "build/server.dll"
            assert report.file_similarity_pct == 100.0
            assert report.file_total_bytes == 8
        else:
            assert report.file_built == ""
            assert report.file_total_bytes == 0
            assert "file" not in report.to_dict()

    def test_shorter_tail_is_unmatched(self) -> None:
        matched, span = compare_file_bytes(b"abcdef", b"abXd")
        assert (matched, span) == (3, 6)

    def test_vector_lanes_match_scalar_at_threshold(self) -> None:
        """At/above 64 KiB shared size ``compare_file_bytes`` counts in NumPy chunks.

        The reference counts equal bytes one at a time. Equal, unequal and
        boundary lengths must agree exactly -- a chunk seam or tail drift
        miscounts matched bytes in status accounting.
        """

        rng = random.Random(2)
        for ref_len, built_len in ((70_000, 70_000), (70_000, 60_000), (65_536, 65_536)):
            reference = bytes(rng.randrange(4) for _ in range(ref_len))
            built = bytes(rng.randrange(4) for _ in range(built_len))
            scalar = sum(a == b for a, b in zip(reference, built, strict=False))
            assert compare_file_bytes(reference, built) == (
                scalar,
                max(ref_len, built_len),
            ), (ref_len, built_len)

    def test_vector_lanes_match_scalar_across_chunk_seams(self) -> None:
        """Chunked lanes agree with the scalar count at every 4 MiB seam.

        ``compare_file_bytes`` counts in 4 MiB chunks at/above 64 KiB;
        the threshold test above stays under one chunk. Flips sit on the
        seam lanes themselves (and on unequal lengths), so an off-by-one
        chunk bound drops or double-counts a lane the exact count exposes.
        """

        chunk = 4 * 1024 * 1024
        rng = random.Random(3)
        for size in (chunk - 1, chunk, chunk + 1, 2 * chunk + 7):
            ref_b = rng.randbytes(size)
            built = bytearray(ref_b)
            flipped = {i for i in (0, chunk - 1, chunk, size - 1) if 0 <= i < size}
            for i in flipped:
                built[i] ^= 0xFF
            built_b = bytes(built)
            # ``built`` differs from ``ref_b`` at exactly ``flipped`` (XOR 0xFF
            # always changes every byte), so the exact match count is analytic.
            scalar = size - len(flipped)
            assert compare_file_bytes(ref_b, built_b) == (scalar, size), size
            # Shorter built side: the tail past the shared prefix is unmatched.
            short_len = size - 3
            short = built_b[:short_len]
            want = short_len - sum(1 for i in flipped if i < short_len)
            assert compare_file_bytes(ref_b, short) == (want, size), size

    def test_compare_file_bytes_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy walks equal the scalar match count exactly.

        ``compare_file_bytes`` routes through ``numpy_module`` at/above 64 KiB
        so tests can force each form; the ambient threshold and chunk-seam
        cases above run whichever lane the process already selected, so a
        ``count_nonzero`` / XOR-chunk drift in the unused lane stays silent.
        Seeding the probe forces each form on equal, unequal and empty
        buffers plus a short last batch; under-counting matches by one is a
        planted fault the compare must reject.
        """

        import rebrew.status.collect as collect
        import rebrew.utils as utils

        rng = random.Random(29)
        threshold = collect._COMPARE_FILE_NP_THRESHOLD
        cases: list[tuple[bytes, bytes]] = [
            (b"", b""),
            (b"abcdef", b"abXd"),
            (b"\x00" * 8, b"\x00" * 8),
            (b"\xff" * 16, b"\xff" * 15 + b"\x00"),
        ]
        for size in (threshold - 1, threshold, threshold + 7, threshold + 513):
            reference = rng.randbytes(size)
            built_mut = bytearray(reference)
            for i in (0, size // 2, size - 1):
                built_mut[i] ^= 0xFF
            cases.append((reference, bytes(built_mut)))
            cases.append((reference, bytes(built_mut)[: size - 5]))

        def _want(reference: bytes, built: bytes) -> tuple[int, int]:
            return (
                sum(a == b for a, b in zip(reference, built, strict=False)),
                max(len(reference), len(built)),
            )

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for reference, built in cases:
            assert compare_file_bytes(reference, built) == _want(reference, built)

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for reference, built in cases:
            want = _want(reference, built)
            got = compare_file_bytes(reference, built)
            assert got == want
            # Planted fault: under-counting matches by one must fail.
            if want[0]:
                assert got != (want[0] - 1, want[1])

    # Sizes and a seed, not two binaries: hypothesis draws a binary byte by byte.
    @given(st.integers(0, 512), st.integers(0, 512), st.integers(0, 512), st.integers(0, 2**32))
    def test_equal_byte_count_matches_the_byte_by_byte_count(
        self, reference_size: int, built_size: int, shared: int, seed: int
    ) -> None:
        """The XOR count agrees with a comparison of one byte at a time, shared prefix or not."""
        rng = random.Random(seed)
        reference = rng.randbytes(reference_size)
        built = reference[:shared] + rng.randbytes(built_size)
        scalar = sum(a == b for a, b in zip(reference, built, strict=False))
        assert compare_file_bytes(reference, built) == (scalar, max(len(reference), len(built)))

    def test_compare_file_bytes_strided_and_typed_views_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Strided and non-byte-format views count their ``tobytes()`` bytes exactly.

        ``compare_file_bytes`` materialises a strided or non-byte-format
        memoryview via ``tobytes()`` before the lanes; a lane that counted
        elements (a ``<H`` view) or raised ``BufferError`` (a ``[::2]``
        view) instead of bytes would miscount matched bytes in status
        accounting. Force each probe lane on both view kinds and pin the
        count against a scalar walk over ``tobytes()``; counting elements
        is a planted fault the compare must reject.
        """
        import struct

        import rebrew.utils as utils

        rng = random.Random(43)
        np_mod = pytest.importorskip("numpy")
        threshold = 65536
        # Strided byte views above and below the numpy threshold.
        for size in (128, threshold + 33):
            raw = rng.randbytes(2 * size + 11)
            ref_view = memoryview(raw)[::2][:size]
            built_bytes = bytearray(raw[::2][:size])
            built_bytes[0] ^= 0xFF
            built_raw = bytearray(2 * size)
            built_raw[::2] = built_bytes
            built_view = memoryview(bytes(built_raw))[::2][:size]
            want = (
                sum(a == b for a, b in zip(raw[::2][:size], built_view.tobytes(), strict=False)),
                size,
            )
            assert want[0] == size - 1
            for mod in (None, np_mod):
                monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
                monkeypatch.setattr(utils, "_NUMPY_MOD", mod)
                got = compare_file_bytes(ref_view, built_view)
                assert got == want, (size, mod)
                if want[0]:
                    assert got != (want[0] - 1, want[1])

        # Non-byte-format view: ``<H`` elements, counted as raw bytes.
        words = [rng.randrange(1 << 16) for _ in range(40000)]
        raw_t = struct.pack("<40000H", *words)
        ref_typed = memoryview(raw_t).cast("H")
        built_mut = bytearray(raw_t)
        built_mut[0] ^= 0xFF
        built_typed = memoryview(bytes(built_mut)).cast("H")
        want_typed = (
            sum(a == b for a, b in zip(raw_t, built_mut, strict=False)),
            len(raw_t),
        )
        assert want_typed[0] == len(raw_t) - 1
        for mod in (None, np_mod):
            monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
            monkeypatch.setattr(utils, "_NUMPY_MOD", mod)
            got = compare_file_bytes(ref_typed, built_typed)
            assert got == want_typed, mod
            if want_typed[0]:
                assert got != (want_typed[0] - 1, want_typed[1])

    def test_equal_chunks_and_a_truncated_tail(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.status import collect
        from rebrew.utils import numpy_module

        monkeypatch.setattr(collect, "_COMPARE_FILE_NP_THRESHOLD", 1)
        monkeypatch.setattr(collect, "_COMPARE_FILE_CHUNK", 4)
        ref = b"abcdefghijklmn"
        built = b"abcdefXhijkl"
        for numpy in (None, numpy_module()):
            monkeypatch.setattr(collect, "numpy_module", lambda numpy=numpy: numpy)
            assert collect.compare_file_bytes(ref, built) == (11, 14)
            assert collect.compare_file_bytes(built, ref) == (11, 14)

    def test_floor_pct_does_not_round_up(self) -> None:
        report = StatusReport(file_matched_bytes=2, file_total_bytes=6)
        assert report.file_similarity_pct == 33.3

    def test_splice_is_not_linker_produced(self) -> None:
        body = b"AAAAzzzzBBBB"
        matched, span = linker_produced_match(body, body, (4, 8))
        assert (matched, span) == (8, 8)

    def test_splice_of_differing_bytes_does_not_raise_the_score(self) -> None:
        ref = b"AAAAzzzzBBBB"
        built = b"AAAAyyyyBBBB"
        matched, span = linker_produced_match(ref, built, (4, 8))
        assert (matched, span) == (8, 8)

    def test_differences_outside_the_splice_still_count(self) -> None:
        body = b"AXAAzzzzBXBB"
        matched, span = linker_produced_match(body, b"AAAAzzzzBBBB", (4, 8))
        assert (matched, span) == (6, 8)

    def test_splice_at_vector_lane_sizes_matches_scalar_count(self) -> None:
        """The splice cut plus the >=64 KiB NumPy lanes equal a scalar count.

        ``linker_produced_match`` cuts ``[start, end)`` from both buffers
        and delegates to ``compare_file_bytes``, whose chunked lanes the
        splice tests above never reach (all under 16 bytes): a cut that
        lands on a chunk seam, runs past the shorter buffer, or is
        empty must still count exactly the bytes outside the splice.
        Flips sit on the splice boundaries and the 4 MiB chunk seam so an
        off-by-one there changes the count.
        """

        rng = random.Random(5)
        chunk = 4 * 1024 * 1024

        def _expected(
            ref_len: int, built_len: int, splice: tuple[int, int], flipped: set[int]
        ) -> tuple[int, int]:
            start, end = splice

            def _cut_len(length: int) -> int:
                if start >= length:
                    return length
                return start + (length - min(end, length))

            r_len, b_len = _cut_len(ref_len), _cut_len(built_len)
            # Buffers match at every index outside ``flipped``; cutting
            # ``[start, end)`` aligns positions up to ``min(r_len, b_len)``
            # iff both cuts remove the same width (true unless end > built_len).
            common_before = min(start, ref_len, built_len)
            rem_ref = min(end, ref_len) - min(start, ref_len)
            rem_built = min(end, built_len) - min(start, built_len)
            if rem_ref == rem_built:
                shared_orig = min(ref_len, built_len)
                kept_shared = shared_orig - rem_ref
                mismatches = sum(
                    1
                    for i in flipped
                    if i < shared_orig and not (start <= i < min(end, shared_orig))
                )
                return kept_shared - mismatches, max(r_len, b_len)
            # Only the 70 KB case has end > built_len; exact scalar check handles it.
            return common_before - sum(1 for i in flipped if i < common_before), max(r_len, b_len)

        for size, splice in (
            (70_000, (10, 20)),
            (70_000, (65_530, 65_540)),
            (70_000, (69_990, 80_000)),
            (70_000, (70_000, 70_010)),
            (70_000, (30, 30)),
            (chunk + 100, (chunk - 50, chunk + 50)),
        ):
            ref_b = rng.randbytes(size)
            built = bytearray(ref_b)
            start, end = splice
            flipped = {i for i in (0, start - 1, start, end - 1, end, size - 1) if 0 <= i < size}
            for i in flipped:
                built[i] ^= 0xFF
            built_b = bytes(built)
            assert linker_produced_match(ref_b, built_b, splice) == _expected(
                size, size, splice, flipped
            ), (size, splice)
            # Shorter built side: the cut clamps to its length and the
            # tail past the shared prefix stays unmatched.
            short_len = size - 3
            short = built_b[:short_len]
            assert linker_produced_match(ref_b, short, splice) == _expected(
                size, short_len, splice, flipped
            ), (size, splice, "short")

    def test_raw_link_is_the_scored_file(self, tmp_path: Path) -> None:
        build = tmp_path / "build"
        build.mkdir()
        raw = build / "split_poc.dll"
        raw.write_bytes(b"raw-image")
        post = build / "server.dll"
        post.write_bytes(b"postlinked")
        assert find_built_image(tmp_path, "server.dll", raw) == raw

    def test_missing_raw_link_does_not_fall_back(self, tmp_path: Path) -> None:
        build = tmp_path / "build"
        build.mkdir()
        (build / "server.dll").write_bytes(b"postlinked")
        missing = build / "split_poc.dll"
        assert find_built_image(tmp_path, "server.dll", missing) is None

    def test_collect_status_scores_the_raw_image(self, tmp_path: Path) -> None:
        ref = tmp_path / "ref.dll"
        ref.write_bytes(b"ABCDEFGH")
        build = tmp_path / "build"
        build.mkdir()
        (build / "server.dll").write_bytes(b"ABCDEFGH")
        raw = build / "split_poc.dll"
        raw.write_bytes(b"ABCDXXXX")
        (tmp_path / "src").mkdir()
        cfg = _make_cfg(
            tmp_path,
            target_name="server.dll",
            target_binary=ref,
            raw_link=raw,
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.file_matched_bytes == 4
        assert report.file_total_bytes == 8
        assert report.file_similarity_pct == 50.0
        assert report.file_built == "build/split_poc.dll"
        assert report.to_dict()["file"]["built"] == "build/split_poc.dll"
        assert "content" not in report.to_dict()["file"]

    def test_ne_status_reports_ne_compare_content_overlap(self, tmp_path: Path) -> None:
        """Shifted NE content scores low at the same offset but is found as content."""
        from bin_util import make_ne

        from rebrew.binary.ne_compare import compare_images

        body = bytes(range(64))
        ref = tmp_path / "ref.exe"
        ref.write_bytes(make_ne(segments=[(body, 0)]))
        raw = tmp_path / "build" / "HOLIDAY.EXE"
        raw.parent.mkdir()
        raw.write_bytes(make_ne(segments=[(b"\xff" * 16 + body, 0)]))
        (tmp_path / "src").mkdir()
        cfg = _make_cfg(
            tmp_path,
            binary_format="ne",
            arch="x86_16",
            target_binary=ref,
            raw_link=raw,
            content_window=8,
        )
        expected = compare_images(ref, raw, 8)
        report = collect_status(cfg)  # type: ignore[arg-type]
        content = report.to_dict()["file"]["content"]
        assert content == {
            "window": 8,
            "covered_bytes": expected["content_bytes"],
            "reference_bytes": expected["original_bytes"],
            "pct": report.file_content_pct,
        }
        assert content["covered_bytes"] > report.file_matched_bytes
        assert compare_images(ref, raw, 32)["content_bytes"] != content["covered_bytes"]

    def test_ne_status_omits_content_for_unparseable_image(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        from bin_util import make_ne

        ref = tmp_path / "ref.exe"
        ref.write_bytes(make_ne(segments=[(bytes(range(64)), 0)]))
        raw = tmp_path / "broken.exe"
        raw.write_bytes(b"MZ not an NE image")
        (tmp_path / "src").mkdir()
        cfg = _make_cfg(tmp_path, binary_format="ne", target_binary=ref, raw_link=raw)
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.file_total_bytes == len(ref.read_bytes())
        assert report.file_content_bytes is None
        assert "content" not in report.to_dict()["file"]
        assert "no NE content overlap" in caplog.text

    def test_missing_configured_raw_link_is_reported(self, tmp_path: Path) -> None:
        """A mistyped raw_link is named, not left to look like an unbuilt project."""
        ref = tmp_path / "ref.dll"
        ref.write_bytes(b"ABCDEFGH")
        build = tmp_path / "build"
        build.mkdir()
        (build / "server.dll").write_bytes(b"ABCDEFGH")
        (tmp_path / "src").mkdir()
        cfg = _make_cfg(
            tmp_path,
            target_name="server.dll",
            target_binary=ref,
            raw_link=build / "typo.dll",
        )
        report = collect_status(cfg)  # type: ignore[arg-type]
        assert report.file_total_bytes == 0
        assert report.file_missing_raw_link == "build/typo.dll"
        assert report.to_dict()["missing_raw_link"] == "build/typo.dll"


def test_native_tail_span_attributes_bytes_after_the_matched_body() -> None:
    from rebrew.status import native_tail_span

    # 46 matched bytes, inventory extent 1920, no next start inside .text:
    # the tail between them belongs to the discovered function.
    tail = native_tail_span(0x4E2B40, 46, 1920, None, 0x4E4000)
    assert tail == (0x4E2B40 + 46, 1920 - 46)


def test_native_tail_span_clips_to_next_start_and_text_end() -> None:
    from rebrew.status import native_tail_span

    assert native_tail_span(0x1000, 16, 4096, 0x1040, 0x2000) == (0x1010, 0x30)
    assert native_tail_span(0x1000, 16, 4096, None, 0x1100) == (0x1010, 0xF0)
    assert native_tail_span(0x1000, 64, 32, 0x2000, 0x2000) is None
    assert native_tail_span(0x1000, 32, 32, 0x2000, 0x2000) is None


class TestUnattributedRanges:
    def test_ranges_exclude_covered_bytes_and_edge_padding(self) -> None:
        from rebrew.status import classify_text_gaps, classify_unattributed_ranges

        text = b"ab\xcc\x90def\x00gh"
        spans = [(0x1000, 2), (0x1008, 2), (0x1000, 1)]
        padding, ranges = classify_unattributed_ranges(text, 0x1000, spans)
        assert padding == 3
        assert ranges == [(0x1004, 3)]
        assert classify_text_gaps(text, 0x1000, spans) == (padding, sum(n for _, n in ranges))

    def test_padding_only_gap_has_no_range(self) -> None:
        from rebrew.status import classify_unattributed_ranges

        assert classify_unattributed_ranges(b"\xcc\x00\x90", 0x1000, []) == (3, [])


class TestNativeTailAccounting:
    def test_subtracts_overlapping_claims_from_tail(self) -> None:
        from rebrew.status.collect import merge_claimed, unclaimed

        claims = merge_claimed([(0, 30), (10, 15), (35, 45), (40, 50), (60, 70)])
        assert claims == [(0, 30), (35, 50), (60, 70)]
        assert unclaimed(20, 60, claims) == [(30, 35), (50, 60)]

    def test_numpy_lanes_match_scalar_on_random_claims(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At/above the numpy threshold ``merge_claimed`` equals the scalar merge.

        ``merge_claimed`` switches at ``MERGED_SPAN_NP_THRESHOLD`` claims to argsort plus
        ``maximum.accumulate`` gap lanes; a drift there miscounts claimed
        tail bytes in status accounting. Random overlapping, touching,
        inverted and duplicate claims must agree exactly.
        """

        from rebrew.status.collect import merge_claimed

        monkeypatch.setattr("rebrew.status.collect.MERGED_SPAN_NP_THRESHOLD", 4096)
        rng = random.Random(4)
        for n in (4096, 5000, 10000):
            claimed = [(s := rng.randint(0, 100_000), s + rng.randint(-5, 5000)) for _ in range(n)]
            claimed += [(0, 10), (10, 20), (5, 5), (20, 15), (0, 10)]
            assert merge_claimed(claimed) == _scalar_merge_claimed(claimed)

    def test_numpy_lanes_forced_when_numpy_imported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Forced NumPy and no-numpy merges equal the scalar merge exactly.

        ``merge_claimed`` routes through ``numpy_module`` at/above the threshold
        so tests can force each form; the threshold cases above run whichever
        lane the process already selected, so an argsort / prefix-max gap
        drift in the unused lane stays silent. Seeding the probe forces each
        form on overlapping, touching, inverted and duplicate claims;
        dropping the first merged span is a planted fault the compare must
        reject.
        """

        import rebrew.utils as utils
        from rebrew.status.collect import merge_claimed

        monkeypatch.setattr("rebrew.status.collect.MERGED_SPAN_NP_THRESHOLD", 4096)
        rng = random.Random(41)
        batches: list[list[tuple[int, int]]] = []
        for n in (4096, 5000, 10000):
            claimed = [(s := rng.randint(0, 100_000), s + rng.randint(-5, 5000)) for _ in range(n)]
            claimed += [(0, 10), (10, 20), (5, 5), (20, 15), (0, 10)]
            batches.append(claimed)

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for claimed in batches:
            assert merge_claimed(claimed) == _scalar_merge_claimed(claimed)

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for claimed in batches:
            want = _scalar_merge_claimed(claimed)
            got = merge_claimed(claimed)
            assert got == want
            # Planted fault: dropping the first merged span must fail.
            if len(want) > 1:
                assert got != want[1:]

    def test_claims_touching_the_span_are_not_inside_it(self) -> None:
        from rebrew.status.collect import merge_claimed, unclaimed

        claims = merge_claimed([(0, 30), (35, 50)])
        assert unclaimed(30, 35, claims) == [(30, 35)]
        assert unclaimed(29, 36, claims) == [(30, 35)]

    def test_tails_are_unverified_and_do_not_overlap_another_body(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dataclasses import replace

        from bin_util import make_pe

        from rebrew.naming import load_data

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\xc3" * 16))
        cfg.reversed_dir.mkdir()
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 10, "ghidra_name": "a"}])
        )
        for va, name in [(0x401000, "a"), (0x401004, "b")]:
            write_source(
                cfg.reversed_dir / f"{name}.c",
                f"/* ADDRESS: TEST {va:#x} */\nvoid {name}(void) {{}}\n",
                metadata_fields={
                    f"TEST.{va:#x}": {"kind": "FUNCTION", "size": 2, "status": "EXACT"}
                },
            )
        functions, existing, covered = load_data(cfg)
        # Retain the native extent when a second definition lies inside it.
        functions = [replace(functions[0], size=10)]
        monkeypatch.setattr(
            "rebrew.naming.load_data", lambda *_a, **_kw: (functions, existing, covered)
        )
        report = collect_status(cfg)
        assert report.matched_bytes == 4
        assert report.status_bytes["EXACT"] == 4
        assert report.unmatched_bytes == 6
        assert report.status_bytes["UNVERIFIED_TAIL"] == 6
        assert report.unattributed_bytes == 6
        assert report.matched_bytes + report.unmatched_bytes + report.unattributed_bytes == 16

    def test_alignment_fill_in_a_tail_is_padding_not_missing_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dataclasses import replace

        from bin_util import make_pe

        from rebrew.naming import load_data

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\xc3\xc3" + b"\x90" * 14))
        cfg.reversed_dir.mkdir()
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 10, "ghidra_name": "a"}])
        )
        for va, name in [(0x401000, "a"), (0x401004, "b")]:
            write_source(
                cfg.reversed_dir / f"{name}.c",
                f"/* ADDRESS: TEST {va:#x} */\nvoid {name}(void) {{}}\n",
                metadata_fields={
                    f"TEST.{va:#x}": {"kind": "FUNCTION", "size": 2, "status": "EXACT"}
                },
            )
        functions, existing, covered = load_data(cfg)
        functions = [replace(functions[0], size=10)]
        monkeypatch.setattr(
            "rebrew.naming.load_data", lambda *_a, **_kw: (functions, existing, covered)
        )
        report = collect_status(cfg)
        # The gap inside the extent is nop/0xCC fill, so it is padding; nothing
        # is left reading as function bytes the compile never saw.
        assert "UNVERIFIED_TAIL" not in report.status_bytes
        assert report.padding_bytes == 12
        assert report.unverified_tail_ranges == []
        assert report.unattributed_bytes == 0


def test_status_includes_sourceless_library_rows(tmp_path: Path) -> None:
    """Sourceless LIBRARY rows in rebrew-functions.toml (from match-lib --apply) count in status."""
    from bin_util import make_pe

    from rebrew.metadata.functions import update_statuses_batch

    cfg = _make_cfg(tmp_path)
    cfg.target_binary.write_bytes(make_pe(b"\xc3" * 64))
    cfg.reversed_dir.mkdir()
    (cfg.reversed_dir / "function_structure.json").write_text(
        json.dumps(
            [
                {"va": 0x401000, "size": 16, "ghidra_name": "user_fn"},
                {"va": 0x401010, "size": 32, "ghidra_name": "fcn_00401010"},
            ]
        )
    )
    write_source(
        cfg.reversed_dir / "user_fn.c",
        "/* ADDRESS: TEST 0x401000 */\nvoid user_fn(void) {}\n",
        metadata_fields={"TEST.0x401000": {"kind": "FUNCTION", "size": 16, "status": "EXACT"}},
    )
    # Sourceless LIBRARY row (no `file` key), matching `rebrew match-lib --apply`.
    update_statuses_batch(
        cfg.metadata_dir,
        [
            {
                "module": "TEST",
                "va": 0x401010,
                "new_status": "EXACT",
                "updated_by": "match",
                "fields": {"size": 32, "note": "newlib 10.3"},
                "identity": {"name": "strcmp", "kind": "LIBRARY", "symbol": "strcmp"},
            }
        ],
    )

    report = collect_status(cfg)
    assert report.library_identified == 1
    assert report.status_bytes.get("LIBRARY") == 32
    assert report.covered_functions == 1
    assert report.total_functions == 1
    assert report.matched_bytes == 48
