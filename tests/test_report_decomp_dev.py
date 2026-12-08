"""Tests for ``rebrew.coverage.report.generate_decomp_dev_report`` and its objdiff JSON."""

import json
from types import SimpleNamespace
from typing import ClassVar
lazy from pathlib import Path

import pytest

import rebrew.coverage.report as report


def _fake_ann(va: int, size: int, name: str, status: str) -> SimpleNamespace:
    return SimpleNamespace(
        va=va,
        size=size,
        name=name,
        symbol=f"_{name}",
        status=status,
        module="GAME",
        kind="FUNCTION",
        filepath=f"src/{name}.c",
        is_data=False,
        is_function=True,
    )


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        target_binary=tmp_path / "x.dll",
        reversed_dir=tmp_path / "src",
        root=tmp_path,
        target_name="T",
        metadata_dir=tmp_path,
        compiler_profile="msvc-6.0",
        source_ext=".c",
        module="T",
    )


class TestDecompDevReport:
    def _setup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, annos: list[SimpleNamespace]
    ) -> SimpleNamespace:
        cfg = _cfg(tmp_path)
        src = cfg.reversed_dir
        src.mkdir(exist_ok=True)
        src_file = src / "funcs.c"
        monkeypatch.setattr(report, "iter_sources", lambda d, cfg=None, scanned=None: [src_file])
        monkeypatch.setattr(
            report,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, inventory_only=False, skip_contradicted=False, include_evidence=True: [
                (src_file, annos)
            ],
        )
        monkeypatch.setattr("rebrew.binary.sections.get_text_section_size", lambda _p: 0x1000)
        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: None)
        # No data sections → data measures stay 0 without erroring.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda _p: SimpleNamespace(sections={}),
        )
        return cfg

    def _mock_progress(self, monkeypatch: pytest.MonkeyPatch, **fields: object) -> None:
        """Stub the shared collect_status progress model for the measures."""
        from rebrew.status import StatusReport

        raw_padding = fields.get("padding_bytes")
        padding_bytes = raw_padding if isinstance(raw_padding, int) else None
        monkeypatch.setattr(
            report,
            "collect_status",
            lambda cfg, **kwargs: StatusReport(
                target=cfg.target_name,
                total_functions=int(fields.get("total_functions", 3)),
                status_counts=dict(fields.get("status_counts") or {"EXACT": 1}),
                matched_bytes=int(fields.get("matched_bytes", 64)),
                total_text_bytes=int(fields.get("total_text_bytes", 0x1000)),
                padding_bytes=padding_bytes,
            ),
        )

    def test_report_shape_and_status_mapping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        annos = [
            _fake_ann(0x1000, 64, "exact_fn", "EXACT"),
            _fake_ann(0x2000, 32, "near_fn", "NEAR_MATCHING"),
            _fake_ann(0x3000, 16, "stub_fn", "STUB"),
        ]
        cfg = self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch)
        out = tmp_path / "report.json"
        result = report.generate_decomp_dev_report(cfg, out)
        assert out.exists()

        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["version"] == 2
        m = doc["measures"]
        assert m["total_code"] == 0x1000
        assert m["total_functions"] == 3
        assert m["matched_functions"] == 1  # EXACT only
        assert m["matched_code"] == 64
        assert m["complete_code"] == 64
        assert m["complete_code_percent"] == 1.5
        assert m["complete_data"] == 0

        units = doc["units"]
        assert len(units) == 1
        fns = {f["name"]: f for f in units[0]["functions"]}
        assert fns["exact_fn"]["fuzzy_match_percent"] == 100.0
        assert fns["near_fn"]["fuzzy_match_percent"] == 0.0  # no cached match_percent
        assert fns["stub_fn"]["fuzzy_match_percent"] == 0.0
        # Addresses are numbers (objdiff's serde contract for uint64).
        assert fns["exact_fn"]["address"] == 0x1000

        assert result["total_functions"] == 3
        assert result["matched_functions"] == 1

    def test_complete_code_includes_alignment_padding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fully-linked bar is the code account, not matched bytes alone."""
        cfg = self._setup(tmp_path, monkeypatch, [_fake_ann(0x1000, 64, "exact_fn", "EXACT")])
        self._mock_progress(monkeypatch, padding_bytes=16)
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(cfg, out)
        measures = json.loads(out.read_text(encoding="utf-8"))["measures"]
        assert measures["matched_code"] == 64
        assert measures["complete_code"] == 80
        assert measures["complete_code_percent"] == 1.9

    @pytest.mark.parametrize("status", ["NEAR_MATCHING", "PROVEN"])
    def test_unmatched_uses_cached_match_percent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
    ) -> None:
        """PROVEN bytes differ like NEAR_MATCHING: the measured percent, not 100."""
        annos = [_fake_ann(0x2000, 32, "near_fn", status)]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch, total_functions=1, status_counts={})

        class _Entry:
            match_percent = 72.5

        class _Cache:
            entries: ClassVar[dict] = {0x2000: _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        fn = doc["units"][0]["functions"][0]
        assert fn["fuzzy_match_percent"] == 72.5

    def test_near_matching_uses_string_keyed_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Verify-cache keys are strings (JSON object keys) — the fuzzy lookup
        must normalize them instead of testing for int."""
        annos = [_fake_ann(0x2000, 32, "near_fn", "NEAR_MATCHING")]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch, total_functions=1, status_counts={})

        class _Entry:
            match_percent = 61.0

        class _Cache:
            entries: ClassVar[dict] = {"0x2000": _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        fn = doc["units"][0]["functions"][0]
        assert fn["fuzzy_match_percent"] == 61.0

    def test_near_matching_rounded_to_100_is_not_a_matched_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The verify cache stores one decimal, so 2499/2500 bytes (99.96%)
        reads back as 100.0; the unit must still count it as unmatched."""
        annos = [_fake_ann(0x2000, 2500, "near_fn", "NEAR_MATCHING")]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch, total_functions=1, status_counts={})

        class _Entry:
            match_percent = 100.0

        class _Cache:
            entries: ClassVar[dict] = {0x2000: _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["units"][0]["measures"]["matched_functions"] == 0

    def test_fuzzy_percent_does_not_round_up_to_100(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """99.996% is not a full match.  Rounding to 2 decimals would say 100."""
        annos = [_fake_ann(0x2000, 1000, "near_fn", "NEAR_MATCHING")]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(
            monkeypatch,
            total_functions=1,
            status_counts={},
            matched_bytes=0,
            total_text_bytes=1000,
        )

        class _Entry:
            match_percent = 99.996

        class _Cache:
            entries: ClassVar[dict] = {0x2000: _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        fn = doc["units"][0]["functions"][0]
        assert fn["fuzzy_match_percent"] == 99.99
        assert doc["units"][0]["measures"]["fuzzy_match_percent"] == 99.99
        assert doc["measures"]["fuzzy_match_percent"] == 99.99

    def test_fuzzy_percent_huge_annotation_size_is_exact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A corrupt huge-int SIZE must not OverflowError the fuzzy totals."""
        annos = [_fake_ann(0x1000, 10**400, "huge_fn", "NEAR_MATCHING")]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(
            monkeypatch, total_functions=1, status_counts={}, total_text_bytes=10**400
        )

        class _Entry:
            match_percent = 50.0

        class _Cache:
            entries: ClassVar[dict] = {0x1000: _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["units"][0]["measures"]["fuzzy_match_percent"] == 50.0

    def test_fuzzy_percent_cannot_exceed_100(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale SIZE summing past .text must not report 150% fuzzy."""
        annos = [
            _fake_ann(0x1000, 1000, "big_fn", "NEAR_MATCHING"),
            _fake_ann(0x1200, 500, "overlap_fn", "NEAR_MATCHING"),
        ]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch, total_functions=1, status_counts={}, total_text_bytes=1000)

        class _Entry:
            match_percent = 100.0

        class _Cache:
            entries: ClassVar[dict] = {0x1000: _Entry(), 0x1200: _Entry()}

        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: _Cache())
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(_cfg(tmp_path), out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["measures"]["fuzzy_match_percent"] == 100.0

    def test_shared_progress_denominator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The top-level measures come from the shared collect_status model —
        the binary has a second function nobody has annotated yet, so the
        denominator is the model's total, not the annotated total."""
        annos = [_fake_ann(0x1000, 64, "exact_fn", "EXACT")]
        self._setup(tmp_path, monkeypatch, annos)
        self._mock_progress(monkeypatch, total_functions=2, status_counts={"EXACT": 1})
        out = tmp_path / "report.json"
        result = report.generate_decomp_dev_report(_cfg(tmp_path), out)
        assert result["total_functions"] == 2
        assert result["matched_functions"] == 1


class TestDecompDevDataMeasure:
    def test_total_data_reads_section_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """total_data must use SectionInfo.size (virtual size), not a
        nonexistent `virtual_size` attribute (which made it always 0)."""
        cfg = _cfg(tmp_path)
        src = cfg.reversed_dir
        src.mkdir(exist_ok=True)
        src_file = src / "funcs.c"
        monkeypatch.setattr(report, "iter_sources", lambda d, cfg=None, scanned=None: [src_file])
        monkeypatch.setattr(
            report,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, inventory_only=False, skip_contradicted=False, include_evidence=True: [
                (src_file, [_fake_ann(0x1000, 64, "f", "EXACT")])
            ],
        )
        monkeypatch.setattr("rebrew.binary.sections.get_text_section_size", lambda _p: 0x1000)
        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache", lambda _p, _c: None)
        # The report renderer imports load_binary locally, so patch the defining module.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda _p: SimpleNamespace(
                sections={
                    ".data": SimpleNamespace(size=0x200, raw_size=0x100),
                    ".rdata": SimpleNamespace(size=0x80, raw_size=0x80),
                }
            ),
        )
        from rebrew.status import StatusReport

        monkeypatch.setattr(
            report,
            "collect_status",
            lambda cfg, **kwargs: StatusReport(
                target=cfg.target_name,
                total_functions=1,
                status_counts={"EXACT": 1},
                matched_bytes=64,
                total_text_bytes=0x1000,
            ),
        )
        out = tmp_path / "report.json"
        report.generate_decomp_dev_report(cfg, out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["measures"]["total_data"] == 0x280
