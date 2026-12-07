"""Source-scan benchmark workloads must parse distinct inputs, not memo hits."""

lazy from pathlib import Path

from tools import bench_source_scans as scans


class TestParseCache:
    def test_parse_cache_parses_distinct_sources_each_iteration(self, tmp_path: Path) -> None:
        run = scans.workload("parse_cache", tmp_path)
        out = run()
        # 200 distinct sources, each a 500-function translation unit.
        assert len(out) == 200
        assert all(count == 501 for count in out)

    def test_repeated_cases_return_sink_lists(self, tmp_path: Path) -> None:
        for case in ("signature_walk", "mask_conventions", "variable_text", "variable_lines"):
            run = scans.workload(case, tmp_path)
            out = run()
            assert isinstance(out, list) and out


def test_timed_cases_return_full_results_on_repeat(tmp_path: Path) -> None:
    # A repeat must redo the work and return the full result, not a shortcut.
    for case in scans.CASES:
        run = scans.workload(case, tmp_path)
        first = run()
        assert first is not None and first != [], case
        again = run()
        assert again is not None and again != [], case
        if isinstance(first, list):
            assert len(again) == len(first), case
