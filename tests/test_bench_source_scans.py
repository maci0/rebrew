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
