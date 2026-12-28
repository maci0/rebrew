"""Tests for :mod:`rebrew.recommend` — TU layout advice."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from rebrew.recommend import (
    FIXABLE_LINT,
    flag_conflicts,
    recommend_backfill_blockers,
    recommend_build_check,
    recommend_cluster_fill,
    recommend_data_drift,
    recommend_default_names,
    recommend_duplicate_globals,
    recommend_fix_sizes,
    recommend_flag_split,
    recommend_foreign_sources,
    recommend_layout,
    recommend_link_order,
    recommend_lint_errors,
    recommend_lint_fixable,
    recommend_matched_orphans,
    recommend_merge_sweep_hint,
    recommend_missing_externs,
    recommend_next_action,
    recommend_orphans,
    recommend_shared_twins,
    recommend_stale_addresses,
    recommend_stale_cache,
    recommend_start_data,
    recommend_stub_sort,
    recommend_verify_failures,
)


def _cluster(cid: int, vas: list[int], conf: float = 0.9) -> SimpleNamespace:
    return SimpleNamespace(
        cluster_id=cid, functions=list(vas), confidence=conf, evidence=["all gaps are padding"]
    )


class TestMerge:
    def test_split_cluster_across_files_recommends_merge(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100, 0x1200, 0x1300])],
            {0x1000: "a.c", 0x1100: "a.c", 0x1200: "b.c", 0x1300: "b.c"},
        )
        assert len(recs) == 1
        assert recs[0].kind == "merge"
        assert recs[0].files == ["a.c", "b.c"]
        assert "rebrew source merge" in recs[0].command

    def test_json_row_members_are_documented(self) -> None:
        from cli_json import undocumented_members

        (rec,) = recommend_layout([_cluster(0, [0x1000, 0x1100])], {0x1000: "a.c", 0x1100: "b.c"})
        row = rec.to_dict({0x1000: "f"})
        assert (
            undocumented_members(
                [
                    "recommendations",
                    "applied",
                    "failed",
                    "count",
                    "offset",
                    "limit",
                    "truncated",
                    *row,
                ],
                "recommend",
            )
            == []
        )
        assert undocumented_members(row["functions"][0], "recommend") == []

    def test_single_file_cluster_is_silent(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100])],
            {0x1000: "a.c", 0x1100: "a.c"},
        )
        assert recs == []

    def test_low_confidence_cluster_skipped(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100], conf=0.3)],
            {0x1000: "a.c", 0x1100: "b.c"},
            min_confidence=0.8,
        )
        assert recs == []

    def test_nonfinite_confidence_serializes_as_zero(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100], conf=float("nan"))],
            {0x1000: "a.c", 0x1100: "b.c"},
        )
        assert len(recs) == 1
        assert recs[0].to_dict()["confidence"] == 0.0

    def test_floored_confidence_serializes_below_threshold(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100], conf=0.8499)],
            {0x1000: "a.c", 0x1100: "b.c"},
        )
        assert len(recs) == 1
        assert recs[0].to_dict()["confidence"] == 0.84


class TestMove:
    def test_one_stray_function_recommends_move(self) -> None:
        recs = recommend_layout(
            [_cluster(3, [0x1000, 0x1100, 0x1200])],
            {0x1000: "a.c", 0x1100: "a.c", 0x1200: "b.c"},
        )
        assert len(recs) == 1
        assert recs[0].kind == "move"
        assert recs[0].functions == [0x1200]


class TestSplit:
    def test_file_spanning_clusters_recommends_split(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000]), _cluster(1, [0x2000])],
            {0x1000: "a.c", 0x2000: "a.c"},
        )
        kinds = [r.kind for r in recs]
        assert "split" in kinds

    def test_merged_file_not_also_split(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100, 0x1200])],
            {0x1000: "a.c", 0x1100: "b.c", 0x1200: "b.c"},
        )
        # Exact one recommendation: a bare ``all(kind != "split")`` also
        # passes when layout advice regresses to recommending nothing.
        assert len(recs) == 1
        assert recs[0].kind == "move"
        assert recs[0].functions == [0x1000]


class TestFlagConflicts:
    def test_divergent_cflags_flagged_and_command_cleared(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100])],
            {0x1000: "a.c", 0x1100: "b.c"},
        )
        assert recs and recs[0].kind == "move"
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100, 0x1200, 0x1300])],
            {0x1000: "a.c", 0x1100: "a.c", 0x1200: "b.c", 0x1300: "b.c"},
        )
        assert recs and recs[0].kind == "merge"
        flag_conflicts(recs, {0x1000: "/O1", 0x1100: "/O1", 0x1200: "/O2", 0x1300: "/O2"})
        assert "CFLAGS" in " ".join(recs[0].evidence)
        assert recs[0].command == ""

    def test_matching_cflags_keep_command(self) -> None:
        recs = recommend_layout(
            [_cluster(0, [0x1000, 0x1100, 0x1200, 0x1300])],
            {0x1000: "a.c", 0x1100: "a.c", 0x1200: "b.c", 0x1300: "b.c"},
        )
        flag_conflicts(recs, {})
        # Exact: a prefix check also passes a truncated ``rebrew source
        # merge`` with no files/output, which the user cannot run.
        assert recs[0].command == "rebrew source merge a.c b.c --output merged_tu0.c --consolidate"


class TestHygieneLanes:
    def test_link_order_silent_when_in_order(self) -> None:
        assert recommend_link_order(["a.c", "b.c"], ["a.c", "b.c"]) is None

    def test_link_order_fires_on_drift(self) -> None:
        rec = recommend_link_order(["b.c", "a.c"], ["a.c", "b.c"])
        assert rec is not None
        assert rec.kind == "link-order"
        assert rec.applyable
        assert rec.command == "rebrew build link-order --apply"

    def test_orphans_empty_is_silent(self) -> None:
        assert recommend_orphans([]) is None

    def test_orphans_lists_prunable(self) -> None:
        rec = recommend_orphans([{"module": "m", "va": "0x1000"}])
        assert rec is not None
        assert rec.command == "rebrew orphans prune"
        assert rec.applyable

    def test_lint_only_fixable_codes_fire(self) -> None:
        assert recommend_lint_fixable([("a.c", "W024")]) is None
        rec = recommend_lint_fixable([("a.c", "W029"), ("b.c", "W024")])
        assert rec is not None
        assert rec.command == "rebrew lint --fix"
        assert rec.files == ["a.c"]
        assert {"W029", "W016"} == FIXABLE_LINT

    def test_shared_twins_one_rec_per_group(self) -> None:
        recs = recommend_shared_twins([["b.c", "a.c"]])
        assert len(recs) == 1
        assert recs[0].files == ["a.c", "b.c"]
        assert "--shared" in recs[0].command
        assert recs[0].applyable

    def test_next_action_empty_is_silent(self) -> None:
        assert recommend_next_action("", "") is None

    def test_next_action_points_at_todo_command(self) -> None:
        rec = recommend_next_action("rebrew test 0x1000", "fix-delta: 4B diff")
        assert rec is not None
        assert rec.kind == "next-action"
        assert rec.command == "rebrew test 0x1000"

    def test_merge_sweep_hint_needs_unproven_clusters(self) -> None:
        assert recommend_merge_sweep_hint(0) is None
        assert recommend_merge_sweep_hint(1) is None
        rec = recommend_merge_sweep_hint(2)
        assert rec is not None
        assert rec.command == "rebrew match partitions --dry-run"


class TestRound1Lanes:
    def test_flag_split_silent_when_uniform(self) -> None:
        recs = recommend_flag_split(
            {0x1000: "a.c", 0x1100: "a.c"},
            {0x1000: ("", "/O1"), 0x1100: ("", "/O1")},
        )
        assert recs == []

    def test_flag_split_fires_on_mixed_flags(self) -> None:
        recs = recommend_flag_split(
            {0x1000: "a.c", 0x1100: "a.c"},
            {0x1000: ("", "/O1"), 0x1100: ("", "/O2")},
        )
        assert len(recs) == 1
        assert recs[0].kind == "flag-split"
        assert recs[0].files == ["a.c"]
        assert recs[0].command == "rebrew source split a.c"

    def test_flag_split_ignores_functions_without_overrides(self) -> None:
        recs = recommend_flag_split({0x1000: "a.c"}, {})
        assert recs == []

    def test_fix_sizes_silent_when_sized(self) -> None:
        assert recommend_fix_sizes({0x1000: 64}) is None

    def test_fix_sizes_lists_unsized(self) -> None:
        rec = recommend_fix_sizes({0x1000: 0, 0x1100: 32})
        assert rec is not None
        assert rec.kind == "fix-sizes"
        assert rec.functions == [0x1000]
        assert rec.command == "rebrew verify --fix-sizes"

    def test_lint_errors_grouped_per_file(self) -> None:
        recs = recommend_lint_errors(
            [("a.c", "E013", "dup"), ("a.c", "E002", "va"), ("b.c", "E001", "marker")]
        )
        assert [r.files for r in recs] == [["a.c"], ["b.c"]]
        assert all(r.kind == "lint-errors" for r in recs)
        assert recs[0].command == "rebrew lint a.c"

    def test_lint_errors_empty_is_silent(self) -> None:
        assert recommend_lint_errors([]) == []

    def test_foreign_sources_empty_is_silent(self) -> None:
        assert recommend_foreign_sources([], "game") is None

    def test_foreign_sources_names_excluded_files(self) -> None:
        rec = recommend_foreign_sources(["other/tu.c"], "game")
        assert rec is not None
        assert rec.kind == "foreign-sources"
        assert rec.files == ["other/tu.c"]


class TestRound2Lanes:
    def test_cluster_fill_points_at_neighbor_file(self) -> None:
        recs = recommend_cluster_fill(
            [_cluster(0, [0x1000, 0x1100, 0x1200])],
            {0x1000: "a.c", 0x1100: "a.c"},
            {0x1000, 0x1100, 0x1200},
        )
        assert len(recs) == 1
        assert recs[0].kind == "cluster-fill"
        assert recs[0].functions == [0x1200]
        assert "rebrew skeleton 0x00001100" not in recs[0].command
        assert "0x00001200 --append a.c" in recs[0].command

    def test_cluster_fill_silent_when_fully_reversed(self) -> None:
        recs = recommend_cluster_fill(
            [_cluster(0, [0x1000, 0x1100])],
            {0x1000: "a.c", 0x1100: "a.c"},
            {0x1000, 0x1100},
        )
        assert recs == []

    def test_cluster_fill_ignores_non_inventory_vas(self) -> None:
        recs = recommend_cluster_fill(
            [_cluster(0, [0x1000, 0x9999])],
            {0x1000: "a.c"},
            {0x1000},
        )
        assert recs == []

    def test_matched_orphans_flag_reattach_not_prune(self) -> None:
        recs = recommend_matched_orphans(
            [{"module": "m", "va": "0x1000", "store": "rebrew-functions.toml", "status": "EXACT"}]
        )
        assert len(recs) == 1
        assert recs[0].kind == "matched-orphans"
        assert recs[0].command == "repair source binding for m 0x1000 (never --include-matched)"
        assert recs[0].evidence == ["m 0x1000 claims EXACT with no binding"]
        assert recs[0].functions == []
        assert recs[0].applyable is False

    def test_matched_orphans_silent_for_prunable(self) -> None:
        assert recommend_matched_orphans([{"module": "m", "va": "0x1", "status": "STUB"}]) == []

    def test_data_drift_points_at_verify_data(self) -> None:
        rec = recommend_data_drift([("m", 0x2000, "g_flag")])
        assert rec is not None
        assert rec.kind == "data-drift"
        assert rec.command == "rebrew verify --data"
        assert rec.functions == [0x2000]
        assert rec.evidence == ["1 data symbol at another address (g_flag)"]

    def test_data_drift_empty_is_silent(self) -> None:
        assert recommend_data_drift([]) is None

    def test_stub_sort_silent_when_covered(self) -> None:
        assert recommend_stub_sort([0x1000], {0x1000}) is None

    def test_stub_sort_lists_unannotated(self) -> None:
        rec = recommend_stub_sort([0x1000, 0x1100], {0x1000})
        assert rec is not None
        assert rec.functions == [0x1100]

    def test_build_check_points_at_command(self) -> None:
        rec = recommend_build_check([{"obj": "a.obj", "flag": "/O2"}])
        assert rec is not None
        assert rec.command == "rebrew build check"

    def test_build_check_empty_is_silent(self) -> None:
        assert recommend_build_check([]) is None


class TestRound3Lanes:
    def test_verify_failures_surface_actionable_statuses(self) -> None:
        from types import SimpleNamespace as NS

        recs = recommend_verify_failures(
            {
                "0x00001000": NS(status="COMPILE_ERROR"),
                "0x00001100": NS(status="EXTRACT_ERROR"),
                "0x00001200": NS(status="MISSING_SIZE"),
                "0x00001300": NS(status="EXACT"),
                "0x00001400": NS(status="NEAR_MATCHING"),
            }
        )
        assert [r.command for r in recs] == [
            "rebrew test 0x00001000",
            "rebrew test 0x00001100",
            "rebrew verify --fix-sizes",
        ]
        assert all(r.kind == "verify-failures" for r in recs)

    def test_verify_failures_skips_bad_keys(self) -> None:
        from types import SimpleNamespace as NS

        assert recommend_verify_failures({"nope": NS(status="COMPILE_ERROR")}) == []
        assert recommend_verify_failures({}) == []

    def test_missing_externs_points_at_skeleton(self) -> None:
        recs = recommend_missing_externs(
            [("a.c", "helper"), ("b.c", "helper"), ("a.c", "known")],
            {"known", "_known"},
        )
        assert len(recs) == 1
        assert recs[0].command == "rebrew skeleton <va> --name helper"
        assert "2 files" in recs[0].evidence[0]

    def test_missing_externs_silent_when_defined(self) -> None:
        assert recommend_missing_externs([("a.c", "helper")], {"helper", "_helper"}) == []

    def test_decorated_known_name_is_not_missing(self) -> None:
        """A defined decorated symbol is not a missing extern.

        ``lstrip("_")`` left ``hook@@12`` and ``@keeps@4`` unknown to a
        call of ``hook`` or ``keeps``, and it treated ``__foo`` as
        ``foo``. ``foo`` stays missing. A cdecl ``_bar`` still covers
        ``bar``. ``other`` stays missing.
        """
        recs = recommend_missing_externs(
            [
                ("a.c", "hook"),
                ("a.c", "keeps"),
                ("a.c", "sleepish"),
                ("a.c", "_foo"),
                ("a.c", "foo"),
                ("a.c", "bar"),
                ("a.c", "other"),
            ],
            {"hook@@12", "@keeps@4", "_sleepish@4", "__foo", "_bar"},
        )
        missing = {rec.command for rec in recs}
        assert missing == {
            "rebrew skeleton <va> --name foo",
            "rebrew skeleton <va> --name other",
        }

    def test_hygiene_lane_does_not_strip_a_double_underscore(self, tmp_path: Any) -> None:
        """The hygiene lane must not mark ``foo`` known because ``__foo`` exists.

        ``lstrip("_")`` on the symbol added ``foo`` before the C-name
        expansion, so an extern ``foo`` was silent. ``hook@@12`` still
        covers ``hook``. ``__foo`` still covers ``_foo``.
        """
        import rebrew.recommend as rec

        (tmp_path / "caller.c").write_text(
            "extern int foo(void);\n"
            "extern int other(void);\n"
            "extern int hook(void);\n"
            "extern int _foo(void);\n",
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            source_ext=".c",
            module="GAME",
            target_name="GAME",
            ignored_symbols=(),
        )
        recs = rec._collect_hygiene(cfg, set(), {0x2000: "hook@@12", 0x3000: "__foo"})
        missing = {r.command for r in recs if r.kind == "missing-externs"}
        assert "rebrew skeleton <va> --name foo" in missing
        assert "rebrew skeleton <va> --name other" in missing
        assert "rebrew skeleton <va> --name hook" not in missing
        assert "rebrew skeleton <va> --name _foo" not in missing

    def test_default_names_flagged(self) -> None:
        recs = recommend_default_names([(0x1000, "FUN_00001000"), (0x1100, "real_name")])
        assert len(recs) == 1
        assert recs[0].kind == "default-names"
        assert recs[0].functions == [0x1000]

    def test_default_names_silent_when_named(self) -> None:
        assert recommend_default_names([(0x1000, "real_name")]) == []

    def test_stale_cache_fires_when_sources_newer(self) -> None:
        rec = recommend_stale_cache(100.0, 200.0)
        assert rec is not None
        assert rec.command == "rebrew verify"

    def test_stale_cache_silent_when_fresh(self) -> None:
        assert recommend_stale_cache(200.0, 100.0) is None
        assert recommend_stale_cache(100.0, 100.0) is None


class TestRound4Lanes:
    def test_duplicate_globals_groups_files(self) -> None:
        recs = recommend_duplicate_globals([("a.c", "g_x"), ("b.c", "g_x"), ("a.c", "g_y")])
        assert len(recs) == 1
        assert recs[0].files == ["a.c", "b.c"]
        assert recs[0].evidence == ["global 'g_x' annotated in 2 files"]
        assert recs[0].command == "keep one definition of g_x, extern elsewhere"

    def test_duplicate_globals_silent_when_unique(self) -> None:
        assert recommend_duplicate_globals([("a.c", "g_x")]) == []

    def test_stale_markers_groups_per_file(self) -> None:
        recs = recommend_stale_addresses([("a.c", "0x1000"), ("a.c", "0x1100")])
        assert len(recs) == 1
        assert recs[0].command == "rebrew lint a.c"
        assert recs[0].files == ["a.c"]
        assert recs[0].evidence == ["2 stale addresses: 0x1000, 0x1100"]

    def test_the_detail_does_not_repeat_the_kind(self) -> None:
        from rebrew.recommend import _detail_text

        [named] = recommend_default_names([(0x1000, "FUN_00001000")])
        assert _detail_text(named) == "1 function with default names"
        named.files = ["a.c", "b.c"]
        assert _detail_text(named) == "a.c, b.c\n[dim]1 function with default names[/dim]"

    def test_a_merge_is_a_count_and_an_address_range(self) -> None:
        from rebrew.recommend import _detail_text, _rec, _table_rank

        merge = _rec(
            "merge",
            ["gaps: 2 padding"],
            "rebrew source merge a.c b.c",
            confidence=0.5,
            files=["a.c", "b.c"],
            functions=[0x401000, 0x401200, 0x401100],
        )
        assert _detail_text(merge) == (
            "3 functions in 2 files, 0x00401000 to 0x00401200\n[dim]gaps: 2 padding[/dim]"
        )
        move = _rec("move", [], "", functions=[0x401000], files=["a.c", "b.c"])
        assert _detail_text(move) == "a.c, b.c\n0x00401000"
        advice, errors = _rec("default-names", [], ""), _rec("lint-errors", [], "")
        assert sorted([merge, advice, errors], key=_table_rank) == [errors, advice, merge]

    def test_stale_markers_empty_is_silent(self) -> None:
        assert recommend_stale_addresses([]) == []

    def test_start_data_lists_unchecked(self) -> None:
        rec = recommend_start_data([("m", 0x2000, "g_a"), ("m", 0x2004, "g_b")])
        assert rec is not None
        assert rec.command == "rebrew verify --data"
        assert rec.functions == [0x2000, 0x2004]

    def test_start_data_empty_is_silent(self) -> None:
        assert recommend_start_data([]) is None

    def test_backfill_blockers_counts_bare_stubs(self) -> None:
        rec = recommend_backfill_blockers(3)
        assert rec is not None
        assert rec.command == "rebrew source document-unmatched --backfill-blockers"
        assert rec.kind == "backfill-blockers"
        assert rec.evidence == ["3 STUBs without BLOCKER text"]
        assert rec.functions == []

    def test_backfill_blockers_zero_is_silent(self) -> None:
        assert recommend_backfill_blockers(0) is None


class TestLaneIsolation:
    def test_failing_lane_is_logged_not_raised(
        self, tmp_path: Any, monkeypatch: Any, caplog: Any
    ) -> None:
        import rebrew.recommend as rec

        def _boom(_pairs: Any) -> list[Any]:
            raise RuntimeError("boom")

        monkeypatch.setattr(rec, "recommend_default_names", _boom)
        cfg = SimpleNamespace(
            root=tmp_path, reversed_dir=tmp_path, metadata_dir=tmp_path, target_name="t"
        )
        with caplog.at_level(logging.WARNING, logger="rebrew.recommend"):
            recs = rec._collect_hygiene(cfg, set(), {0x1000: "FUN_00001000"})
        assert "the default-names check failed" in caplog.text
        assert "boom" in caplog.text
        assert isinstance(recs, list)


class TestHygieneBatchInputs:
    """Every lane reads the same tree, and lint reads both stores once."""

    @staticmethod
    def _cfg(tmp_path: Any) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            source_ext=".c",
            module="GAME",
            target_name="GAME",
            ignored_symbols=(),
        )

    def test_reuses_the_batch_scan(self, tmp_path: Any, monkeypatch: Any) -> None:
        import rebrew.recommend as rec
        import rebrew.source.discovery as sources

        (tmp_path / "caller.c").write_text("extern int foo(void);\n", encoding="utf-8")
        tree = sources.scan_files(tmp_path)
        walks: list[Any] = []

        def counted(*args: Any, **kwargs: Any) -> list[Any]:
            walks.append(args)
            return []

        monkeypatch.setattr(sources, "scan_files", counted)
        recs = rec._collect_hygiene(
            self._cfg(tmp_path), set(), {}, sources=[tmp_path / "caller.c"], scanned=tree
        )
        assert walks == []
        assert any(r.kind == "missing-externs" for r in recs)

    def test_lint_lane_preloads_stores_and_walks_given_sources(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        import rebrew.lint as lint
        import rebrew.recommend as rec

        source = tmp_path / "caller.c"
        source.write_text("extern int foo(void);\n", encoding="utf-8")
        captured: dict[str, Any] = {}
        index = ({0x1000}, [(0x1000, 0x1000, "f")])

        def fake_lint(path: Any, cfg: Any, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return lint.LintResult(path)

        monkeypatch.setattr(lint, "lint_file", fake_lint)
        monkeypatch.setattr(lint, "build_function_index", lambda cfg: index)
        rec._collect_hygiene(self._cfg(tmp_path), set(), {}, sources=[source])
        assert captured["preloaded_metadata"] == {}
        assert captured["preloaded_data_metadata"] == {}
        assert captured["preloaded_historical_sources"] == set()
        assert captured["metadata_directory"] == tmp_path
        assert captured["function_index"] is index


class TestApplyDispatch:
    @pytest.mark.parametrize(
        ("kind", "route"),
        [
            ("lint-fixable", "lint"),
            ("link-order", "build link-order"),
            ("orphans", "orphans prune"),
            ("shared-twins", "source merge"),
        ],
    )
    def test_safe_apply_uses_a_registered_operation(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch, kind: str, route: str
    ) -> None:
        """An apply lane must resolve its operation before reporting a result."""
        import typer
        from typer.core import TyperGroup
        from typer.testing import CliRunner

        from rebrew.recommend import Recommendation, _apply_safe

        calls: list[list[str]] = []

        def invoke(self: Any, application: Any, args: list[str]) -> SimpleNamespace:
            command = typer.main.get_command(application)
            for name in route.split():
                assert isinstance(command, TyperGroup)
                child = command.get_command(typer.Context(command), name)
                assert child is not None, f"Unregistered apply operation: {args}"
                command = child
            assert args[: len(route.split())] == route.split()
            assert "--prune" not in args
            calls.append(args)
            return SimpleNamespace(exit_code=0)

        monkeypatch.setattr(CliRunner, "invoke", invoke)
        cfg = SimpleNamespace(
            root=tmp_path, target_name="SERVER", shared_dir=tmp_path / "src" / "shared"
        )
        rec = Recommendation(
            kind=kind,
            cluster_id=0,
            functions=[],
            confidence=1.0,
            command=f"rebrew {route}",
            files=["a.c", "b.c"],
            applyable=True,
        )
        _apply_safe(cfg, [rec], json_mode=True)
        assert len(calls) == 1
        if kind == "shared-twins":
            assert "--force" in calls[0]
        else:
            assert calls[0][-2:] == ["--target", "SERVER"]

    def test_each_twin_group_merges_into_its_own_new_file_in_the_shared_dir(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two groups never share one ``--force`` output, and no existing file is replaced."""
        from typer.testing import CliRunner

        from rebrew.recommend import Recommendation, _apply_safe

        shared = tmp_path / "common"
        shared.mkdir()
        (shared / "alpha_twins.c").write_text("int kept(void) { return 1; }\n", encoding="utf-8")
        outputs: list[str] = []

        def invoke(self: Any, application: Any, args: list[str]) -> SimpleNamespace:
            outputs.append(args[args.index("-o") + 1])
            return SimpleNamespace(exit_code=0)

        monkeypatch.setattr(CliRunner, "invoke", invoke)
        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", shared_dir=shared)
        recs = [
            Recommendation(
                kind="shared-twins",
                cluster_id=n,
                functions=[],
                confidence=1.0,
                command="rebrew source merge",
                files=[f"{stem}.c", f"{stem}_v2.c"],
                applyable=True,
            )
            for n, stem in enumerate(("alpha", "beta"))
        ]
        _apply_safe(cfg, recs, json_mode=True)
        assert [Path(o).parent for o in outputs] == [shared, shared]
        assert len(set(outputs)) == 2
        assert str(shared / "alpha_twins.c") not in outputs

    def test_replayed_apply_reuses_the_twins_file_it_wrote(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rerun converges on ``<stem>_twins.c`` instead of minting ``_twins_2.c``.

        The first apply's merged file defines this group's body (plus the
        anchors ``source merge`` adds), so the replay picks the same path
        and ``--force`` rewrites identical bytes.  An existing twins file
        with different bodies is never reused.
        """
        from typer.testing import CliRunner

        from rebrew.recommend import Recommendation, _apply_safe, _new_twins_path

        shared = tmp_path / "common"
        shared.mkdir()
        body = "int alpha(void)\n{\n    return 1;\n}\n"
        for name in ("alpha.c", "alpha_v2.c"):
            (tmp_path / name).write_text(body, encoding="utf-8")
        (shared / "alpha_twins.c").write_text(
            "/* ADDRESS: GAME 0x401000 */\n" + body, encoding="utf-8"
        )
        inputs = [tmp_path / "alpha.c", tmp_path / "alpha_v2.c"]
        assert _new_twins_path(shared, "alpha", inputs) == shared / "alpha_twins.c"
        (shared / "alpha_twins.c").write_text("int kept(void) { return 1; }\n", encoding="utf-8")
        assert _new_twins_path(shared, "alpha", inputs) == shared / "alpha_twins_2.c"

        outputs: list[str] = []

        def invoke(self: Any, application: Any, args: list[str]) -> SimpleNamespace:
            outputs.append(args[args.index("-o") + 1])
            return SimpleNamespace(exit_code=0)

        monkeypatch.setattr(CliRunner, "invoke", invoke)
        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", shared_dir=shared)
        rec = Recommendation(
            kind="shared-twins",
            cluster_id=0,
            functions=[],
            confidence=1.0,
            command="rebrew source merge",
            files=[str(p) for p in inputs],
            applyable=True,
        )
        _apply_safe(cfg, [rec], json_mode=True)
        assert outputs == [str(shared / "alpha_twins_2.c")]

    def test_failed_child_is_not_recorded_as_applied(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json

        import typer
        from typer.testing import CliRunner

        from rebrew.recommend import Recommendation, _apply_safe

        def invoke(self: Any, application: Any, args: list[str]) -> SimpleNamespace:
            return SimpleNamespace(exit_code=2, exception=None)

        monkeypatch.setattr(CliRunner, "invoke", invoke)
        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        rec = Recommendation(
            kind="lint-fixable",
            cluster_id=0,
            functions=[],
            confidence=1.0,
            command="rebrew lint --fix",
            files=[],
            applyable=True,
        )
        with pytest.raises(typer.Exit) as caught:
            _apply_safe(cfg, [rec], json_mode=True)
        assert caught.value.exit_code == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["applied"] == []
        assert payload["failed"] == ["lint --fix (2)"]
