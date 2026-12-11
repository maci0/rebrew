"""Tests for rebrew.verify.cli diff_reports function."""

import pytest

from rebrew.verify.cli import diff_reports


class TestVerifyDiff:
    @pytest.mark.parametrize("status", ["COMPILE_ERROR", "MISSING_FILE", "FAIL"])
    def test_diff_unknown_status_is_regression(self, status: str) -> None:
        previous = {"results": [{"va": "0x10001000", "status": status}]}
        current = {"results": [{"va": "0x10001000", "status": "FUTURE_WEIRD"}]}

        diff = diff_reports(previous, current)

        assert len(diff["regressions"]) == 1
        assert diff["improvements"] == []
        assert diff["unchanged_count"] == 0

        reverse_diff = diff_reports(current, previous)

        assert len(reverse_diff["improvements"]) == 1
        assert reverse_diff["regressions"] == []
        assert reverse_diff["unchanged_count"] == 0

    def test_diff_no_changes(self) -> None:
        previous = {
            "results": [
                {"va": "0x10001000", "name": "func_a", "status": "EXACT", "delta": 0},
                {"va": "0x10002000", "name": "func_b", "status": "STUB", "delta": 3},
            ]
        }
        current = {
            "results": [
                {"va": "0x10001000", "name": "func_a", "status": "EXACT", "delta": 0},
                {"va": "0x10002000", "name": "func_b", "status": "STUB", "delta": 3},
            ]
        }

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["improvements"] == []
        assert diff["new"] == []
        assert diff["removed"] == []
        assert diff["unchanged_count"] == 2

    def test_compare_tolerates_huge_int_percent_and_nan_delta(self) -> None:
        """A hand-edited baseline with a past-float-range percent or a NaN
        delta must not crash ``--compare`` (``float(huge)`` / ``int(nan)``)."""
        previous = {
            "results": [
                {
                    "va": "0x1000",
                    "name": "a",
                    "status": "NEAR_MATCHING",
                    "match_percent": 10**400,
                    "delta": float("nan"),
                }
            ]
        }
        current = {
            "results": [
                {
                    "va": "0x1000",
                    "name": "a",
                    "status": "NEAR_MATCHING",
                    "match_percent": 0,
                    "delta": float("nan"),
                }
            ]
        }
        diff = diff_reports(previous, current)
        assert len(diff["regressions"]) == 1
        assert diff["regressions"][0]["delta"] == 0

    def test_diff_regression(self) -> None:
        diff = diff_reports(
            {"results": [{"va": "0x10001000", "name": "func_a", "status": "EXACT", "delta": 0}]},
            {"results": [{"va": "0x10001000", "name": "func_a", "status": "STUB", "delta": 4}]},
        )
        assert diff["regressions"][0]["previous_status"] == "EXACT"
        assert diff["regressions"][0]["current_status"] == "STUB"
        assert diff["regressions"][0]["delta"] == 4
        assert diff["improvements"] == []

    def test_diff_improvement(self) -> None:
        previous = {
            "results": [{"va": "0x10001000", "name": "func_a", "status": "STUB", "delta": 6}]
        }
        current = {
            "results": [{"va": "0x10001000", "name": "func_a", "status": "EXACT", "delta": 0}]
        }

        diff = diff_reports(previous, current)
        assert len(diff["improvements"]) == 1
        assert diff["improvements"][0]["previous_status"] == "STUB"
        assert diff["improvements"][0]["current_status"] == "EXACT"
        assert diff["regressions"] == []

    def test_diff_internal_error_is_regression(self) -> None:
        """A worker crash on a previously-EXACT function fails the gate closed:
        INTERNAL_ERROR on a formerly-passing VA is a regression (fail closed
        in both plain and --compare modes)."""
        previous = {
            "results": [{"va": "0x10001000", "name": "func_a", "status": "EXACT", "delta": 0}]
        }
        current = {
            "results": [
                {
                    "va": "0x10001000",
                    "name": "func_a",
                    "status": "INTERNAL_ERROR",
                    "message": "INTERNAL_ERROR: crash",
                    "delta": 0,
                }
            ]
        }

        diff = diff_reports(previous, current)
        assert len(diff["regressions"]) == 1
        assert diff["regressions"][0]["previous_status"] == "EXACT"
        assert diff["regressions"][0]["current_status"] == "INTERNAL_ERROR"
        assert diff["improvements"] == []
        assert diff["new"] == []
        assert diff["removed"] == []

    def test_diff_repeat_internal_error_not_regression(self) -> None:
        """INTERNAL_ERROR on both sides is unchanged, not a new regression."""
        row = {
            "va": "0x10001000",
            "name": "func_a",
            "status": "INTERNAL_ERROR",
            "message": "INTERNAL_ERROR: crash",
            "delta": 0,
        }
        previous = {"results": [dict(row)]}
        current = {"results": [dict(row)]}

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["unchanged_count"] == 1

    def test_diff_new_function(self) -> None:
        previous = {"results": []}
        current = {
            "results": [{"va": "0x10003000", "name": "func_new", "status": "RELOC", "delta": 0}]
        }

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["improvements"] == []
        assert len(diff["new"]) == 1
        assert diff["new"][0]["va"] == "0x10003000"
        assert diff["new"][0]["status"] == "RELOC"

    def test_diff_removed_function(self) -> None:
        previous = {
            "results": [
                {"va": "0x10004000", "name": "func_old", "status": "COMPILE_ERROR", "delta": 0}
            ]
        }
        current = {"results": []}

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["improvements"] == []
        assert len(diff["removed"]) == 1
        assert diff["removed"][0]["va"] == "0x10004000"
        assert diff["removed"][0]["status"] == "COMPILE_ERROR"

    def test_diff_mixed(self) -> None:
        previous = {
            "results": [
                {"va": "0x10001000", "name": "regress", "status": "EXACT", "delta": 0},
                {"va": "0x10002000", "name": "improve", "status": "STUB", "delta": 8},
                {"va": "0x10003000", "name": "same", "status": "RELOC", "delta": 0},
                {"va": "0x10004000", "name": "removed", "status": "FAIL", "delta": 0},
            ]
        }
        current = {
            "results": [
                {"va": "0x10001000", "name": "regress", "status": "COMPILE_ERROR", "delta": 2},
                {"va": "0x10002000", "name": "improve", "status": "EXACT", "delta": 0},
                {"va": "0x10003000", "name": "same", "status": "RELOC", "delta": 0},
                {"va": "0x10005000", "name": "new", "status": "MISSING_FILE", "delta": 0},
            ]
        }

        diff = diff_reports(previous, current)
        assert len(diff["regressions"]) == 1
        assert len(diff["improvements"]) == 1
        assert len(diff["new"]) == 1
        assert len(diff["removed"]) == 1
        assert diff["unchanged_count"] == 1

    def test_diff_same_status_unchanged(self) -> None:
        previous = {
            "results": [{"va": "0x10006000", "name": "func_same", "status": "STUB", "delta": 1}]
        }
        current = {
            "results": [{"va": "0x10006000", "name": "func_same", "status": "STUB", "delta": 12}]
        }

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["improvements"] == []
        assert diff["unchanged_count"] == 1

    def test_diff_reloc_to_exact_is_improvement(self) -> None:
        previous = {
            "results": [{"va": "0x10007000", "name": "func_reloc", "status": "RELOC", "delta": 0}]
        }
        current = {
            "results": [{"va": "0x10007000", "name": "func_reloc", "status": "EXACT", "delta": 0}]
        }

        diff = diff_reports(previous, current)
        assert len(diff["improvements"]) == 1
        assert diff["improvements"][0]["previous_status"] == "RELOC"
        assert diff["improvements"][0]["current_status"] == "EXACT"
        assert diff["regressions"] == []

    def test_diff_proven_to_reloc_is_improvement(self) -> None:
        """A baseline PROVEN row ranks below RELOC: a byte match is a win."""
        previous = {
            "results": [{"va": "0x10007020", "name": "func_p", "status": "PROVEN", "delta": 2}]
        }
        current = {
            "results": [{"va": "0x10007020", "name": "func_p", "status": "RELOC", "delta": 0}]
        }

        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert len(diff["improvements"]) == 1
        assert diff["improvements"][0]["previous_status"] == "PROVEN"
        assert diff["improvements"][0]["current_status"] == "RELOC"


class TestApplyOrPreviewStatus:
    """rebrew verify --dry-run must not write STATUS metadata."""

    def _entry(self) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(module="game", va=0x10001000, status="STUB")

    def test_dry_run_skips_writes(self, monkeypatch: object) -> None:
        from rebrew.verify.cli import _apply_or_preview_status

        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: calls.append(fixes),
        )
        _apply_or_preview_status([(self._entry(), "EXACT", 0)], object(), dry_run=True)
        assert calls == []

    def test_apply_writes(self, monkeypatch: object) -> None:
        from rebrew.verify.cli import _apply_or_preview_status

        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: calls.append(fixes),
        )
        entry = self._entry()
        cfg = object()
        _apply_or_preview_status([(entry, "EXACT", 0)], cfg, dry_run=False)
        # The payload, not just its cardinality, is what lands in the TOML.
        assert calls == [[(entry, "EXACT", 0)]]

    def test_dry_run_preview_skips_refused_updates(self, capsys: pytest.CaptureFixture) -> None:
        """The preview must only claim updates a real run would write.

        Parked SKIP never moves and a STUB's placeholder size-mismatch keeps
        the user's classification: neither would be written, so --dry-run
        must not claim them.
        """
        from types import SimpleNamespace

        from rebrew.verify.cli import _apply_or_preview_status

        parked = SimpleNamespace(module="game", va=0x10001000, status="SKIP")
        stub_mm = SimpleNamespace(module="game", va=0x10002000, status="STUB")
        promotable = SimpleNamespace(module="game", va=0x10003000, status="NEAR_MATCHING")

        # STUB -> SIZE_MISMATCH is refused; SKIP -> NEAR_MATCHING is refused.
        _apply_or_preview_status(
            [(stub_mm, "SIZE_MISMATCH", 0), (parked, "NEAR_MATCHING", 0)], object(), dry_run=True
        )
        out = capsys.readouterr()
        assert "would update" not in out.err
        assert "would update" not in out.out

        # A genuine promotion is still previewed.
        _apply_or_preview_status([(promotable, "EXACT", 0)], object(), dry_run=True)
        out = capsys.readouterr()
        assert "would update STATUS → EXACT for 0x10003000 (game)" in out.err

    def test_unknown_status_ranks_worst(self) -> None:
        """Unknown statuses default to worse than any known failure (fail
        closed): a new INTERNAL-something status in `new` trips the gate."""
        from rebrew.verify.cli import _STATUS_RANK, _gate_fails

        previous = {"results": []}
        current = {"results": [{"va": "0x10001000", "name": "new_fn", "status": "FUTURE_WEIRD"}]}
        diff = diff_reports(previous, current)
        assert diff["new"][0]["status"] == "FUTURE_WEIRD"
        unknown_rank = max(_STATUS_RANK.values()) + 1
        assert _STATUS_RANK.get("FUTURE_WEIRD", unknown_rank) > _STATUS_RANK["FAIL"]
        assert _gate_fails(diff, 0) is True

    def test_data_and_whole_binary_fail_the_gate(self) -> None:
        """Auxiliary --data / --whole-binary drift must fail like --text."""
        from rebrew.verify.cli import _gate_fails

        assert _gate_fails(None, 0) is False
        assert _gate_fails(None, 0, text_failed=1) is True
        assert _gate_fails(None, 0, data_failed=1) is True
        assert _gate_fails(None, 0, whole_failed=True) is True

    def test_compare_drop_threshold_named(self) -> None:
        """The same-rank match-percentage regression threshold is a named
        constant, not a magic literal."""
        from rebrew.verify.cli import _COMPARE_DROP_PCT, diff_reports

        assert _COMPARE_DROP_PCT == 5.0
        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 95.0}
            ]
        }
        current = {
            "results": [
                {
                    "va": "0x1000",
                    "name": "a",
                    "status": "NEAR_MATCHING",
                    "match_percent": 95.0 - _COMPARE_DROP_PCT - 0.1,
                }
            ]
        }
        diff = diff_reports(previous, current)
        assert len(diff["regressions"]) == 1

    def test_compare_exact_threshold_drop_is_not_regression(self) -> None:
        """Exactly 5.0 down (5.2 -> 0.2) is at, not past, the threshold.

        ``float(5.2) - 5.0`` is one ulp above ``float(0.2)``, so the
        float subtraction read an exact-threshold wobble as a drop.
        """
        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 5.2}
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 0.2}
            ]
        }
        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["unchanged_count"] == 1
