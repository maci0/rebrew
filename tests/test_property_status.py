"""Property-based tests for shared status helpers.

``count_statuses`` (rebrew.catalog.grid) and ``should_promote_status``
(rebrew.metadata.functions) are shared status helpers.  These hypothesis
tests pin the invariants that must hold for arbitrary annotation mixes:

- count_statuses counts each qualifying function VA once in the five buckets.
  Unbucketed statuses can fall outside the breakdown.
- The promotion properties cover the sampled statuses. Separate checks also
  cover STUB against MISSING_SIZE. The implementation protects earned
  statuses against tooling failures, which this generator does not sample.
- every KNOWN_STATUS is covered by the display + gate tables (no silent
  "unknown status" rendering or fail-open gating).
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from rebrew.catalog.grid import count_statuses
from rebrew.metadata.bindings import SourceBinding
from rebrew.metadata.functions import (
    canonical_status,
    is_status_parked,
    should_promote_status,
)

_STATUSES = [
    "EXACT",
    "RELOC",
    "NEAR_MATCHING",
    "NEAR_MATCH",
    "STUB",
    "SIZE_MISMATCH",
    "PROVEN",
    "SKIP",
    "",
]
_MARKERS = ["FUNCTION", "LIBRARY", "STUB", "GLOBAL", "DATA"]


_STATUS = st.sampled_from(_STATUSES)
_MODULE = st.sampled_from(("GAME", "SERVER", "MSVCRT", ""))
_MARKER = st.sampled_from(_MARKERS)


@st.composite
def annotation_list(draw: st.DrawFn) -> list[SourceBinding]:
    """A random list of annotations (may include duplicates per VA)."""
    count = draw(st.integers(min_value=0, max_value=30))
    out: list[SourceBinding] = []
    for _ in range(count):
        out.append(
            SourceBinding(
                va=draw(st.integers(min_value=0x1000, max_value=0x1000 + 200)),
                name=draw(st.text(min_size=1, max_size=12)),
                status=draw(_STATUS),
                size=draw(st.integers(min_value=1, max_value=256)),
                module=draw(_MODULE),
                kind=draw(_MARKER),
            )
        )
    return out


class TestCountStatusesInvariants:
    def _check_every_bucketed_va_counted_once(self, annos: list[SourceBinding]) -> None:  # type: ignore[misc]
        """Every function VA whose status intersects the five buckets is counted
        exactly once; statuses outside the buckets
        (SIZE_MISMATCH, "") legitimately fall through the breakdown (totals
        come from len(fn_vas))."""
        by_va: dict[int, list[SourceBinding]] = {}
        for a in annos:
            by_va.setdefault(a.va, []).append(a)
        bucketed_vas = {
            va
            for va, vas in by_va.items()
            if any(e.get("kind") not in ("GLOBAL", "DATA") for e in vas)
            and any(
                e.get("status")
                in ("EXACT", "RELOC", "PROVEN", "NEAR_MATCHING", "NEAR_MATCH", "STUB")
                for e in vas
            )
        }
        counts = count_statuses(by_va)
        assert sum(counts.values()) == len(bucketed_vas)

    def _check_no_phantom_counts(self, annos: list[SourceBinding]) -> None:  # type: ignore[misc]
        """Only the five known buckets are ever returned, each non-negative.

        The bucket total never exceeds the number of function VAs: a
        counter incremented per binding instead of per VA (or for a
        GLOBAL/DATA-only VA) inflates the total there, while the
        ``>= 0`` check alone passes any over-count.
        """
        by_va: dict[int, list[SourceBinding]] = {}
        for a in annos:
            by_va.setdefault(a.va, []).append(a)
        counts = count_statuses(by_va)
        assert set(counts) == {"EXACT", "RELOC", "PROVEN", "NEAR_MATCHING", "STUB"}
        assert all(v >= 0 for v in counts.values())
        function_vas = sum(1 for vas in by_va.values() if any(e.is_function for e in vas))
        assert sum(counts.values()) <= function_vas

    def _check_global_data_markers_excluded(self, annos: list[SourceBinding]) -> None:  # type: ignore[misc]
        """VAs whose ONLY markers are GLOBAL/DATA never count as functions."""
        by_va: dict[int, list[SourceBinding]] = {}
        for a in annos:
            by_va.setdefault(a.va, []).append(a)
        data_only = {
            va
            for va, vas in by_va.items()
            if vas and all(e.get("kind") in ("GLOBAL", "DATA") for e in vas)
        }
        counts = count_statuses(by_va)
        # Counted VAs can never include a data-only VA.
        # (A VA with both data and function markers IS counted — as a function.)
        total_counted_vas = sum(counts.values())
        assert total_counted_vas <= len(by_va) - len(data_only)

    @given(annotation_list())
    def test_generated_annotations_are_counted_per_va(self, annos: list[SourceBinding]) -> None:
        """Every count invariant over the same drawn annotations."""
        self._check_every_bucketed_va_counted_once(annos)
        self._check_no_phantom_counts(annos)
        self._check_global_data_markers_excluded(annos)

    def test_empty(self) -> None:
        assert count_statuses({}) == {
            "EXACT": 0,
            "RELOC": 0,
            "PROVEN": 0,
            "NEAR_MATCHING": 0,
            "STUB": 0,
        }

    def test_priority_wins(self) -> None:
        """A VA with both STUB and EXACT annotations counts once as EXACT."""
        by_va = {
            0x1000: [
                SourceBinding(va=0x1000, name="f", status="STUB"),
                SourceBinding(va=0x1000, name="f", status="EXACT"),
            ]
        }
        counts = count_statuses(by_va)
        assert counts == {"EXACT": 1, "RELOC": 0, "PROVEN": 0, "NEAR_MATCHING": 0, "STUB": 0}


class TestShouldPromoteStatusInvariants:
    @given(st.sampled_from(_STATUSES), st.sampled_from(_STATUSES))
    def test_never_promotes_to_unchanged(self, current: str, new: str) -> None:  # type: ignore[misc]
        """Same-status never promotes; every other sampled pair promotes
        unless SKIP parking or the STUB-placeholder rule refuses it.

        Asserted unconditionally: guarding on equality made the property
        pass vacuously for every unequal draw, so a regression promoting
        NEAR_MATCH -> NEAR_MATCHING (same canonical status) or refusing a
        plain EXACT -> RELOC change would have gone unseen.
        """
        cur = canonical_status(current)
        neu = canonical_status(new)
        expected = (
            cur != neu
            and not is_status_parked(cur)
            and not (cur == "STUB" and neu == "MISSING_SIZE")
        )
        assert should_promote_status(current, new) is expected

    @given(st.sampled_from(_STATUSES))
    def test_proven_yields_to_any_byte_verdict(self, new: str) -> None:  # type: ignore[misc]
        """Each distinct sampled status replaces PROVEN."""
        expected = canonical_status(new) != "PROVEN"
        assert should_promote_status("PROVEN", new) is expected

    @given(st.sampled_from(_STATUSES), st.sampled_from(_STATUSES))
    def test_parked_current_never_promotes(self, current: str, new: str) -> None:  # type: ignore[misc]
        """SKIP is user parking — no auto unpark, not even for EXACT/RELOC.

        The literal ``"SKIP"`` pair is asserted on every draw: guarding on
        ``is_status_parked(current)`` alone left the property empty for
        the (majority) non-SKIP draws.
        """
        assert should_promote_status("SKIP", new) is False
        if is_status_parked(current):
            assert should_promote_status(current, new) is False

    @given(st.sampled_from(_STATUSES))
    def test_only_a_measured_body_replaces_a_stub(self, current: str) -> None:  # type: ignore[misc]
        # Literal STUB asserted on every draw; the guard below additionally
        # covers any sampled spelling that canonicalizes to STUB.
        assert should_promote_status("STUB", "SIZE_MISMATCH") is True
        assert should_promote_status("STUB", "MISSING_SIZE") is False
        if canonical_status(current) == "STUB":
            assert should_promote_status(current, "SIZE_MISMATCH") is True
            assert should_promote_status(current, "MISSING_SIZE") is False

    @given(st.sampled_from(_STATUSES), st.sampled_from(_STATUSES))
    def test_symmetric_under_rule_set(self, current: str, new: str) -> None:  # type: ignore[misc]
        """Within the sampled domain, reject SKIP, unchanged statuses and a
        STUB that was not measured."""
        cur = canonical_status(current)
        neu = canonical_status(new)
        if is_status_parked(cur):
            expected = False
        else:
            expected = not (cur == "STUB" and neu == "MISSING_SIZE") and cur != neu
        assert should_promote_status(current, new) is expected

    def test_normal_promotion_allowed(self) -> None:
        assert should_promote_status("STUB", "EXACT") is True
        assert should_promote_status("NEAR_MATCHING", "RELOC") is True
        assert should_promote_status("EXACT", "STUB") is True  # demotion ok

    def test_near_match_alias_canonicalizes(self) -> None:
        assert canonical_status("near_match") == "NEAR_MATCHING"
        assert canonical_status("NEAR_MATCH") == "NEAR_MATCHING"
        # Alias must promote like NEAR_MATCHING (not an unknown parked state).
        assert should_promote_status("NEAR_MATCH", "EXACT") is True
        assert should_promote_status("NEAR_MATCHING", "NEAR_MATCH") is False

    def test_conditional_invariants_hold_exhaustively(self) -> None:
        """Every sampled pair hits the conditional properties above.

        Those properties assert only inside ``if``, so a run that never
        drew an equal pair (or a parked/STUB current) would pass without
        checking anything.  The sampled domain is finite (9 statuses):
        walk all 81 pairs deterministically instead.
        """
        for current in _STATUSES:
            for new in _STATUSES:
                if canonical_status(current) == canonical_status(new):
                    assert should_promote_status(current, new) is False, (current, new)
                if is_status_parked(current):
                    assert should_promote_status(current, new) is False, (current, new)
            if canonical_status(current) == "STUB":
                assert should_promote_status(current, "SIZE_MISMATCH") is True
                assert should_promote_status(current, "MISSING_SIZE") is False

    def test_skip_refuses_byte_match(self) -> None:
        assert should_promote_status("SKIP", "EXACT") is False
        assert should_promote_status("SKIP", "RELOC") is False
        assert should_promote_status("skip", "NEAR_MATCHING") is False
        assert is_status_parked("SKIP") is True


class TestVocabularyCoverage:
    """Every KNOWN_STATUS must be covered by the display + gate tables.

    The canonical vocabulary lives in ``rebrew.workspace.status``. The
    metadata re-export, terminal and report colors, and compare-gate
    ranks (``_STATUS_RANK`` and ``_STATUS_ORDER`` in ``rebrew.verify.cli``)
    must cover every known status.
    """

    def test_colors_cover_known_statuses(self) -> None:
        from rebrew.status_style import STATUS_COLORS
        from rebrew.workspace.status import COVERAGE_DB_STATUSES, KNOWN_STATUSES

        missing = set(KNOWN_STATUSES) - set(STATUS_COLORS)
        assert not missing, f"statuses without display color: {missing}"
        # The UNKNOWN status is stored in COVERAGE_DB_STATUSES and painted in STATUS_HEX;
        # terminal tables must not fall back to red for it.
        assert set(COVERAGE_DB_STATUSES) <= set(STATUS_COLORS)
        assert STATUS_COLORS["UNKNOWN"] != "red"

    def test_hex_marks_cover_known_statuses(self) -> None:
        from typing import get_args

        from rebrew.compiler.compile import CompareStatus
        from rebrew.status_style import STATUS_HEX
        from rebrew.workspace.status import KNOWN_STATUSES

        # report/dashboard render ``status-<STATUS>`` for whatever a row
        # carries, so a status with no STATUS_HEX mark is unstyled ink.
        # CompareStatus adds the never-persisted INTERNAL_ERROR/NOT_RUN,
        # which depgraph renders straight from STATUS_HEX.
        assert not (set(KNOWN_STATUSES) - set(STATUS_HEX))
        missing = set(get_args(CompareStatus)) - set(STATUS_HEX)
        assert not missing, f"compare statuses without page mark: {missing}"

    def test_gate_ranks_cover_known_statuses(self) -> None:
        from rebrew.verify.cli import _STATUS_ORDER, _STATUS_RANK
        from rebrew.workspace.status import KNOWN_STATUSES

        # INTERNAL_ERROR is deliberately absent from metadata (verify never
        # persists tooling crashes) but must still rank in the gate tables.
        for table in (_STATUS_RANK, _STATUS_ORDER):
            missing = set(KNOWN_STATUSES) - set(table)
            assert not missing, f"statuses without gate rank: {missing}"
        assert "INTERNAL_ERROR" not in KNOWN_STATUSES
        assert "INTERNAL_ERROR" in _STATUS_RANK and "INTERNAL_ERROR" in _STATUS_ORDER

    def test_earned_is_matched_plus_proven(self) -> None:
        from rebrew.workspace.status import EARNED_STATUSES, MATCHED_STATUSES

        # Every "protect the work a reverser earned" caller reads this tuple;
        # PROVEN is not a byte match but only a new prove run restores it.
        assert (*MATCHED_STATUSES, "PROVEN") == EARNED_STATUSES
        assert "PROVEN" not in MATCHED_STATUSES

    def test_compare_status_literal_matches_vocabulary(self) -> None:
        from typing import get_args

        from rebrew.compiler.compile import CompareStatus
        from rebrew.workspace.status import KNOWN_STATUSES

        # CompareResult.status is persisted verbatim by test/verify, so the
        # Literal must be exactly the persisted vocabulary plus the two
        # never-persisted outcomes: a tooling crash and a remote compile the
        # service never ran.
        assert set(get_args(CompareStatus)) == KNOWN_STATUSES | {"INTERNAL_ERROR", "NOT_RUN"}


def _relative_luminance(hex_color: str) -> float:
    """WCAG relative luminance of ``#rgb`` / ``#rrggbb``."""
    digits = hex_color.lstrip("#")
    if len(digits) == 3:
        digits = "".join(c * 2 for c in digits)
    channels = [int(digits[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    # WCAG 2.x relative-luminance knee is 0.04045 (not the older 0.03928).
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast_ratio(a: str, b: str) -> float:
    la, lb = _relative_luminance(a), _relative_luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


class TestStatusMarkContrast:
    """status_style.STATUS_HEX claims WCAG AA on both surfaces it is used on."""

    def test_text_marks_meet_aa_on_page_surfaces(self) -> None:
        from rebrew.status_style import STATUS_HEX

        # A status mark is body text in the report function table and the
        # dashboard rows/cards: on the white surface, on the sunken page
        # background, and on the hover tint.
        assert STATUS_HEX, "no status marks to check"
        for status, color in STATUS_HEX.items():
            for surface in ("#ffffff", "#f5f5f5", "#f9f9f9"):
                ratio = _contrast_ratio(color, surface)
                assert ratio >= 4.5, f"{status} {color} on {surface}: {ratio:.2f}"

    def test_graph_fills_carry_white_type(self) -> None:
        from rebrew.status_style import STATUS_HEX

        # Mermaid/DOT draw white type on the same value as a node fill.
        assert STATUS_HEX, "no status marks to check"
        for status, color in STATUS_HEX.items():
            ratio = _contrast_ratio(color, "#ffffff")
            assert ratio >= 4.5, f"{status} fill {color} with white type: {ratio:.2f}"
