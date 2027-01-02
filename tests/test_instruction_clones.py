"""Tests for rebrew.compare.instruction_clones: common instruction runs and identical groups."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from cli_json import cli_payload
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

import rebrew.app.main
import rebrew.compare.similar as similar_mod
from rebrew.compare.instruction_clones import (
    MAX_SUBMATCH_INSTRUCTIONS,
    NormalizedInsn,
    cluster_units,
    find_common_runs,
    normalize_operands,
    normalized_instructions,
)

runner = CliRunner()

# push ebp ; mov ebp, esp ; sub esp, 4
PROLOGUE = b"\x55\x8b\xec\x83\xec\x04"
# leave ; ret
EPILOGUE = b"\xc9\xc3"
# mov eax, 1 ; mov ebx, 2 ; xor ecx, ecx ; ret
UNRELATED = b"\xb8\x01\x00\x00\x00\xbb\x02\x00\x00\x00\x31\xc9\xc3"


def _insns(code: bytes) -> list[NormalizedInsn]:
    return normalized_instructions(code, 0x1000)


def _keyed(keys: str, base: int) -> list[NormalizedInsn]:
    return [NormalizedInsn(va=base + i, size=1, text=k, key=k) for i, k in enumerate(keys)]


class TestNormalization:
    def test_capstone_handle_is_requested_once_at_first_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare import instruction_clones

        original = instruction_clones.capstone_handle
        calls = []

        def track_handle(arch: int, mode: int) -> object:
            calls.append((arch, mode))
            return original(arch, mode)

        code = bytes.fromhex("550fb6c00fb6c1c3")
        expected = normalized_instructions(code, 0x1000, _via_full_capstone=True)
        monkeypatch.setattr(instruction_clones, "capstone_handle", track_handle)
        assert _insns(b"\x55\xc3")
        assert calls == []
        assert _insns(code) == expected
        assert len(calls) == 1

    def test_registers_and_immediates_masked(self) -> None:
        assert normalize_operands("eax, ebx") == "R, R"
        assert normalize_operands("esp, 4") == "R, IMM"
        assert normalize_operands("eax, [ebp + 0x10]") == normalize_operands("eax, [ebp + 8]")

    def test_sequences_differing_only_in_immediate_match(self) -> None:
        a = _insns(PROLOGUE + b"\xc3")  # sub esp, 4
        b = _insns(b"\x55\x8b\xec\x83\xec\x08\xc3")  # sub esp, 8
        assert [i.key for i in a] == [i.key for i in b]

    def test_register_boundaries_preserve_names_that_include_registers(self) -> None:
        assert normalize_operands("éax, éeax, eax_slot, eax, st(2)") == "éax, éeax, eax_slot, R, R"


class TestFindCommonRuns:
    def test_one_common_run(self) -> None:
        left = _insns(PROLOGUE + EPILOGUE)
        right = _insns(b"\xb8\x01\x00\x00\x00" + PROLOGUE + EPILOGUE)
        runs = find_common_runs(left, right)
        assert len(runs) == 1
        assert runs[0].length == 5
        assert runs[0].left_va == 0x1000
        assert runs[0].right_va == 0x1000 + 5  # after `mov eax, 1`
        assert runs[0].instructions[0] == "push ebp"

    @pytest.mark.parametrize(
        ("left_keys", "right_keys"), [("abab", "abab"), ("abab", "abababab"), ("abababab", "abab")]
    )
    def test_complete_prefix_uses_earliest_addresses(self, left_keys: str, right_keys: str) -> None:
        left = _keyed(left_keys, 0x1000)
        right = _keyed(right_keys, 0x2000)
        runs = find_common_runs(left, right, min_run=2)
        assert [(run.left_va, run.right_va, run.length) for run in runs] == [(0x1000, 0x2000, 4)]
        assert runs[0].instructions == [insn.text for insn in left[:4]]

    def test_no_common_run(self) -> None:
        left = _insns(PROLOGUE + EPILOGUE)
        right = _insns(UNRELATED)
        assert find_common_runs(left, right) == []

    @pytest.mark.parametrize("swap", [False, True])
    @pytest.mark.parametrize("suffix", ["abcd", "abcd" * 64])
    def test_contained_long_stream_uses_earliest_occurrence(self, swap: bool, suffix: str) -> None:
        keys = "abcd" * 64
        short = _keyed(keys, 0x1000)
        long = _keyed("x" + keys + suffix, 0x2000)
        left, right = (long, short) if swap else (short, long)
        starts = (0x2001, 0x1000) if swap else (0x1000, 0x2001)
        runs = find_common_runs(left, right)
        assert [(run.left_va, run.right_va, run.length) for run in runs] == [(*starts, len(keys))]

    def test_run_below_minimum_is_dropped(self) -> None:
        left = _insns(PROLOGUE + EPILOGUE)
        right = _insns(EPILOGUE + b"\xb8\x01\x00\x00\x00")
        assert find_common_runs(left, right, min_run=4) == []
        short = find_common_runs(left, right, min_run=2)
        assert len(short) == 1
        assert short[0].length == 2

    def test_contiguous_run_beats_scattered_matches(self) -> None:
        # Six scattered matches outnumber the four-instruction run; the run must still be found.
        left = _keyed("ABCD123456", 0x1000)
        right = _keyed("1x2x3x4x5x6ABCD", 0x2000)
        runs = find_common_runs(left, right, min_run=4)
        assert [(run.left_va, run.right_va, run.length) for run in runs] == [(0x1000, 0x200B, 4)]

    @given(
        st.text(alphabet="abc", max_size=24),
        st.text(alphabet="abc", max_size=24),
        st.integers(1, 4),
    )
    def test_longest_run_is_the_longest_common_substring(
        self, left: str, right: str, min_run: int
    ) -> None:
        longest = max(
            (
                k
                for i in range(len(left))
                for j in range(len(right))
                for k in range(1, min(len(left) - i, len(right) - j) + 1)
                if left[i : i + k] == right[j : j + k]
            ),
            default=0,
        )
        runs = find_common_runs(_keyed(left, 0), _keyed(right, 0x100), min_run=min_run)
        assert max((run.length for run in runs), default=0) == (
            longest if longest >= min_run else 0
        )
        for run in runs:
            assert (
                left[run.left_va : run.left_va + run.length]
                == right[run.right_va - 0x100 : run.right_va - 0x100 + run.length]
            )

    def test_empty_side_yields_no_runs(self) -> None:
        assert find_common_runs([], _insns(EPILOGUE)) == []

    @pytest.mark.parametrize(
        ("left_keys", "right_keys", "short_run"),
        [("abcd", "acbd", 2), ("abcd", "abce", 3), ("abcdefghi", "abcdefghj", 8)],
    )
    def test_long_streams_with_only_short_runs(
        self, left_keys: str, right_keys: str, short_run: int
    ) -> None:
        left = _keyed(left_keys * 64, 0x1000)
        right = _keyed(right_keys * 64, 0x2000)
        assert find_common_runs(left, right, min_run=short_run + 1) == []
        assert (
            max(run.length for run in find_common_runs(left, right, min_run=short_run)) == short_run
        )

    def test_long_streams_keep_a_run_at_the_end(self) -> None:
        left = _keyed("abcd" * 64 + "wxyz", 0x1000)
        right = _keyed("acbd" * 63 + "acbe" + "wxyz", 0x2000)
        runs = find_common_runs(left, right)
        assert [(run.left_va, run.right_va, run.length) for run in runs] == [(0x1100, 0x2100, 4)]

    def test_short_matches_between_qualifying_runs_are_ignored(self) -> None:
        left = _keyed("abcd--XX--EFGHI", 0x1000)
        right = _keyed("abcd++XX++EFGHI", 0x2000)
        runs = find_common_runs(left, right)
        assert [(run.left_va, run.right_va, run.length) for run in runs] == [
            (0x1000, 0x2000, 4),
            (0x100A, 0x200A, 5),
        ]

    def test_oversized_pair_is_refused(self) -> None:
        big = [
            NormalizedInsn(va=0x1000 + i, size=1, text="nop", key=f"nop{i}")
            for i in range(MAX_SUBMATCH_INSTRUCTIONS + 1)
        ]
        with pytest.raises(ValueError, match="quadratic"):
            find_common_runs(big, _insns(EPILOGUE))


def _unit(va: int, code: bytes, name: str = "") -> SimpleNamespace:
    from rebrew.compare.instruction_clones import FunctionUnit

    return FunctionUnit(va=va, size=len(code), name=name, instructions=_insns(code))


class TestClusterUnits:
    def test_three_identical_plus_one_distinct(self) -> None:
        units = [
            _unit(0x1000, PROLOGUE + EPILOGUE, "twin_a"),
            _unit(0x1100, PROLOGUE + EPILOGUE, "twin_b"),
            _unit(0x1200, PROLOGUE + EPILOGUE, "twin_c"),
            _unit(0x1300, UNRELATED, "other"),
        ]
        clusters = cluster_units(units)
        assert len(clusters) == 1
        assert clusters[0].size == 3
        assert clusters[0].members == [0x1000, 0x1100, 0x1200]
        assert clusters[0].names == ["twin_a", "twin_b", "twin_c"]
        assert clusters[0].instruction_count == 5

    def test_min_size_filters_and_validates(self) -> None:
        units = [
            _unit(0x1000, PROLOGUE + EPILOGUE),
            _unit(0x1100, PROLOGUE + EPILOGUE),
        ]
        assert cluster_units(units, min_size=2)[0].size == 2
        assert cluster_units(units, min_size=3) == []
        with pytest.raises(ValueError, match="min_size"):
            cluster_units(units, min_size=1)

    def test_largest_group_first(self) -> None:
        units = [
            _unit(0x1000, PROLOGUE + EPILOGUE),
            _unit(0x1100, PROLOGUE + EPILOGUE),
            _unit(0x1200, PROLOGUE + EPILOGUE),
            _unit(0x1300, UNRELATED),
            _unit(0x1400, UNRELATED),
        ]
        clusters = cluster_units(units)
        assert [c.size for c in clusters] == [3, 2]
        assert clusters[1].members == [0x1300, 0x1400]

    def test_units_without_instructions_are_ignored(self) -> None:
        clusters = cluster_units([_unit(0x1000, b""), _unit(0x1100, b"")])
        assert clusters == []


class TestLoadFunctionUnitsBatch:
    def test_batch_reads_binary_once_and_keeps_units(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """load_function_units reads every function's bytes in one batch."""
        from rebrew.compare import instruction_clones as clones
        from rebrew.formats import binary_loader

        code = PROLOGUE + EPILOGUE
        info = _pe_batch_info(code)
        loads = 0

        def counting_load(path: object) -> object:
            nonlocal loads
            loads += 1
            return info

        monkeypatch.setattr(binary_loader, "load_binary", counting_load)
        registry = {
            0x1000: {"canonical_size": len(code), "list_name": "a"},
            0x1100: {"canonical_size": len(code), "list_name": "b"},
            0x1200: {"canonical_size": 0, "list_name": "empty"},
            0x1300: {"canonical_size": len(code), "is_thunk": True, "list_name": "thunk"},
        }
        monkeypatch.setattr(clones, "_registry", lambda cfg: registry)
        cfg = SimpleNamespace(target_binary=None, capstone_arch=None, capstone_mode=None)
        # _cs_pair reads getattr defaults; None values would leak into capstone,
        # so drop them to exercise the defaults instead.
        del cfg.capstone_arch
        del cfg.capstone_mode
        units, skipped = clones.load_function_units(cfg)
        assert [u.name for u in units] == ["a", "b"]
        assert skipped == 0
        assert loads == 1

    def test_unreadable_bytes_counted_as_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A function whose batch-read bytes come back empty is reported.

        Silently dropping it understates the inventory: ``total_functions``
        is ``len(units)`` while ``skipped`` named only the limit cut, so a
        reader could not tell a complete inventory from a partial one.
        """
        from rebrew.compare import instruction_clones as clones
        from rebrew.formats import binary_loader

        code = PROLOGUE + EPILOGUE
        info = _pe_batch_info(code)
        monkeypatch.setattr(binary_loader, "load_binary", lambda path: info)
        registry = {
            0x1000: {"canonical_size": len(code), "list_name": "a"},
            0x1100: {"canonical_size": len(code), "list_name": "b"},
        }
        monkeypatch.setattr(clones, "_registry", lambda cfg: registry)
        monkeypatch.setattr(binary_loader, "extract_bytes_many", lambda path, ranges: [code, b""])
        cfg = SimpleNamespace(target_binary=None)
        units, skipped = clones.load_function_units(cfg)
        assert [u.name for u in units] == ["a"]
        assert skipped == 1


def _pe_batch_info(code: bytes) -> object:
    from rebrew.formats.binary_model import BinaryInfo, SectionInfo

    return BinaryInfo(
        path=None,
        format="pe",
        image_base=0x1000,
        text_va=0x1000,
        text_size=len(code),
        text_raw_offset=0,
        sections={
            ".text": SectionInfo(
                name=".text", va=0x1000, size=0x1000, file_offset=0, raw_size=0x1000
            )
        },
        _data=code + b"\x00" * (0x1000 - len(code)),
    )


class TestDeltaOverResembl:
    """These two functions are the delta over ``resembl``; do not reimplement either there.

    ``resembl`` (the sibling project, consumed through the optional
    ``similarity`` dependency group) is the similarity engine: MinHash + LSH over a
    persisted cross-project corpus, fragment queries, a hybrid
    Jaccard/Levenshtein score, and a snippet key that is already the SHA256 of
    its normalized code, so identical snippets collide in its index.  What it
    cannot report is the two properties pinned here:

    - ``find_common_runs`` reports WHERE in each function the shared
      instructions are, as ``(left_va, right_va, length)``.  A resemblance
      score is a single number with no offsets, so "these two functions are
      82 % alike" cannot say which part of one corresponds to which part of
      the other.
    - ``cluster_units`` reports WHICH functions of one target are identical
      after normalization, as group membership.  resembl answers "which stored
      snippets resemble this query" against its database, not "which of these
      forty functions are the same thunk" within the target in hand.

    A future change that adds an index, persistence, or an approximate
    near-neighbour search here would be a second answer to a question resembl
    already owns.
    """

    def test_runs_carry_offsets_and_groups_carry_membership(self) -> None:
        # Same instruction stream in both functions, shifted by a five-byte
        # `mov eax, 1` on the right: one run, with the right-hand offset
        # pointing PAST that instruction (a score cannot express this).
        left = _insns(PROLOGUE + EPILOGUE)
        right = _insns(b"\xb8\x01\x00\x00\x00" + PROLOGUE + EPILOGUE)
        runs = find_common_runs(left, right)
        assert [(r.left_va, r.right_va, r.length) for r in runs] == [(0x1000, 0x1005, 5)]

        # Group membership, not a ranking: three identical units and one
        # distinct means one group of exactly three members, and the distinct
        # unit appears in no group at all.
        units = [
            _unit(0x2000, PROLOGUE + EPILOGUE),
            _unit(0x2100, PROLOGUE + EPILOGUE),
            _unit(0x2200, PROLOGUE + EPILOGUE),
            _unit(0x2300, UNRELATED),
        ]
        clusters = cluster_units(units)
        assert [c.members for c in clusters] == [[0x2000, 0x2100, 0x2200]]
        assert all(0x2300 not in c.members for c in clusters)


class TestSubmatchCli:
    def _patch(self, monkeypatch: pytest.MonkeyPatch, report: dict) -> None:
        monkeypatch.setattr(
            similar_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(),
        )
        monkeypatch.setattr(similar_mod, "submatch_report", lambda cfg, a, b, min_run: report)

    def test_json_shape(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch(
            monkeypatch,
            {
                "left_va": "0x00001000",
                "right_va": "0x00002000",
                "left_name": "a",
                "right_name": "b",
                "left_instructions": 9,
                "right_instructions": 11,
                "min_run": 4,
                "runs": [
                    {
                        "left_va": "0x00001000",
                        "right_va": "0x00002005",
                        "length": 5,
                        "instructions": ["push ebp", "mov ebp, esp"],
                    }
                ],
            },
        )
        result = runner.invoke(
            rebrew.app.main.app,
            ["similarity", "function", "0x1000", "--submatch", "--other", "0x2000", "--json"],
        )
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["runs"][0]["length"] == 5
        assert payload["runs"][0]["right_va"] == "0x00002005"

    @pytest.mark.parametrize("value", ["0", "-3"])
    def test_min_run_below_one_is_a_usage_error(
        self, monkeypatch: pytest.MonkeyPatch, value: str
    ) -> None:
        """A run of zero instructions matches difflib's sentinel block and crashed."""
        monkeypatch.setattr(
            similar_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(),
        )
        result = runner.invoke(
            rebrew.app.main.app,
            [
                "similarity",
                "function",
                "0x1000",
                "--submatch",
                "--other",
                "0x2000",
                "--min-run",
                value,
            ],
        )
        assert result.exit_code == 2
        assert "--min-run" in result.output

    def test_missing_other_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            similar_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(),
        )
        result = runner.invoke(
            rebrew.app.main.app, ["similarity", "function", "0x1000", "--submatch", "--json"]
        )
        assert result.exit_code == 2
        assert "--other" in cli_payload(result)["error"]

    def test_render_without_runs_is_not_an_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch(
            monkeypatch,
            {
                "left_va": "0x00001000",
                "right_va": "0x00002000",
                "left_name": "",
                "right_name": "",
                "left_instructions": 3,
                "right_instructions": 4,
                "min_run": 4,
                "runs": [],
            },
        )
        result = runner.invoke(
            rebrew.app.main.app,
            ["similarity", "function", "0x1000", "--submatch", "--other", "0x2000"],
        )
        assert result.exit_code == 0
        assert "No common run" in result.output


class TestClusterCli:
    def _patch(self, monkeypatch: pytest.MonkeyPatch, report: dict) -> None:
        monkeypatch.setattr(
            similar_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(),
        )
        monkeypatch.setattr(
            similar_mod, "cluster_report", lambda cfg, min_size, query_va=None: report
        )

    def test_json_shape(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch(
            monkeypatch,
            {
                "total_functions": 40,
                "skipped": 0,
                "min_size": 2,
                "duplicate_groups": 1,
                "duplicate_functions": 40,
                "query_group": 0,
                "clusters": [
                    {
                        "size": 40,
                        "signature": "abcd1234",
                        "instructions": 3,
                        "members": [{"va": "0x00001000", "name": "thunk", "size": 6}],
                    }
                ],
            },
        )
        result = runner.invoke(
            rebrew.app.main.app, ["similarity", "function", "--cluster", "--json"]
        )
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["duplicate_groups"] == 1
        assert payload["clusters"][0]["size"] == 40
        assert payload["clusters"][0]["members"][0]["va"] == "0x00001000"

    def test_requires_va_or_cluster(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            similar_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(),
        )
        result = runner.invoke(rebrew.app.main.app, ["similarity", "function", "--json"])
        assert result.exit_code == 2
        assert "--cluster" in cli_payload(result)["error"]
