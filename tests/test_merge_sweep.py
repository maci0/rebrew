"""Tests for :mod:`rebrew.source.merge_sweep` -- TU-partition search.

The search itself runs through :func:`search_partitions` with a stub scorer,
so merge/split acceptance, tie-breaks, determinism, memoization, and the
compile cap are explicit without a compiler.  The CLI layer is covered via
``--dry-run`` (no binary needed beyond config) and ``--audit`` with the
compile path stubbed out.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.metadata.bindings import SourceBinding
from rebrew.source.merge_sweep import (
    _apply_merge,
    _apply_split,
    _gap_classes,
    _member_symbol,
    _merge_candidates,
    _partition_key,
    _rank_key,
    _split_candidates,
    app,
    search_partitions,
)

runner = CliRunner()


def test_member_symbol_keeps_a_decorated_convention() -> None:
    """An empty symbol uses the prototype's decoration.

    The fallback was ``_name``, and a name that already started with ``_``
    was dropped, so that member was never extracted.
    """
    hook = SourceBinding(
        va=0x1000,
        name="hook",
        symbol="",
        prototype="void __vectorcall hook(int a)",
        module="SERVER",
        kind="FUNCTION",
    )
    assert _member_symbol(hook) == "hook@@4"
    keeps = SourceBinding(
        va=0x2000,
        name="keeps",
        symbol="",
        prototype="void __fastcall keeps(int a)",
        module="SERVER",
        kind="FUNCTION",
    )
    assert _member_symbol(keeps) == "@keeps@4"
    underlined = SourceBinding(
        va=0x3000,
        name="_foo",
        symbol="",
        prototype="int _foo(void)",
        module="SERVER",
        kind="FUNCTION",
    )
    assert _member_symbol(underlined) == "_foo"
    stdcall = SourceBinding(
        va=0x4000,
        name="bar",
        symbol="",
        prototype="int __stdcall bar(int a)",
        module="SERVER",
        kind="FUNCTION",
    )
    assert _member_symbol(stdcall) == "_bar@4"
    stored = SourceBinding(
        va=0x5000,
        name="hook",
        symbol="hook@@12",
        module="SERVER",
        kind="FUNCTION",
    )
    assert _member_symbol(stored) == "hook@@12"


A = 0x10001000
B = 0x10002000
C = 0x10003000
D = 0x10004000


def _score_of(values: dict[tuple[tuple[int, ...], ...], int], cost: int = 1) -> Any:
    def score(partition: list[list[int]]) -> tuple[int, int]:
        return values[_partition_key(partition)], cost

    return score


class TestGapClassesCorruptSize:
    def test_corrupt_sizes_read_as_unknown_not_truncated_or_crashing(self) -> None:
        # int() truncated 12.9 to 12 (gap off by one) and raised on
        # inf/nan/str/None. try_parse_int reads them as 0: gap spans to next
        # VA, extract fails on the stub -> unknown. Float 16.0 stays a valid
        # size (padding gap).
        info = SimpleNamespace(
            arch="x86_32", endian="little", text_va=0x1000, text_size=0x2000, sections={}
        )
        for bad in (12.9, "bogus", float("inf"), float("nan"), None, True):
            reg = {0x1000: {"canonical_size": bad}, 0x1010: {"canonical_size": 4}}
            assert _gap_classes([0x1000, 0x1010], reg, info, None) == {(0x1000, 0x1010): "unknown"}
        reg = {0x1000: {"canonical_size": 16.0}, 0x1010: {"canonical_size": 4}}
        assert _gap_classes([0x1000, 0x1010], reg, info, None) == {(0x1000, 0x1010): "padding"}


class TestPartitionKey:
    def test_order_insensitive_within_cluster(self) -> None:
        assert _partition_key([[B, A]]) == _partition_key([[A, B]])

    def test_cluster_order_matters(self) -> None:
        assert _partition_key([[A], [B]]) != _partition_key([[B], [A]])


class TestMergeCandidates:
    def test_call_edge_qualifies_pair(self) -> None:
        part = [[A], [B]]
        cands = _merge_candidates(part, {A: {B}}, {})
        assert [(left, right, reason) for left, right, reason in cands] == [(0, 1, "call")]

    def test_reverse_call_edge_qualifies_pair(self) -> None:
        part = [[A], [B]]
        cands = _merge_candidates(part, {B: {A}}, {})
        assert [(left, right, reason) for left, right, reason in cands] == [(0, 1, "call")]

    def test_shared_string_qualifies_pair(self) -> None:
        cands = _merge_candidates([[A], [B]], {}, {A: {0x2000}, B: {0x2000}})
        assert [c[2] for c in cands] == ["string"]

    def test_both_reasons_combine(self) -> None:
        cands = _merge_candidates([[A], [B]], {A: {B}}, {A: {0x2000}, B: {0x2000}})
        assert [c[2] for c in cands] == ["call+string"]

    def test_unrelated_pair_has_no_candidate(self) -> None:
        assert _merge_candidates([[A], [B]], {}, {}) == []

    def test_only_adjacent_pairs_considered(self) -> None:
        part = [[A], [B], [C]]
        cands = _merge_candidates(part, {A: {C}}, {})
        assert cands == []


class TestSplitCandidates:
    def test_large_gap_splits(self) -> None:
        part = [[A, B]]
        assert _split_candidates(part, {(A, B): "large_nonpadding"}) == [(0, 1)]

    def test_padding_gap_does_not_split(self) -> None:
        assert _split_candidates([[A, B]], {(A, B): "padding"}) == []
        assert _split_candidates([[A, B]], {(A, B): "small_nonpadding"}) == []

    def test_split_positions_are_ordered(self) -> None:
        part = [[A, B, C]]
        gaps = {(A, B): "large_nonpadding", (B, C): "large_nonpadding"}
        assert _split_candidates(part, gaps) == [(0, 1), (0, 2)]


class TestApply:
    def test_merge_joins_and_sorts(self) -> None:
        assert _apply_merge([[B], [A], [C]], 0, 1) == [[A, B], [C]]

    def test_split_divides_cluster(self) -> None:
        assert _apply_split([[A, B, C]], 0, 2) == [[A, B], [C]]


class TestRankKey:
    def test_higher_score_ranks_first(self) -> None:
        assert _rank_key([[A, B]], 10) > _rank_key([[A], [B]], 9)

    def test_tie_prefers_fewer_clusters(self) -> None:
        assert _rank_key([[A, B]], 9) > _rank_key([[A], [B]], 9)

    def test_tie_on_count_prefers_lower_va(self) -> None:
        assert _rank_key([[A], [B]], 9) > _rank_key([[B], [C]], 9)


class TestSearchPartitions:
    def test_merge_accepted_on_improvement(self) -> None:
        initial = [[A], [B]]
        values = {
            ((A,), (B,)): 10,
            ((A, B),): 14,
        }
        final, best, moves, compiles, _ = search_partitions(
            initial, _score_of(values), {A: {B}}, {}, {}
        )
        assert final == [[A, B]]
        assert best == 14
        assert len(moves) == 1
        assert moves[0]["kind"] == "merge"
        assert moves[0]["reason"] == "call"

    def test_merge_rejected_without_improvement(self) -> None:
        initial = [[A], [B]]
        values = {((A,), (B,)): 10, ((A, B),): 9}
        final, best, moves, _, _ = search_partitions(initial, _score_of(values), {A: {B}}, {}, {})
        assert final == [[A], [B]]
        assert best == 10
        assert moves == []

    def test_split_accepted_on_tie(self) -> None:
        initial = [[A, B]]
        values = {((A, B),): 10, ((A,), (B,)): 10}
        final, best, moves, _, _ = search_partitions(
            initial, _score_of(values), {}, {}, {(A, B): "large_nonpadding"}
        )
        assert final == [[A], [B]]
        assert best == 10
        assert [m["kind"] for m in moves] == ["split"]

    def test_merge_then_split_to_fixpoint(self) -> None:
        initial = [[A], [B, C]]
        values = {
            ((A,), (B, C)): 10,
            ((A, B, C),): 12,
            ((A, B), (C,)): 15,
        }
        final, best, moves, _, _ = search_partitions(
            initial,
            _score_of(values),
            {A: {B}},
            {},
            {(B, C): "large_nonpadding", (A, B): "padding"},
        )
        assert final == [[A, B], [C]]
        assert best == 15
        assert [m["kind"] for m in moves] == ["merge", "split"]

    def test_memoizes_scores_per_partition_key(self) -> None:
        initial = [[A], [B]]
        calls = 0

        def score(partition: list[list[int]]) -> tuple[int, int]:
            nonlocal calls
            calls += 1
            return (10 if len(partition) == 2 else 9), 1

        _, _, _, _, _ = search_partitions(initial, score, {A: {B}}, {}, {})
        # initial + merged candidate; a revisit would add more calls
        assert calls == 2

    def test_budget_counts_real_invocations(self) -> None:
        """The cap charges compiler invocations, not partitions scored."""
        initial = [[A], [B]]

        def pricey(partition: list[list[int]]) -> tuple[int, int]:
            return 10, 3  # one partition costs 3 compiler runs

        _, _, _, compiles, _ = search_partitions(initial, pricey, {A: {B}}, {}, {}, max_compiles=4)
        # initial (3) fits; the merged candidate (+3 = 6) exceeds 4
        assert compiles == 6

    def test_max_compiles_caps_search(self) -> None:
        initial = [[A], [B], [C]]
        values = {
            ((A,), (B,), (C,)): 10,
            ((A, B), (C,)): 11,
            ((A,), (B, C)): 12,
        }
        _, _, moves, compiles, _ = search_partitions(
            initial, _score_of(values), {A: {B}, B: {C}}, {}, {}, max_compiles=2
        )
        # initial + first candidate fit; the second aborts before any move
        # is accepted.
        assert compiles == 3  # attempted invocations, including the aborting one
        assert moves == []

    def test_budget_exhausted_by_initial_score_returns_initial(self) -> None:
        """A cap the initial scoring already exceeds still returns its score."""
        initial = [[A], [B]]
        values = {((A,), (B,)): 10, ((A, B),): 11}
        partition, score, moves, compiles, _ = search_partitions(
            initial, _score_of(values, cost=3), {A: {B}}, {}, {}, max_compiles=2
        )
        assert partition == [[A], [B]]
        assert score == 10
        assert moves == []
        assert compiles == 6  # initial (3) plus the aborting merge candidate (3)

    @pytest.mark.parametrize(("call_map", "exhausted"), [({}, False), ({A: {B}}, True)])
    def test_exhausted_only_when_a_candidate_breaks_the_cap(
        self, call_map: dict[int, set[int]], exhausted: bool
    ) -> None:
        """An initial score over the cap with no candidate left to score converged: the
        budget did not cut the search (D-engines12-004)."""
        values = {((A,), (B,)): 10, ((A, B),): 11}
        *_, was_exhausted = search_partitions(
            [[A], [B]], _score_of(values, cost=3), call_map, {}, {}, max_compiles=2
        )
        assert was_exhausted is exhausted

    def test_on_accept_receives_every_move(self) -> None:
        initial = [[A], [B]]
        values = {((A,), (B,)): 10, ((A, B),): 14}
        seen: list[dict[str, Any]] = []
        search_partitions(initial, _score_of(values), {A: {B}}, {}, {}, on_accept=seen.append)
        assert len(seen) == 1
        assert seen[0]["after"] == 14

    def test_deterministic_under_reordered_inputs(self) -> None:
        values = {((A,), (B,)): 10, ((A, B),): 14}
        first = search_partitions([[A], [B]], _score_of(values), {B: {A}}, {}, {})
        second = search_partitions([[A], [B]], _score_of(values), {B: {A}}, {}, {})
        assert first[0] == second[0]
        assert first[2] == second[2]


def _make_cfg(tmp_path: Path) -> Any:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    return SimpleNamespace(
        module="SERVER",
        source_ext=".c",
        reversed_dir=src_dir,
        metadata_dir=tmp_path,
        root=tmp_path,
        target_binary=tmp_path / "target.exe",
        padding_bytes=[0xCC, 0x90],
        text_va=0x10000000,
        text_size=0x10000,
    )


def _write_source(path: Path, va: int, symbol: str) -> None:
    name = symbol.lstrip("_")
    write_source(
        path,
        f"/* ADDRESS: SERVER 0x{va:08x} */\n{symbol}\n\n\nint {name}(void) {{ return 0; }}\n",
        encoding="utf-8",
        metadata_fields={f"SERVER.0x{va:08x}": {"kind": "FUNCTION", "size": 10}},
    )


def _patch_cli(monkeypatch: Any, cfg: Any) -> None:
    monkeypatch.setattr(
        "rebrew.source.merge_sweep.require_config", lambda target=None, json_mode=False: cfg
    )
    monkeypatch.setattr(
        "rebrew.source.merge_sweep.load_binary",
        lambda path: SimpleNamespace(text_va=0x10000000, text_size=0x10000),
    )
    monkeypatch.setattr(
        "rebrew.catalog.cached_function_list",
        lambda cfg: [
            {"va": A, "size": 10, "name": "func_a"},
            {"va": B, "size": 10, "name": "func_b"},
        ],
    )
    monkeypatch.setattr(
        "rebrew.source.merge_sweep.build_function_registry",
        lambda funcs, cfg_arg, bin_path=None: {
            A: {"canonical_size": 10},
            B: {"canonical_size": 10},
        },
    )
    monkeypatch.setattr(
        "rebrew.source.merge_sweep._initial_partition", lambda registry, info, cfg_arg: [[A], [B]]
    )
    monkeypatch.setattr(
        "rebrew.source.merge_sweep._function_call_map", lambda registry, info, cfg_arg: {A: {B}}
    )
    monkeypatch.setattr("rebrew.source.merge_sweep._function_strings", lambda info: {})
    monkeypatch.setattr(
        "rebrew.source.merge_sweep._gap_classes", lambda vas, registry, info, cfg_arg: {}
    )


class TestDryRunCli:
    @pytest.mark.parametrize("limit", ["-1", "0"])
    def test_invalid_compile_cap_fails_before_project_load(
        self, monkeypatch: pytest.MonkeyPatch, limit: str
    ) -> None:
        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid compile cap reached the project loader")

        monkeypatch.setattr("rebrew.source.merge_sweep.require_config", _unexpected)
        result = runner.invoke(app, ["--max-compiles", limit])
        assert result.exit_code == 2, result.output
        assert "--max-compiles" in result.output

    def test_dry_run_shows_partition_and_candidates(self, tmp_path: Path, monkeypatch: Any) -> None:
        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"x")
        (cfg.reversed_dir / "function_structure.json").write_text(
            '[{"va": 268435456, "size": 10, "name": "func_a"}]', encoding="utf-8"
        )
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        _patch_cli(monkeypatch, cfg)

        result = runner.invoke(app, ["--dry-run"])
        assert result.exit_code == 0, result.output
        assert "merge candidate" in result.output
        assert "  merge 0x10001000 with 0x10002000 (" in result.output

    def test_dry_run_json_payload(self, tmp_path: Path, monkeypatch: Any) -> None:
        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"x")
        (cfg.reversed_dir / "function_structure.json").write_text(
            '[{"va": 268435456, "size": 10, "name": "func_a"}]', encoding="utf-8"
        )
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        _patch_cli(monkeypatch, cfg)

        result = runner.invoke(app, ["--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["clusters"] == 2
        assert len(payload["merge_candidates"]) == 1
        assert payload["merge_candidates"][0]["reason"] == "call"


class TestAuditCli:
    def test_audit_log_written_on_search(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.source.merge_sweep as ms

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"x")
        (cfg.reversed_dir / "function_structure.json").write_text(
            '[{"va": 268435456, "size": 10, "name": "func_a"}]', encoding="utf-8"
        )
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        _patch_cli(monkeypatch, cfg)
        monkeypatch.setattr("rebrew.source.merge_sweep.build_name_to_va", lambda cfg_arg: {})

        values = {((A,), (B,)): 10, ((A, B),): 14}

        def fake_scorer(
            cfg_arg: Any, annotations: dict[int, Any], name_to_va: dict[str, int]
        ) -> Any:
            return lambda partition: (values[_partition_key(partition)], 1)

        monkeypatch.setattr(ms, "_PartitionScorer", fake_scorer)
        audit_path = tmp_path / "audit.json"

        result = runner.invoke(app, ["--passes", "1", "--audit", str(audit_path)])
        assert result.exit_code == 0, result.output
        assert "  merge 0x10001000 with 0x10002000: 10 → 14 B\n" in result.output
        log = json.loads(audit_path.read_text(encoding="utf-8"))
        assert len(log) == 1
        assert log[0]["kind"] == "merge"
        assert log[0]["before"] == 10
        assert log[0]["after"] == 14

    def test_json_output_carries_partition(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.source.merge_sweep as ms

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"x")
        (cfg.reversed_dir / "function_structure.json").write_text(
            '[{"va": 268435456, "size": 10, "name": "func_a"}]', encoding="utf-8"
        )
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        _patch_cli(monkeypatch, cfg)
        monkeypatch.setattr("rebrew.source.merge_sweep.build_name_to_va", lambda cfg_arg: {})
        values = {((A,), (B,)): 10, ((A, B),): 9}
        monkeypatch.setattr(
            ms,
            "_PartitionScorer",
            lambda cfg_arg, annotations, name_to_va: (
                lambda partition: (values[_partition_key(partition)], 1)
            ),
        )

        result = runner.invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["moves"] == 0
        assert payload["clusters"] == 2
        assert payload["budget_exhausted"] is False

    def test_a_search_the_budget_ended_says_so(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A stopped search must not read as a converged one."""
        import rebrew.source.merge_sweep as ms

        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"x")
        (cfg.reversed_dir / "function_structure.json").write_text(
            '[{"va": 268435456, "size": 10, "name": "func_a"}]', encoding="utf-8"
        )
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        _patch_cli(monkeypatch, cfg)
        monkeypatch.setattr("rebrew.source.merge_sweep.build_name_to_va", lambda cfg_arg: {})
        values = {((A,), (B,)): 10, ((A, B),): 14}
        monkeypatch.setattr(
            ms,
            "_PartitionScorer",
            lambda cfg_arg, annotations, name_to_va: (
                lambda partition: (values[_partition_key(partition)], 3)
            ),
        )

        result = runner.invoke(app, ["--json", "--max-compiles", "4"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert (payload["moves"], payload["budget_exhausted"]) == (0, True)
        text = runner.invoke(app, ["--max-compiles", "4"])
        assert "compile budget ran out" in text.output


def _make_ann(va: int, filename: str, symbol: str, size: int = 10) -> SimpleNamespace:
    return SimpleNamespace(
        va=va,
        filepath=filename,
        symbol=symbol,
        name=symbol.lstrip("_"),
        size=size,
        toolchain="",
        cflags="",
        module="SERVER",
    )


def _scorer_cfg(tmp_path: Path) -> SimpleNamespace:
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    return SimpleNamespace(
        module="SERVER",
        source_ext=".c",
        reversed_dir=src,
        metadata_dir=tmp_path,
        root=tmp_path,
        target_binary=tmp_path / "target.exe",
        padding_bytes=[0xCC, 0x90],
        text_va=0x10000000,
        text_size=0x10000,
        cflags="",
        cflags_explicit=False,
        cflags_presets={},
        compiler_profile="",
        posix_style=False,
    )


class TestPartitionScorer:
    def _patch_compile(self, monkeypatch: Any, calls: list[dict[str, Any]], size: int = 10) -> None:
        import rebrew.compare.coff_reloc
        import rebrew.compiler.compile
        import rebrew.matcher.parsers
        import rebrew.source.merge_sweep as ms

        def fake_compile(
            cfg: Any, src: Any, cflags: list[str], workdir: Any, **kw: Any
        ) -> tuple[str, str]:
            calls.append({"cflags": list(cflags), "toolchain": kw.get("toolchain")})
            obj = Path(workdir) / "tu.obj"
            obj.write_bytes(b"OBJ")
            return str(obj), ""

        monkeypatch.setattr(rebrew.compiler.compile, "compile_to_obj", fake_compile)
        monkeypatch.setattr(
            rebrew.matcher.parsers,
            "parse_obj_symbol_and_relocs",
            lambda obj_path, symbol: (b"\x90" * size, {}, []),
        )
        monkeypatch.setattr(
            rebrew.compare.coff_reloc,
            "smart_reloc_compare",
            lambda o, t, r, **kw: (True, len(t), len(t), [], []),
        )
        monkeypatch.setattr(rebrew.compare.coff_reloc, "build_iat_region", lambda cfg_arg: set())
        monkeypatch.setattr(ms, "extract_raw_bytes", lambda binary, va, n: bytes([0x90]) * n)

    def test_cluster_compiles_once_for_all_members(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        annotations = {A: _make_ann(A, "a.c", "_func_a"), B: _make_ann(B, "b.c", "_func_b")}
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls)

        scorer = ms._PartitionScorer(cfg, annotations, {})
        matched, invokes = scorer([[A, B]])
        assert invokes == 1  # one TU compile, not one per function
        assert len(calls) == 1
        assert matched == 20  # both members scored from the one build

    def test_cluster_text_is_assembled_once_per_scorer(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Neighbouring partitions re-score a cluster; its TU text is fixed.

        A read counter proves the memo: a second scoring of the same
        cluster must not re-read (and re-parse) its member files.
        """
        import rebrew.source.merge_sweep as ms
        import rebrew.utils

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        annotations = {A: _make_ann(A, "a.c", "_func_a"), B: _make_ann(B, "b.c", "_func_b")}
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls)
        original = rebrew.utils.read_compile_source
        reads: list[str] = []

        def counting(path: Any) -> Any:
            reads.append(str(path))
            return original(path)

        monkeypatch.setattr(rebrew.utils, "read_compile_source", counting)
        scorer = ms._PartitionScorer(cfg, annotations, {})
        scorer._score_cluster([A, B], tmp_path)
        scorer._score_cluster([A, B], tmp_path)
        # One assembly read each member file; the re-score reuses the text.
        assert reads.count(str(cfg.reversed_dir / "a.c")) == 1
        assert reads.count(str(cfg.reversed_dir / "b.c")) == 1

    @pytest.mark.parametrize(("obj_size", "score"), [(10, 10), (12, 8), (8, 6)])
    def test_a_size_mismatch_scores_below_an_exact_match(
        self, tmp_path: Path, monkeypatch: Any, obj_size: int, score: int
    ) -> None:
        """Bytes a compile adds or lacks are unmatched, even when the prefix agrees."""
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls, size=obj_size)
        scorer = ms._PartitionScorer(cfg, {A: _make_ann(A, "a.c", "_func_a")}, {})
        assert scorer([[A]]) == (score, 1)

    def test_unchanged_cluster_is_not_recompiled_for_the_next_partition(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A candidate partition pays only for the clusters it changed."""
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        annotations = {A: _make_ann(A, "a.c", "_func_a"), B: _make_ann(B, "b.c", "_func_b")}
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls)

        scorer = ms._PartitionScorer(cfg, annotations, {})
        assert scorer([[A], [B]]) == (20, 2)
        assert scorer([[A, B]]) == (20, 1)
        assert scorer([[A], [B]]) == (20, 0)
        assert len(calls) == 3

    def test_merged_unit_keeps_storage_before_the_function_using_it(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Blocks bound to one VA keep source order, so the merged TU still compiles."""
        import rebrew.compiler.compile
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text(
            "int buf[4];\n\nchar Foo(void)\n{\n    return (char)buf[0];\n}\n", encoding="utf-8"
        )
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls)
        merged: list[str] = []
        compile_obj = rebrew.compiler.compile.compile_to_obj

        def capture(cfg: Any, src: Any, cflags: list[str], workdir: Any, **kw: Any) -> Any:
            merged.append(Path(src).read_text(encoding="utf-8"))
            return compile_obj(cfg, src, cflags, workdir, **kw)

        monkeypatch.setattr(rebrew.compiler.compile, "compile_to_obj", capture)
        ms._PartitionScorer(cfg, {A: _make_ann(A, "a.c", "_Foo")}, {})([[A]])
        (text,) = merged
        assert text.index("int buf[4];") < text.index("char Foo(void)")

    def test_overrides_resolve_against_real_source_dir(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A rebrew-libraries.toml beside the real sources shapes the TU
        compile; the temp staging dir carries no override file."""
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        (cfg.reversed_dir / "rebrew-libraries.toml").write_text(
            'toolchain = "msvc-6.0"\ncflags = "/O2 /Gd /MT"\n', encoding="utf-8"
        )
        annotations = {A: _make_ann(A, "a.c", "_func_a")}
        calls: list[dict[str, Any]] = []
        self._patch_compile(monkeypatch, calls)

        scorer = ms._PartitionScorer(cfg, annotations, {})
        matched, invokes = scorer([[A]])
        assert invokes == 1
        assert matched == 10
        assert calls[0]["toolchain"] == "msvc-6.0"
        assert calls[0]["cflags"] == ["/O2", "/Gd", "/MT"]

    def test_unreadable_member_refuses_rather_than_scoring_a_partial_tu(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A dropped member scored the TU without it as a complete cluster,
        so a merge hiding the broken file read as converged."""
        import rebrew.source.merge_sweep as ms
        import rebrew.utils

        cfg = _scorer_cfg(tmp_path)
        _write_source(cfg.reversed_dir / "a.c", A, "_func_a")
        _write_source(cfg.reversed_dir / "b.c", B, "_func_b")
        annotations = {A: _make_ann(A, "a.c", "_func_a"), B: _make_ann(B, "b.c", "_func_b")}
        original = rebrew.utils.read_compile_source

        def flaky(path: Any) -> Any:
            if Path(path).name == "b.c":
                raise OSError("permission denied (simulated)")
            return original(path)

        monkeypatch.setattr(rebrew.utils, "read_compile_source", flaky)
        scorer = ms._PartitionScorer(cfg, annotations, {})
        with pytest.raises(ValueError, match="unreadable source"):
            scorer([[A, B]])

    def test_unparseable_fallback_source_refuses_rather_than_dropping_its_vas(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Skipping a file dropped its VAs from every partition while the
        payload still read as a complete sweep."""
        import rebrew.source.merge_sweep as ms

        cfg = _scorer_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int func_a(void) { return 0; }\n")

        def broken(*args: Any, **kwargs: Any) -> Any:
            raise ValueError("unparseable (simulated)")

        monkeypatch.setattr(ms, "read_source_bindings", broken)
        monkeypatch.setattr(ms, "iter_sources", lambda *args: [cfg.reversed_dir / "a.c"])
        with pytest.raises(ValueError, match="unparseable source"):
            ms._parse_annotations_fallback(cfg)
