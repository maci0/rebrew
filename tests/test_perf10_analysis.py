"""Tests for tools/bench_perf10_analysis.py and the depgraph edge list it times."""

import json
import sys
from types import SimpleNamespace
from typing import Any, cast
lazy from pathlib import Path

import pytest
from perf10_util import assert_measure_refuses_too_few_samples
from source_util import write_source

from rebrew.depgraph import build_graph
from tools import bench_perf10_analysis as bench
from tools.bench_hotpaths import runner_fingerprint
lazy from rebrew.config import ProjectConfig


@pytest.fixture(autouse=True)
def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so ``--json``/``--compare`` tests reach their named refusal.

    ``refuse_random_hash_seed`` runs first under a bare pytest whose ambient
    seed is ``random``; that would hide every other check these tests pin.
    ``make test-one`` already exports ``PYTHONHASHSEED=0``.
    """
    monkeypatch.setattr(bench, "HASH_SEED", "0")
    monkeypatch.setattr(bench, "HASH_RANDOMIZATION", False)
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)


def test_digest_keys_match_workloads() -> None:
    # A digest-only or workload-only drift lets a dropped scenario pass a
    # plain run (validate_current would only see the measured subset).
    assert set(bench.EXPECTED_DIGEST) == set(bench.WORKLOADS)
    assert set(bench.EXPECTED) == set(bench.WORKLOADS)


def test_measure_refuses_too_few_samples() -> None:
    assert_measure_refuses_too_few_samples(bench)


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A current row whose samples disagree with its median read as
    # inconclusive (exit 0) hiding a CPU regression, unlike the baseline
    # side which validate_compare_baseline refuses. Refuse whole.
    def fake() -> dict[str, Any]:
        # Child samples stay present and zero so this asserts the median
        # recompute refusal, not a missing child-clock field.
        return {
            "cpu_median_seconds": 0.01,
            "cpu_samples": [10.0, 10.0, 10.0],
            "wall_median_seconds": 0.01,
            "wall_samples": [10.0, 10.0, 10.0],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": bench.EXPECTED_DIGEST["depgraph_build"],
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"depgraph_build": fake})
    monkeypatch.setattr(
        bench,
        "EXPECTED",
        {"depgraph_build": next(iter(bench.EXPECTED.values()))},
    )
    monkeypatch.setattr(
        bench,
        "EXPECTED_DIGEST",
        {"depgraph_build": bench.EXPECTED_DIGEST["depgraph_build"]},
    )
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "samples do not recompute its median" in capsys.readouterr().err


def test_main_refuses_short_report_against_full_pins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Measuring a subset while EXPECTED_DIGEST still names every case
    # emits a short report a gate reading exit 0 would take as a pass.
    # Keep the full pin map; only shrink WORKLOADS.
    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": [0.9, 1.0, 1.1],
            "wall_median_seconds": 1.0,
            "wall_samples": [0.9, 1.0, 1.1],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": bench.EXPECTED_DIGEST["depgraph_build"],
        }

    assert len(bench.EXPECTED_DIGEST) > 1
    monkeypatch.setattr(bench, "WORKLOADS", {"depgraph_build": fake})
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "fewer results than cases" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted slowdown: baseline tight at 1s, current row tight at 2s.
    # ``--compare`` must exit 1, or a doubled median passes unseen. This
    # runner shares the hotpaths verdict code but wires its own exit path.
    import platform as _platform

    tight_old = [0.9, 1.0, 1.1]
    tight_new = [1.9, 2.0, 2.1]
    output = bench.EXPECTED_DIGEST["depgraph_build"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 2.0,
            "cpu_samples": tight_new,
            "wall_median_seconds": 2.0,
            "wall_samples": tight_new,
            "child_cpu_samples": [0.0] * len(tight_new),
            "output_sha256": output,
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"depgraph_build": fake})
    monkeypatch.setattr(bench, "EXPECTED_DIGEST", {"depgraph_build": output})
    benchmark_sha256 = runner_fingerprint(Path(bench.__file__ or ""))
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "depgraph_build": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight_old,
                "wall_median_seconds": 1.0,
                "wall_samples": tight_old,
                "child_cpu_samples": [0.0] * len(tight_old),
                "output_sha256": output,
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
    assert bench.main() == 1


def test_main_compare_same_build_both_sides_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A/A noise floor: the same build on both sides (identical tight
    # samples) must exit 0 (inconclusive, never a regression), or a
    # rerun-until-green loop chases machine noise. Mirrors the hotpaths
    # A/A test; the planted-slowdown tests never cross-checked this side.
    import platform as _platform

    tight = [0.9, 1.0, 1.1]
    output = bench.EXPECTED_DIGEST["depgraph_build"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": tight,
            "wall_median_seconds": 1.0,
            "wall_samples": tight,
            "child_cpu_samples": [0.0] * len(tight),
            "output_sha256": output,
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"depgraph_build": fake})
    monkeypatch.setattr(bench, "EXPECTED_DIGEST", {"depgraph_build": output})
    benchmark_sha256 = runner_fingerprint(Path(bench.__file__ or ""))
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "depgraph_build": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight,
                "wall_median_seconds": 1.0,
                "wall_samples": tight,
                "child_cpu_samples": [0.0] * len(tight),
                "output_sha256": output,
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
    assert bench.main() == 0


def test_main_compare_exits_nonzero_on_wall_only_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted sleep/lock shape: CPU tight flat at 1s, wall tight doubled
    # at 2s. The CPU-doubled test above exits 1 on CPU alone, so a runner
    # wiring its wall verdict keys to the CPU values passes it while a
    # wall-only regression reads inconclusive (exit 0). Pin the veto here.
    import platform as _platform

    tight_old = [0.9, 1.0, 1.1]
    tight_wall = [1.9, 2.0, 2.1]
    output = bench.EXPECTED_DIGEST["depgraph_build"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": tight_old,
            "wall_median_seconds": 2.0,
            "wall_samples": tight_wall,
            "child_cpu_samples": [0.0] * len(tight_wall),
            "output_sha256": output,
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"depgraph_build": fake})
    monkeypatch.setattr(bench, "EXPECTED_DIGEST", {"depgraph_build": output})
    benchmark_sha256 = runner_fingerprint(Path(bench.__file__ or ""))
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "depgraph_build": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight_old,
                "wall_median_seconds": 1.0,
                "wall_samples": tight_old,
                "child_cpu_samples": [0.0] * len(tight_old),
                "output_sha256": output,
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
    assert bench.main() == 1


def _once(
    fn: Any, *, cache_state: str, repeat: int | None = None, reset: Any = None
) -> dict[str, Any]:
    """Stand-in for ``measure`` that runs the workload ``repeat`` times untimed.

    Mirrors the real ``measure`` call pattern (one warm-up, then ``repeat``
    timed runs, each preceded by ``reset``) so sink-count assertions in the
    workloads see the same number of runs as a real benchmark. Workloads
    call ``measure`` without ``repeat``, so like the real default this uses
    ``bench.REPEAT`` when ``repeat`` is omitted.
    """
    runs = bench.REPEAT if repeat is None else repeat
    fn()
    for _ in range(runs):
        if reset is not None:
            reset()
        fn()
    # Plausible timing so ``main`` validates a timed row (a timing-free stub
    # passed as exit 0/[None]); sample count mirrors ``runs`` like ``measure``.
    samples = [1.0] * runs
    return {
        "cache_state": cache_state,
        "cpu_median_seconds": 1.0,
        "cpu_samples": samples,
        "wall_median_seconds": 1.0,
        "wall_samples": list(samples),
        "child_cpu_samples": [0.0] * len(samples),
    }


class TestBenchmarkInputs:
    def test_dep_tree_is_deterministic_and_nonempty(self, tmp_path: Path) -> None:
        import random

        first, second = tmp_path / "a", tmp_path / "b"
        first.mkdir()
        second.mkdir()
        bench._make_dep_tree(first, random.Random(bench.SEED))
        bench._make_dep_tree(second, random.Random(bench.SEED))
        names = sorted(p.name for p in first.iterdir())
        assert len(names) == bench.DEP_FILES
        assert all((first / n).read_bytes() == (second / n).read_bytes() for n in names)
        assert "ADDRESS: SERVER" in (first / names[0]).read_text(encoding="utf-8")

    def test_decomps_are_deterministic(self) -> None:
        import random

        assert bench._make_decomps(random.Random(7)) == bench._make_decomps(random.Random(7))
        assert len(bench._make_decomps(random.Random(7))) == bench.DECOMP_FUNCS

    def test_depgraph_reset_clears_anchor_cache_per_sample(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A cold claim must clear anchors before every timed sample: parse-only
        # clears left anchor hits (92ms vs 117ms full clear), hiding
        # anchor-bind regressions.
        import rebrew.metadata.anchors as anchors_mod

        calls = {"n": 0}
        orig = anchors_mod.clear_anchor_cache

        def counting() -> None:
            calls["n"] += 1
            orig()

        monkeypatch.setattr(anchors_mod, "clear_anchor_cache", counting)
        monkeypatch.setattr(bench, "REPEAT", 2)
        monkeypatch.setattr(bench, "measure", _once)
        bench.bench_depgraph_build()
        assert calls["n"] == bench.REPEAT

    def test_workloads_hit_expected_results(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _once)
        dep = bench.bench_depgraph_build()
        assert (dep["dimensions"]["nodes"], dep["dimensions"]["edges"]) == bench.EXPECTED[
            "depgraph_build"
        ]
        st = bench.bench_struct_extract_recover()
        dims = st["dimensions"]
        assert (
            dims["extracted_structs"],
            dims["named_bases"],
            dims["anonymous_vars"],
            dims["synthesized"],
        ) == bench.EXPECTED["struct_extract_recover"]

    def test_depgraph_rejects_right_counts_wrong_edges(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Right sizes over placeholder edges pass counts-only pins; the
        # content digest must refuse them.
        import rebrew.depgraph as depgraph_mod

        orig = depgraph_mod.build_graph

        def fake(root: Any, *args: Any, **kwargs: Any) -> Any:
            nodes, edges, dispatch = orig(root, *args, **kwargs)
            fake_nodes = {f"sym:fake{i}": node for i, node in enumerate(nodes.values())}
            fake_edges = [(f"sym:fake{i}", f"sym:fake{i}") for i in range(len(edges))]
            return fake_nodes, fake_edges, dispatch

        monkeypatch.setattr(depgraph_mod, "build_graph", fake)
        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _once)
        with pytest.raises(AssertionError):
            bench.bench_depgraph_build()

    def test_struct_rejects_right_counts_wrong_text(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Constant synthesized text keeps every count while doing no
        # recovery; the synthesized-text digest must refuse it.
        import rebrew.c_syntax.struct_recover as recover_mod

        monkeypatch.setattr(recover_mod, "synthesize_struct", lambda name, offsets: "struct {};\n")
        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _once)
        with pytest.raises(AssertionError):
            bench.bench_struct_extract_recover()

    def test_json_document(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert bench.REPEAT >= 7
        monkeypatch.setattr(bench, "REPEAT", 3)

        def _stub(name: str) -> Any:
            return lambda: {
                "cache_state": "cold: test stub",
                "cpu_median_seconds": 1.0,
                "cpu_samples": [1.0, 1.0, 1.0],
                "wall_median_seconds": 1.0,
                "wall_samples": [1.0, 1.0, 1.0],
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "output_sha256": bench.EXPECTED_DIGEST[name],
            }

        monkeypatch.setattr(
            bench,
            "WORKLOADS",
            {name: _stub(name) for name in ("depgraph_build", "struct_extract_recover")},
        )
        monkeypatch.setattr("sys.argv", ["bench_perf10_analysis.py", "--json"])
        bench.main()
        doc = json.loads(capsys.readouterr().out)
        assert set(doc["workloads"]) == {"depgraph_build", "struct_extract_recover"}
        assert doc["repeat"] == 3


class TestBuildGraphEdges:
    def _cfg(self, d: Path) -> SimpleNamespace:
        return SimpleNamespace(metadata_dir=d, module=None, source_ext=".c", shared_dir=None)

    def test_edges_follow_each_function_body_and_keep_duplicates(self, tmp_path: Path) -> None:
        write_source(
            tmp_path / "merged.c",
            "extern int __cdecl Alpha(void);\n"
            "extern int __cdecl Beta(void);\n"
            "extern int __cdecl Gamma(void);\n"
            "extern int __cdecl Alpha(void);\n"
            "/* ADDRESS: SERVER 0x10001000 */\n"
            "int __cdecl First(void) { return Alpha() + Beta(); }\n"
            "/* ADDRESS: SERVER 0x10002000 */\n"
            "int __cdecl Second(void) { return Gamma() + memcpy(0, 0, 0); }\n"
            "extern void *__cdecl memcpy(void *, const void *, unsigned);\n",
            metadata_fields={
                "SERVER.0x10001000": {"status": "RELOC"},
                "SERVER.0x10002000": {"status": "STUB"},
            },
        )
        _, edges, _ = build_graph(tmp_path, cfg=cast("ProjectConfig", self._cfg(tmp_path)))
        first, second = "va:0x10001000", "va:0x10002000"
        assert edges == [
            (first, "Alpha"),
            (first, "Beta"),
            (first, "Alpha"),
            (second, "Gamma"),
        ]


_ROLE_SOURCES = [
    # Names shared between file scope and function bodies, with shadowing.
    "extern int shared, first, second;\n"
    "int *p = &shared;\n"
    "int f(int second) { return first + second; }\n"
    "int g(void) { int first = 1; { int shared = 2; shared++; } return first + second; }\n",
    # Conditional branches holding both functions and file-scope initializers.
    "extern int a, b, c, d;\n"
    "#ifdef X\n"
    "int *pa = &a;\n"
    "int f(void) { return b; }\n"
    "#else\n"
    "int *pc = &c;\n"
    "int f(void) { return d + a; }\n"
    "#endif\n"
    "int g(void) { return c; }\n",
    # No functions, and a function-only file.
    "extern int only; int *q = &only;\n",
    "extern int h; int f(void) { return h; }\n",
]


class TestGlobalUses:
    @pytest.mark.parametrize("source", _ROLE_SOURCES)
    def test_matches_function_filter_walk_and_leaves_results_unchanged(self, source: str) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        per_function: dict[int, set[str]] = {}
        outside: set[str] = set()
        roles = find_variable_roles(source, function_uses=per_function, global_uses=outside)
        plain_functions: dict[int, set[str]] = {}
        assert roles == find_variable_roles(source, function_uses=plain_functions)
        assert per_function == plain_functions
        assert roles == find_variable_roles(source)
        assert outside == find_variable_roles(source, function_filter=lambda _: False)[2]
        assert outside <= roles[2]

    def test_outside_set_excludes_function_only_names(self) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        outside: set[str] = set()
        find_variable_roles(
            "extern int g, only_in_f;\nint *p = &g;\nint f(void) { return only_in_f; }\n",
            global_uses=outside,
        )
        assert outside == {"g"}
