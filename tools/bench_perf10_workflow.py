"""bench_perf10_workflow.py — load-independent microbenchmarks of two workflow kernels.

1. ``todo_rank``: ``rebrew.todo.collectors.collect_active_functions`` then ``rank_by_impact``
   over synthetic metadata rows and verify-cache entries (the aggregation behind
   ``rebrew todo``; no disk, no project scan).
2. ``data_inventory``: the pure analysis behind ``rebrew data list`` over a synthetic
   ``ScanResult`` and PE section table: ``enrich_with_sections``, the out-of-range
   cross-check ``execute_data`` runs, ``section_summary``, ``verify_bss_layout``
   and ``ScanResult.to_dict``.

Inputs come from a fixed seed. Imports and fixture creation sit outside the timed
region; CPU time (``process_time_ns``) is the primary clock, wall time is recorded
beside it. Every workload asserts exact results so a no-op cannot pass.

    python tools/bench_perf10_workflow.py            # table
    python tools/bench_perf10_workflow.py --json     # one JSON document
"""

from __future__ import annotations

lazy import argparse
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import platform
lazy import random
lazy import statistics
lazy import sys
lazy import time
lazy from collections.abc import Callable
lazy from pathlib import Path
lazy from typing import Any

# ``from tools.bench_hotpaths import ...`` below needs the repo root on
# sys.path when this file runs as ``python tools/<name>.py`` (the documented
# invocation); pytest and ``python -m`` already put it there.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.bench_hotpaths import CLOCK as CLOCK
from tools.bench_hotpaths import HASH_RANDOMIZATION as HASH_RANDOMIZATION
from tools.bench_hotpaths import _child_cpu_counted as _child_cpu_counted
from tools.bench_hotpaths import _cpu_total_ns, _cpu_wall_paired, _GcFrozen

__all__ = [
    "BUILD_MODE",
    "DATA_GLOBALS",
    "EXPECTED",
    "REPEAT",
    "SEED",
    "TODO_FUNCTIONS",
    "TODO_VERIFY_ONLY",
    "WORKLOADS",
    "bench_data_inventory",
    "bench_todo_rank",
    "main",
    "measure",
    "time",
]

SEED = 20260630
REPEAT = 9
# One BLAS thread: ``process_time_ns`` sums every thread, so a spinning
# worker on a loaded host inflates the CPU figure. Forced here and printed
# beside every report (``native_threads``), as in bench_hotpaths: a report
# claiming another count timed a different thread budget.
for _var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "1"
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"

TODO_FUNCTIONS = 24000
TODO_FILES = 1500
TODO_VERIFY_ONLY = 1500
TODO_CALLEES = 400

DATA_GLOBALS = 12000
DATA_SECTIONS = (
    (".text", 0x401000, 0x60000),
    (".rdata", 0x461000, 0x10000),
    (".data", 0x471000, 0x20000),
    (".bss", 0x491000, 0x40000),
)
DATA_TYPES = (
    "int",
    "unsigned int",
    "char",
    "short",
    "float",
    "double",
    "void *",
    "char *",
    "int [16]",
    "unsigned char [256]",
    "struct Foo",
    "const char *[8]",
    "DWORD",
)

#: Pinned digest for the current overlay semantics; the optimized run must
#: reproduce them exactly. Re-pin only with a semantics change, never to
#: absorb drift (see ``effective_status``: earned metadata now shields
#: against a cached tooling failure, dropping ~1.4k rows from the queue).
EXPECTED: dict[str, Any] = {
    "todo_rank": {
        "items": 18654,
        "categories": {
            "compile-error": 1128,
            "documented": 340,
            "exact-only": 2619,
            "extract-error": 687,
            "fix-delta": 1815,
            "improve-match": 9477,
            "missing-annotation": 1496,
            "naked-reconstruction": 73,
            "run-prover": 1019,
        },
        "digest": "91960dd7822761e2",
    },
    "data_inventory": {
        "sections": 4,
        "out_of_range": 611,
        "bss_entries": 3557,
        "bss_gaps": 27,
        "bss_coverage_bytes": 260494,
        "digest": "3476a19d97d5de28",
    },
}


def measure(
    fn: Callable[[], Any],
    *,
    cache_state: str,
    reset: Callable[[], None] | None = None,
    repeat: int = REPEAT,
) -> dict[str, Any]:
    """Run *fn* once untimed, then *repeat* timed runs; keep CPU and wall samples.

    *reset* runs untimed before each sample, for workloads measured cold.

    Cyclic gc is frozen across the warm-up and timed samples (see
    ``tools.bench_hotpaths._GcFrozen``) and restored afterwards.
    """
    with _GcFrozen():
        fn()
        cpu: list[float] = []
        wall: list[float] = []
        for _ in range(repeat):
            if reset is not None:
                reset()
            w0 = time.perf_counter_ns()
            c0 = _cpu_total_ns()
            fn()
            cpu.append((_cpu_total_ns() - c0) / 1e9)
            wall.append((time.perf_counter_ns() - w0) / 1e9)
    # A zero/non-finite median means the workload did no work or the clock
    # failed; a ratio over it reads as infinite. Refuse, as bench_hotpaths does.
    cpu_median = statistics.median(cpu)
    wall_median = statistics.median(wall)
    if (
        not math.isfinite(cpu_median)
        or cpu_median <= 0
        or not math.isfinite(wall_median)
        or wall_median <= 0
        or not all(math.isfinite(s) and s > 0 for s in cpu)
        or not all(math.isfinite(s) and s > 0 for s in wall)
        or not _cpu_wall_paired(cpu, wall)
    ):
        raise RuntimeError(
            f"non-positive or non-finite timed median (cpu={cpu_median!r}, wall={wall_median!r}); "
            "refusing to report a rate"
        )
    return {
        "cache_state": cache_state,
        "cpu_median_seconds": cpu_median,
        "wall_median_seconds": wall_median,
        "cpu_samples": cpu,
        "wall_samples": wall,
    }


def _digest(parts: list[str]) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:16]


# ---------------------------------------------------------------------------
# Rank by impact
# ---------------------------------------------------------------------------

_BLOCKERS = (
    "",
    "",
    "",
    "(3B diff) register allocation",
    "12B diff: ordering",
    "229B vs 205B",
    "GA_CEILING: register-only delta",
    "STRUCTURAL: loop layout — try: reorder_decls, swap_operands, split_expr",
    "not a decomp target: IAT thunk",
    "needs struct recovery before the loop matches",
)
_STATUSES = (
    "STUB",
    "STUB",
    "NEAR_MATCHING",
    "NEAR_MATCHING",
    "EXACT",
    "EXACT",
    "RELOC",
    "COMPILE_ERROR",
    "EXTRACT_ERROR",
    "PROVEN",
    "SKIP",
    "NEAR_MATCH",
)
_VERIFY_STATUSES = (
    "EXACT",
    "RELOC",
    "NEAR_MATCHING",
    "NEAR_MATCHING",
    "STUB",
    "SIZE_MISMATCH",
    "COMPILE_ERROR",
    "MISSING_SIZE",
    "INTERNAL_ERROR",
)


def _make_todo_inputs(rng: random.Random) -> tuple[Any, ...]:
    from rebrew.verify.cache import VerifyCacheEntry

    existing: dict[int, dict[str, str]] = {}
    size_by_va: dict[int, int] = {}
    name_by_va: dict[int, str] = {}
    verify: dict[str, VerifyCacheEntry] = {}
    va = 0x401000
    for i in range(TODO_FUNCTIONS + TODO_VERIFY_ONLY):
        va += rng.randrange(16, 1800, 16)
        size = rng.choice((8, 24, 48, 96, 160, 280, 420, 700, 1200, 2400))
        size_by_va[va] = size + rng.choice((0, 0, 4, 12))
        name_by_va[va] = f"FUN_{va:08x}" if i % 5 == 0 else f"Func_{i}"
        if i < TODO_FUNCTIONS:
            row = {
                "status": rng.choice(_STATUSES),
                "filename": f"file_{i % TODO_FILES}.c",
                "symbol": "" if i % 11 == 0 else f"Func_{i}",
                "blocker": rng.choice(_BLOCKERS),
            }
            if i % 3:
                row["size"] = str(size)
            if i % 17 == 0:
                row["blocker_delta"] = str(rng.randrange(0, 40))
            if i % 97 == 0:
                row["source"] = "naked"
            existing[va] = row
        if i % 4 != 3:
            status = rng.choice(_VERIFY_STATUSES)
            key = f"0x{va:08x}" if i % 7 else f"0x{va:x}"
            verify[key] = VerifyCacheEntry(
                status=status,
                match_percent=None
                if status in {"MISSING_SIZE", "INTERNAL_ERROR"}
                else round(rng.uniform(0, 100), 1),
                delta=None if i % 5 == 0 else rng.randrange(0, 60),
            )
    callees = {
        f"Func_{rng.randrange(TODO_FUNCTIONS)}": rng.randrange(1, 5) for _ in range(TODO_CALLEES)
    }
    return existing, size_by_va, name_by_va, verify, callees


def bench_todo_rank() -> dict[str, Any]:
    from rebrew.status import effective_status
    from rebrew.todo import rank_by_impact
    from rebrew.todo.collectors import collect_active_functions

    # The pinned categories include the GA-ceiling prover lane, which only
    # exists when the optional [prove] extra is installed. Pin the probe so a
    # default contributor environment measures the same kernel instead of
    # failing the digest with those rows under improve-match.
    def prover_available() -> bool:
        return True

    rng = random.Random(SEED)
    existing, size_by_va, name_by_va, verify, callees = _make_todo_inputs(rng)

    sink: list[list[Any]] = []

    def run() -> list[Any]:
        import copy

        # rank_by_impact mutates items in place (impact_bytes,
        # affected_functions, and appends to first.description); copy them
        # so every timed repeat ranks fresh items, not last run's leftovers.
        collected = collect_active_functions(
            existing,
            size_by_va,
            name_by_va,
            verify,
            callees,
            effective_status_fn=effective_status,
            prover_available_fn=prover_available,
        )
        ranked = rank_by_impact([copy.copy(item) for item in collected])
        sink.append(ranked)
        return ranked

    def summarize(ranked: list[Any]) -> tuple[int, dict[str, int], str]:
        counts: dict[str, int] = {}
        for item in ranked:
            counts[item.category] = counts.get(item.category, 0) + 1
        return (
            len(ranked),
            dict(sorted(counts.items())),
            _digest(
                [
                    f"{i.category}|{i.va}|{i.name}|{i.size}|{i.filename}|{i.roi_score!r}|{i.byte_delta}|"
                    f"{i.status}|{i.match_percent}|{i.impact_bytes}|{i.affected_functions}|"
                    f"{i.command}|{i.description}|{i.blocker}|{','.join(i.mutations)}"
                    for i in ranked
                ]
            ),
        )

    items, categories, digest = summarize(run())
    expected = EXPECTED["todo_rank"]
    assert (items, categories, digest) == (
        expected["items"],
        expected["categories"],
        expected["digest"],
    ), (items, categories, digest)
    out = measure(
        run,
        cache_state="warm: deferred imports and the angr probe primed by one untimed run",
    )
    # Every run (pre-check + warm-up + timed) must reproduce the pinned
    # ranking: checking one extra run after measure left the timed repeats
    # themselves unverified, so a shortcut serving stale/empty items on
    # exactly those repeats read as a speedup.
    assert len(sink) == REPEAT + 2, "every timed run must reach rank_by_impact"
    assert all(summarize(ranked) == (items, categories, digest) for ranked in sink), (
        "timed repeat ranking differs"
    )
    out["output_sha256"] = expected["digest"]
    out["dimensions"] = {
        "metadata_rows": len(existing),
        "verify_entries": len(verify),
        "verify_only_vas": TODO_VERIFY_ONLY,
        "source_files": TODO_FILES,
        "caller_counts": len(callees),
        "ranked_items": items,
        "categories": categories,
    }
    return out


# ---------------------------------------------------------------------------
# data_inventory
# ---------------------------------------------------------------------------


def _data_type(rng: random.Random) -> str:
    """A scalar or a sized array; array bounds give several hundred distinct spellings."""
    base = rng.choice(DATA_TYPES)
    if rng.randrange(3) == 0:
        return f"{base.split(' [')[0]} [{rng.randrange(1, 400)}]"
    return base


def _make_scan(rng: random.Random) -> tuple[Any, dict[str, dict[str, Any]]]:
    from rebrew.data.scan import GlobalEntry, ScanResult

    sections = {name: {"va": va, "size": size} for name, va, size in DATA_SECTIONS}
    scan = ScanResult()
    data_sections = [s for s in DATA_SECTIONS if s[0] != ".text"]
    for i in range(DATA_GLOBALS):
        name = f"g_Var{i}"
        pick = rng.randrange(20)
        if pick == 0:
            va = 0
        elif pick == 1:
            va = 0x7F000000 + i * 4  # misses every section
        else:
            _, base, size = data_sections[rng.randrange(len(data_sections))]
            va = base + rng.randrange(0, size - 64, 4)
        entry = GlobalEntry(
            name=name,
            va=va,
            type_str=_data_type(rng),
            annotated=bool(va) and i % 9 != 0,
            size=rng.choice((None, None, None, 4, 16, 64, 1024)),
        )
        for k in range(1 + (i % 3)):
            entry.declare(f"file_{(i + k) % 700}.c")
        if i % 4 == 0:
            entry.defined_in.append(f"file_{i % 700}.c")
        if i % 31 == 0:
            entry.library_owners.append({"member": "LIBCMT.LIB", "object": "crt0.obj"})
        scan.globals[name] = entry
    scan.type_conflicts = [
        {"name": f"g_Var{i}", "types": {"int": ["a.c"], "char": ["b.c"]}} for i in range(0, 600, 3)
    ]
    return scan, sections


def _reset_type_size_memo() -> None:
    """Clear the per-spelling size memo; refuse the run if it is absent.

    The workload claims cold per-sample timing. A build whose
    ``estimate_type_size`` lost its ``lru_cache`` would silently time warm
    memo hits under that claim; an attribute fetched with a ``getattr``
    default cannot distinguish "no memo" from "memo not cleared". Fail
    loudly instead of reporting a cold figure for warm work.

    Clearing only the size memo is not cold: a spelling miss folds its
    array bound through ``array_type_shape``, which parses a synthetic
    declaration through the tree-sitter parse memo. Leaving that memo
    warm made every timed run after the first re-parse nothing, so the
    reported figure dropped the parse cost a cold CLI pass pays. Clear
    the parse caches too (the parser itself stays primed: the TLS
    parser object is reused, only its memos are dropped).
    """
    from rebrew.c_syntax.parser import clear_parse_caches
    from rebrew.data.layout import estimate_type_size

    clear = getattr(estimate_type_size, "cache_clear", None)
    if clear is None:
        raise RuntimeError(
            "estimate_type_size has no cache_clear: cannot run the claimed cold "
            "data_inventory workload; refusing to report warm figures as cold"
        )
    clear()
    clear_parse_caches()


def bench_data_inventory() -> dict[str, Any]:
    from rebrew.data.render import section_summary
    from rebrew.data.scan import enrich_with_sections, verify_bss_layout

    rng = random.Random(SEED + 1)
    scan, sections = _make_scan(rng)
    sink: list[tuple[list[dict[str, Any]], list[tuple[str, int]], Any, dict[str, Any]]] = []

    def run() -> tuple[list[dict[str, Any]], list[tuple[str, int]], Any, dict[str, Any]]:
        for entry in scan.globals.values():
            entry.section = ""
        enrich_with_sections(scan, sections)
        # The cross-check execute_data performs before rendering the inventory.
        ranges = [
            (s["va"], s["va"] + s["size"])
            for s in sections.values()
            if s.get("va") and s.get("size")
        ]
        out_of_range = [
            (n, g.va)
            for n, g in scan.globals.items()
            if g.va and not any(lo <= g.va < hi for lo, hi in ranges)
        ]
        result = (
            section_summary(scan, sections),
            out_of_range,
            verify_bss_layout(scan, sections),
            scan.to_dict(),
        )
        # Sink raw only: summarize() json-dumps every global (~46% of the
        # timed window), so a timed sample read harness hashing speed as
        # inventory speed and sank a regression in enrich/summary/BSS.
        # Summaries are computed after timing from these raw results.
        sink.append(result)
        return result

    def summarize(
        result: tuple[list[dict[str, Any]], list[tuple[str, int]], Any, dict[str, Any]],
    ) -> tuple[int, int, int, int, int, str]:
        summary, out_of_range, bss, payload = result
        digest = _digest(
            [json.dumps(summary, sort_keys=True), json.dumps(bss.to_dict(), sort_keys=True)]
            + [json.dumps(payload["summary"], sort_keys=True)]
            + [f"{k}|{json.dumps(v, sort_keys=True)}" for k, v in payload["globals"].items()]
            + [f"{n}@{va}" for n, va in out_of_range]
        )
        return (
            len(summary),
            len(out_of_range),
            len(bss.known_entries),
            len(bss.gaps),
            bss.coverage_bytes,
            digest,
        )

    got = summarize(run())
    expected = EXPECTED["data_inventory"]
    assert got == (
        expected["sections"],
        expected["out_of_range"],
        expected["bss_entries"],
        expected["bss_gaps"],
        expected["bss_coverage_bytes"],
        expected["digest"],
    ), got
    out = measure(
        run,
        cache_state=(
            "cold: type-size memo and parse caches cleared before every timed run "
            "(one CLI pass); deferred imports and the tree-sitter parser primed by one untimed run"
        ),
        reset=_reset_type_size_memo,
    )
    # One pre-check run + one warm-up + REPEAT timed runs: a shortcut on the
    # timed repeats alone must fail here, not read as a speedup. Raw results
    # are summarized here, outside the timed window (see run()).
    assert len(sink) == REPEAT + 2, "every timed run must produce the full inventory"
    assert all(summarize(entry) == got for entry in sink), (
        "timed run inventory differs from pinned result"
    )
    out["output_sha256"] = expected["digest"]
    out["dimensions"] = {
        "globals": DATA_GLOBALS,
        "sections": len(sections),
        "type_conflicts": len(scan.type_conflicts),
        "summary_sections": got[0],
        "out_of_range": got[1],
        "bss_entries": got[2],
        "bss_gaps": got[3],
        "bss_coverage_bytes": got[4],
    }
    return out


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------

WORKLOADS: dict[str, Callable[[], dict[str, Any]]] = {
    "todo_rank": bench_todo_rank,
    "data_inventory": bench_data_inventory,
}


def _compare_verdict(old: dict[str, Any], new: dict[str, Any]) -> str:
    """Shared spread verdict: a shift inside either side's sample span is inconclusive."""
    from tools.bench_hotpaths import compare_verdict

    return compare_verdict(
        old["cpu_median_seconds"],
        old["cpu_samples"],
        new["cpu_median_seconds"],
        new["cpu_samples"],
        old_wall_median=old["wall_median_seconds"],
        old_wall_samples=old["wall_samples"],
        new_wall_median=new["wall_median_seconds"],
        new_wall_samples=new["wall_samples"],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--compare", type=Path, help="Compare CPU medians with a saved report")
    args = parser.parse_args(argv)
    if BUILD_MODE != "standard":
        parser.error(
            "refusing to benchmark under -O: asserts are stripped, so figures "
            "cannot stand in for the shipped (standard) interpreter; re-run without -O"
        )
    from tools.bench_hotpaths import compare_exit_code

    # ``compare_verdict``/``validate_compare_baseline`` come from bench_hotpaths:
    # hashing only this file would accept a baseline timed under a different
    # timed region or verdict rule as the same workload.
    _fp = hashlib.sha256()
    _fp.update(Path(__file__).read_bytes())
    _fp.update(Path(__file__).with_name("bench_hotpaths.py").read_bytes())
    fingerprint = _fp.hexdigest()
    saved: dict[str, Any] | None = None
    if args.compare:
        from tools.bench_hotpaths import validate_compare_baseline

        before = json.loads(args.compare.read_text(encoding="utf-8"))
        saved = before.get("workloads") if isinstance(before, dict) else None
        rows = {
            name: (
                row.get("cpu_median_seconds"),
                row.get("cpu_samples"),
                row.get("wall_median_seconds"),
                row.get("wall_samples"),
            )
            for name, row in (saved or {}).items()
            if isinstance(row, dict)
        }
        try:
            validate_compare_baseline(
                before,
                fingerprint=fingerprint,
                workload_names=WORKLOADS,
                rows=rows,
                outputs={name: exp["digest"] for name, exp in EXPECTED.items()},
            )
        except ValueError as exc:
            parser.error(str(exc))
    results = {name: fn() for name, fn in WORKLOADS.items()}
    from tools.bench_hotpaths import validate_current_rows

    try:
        validate_current_rows(
            results,
            rows={
                name: (
                    row.get("cpu_median_seconds"),
                    row.get("cpu_samples"),
                    row.get("wall_median_seconds"),
                    row.get("wall_samples"),
                )
                for name, row in results.items()
            },
            outputs={name: exp["digest"] for name, exp in EXPECTED.items()},
        )
    except ValueError as exc:
        parser.error(str(exc))
    if saved is not None:
        for name, row in results.items():
            if saved[name].get("output_sha256") != row.get("output_sha256"):
                parser.error(
                    f"{name}: baseline output_sha256 differs from this run"
                    f" ({saved[name].get('output_sha256')!r} != {row.get('output_sha256')!r});"
                    " refusing to compare timings of different work"
                )
            row["speedup"] = saved[name]["cpu_median_seconds"] / row["cpu_median_seconds"]
            _verdict = _compare_verdict(saved[name], row)
            row["verdict"] = _verdict
            if _verdict != "speedup":
                del row["speedup"]
    document = {
        "benchmark_sha256": fingerprint,
        "seed": SEED,
        "repeat": REPEAT,
        "python": sys.version,
        "platform": platform.platform(),
        "build_mode": BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": HASH_RANDOMIZATION,
        "clock": CLOCK,
        "child_cpu_counted": _child_cpu_counted(),
        "workloads": results,
    }
    if args.json:
        print(json.dumps(document, indent=2, allow_nan=False))
    else:
        for name, r in results.items():
            suffix = (
                f"  {r['speedup']:.2f}x"
                if "speedup" in r and r.get("verdict") == "speedup"
                else f"  [{r['verdict']}]"
                if r.get("verdict") == "regression"
                else "  inconclusive"
                if r.get("verdict") == "inconclusive"
                else ""
            )
            print(
                f"{name:16} cpu {r['cpu_median_seconds'] * 1000:9.2f} ms   "
                f"wall {r['wall_median_seconds'] * 1000:9.2f} ms   [{BUILD_MODE}]{suffix} [{r['cache_state']}]"
            )
    return compare_exit_code(r.get("verdict") for r in results.values())


if __name__ == "__main__":
    raise SystemExit(main())
