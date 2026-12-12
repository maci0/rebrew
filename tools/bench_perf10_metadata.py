"""bench_perf10_metadata.py: load-independent microbenchmarks of the metadata package.

Two synthetic, seeded workloads, each with an exact-result assertion:

1. ``metadata_cold_load_validate``: ``load_metadata`` of a function store
   (main TOML plus ``.d`` drop-ins) with every cache cold: in-memory
   document cache, parsed-TOML-member memo, and persisted parsed-document
   cache cleared, so each sample parses and validates the TOML.
2. ``binding_resolution_inventory``: ``iter_source_bindings(inventory_only=True)``
   over many sources against already-loaded function and data stores. The
   parsed-document caches are warm; the per-store file index and parse caches
   are cleared before each sample, so each sample rebuilds it and resolves
   every source. Every timed result is kept in a sink and counted.

Run:

    python tools/bench_perf10_metadata.py            # table
    python tools/bench_perf10_metadata.py --json     # one JSON document

CPU time (``process_time_ns``) is primary, ``perf_counter_ns`` wall samples
beside it. Imports and fixture generation are untimed.
"""

from __future__ import annotations

import threading
from pathlib import Path
lazy import argparse
lazy import hashlib
lazy import json
lazy import os
lazy import platform
lazy import random
lazy import shutil
lazy import sys
lazy import tempfile
lazy import time
lazy from collections.abc import Callable
lazy from typing import Any

# ``from tools.bench_hotpaths import ...`` below needs the repo root on
# sys.path when this file runs as ``python tools/<name>.py`` (the documented
# invocation); pytest and ``python -m`` already put it there.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.bench_hotpaths import CLOCK as CLOCK
from tools.bench_hotpaths import HASH_RANDOMIZATION as HASH_RANDOMIZATION
from tools.bench_hotpaths import HASH_SEED as HASH_SEED
from tools.bench_hotpaths import (
    MIN_COMPARE_SAMPLES,
    _child_cpu_ns,
    _GcFrozen,
    _refuse_unawaited_work,
    _self_cpu_ns,
    _settle_floor_rate,
    _settle_hot_exc,
    _unwaited_child_count,
    check_timed_medians,
    clock_label,
    git_provenance,
    refuse_optimized_mode,
    refuse_random_hash_seed,
    refuse_uncounted_saving_run,
)
from tools.bench_hotpaths import NATIVE_THREAD_BUDGET as NATIVE_THREAD_BUDGET
from tools.bench_hotpaths import _child_cpu_counted as _child_cpu_counted
from tools.bench_hotpaths import _warn_child_fallback as _warn_child_fallback

SEED = 20260610
SAMPLES = 9
# One BLAS thread: ``process_time_ns`` sums every thread, so a spinning
# worker on a loaded host inflates the CPU figure. Forced here and printed
# beside every report (``native_threads``), as in bench_hotpaths: a report
# claiming another count timed a different thread budget.
for _var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "1"
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"
# Absolute output pins (sha256 of the canonical seeded fixture digests;
# see EXPECTED_DIGEST in bench_perf10_matcher). Without a pin a renamed
# workload key or a wrong fixture digest passed plain runs and could
# only be refused by a later ``--compare`` against a stale baseline.
EXPECTED_DIGEST = {
    "metadata_cold_load_validate": "0a3402803d2794b81e514674e0cf3cd385df24d8812a9bae23e32c0d736536b2",
    "binding_resolution_inventory": "c3322695d265e3265406162d02d662b0806b14f0fdeb0ab6ade94685d5fa3bb0",
}
MODULES = ("SERVER", "CLIENT", "TOOLS")
STATUSES = ("EXACT", "RELOC", "NEAR_MATCHING", "STUB", "PROVEN")
CFLAGS = ("/O2 /Gd", "/O1 /Gr", "/Ox /Gz /MT")
HEX = "0123456789abcdef"

# Workload 1 dimensions.
LOAD_MAIN_ROWS = 6000
LOAD_DROPINS = 3
LOAD_DROPIN_ROWS = 400
LOAD_SOURCE_DEFINITIONS = 300

# Workload 2 dimensions.
BIND_SOURCES = 500
BIND_ROWS_PER_SOURCE = 8
BIND_DATA_ROWS_PER_SOURCE = 2


def measure(fn: Callable[[], Any], *, before: Callable[[], None]) -> dict[str, Any]:
    """Run ``before`` then ``fn`` per sample; time only ``fn``.

    One untimed warm-up call runs first so lazy imports are not in a sample.

    Cyclic gc is frozen across the warm-up and timed samples (see
    ``tools.bench_hotpaths._GcFrozen``) and restored afterwards.

    ``SAMPLES`` below ``MIN_COMPARE_SAMPLES`` is refused before timing:
    a median over fewer samples carries no spread, so a compare could
    only read inconclusive (exit 0) over a real regression.
    """
    if SAMPLES < MIN_COMPARE_SAMPLES:
        raise RuntimeError(
            f"too few timed samples ({SAMPLES} < {MIN_COMPARE_SAMPLES});"
            " refusing to report a rate a gate cannot verdict"
        )
    # Single-slot sink (see ``tools.bench_hotpaths.measure``): keep the last
    # return so a pure timed call cannot be treated as dead.
    kept: list[Any] = [None]
    _warn_child_fallback("measure()")
    with _GcFrozen():
        before()
        kept[0] = fn()
        # Baseline after warm-up (see ``bench_hotpaths.measure``):
        # growth across a timed sample is work handed past the clock.
        thread_baseline = threading.active_count()
        child_baseline = _unwaited_child_count()
        settle_floor_rate = _settle_floor_rate()
        cpu: list[float] = []
        wall: list[float] = []
        child_cpu: list[float] = []
        _settle_hot: RuntimeError | None = None
        for sample_index in range(SAMPLES):
            before()
            w0 = time.perf_counter_ns()
            c0 = _self_cpu_ns()
            k0 = _child_cpu_ns()
            kept[0] = fn()
            cpu.append((_self_cpu_ns() - c0) / 1e9)
            child_cpu.append((_child_cpu_ns() - k0) / 1e9)
            wall.append((time.perf_counter_ns() - w0) / 1e9)
            try:
                _refuse_unawaited_work(
                    thread_baseline, child_baseline, settle_floor_rate, sample_index=sample_index
                )
            except RuntimeError as exc:
                if _settle_hot_exc(exc) is None:
                    raise
                if _settle_hot is not None:
                    raise
                _settle_hot = exc
    del kept
    # Child CPU beside self CPU, never summed into the window figure
    # (see ``bench_hotpaths._child_cpu_ns``: cumulative deltas attribute
    # by reap time, not by which sample's work the child did).
    if any(s < 0 for s in child_cpu):
        raise RuntimeError(
            f"child CPU counter decreased ({child_cpu!r}); refusing to report a rate"
            " over a reaped-child clock that does not accumulate"
        )
    cpu_median, wall_median = check_timed_medians(cpu, wall)
    return {
        "cpu_seconds_median": cpu_median,
        "wall_seconds_median": wall_median,
        "cpu_samples": cpu,
        "wall_samples": wall,
        "child_cpu_samples": child_cpu,
    }


def _digest(parts: list[str]) -> str:
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _write_project_config(root: Path) -> None:
    (root / "rebrew-project.toml").write_text(
        '[project]\nname = "bench"\ndefault_target = "SERVER"\n[compiler]\nprofile = "msvc-6.0"\n',
        encoding="utf-8",
    )


def _function_text(rng: random.Random, rows: list[tuple[str, int, str, int]]) -> str:
    out: list[str] = []
    for module, va, file, n in rows:
        status = rng.choice(STATUSES)
        key = f"{module}.0x{va:08x}"
        out.append(
            f'["{key}"]\n'
            f"file = {json.dumps(file)}\n"
            f'symbol = "_fn_{n}"\n'
            f'name = "fn_{n}"\n'
            'kind = "FUNCTION"\n'
            f"size = {rng.randrange(8, 4096)}\n"
            f'status = "{status}"\n'
            f'cflags = "{rng.choice(CFLAGS)}"\n'
            f'note = "synthetic row {n} with a moderately long free-text note"\n'
            'updated_by = "bench"\n'
            f'updated_at = "2026-01-{1 + n % 28:02d}T00:00:00Z"\n'
            f'globals = ["g_{n}", "g_{n + 1}"]\n'
            f'["{key}".origins]\n'
            'size = "binsync"\n'
            'status = "verify"\n'
            f'["{key}".verification]\n'
            f'status = "{status}"\n'
            'time = "2026-01-01T00:00:00Z"\n'
        )
    return "".join(out)


def _source_section(rng: random.Random) -> str:
    out = ["[source.definitions]\n"]
    for i in range(LOAD_SOURCE_DEFINITIONS):
        digest = "".join(rng.choice(HEX) for _ in range(64))
        out.append(
            f'[source.definitions."game/mod_{i // 10}.c".fn_{i}.SERVER]\n'
            f'source_hash = "{digest}"\n'
            f'evidence = "original assembly receipt {i}"\n'
        )
    out.append("[source.files]\n")
    for i in range(40):
        out.append(f'[source.files."game/support_{i}.c".SERVER]\npurpose = "support unit {i}"\n')
    return "".join(out)


class _Fixture:
    def __init__(self, root: Path, *, expected: dict[str, Any], dims: dict[str, Any]) -> None:
        self.root = root
        self.expected = expected
        self.dims = dims


def build_load_fixture(root: Path) -> _Fixture:
    """Function store: one main TOML, several drop-ins, a source provenance section."""
    rng = random.Random(SEED)
    _write_project_config(root)
    total = LOAD_MAIN_ROWS + LOAD_DROPINS * LOAD_DROPIN_ROWS
    vas = sorted(rng.sample(range(0x401000, 0x401000 + total * 0x100, 0x10), total))
    rows = [(MODULES[i % len(MODULES)], va, f"game/mod_{i // 10}.c", i) for i, va in enumerate(vas)]
    rng.shuffle(rows)
    main_rows, dropin_rows = rows[:LOAD_MAIN_ROWS], rows[LOAD_MAIN_ROWS:]
    (root / "rebrew-functions.toml").write_text(
        "format = 3\n" + _source_section(rng) + _function_text(rng, main_rows), encoding="utf-8"
    )
    dropins = root / "rebrew-functions.d"
    dropins.mkdir()
    for d in range(LOAD_DROPINS):
        chunk = dropin_rows[d * LOAD_DROPIN_ROWS : (d + 1) * LOAD_DROPIN_ROWS]
        (dropins / f"part{d}.toml").write_text(
            "format = 3\n[source.definitions]\n[source.files]\n" + _function_text(rng, chunk),
            encoding="utf-8",
        )
    sums = [f"{m}:{va}:{n}" for m, va, _file, n in sorted(rows)]
    return _Fixture(
        root,
        expected={"rows": total, "digest": _digest(sums)},
        dims={
            "function_rows": total,
            "main_rows": LOAD_MAIN_ROWS,
            "dropin_files": LOAD_DROPINS,
            "rows_per_dropin": LOAD_DROPIN_ROWS,
            "source_definitions": LOAD_SOURCE_DEFINITIONS,
            "modules": len(MODULES),
        },
    )


def build_binding_fixture(root: Path) -> tuple[_Fixture, list[Path]]:
    """Function and data stores plus source files each owning a fixed row count."""
    rng = random.Random(SEED + 1)
    _write_project_config(root)
    src_dir = root / "game"
    src_dir.mkdir()
    sources: list[Path] = []
    func_rows: list[tuple[str, int, str, int]] = []
    data_text: list[str] = []
    va = 0x401000
    n = 0
    expected_parts: list[str] = []
    for i in range(BIND_SOURCES):
        path = src_dir / f"unit_{i}.c"
        path.write_text(f"/* synthetic unit {i} */\n", encoding="utf-8")
        sources.append(path)
        # Mixed spellings of the stored path, as hand-converted stores have.
        rel = f"game/unit_{i}.c"
        stored = rel.replace("/", "\\") if i % 7 == 0 else rel
        for _ in range(BIND_ROWS_PER_SOURCE):
            module = MODULES[n % len(MODULES)]
            func_rows.append((module, va, stored, n))
            expected_parts.append(f"F:{module}:{va}:fn_{n}:{rel}")
            va += 0x40
            n += 1
        for _ in range(BIND_DATA_ROWS_PER_SOURCE):
            module = MODULES[n % len(MODULES)]
            data_text.append(
                f'["{module}.0x{va:08x}"]\n'
                f'file = "{rel}"\n'
                f'name = "g_{n}"\n'
                'kind = "DATA"\n'
                f"size = {4 * (1 + n % 8)}\n"
                'section = ".data"\n'
            )
            expected_parts.append(f"D:{module}:{va}:g_{n}:{rel}")
            va += 0x10
            n += 1
    rng.shuffle(func_rows)
    (root / "rebrew-functions.toml").write_text(
        "format = 3\n[source.definitions]\n[source.files]\n" + _function_text(rng, func_rows),
        encoding="utf-8",
    )
    (root / "rebrew-data.toml").write_text("format = 2\n" + "".join(data_text), encoding="utf-8")
    return (
        _Fixture(
            root,
            expected={
                "sources": BIND_SOURCES,
                "bindings": BIND_SOURCES * (BIND_ROWS_PER_SOURCE + BIND_DATA_ROWS_PER_SOURCE),
                "digest": _digest(sorted(expected_parts)),
            },
            dims={
                "sources": BIND_SOURCES,
                "function_rows": BIND_SOURCES * BIND_ROWS_PER_SOURCE,
                "data_rows": BIND_SOURCES * BIND_DATA_ROWS_PER_SOURCE,
                "modules": len(MODULES),
            },
        ),
        sources,
    )


def bench_cold_load_validate() -> dict[str, Any]:
    from rebrew.metadata.files import clear_parsed_members
    from rebrew.metadata.functions import clear_metadata_cache, load_metadata

    with tempfile.TemporaryDirectory(prefix="bench-meta-load-", dir=_scratch_dir()) as tmp:
        root = Path(tmp)
        fixture = build_load_fixture(root)
        disk_cache = root / ".rebrew"
        sink: list[dict[tuple[str, int], dict[str, Any]]] = []

        def before() -> None:
            clear_metadata_cache()
            clear_parsed_members()
            shutil.rmtree(disk_cache, ignore_errors=True)

        def run() -> None:
            loaded = load_metadata(root, deepcopy=False)
            sink.append(loaded)

        timing = measure(run, before=before)
        # One warm-up + SAMPLES timed runs: the last run alone was checked
        # before, so emptied middle runs passed as a speedup.
        assert len(sink) == SAMPLES + 1, "every timed run must load the full store"
        for entries in sink:
            assert len(entries) == fixture.expected["rows"], len(entries)
            digest = _digest(
                [
                    f"{m}:{va}:{e['name'].removeprefix('fn_')}"
                    for (m, va), e in sorted(entries.items())
                ]
            )
            assert digest == fixture.expected["digest"], (
                "loaded rows differ from the generated store"
            )
        return {
            "output_sha256": fixture.expected["digest"],
            "cache_state": "cold: in-memory document cache, parsed-TOML-member memo, and persisted "
            "parsed-document cache cleared before each sample; every sample parses and validates the TOML",
            "dimensions": fixture.dims,
            "timed_runs_checked": len(sink),
            **timing,
        }


def bench_binding_resolution() -> dict[str, Any]:
    from rebrew.metadata.bindings import clear_metadata_indexes, iter_source_bindings
    from rebrew.metadata.data import data_file_index
    from rebrew.metadata.functions import clear_metadata_cache, load_metadata

    with tempfile.TemporaryDirectory(prefix="bench-meta-bind-", dir=_scratch_dir()) as tmp:
        root = Path(tmp).resolve()
        fixture, sources = build_binding_fixture(root)
        clear_metadata_cache()
        function_entries = load_metadata(root, deepcopy=False)
        data_file_index(root)
        result: dict[str, Any] = {}

        def before() -> None:
            from rebrew.c_syntax.parser import clear_parse_caches
            from rebrew.metadata.data import clear_data_index

            clear_parse_caches()
            # Public clears, not the module-private index dicts: they also
            # drop the module index, which the timed inventory path can
            # rebuild from. Leaving either warm timed index hits under the
            # cold claim. The data index is keyed on the cached data
            # document, so it needs its own clear: without it the first
            # sample rebuilds the data index and every later sample times
            # data-index hits under the rebuild claim, and a data-index
            # regression reads as flat (median over mixed cold/warm
            # samples). The documents themselves stay warm, as claimed.
            clear_metadata_indexes()
            clear_data_index()

        sink: list[Any] = []

        def run() -> None:
            pairs = iter_source_bindings(
                sources,
                metadata_dir=root,
                base_dir=root,
                inventory_only=True,
                function_entries=function_entries,
            )
            sink.append(pairs)
            result["pairs"] = pairs

        timing = measure(run, before=before)
        # Every run (warm-up + timed), not only the last: a right-sized but
        # wrong/placeholder binding list on timed repeats must fail here.
        assert len(sink) == SAMPLES + 1, "every timed run must do the binding work"
        for timed_pairs in sink:
            assert len(timed_pairs) == fixture.expected["sources"], len(timed_pairs)
            parts: list[str] = []
            for _path, annos in timed_pairs:
                assert annos == sorted(annos, key=lambda a: a.va)
                for a in annos:
                    tag = "F" if a.kind == "FUNCTION" else "D"
                    parts.append(f"{tag}:{a.module}:{a.va}:{a.name}:{a.filepath}")
            assert len(parts) == fixture.expected["bindings"], len(parts)
            assert _digest(sorted(parts)) == fixture.expected["digest"], (
                "bindings differ from the store"
            )
        return {
            "output_sha256": fixture.expected["digest"],
            "cache_state": "warm: document caches (function and data stores already loaded); "
            "per-store file index and parse caches cleared before each sample, so each "
            "sample rebuilds the index and re-resolves every source",
            "dimensions": fixture.dims,
            "timed_runs_checked": len(sink),
            **timing,
        }


def _scratch_dir() -> str | None:
    """Use the repository's .scratch directory for benchmark fixtures."""
    scratch = Path(__file__).resolve().parent.parent / ".scratch"
    scratch.mkdir(exist_ok=True)
    return str(scratch)


_BENCHES: dict[str, Callable[[], dict[str, Any]]] = {
    "metadata_cold_load_validate": bench_cold_load_validate,
    "binding_resolution_inventory": bench_binding_resolution,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--compare", type=Path, help="Compare CPU medians with a saved report")
    args = parser.parse_args()
    refuse_optimized_mode(parser, BUILD_MODE)
    refuse_random_hash_seed(parser, saving=bool(args.compare or args.json))
    # Saving a baseline (``--json``) on a self-only host refused too, not
    # only ``--compare``: the saved file is a future compare's base, and a
    # self-only CPU figure credits subprocess work as a speedup wherever
    # that file is read. Plain tables still run, labelled self-only.
    refuse_uncounted_saving_run(parser, saving=bool(args.compare or args.json))
    from tools.bench_hotpaths import (
        apply_compare_verdicts,
        compare_exit_code,
        fingerprint_guard,
        load_compare_baseline,
        provenance_guard,
        runner_fingerprint,
        validate_current,
    )

    fingerprint = runner_fingerprint(Path(__file__))
    extract = lambda row: (  # ruff: ignore[lambda-assignment] -- bench timing keeps a lambda, not a def
        row.get("cpu_seconds_median"),
        row.get("cpu_samples"),
        row.get("wall_seconds_median"),
        row.get("wall_samples"),
    )
    saved = (
        load_compare_baseline(
            parser,
            args.compare,
            fingerprint=fingerprint,
            workload_names=_BENCHES,
            extract=extract,
            outputs=dict(EXPECTED_DIGEST),
        )
        if args.compare
        else None
    )
    provenance = git_provenance()
    report: dict[str, Any] = {
        "clock": CLOCK,
        # Mirror ``CLOCK``'s counted/uncounted split: on a host without
        # ``RUSAGE_CHILDREN`` a compare over this report is refused
        # whole, so a hardcoded "regression veto" label credited wall
        # samples with a verdict they never reach.
        "wall_clock": (
            "perf_counter_ns (wall, regression veto)"
            if _child_cpu_counted()
            else "perf_counter_ns (wall, decides nothing on off-process work)"
        ),
        "benchmark_sha256": fingerprint,
        "seed": SEED,
        "samples": SAMPLES,
        "python": sys.version,
        "platform": platform.platform(),
        "build_mode": BUILD_MODE,
        "native_threads": NATIVE_THREAD_BUDGET,
        "hash_randomization": HASH_RANDOMIZATION,
        "hash_seed": HASH_SEED,
        "child_cpu_counted": _child_cpu_counted(),
        **provenance,
        "workloads": {name: bench() for name, bench in _BENCHES.items()},
    }
    fingerprint_guard(fingerprint, Path(__file__), took="timing", parser=parser)
    provenance_guard(provenance, took="timing", parser=parser)
    validate_current(parser, report["workloads"], extract=extract, outputs=dict(EXPECTED_DIGEST))
    if saved is not None:
        apply_compare_verdicts(
            parser,
            saved,
            report["workloads"],
            cpu_median=lambda row: row["cpu_seconds_median"],
            verdict_keys=(
                "cpu_seconds_median",
                "cpu_samples",
                "wall_seconds_median",
                "wall_samples",
            ),
        )
    if args.json:
        json.dump(report, sys.stdout, indent=2, allow_nan=False)
        sys.stdout.write("\n")
    else:
        for name, row in report["workloads"].items():
            suffix = (
                f"  {row['speedup']:.2f}x"
                if "speedup" in row and row.get("verdict") == "speedup"
                else f"  [{row['verdict']}]"
                if row.get("verdict") == "regression"
                else "  inconclusive"
                if row.get("verdict") == "inconclusive"
                else ""
            )
            print(
                f"{name:34s} cpu {row['cpu_seconds_median'] * 1000:9.2f} ms"
                f"  wall {row['wall_seconds_median'] * 1000:9.2f} ms  [{BUILD_MODE}]{suffix}"
            )
        print(clock_label())
    if saved is None:
        return 0
    return compare_exit_code(row["verdict"] for row in report["workloads"].values())


if __name__ == "__main__":
    raise SystemExit(main())
