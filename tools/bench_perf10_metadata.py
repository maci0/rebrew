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

CPU time (``process_time_ns``) is the primary clock; ``perf_counter_ns`` wall
samples are kept beside it. Imports and fixture generation are outside the
timed region.
"""

from __future__ import annotations

from pathlib import Path
lazy import argparse
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import platform
lazy import random
lazy import shutil
lazy import statistics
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
from tools.bench_hotpaths import _child_cpu_counted as _child_cpu_counted
from tools.bench_hotpaths import (
    _cpu_total_ns,
    _cpu_wall_paired,
    _GcFrozen,
    git_provenance,
    refuse_optimized_mode,
)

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
    """
    with _GcFrozen():
        before()
        fn()
        cpu: list[float] = []
        wall: list[float] = []
        for _ in range(SAMPLES):
            before()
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
        "cpu_seconds_median": cpu_median,
        "wall_seconds_median": wall_median,
        "cpu_samples": cpu,
        "wall_samples": wall,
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
    from tools.bench_hotpaths import compare_exit_code, compare_verdict_for_rows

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

        try:
            before = json.loads(args.compare.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            parser.error(f"cannot read comparison baseline {args.compare}: {exc}")
        saved = before.get("workloads") if isinstance(before, dict) else None
        rows = {
            name: (
                row.get("cpu_seconds_median"),
                row.get("cpu_samples"),
                row.get("wall_seconds_median"),
                row.get("wall_samples"),
            )
            for name, row in (saved or {}).items()
            if isinstance(row, dict)
        }
        try:
            validate_compare_baseline(
                before,
                fingerprint=fingerprint,
                workload_names=_BENCHES,
                rows=rows,
                outputs=dict(EXPECTED_DIGEST),
            )
        except ValueError as exc:
            parser.error(str(exc))
    report: dict[str, Any] = {
        "clock": CLOCK,
        "wall_clock": "perf_counter_ns (wall, regression veto)",
        "benchmark_sha256": fingerprint,
        "seed": SEED,
        "samples": SAMPLES,
        "python": sys.version,
        "platform": platform.platform(),
        "build_mode": BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": HASH_RANDOMIZATION,
        "hash_seed": HASH_SEED,
        "child_cpu_counted": _child_cpu_counted(),
        **git_provenance(),
        "workloads": {name: bench() for name, bench in _BENCHES.items()},
    }
    from tools.bench_hotpaths import validate_current_rows

    try:
        validate_current_rows(
            report["workloads"],
            rows={
                name: (
                    row.get("cpu_seconds_median"),
                    row.get("cpu_samples"),
                    row.get("wall_seconds_median"),
                    row.get("wall_samples"),
                )
                for name, row in report["workloads"].items()
            },
            outputs=dict(EXPECTED_DIGEST),
            require_timing=True,
        )
    except ValueError as exc:
        parser.error(str(exc))
    if saved is not None:
        for name, row in report["workloads"].items():
            if saved[name].get("output_sha256") != row.get("output_sha256"):
                parser.error(
                    f"{name}: baseline output_sha256 differs from this run"
                    f" ({saved[name].get('output_sha256')!r} != {row.get('output_sha256')!r});"
                    " refusing to compare timings of different work"
                )
            row["speedup"] = saved[name]["cpu_seconds_median"] / row["cpu_seconds_median"]
            _verdict = compare_verdict_for_rows(
                saved[name],
                row,
                cpu_median="cpu_seconds_median",
                cpu_samples="cpu_samples",
                wall_median="wall_seconds_median",
                wall_samples="wall_samples",
            )
            row["verdict"] = _verdict
            if _verdict != "speedup":
                del row["speedup"]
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
    return compare_exit_code(row.get("verdict") for row in report["workloads"].values())


if __name__ == "__main__":
    raise SystemExit(main())
