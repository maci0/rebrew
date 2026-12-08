"""bench_perf10_analysis.py — load-independent microbenchmarks of two analysis kernels.

1. ``depgraph_build``: ``rebrew.depgraph.build_graph`` over a synthetic source tree.
2. ``struct_extract_recover``: ``extract_structs_from_file`` over a synthetic header,
   then ``parse_decomp_for_structs`` + ``synthesize_struct`` over synthetic decompilations.

Inputs come from a fixed seed. Imports and fixture creation sit outside the timed
region; CPU time (``process_time_ns``) is the primary clock, wall time is recorded
beside it. Every workload asserts exact results so a no-op cannot pass.

    python tools/bench_perf10_analysis.py            # table
    python tools/bench_perf10_analysis.py --json     # one JSON document
"""

from __future__ import annotations

lazy import argparse
lazy import hashlib
lazy import json
lazy import os
lazy import platform
lazy import random
lazy import sys
lazy import tempfile
lazy from collections.abc import Callable
lazy from pathlib import Path
lazy from typing import Any

# ``from tools.bench_hotpaths import ...`` below needs the repo root on
# sys.path when this file runs as ``python tools/<name>.py`` (the documented
# invocation); pytest and ``python -m`` already put it there.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.bench_hotpaths import CLOCK as CLOCK
from tools.bench_hotpaths import HASH_RANDOMIZATION as HASH_RANDOMIZATION
from tools.bench_hotpaths import HASH_SEED as HASH_SEED
from tools.bench_hotpaths import _child_cpu_counted as _child_cpu_counted
from tools.bench_hotpaths import _clear_parse_caches as _clear_parse_caches
from tools.bench_hotpaths import git_provenance, refuse_optimized_mode
from tools.bench_hotpaths import measure as _measure

SEED = 20260629
REPEAT = 9
# One BLAS thread: ``process_time_ns`` sums every thread, so a spinning
# worker on a loaded host inflates the CPU figure. Forced here and printed
# beside every report (``native_threads``), as in bench_hotpaths: a report
# claiming another count timed a different thread budget.
for _var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "1"
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"

DEP_FILES = 120
DEP_FUNCS_PER_FILE = 4
DEP_EXTERNS_PER_FILE = 24

STRUCT_COUNT = 400
STRUCT_FIELDS = 8
DECOMP_FUNCS = 300
DECOMP_ACCESSES = 24
DECOMP_TYPES = 12


def _output_sha256(value: Any) -> str:
    """Hash a workload's pinned output (see ``tools.bench_hotpaths``)."""
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr).encode()
    return hashlib.sha256(blob).hexdigest()


def measure(
    fn: Callable[[], Any],
    *,
    cache_state: str,
    repeat: int = REPEAT,
    reset: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """``bench_hotpaths.measure`` under this workload's ``cpu_median_seconds`` keys."""
    timed = _measure(fn, repeat=repeat, reset=reset)
    return {
        "cache_state": cache_state,
        "cpu_median_seconds": timed["cpu_seconds"],
        "wall_median_seconds": timed["wall_seconds"],
        "cpu_samples": timed["cpu_samples"],
        "wall_samples": timed["wall_samples"],
    }


# ---------------------------------------------------------------------------
# depgraph_build
# ---------------------------------------------------------------------------


def _make_dep_tree(root: Path, rng: random.Random) -> tuple[int, int]:
    """Write DEP_FILES sources; return (function count, expected edge count)."""
    names = [f"Func_{i}_{j}" for i in range(DEP_FILES) for j in range(DEP_FUNCS_PER_FILE)]
    edges = 0
    for i in range(DEP_FILES):
        callees = rng.sample(names, DEP_EXTERNS_PER_FILE)
        lines = [f"extern int __cdecl {name}(int);" for name in callees]
        bodies = []
        for j in range(DEP_FUNCS_PER_FILE):
            va = 0x10001000 + (i * DEP_FUNCS_PER_FILE + j) * 0x100
            mine = callees[j::DEP_FUNCS_PER_FILE]
            calls = " ".join(f"{c}(a);" for c in mine)
            bodies.append(
                f"/* ADDRESS: SERVER 0x{va:08x} */\n"
                f"int __cdecl Func_{i}_{j}(int a) {{ {calls} return a; }}\n"
            )
        (root / f"file_{i}.c").write_text(
            "\n".join(lines) + "\n\n" + "\n".join(bodies), encoding="utf-8"
        )
        edges += DEP_EXTERNS_PER_FILE * DEP_FUNCS_PER_FILE
    return len(names), edges


def bench_depgraph_build() -> dict[str, Any]:
    from rebrew.depgraph import build_graph

    rng = random.Random(SEED)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        funcs, _ = _make_dep_tree(root, rng)

        sink: list[tuple[tuple[int, int], Any]] = []

        def run() -> tuple[int, int]:
            nodes, edges, dispatch = build_graph(root)
            assert not dispatch
            got = (len(nodes), len(edges))
            # Sink raw graph only: content digest computed after timing
            # (see struct_extract_recover). Hashing sorted nodes/edges
            # inside the window charged harness sort+json+sha256 to
            # every sample, so a build_graph regression sank under
            # digest speed. Pinned per run below.
            sink.append((got, (sorted(nodes), sorted(map(list, edges)))))
            return got

        def _digest_of(entry: tuple[tuple[int, int], Any]) -> str:
            return _output_sha256(list(entry[1]))

        got = run()
        expected = EXPECTED["depgraph_build"]
        assert got == tuple(expected), (got, expected)
        assert _digest_of(sink[-1]) == EXPECTED_DIGEST["depgraph_build"], sink[-1][1]

        def reset() -> None:
            # Cold per sample via the shared full clear: parse memos alone
            # leave the anchor cache (and metadata/source-text memos) warm
            # across repeats — ``build_graph`` binds anchors from them — so
            # a regression there read flat under the cold claim (measured
            # 92ms with the partial clear vs 117ms with the full one).
            # Refuse a build whose clear is absent: timing warm hits under
            # the cold claim would pass a regression unseen.
            if not callable(_clear_parse_caches):
                raise RuntimeError("cache clear missing: refusing warm-as-cold timing")
            _clear_parse_caches()

        out = measure(
            run,
            reset=reset,
            cache_state="cold: per sample, parse, anchor, source-text and metadata memos "
            "dropped before every timed run (bench_hotpaths._clear_parse_caches); "
            "tree-sitter parser and capstone handles stay primed; "
            "every timed result kept in a sink and counted",
        )
        # One pre-check run above + one warm-up + REPEAT timed runs inside
        # measure. ``>= 2`` passed if every timed repeat skipped the work
        # after a memo shortcut.
        assert len(sink) == REPEAT + 2, "every timed run must reach build_graph"
        assert all(
            g == (tuple(expected), g[1]) and _digest_of(g) == EXPECTED_DIGEST["depgraph_build"]
            for g in sink
        )
        out["output_sha256"] = EXPECTED_DIGEST["depgraph_build"]
        out["dimensions"] = {
            "files": DEP_FILES,
            "functions": funcs,
            "externs_per_file": DEP_EXTERNS_PER_FILE,
            "nodes": got[0],
            "edges": got[1],
        }
        return out


# ---------------------------------------------------------------------------
# struct_extract_recover
# ---------------------------------------------------------------------------

_TYPES = ["char", "short", "int", "double"]


def _make_header(path: Path, rng: random.Random) -> None:
    parts = []
    for s in range(STRUCT_COUNT):
        fields = "\n".join(f"    {rng.choice(_TYPES)} field_{k:x};" for k in range(STRUCT_FIELDS))
        if s % 2:
            parts.append(f"typedef struct S{s}_s {{\n{fields}\n}} S{s};\n")
        else:
            parts.append(f"struct T{s} {{\n{fields}\n}};\n")
        parts.append(f"typedef unsigned int Alias{s};\n")
    path.write_text("\n".join(parts), encoding="utf-8")


def _make_decomps(rng: random.Random) -> list[str]:
    texts = []
    for f in range(DECOMP_FUNCS):
        lines = [
            f"void func_{f}(Type{f % DECOMP_TYPES} *this, short *a0, void *raw, int v1) {{",
            f"  pOther = (Other{f % DECOMP_TYPES} *)raw;",
        ]
        for _ in range(DECOMP_ACCESSES):
            kind = rng.randrange(6)
            off = rng.randrange(0, 0x200, 4)
            if kind == 0:
                lines.append(f"  this->field_{off:x} = 1;")
            elif kind == 1:
                lines.append(f"  *(int *)(this + 0x{off:x}) = v1;")
            elif kind == 2:
                lines.append(f"  *(short *)&a0[{off // 2}] = 2;")
            elif kind == 3:
                lines.append(f"  v1 = a0[0x{off // 2:x}];")
            elif kind == 4:
                lines.append(f"  *(short *)(raw + {off}) = 3;")
            else:
                lines.append(f"  raw->field_{off:x} = v1;")
        lines.append("}")
        texts.append("\n".join(lines))
    return texts


def bench_struct_extract_recover() -> dict[str, Any]:
    from rebrew.c_syntax.struct_parser import extract_structs_from_file
    from rebrew.c_syntax.struct_recover import parse_decomp_for_structs, synthesize_struct

    rng = random.Random(SEED + 1)
    decomps = _make_decomps(rng)
    with tempfile.TemporaryDirectory() as d:
        header = Path(d) / "types.h"
        _make_header(header, rng)

        sink: list[tuple[tuple[int, int, int, int], list[str]]] = []

        def run() -> tuple[int, int, int, int]:
            structs = list(extract_structs_from_file(header))
            named = 0
            anon = 0
            rendered = 0
            # Content parts beside the counts (see depgraph_build): counts
            # alone passed a shortcut returning right-sized numbers over
            # wrong structs. Synthesized texts are the timed output.
            # Sink parts raw only: hashing inside the window charged
            # harness json+sha256 over every part to each sample, so an
            # extractor regression sank under digest speed. Digest after.
            parts: list[str] = list(structs)
            for text in decomps:
                result = parse_decomp_for_structs(text)
                named += len(result.named)
                anon += len(result.anonymous)
                for name, ev in result.named.items():
                    parts.append(name)
                    if ev.offsets:
                        try:
                            parts.append(synthesize_struct(name, ev.offsets))
                            rendered += 1
                        except ValueError:
                            pass
            got = (len(structs), named, anon, rendered)
            sink.append((got, parts))
            return got

        got = run()
        expected = EXPECTED["struct_extract_recover"]
        assert got == tuple(expected), (got, expected)
        assert _output_sha256(sink[-1][1]) == EXPECTED_DIGEST["struct_extract_recover"]

        def reset() -> None:
            # Cold per sample: parse_decomp_for_structs memoizes by text, so
            # warm repeats skip the extraction this workload exists to time.
            # Refuse a build without the clear: timing warm memo hits under
            # the cold claim below would read a regression as flat.
            from rebrew.c_syntax.parser import clear_parse_caches

            if not callable(clear_parse_caches):
                raise RuntimeError("clear_parse_caches missing: refusing warm-as-cold timing")
            clear_parse_caches()

        out = measure(
            run,
            reset=reset,
            cache_state="cold: per sample, parse memos dropped before every timed run; "
            "tree-sitter parser and compiled regexes stay primed; "
            "every timed result kept in a sink and counted",
        )
        # One pre-check run + one warm-up + REPEAT timed runs (see above).
        assert len(sink) == REPEAT + 2, "every timed run must reach the extractors"
        assert all(
            g[0] == tuple(expected)
            and _output_sha256(g[1]) == EXPECTED_DIGEST["struct_extract_recover"]
            for g in sink
        )
        out["output_sha256"] = EXPECTED_DIGEST["struct_extract_recover"]
        out["dimensions"] = {
            "header_structs": STRUCT_COUNT,
            "decompilations": DECOMP_FUNCS,
            "accesses_per_decomp": DECOMP_ACCESSES,
            "extracted_structs": got[0],
            "named_bases": got[1],
            "anonymous_vars": got[2],
            "synthesized": got[3],
        }
        return out


# Exact results with SEED; set after the first baseline run and identical for every revision.
EXPECTED: dict[str, tuple[int, ...]] = {
    "depgraph_build": (480, 2874),
    "struct_extract_recover": (400, 600, 300, 600),
}

# Content digests beside EXPECTED counts (see bench_depgraph_build): counts
# pass a right-sized shortcut over wrong content; these hash the sorted
# graph / synthesized struct texts the seeded inputs decide.
EXPECTED_DIGEST: dict[str, str] = {
    "depgraph_build": "bb76a5dd135625fbca45309160325702a9d7c936bcfc62bb22034fa0437f9611",
    "struct_extract_recover": "f56f6046f954e51a01dc3ce439c7c7e11ceb737ebb9e9e51a4ea22ba5667cb1a",
}

WORKLOADS: dict[str, Callable[[], dict[str, Any]]] = {
    "depgraph_build": bench_depgraph_build,
    "struct_extract_recover": bench_struct_extract_recover,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--compare", type=Path, help="Compare CPU medians with a saved report")
    args = parser.parse_args()
    refuse_optimized_mode(parser, BUILD_MODE)
    # ``compare_verdict``/``validate_compare_baseline`` come from bench_hotpaths:
    # hashing only this file would accept a baseline timed under a different
    # timed region or verdict rule as the same workload.
    _fp = hashlib.sha256()
    _fp.update(Path(__file__).read_bytes())
    _fp.update(Path(__file__).with_name("bench_hotpaths.py").read_bytes())
    fingerprint = _fp.hexdigest()
    from tools.bench_hotpaths import compare_verdict_for_rows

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
                outputs=EXPECTED_DIGEST,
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
            outputs=EXPECTED_DIGEST,
            require_timing=True,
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
            _verdict = compare_verdict_for_rows(
                saved[name],
                row,
                cpu_median="cpu_median_seconds",
                cpu_samples="cpu_samples",
                wall_median="wall_median_seconds",
                wall_samples="wall_samples",
            )
            row["verdict"] = _verdict
            if _verdict != "speedup":
                del row["speedup"]
    doc = {
        "benchmark_sha256": fingerprint,
        "seed": SEED,
        "repeat": REPEAT,
        "python": sys.version,
        "platform": platform.platform(),
        "build_mode": BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": HASH_RANDOMIZATION,
        "hash_seed": HASH_SEED,
        "clock": CLOCK,
        "child_cpu_counted": _child_cpu_counted(),
        **git_provenance(),
        "workloads": results,
    }
    if args.json:
        print(json.dumps(doc, indent=2, allow_nan=False))
        from tools.bench_hotpaths import compare_exit_code

        return compare_exit_code(r.get("verdict") for r in results.values())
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
            f"{name:26} cpu {r['cpu_median_seconds'] * 1000:9.2f} ms  "
            f"wall {r['wall_median_seconds'] * 1000:9.2f} ms  [{BUILD_MODE}]{suffix} {r['dimensions']}"
        )
    from tools.bench_hotpaths import compare_exit_code

    return compare_exit_code(r.get("verdict") for r in results.values())


if __name__ == "__main__":
    raise SystemExit(main())
