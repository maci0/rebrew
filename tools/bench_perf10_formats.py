"""bench_perf10_formats.py: CPU-time microbenchmarks of archive and OMF parsing.

1. ``archive_members``: ``parse_archive`` over a synthetic ``!<arch>`` file
   (symbol index, GNU ``/\\n`` and COFF NUL long names, short names, odd body
   sizes that need the pad byte).
2. ``omf16_relocs``: ``parse_obj_omf16`` (record walk + capstone reloc
   location) over synthetic unoptimized (0xA0/0x90) and optimized (0xC2/0x96)
   16-bit MSVC objects.

Inputs come from a fixed seed. Fixture setup and imports sit outside the
timed region; every run's result is sunk raw inside the window and checked
exact after timing, so a no-op or harness compare cannot pass or be timed.
CPU time (``process_time_ns``) is primary, wall time is reported beside
it. Cache state: the archive/object files are read once before timing (OS page
cache warm), capstone is imported and primed. The OMF decode memo is cleared
before every run, so every timed run parses from bytes.

    python tools/bench_perf10_formats.py --json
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
lazy import statistics
lazy import struct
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

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SEED = 20261029
_SAMPLES = 9
# One BLAS thread: ``process_time_ns`` sums every thread, so a spinning
# worker on a loaded host inflates the CPU figure. Forced here and printed
# beside every report (``native_threads``), as in bench_hotpaths: a report
# claiming another count timed a different thread budget.
for _var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "1"
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"
_CACHE_STATE = "warm: file in OS page cache, capstone primed, OMF decode memo cleared per run"

# archive workload dimensions
_AR_MEMBERS = 6000
_AR_MIN_BODY = 200
_AR_MAX_BODY = 3000
_AR_LONG_EVERY = 3
_AR_COFF_LONG_EVERY = 7
_AR_INNER = 3

# omf16 workload dimensions
_OMF_FUNCS = 500
_OMF_LOOKUPS = 24
_OMF_INNER = 2
_OMF_NEAR_C2_HEADER = 9
_OMF_PROLOGUE = b"\x55\x8b\xec"  # push bp; mov bp,sp
_OMF_EPILOGUE = b"\x5d\xc3"  # pop bp; ret
_OMF_FILLER_OPS = (b"\x33\xc0", b"\x40", b"\x50", b"\x58", b"\x03\xc1", b"\x8b\xd8")
_OMF_BAD_BYTES = frozenset((0xE8, 0xE9))  # byte-scanned as rel16, so kept out of operands

WORKLOAD_NAMES = ("archive_members", "omf16_relocs")
# Absolute output pins (sha256 of the canonical seeded output; see
# EXPECTED_DIGEST in bench_perf10_matcher). Without a pin a renamed
# workload row passed plain runs and crashed ``--compare`` on a missing
# baseline key instead of refusing cleanly.
EXPECTED_DIGEST = {
    "archive_members": "72f628f02405a7084fe6224f8bbcd70b2b5867001c30732aa94359dea7700bfc",
    "omf16_relocs": "f2f0df8a28592f556aa5982dd36c7cc384136f261f80d5fa83ee9da1ac748e75",
}


# --- archive fixture ------------------------------------------------------


def _output_sha256(value: Any) -> str:
    """Hash a workload's pinned output (see ``tools.bench_hotpaths``)."""
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr).encode()
    return hashlib.sha256(blob).hexdigest()


def _ar_header(name: bytes, size: int) -> bytes:
    field = name.ljust(16, b" ")
    return (
        field
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"100644".ljust(8)
        + (str(size).encode().ljust(10))
        + b"`\n"
    )


def _build_archive(rng: random.Random) -> tuple[bytes, list[tuple[str, bytes]]]:
    """Return archive bytes and the exact ``(name, body)`` list parse_archive must yield."""
    expected: list[tuple[str, bytes]] = []
    headers: list[bytes] = []
    long_table = bytearray()
    bodies: list[bytes] = []
    for i in range(_AR_MEMBERS):
        body = rng.randbytes(rng.randint(_AR_MIN_BODY, _AR_MAX_BODY))
        if i % _AR_LONG_EVERY == 0:
            name = f"long_member_name_{i:06d}.o"
            terminator = b"\0" if i % _AR_COFF_LONG_EVERY == 0 else b"/\n"
            headers.append(b"/" + str(len(long_table)).encode())
            long_table += name.encode() + terminator
        else:
            name = f"m{i:05d}.o"
            headers.append(name.encode() + b"/")
        bodies.append(body)
        expected.append((name, body))
    index = rng.randbytes(4 * _AR_MEMBERS)
    out = bytearray(b"!<arch>\n")

    def add(raw_name: bytes, body: bytes) -> None:
        if len(out) % 2:
            out.append(0x0A)
        out.extend(_ar_header(raw_name, len(body)))
        out.extend(body)

    add(b"/", index)
    add(b"//", bytes(long_table))
    for header, body in zip(headers, bodies, strict=True):
        add(header, body)
    return bytes(out), expected


# --- omf16 fixture --------------------------------------------------------


def _record(rtype: int, body: bytes) -> bytes:
    raw = bytes([rtype]) + struct.pack("<H", len(body) + 1) + body
    return raw + bytes([-sum(raw) & 0xFF])


def _operand(rng: random.Random) -> bytes:
    while True:
        raw = rng.randbytes(2)
        if not _OMF_BAD_BYTES & set(raw):
            return raw


def _function(rng: random.Random) -> tuple[bytes, dict[int, str]]:
    """Code bytes plus the exact reloc map the parser must report."""
    code = bytearray(_OMF_PROLOGUE)
    relocs: dict[int, str] = {}
    for _ in range(rng.randint(12, 30)):
        kind = rng.randrange(4)
        if kind == 0:  # call rel16
            code.append(0xE8)
            relocs[len(code)] = "rel16"
            code += _operand(rng)
        elif kind == 1:  # mov ax,[g]
            code.append(0xA1)
            relocs[len(code)] = "disp16"
            code += _operand(rng)
        elif kind == 2:  # push [g]
            code += b"\xff\x36"
            relocs[len(code)] = "disp16"
            code += _operand(rng)
        else:
            code += rng.choice(_OMF_FILLER_OPS)
    code += _OMF_EPILOGUE
    return bytes(code), relocs


def _name_list(names: list[str]) -> bytes:
    return b"".join(bytes([len(n)]) + n.encode() for n in names)


def _build_unoptimized(
    funcs: list[tuple[bytes, dict[int, str]]],
) -> tuple[bytes, dict[str, tuple[bytes, dict[int, str]]]]:
    """0xA0 LEDATA chunks (3 per function) + 0x90 MODEND publics."""
    out = bytearray()
    publics = bytearray()
    expected: dict[str, tuple[bytes, dict[int, str]]] = {}
    offset = 0
    for i, (code, relocs) in enumerate(funcs):
        name = f"_u{i:04d}"
        third = len(code) // 3
        for start, stop in ((0, third), (third, 2 * third), (2 * third, len(code))):
            out += _record(0xA0, b"\x01" + struct.pack("<H", offset + start) + code[start:stop])
        publics += bytes([len(name)]) + name.encode() + struct.pack("<H", offset)
        expected[name] = (code, relocs)
        offset += len(code)
    out += _record(0x90, bytes(publics))
    return bytes(out), expected


def _build_optimized(
    funcs: list[tuple[bytes, dict[int, str]]],
) -> tuple[bytes, dict[str, tuple[bytes, dict[int, str]]]]:
    """0x96 GRPDEF (near code), 0xCA statics, 0x96 publics, one 0xC2 per function."""
    names = [f"_o{i:04d}" for i in range(len(funcs))]
    half = len(names) // 2
    out = bytearray(_record(0x96, b"\x00" + _name_list(["_TEXT"])))
    out += _record(0xCA, _name_list(names[:half]))
    out += _record(0x96, _name_list(names[half:]))
    expected: dict[str, tuple[bytes, dict[int, str]]] = {}
    for name, (code, relocs) in zip(names, funcs, strict=True):
        out += _record(0xC2, b"\x00" * _OMF_NEAR_C2_HEADER + code)
        expected[name] = (code, relocs)
    return bytes(out), expected


# --- harness --------------------------------------------------------------


def _measure(
    fn: Callable[[], Any],
    inner: int,
    *,
    reset: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Prime once, then take ``_SAMPLES`` samples of ``inner`` runs each.

    *reset* runs untimed before every run, for workloads whose claim is a
    fresh decode; without it repeats time the object memo, not parsing.

    Cyclic gc is frozen across the prime and timed samples (see
    ``tools.bench_hotpaths._GcFrozen``) and restored afterwards.
    """
    with _GcFrozen():
        fn()
        cpu: list[float] = []
        wall: list[float] = []
        for _ in range(_SAMPLES):
            sample_cpu = 0.0
            sample_wall = 0.0
            for _ in range(inner):
                if reset is not None:
                    reset()
                w0 = time.perf_counter_ns()
                c0 = _cpu_total_ns()
                fn()
                sample_cpu += (_cpu_total_ns() - c0) / 1e9
                sample_wall += (time.perf_counter_ns() - w0) / 1e9
            cpu.append(sample_cpu)
            wall.append(sample_wall)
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
        "cpu_median_seconds": cpu_median,
        "wall_median_seconds": wall_median,
        "cpu_samples_seconds": cpu,
        "wall_samples_seconds": wall,
        "runs_per_sample": inner,
    }


def _bench_archive(work: Path) -> dict[str, Any]:
    from rebrew.formats.archives import parse_archive

    data, expected = _build_archive(random.Random(_SEED))
    path = work / "bench.lib"
    path.write_bytes(data)
    path.read_bytes()
    assert len(expected) == _AR_MEMBERS and len({n for n, _ in expected}) == _AR_MEMBERS

    sink: list[list[tuple[str, bytes]]] = []

    def run() -> None:
        sink.append(list(parse_archive(str(path))))

    timing = _measure(run, _AR_INNER)
    # Prime + _SAMPLES*_AR_INNER timed runs: sink raw inside the window,
    # compare after, so a timed run returning a short/wrong member list
    # fails instead of reading as a speedup (no harness compare timed).
    assert len(sink) == 1 + _SAMPLES * _AR_INNER, "every timed run must parse the archive"
    assert all(got == expected for got in sink), "archive_members timed run returned wrong members"

    return {
        "workload": "archive_members",
        "output_sha256": _output_sha256([(n, b.hex()) for n, b in expected]),
        "cache_state": _CACHE_STATE,
        "inputs": {
            "seed": _SEED,
            "members": _AR_MEMBERS,
            "archive_bytes": len(data),
            "long_name_members": sum(1 for n, _ in expected if n.startswith("long_")),
            "body_bytes_min_max": [_AR_MIN_BODY, _AR_MAX_BODY],
        },
        **timing,
    }


def _bench_omf16(work: Path) -> dict[str, Any]:
    from rebrew.formats.omf16 import clear_object_memo, parse_obj_omf16

    rng = random.Random(_SEED)
    funcs = [_function(rng) for _ in range(_OMF_FUNCS)]
    unopt, unopt_expected = _build_unoptimized(funcs)
    opt, opt_expected = _build_optimized(funcs)
    unopt_path = work / "unopt.obj"
    opt_path = work / "opt.obj"
    unopt_path.write_bytes(unopt)
    opt_path.write_bytes(opt)
    lookups: list[tuple[Path, str, tuple[bytes, dict[int, str]]]] = []
    step = _OMF_FUNCS // _OMF_LOOKUPS
    for i in range(0, _OMF_FUNCS, step):
        for path, expected, tag in (
            (unopt_path, unopt_expected, "u"),
            (opt_path, opt_expected, "o"),
        ):
            name = f"_{tag}{i:04d}"
            lookups.append((path, name, expected[name]))
    total_relocs = sum(len(r) for _, _, (_, r) in lookups)
    assert total_relocs > len(lookups)
    # An unmatched symbol must stay (None, {}).
    miss: tuple[bytes | None, dict[int, str]] = (None, {})

    sink: list[list[tuple[bytes | None, dict[int, str]]]] = []

    def run() -> None:
        sink.append(
            [parse_obj_omf16(path, name) for path, name, _want in lookups]
            + [parse_obj_omf16(unopt_path, "_absent")]
        )

    timing = _measure(run, _OMF_INNER, reset=clear_object_memo)
    expected_runs = [want for _path, _name, want in lookups] + [miss]
    # Prime + _SAMPLES*_OMF_INNER timed runs: sink raw inside the window,
    # compare after (see archive_members).
    assert len(sink) == 1 + _SAMPLES * _OMF_INNER, "every timed run must do every lookup"
    assert all(got == expected_runs for got in sink), "omf16_relocs timed run returned wrong code"

    return {
        "workload": "omf16_relocs",
        "output_sha256": _output_sha256(
            [(c.hex() if c is not None else None, sorted(r.items())) for c, r in expected_runs]
        ),
        "cache_state": _CACHE_STATE,
        "inputs": {
            "seed": _SEED,
            "functions_per_object": _OMF_FUNCS,
            "unoptimized_bytes": len(unopt),
            "optimized_bytes": len(opt),
            "symbol_lookups": len(lookups) + 1,
            "relocs_checked": total_relocs,
        },
        **timing,
    }


def main() -> int:
    import rebrew

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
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
                row.get("cpu_median_seconds"),
                row.get("cpu_samples_seconds"),
                row.get("wall_median_seconds"),
                row.get("wall_samples_seconds"),
            )
            for name, row in (saved or {}).items()
            if isinstance(row, dict)
        }
        try:
            validate_compare_baseline(
                before,
                fingerprint=fingerprint,
                workload_names=WORKLOAD_NAMES,
                rows=rows,
                outputs=dict(EXPECTED_DIGEST),
            )
        except ValueError as exc:
            parser.error(str(exc))
    scratch = _REPO_ROOT / ".scratch"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="bench-perf10-formats-") as tmp:
        work = Path(tmp)
        _rows = (_bench_archive(work), _bench_omf16(work))
        # A repeated workload name collapses the dict: fewer results
        # than cases would emit a short report a gate reads as a pass.
        # A renamed row likewise emits a short, misnamed report whose
        # later ``--compare`` crashes on the missing baseline key.
        _names = [w["workload"] for w in _rows]
        if len(_rows) != len(set(_names)):
            parser.error("duplicate workload name; refusing a short report")
        if set(_names) != set(WORKLOAD_NAMES):
            parser.error(
                f"workload names {sorted(set(_names))} differ from {sorted(WORKLOAD_NAMES)};"
                " refusing a short or misnamed report"
            )
        results = {w["workload"]: w for w in _rows}
    from tools.bench_hotpaths import validate_current_rows

    try:
        validate_current_rows(
            results,
            rows={
                name: (
                    row.get("cpu_median_seconds"),
                    row.get("cpu_samples_seconds"),
                    row.get("wall_median_seconds"),
                    row.get("wall_samples_seconds"),
                )
                for name, row in results.items()
            },
            outputs=dict(EXPECTED_DIGEST),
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
                cpu_samples="cpu_samples_seconds",
                wall_median="wall_median_seconds",
                wall_samples="wall_samples_seconds",
            )
            row["verdict"] = _verdict
            if _verdict != "speedup":
                del row["speedup"]
    report = {
        "benchmark": "bench_perf10_formats",
        "benchmark_sha256": fingerprint,
        "python": sys.version,
        "build_mode": BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": HASH_RANDOMIZATION,
        "hash_seed": HASH_SEED,
        "child_cpu_counted": _child_cpu_counted(),
        "rebrew_source": str(Path(rebrew.__file__).parent),
        **git_provenance(),
        "platform": platform.platform(),
        "clock": CLOCK,
        "workloads": results,
    }
    if args.json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        for name, w in results.items():
            suffix = (
                f"  {w['speedup']:.2f}x"
                if "speedup" in w and w.get("verdict") == "speedup"
                else f"  [{w['verdict']}]"
                if w.get("verdict") == "regression"
                else "  inconclusive"
                if w.get("verdict") == "inconclusive"
                else ""
            )
            print(
                f"{name:18s} cpu {w['cpu_median_seconds'] * 1e3:9.2f} ms/sample"
                f"  wall {w['wall_median_seconds'] * 1e3:9.2f} ms/sample  [{BUILD_MODE}]{suffix}"
            )
    return compare_exit_code(w.get("verdict") for w in results.values())


if __name__ == "__main__":
    raise SystemExit(main())
