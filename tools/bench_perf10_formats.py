"""bench_perf10_formats.py: CPU-time microbenchmarks of archive and OMF parsing.

1. ``archive_members``: ``parse_archive`` over a synthetic ``!<arch>`` file
   (symbol index, GNU ``/\\n`` and COFF NUL long names, short names, odd body
   sizes that need the pad byte).
2. ``omf16_relocs``: ``parse_obj_omf16`` (record walk + capstone reloc
   location) over synthetic unoptimized (0xA0/0x90) and optimized (0xC2/0x96)
   16-bit MSVC objects.

Fixed-seed inputs; fixture setup and imports are untimed. Each run's raw
result is sunk inside the window and checked exact after timing, so a no-op
cannot pass and the harness compare is not timed. CPU time
(``process_time_ns``) is primary, wall time beside it. Cache state: files read
once before timing (OS page cache warm), capstone imported and primed; the OMF
decode memo is cleared before every run, so each parses from bytes.

    python tools/bench_perf10_formats.py --json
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
# Per-workload claims, kept apart: the archive reader has no memo to
# clear (it re-reads and re-parses the file every run), while the OMF16
# workload clears its decode memo before every timed run. One shared
# string stating the OMF clear for the archive workload described work
# that workload never did, so a memo added to ``parse_archive`` later
# would silently time warm hits under a claim of cleared state.
_ARCHIVE_CACHE_STATE = (
    "warm: file in OS page cache; archive re-read and re-parsed every run (no decode memo)"
)
_OMF_CACHE_STATE = "warm: file in OS page cache, capstone primed, OMF decode memo cleared per run"
_CACHE_STATE = _OMF_CACHE_STATE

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

    *reset* runs untimed before the sample's first run and between inner
    runs, for workloads whose claim is a fresh decode; without it repeats
    time the object memo, not parsing. Resets between inner runs sit
    inside the outer window (the clocks bracket the whole sample, so
    paired cpu/wall samples are one physical run): their cost is part
    of the repeated-run figure, not excluded from it.

    Cyclic gc is frozen across the prime and timed samples (see
    ``tools.bench_hotpaths._GcFrozen``) and restored afterwards.

    ``_SAMPLES`` below ``MIN_COMPARE_SAMPLES`` is refused before timing:
    a median over fewer samples carries no spread, so a compare could
    only read inconclusive (exit 0) over a real regression.
    """
    if _SAMPLES < MIN_COMPARE_SAMPLES:
        raise RuntimeError(
            f"too few timed samples ({_SAMPLES} < {MIN_COMPARE_SAMPLES});"
            " refusing to report a rate a gate cannot verdict"
        )
    # Single-slot sink (see ``tools.bench_hotpaths.measure``): keep the last
    # return so a pure timed call cannot be treated as dead.
    kept: list[Any] = [None]
    _warn_child_fallback("measure()")
    with _GcFrozen():
        kept[0] = fn()
        # Baseline after the prime call (see ``bench_hotpaths.measure``):
        # growth across an inner run is work handed past the clock.
        thread_baseline = threading.active_count()
        child_baseline = _unwaited_child_count()
        settle_floor_rate = _settle_floor_rate()
        cpu: list[float] = []
        wall: list[float] = []
        child_cpu: list[float] = []
        _settle_hot: RuntimeError | None = None
        for sample_index in range(_SAMPLES):
            # Outer clocks bracket the whole sample (see
            # ``bench_hotpaths.measure``): paired CPU/wall samples are
            # one physical run, and the wall-spread verdict reads the
            # same work the CPU figure read. Summing per-inner slices
            # recorded wall with untimed reset between slices, a timing
            # no run ever made.
            if reset is not None:
                reset()
            w0 = time.perf_counter_ns()
            c0 = _self_cpu_ns()
            k0 = _child_cpu_ns()
            for _inner_index in range(inner):
                # First inner run is preceded by the untimed pre-sample
                # reset above; resetting again here would charge harness
                # clearing to the window before any timed work ran.
                if reset is not None and _inner_index > 0:
                    reset()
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
    # (see ``bench_hotpaths._child_cpu_ns``).
    if any(s < 0 for s in child_cpu):
        raise RuntimeError(
            f"child CPU counter decreased ({child_cpu!r}); refusing to report a rate"
            " over a reaped-child clock that does not accumulate"
        )
    cpu_median, wall_median = check_timed_medians(cpu, wall)
    return {
        "cpu_median_seconds": cpu_median,
        "wall_median_seconds": wall_median,
        "cpu_samples_seconds": cpu,
        "wall_samples_seconds": wall,
        "child_cpu_samples_seconds": child_cpu,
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
        "cache_state": _ARCHIVE_CACHE_STATE,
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
        row.get("cpu_median_seconds"),
        row.get("cpu_samples_seconds"),
        row.get("wall_median_seconds"),
        row.get("wall_samples_seconds"),
    )
    saved = (
        load_compare_baseline(
            parser,
            args.compare,
            fingerprint=fingerprint,
            workload_names=WORKLOAD_NAMES,
            extract=extract,
            outputs=dict(EXPECTED_DIGEST),
        )
        if args.compare
        else None
    )
    provenance = git_provenance()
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
    fingerprint_guard(fingerprint, Path(__file__), took="timing", parser=parser)
    provenance_guard(provenance, took="timing", parser=parser)
    validate_current(parser, results, extract=extract, outputs=dict(EXPECTED_DIGEST))
    if saved is not None:
        apply_compare_verdicts(
            parser,
            saved,
            results,
            cpu_median=lambda row: row["cpu_median_seconds"],
            verdict_keys=(
                "cpu_median_seconds",
                "cpu_samples_seconds",
                "wall_median_seconds",
                "wall_samples_seconds",
            ),
        )
    report = {
        "benchmark": "bench_perf10_formats",
        "benchmark_sha256": fingerprint,
        "python": sys.version,
        "build_mode": BUILD_MODE,
        "native_threads": NATIVE_THREAD_BUDGET,
        "hash_randomization": HASH_RANDOMIZATION,
        "hash_seed": HASH_SEED,
        "child_cpu_counted": _child_cpu_counted(),
        "rebrew_source": str(Path(rebrew.__file__).parent),
        **provenance,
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
        print(clock_label())
    if saved is None:
        return 0
    return compare_exit_code(w["verdict"] for w in results.values())


if __name__ == "__main__":
    raise SystemExit(main())
