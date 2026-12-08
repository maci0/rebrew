"""c_compile_cost.py: per-source C compile cost for the shipped C files.

Measures each shipped ``src/**/*.c`` at ``-O0`` and ``-O2`` with child
CPU time (``resource.getrusage(RUSAGE_CHILDREN)`` deltas) primary and
wall time beside it, compiling to a temp dir (installs nothing). Each
(source, mode) is compiled ``_SAMPLES`` times and its median CPU time
is the row figure beside every sample, so one quantized or preempted
compile cannot move the verdict by itself (a single -O2 sample on an
unchanged tree read +22% here, against a 25% budget).
``--check BASELINE`` fails when any source's median CPU time grows by
more than ``--max-growth`` (default 25%) over the baseline record for
the same mode; new/removed sources are listed, not blocked. Without
``--check`` it prints the table (JSON with ``--json``). The baseline
schema mirrors the bench runners' rows (source, mode, cpu seconds).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
# Warning set mirrors the shipped helper build (compiler/unshare.py)
# and the Makefile C gates, which verify each flag clean on the
# shipped sources: measuring with -Wall -Wextra alone priced a
# cheaper compile than any gate or shipped build pays, so warning-
# pass cost growth read clean. Linker-only -Wl, flags are excluded:
# this tool compiles to an object (-c), where they are unused.
_WARNING_FLAGS = (
    "-Wall",
    "-Wextra",
    "-Wshadow",
    "-Wformat=2",
    "-Wpedantic",
    "-Wdouble-promotion",
    "-Wstrict-prototypes",
    "-Wold-style-definition",
    "-Wnull-dereference",
    "-Wcast-align",
    "-Wstrict-overflow=5",
    "-Wvla",
    "-Wwrite-strings",
    "-Wfloat-equal",
    "-Wredundant-decls",
    "-Wunused-macros",
    "-Wmissing-declarations",
    "-Wmissing-prototypes",
    "-Wimplicit-fallthrough",
    "-Wunreachable-code",
    "-Waggregate-return",
    "-Wpadded",
    "-Wpacked",
    "-Wnested-externs",
    "-Woverlength-strings",
    "-Wconversion",
    "-Wsign-conversion",
    "-Wstrict-aliasing=2",
    "-Wtautological-compare",
    "-Wtype-limits",
    "-Wsign-compare",
    "-Wfloat-conversion",
    "-Wmissing-field-initializers",
    "-Wswitch-enum",
    "-Wformat-nonliteral",
    "-Wformat-security",
    "-Wnonnull",
    "-Wsequence-point",
    "-Wduplicate-decl-specifier",
    "-Wempty-body",
    "-Wenum-compare",
    "-Winit-self",
    "-Wmissing-braces",
    "-Wuninitialized",
    "-Wreturn-local-addr",
    "-Wformat-overflow",
    "-Wformat-truncation",
    "-Wswitch",
    "-Wswitch-default",
    "-Wbad-function-cast",
    "-Wmain",
    "-Wpointer-arith",
    "-Wsizeof-pointer-memaccess",
    "-Wshift-negative-value",
    "-Wmisleading-indentation",
    "-Woverride-init",
    "-Wunused-parameter",
    "-Wunused-variable",
    "-Wunused-function",
    "-Wunused-but-set-variable",
    "-Wunused-but-set-parameter",
    "-Walloca",
    "-Wstack-protector",
)
# Compiles per (source, mode); the median decides, so a single outlier
# cannot fail an unchanged build against the growth budget.
_SAMPLES = 5
# Median CPU growth over the baseline row that blocks. Re-timing one
# tree on one compiler moves a median by a few percent (0.051868 s vs
# 0.050071 s, 3.5%, for unshare_runner.c -O0) and a single -O2 sample
# by up to 22%, so the budget sits above that noise and below a real
# regression.
MAX_GROWTH = 0.25
# Flags every timed compile carries, beside the per-mode ``-O`` flag
# and the pkg-config cflags appended in ``measure``. Recorded in the
# baseline so edits here refuse against an older baseline instead of
# silently timing a different workload under the same numbers.
_FLAGS = ("-std=c11", "-Wall", "-Wextra", "-Werror")
# Expected baseline provenance, set by ``growth_report`` from the
# current run before indexing rows (empty until then).
_BASE_CC_VERSION: str | None = None
_BASE_SAMPLES: int | None = None
_ENV_STRIP = (
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "GCC_EXEC_PREFIX",
    "COMPILER_PATH",
    "LIBRARY_PATH",
    "C_COMPILER_PATH",
    "GCC_COMPARE_DEBUG",
    "GCC_COMPARE_DEBUG_SECOND",
    "CFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CXXFLAGS",
    "CCACHE_DISABLE",
    "CC",
    "CXX",
    "CPP",
    "AR",
    "LD",
    "NM",
    "RANLIB",
    "PKG_CONFIG_PATH",
    "PKG_CONFIG_LIBDIR",
    "PKG_CONFIG_SYSROOT_DIR",
    "TARGET_CC",
    "TARGET_CXX",
    "TARGET_AR",
    "HOST_CC",
    "HOST_CXX",
    "HOST_AR",
    "CMAKE_ARGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_TARGET",
    "CARGO_TARGET_DIR",
    "CARGO_INCREMENTAL",
    "RUSTC",
    "RUSTDOC",
    "CARGO_HOME",
    "RUSTUP_HOME",
    # Same ambient knobs the Makefile C gates scrub: without these a
    # caller's CFLAGS/source-date/recorder settings changed the measured
    # compile while LC_ALL/TZ below still pinned locale and timezone.
    "ZERO_AR_DATE",
    "SOURCE_DATE_EPOCH",
    "BUILD_PATH_PREFIX_MAP",
    "RUSTFLAGS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
)


def child_cpu_s() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def pinned_cc() -> str:
    """Compiler binary for timing: ``gcc``, falling back to ``cc``.

    ``cc`` is a system-default symlink whose target (gcc here, clang
    elsewhere) is host layout, not a pin: timing through it silently
    prices a different compiler than the checked-in baseline on hosts
    where ``cc`` points at clang, so ``make all`` fails on a correct
    setup after ``make doctor`` calls the host ready. The shipped
    helper resolves the same way (``compiler/unshare.py``); the cost
    gate times that compiler or it times nothing comparable.
    """
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc is None:
        raise SystemExit("c_compile_cost: gcc/cc not on PATH")
    return cc


def cc_version() -> str:
    """First ``<compiler> --version`` line, so a baseline names its compiler.

    Compile cost is a property of the compiler build, not only the source:
    the same tree read below a checked-in baseline under a different
    compiler here, so a cross-compiler check passed with no record that
    the sides timed different compilers (and growth under the baseline
    compiler sank under a faster one headroom). The baseline must
    carry this line and match it.
    """
    cc = pinned_cc()
    result = subprocess.run([cc, "--version"], capture_output=True, text=True, check=False)
    first = (result.stdout or result.stderr).splitlines()
    version = first[0].strip() if first else ""
    if not version:
        raise SystemExit("c_compile_cost: compiler --version printed nothing")
    return version


def shipped_sources() -> list[Path]:
    return sorted(_ROOT.glob("src/**/*.c"))


def cpu_median(row: dict[str, Any]) -> float:
    """Median CPU figure of a row, recomputed from its kept samples.

    ``_row_index`` refuses sample-less rows before this reads, so a
    stored figure here always recomputes from samples; the fallback
    serves direct callers only and verdicts nothing on its own.
    """
    samples = row.get("cpu_samples_seconds")
    if isinstance(samples, list) and samples:
        return float(statistics.median(samples))
    return float(row["cpu_seconds"])


def measure(source: Path, mode: str, tmp: Path, *, sample: int = 0) -> dict[str, Any]:
    cc = pinned_cc()
    pkg = subprocess.run(
        ["pkg-config", "--cflags", "json-c"], capture_output=True, text=True, check=False
    )
    if pkg.returncode != 0:
        raise SystemExit("c_compile_cost: pkg-config json-c missing (install libjson-c-dev)")
    env = {k: v for k, v in os.environ.items() if k not in _ENV_STRIP}
    # Same reproducibility pins as the Makefile C gates: without them the
    # temp object embeds the checkout path and the wall-clock date, so its
    # size/compile path differs per machine even when the timings do not.
    env.update(
        {
            "LC_ALL": "C",
            "TZ": "UTC",
            "ZERO_AR_DATE": "1",
            "SOURCE_DATE_EPOCH": "0",
            "BUILD_PATH_PREFIX_MAP": f"{_ROOT}=.",
        }
    )
    obj = tmp / f"{source.stem}-{mode}-{sample}.o"
    rel = source.relative_to(_ROOT).as_posix()
    cmd = [
        cc,
        mode,
        f"-ffile-prefix-map={_ROOT}=.",
        f"-fdebug-prefix-map={_ROOT}=.",
        f"-fmacro-prefix-map={_ROOT}=.",
        "-fno-ident",
        "-Wdate-time",
        "-std=c11",
        *_WARNING_FLAGS,
        "-Werror",
        "-U_FORTIFY_SOURCE",
        "-c",
        str(source),
        "-o",
        str(obj),
        *pkg.stdout.split(),
    ]
    cpu0, wall0 = child_cpu_s(), time.perf_counter()
    result = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    cpu_s = child_cpu_s() - cpu0
    wall_s = time.perf_counter() - wall0
    if result.returncode != 0:
        raise SystemExit(f"c_compile_cost: {mode} compile failed for {rel}:\n{result.stderr}")
    return {
        "source": rel,
        "mode": mode,
        "cpu_seconds": round(cpu_s, 6),
        "wall_seconds": round(wall_s, 6),
        "object_bytes": obj.stat().st_size if obj.is_file() else None,
    }


def collect() -> list[dict[str, Any]]:
    version = cc_version()
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="c-compile-cost-") as raw:
        tmp = Path(raw)
        for source in shipped_sources():
            for mode in ("-O0", "-O2"):
                samples = [measure(source, mode, tmp, sample=i) for i in range(_SAMPLES)]
                cpu = [float(s["cpu_seconds"]) for s in samples]
                wall = [float(s["wall_seconds"]) for s in samples]
                rows.append(
                    {
                        "source": samples[0]["source"],
                        "mode": mode,
                        "cpu_seconds": round(statistics.median(cpu), 6),
                        "wall_seconds": round(statistics.median(wall), 6),
                        "cpu_samples_seconds": [round(s, 6) for s in cpu],
                        "wall_samples_seconds": [round(s, 6) for s in wall],
                        "object_bytes": samples[-1]["object_bytes"],
                        "cc_version": version,
                        "flags": list(_FLAGS),
                        "samples": _SAMPLES,
                    }
                )
    return rows


def _row_index(rows: list[dict[str, Any]], label: str) -> dict[tuple[str, str], float]:
    """``{(source, mode): median cpu}``; refuse a row that cannot verdict.

    A duplicated (source, mode) row or a non-positive/non-finite figure
    used to read as a plain dict overwrite (last wins) or a silent
    no-growth pass (``base > 0`` guard), so a truncated or hand-edited
    baseline passed any regression. Refuse it whole instead.
    """
    index: dict[tuple[str, str], float] = {}
    for row in rows:
        key = (str(row["source"]), str(row["mode"]))
        if key in index:
            raise ValueError(f"{label}: duplicate row for {key[0]} @ {key[1]}")
        # Provenance rows must carry (baseline rows always; current
        # rows from ``collect`` do): a baseline timed by another
        # compiler, flags or sample count timed different work, so
        # its growth budget verdicts nothing. Checked per row so a
        # truncated or hand-edited baseline refuses whole.
        if label == "baseline":
            if row.get("cc_version") != _BASE_CC_VERSION:
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} cc_version "
                    f"{row.get('cc_version')!r} != {_BASE_CC_VERSION!r};"
                    " refusing to verdict across compilers — re-measure the baseline"
                )
            if row.get("flags") != list(_FLAGS):
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} flags {row.get('flags')!r}"
                    f" != {list(_FLAGS)!r}; refusing to verdict across flag sets"
                    " — re-measure the baseline"
                )
            if row.get("samples") != _BASE_SAMPLES:
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} samples {row.get('samples')!r}"
                    f" != {_BASE_SAMPLES!r}; refusing to verdict across sample counts"
                    " — re-measure the baseline"
                )
        elif row.get("cc_version") is not None and row.get("cc_version") != _BASE_CC_VERSION:
            raise ValueError(
                f"{label}: {key[0]} @ {key[1]} cc_version {row.get('cc_version')!r}"
                f" != {_BASE_CC_VERSION!r}; refusing to verdict across compilers"
            )
        samples = row.get("cpu_samples_seconds")
        wall_samples = row.get("wall_samples_seconds")
        # A row that kept one clock's samples kept both (``collect``
        # writes them together): exactly one list present means the
        # other clock's stored figure lost its recomputation check
        # (deleted cpu samples verdict the stored median unchecked),
        # so refuse the asymmetry whole. Rows keeping neither carry no
        # recomputation either: their stored median verdicts unchecked
        # (a 10x-inflated sample-less baseline passed a planted growth
        # here), so refuse those whole too — every row this gate
        # verdicts, baseline and current (`collect` writes samples),
        # owes kept samples on both clocks. The checked-in baseline
        # carries them; a median-only record must be re-measured.
        if samples is None and wall_samples is None:
            raise ValueError(
                f"{label}: {key[0]} @ {key[1]} carries no kept samples;"
                " refusing to verdict a stored median no sample recomputes"
                " — re-measure the baseline"
            )
        if (samples is None) != (wall_samples is None):
            raise ValueError(
                f"{label}: {key[0]} @ {key[1]} carries cpu samples without wall"
                " samples (or the reverse); refusing to verdict a row whose"
                " kept samples were truncated to one clock"
            )
        for clock, clock_samples, median_key in (
            ("cpu", samples, "cpu_seconds"),
            ("wall", wall_samples, "wall_seconds"),
        ):
            if clock_samples is None:
                continue
            if (
                not isinstance(clock_samples, list)
                or not clock_samples
                or any(
                    not isinstance(s, int | float)
                    or isinstance(s, bool)
                    or not math.isfinite(s)
                    or s <= 0
                    for s in clock_samples
                )
            ):
                raise ValueError(f"{label}: {key[0]} @ {key[1]} carries unusable {clock} samples")
            stored_raw = row.get(median_key)
            if not isinstance(stored_raw, int | float) or isinstance(stored_raw, bool):
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} carries no usable {clock} median"
                    f" ({stored_raw!r}); refusing to verdict against an unverifiable baseline"
                )
            stored = float(stored_raw)
            if stored != statistics.median(clock_samples):
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} {clock} samples do not recompute its median"
                    f" ({stored!r}); refusing to verdict against an unverifiable baseline"
                )
            # The row names how many samples its median covers; a
            # shorter kept list verdicts a median over fewer compiles
            # than the provenance claims (later units silently
            # dropped), so the count owes the recorded sample count.
            expected = row.get("samples")
            if (
                isinstance(expected, int)
                and not isinstance(expected, bool)
                and len(clock_samples) != expected
            ):
                raise ValueError(
                    f"{label}: {key[0]} @ {key[1]} carries {len(clock_samples)} {clock}"
                    f" samples, not the recorded {expected};"
                    " refusing to verdict against a truncated baseline"
                )
        value = cpu_median(row)
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{label}: {key[0]} @ {key[1]} cpu figure is not positive ({value!r})")
        index[key] = value
    return index


def growth_report(
    rows: list[dict[str, Any]], baseline: list[dict[str, Any]], *, max_growth: float = MAX_GROWTH
) -> list[str]:
    global _BASE_CC_VERSION, _BASE_SAMPLES
    _BASE_CC_VERSION = rows[0].get("cc_version") if rows else None
    _BASE_SAMPLES = rows[0].get("samples") if rows else None
    if _BASE_CC_VERSION is None or _BASE_SAMPLES is None:
        raise ValueError(
            "current run carries no cc_version/samples provenance;"
            " refusing to verdict against a baseline it cannot name"
        )
    if not baseline:
        raise ValueError("baseline carries no rows; refusing to verdict against an empty baseline")
    base = _row_index(baseline, "baseline")
    current = _row_index(rows, "current run")
    problems: list[str] = []
    for key in sorted(set(base) | set(current)):
        if key not in base:
            problems.append(f"new: {key[0]} @ {key[1]} (listed, not blocked)")
            continue
        if key not in current:
            problems.append(f"removed: {key[0]} @ {key[1]} (listed, not blocked)")
            continue
        if current[key] > base[key] * (1 + max_growth):
            pct = (current[key] / base[key] - 1) * 100
            problems.append(
                f"growth: {key[0]} @ {key[1]} cpu {base[key]:.3f}s -> {current[key]:.3f}s (+{pct:.1f}%)"
            )
    return problems


def main() -> int:
    if sys.flags.optimize:
        print("refusing to measure under -O (optimized mode figures)", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="emit one JSON document")
    parser.add_argument(
        "--max-growth",
        type=float,
        default=MAX_GROWTH,
        help=f"fractional CPU growth over the baseline that blocks (default {MAX_GROWTH})",
    )
    parser.add_argument("--check", type=Path, default=None, help="baseline JSON to compare against")
    parser.add_argument("--output", type=Path, default=None, help="write rows JSON here")
    parser.add_argument(
        "--require-verdict",
        action="store_true",
        help="exit 2 instead of skipping when the baseline names another compiler (CI)",
    )
    args = parser.parse_args()
    if not math.isfinite(args.max_growth) or args.max_growth < 0:
        parser.error("--max-growth must be a finite non-negative fraction")
    baseline: Any = None
    if args.check is not None:
        try:
            baseline = json.loads(args.check.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"c-compile-cost: cannot check baseline {args.check}: {exc}", file=sys.stderr)
            return 2
        # Compile cost belongs to one compiler build: off the baseline's
        # compiler there is no verdict to give, so skip before timing
        # anything. Rows naming several compilers fall through to the
        # refusal in ``_row_index``.
        recorded = (
            {row.get("cc_version") for row in baseline if isinstance(row, dict)}
            if isinstance(baseline, list)
            else set()
        )
        host = cc_version()
        if len(recorded) == 1 and (timed_by := recorded.pop()) and timed_by != host:
            if args.require_verdict:
                print(
                    f"c-compile-cost: baseline {args.check} was timed by {timed_by!r},"
                    f" this host times {host!r}; refresh the baseline on this compiler"
                    " (C_COMPILE_REFRESH=1) as its own reviewed change",
                    file=sys.stderr,
                )
                return 2
            print(
                f"SKIPPED-c-compile-cost: baseline {args.check} was timed by {timed_by!r},"
                f" this host times {host!r}; no verdict here (CI checks the budget)"
            )
            if args.output is None:
                return 0
            args.check = None
    rows = collect()
    if args.output is not None:
        args.output.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    if args.check is not None:
        try:
            problems = growth_report(rows, baseline, max_growth=args.max_growth)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError) as exc:
            print(f"c-compile-cost: cannot check baseline {args.check}: {exc}", file=sys.stderr)
            return 2
        blocked = [p for p in problems if p.startswith("growth:")]
        listed = [p for p in problems if not p.startswith("growth:")]
        for line in listed:
            print(line)
        if blocked:
            for line in blocked:
                print(line, file=sys.stderr)
            return 1
        print(f"c-compile-cost: within {args.max_growth * 100:g}% CPU budget vs baseline")
        return 0
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(
                f"{row['source']} {row['mode']} cpu={row['cpu_seconds']:.3f}s wall={row['wall_seconds']:.3f}s"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
