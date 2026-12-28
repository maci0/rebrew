"""c_compile_cost.py: per-source C compile cost against a checked-in baseline copy.

Compiles each shipped ``src/**/*.c`` and its baseline copy
(``<baseline dir>/<same path>``) at ``-O0`` and shipped ``-O2`` into a temp
dir (installs nothing), interleaved in one run: one untimed compile of each,
then ``_ROUNDS`` rounds alternating which goes first. Child CPU time
(``resource.getrusage(RUSAGE_CHILDREN)`` deltas) decides; each side's figure
is its minimum, since host noise only adds time. Timing both sides in the
same run on the same compiler cancels the host's speed: on one VM a stored
figure from another run read +10% to +43% on an unchanged tree, a same-run
copy -3% to +4% (D-engines16-1606). ``-O2`` carries the shipped helper's
object flags (fortify, stack protector, PIE, CET) from
``compiler/unshare.py`` / ``c-optimized-check``; ``-O0`` keeps
``-U_FORTIFY_SOURCE`` like ``c-unoptimized-check`` (fortify needs ``-O``).
``--check DIR`` fails when any source's figure grows more than
``--max-growth`` (default 25%) over its baseline copy's, in two runs: a
compile takes about 0.1 s, so one disturbed set of rounds showed +30% and
+35% for identical sources, and a growth is measured again. Sources without a
copy, copies without a source, and a row set that omits any paired
source×mode are refused (a short or unpaired table cannot read as
within budget). Timed compiles force ``CCACHE_DISABLE``/``SCCACHE_DISABLE``
and scrub ambient ``PKG_CONFIG_*`` so a cache hit or foreign cflags
cannot stand in for the compile. ``--refresh DIR`` copies the shipped
sources into DIR.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import resource
import shutil
import subprocess
import sys
import tempfile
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
    "-Wmissing-format-attribute",
    "-Warray-bounds",
    "-Wshift-overflow",
    "-Wfree-nonheap-object",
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
# Timed rounds per (source, mode); each round compiles the baseline copy and
# the shipped source once.
_ROUNDS = 5
# Figure growth over the baseline copy's that blocks. Two identical sources
# timed this way differ by under 4%, and 100 small added functions read +39%
# or more at -O0, so the budget sits between them.
MAX_GROWTH = 0.25
# A/A floor: identical copies differ by under 4% (see ``MAX_GROWTH``), so a
# shift at or under this fraction decides nothing even when both sides'
# sample spreads are tight (``measure`` rounds to 6dp, so a sub-microsecond
# source can round every sample to one value and read zero spread over a
# real run-to-run wobble). ``growth_report`` surfaces it as inconclusive,
# never a block, exactly as a shift inside either spread.
MIN_VERDICT_SHIFT = 0.04
_MODES = ("-O0", "-O2")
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
    "SCCACHE_DISABLE",
    # Distributed-compiler routing reaches gcc through its environment
    # (ccache/sccache prefix wrappers, distcc/icecc host lists): with
    # only the DISABLE pins above, a wrapper still hands the compile
    # off-process, whose CPU never reaches RUSAGE_CHILDREN, so the
    # deciding min prices a lookup/send instead of the local compile.
    "CCACHE_PREFIX",
    "SCCACHE_DIST_THREADS",
    "DISTCC_HOSTS",
    "DISTCC_DIR",
    "ICECC_HOSTS",
    "ICECC_VERSION",
    "ICECC_NO_TRACK",
    "ICECC_REMOTE_CPP",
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
    """Cumulative reaped-child CPU seconds (the gate's deciding clock)."""
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def require_child_cpu_counter() -> None:
    """Refuse before timing when ``RUSAGE_CHILDREN`` is unreadable.

    This gate's deciding figure is child CPU; there is no wall-time
    fallback. A missing counter must not reach ``compare`` and invent
    rates (or crash mid-row): probe once at the door, as
    ``bench_hotpaths`` labels a self-only clock as deciding nothing.
    """
    try:
        resource.getrusage(resource.RUSAGE_CHILDREN)
    except (OSError, ValueError, AttributeError) as exc:
        raise SystemExit(
            "c_compile_cost: child CPU not counted"
            f" (resource.RUSAGE_CHILDREN unavailable: {exc});"
            " timings decide nothing — refusing to verdict without the"
            " counter this gate is built on"
        ) from exc


def pinned_cc() -> str:
    """Compiler binary for timing: ``gcc``, falling back to ``cc``.

    The shipped helper resolves the same way (``compiler/unshare.py``), so
    the gate times the compiler that builds it; ``cc`` alone is a
    host-layout symlink (clang on some hosts).
    """
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc is None:
        raise SystemExit("c_compile_cost: gcc/cc not on PATH")
    return cc


def compiler_identity(cc: str) -> str:
    """Identity of the compiler binary *cc* (resolved path + digest + first line).

    The ``--check`` verdict is child CPU of both sides in one run on
    one compiler, so the two sides never disagree about it — but a
    saved or printed baseline price read elsewhere (another host, a
    later run after a ``/usr/bin/gcc`` repoint) silently becomes a
    different compiler's rate. Record the identity beside every row
    (mirroring ``compiler/unshare.py``'s ``cc``/``ccsha256`` manifest
    lines) so a reader can see which binary priced the figure; an
    unreadable binary reads ``unreadable`` rather than failing the
    timing run over provenance alone.
    """
    cc_path = Path(cc)
    try:
        resolved_path = cc_path.resolve()
        resolved = str(resolved_path)
    except OSError:
        resolved_path = cc_path
        resolved = cc
    try:
        digest = hashlib.sha256(resolved_path.read_bytes()).hexdigest()
    except OSError:
        digest = "unreadable"
    try:
        version = subprocess.run(
            [cc, "--version"], capture_output=True, text=True, check=False, timeout=10
        )
        first_line = (version.stdout or "").splitlines()[0] if version.returncode == 0 else ""
    except OSError, subprocess.SubprocessError:
        first_line = ""
    if digest == "unreadable":
        # The identity claims to name the binary that priced the figure;
        # an unreadable one names nothing, and a saved row read elsewhere
        # would pass as the shipped helper's rate on any host. Print the
        # refusal where the figure is read so it decides nothing as-is.
        print(
            "c-compile-cost: compiler identity unreadable"
            f" ({cc}); its figure names no measured compiler",
            file=sys.stderr,
        )
    return f"{resolved} sha256={digest} version={first_line or 'unknown'}"


def shipped_sources() -> list[Path]:
    return sorted(_ROOT.glob("src/**/*.c"))


# Object-compile hardening that ``compiler/unshare.py`` /
# ``c-optimized-check`` apply at ``-O2`` (linker-only ``-pie`` / ``-Wl,``
# flags stay out: this tool compiles ``-c``). Measuring ``-O2`` without
# them priced a cheaper compile than the shipped helper pays.
_SHIPPED_O2_OBJECT_FLAGS = (
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-fPIE",
    "-fcf-protection",
)


def measure(source: Path, mode: str, tmp: Path) -> float:
    """Child CPU seconds of one compile of *source* at *mode*, the object written into *tmp*."""
    cc = pinned_cc()
    env = {k: v for k, v in os.environ.items() if k not in _ENV_STRIP}
    # Same reproducibility pins as the Makefile C gates: without them the
    # temp object embeds the checkout path and the wall-clock date, so its
    # size/compile path differs per machine even when the timings do not.
    # Force compiler caches off after stripping ambient values: the Makefile
    # and this strip list drop ``CCACHE_DISABLE``, so a ccache/sccache wrapper
    # on PATH would otherwise serve hits and the deciding min would time a
    # cache lookup instead of the compile. ``pkg-config`` runs under the same
    # scrub so ambient ``PKG_CONFIG_*`` cannot change the flags timed below.
    env.update(
        {
            "LC_ALL": "C",
            "TZ": "UTC",
            "ZERO_AR_DATE": "1",
            "SOURCE_DATE_EPOCH": "0",
            "BUILD_PATH_PREFIX_MAP": f"{_ROOT}=.",
            "CCACHE_DISABLE": "1",
            "SCCACHE_DISABLE": "1",
        }
    )
    pkg = subprocess.run(
        ["pkg-config", "--cflags", "json-c"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    if pkg.returncode != 0:
        raise SystemExit("c_compile_cost: pkg-config json-c missing (install libjson-c-dev)")
    # Object path must be unique per source path, not stem alone: ``src/a/x.c``
    # and ``src/b/x.c`` used to share ``x-O0.o``, so a stub exit-0 that wrote
    # nothing could pass the post-compile size check against the previous
    # source's object and price a no-op as within budget. Drop any leftover
    # at that path before the timed compile so a no-write cannot reuse it.
    resolved = source.resolve()
    try:
        rel = resolved.relative_to(_ROOT.resolve()).as_posix()
    except ValueError:
        rel = resolved.as_posix().lstrip("/")
    obj = tmp / f"{rel.replace('\\', '/').replace('/', '__')}{mode}.o"
    obj.parent.mkdir(parents=True, exist_ok=True)
    if obj.exists():
        obj.unlink()
    # ``-O2`` matches the shipped helper's object flags; ``-O0`` keeps
    # ``-U_FORTIFY_SOURCE`` like ``c-unoptimized-check`` (fortify needs
    # ``-O``, and distro specs may still inject it), plus its stack
    # protector: ``c-unoptimized-check`` compiles unoptimized but still
    # instruments (``-fstack-protector-strong``), so timing ``-O0``
    # without it priced a cheaper compile than that gate pays.
    mode_flags = (
        _SHIPPED_O2_OBJECT_FLAGS
        if mode == "-O2"
        else ("-fstack-protector-strong", "-U_FORTIFY_SOURCE")
    )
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
        *mode_flags,
        "-c",
        str(source),
        "-o",
        str(obj),
        *pkg.stdout.split(),
    ]
    cpu0 = child_cpu_s()
    result = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    cpu_s = child_cpu_s() - cpu0
    if result.returncode != 0:
        raise SystemExit(f"c_compile_cost: {mode} compile failed for {source}:\n{result.stderr}")
    # Exit 0 with no object (or an empty one) never did the compile this
    # gate times: a stub or cache wrapper could return success while the
    # child-CPU sample prices a no-op, and growth over a real baseline
    # would then look like a speedup. Refuse before recording a rate.
    if not obj.is_file() or obj.stat().st_size <= 0:
        raise SystemExit(
            f"c_compile_cost: {mode} compile of {source} wrote no object at {obj};"
            " refusing to time a run that never reached the compared work"
        )
    if cpu_s <= 0:
        raise SystemExit(f"c_compile_cost: {mode} compile of {source} recorded no CPU time")
    # Refuse after rounding too: a sub-microsecond positive delta
    # (``1e-7``) passed the raw check then became ``0.0`` at six
    # decimals, so a no-op child could enter the sample list and only
    # fail later in ``growth_report``. The stored figure is what the
    # budget reads; it must stay a positive measured rate.
    rounded = round(cpu_s, 6)
    if rounded <= 0:
        raise SystemExit(
            f"c_compile_cost: {mode} compile of {source} recorded no CPU time"
            f" after rounding ({cpu_s!r} -> {rounded!r}); refusing to time a"
            " run that never reached measurable work"
        )
    return rounded


def _relative(source: Path) -> str:
    return source.relative_to(_ROOT).as_posix()


def compare(baseline_dir: Path) -> list[dict[str, Any]]:
    """One row per (shipped source with a baseline copy, mode): both sides' CPU samples.

    Each side compiles once untimed (the first compile of a run also pays the
    cold page cache), then once per round, the two alternating which goes
    first so neither always meets the other's cache state. Every row
    carries :func:`compiler_identity` of the binary that timed it, so a
    figure read outside this run names its compiler instead of passing
    as the shipped helper's rate on any host.
    """
    identity = compiler_identity(pinned_cc())
    # Workload fingerprint taken around the batch: a shipped source or
    # baseline copy edited mid-run leaves early rounds pricing old bytes
    # and later rounds new bytes under one row, and a compiler repoint
    # (``pinned_cc`` re-resolves per compile) does the same across rows.
    # Recompute both after timing and refuse whole on drift, mirroring
    # ``bench_hotpaths.fingerprint_guard``: the stamped identity must
    # still describe the bytes that ran when the run ends.

    def _workload_fingerprint() -> str:
        digest = hashlib.sha256()
        for source in shipped_sources():
            rel = _relative(source)
            copy = baseline_dir / rel
            if not copy.is_file():
                continue
            for path in (copy, source):
                digest.update(path.read_bytes())
                digest.update(b"\0")
        return digest.hexdigest()

    fingerprint = _workload_fingerprint()
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="c-compile-cost-") as raw:
        tmp = Path(raw)
        for source in shipped_sources():
            rel = _relative(source)
            copy = baseline_dir / rel
            if not copy.is_file():
                continue
            sides = [("baseline", copy), ("current", source)]
            for mode in _MODES:
                for _name, path in sides:
                    measure(path, mode, tmp)
                cpu: dict[str, list[float]] = {name: [] for name, _path in sides}
                for i in range(_ROUNDS):
                    for name, path in sides if i % 2 == 0 else sides[::-1]:
                        cpu[name].append(measure(path, mode, tmp))
                rows.append(
                    {
                        "source": rel,
                        "mode": mode,
                        "compiler": identity,
                        "baseline_cpu_seconds": min(cpu["baseline"]),
                        "cpu_seconds": min(cpu["current"]),
                        "baseline_cpu_samples_seconds": cpu["baseline"],
                        "cpu_samples_seconds": cpu["current"],
                    }
                )
        if compiler_identity(pinned_cc()) != identity:
            raise SystemExit(
                "c_compile_cost: compiler identity changed during timing"
                " (pinned compiler repointed or replaced mid-run);"
                " refusing a verdict over mixed compilers"
            )
        if _workload_fingerprint() != fingerprint:
            raise SystemExit(
                "c_compile_cost: sources changed during timing"
                " (a shipped source or baseline copy was edited mid-run);"
                " refusing a verdict over rounds that timed different bytes"
            )
    return rows


def unpaired(baseline_dir: Path) -> list[str]:
    """Shipped sources without a baseline copy, and copies without a source."""
    shipped = {_relative(source) for source in shipped_sources()}
    copies = {path.relative_to(baseline_dir).as_posix() for path in baseline_dir.rglob("*.c")}
    new = [
        f"new: {rel} (no baseline copy; refusing unpaired check)"
        for rel in sorted(shipped - copies)
    ]
    removed = [
        f"removed: {rel} (baseline copy without a source; refusing unpaired check)"
        for rel in sorted(copies - shipped)
    ]
    return new + removed


def expected_pairs(baseline_dir: Path) -> set[tuple[str, str]]:
    """Every (source, mode) ``compare`` must time for *baseline_dir*.

    A row set missing a mode or a paired source would let ``growth_report``
    declare the budget met while that case never ran. The expected set is
    every shipped source that has a baseline copy, crossed with ``_MODES``.
    """
    pairs: set[tuple[str, str]] = set()
    for source in shipped_sources():
        rel = _relative(source)
        if (baseline_dir / rel).is_file():
            for mode in _MODES:
                pairs.add((rel, mode))
    return pairs


def _not_finite_positive(value: float) -> bool:
    """True when *value* is non-finite or non-positive, incl. huge ints.

    ``math.isfinite`` coerces to float and raises ``OverflowError`` past
    float range; a hand-edited huge int then reads as unusable instead
    of crashing the check. Callers combine with an isinstance guard.
    """
    try:
        return not math.isfinite(value) or value <= 0
    except OverflowError:
        return True


def _check_cpu_samples(row: dict[str, Any], *, median_key: str, samples_key: str) -> float:
    """Return the deciding min after refusing truncated or unrecomputable samples.

    ``compare`` stores every round's child-CPU sample beside the min. A
    shorter kept list (or a min that does not recompute from those
    samples) would let ``growth_report`` verdict a stored figure while
    later rounds were silently dropped. Refuse whole, as a missing
    sample list is refused: both sides must carry exactly ``_ROUNDS``
    positive finite samples whose minimum equals the stored figure.
    """
    source = row.get("source")
    mode = row.get("mode")
    label = f"{source} @ {mode}"
    samples = row.get(samples_key)

    def _bad_sample(s: object) -> bool:
        return not isinstance(s, int | float) or isinstance(s, bool) or _not_finite_positive(s)

    if (
        not isinstance(samples, list)
        or len(samples) != _ROUNDS
        or any(_bad_sample(s) for s in samples)
    ):
        count = len(samples) if isinstance(samples, list) else 0
        raise ValueError(
            f"{label}: carries {count} {samples_key} samples, not the recorded {_ROUNDS};"
            " refusing to verdict a truncated row"
        )
    stored_raw = row.get(median_key)
    if (
        not isinstance(stored_raw, int | float)
        or isinstance(stored_raw, bool)
        or _not_finite_positive(stored_raw)
    ):
        raise ValueError(
            f"{label}: carries no usable {median_key} ({stored_raw!r});"
            " refusing to verdict an unverifiable row"
        )
    # Exact recomputation on the stored values themselves: routing int
    # samples through float() would equate distinct stored figures past
    # 2**53 (``float(2**53 + 1) == float(2**53)``), letting a tampered
    # min recompute as the sample min it no longer equals.
    recomputed = min(samples)
    if stored_raw != recomputed:
        stored = float(stored_raw)
        raise ValueError(
            f"{label}: {samples_key} do not recompute {median_key}"
            f" ({stored!r} != min {recomputed!r});"
            " refusing to verdict an unverifiable row"
        )
    return float(stored_raw)


def _trimmed_spread(samples: list[float], deciding_min: float) -> float:
    """Relative trimmed spread of one side's round samples.

    Mirrors ``bench_hotpaths._sample_spread`` (private there, so read
    by value here): drop the single farthest sample each side once
    five rounds exist, and read the remaining span relative to the
    deciding min. One preempted compile no longer widens the span
    until it swallows a real shift, while a genuinely noisy set
    keeps a wide trimmed span.
    """
    ordered = sorted(samples)
    if len(ordered) >= 5:
        ordered = ordered[1:-1]
    return (ordered[-1] - ordered[0]) / deciding_min


def growth_report(rows: list[dict[str, Any]], *, max_growth: float = MAX_GROWTH) -> list[str]:
    """One ``growth:`` line per row whose figure exceeds its baseline copy's by the budget.

    Every row must carry full ``_ROUNDS`` sample lists that recompute both
    sides' deciding mins before the budget is applied: a truncated or
    hand-edited sample list cannot hide growth behind a stale min.

    The budget alone says nothing about noise: identical copies (the
    A/A case) differ by under 4% typically, but one wide-spread run
    puts the deciding mins 30% apart with no change at all, and the
    bare budget then fails an unchanged build. So a row blocks only
    when its shift also clears both sides' trimmed spreads — the
    same spread rule ``bench_hotpaths.compare_verdict`` applies to
    its medians. A shift inside either span is the run's own noise
    and blocks nothing (it is not credited as within budget either:
    the row simply carries no verdict this round).
    """
    problems: list[str] = []
    for row in rows:
        base = _check_cpu_samples(
            row,
            median_key="baseline_cpu_seconds",
            samples_key="baseline_cpu_samples_seconds",
        )
        current = _check_cpu_samples(
            row,
            median_key="cpu_seconds",
            samples_key="cpu_samples_seconds",
        )
        if current <= base:
            # The deciding min can stay flat while most rounds regress
            # (host noise only adds time, so the min is the figure; but
            # a bimodal slowdown — say three of five rounds at double
            # cost — never reaches it). Name that on stderr: a flat min
            # over a shifted median is no verdict this round, not a
            # within-budget pass, mirroring the spread/floor lines
            # below. ``main`` still exits as the min decides.
            base_median = sorted(row["baseline_cpu_samples_seconds"])[_ROUNDS // 2]
            current_median = sorted(row["cpu_samples_seconds"])[_ROUNDS // 2]
            if current_median > base_median:
                median_shift = (current_median - base_median) / base_median
                base_spread = _trimmed_spread(row["baseline_cpu_samples_seconds"], base)
                current_spread = _trimmed_spread(row["cpu_samples_seconds"], current)
                if median_shift > MIN_VERDICT_SHIFT and (
                    median_shift > base_spread and median_shift > current_spread
                ):
                    pct = (current_median / base_median - 1) * 100
                    print(
                        f"c-compile-cost: inconclusive: {row['source']} @ {row['mode']}"
                        f" cpu min {base:.3f}s -> {current:.3f}s flat but median"
                        f" {base_median:.3f}s -> {current_median:.3f}s (+{pct:.1f}% past"
                        " both spreads; min decides nothing about the median this"
                        " round, not a within-budget pass)",
                        file=sys.stderr,
                    )
            continue
        shift = (current - base) / base
        base_spread = _trimmed_spread(row["baseline_cpu_samples_seconds"], base)
        current_spread = _trimmed_spread(row["cpu_samples_seconds"], current)
        if shift <= MIN_VERDICT_SHIFT:
            # At or under the A/A floor the deciding mins carry no verdict
            # this round even with tight spreads: identical copies differ
            # by under 4% (see ``MIN_VERDICT_SHIFT``), so blocking here
            # would fail an unchanged build. Named inconclusive on stderr
            # like a shift inside either spread; ``main`` still exits 0.
            pct = (current / base - 1) * 100
            print(
                f"c-compile-cost: inconclusive: {row['source']} @ {row['mode']}"
                f" cpu {base:.3f}s -> {current:.3f}s (+{pct:.1f}% at or under"
                " the A/A floor; no verdict this round, not a within-budget pass)",
                file=sys.stderr,
            )
            continue
        if shift <= base_spread or shift <= current_spread:
            # Inside either span the deciding mins carry no verdict this
            # round: neither blocked nor within budget. Report it on
            # stderr so a reader cannot mistake a swallowed shift for a
            # measured within-budget pass; ``main`` still exits 0, as a
            # noisy host must not fail an unchanged build on its own
            # spread (see ``bench_hotpaths.compare_verdict``).
            pct = (current / base - 1) * 100
            print(
                f"c-compile-cost: inconclusive: {row['source']} @ {row['mode']}"
                f" cpu {base:.3f}s -> {current:.3f}s (+{pct:.1f}% inside sample"
                " spread; no verdict this round, not a within-budget pass)",
                file=sys.stderr,
            )
            continue
        # Verdict on the stored decimals exactly, not the float product:
        # ``base * (1 + max_growth)`` rounds up or down by an ulp, so an
        # exactly-at-budget pair (0.011s -> 0.01375s at the default 25%)
        # false-positived as growth. Stored figures are ``round(..., 6)``
        # decimals; a float reads through its shortest repr, the same
        # convention as ``utils.floor_pct``.
        from decimal import Decimal

        exceeds = Decimal(repr(current)) > Decimal(repr(base)) * (1 + Decimal(repr(max_growth)))
        if exceeds:
            problems.append(_growth_line(row, base, current))
    return problems


def _growth_line(row: dict[str, Any], base: float, current: float) -> str:
    pct = (current / base - 1) * 100
    return (
        f"growth: {row['source']} @ {row['mode']} cpu {base:.3f}s -> {current:.3f}s (+{pct:.1f}%)"
    )


def confirmed_growth(
    over: list[dict[str, Any]], again: list[dict[str, Any]], *, max_growth: float = MAX_GROWTH
) -> list[str]:
    """One ``growth:`` line per row of *over* that is over the budget in *again* too.

    *over* are the rows of the first run that :func:`growth_report` blocks, *again* is a
    second run. Each run is judged by itself, spreads included, and the line has the minimum
    of each side over the rounds of both.
    """
    second = {(row["source"], row["mode"]): row for row in again}
    problems: list[str] = []
    for row in over:
        other = second.get((row["source"], row["mode"]))
        if other is None or other.get("compiler") != row.get("compiler"):
            raise ValueError(
                f"{row['source']} @ {row['mode']}: the second run did not time it with the same"
                " compiler; refusing a verdict over one run"
            )
        if growth_report([other], max_growth=max_growth):
            base, current = (
                min(row[key], other[key]) for key in ("baseline_cpu_seconds", "cpu_seconds")
            )
            problems.append(_growth_line(row, base, current))
    return problems


def refresh(baseline_dir: Path) -> int:
    """Make *baseline_dir* hold exactly the shipped sources; return how many it holds."""
    shipped = shipped_sources()
    keep = {_relative(source) for source in shipped}
    if baseline_dir.is_dir():
        for path in baseline_dir.rglob("*.c"):
            if path.relative_to(baseline_dir).as_posix() not in keep:
                path.unlink()
    for source in shipped:
        copy = baseline_dir / _relative(source)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, copy)
    return len(shipped)


def _print_rows(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        print(
            f"{row['source']} {row['mode']} cpu {row['baseline_cpu_seconds']:.3f}s (baseline copy)"
            f" -> {row['cpu_seconds']:.3f}s  [{row.get('compiler', 'compiler identity not recorded')}]"
        )


def main() -> int:
    if sys.flags.optimize:
        print("refusing to measure under -O (optimized mode figures)", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--check", type=Path, help="baseline copy directory to time the shipped sources against"
    )
    action.add_argument(
        "--refresh", type=Path, help="copy the shipped sources into this baseline directory"
    )
    parser.add_argument(
        "--max-growth",
        type=float,
        default=MAX_GROWTH,
        help=f"fractional CPU growth over the baseline copy that blocks (default {MAX_GROWTH})",
    )
    args = parser.parse_args()
    if not math.isfinite(args.max_growth) or args.max_growth < 0:
        parser.error("--max-growth must be a finite non-negative fraction")
    if args.refresh is not None:
        count = refresh(args.refresh)
        print(f"c-compile-cost: {args.refresh} holds the {count} shipped C sources")
        return 0
    if not args.check.is_dir():
        print(f"c-compile-cost: baseline directory {args.check} is missing", file=sys.stderr)
        return 2
    require_child_cpu_counter()
    gaps = unpaired(args.check)
    for line in gaps:
        print(line)
    if gaps:
        # A new shipped source with no copy (or a stray copy) never reaches
        # the compared work; listing it while exiting 0 read as within
        # budget for every timed source and left the unpaired case ungated.
        print(
            "c-compile-cost: refusing unpaired sources "
            f"({len(gaps)}); refresh the baseline copy directory "
            "(C_COMPILE_REFRESH=1) so every shipped source is timed",
            file=sys.stderr,
        )
        return 2
    rows = compare(args.check)
    if not rows:
        print(
            f"c-compile-cost: no shipped C source has a copy in {args.check}; nothing to verdict",
            file=sys.stderr,
        )
        return 2
    expected = expected_pairs(args.check)
    got = {(row["source"], row["mode"]) for row in rows}
    if got != expected:
        missing = sorted(expected - got)
        extra = sorted(got - expected)
        print(
            "c-compile-cost: timed row set does not cover every paired source×mode"
            f" (missing {missing or '-'}; extra {extra or '-'});"
            " refusing a short or misnamed report (fewer results than cases)",
            file=sys.stderr,
        )
        return 2
    _print_rows(rows)
    blocked: list[str] = []
    try:
        over = [row for row in rows if growth_report([row], max_growth=args.max_growth)]
        if over:
            print(
                f"c-compile-cost: {len(over)} over the budget, measuring again",
                file=sys.stderr,
            )
            again = compare(args.check)
            _print_rows(again)
            blocked = confirmed_growth(over, again, max_growth=args.max_growth)
    except ValueError as exc:
        # Truncated or unrecomputable samples decide nothing: refuse the
        # run instead of reading a stale min as within budget.
        print(f"c-compile-cost: {exc}", file=sys.stderr)
        return 2
    if blocked:
        for line in blocked:
            print(line, file=sys.stderr)
        return 1
    # ``growth_report`` already reported every inconclusive row on
    # stderr; naming the run within budget unconditionally contradicted
    # those lines and read a swallowed shift as a measured pass.
    print(
        "c-compile-cost: no source over the "
        f"{args.max_growth * 100:g}% CPU budget vs the baseline copy"
        " (inconclusive rows above carry no verdict)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
