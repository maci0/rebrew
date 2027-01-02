"""bench_hotpaths.py: CPU-time microbenchmarks of Rebrew hot paths.

Measures the Python-bound workloads dominating real usage and the test suite's
pure-Python tail, so optimizations follow numbers:

1. annotation parsing   — ``read_source_bindings`` over a synthetic multi-function .c
2. metadata loading     — ``load_metadata`` over a generated rebrew-functions.toml
3. catalog grid build runs the real ``rebrew coverage catalog --json`` pipeline on the fixture binary
4. verify-cache I/O     — save + load of a large VerifyCache
5. near-diag classify   — ``analyze()`` on synthetic byte pairs
6. binary-similarity    — ``score_matrix`` over synthetic signature sets
7. GA candidate scoring — ``score_candidate`` on a real fixture function vs N candidates

Run twice (before/after an optimization) and compare rows:

    uv run --frozen --managed-python --python 3.15.3 python tools/bench_hotpaths.py            # timing table
    uv run --frozen --managed-python --python 3.15.3 python tools/bench_hotpaths.py --json     # machine-readable

Deterministic (fixed seeds, synthetic but realistic inputs). CPU time
excludes descheduling; wall samples stay visible. Each workload describes its
cache state.
"""

from __future__ import annotations

import threading
from pathlib import Path
lazy import argparse
lazy import contextlib
lazy import gc
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import platform
lazy import random
lazy import statistics
lazy import subprocess
lazy import sys
lazy import tempfile
lazy import time
lazy from collections.abc import Callable
lazy from fractions import Fraction
lazy from typing import Any, Self

# One BLAS thread, set at import before any workload imports numpy: the
# reports claim ``native_threads: 1`` and ``process_time`` sums every
# thread, so a worker pool spawned before ``main()`` set these read its
# summed CPU (and paired-wall violations) as a same-build regression on
# an unchanged tree. Sibling runners set the same vars at import.
for _variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_variable] = "1"

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURE = _REPO_ROOT / "tests" / "fixtures" / "mini_pe.exe"
_FIXTURE_COVERAGE = _FIXTURE.parent / "coverage" / "reloc-worker-reference.exe"


def _runner_fingerprint() -> str:
    """Hash runner bytes plus every checked-in fixture binary it times.

    A baseline timed on a different fixture binary is a different
    workload under the same runner hash, so its speedup compares the
    input change as a code change; bind the bytes that decide the work.
    """
    fp = hashlib.sha256(Path(__file__).read_bytes())
    for fixture in (_FIXTURE, _FIXTURE_COVERAGE):
        fp.update(fixture.read_bytes())
    return fp.hexdigest()


#: Interpreter build mode beside every timing figure: ``-O`` strips asserts
#: and ``__debug__`` branches, so its numbers must never stand in for the
#: shipped (standard) interpreter without saying so.
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"

OPTIMIZED_REFUSAL = (
    "refusing to benchmark under -O: asserts are stripped, so figures "
    "cannot stand in for the shipped (standard) interpreter; re-run without -O"
)


def refuse_optimized_mode(parser: argparse.ArgumentParser, build_mode: str = BUILD_MODE) -> None:
    """Refuse an ``-O`` run: its timings cannot stand in for the shipped build."""
    if build_mode != "standard":
        parser.error(OPTIMIZED_REFUSAL)


def refuse_uncounted_saving_run(parser: argparse.ArgumentParser, *, saving: bool) -> None:
    """Refuse a baseline-saving or comparing run on a self-only host.

    A saved report is a future compare's base: under ``child_cpu_counted=False``
    its CPU figure never saw off-process work, so a later compare on this host
    refuses whole (``validate_compare_baseline``) — but the same file persisted
    to a counted host, or read by a script as a rate, credits work moved to a
    subprocess as a speedup. Compare already refuses at this door in every
    runner; saving (``--json``/``--output`` where that output is the durable
    baseline form, and ``bench_source_scans``' only output) must refuse too.
    Plain text tables keep running: they print the self-only clock label
    (``clock_label``) and decide nothing.
    """
    if not saving or _child_cpu_counted():
        return
    parser.error(
        "refusing to save or compare on this host: child CPU is not counted"
        " (child_cpu_counted=False); a self-only clock cannot verdict work"
        " handed to subprocesses — off-process work would read as a speedup."
        " Re-measure on a host with RUSAGE_CHILDREN."
    )


def refuse_random_hash_seed(parser: argparse.ArgumentParser, *, saving: bool) -> None:
    """Refuse a saved or compared report under a per-process random hash seed.

    ``hash_seed='random'`` labels a draw that no later run can match, so a
    baseline written under it can never verdict (``validate_compare_baseline``
    refuses ``random`` even against itself). Plain tables and ``--json`` to
    stdout still print; ``--output`` / ``--compare`` must run with
    ``PYTHONHASHSEED=0``. Runners whose only output is a saveable JSON
    report (``bench_source_scans``) pass ``saving=True`` on every run.
    """
    if not saving or HASH_SEED != "random":
        return
    parser.error(
        "refusing to save or compare under a random hash seed "
        f"(hash_seed={HASH_SEED!r}); a 'random' label is a per-process draw "
        "and cannot verdict equal workloads; re-run with PYTHONHASHSEED=0"
    )


#: Hash randomization as this process measured it. Set iteration order
#: differs between processes under randomization, and several workloads
#: time code whose cost follows that order; a baseline timed under a
#: randomized seed and a candidate timed under ``PYTHONHASHSEED=0`` do
#: different work under the same runner hash, so their medians do not
#: compare. ``sys.flags.hash_randomization`` records whether this
#: process randomized; the canonical comparison is randomized-off.
HASH_RANDOMIZATION = sys.flags.hash_randomization

#: The hash seed this process actually used. ``HASH_RANDOMIZATION`` is
#: only a bool: two randomized runs under different ``PYTHONHASHSEED``
#: values (42 vs 43) both read ``1`` while iterating in different
#: orders, so comparing the bool alone accepted them as the same
#: workload. Record the seed (``"random"`` when the interpreter drew
#: its own, which no baseline can match deterministically) and refuse
#: a compare whose baseline seed differs from this run's.
HASH_SEED: str = (os.environ.get("PYTHONHASHSEED") or "random") if HASH_RANDOMIZATION else "0"

#: Minimum timed samples for a baseline that may verdict. A one-sample
#: median recomputes trivially and carries no spread, so it cannot
#: distinguish a code change from noise. Perf10 / source-scan runners
#: take nine; hotpaths workloads take five or more (default seven).
MIN_COMPARE_SAMPLES = 3

#: Verdicts require a measurable shift, not merely a shift outside the
#: sample spans. Two identical-span samples (quantized rusage, a
#: near-deterministic workload) have zero spread, so a 0.1% median
#: wobble cleared ``compare_verdict``'s spread rule as speedup or
#: regression (below any A/A floor this machine has shown), and an
#: unchanged build failed or passed on clock quantization alone.
#: ``compare_verdict`` therefore also requires the shift to clear
#: this floor; below it the verdict is ``inconclusive``. Wall veto
#: shares the floor so a wall rise at the floor cannot veto a claim
#: the CPU side declined to make, and a wall-confirmed speedup must
#: clear it downward too.
MIN_VERDICT_SHIFT = 0.05


def _sample_spread(samples: list[float] | list[bool], median: float) -> float:
    """Relative sample spread for ``compare_verdict``.

    ``(max - min) / median`` over every sample lets one outlier — a
    preempted or quantized timing — inflate the spread until it
    swallows a real shift: one sample at 10x among five tight ones
    read a 2x regression ``inconclusive`` (exit 0). Dropping the
    single farthest sample each side (trim 1) keeps a genuinely
    noisy set noisy (its trimmed span stays wide) while one bad
    timing no longer decides the verdict. Sets under five samples
    keep the full span: dropping to two samples there would invent
    tightness the run never showed.
    """
    ordered = sorted(samples)
    if len(ordered) >= 5:
        ordered = ordered[1:-1]
    return (ordered[-1] - ordered[0]) / median


def _exact_median(samples: list[int | float]) -> Fraction:
    """Exact median of *samples* as a Fraction (floats read by exact value).

    ``statistics.median`` routes the even-count average through float
    division, losing units past 2**53; Fractions keep every stored unit.
    """
    ordered = sorted(Fraction(s) for s in samples)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2


def _samples_recompute_median(median: Any, samples: Any) -> bool:
    """True when *samples* is a non-empty list of finite positive numbers
    (bools excluded) whose median is *median*.

    Every stored report owes this recomputation: a figure no sample
    supports (hand-edited, truncated, or non-finite/bool) would verdict
    on a ratio invented rather than measured.
    """
    try:
        return (
            isinstance(median, int | float)
            and not isinstance(median, bool)
            and math.isfinite(median)
            and median > 0
            and isinstance(samples, list)
            and bool(samples)
            and all(
                isinstance(s, int | float)
                and not isinstance(s, bool)
                and math.isfinite(s)
                and s > 0
                for s in samples
            )
            # Exact recomputation: ``statistics.median`` averages the two
            # middle samples through float division, so past 2**53 the
            # float median equates distinct exact medians (samples
            # ``2**53, 2**53 + 2`` recompute a stored ``2**53``, and a
            # float-stated ``2**53 + 1`` passes for the exact midpoint).
            # Median of the stored values via exact Fraction arithmetic.
            and _exact_median(samples) == median
        )
    except OverflowError:
        # Huge hand-edited ints past float range: isfinite raises instead
        # of reading False; refuse unverifiable figures, never crash.
        return False


def _child_median_recomputes(median: Any, samples: list[Any]) -> bool:
    """True when the stored child median exactly recomputes from its samples.

    Comparing the exact Fraction median to the stored figure alone
    equates ``False`` with a ``0`` median, so a hand-edited bool median
    passed both child validators while stating a figure no sample
    supports -- the same hole ``_samples_recompute_median`` closes for
    CPU/wall medians by excluding bools. Huge ints past float range
    refuse here instead of raising out of the validators.
    """
    if not isinstance(median, int | float) or isinstance(median, bool):
        return False
    try:
        return _exact_median(samples) == median
    except OverflowError, ValueError, TypeError:
        return False


def _child_sample_usable(sample: Any) -> bool:
    """True when *sample* is a finite, non-negative, non-bool number.

    One predicate for both child-CPU validators: ``math.isfinite``
    coerces a huge hand-edited int past float range and raises
    ``OverflowError`` instead of reading False, so a copied inline
    check crashes the validator it meant to refuse the row in.
    """
    if not isinstance(sample, int | float) or isinstance(sample, bool) or sample < 0:
        return False
    try:
        return math.isfinite(sample)
    except OverflowError:
        return False


def _output_sha256(value: Any) -> str:
    """Hash one workload's pinned output, beside its timing row.

    A ``--compare`` verdict must refuse a baseline whose timed output
    differs from this run's: without the hash a fast path that returns
    wrong/placeholder results on both sides (changed semantics, or the
    same shortcut rebuilt) reads as a speedup over work neither side
    did. The hash is over the canonical JSON of the exact object the
    workload already asserts on every timed run, so the proof it certifies
    is the one the run itself checked, timelessly stored.
    """
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr).encode()
    return hashlib.sha256(blob).hexdigest()


def clock_label() -> str:
    """Live clock label for text tables: ``CLOCK`` re-probed per call.

    Text (non-JSON) tables printed only ``[<build mode>]`` beside each
    figure: on a host without ``RUSAGE_CHILDREN`` the table read as a
    total-work verdict while ``child_cpu_counted=False`` lived only in
    the JSON document and one probe-time stderr line. Naming the clock
    in the table itself keeps a captured stdout table from crediting a
    subprocess move as a speedup; counted hosts name the split exactly
    as ``CLOCK`` does.
    """
    if _child_cpu_counted():
        return (
            "clock: process_time_ns (cpu, primary; child rusage beside, never summed),"
            " perf_counter_ns (wall, regression veto); child_cpu_counted=True"
        )
    return (
        "clock: process_time_ns self-only, child CPU NOT counted"
        " (decides nothing on off-process work), perf_counter_ns (wall,"
        " regression veto); child_cpu_counted=False"
    )


def git_provenance() -> dict[str, str]:
    """Revision + working-tree diff hash for a report's provenance fields.

    ``bench_hotpaths.main`` records both beside every figure (see
    ``environment.revision``/``diff_sha256`` there); sibling runners
    stored neither, so a saved sibling baseline could not be tied to
    the code it timed except by its runner fingerprint alone — a
    ``src/`` change with unchanged runner bytes compared as the same
    build with no record of what was timed. Shared here so every
    runner stamps the same fields the same way: tracked diff plus
    untracked ``src``/``tools`` bytes (``git diff HEAD`` omits them).
    """
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=_REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()
    diff = subprocess.run(
        ["git", "diff", "HEAD", "--", "src", "tools"],
        cwd=_REPO_ROOT,
        capture_output=True,
        check=True,
    ).stdout
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "src", "tools"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    digest = hashlib.sha256(diff)
    for relpath in sorted(untracked):
        digest.update(relpath.encode() + b"\0")
        digest.update((_REPO_ROOT / relpath).read_bytes())
        digest.update(b"\0")
    return {"revision": revision, "diff_sha256": digest.hexdigest()}


def provenance_guard(
    stamped: dict[str, str], *, took: str, parser: argparse.ArgumentParser
) -> None:
    """Refuse a run whose stamped git provenance drifted mid-run.

    ``main`` stamps ``revision``/``diff_sha256`` once, before timing.
    A ``src/`` edit, a new untracked module, or a ``HEAD`` move while
    samples ran leaves the stamp naming the old work over timings of
    the new, so the report reads as the baseline's code while timing
    different bytes. Recomputing after timing and refusing on drift
    keeps the stamp honest: edited-while-timing refuses whole rather
    than verdicting under a provenance the run never had.
    """
    try:
        now = git_provenance()
    except Exception as exc:  # git unavailable mid-run: provenance unverifiable
        parser.error(
            f"cannot re-verify git provenance during {took} ({exc});"
            " refusing a report whose provenance cannot be checked"
        )
    if now != stamped:
        parser.error(
            f"git provenance changed during {took}"
            f" (stamped revision={stamped.get('revision')!r} diff_sha256={stamped.get('diff_sha256')!r}"
            f" != now revision={now.get('revision')!r} diff_sha256={now.get('diff_sha256')!r});"
            " refusing a report whose timings are not the work they claim"
        )


def compare_verdict(
    old_median: float,
    old_samples: list[float] | list[bool],
    new_median: float,
    new_samples: list[float] | list[bool],
    *,
    old_wall_median: float | None = None,
    old_wall_samples: list[float] | list[bool] | None = None,
    new_wall_median: float | None = None,
    new_wall_samples: list[float] | list[bool] | None = None,
    old_child_samples: list[float] | list[bool] | None = None,
    new_child_samples: list[float] | list[bool] | None = None,
) -> str:
    """Classify a median ratio, or say the spread swamps it.

    A signed shift smaller than either side's own sample spread (the
    trimmed ``max - min`` span of its CPU samples, in relative terms;
    see :func:`_sample_spread`) is marked ``inconclusive``, never a
    pass or a speedup: with no A/A floor recorded, the sides' own
    spreads are the only noise evidence a saved report carries, and
    a shift inside both spans is exactly what an unchanged build
    produces run to run. A shift at or below ``MIN_VERDICT_SHIFT``
    is inconclusive even on zero spread (identical samples would
    otherwise credit a sub-quantization wobble). Spans are
    scale-free (``span / median``).

    CPU decides the direction, but a wall-time regression vetoes it:
    CPU time excludes waits, so work that got faster on-clock while
    sleeping, locking or waiting doubled its wall time read as a
    speedup (or flat) under a CPU-only verdict. The wall sides are
    judged by the same spread rule and only ever veto: a wall speedup
    never upgrades an inconclusive or CPU-regressing verdict, and
    unverifiable wall figures (short, non-positive, non-finite, bool,
    median not recomputed) fail closed to ``inconclusive`` for a
    would-be speedup, never to a pass. Symmetrically, a CPU speedup
    is credited only when wall time also clears its spreads
    downward: CPU halved on flat wall time is work swapped for
    waiting, not a gain users feel.

    Reaped-child CPU beside self CPU also vetoes a speedup: work
    handed to a child drops self CPU while the child samples beside
    it carry the moved work, so crediting the self median reads
    off-process work as a gain. Supplied child figures that are not
    a paired, usable list, or carry any positive sample on either
    side, downgrade a speedup to ``inconclusive`` (never upgrade a
    regression). Omitted child figures keep the wall-only path for
    direct callers that never measured them; stored-report callers
    pass them and the validators refuse nonzero rows whole.
    """
    # Unsized samples (``None``, a bare number) decide nothing: the
    # length check below would raise instead of failing closed.
    try:
        _n_old = len(old_samples)
        _n_new = len(new_samples)
    except TypeError:
        return "inconclusive"
    if _n_old < MIN_COMPARE_SAMPLES or _n_new < MIN_COMPARE_SAMPLES:
        return "inconclusive"
    # Both sides must carry the same number of timed samples. The
    # runners pin one repeat per workload (see ``measure`` /
    # ``_runner_fingerprint``), so a count mismatch means one side's
    # list was trimmed or truncated: its zero/tight spread then
    # credits a shift the trimmed-away samples never cleared (a
    # reproduced 3-tight-vs-41 speedup read ``speedup``), and the
    # mirror credits a regression on an unchanged build. Fail closed
    # to inconclusive, which decides nothing either way.
    if _n_old != _n_new:
        return "inconclusive"
    # Non-finite, non-positive, or bool figures decide nothing: NaN shifts
    # compare false against every spread (reading as "regression"),
    # ``True`` passes as a 1-second sample, and a zero median divides by
    # zero below. ``measure``/``validate_compare_baseline`` refuse these
    # in stored reports; this guards the verdict itself for direct callers.

    def _clean(median: float, samples: list[float] | list[bool]) -> bool:
        # Stored reports carry lists only; an empty list fails here too
        # (its median is undefined), where the caller's length check
        # already refused it above.
        return _samples_recompute_median(median, samples)

    def _child_usable(samples: list[float] | list[bool] | None, ref: Any) -> bool:
        return (
            isinstance(samples, list)
            and isinstance(ref, list)
            and len(samples) == len(ref)
            and all(_child_sample_usable(s) for s in samples)
        )

    _child_supplied = old_child_samples is not None or new_child_samples is not None
    _child_clean = (
        _child_usable(old_child_samples, old_samples)
        and _child_usable(new_child_samples, new_samples)
        and not any(s > 0 for s in (old_child_samples or []))
        and not any(s > 0 for s in (new_child_samples or []))
    )

    if (
        not _clean(old_median, old_samples)
        or not _clean(new_median, new_samples)
        or new_median == old_median
    ):
        cpu_verdict = "inconclusive"
    else:
        shift = abs(old_median - new_median) / old_median
        old_spread = _sample_spread(old_samples, old_median)
        new_spread = _sample_spread(new_samples, new_median)
        # ``<=``: a shift exactly at either spread clears nothing: the
        # medians sit on each other's sample extremes, so either side's
        # own run-to-run span covers the whole claimed change. A shift
        # at or below the verdict floor clears nothing either: zero
        # spread (identical samples) would otherwise credit a 0.1%
        # wobble, quantization noise no A/A floor recorded here excludes.
        if shift <= MIN_VERDICT_SHIFT or shift <= old_spread or shift <= new_spread:
            cpu_verdict = "inconclusive"
        else:
            cpu_verdict = "speedup" if new_median < old_median else "regression"
    wall_args = (old_wall_median, old_wall_samples, new_wall_median, new_wall_samples)
    if all(arg is None for arg in wall_args):
        # A would-be speedup with no wall figure at all: CPU halved on
        # flat wall time is work swapped for waiting (or handed past
        # the clock), exactly the sleep-swap the wall veto below refuses
        # when the wall side is present. Returning the CPU verdict here
        # credited that swap as a gain for any direct caller that simply
        # omitted the wall arguments, while the same figures with wall
        # sides supplied read inconclusive. Fail closed the same way;
        # a CPU regression still fails (its wall evidence can only
        # confirm it, never excuse it), inconclusive stays inconclusive.
        return "inconclusive" if cpu_verdict == "speedup" else cpu_verdict
    if any(arg is None for arg in wall_args):
        return "inconclusive" if cpu_verdict == "speedup" else cpu_verdict
    assert old_wall_median is not None and new_wall_median is not None
    assert old_wall_samples is not None and new_wall_samples is not None
    if (
        len(old_wall_samples) < MIN_COMPARE_SAMPLES
        or len(new_wall_samples) < MIN_COMPARE_SAMPLES
        or len(old_wall_samples) != len(new_wall_samples)
    ):
        # A wall count mismatch across sides is the same trimmed-side
        # hole as the CPU count above: the tight side's wall spread
        # would clear (or veto on) a shift units it never timed.
        return "inconclusive" if cpu_verdict == "speedup" else cpu_verdict
    if not _clean(old_wall_median, old_wall_samples) or not _clean(
        new_wall_median, new_wall_samples
    ):
        return "inconclusive" if cpu_verdict == "speedup" else cpu_verdict
    # A pair with wall < cpu describes no physical run on this
    # single-thread budget. One such pair among otherwise physical
    # pairs is a misassigned sample (an outlier on either clock),
    # not proof the whole side is fabricated: refuse only when a
    # majority of pairs is unphysical, or no pair survives to check.
    # Refusing on any pair let one bad sample fail a would-be
    # speedup closed (exit 0 inconclusive) while its median was
    # sound and, symmetrically, kept a wall veto from firing.

    def _paired_ok(cpu_samples: Any, wall_samples: Any) -> bool:
        if not isinstance(cpu_samples, list) or not isinstance(wall_samples, list):
            return False
        if len(cpu_samples) != len(wall_samples) or not cpu_samples:
            return False
        physical = sum(
            1
            for c, w in zip(cpu_samples, wall_samples, strict=True)
            if _cpu_within_wall_jitter(c, w)
        )
        return physical * 2 > len(cpu_samples)

    if not _paired_ok(old_samples, old_wall_samples) or not _paired_ok(
        new_samples, new_wall_samples
    ):
        return "inconclusive" if cpu_verdict == "speedup" else cpu_verdict
    if cpu_verdict == "regression":
        return "regression"
    if _child_supplied and not _child_clean:
        return "inconclusive"
    wall_shift = (new_wall_median - old_wall_median) / old_wall_median
    wall_old_spread = _sample_spread(old_wall_samples, old_wall_median)
    wall_new_spread = _sample_spread(new_wall_samples, new_wall_median)
    # ``>``, not ``>=``: a wall shift exactly at either spread is inside
    # that side's own run-to-run span (the CPU rule above), so it vetoes
    # nothing, matching the CPU boundary it mirrors. The verdict floor
    # applies too: a wall rise at or below it vetoes nothing, and a
    # wall-confirmed speedup must clear it downward.
    if (
        wall_shift > MIN_VERDICT_SHIFT
        and wall_shift > wall_old_spread
        and wall_shift > wall_new_spread
    ):
        return "regression"
    if cpu_verdict == "speedup" and not (
        wall_shift < -MIN_VERDICT_SHIFT
        and -wall_shift > wall_old_spread
        and -wall_shift > wall_new_spread
    ):
        # Wall-verified figures are present, yet wall time did not
        # clear its own spreads downward: CPU fell while users feel
        # no gain (work swapped for waiting, or moved off the waited
        # path). Credit no speedup the wall clock cannot see.
        return "inconclusive"
    return cpu_verdict


def compare_exit_code(verdicts: Any) -> int:
    """Exit code for a ``--compare`` run: 1 iff any verdict is a regression.

    A gate that exits 0 on a regression passes it: every runner here
    printed ``[regression]`` beside a 0 status, so a script or CI step
    checking ``$?`` accepted a slower build. ``inconclusive`` stays 0:
    it is not a pass, but the spread rule already refuses to credit a
    gain, and failing unchanged builds on noise would just train
    callers to retry until green.

    An unknown verdict string (a rename typo, a hand-built row) or a
    missing stamp (``None``) decides nothing and must not read as a
    pass: refuse it with the regression exit code. Measurement-only
    runs never call this helper (they return 0 themselves); feeding it
    ``None`` used to exit 0, so a ``--compare`` that forgot to stamp
    verdicts — or stamped only some workloads — passed every unstamped
    regression unseen.

    An empty verdict list likewise decides nothing: a run whose
    workload table emptied measured nothing, and reading it as a
    pass let the emptied gate exit 0. Runners refuse empty results
    in ``validate_current_rows`` before reaching here; this guards
    direct callers the same way unknown verdicts are refused.
    """
    verdict_list = list(verdicts)
    if not verdict_list:
        return 1
    if any(v not in ("speedup", "regression", "inconclusive") for v in verdict_list):
        return 1
    return 1 if any(v == "regression" for v in verdict_list) else 0


def compare_verdict_for_rows(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    cpu_median: str,
    cpu_samples: str,
    wall_median: str,
    wall_samples: str,
) -> str:
    """The :func:`compare_verdict` of two saved rows under one runner's key names.

    Each perf10 runner stores its samples under its own keys (seconds,
    ``_seconds`` suffixes, or nested ``cpu_ns`` dicts the caller flattens
    before calling); the unpacking into medians/samples is identical, so
    it lives here once instead of five drifted copies. Child samples
    ride along under every runner's spelling (``child_cpu_samples``,
    ``child_cpu_samples_seconds``, or nested ``child_cpu_ns.samples``)
    so a row carrying reaped-child work cannot verdict a speedup on a
    path that skipped the validators.
    """

    def _child(row: dict[str, Any]) -> Any:
        for key in ("child_cpu_samples", "child_cpu_samples_seconds"):
            if key in row:
                return row[key]
        nested = row.get("child_cpu_ns")
        return nested.get("samples") if isinstance(nested, dict) else None

    return compare_verdict(
        old[cpu_median],
        old[cpu_samples],
        new[cpu_median],
        new[cpu_samples],
        old_wall_median=old[wall_median],
        old_wall_samples=old[wall_samples],
        new_wall_median=new[wall_median],
        new_wall_samples=new[wall_samples],
        old_child_samples=_child(old),
        new_child_samples=_child(new),
    )


def timing_rows(
    rows_map: dict[str, Any], extractor: Callable[[dict[str, Any]], tuple[Any, Any, Any, Any]]
) -> dict[str, tuple[Any, Any, Any, Any]]:
    """``{name: (cpu_median, cpu_samples, wall_median, wall_samples)}`` for dict rows."""
    return {name: extractor(row) for name, row in rows_map.items() if isinstance(row, dict)}


def runner_fingerprint(own: Path) -> str:
    """Hash a perf10 runner file plus this module: verdict rules are part of the work."""
    fp = hashlib.sha256()
    fp.update(own.read_bytes())
    fp.update(Path(__file__).read_bytes())
    return fp.hexdigest()


def fingerprint_guard_drifted(fingerprint: str, own: Path) -> bool:
    """Whether *fingerprint* no longer matches the live runner bytes.

    ``runner_fingerprint(own)`` hashes the calling runner plus this
    module; ``_runner_fingerprint()`` (this module's own runner) binds
    the same module bytes plus the fixture binaries it times. Drift is
    tested against the candidate for the runner that stamped it:
    ``own`` is that runner's file (``Path(__file__)`` for this module).
    """
    return fingerprint != runner_fingerprint(own) and fingerprint != _runner_fingerprint()


def fingerprint_guard(
    fingerprint: str, own: Path, *, took: str, parser: argparse.ArgumentParser
) -> None:
    """Refuse a run whose stamped runner fingerprint drifted mid-run.

    ``main`` stamps ``benchmark_sha256`` once, before timing. A runner
    file edited mid-run (or a fixture binary replaced while samples
    ran) then leaves a report whose fingerprint names the old bytes
    over timings of new code, and a later ``--compare`` verdicts it as
    the pinned workload. Recomputing after timing and refusing on
    drift closes that: the stamped hash decides the verdict, so it
    must still describe the bytes that ran when the run ends.
    """
    if fingerprint_guard_drifted(fingerprint, own):
        parser.error(
            f"runner fingerprint changed during {took}"
            " (benchmark_sha256 no longer matches the runner bytes);"
            " refusing a report whose timings are not the work they claim"
        )


def load_compare_baseline(
    parser: argparse.ArgumentParser,
    compare: Path,
    *,
    fingerprint: str,
    workload_names: Any,
    extract: Callable[[dict[str, Any]], tuple[Any, Any, Any, Any]],
    outputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read *compare* and validate it; return its workload rows, or ``parser.error``."""
    try:
        before = json.loads(compare.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        parser.error(f"cannot read comparison baseline {compare}: {exc}")
    saved = before.get("workloads") if isinstance(before, dict) else None
    try:
        validate_compare_baseline(
            before,
            fingerprint=fingerprint,
            workload_names=workload_names,
            rows=timing_rows(saved if isinstance(saved, dict) else {}, extract),
            outputs=outputs,
        )
    except ValueError as exc:
        parser.error(str(exc))
    return saved or {}


def validate_current(
    parser: argparse.ArgumentParser,
    results: dict[str, Any],
    *,
    extract: Callable[[dict[str, Any]], tuple[Any, Any, Any, Any]],
    outputs: dict[str, Any] | None = None,
) -> None:
    """``validate_current_rows`` with *extract*, surfacing refusals as usage errors."""
    try:
        validate_current_rows(
            results,
            rows=timing_rows(results, extract),
            outputs=outputs,
            require_timing=True,
        )
    except ValueError as exc:
        parser.error(str(exc))


def apply_compare_verdicts(
    parser: argparse.ArgumentParser,
    saved: dict[str, Any],
    results: dict[str, Any],
    *,
    cpu_median: Callable[[dict[str, Any]], Any],
    verdict_keys: tuple[str, str, str, str],
) -> None:
    """Stamp ``speedup``/``verdict`` on *results* from *saved*; refuse output drift.

    Callers normally validate the baseline first; this helper still refuses
    a short or misnamed pair of maps and an uncounted child-CPU host so a
    future caller that skips ``validate_compare_baseline`` cannot stamp a
    gate verdict over fewer cases than the baseline (or over a self-only
    clock that would read off-process work as a speedup).
    """
    if not results:
        parser.error(
            "compare measured no workloads; refusing an empty report a gate would read as a pass"
        )
    if set(saved) != set(results):
        missing = sorted(set(saved) - set(results))
        extra = sorted(set(results) - set(saved))
        parser.error(
            "compare workload sets differ"
            f" (baseline-only {missing or '-'}; current-only {extra or '-'});"
            " refusing a short or misnamed report (fewer results than cases)"
        )
    if not _child_cpu_counted():
        # Same refusal ``validate_compare_baseline`` makes: two self-only
        # reports compare cleanly while neither saw child work, so a
        # subprocess move still reads as a speedup. Do not stamp a
        # verdict the deciding clock cannot see.
        parser.error(
            "comparison refused: child CPU is not counted on this host"
            " (child_cpu_counted=False); timings decide nothing about work"
            " handed to subprocesses — off-process work would read as a"
            " speedup. Re-measure on a host with RUSAGE_CHILDREN."
        )
    for name, row in results.items():
        if saved[name].get("output_sha256") != row.get("output_sha256"):
            parser.error(
                f"{name}: baseline output_sha256 differs from this run"
                f" ({saved[name].get('output_sha256')!r} != {row.get('output_sha256')!r});"
                " refusing to compare timings of different work"
            )
        # ``cache_state``/``dimensions`` state which work was timed (cold
        # memo-miss vs warm repeat; fixture sizes). ``_check_workload_labels``
        # only checks their shape, so an edited or re-labelled baseline
        # (cold claim over warm timings, or shrunken dimensions) still
        # verdicted as the same workload. Refuse differing labels here,
        # where both sides are in hand; a legitimate compare carries
        # identical labels under the runner fingerprint.
        for _label in ("cache_state", "dimensions", "inputs"):
            if (_label in saved[name]) != (_label in row):
                # A baseline that drops the label (deleted/edited report)
                # states no timed work beside this run's claim; the shape
                # check above passes on absence, so refuse the one-sided
                # pair here: different claims, or none, cannot verdict.
                parser.error(
                    f"{name}: baseline {_label} missing on one side"
                    f" (baseline has {_label in saved[name]}, current has {_label in row});"
                    " refusing to compare timings of different work"
                )
            if _label in saved[name] and _label in row and saved[name][_label] != row[_label]:
                parser.error(
                    f"{name}: baseline {_label} differs from this run"
                    f" ({saved[name][_label]!r} != {row[_label]!r});"
                    " refusing to compare timings of different work"
                )
        _verdict = compare_verdict_for_rows(
            saved[name],
            row,
            cpu_median=verdict_keys[0],
            cpu_samples=verdict_keys[1],
            wall_median=verdict_keys[2],
            wall_samples=verdict_keys[3],
        )
        row["verdict"] = _verdict
        if _verdict == "speedup":
            row["speedup"] = cpu_median(saved[name]) / cpu_median(row)


def check_timed_medians(
    cpu: list[float], wall: list[float], *, label: str = "", message: str | None = None
) -> tuple[float, float]:
    """Median-check *cpu*/*wall* samples; refuse a non-positive or non-finite rate."""
    # ``statistics.median`` on an empty list raises ``StatisticsError``
    # before the guard below can refuse it as the RuntimeError callers
    # (and the matcher wrapper's except) expect; refuse emptiness first
    # so a zero-sample run fails closed with the refusal, never a traceback.
    if not cpu or not wall:
        prefix = f"{label}: " if label else ""
        raise RuntimeError(
            message
            or f"{prefix}non-positive or non-finite timed median (cpu={cpu!r}, wall={wall!r}); "
            "refusing to report a rate"
        )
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
        prefix = f"{label}: " if label else ""
        raise RuntimeError(
            message
            or f"{prefix}non-positive or non-finite timed median (cpu={cpu_median!r}, wall={wall_median!r}); "
            "refusing to report a rate"
        )
    return cpu_median, wall_median


# Probed once: ``resource`` exists on POSIX, not on Windows. A missing
# counter must not read as a measured zero-child run beside reports
# claiming the same clock, so the fallback warns once (to stderr, keeping
# stdout JSON clean) and every report labels ``child_cpu_counted`` False.
_child_cpu_counted_cache: bool | None = None
#: Guards the probe: an unlocked check-then-act races a concurrent first
#: probe under free-threaded Python, and two workers would both print the
#: unavailable warning.
_child_cpu_counted_lock = threading.Lock()
#: Whether the fallback warning already printed (same lock guards it).
_warned_child_cpu_unavailable = False


def _pin_native_thread_env() -> int:
    """Force one BLAS thread and return the budget that actually held.

    ``process_time`` sums every thread, so reports claim
    ``native_threads: 1`` while env vars alone cannot prove it: a host
    preset can win over a later setenv for a backend that already read
    it, and ``threadpoolctl`` is the live counter for a loaded pool.
    Pins, then reads the live pool back; where no pool is loaded yet the
    env pin is the budget. A budget other than 1 is stamped (not 1) so
    ``--compare`` refuses it instead of crediting a threaded run as the
    one-thread verdict.
    """
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = "1"
    try:
        import threadpoolctl  # ty: ignore[import-not-found] -- optional live pool counter; env pin stands without it
    except ImportError:
        return 1
    try:
        threadpoolctl.threadpool_limits(1)
        pools = threadpoolctl.threadpool_info()
        # Every loaded pool counts: stamping only the first pool reads 1
        # while a second backend still runs wide, and ``process_time``
        # sums its threads into the deciding figure.
        return max((int(pool.get("num_threads", 1)) for pool in pools), default=1)
    except AttributeError, RuntimeError, TypeError, ValueError:
        return 1


#: Effective ``native_threads`` this process timed with (see above).
NATIVE_THREAD_BUDGET = _pin_native_thread_env()


def _child_cpu_counted() -> bool:
    """Whether ``RUSAGE_CHILDREN`` is readable here (probed once, warned once).

    Every access takes :data:`_child_cpu_counted_lock`: an unlocked fast-path
    read races a concurrent first probe under free-threaded Python (3.15 can
    run with the GIL disabled), and the lock is uncontended after init.
    """
    global _child_cpu_counted_cache, _warned_child_cpu_unavailable
    with _child_cpu_counted_lock:
        if _child_cpu_counted_cache is not None:
            return _child_cpu_counted_cache
        try:
            import resource

            resource.getrusage(resource.RUSAGE_CHILDREN)
        except ImportError, OSError, ValueError, AttributeError:
            _child_cpu_counted_cache = False
            if not _warned_child_cpu_unavailable:
                _warned_child_cpu_unavailable = True
                print(
                    "warning: child CPU not counted (resource/RUSAGE_CHILDREN unavailable);"
                    " timings decide nothing about work handed to subprocesses",
                    file=sys.stderr,
                )
            return False
        _child_cpu_counted_cache = True
        return True


def _warn_child_fallback(context: str) -> None:
    """Name the uncounted-child fallback beside the work it timed.

    The probe-time warning fires once at import, before any figure; a
    captured table then reads as a total-work verdict. ``measure()``
    calls this per workload so every timed row carries the fallback.
    No-op where children are counted.
    """
    if _child_cpu_counted():
        return
    print(
        f"warning: {context}: child CPU not counted (RUSAGE_CHILDREN unavailable);"
        " this timing decides nothing about work handed to subprocesses",
        file=sys.stderr,
    )


_CHILD_CPU_AVAILABLE = _child_cpu_counted()

#: Primary-clock label beside every figure. Names the child charge when
#: it was counted; on the fallback it says so, instead of claiming
#: ``process_time_ns`` covers work it never saw. ``bench_hotpaths``
#: compares this string, so a fallback report cannot verdict against a
#: child-counted baseline (and vice versa): different clocks, widths
#: of work unseen on one side.
CLOCK = (
    "process_time_ns (cpu, primary; child rusage reported beside, never summed:"
    " cumulative deltas attribute by reap time), perf_counter_ns (wall, regression veto)"
    if _CHILD_CPU_AVAILABLE
    else "process_time_ns self-only, child CPU NOT counted (decides nothing on off-process work), "
    "perf_counter_ns (wall, regression veto)"
)


def _self_cpu_ns() -> int:
    """Own-process CPU in ns (``process_time_ns``)."""
    return time.process_time_ns()


def _child_cpu_ns() -> int:
    """Cumulative reaped-child CPU in ns, or 0 where uncounted.

    ``RUSAGE_CHILDREN`` is cumulative over every child this process
    has waited for, not a per-window clock: a delta taken around one
    sample charges whatever was reaped inside that window, including
    a child spawned in an earlier sample and waited for late (the
    spawn/wait split measured 160ms samples alternating with ~0 on
    identical per-call work), and quantization on sub-tick child work
    reads bimodally (0 or a full tick). Callers therefore keep child
    CPU beside self CPU, never summed into one window figure.
    """
    if not _child_cpu_counted():
        return 0
    import resource

    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    # Round to nearest, not truncate: ``int(1.000001 * 1e9)`` is 1000000999
    # (the float product lands a hair below 1000001000), shaving 1ns off
    # every such child-CPU sample and drifting the totals it feeds.
    return round((children.ru_utime + children.ru_stime) * 1e9)


def _cpu_within_wall_jitter(cpu: Any, wall: Any) -> bool:
    """True when *cpu* fits *wall* within 1% plus 1ms of read-order jitter.

    The CPU total is read after the wall start and the wall end after
    the CPU end, so a genuine single-threaded pair can exceed wall by
    microseconds (measured 60us on a 160ms child run). Absolute 1ms is
    expressed in the sample's own unit: seconds (``0.001``, every
    runner that divides by ``1e9``) or nanoseconds (``1_000_000``,
    integer deltas as in ``bench_perf10_matcher``). A seconds-scale
    ``+ 0.001`` floor left short nanosecond pairs refused
    (``160_000`` vs ``100_000``), so ``validate_current`` / the wall
    veto failed unchanged builds whose matcher samples carried
    ordinary read-order jitter. Integer walls at us+ magnitude take
    the nanosecond floor; float second-scale samples never do.
    """
    try:
        if not (
            isinstance(cpu, int | float)
            and not isinstance(cpu, bool)
            and isinstance(wall, int | float)
            and not isinstance(wall, bool)
            and math.isfinite(cpu)
            and math.isfinite(wall)
            and cpu > 0
            and wall > 0
        ):
            return False
    except OverflowError:
        return False
    if cpu <= wall * 1.01:
        return True
    overflow = cpu - wall
    if overflow <= 0.001:
        return True
    if isinstance(wall, int) and not isinstance(wall, bool) and wall >= 1_000:
        return overflow <= 1_000_000
    return False


def _cpu_wall_paired(cpu_samples: Any, wall_samples: Any) -> bool:
    """True when every paired sample pair is physical: 0 < cpu <= wall (+jitter).

    CPU time summed over threads cannot exceed wall time on a
    single-thread budget, and no pair can be negative. A hand-edited
    or truncated report pairing a CPU sample with a smaller wall
    sample describes no run that happened; verdicts over it decide
    nothing. Tolerance is read-order jitter only (see
    :func:`_cpu_within_wall_jitter`): 1ms + 1% absorbs that and
    rusage quantization without admitting a paired sample whose wall
    is a different run's (those differ by far more than 1%).
    """
    if not isinstance(cpu_samples, list) or not isinstance(wall_samples, list):
        return False
    if len(cpu_samples) != len(wall_samples):
        return False
    return all(
        _cpu_within_wall_jitter(c, w) for c, w in zip(cpu_samples, wall_samples, strict=True)
    )


class _GcFrozen:
    """Freeze cyclic gc for a measurement; restore prior state on exit.

    A collection landing inside one sample charges harness garbage —
    sink lists, fixture tuples, the previous sample's results, all
    allocated by the harness, not the workload — to that sample, so a
    median moves on collector luck, not on the code timed. Refcounting
    still reclaims acyclic garbage inside the window, as in a real
    run; only the periodic whole-heap scan is held out, identically on
    both sides of a comparison.
    """

    def __enter__(self) -> Self:
        gc.collect()
        self._was_enabled = gc.isenabled()
        gc.disable()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._was_enabled:
            gc.enable()


def _unwaited_child_count() -> int:
    """Children spawned but not yet waited for (live or zombie).

    A timed call that spawns a child and returns without waiting leaves
    work past the clock read exactly as a detached thread does, but no
    thread count, self-CPU or child-CPU delta sees it while it runs:
    the sample prices the spawn as the whole work and reads as a
    speedup over doing that work inline (measured: a 50 ms child
    behind a spawn-and-return call rates ~0.1 ms CPU, child samples all
    zero, while the thread twin refuses). On Linux ``/proc`` lists a
    process's direct children exactly (zombies until reaped), so the
    count is exact. Elsewhere the count is a lower bound: reap every
    zombie with ``waitpid(WNOHANG)`` and add one when a live child
    remains (``waitpid`` cannot say how many live children exist, so
    growth past an already-held live child is missed off Linux);
    reaping here refuses the sample first, and the reaped CPU lands in
    the next RUSAGE_CHILDREN delta the validators already refuse, so
    no window keeps the rate. Hosts without waitable children
    (Windows) report 0: compare verdicts there already refuse on the
    missing child counter, and a plain rate is labelled self-only.
    """
    proc = Path("/proc/self/task")
    try:
        tasks = list(proc.iterdir())
    except OSError:
        tasks = []
    if tasks:
        pids: set[int] = set()
        for task in tasks:
            try:
                pids.update(int(tok) for tok in (task / "children").read_text().split())
            except OSError, ValueError:
                break
        else:
            return len(pids)
        # Some Linux kernels expose task directories without the children
        # file. Avoid a process table walk when there is nothing to count.
        import os

        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return 0
        except AttributeError, OSError:
            minimum = 0
        else:
            # A live or waitable child exists even if procfs hides its entry.
            minimum = 1
        try:
            parent = str(os.getpid()).encode()
            for entry in Path("/proc").iterdir():
                if entry.name.isdecimal():
                    with contextlib.suppress(OSError, IndexError):
                        # The process name in parentheses can contain spaces and ')'.
                        fields = (entry / "stat").read_bytes().rpartition(b")")[2].split()
                        if fields[1] == parent:
                            pids.add(int(entry.name))
        except OSError:
            pass
        if pids or minimum:
            return max(len(pids), minimum)
    try:
        import os

        count = 0
        while True:
            pid, _status = os.waitpid(-1, os.WNOHANG)
            count += 1
            if pid == 0:
                break
    except ChildProcessError:
        return count
    except OSError, AttributeError:
        return 0
    return count


def _refuse_unawaited_work(
    baseline_threads: int,
    baseline_children: int = 0,
    settle_floor_rate: float = 0.0,
    *,
    sample_index: int = 0,
) -> None:
    """Refuse a timed sample that returned with work still running past the clocks.

    Threads: see :func:`_refuse_unawaited_threads` (the post-read settle
    rate is judged against ``settle_floor_rate``). Children: a child
    spawned inside the sample and not waited for by the clock read is
    likewise unawaited — its CPU lands outside every sample (or, once
    reaped, in a later sample's child delta, never in this sample's
    deciding self-CPU figure), so a spawn-and-return reads as a speedup
    over the same work inline. ``baseline_children`` is taken after the
    warm-up call, as the thread baseline is, so a child a pool primed
    at warm-up and still legitimately held is not growth; growth means
    this sample spawned without waiting.
    """
    try:
        _refuse_unawaited_threads(baseline_threads, settle_floor_rate, sample_index=sample_index)
    except RuntimeError as exc:
        # Settle-burn evidence only (see ``_refuse_unawaited_threads``):
        # tag it so ``measure`` can require two hot samples. Thread
        # growth stays an immediate refusal.
        if "still burning" in str(exc):
            exc.add_note("settle_hot")
        raise
    children = _unwaited_child_count()
    if children > baseline_children:
        raise RuntimeError(
            f"timed sample {sample_index} left {children - baseline_children} child process(es)"
            f" running or unwaited ({baseline_children} -> {children});"
            " refusing a rate over work handed off past the clock read"
            " — wait for child processes inside the timed call"
        )


def _settle_hot_exc(exc: RuntimeError) -> RuntimeError | None:
    """The tagged settle-burn refusal in *exc*, else ``None``.

    ``_refuse_unawaited_work`` tags its settle-burn refusal (see
    ``_refuse_unawaited_threads``) so every ``measure`` loop can apply
    the two-hot-samples rule without string-matching the message:
    one hot sample is stashed as evidence, a second refuses.
    """
    return exc if "settle_hot" in getattr(exc, "__notes__", ()) else None


#: Settle window for the unawaited-work check in ``measure``: after the
#: clocks for a sample stop, the process CPU rate that persists while
#: the calling thread sleeps is work handed past the read. The floor is
#: the *minimum* rate polled after the warm-up call: a handoff made by
#: the warm-up itself (a primed pool still burning) polls high until it
#: drains, then settles at the ambient rate a legitimately primed idle
#: spinner keeps whether or not a sample hands it work. Polling stops
#: early once a rate falls to near zero (the burn drained; the floor is
#: found) — two steady high rates only mean a burn is still running.
#: The poll count bounds the wait when a handed-off burn outlasts it,
#: and the minimum over the polls taken is the floor either way.
_SETTLE_SECONDS = 0.01
_SETTLE_SLICE_SECONDS = 0.001
_SETTLE_MAX_POLLS = 20

#: A post-read settle rate over the ambient floor by more than this share
#: of one busy core is handed-off burn, not scheduling jitter: a burning
#: Python worker shares the GIL with the sleeping caller and advances
#: process CPU at roughly half a core or more, while jitter and timer
#: wakeups advance it by ~0. Rates use the window's measured wall time
#: as the denominator, because the sleep itself overshoots under load.
_SETTLE_BURN_SHARE = 0.25


def _settle_cpu_rate() -> float:
    """Process CPU seconds advancing per wall second of main-thread sleep.

    Subtract the caller's thread clock. On a busy host even the sleep
    and wakeup can use a substantial fraction of one short slice. Only
    CPU consumed by other threads indicates work past the timed clocks.

    The rate is the *maximum* per-slice rate over the window, not the
    window average: a primed-pool handoff that burns ~1 ms past the
    clock read and then goes idle averaged ~0.1 cores over a 10 ms
    window (and ~0.2 over its second half), below
    ``_SETTLE_BURN_SHARE``, so its timed repeat measured at ~1/80th of
    the same burn inline while the clocks never saw the spill
    (reproduced). Slicing at 1 ms keeps a still-running worker at ~1
    core in the slice it occupies -- even a spill straddling a slice
    boundary holds both neighbours above the share -- while a drained
    or idle process advances ~0 in every slice. Floor and sample probe
    identically, so an idle spinner's ambient slice rate cancels the
    same way on both sides.
    """
    slices = max(1, round(_SETTLE_SECONDS / _SETTLE_SLICE_SECONDS))
    rate = 0.0
    # Without a thread clock, conservatively charge the whole process.
    thread_clock = getattr(time, "thread_time_ns", None)
    for _ in range(slices):
        caller_start = thread_clock() if thread_clock else 0
        cpu_start = time.process_time_ns()
        wall_start = time.perf_counter_ns()
        time.sleep(_SETTLE_SLICE_SECONDS)
        advance = time.process_time_ns() - cpu_start
        caller = thread_clock() - caller_start if thread_clock else 0
        wall = time.perf_counter_ns() - wall_start
        if wall > 0:
            rate = max(rate, (advance - caller) / wall)
    return rate


def _settle_floor_rate() -> float:
    """Ambient post-read CPU rate after the warm-up call (see ``_SETTLE_SECONDS``).

    The minimum polled rate is the floor: handed-off warm-up work only
    raises early polls, an idle spinner raises every poll equally.
    """
    floor = _settle_cpu_rate()
    for _ in range(_SETTLE_MAX_POLLS - 1):
        if floor <= _SETTLE_BURN_SHARE / 5:
            break
        floor = min(floor, _settle_cpu_rate())
    return floor


def _refuse_unawaited_threads(
    baseline: int, settle_floor_rate: float, *, sample_index: int = 0
) -> None:
    """Refuse a timed sample that returned with work still running.

    ``process_time_ns`` sums CPU across threads, so work on threads
    *joined inside* the window is counted and may verdict (a pool shut
    down before return leaves the count at baseline). Two handoffs must
    refuse: a *new* thread still alive at the read (thread growth over
    the post-warm-up baseline), and a *primed* pool thread still burning
    after the read — the count is flat there, so the growth check alone
    timed a fire-and-forget ``pool.submit`` on a warm-up-primed pool at
    ~0 CPU and credited the handoff as a speedup. The settle advance
    catches the second: CPU that keeps advancing while the caller sleeps
    after the read is work no sample saw finish. It is judged against
    the minimum rate polled right after the warm-up call, so threads the
    warm-up legitimately primed and that spin idle (constant advance
    with or without a sample) do not refuse; only advance *above* that
    ambient rate, by more than half the window, refuses. A primed
    worker that finished its handed-off burn inside the window settles
    at the ambient rate and measures normally.

    A hot probe alone never convicts on its own sample: background
    work crossing the probe -- a GC, a thread finishing teardown
    from an earlier timed call -- spikes one 10 ms window and then
    settles, so a single-window refusal failed an unchanged build
    (A/A, ``waited`` sample 2 at 0.54 cores with no worker alive).
    The caller (:func:`measure`) therefore requires *two* hot
    samples before refusing: each timed sample submits fresh work,
    so a handed-off spill re-fires sample after sample, while a
    transient crosses one sample at most. A single hot sample
    raises here and ``measure`` catches it as evidence, not verdict.
    """
    live = threading.active_count()
    if live > baseline:
        raise RuntimeError(
            f"timed sample {sample_index} left {live - baseline} thread(s) running unawaited"
            f" ({baseline} -> {live}); refusing a rate over work handed off"
            " past the clock read — join worker threads inside the timed call"
        )
    rate = _settle_cpu_rate()
    if rate - settle_floor_rate > _SETTLE_BURN_SHARE:
        raise RuntimeError(
            f"timed sample {sample_index} returned with a thread still burning"
            f" ({rate:.2f} cores of CPU over a post-read settle vs"
            f" {settle_floor_rate:.2f} ambient after warm-up);"
            " refusing a rate over work handed off past the clock read —"
            " join worker threads inside the timed call"
        )


def measure(
    fn: Callable[[], Any],
    repeat: int = 7,
    *,
    reset: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Warm once and retain CPU/wall samples; descheduling is excluded from CPU time.

    *reset* runs untimed before each timed sample, for workloads whose claim
    is cold-cache work; without it a repeat timed run can be a memo hit.

    Cyclic gc is frozen across the warm-up and timed samples (see
    ``_GcFrozen``) and restored afterwards.

    *repeat* below ``MIN_COMPARE_SAMPLES`` is refused before timing: a
    median over fewer samples carries no spread, so ``compare_verdict``
    could only read it inconclusive (exit 0) over a real regression.
    """
    if not isinstance(repeat, int) or isinstance(repeat, bool) or repeat < MIN_COMPARE_SAMPLES:
        raise RuntimeError(
            f"too few timed samples ({repeat!r} < {MIN_COMPARE_SAMPLES});"
            " refusing to report a rate a gate cannot verdict"
        )
    # Single-slot sink: keep the last return so a pure timed call cannot be
    # treated as dead (DoNotOptimize). One slot, not a growing list: large
    # workload returns must not accumulate across samples under ``_GcFrozen``.
    kept: list[Any] = [None]
    _warn_child_fallback("measure()")
    with _GcFrozen():
        kept[0] = fn()
        # Baseline after warm-up: threads the warm-up primed (BLAS
        # workers, a shared pool) are not growth. Growth across a timed
        # sample means ``fn`` returned with threads still running:
        # work handed to them past the clock read (detached thread,
        # fire-and-forget future) is in no sample, so the rate would
        # credit the handoff as a speedup over doing the work inline.
        # Joined pools shut down before return leave the count flat.
        # The child baseline is likewise after warm-up: a child the
        # warm-up spawned and still holds is not this sample's handoff,
        # but a child spawned by a timed call and not waited for by the
        # clock read is forking work past the clocks exactly as a
        # detached thread does — invisible to every other counter while
        # it runs, so the sample would read as a spawn-priced speedup.
        thread_baseline = threading.active_count()
        child_baseline = _unwaited_child_count()
        settle_floor_rate = _settle_floor_rate()
        cpu: list[float] = []
        wall: list[float] = []
        child_cpu: list[float] = []
        # Settle-burn evidence (see ``_refuse_unawaited_threads``):
        # one hot sample may be background work crossing the probe;
        # two hot samples are this workload handing work past its
        # clocks on every call. Keep the second refusal's message.
        _settle_hot: RuntimeError | None = None
        for sample_index in range(repeat):
            if reset is not None:
                reset()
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
    # Self CPU decides; child CPU is reported beside it, never summed
    # into the window figure (see ``_child_cpu_ns``: a cumulative
    # counter's delta attributes by reap time, so one late wait moved
    # a whole child onto a sample whose fn did no child work).
    if any(s < 0 for s in child_cpu):
        raise RuntimeError(
            f"child CPU counter decreased ({child_cpu!r}); refusing to report a rate"
            " over a reaped-child clock that does not accumulate"
        )
    cpu_median, wall_median = check_timed_medians(cpu, wall)
    return {
        "cpu_seconds": cpu_median,
        "wall_seconds": wall_median,
        "cpu_samples": cpu,
        "wall_samples": wall,
        "child_cpu_samples": child_cpu,
        "child_cpu_seconds": statistics.median(child_cpu),
    }


def _write_project_config(root: Path) -> None:
    """Give a synthetic project the config every real project has.

    Metadata backend selection walks ancestors for this file; without it each
    read pays the walk, which no real project does.
    """
    (root / "rebrew-project.toml").write_text(
        '[project]\nname = "bench"\ndefault_target = "SERVER"\n[compiler]\nprofile = "msvc-6.0"\n',
        encoding="utf-8",
    )


def _clear_parse_caches() -> None:
    """Drop every memo a cold source scan would miss on a fresh process.

    Parse trees alone understate a cold scan: the anchor cache, source-text
    memo, both metadata document caches, and the metadata file/module
    indexes also survive a repeat, so the timed samples read warm.
    """
    from rebrew.c_syntax.parser import clear_parse_caches
    from rebrew.metadata.anchors import clear_anchor_cache
    from rebrew.metadata.bindings import clear_metadata_indexes
    from rebrew.metadata.data import clear_data_cache
    from rebrew.metadata.files import clear_parsed_members
    from rebrew.metadata.functions import clear_metadata_cache
    from rebrew.utils import clear_source_text_memo

    clear_parse_caches()
    clear_anchor_cache()
    clear_source_text_memo()
    clear_metadata_cache()
    clear_data_cache()
    clear_metadata_indexes()
    clear_parsed_members()


def _verify_entries_canonical(entries: Any) -> list[Any]:
    """JSON-stable form of verify-cache entries (dataclasses have no stable repr)."""
    import dataclasses

    return [[key, dataclasses.asdict(entries[key])] for key in sorted(entries)]


def _binary_similarity_cells(m: Any) -> list[float]:
    """Pinned cells plus aggregates of one score matrix, as stored output proof.

    Rounded to 5 decimal places: the per-cell asserts already tolerate
    1e-5 BLAS ulp drift across builds, but an exact-float digest of the
    same cells failed an unchanged build when one ulp moved
    ``m[0, 1]`` or ``m.mean()`` while every assert still passed.
    """
    return [
        round(float(m[0, 0]), 5),
        round(float(m[0, 1]), 5),
        round(float(m[123, 456]), 5),
        round(float(m[599, 599]), 5),
        round(float(m.max()), 5),
        round(float(m.mean()), 5),
    ]


def _diff_structural_canonical(sink: list[Any]) -> list[Any]:
    """First run's diff totals + structural ratios (the objects timed runs assert on)."""
    diffs = sink[0::2][:200]
    structs = sink[1::2][:200]
    return [
        [d["summary"]["total"] for d in diffs],
        [round(float(s.structural_ratio), 9) for s in structs],
    ]


#: Most timed samples a workload takes, and the divisor of its fixture size
#: where no pinned digest fixes that size. Lowered only by the suite, which
#: proves the output checks and reports no timing.
MAX_SAMPLES = 41
SHRINK = 1


def _samples(count: int) -> int:
    return min(count, MAX_SAMPLES)


def _sized(count: int) -> int:
    return count // SHRINK


def bench_annotation_parsing() -> dict[str, Any]:
    """read_source_bindings over a synthetic 200-function .c."""
    from rebrew.metadata.bindings import read_source_bindings

    count = _sized(200)
    blocks = []
    for i in range(count):
        va = 0x10001000 + i * 0x100
        blocks.append(
            f"/* ADDRESS: SERVER 0x{va:x} */\nint func_{i}(int a, int b) {{ return a + b; }}\n\n"
        )
    text = "".join(blocks)
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "multi.c"
        src.write_text(text, encoding="utf-8")

        sink: list[list[tuple[str, int]]] = []

        def run() -> None:
            # C syntax caches are shared by normal scans. Sink the result;
            # the full expected-list compare runs after timing (below), so
            # harness list-building is not charged to the scan.
            annos = read_source_bindings(src, metadata_dir=None)
            sink.append([(a.name, a.va) for a in annos])

        repeat = _samples(10)
        row = measure(run, repeat=repeat, reset=_clear_parse_caches)
        expected = [(f"func_{i}", 0x10001000 + i * 0x100) for i in range(count)]
        assert len(sink) == repeat + 1, "every timed run must parse the annotations"
        assert all(seen == expected for seen in sink), "annotation parsing returned wrong bindings"
        return {"ops": count, "output_sha256": _output_sha256(expected), **row}


def bench_metadata_load() -> dict[str, Any]:
    """load_metadata over a generated 500-entry rebrew-functions.toml."""
    import shutil

    from rebrew.metadata.files import clear_parsed_members
    from rebrew.metadata.functions import clear_metadata_cache, load_metadata, save_metadata

    count = _sized(500)
    rows = {
        ("SERVER", 0x10001000 + i * 0x100): {"status": "STUB", "size": 64 + i % 8, "cflags": "/O2"}
        for i in range(count)
    }
    with tempfile.TemporaryDirectory() as d:
        meta_dir = Path(d)
        save_metadata(meta_dir, rows)

        def reset() -> None:
            clear_metadata_cache()
            clear_parsed_members()
            shutil.rmtree(meta_dir / ".rebrew", ignore_errors=True)

        sink: list[Any] = []

        def run() -> None:
            # Sink only; full-row compare runs after timing (below), so
            # harness equality is not charged to the load.
            sink.append(load_metadata(meta_dir))

        repeat = _samples(10)
        row = measure(run, repeat=repeat, reset=reset)
        # Full content, not only the count: a loader returning 500
        # placeholder rows would pass ``len == 500`` while timing nothing.
        assert len(sink) == repeat + 1, "every timed run must load the full store"
        assert all(entries == rows for entries in sink), "metadata load returned wrong rows"
        return {"ops": count, "output_sha256": _output_sha256(sorted(rows.items())), **row}


def bench_catalog_grid() -> dict[str, Any]:
    """The real rebrew coverage catalog --json pipeline on the fixture binary (once)."""
    from typer.testing import CliRunner

    from rebrew.app.main import app

    with tempfile.TemporaryDirectory() as d:
        root = Path(d) / "proj"
        (root / "original").mkdir(parents=True)
        (root / "src" / "SERVER").mkdir(parents=True)
        (root / "bin" / "SERVER").mkdir(parents=True)
        import shutil

        shutil.copy(_FIXTURE, root / "original" / "mini_pe.exe")
        (root / "rebrew-project.toml").write_text(
            "[project]\n"
            'name = "bench"\n'
            'default_target = "SERVER"\n\n'
            '[targets."SERVER"]\n'
            'binary = "original/mini_pe.exe"\n'
            'format = "pe"\n'
            'arch = "x86_32"\n'
            'reversed_dir = "src/SERVER"\n'
            'bin_dir = "bin/SERVER"\n'
            'module = "SERVER"\n\n'
            "[compiler]\n"
            'profile = "mingw-16.2.0"\n'
            'command = "i686-w64-mingw32-gcc"\n'
            'includes = ""\nlibs = ""\ncflags = "-O2"\n',
            encoding="utf-8",
        )
        import json as _json

        (root / "src" / "SERVER" / "function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x00401000, "size": 11, "name": "_func1"},
                    {"va": 0x00401018, "size": 2, "name": "_func2"},
                ]
            ),
            encoding="utf-8",
        )
        runner = CliRunner()
        import os

        os.chdir(root)
        try:
            # Import and configure the CLI before measuring repeated catalog reads.
            warm = runner.invoke(app, ["coverage", "catalog", "--json"], catch_exceptions=False)
            assert warm.exit_code == 0
            payload_sink: list[str] = [warm.stdout]

            def run() -> None:
                r = runner.invoke(app, ["coverage", "catalog", "--json"], catch_exceptions=False)
                # Exit code only inside the window; payload shape checked
                # after timing (below) so json parsing is not timed.
                payload_sink.append(r.stdout if r.exit_code == 0 else "")

            def reset_catalog_caches() -> None:
                # Cold per sample, as the sibling source scans claim: the
                # catalog reads the structure/function-list fingerprint
                # memos and the parse/source-text/metadata memos, which
                # survive a repeat in one process. Without the reset every
                # timed sample after the warm-up hit those memos, so a
                # regression in the cold read/scan path read as flat.
                _clear_parse_caches()
                from rebrew.catalog.loaders import clear_structure_json_cache

                clear_structure_json_cache()

            repeat = _samples(5)
            row = measure(run, repeat=repeat, reset=reset_catalog_caches)
            # Every run (warm-up + 5 timed) must report the full fixture
            # work, not only exit 0: a catalog skipping the registry/grid
            # build (registry/text_size 0) would pass exit-code-only while
            # timing no catalog work. Pin the fields the fixture decides:
            # 2 inventory functions, nonempty .text.
            assert len(payload_sink) == 2 + repeat, "every timed run must invoke catalog"
            # Byte-identical payloads, not only the two pinned fields: a
            # timed run emitting a plausible registry/text_size while
            # skipping the grid build passed the field checks above.
            assert all(stdout == payload_sink[1] for stdout in payload_sink), (
                "catalog_grid timed run returned a different catalog"
            )
            # Byte-identical runs pin only to the first timed run: a canned
            # minimal payload on every run (warm-up included) matched
            # itself, and ``text_size > 0`` admitted any nonzero size, so a
            # catalog skipping the grid build timed as a speedup. Pin the
            # exact payload this fixture decides (2 inventory functions,
            # 113-byte .text) on every run.
            _expected_payload = (
                '{"target":"SERVER","annotations":0,"unique_vas":0,"registry":2,'
                '"identified_bytes":0,"text_size":113,"identified_pct":0.0}\n'
            )
            assert all(stdout == _expected_payload for stdout in payload_sink), (
                "catalog_grid timed run returned a different catalog than the fixture decides"
            )
            for stdout in payload_sink:
                doc = _json.loads(stdout)
                assert doc["registry"] == 2 and doc["text_size"] > 0, (
                    f"catalog_grid timed run did no fixture work: {doc!r}"
                )
            # Pin the hash to the fixture-decided payload, not this run's
            # own first timed output: hashing ``payload_sink[1]`` let a
            # canned payload on every run (warm-up included) match itself
            # and read as a speedup over a real baseline differing only
            # by re-measurement. Hashing the pinned expectation makes the
            # stored proof name the work the fixture decides.
            return {"ops": 1, "output_sha256": _output_sha256(_expected_payload), **row}
        finally:
            # Restore on every path: a failed assert would leave the process
            # standing in a directory the enclosing TemporaryDirectory removes.
            os.chdir(_REPO_ROOT)


def bench_verify_cache() -> dict[str, Any]:
    """VerifyCache save + load round-trip with 500 entries."""
    from rebrew.verify.cache import VerifyCache, VerifyCacheEntry

    count = _sized(500)
    entries: dict[str, VerifyCacheEntry] = {}
    for i in range(count):
        va = 0x10001000 + i * 0x100
        entries[f"0x{va:08x}"] = VerifyCacheEntry(
            source_hash=f"hash{i}",
            filepath=f"src/f{i}.c",
            mtime_ns=12345 + i,
            status="EXACT",
            va=va,
            size=64,
            passed=True,
            message="",
            cflags="/O2",
        )
    cache = VerifyCache(version=2, target="SERVER", compiler_hash="bench", entries=entries)

    sink: list[Any] = []

    def run() -> None:
        # Sink only; exact round-trip compare runs after timing (below).
        sink.append(VerifyCache.from_dict(cache.to_dict()))

    repeat = _samples(10)
    row = measure(run, repeat=repeat)
    # Exact round-trip: a shortcut ``from_dict`` returning an empty or
    # partial cache must fail here, not read as a speedup. ``is not None``
    # passed for any dict, including ``{}``.
    assert len(sink) == repeat + 1, "every timed run must round-trip the cache"
    assert all(restored.entries == entries for restored in sink), (
        "verify cache round-trip lost entries"
    )
    return {
        "ops": count,
        "output_sha256": _output_sha256(_verify_entries_canonical(entries)),
        **row,
    }


def bench_near_diag() -> dict[str, Any]:
    """near_analysis.analyze() over 200 synthetic byte pairs.

    Vary the register pair per operation: repeating one identical pair
    ``(1 + repeat)`` times times only the memo warm-up (first call ~80 ms
    vs ~0.2 ms warm on this machine), so a regression in the cold
    disassembly/classify path reads as flat while every sample repeats
    the identical memoized work. A list of distinct pairs keeps each
    timed operation on fresh inputs. All 200 pairs are distinct
    (register pair x immediate, checked below): a cycle shorter than
    the pair count repeated one pair's work while claiming 200.
    """
    from rebrew.compare.near_analysis import analyze

    count = _sized(200)
    pairs = [
        (
            bytes([0x89, 0xC0 + dst_t * 8, 0x83, 0xC0 + dst_t, imm, 0xC3]),
            bytes([0x89, 0xC0 + dst_c * 8, 0x83, 0xC0 + dst_c, imm, 0xC3]),
        )
        for dst_t in range(8)
        for dst_c in range(8)
        if dst_t != dst_c
        for imm in (0, 1, 7, 42)
    ][:count]
    assert len(set(pairs)) == len(pairs) == count

    sink: list[Any] = []

    def run() -> None:
        for t, c in pairs:
            sink.append(analyze(t, c, None, 0x1000))

    repeat = _samples(5)
    row = measure(run, repeat=repeat)
    verdicts = {r["verdict"] for r in sink}
    assert verdicts == {"EFFECTIVE (matches modulo register allocation)"}, verdicts
    assert len(sink) == len(pairs) * (repeat + 1)
    # A verdict-only canned dict timed no classification: pin the exact
    # fields every pair produces (6 bytes, 3 insns, 5 register bytes).

    _near_cfg = {
        "candidate_blocks": 1,
        "edge_sim": 100.0,
        "matched_blocks": 1,
        "node_sim": 100.0,
        "overall": 100.0,
        "target_blocks": 1,
    }

    def _near_ok(r: Any) -> bool:
        cats = r.get("categories") if isinstance(r, dict) else None
        if not isinstance(cats, dict):
            return False
        frame = r.get("frame") or {}
        return (
            r.get("va") == "0x00001000"
            and r.get("bytes") == 6
            and r.get("target_insns") == 3
            and r.get("compiled_insns") == 3
            and (cats.get("register") or {}).get("bytes") == 5
            and (cats.get("match") or {}).get("bytes") == 1
            and (cats.get("structural") or {}).get("bytes") == 0
            and r.get("first_mismatch") is not None
            and r.get("cfg") == _near_cfg
            and frame.get("frame_match") is True
            and bool(r.get("mutations"))
        )

    assert all(_near_ok(r) for r in sink), (
        "near_diag timed runs returned wrong classification fields"
    )
    # The stored proof must cover the pinned classification, not only the
    # verdict string: a canned verdict dict with the counts above but no
    # cfg/frame/mutation work compares equal against the baseline under a
    # verdict-only hash while timing none of that work.
    return {
        "ops": len(pairs),
        "output_sha256": _output_sha256(
            [
                [
                    r["verdict"],
                    r["cfg"],
                    bool(r["frame"]["frame_match"]),
                    r["mutations"],
                    r["bytes"],
                    r["target_insns"],
                    r["compiled_insns"],
                    r["categories"],
                ]
                for r in sink
            ]
        ),
        **row,
    }


def bench_cfg_blocks() -> dict[str, Any]:
    """Compare two 512-block graphs with repeated tied candidates.

    One timed sample repeats the comparison 200 times over byte-varying
    pairs: a single pair repeated whole-run (measured ~118 ms first call
    vs ~7 ms warm) times a memoized relative only for identical bytes, so
    fresh inputs keep every operation on the cold path actually claimed.
    """
    from rebrew.binary.cfg_ged import cfg_similarity

    base_target = bytes.fromhex("85 c0 74 02 40 48") * 256 + b"\xc3"
    base_candidate = bytes.fromhex("85 c9 75 02 41 49") * 256 + b"\xc3"
    rng = random.Random(4242)
    pairs: list[tuple[bytes, bytes]] = []
    for _ in range(200):
        t = bytearray(base_target)
        c = bytearray(base_candidate)
        t[rng.randrange(len(t) - 1)] ^= 1
        c[rng.randrange(len(c) - 1)] ^= 1
        pairs.append((bytes(t), bytes(c)))

    sink: list[Any] = []

    def run() -> None:
        for t, c in pairs:
            sink.append(cfg_similarity(t, c))

    repeat = _samples(5)
    row = measure(run, repeat=repeat)
    # Every timed run (warm-up + 5 samples), not only the last: a shortcut
    # serving the first result and returning early later would still pass a
    # last-only check while timing nothing.
    assert len(sink) == 200 * (repeat + 1), "every timed run must repeat the comparison"
    assert all(entry["matched_blocks"] >= 500 for entry in sink), sink[:1]
    # Pin exact scores: a canned ``matched_blocks=999`` dict passes the
    # count checks above while timing no comparison. Digest over the
    # warm-up run's 200 results; every timed run must repeat it.
    import hashlib
    import json as _json

    def _digest(chunk: list[Any]) -> str:
        blob = _json.dumps(
            [(e["overall"], e["matched_blocks"], e["node_sim"], e["edge_sim"]) for e in chunk]
        ).encode()
        return hashlib.sha256(blob).hexdigest()

    _expected_cfg = "c1d24c4475de8fa31339abf0e2371793f552b93336b992b694a3f7ed5b28340f"
    for run_index in range(repeat + 1):
        chunk = sink[run_index * 200 : (run_index + 1) * 200]
        assert _digest(chunk) == _expected_cfg, (
            f"cfg_blocks timed run {run_index} returned wrong scores"
        )
    return {"ops": len(pairs), "output_sha256": _expected_cfg, **row}


def bench_signature_search() -> dict[str, Any]:
    """Rank signatures across 192 fixed 32-byte spans of the worker fixture."""
    from rebrew.compare.similar import find_similar
    from rebrew.config import ProjectConfig

    binary = _FIXTURE.parent / "coverage" / "reloc-worker-reference.exe"
    rows = [{"va": 0x401000 + i * 32, "size": 32, "name": f"row{i}"} for i in range(192)]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "function_structure.json").write_text(json.dumps(rows), encoding="utf-8")
        cfg = ProjectConfig(
            root=root,
            reversed_dir=root,
            target_binary=binary,
            target_name="SERVER",
            arch="x86_32",
            module="SERVER",
        )
        sink: list[Any] = []

        def reset_signature_search() -> None:
            from rebrew.catalog.loaders import clear_structure_json_cache
            from rebrew.formats.binary_loader import clear_binary_cache

            clear_binary_cache()
            clear_structure_json_cache()

        repeat = _samples(41)
        row = measure(
            lambda: sink.append(find_similar(cfg, 0x401000)),
            repeat=repeat,
            reset=reset_signature_search,
        )
        # Every timed run (warm-up + 41 samples) must return ranked rows: a
        # last-only check lets an early-return shortcut pass as a speedup.
        assert len(sink) == repeat + 1, "every timed run must repeat the search"
        # A 1-row shortcut passes ``all(sink)`` (non-empty list) while timing
        # no ranking. Require the full per-run row count, not truthiness.
        assert all(len(result) == 10 for result in sink), (
            "find_similar returned a truncated ranking on a timed run"
        )
        # Row count alone passes a canned 10-row ranking that never opens
        # the binary (measured: ~3µs vs ~4ms real). Pin the ranking this
        # fixed fixture decides on every run, after timing, at 5dp: score
        # floats drift 1ulp across BLAS builds, so a 6dp pin fails an
        # unchanged build while a wrong ranking still differs far beyond.
        expected_ranking = [
            ("0x00401700", "row56", 32, 90.82483),
            ("0x00401980", "row76", 32, 87.5),
            ("0x004021e0", "row143", 32, 85.35534),
            ("0x00401860", "row67", 32, 80.61862),
            ("0x00401120", "row9", 32, 77.64014),
            ("0x00401680", "row52", 32, 76.65009),
            ("0x004020a0", "row133", 32, 76.52069),
            ("0x00401900", "row72", 32, 76.04102),
            ("0x00401340", "row26", 32, 74.51452),
            ("0x00401940", "row74", 32, 74.48011),
        ]
        for result in sink:
            ranking = [(r["va"], r["name"], r["size"], round(r["score"], 5)) for r in result]
            assert ranking == expected_ranking, "find_similar returned a wrong ranking"
        return {"ops": len(rows), "output_sha256": _output_sha256(expected_ranking), **row}


def bench_binary_similarity() -> dict[str, Any]:
    """score_matrix over a 600x600 synthetic signature set."""
    import numpy as np

    from rebrew.binary.similarity import score_matrix

    rng = np.random.default_rng(7)
    vocab = [f"op{i}" for i in range(120)]
    sigs_a: list[dict[str, Any]] = []
    sigs_b: list[dict[str, Any]] = []
    for _ in range(600):
        for bucket in (sigs_a, sigs_b):
            hist = {m: int(rng.integers(0, 4)) for m in rng.choice(vocab, size=20, replace=False)}
            bucket.append(
                {
                    "histogram": hist,
                    "calls": int(rng.integers(0, 10)),
                    "branches": int(rng.integers(0, 10)),
                }
            )

    sink: list[Any] = []

    def run() -> None:
        sink.append(score_matrix(sigs_a, sigs_b))

    repeat = _samples(5)
    row = measure(run, repeat=repeat)
    # A zero/constant matrix has the right shape while timing no scoring.
    # Require non-trivial values on every timed run (warm-up + 5 samples).
    # Shape is pinned here, outside the window: an assert inside ``run``
    # charged harness checking to every timed sample.
    assert len(sink) == repeat + 1, "every timed run must repeat the scoring"
    for m in sink:
        assert m.shape == (600, 600), "score_matrix returned wrong shape"
        assert float(m.max()) > 0 and float(m.mean()) > 1.0, "score_matrix returned no scores"
        assert len({round(float(v), 6) for v in m.ravel()[::997]}) > 10, (
            "score_matrix returned a constant matrix"
        )
        # Pin cells: a canned non-constant matrix passes the shape
        # and spread checks above while timing no scoring. Tolerance is
        # 1e-5, not 1e-6: BLAS builds drift cells by ~1ulp, so a tighter
        # pin fails an unchanged build; a canned matrix still misses.
        for _cell, _want in (
            (float(m[0, 0]), 28.230204),
            (float(m[0, 1]), 23.119371),
            (float(m[123, 456]), 35.854904),
            (float(m[599, 599]), 10.634892),
            (float(m.max()), 70.71247),
            (float(m.mean()), 24.654556),
        ):
            assert abs(_cell - _want) < 1e-5, f"score_matrix cell {_cell} != {_want}"
    # Pinning only ``sink[0]`` lets a timed-repeat shortcut serve one canned
    # cell set and read as a speedup: every repeat must reproduce the first
    # run's pinned cells (the absolute cell pin above ran on every run, but
    # the stored hash covered only the warm-up). The stored hash itself is
    # pinned absolute, not ``sink[0]``-derived: a shortcut serving the same
    # canned cells on every run (warm-up included) made the first run the
    # reference, hashed it, and read as a speedup over a real baseline
    # whose stored hash differed only by re-measurement. The four cells
    # above pin a few entries; this digest pins the sampled cell set
    # ``_binary_similarity_cells`` covers, so the baseline comparison
    # verdicts identical work even where those four cells coincide.
    _cells_hash = "8eedce5f5eb00a0f168b5639bd022d41e339764238f99de8dfa538eeb41f1f65"
    assert all(_output_sha256(_binary_similarity_cells(m)) == _cells_hash for m in sink), (
        "score_matrix timed run returned different cells"
    )
    return {
        "ops": 600 * 600,
        "output_sha256": _cells_hash,
        **row,
    }


def bench_ga_scoring() -> dict[str, Any]:
    """score_candidate on a realistic ~100-byte function vs 400 mutated candidates.

    The candidate bytes are single-byte-flipped copies of the target so the
    scorer does real disassembly + normalization work (the identical-bytes
    fast path would measure nothing).
    """
    from rebrew.matcher.scoring import score_candidate

    # Hand-assembled x86-32: ebp frame, 0x20 locals, a counting loop with a
    # memory operand, and a call-like structure, representative of GA targets.
    body = bytes.fromhex(
        "55 8b ec 83 ec 20 56 57 "  # push ebp; mov ebp,esp; sub esp,0x20; push esi; push edi
        "b9 10 00 00 00 "  # mov ecx, 0x10
        "01 4d fc 49 75 fa "  # loop: add [ebp-4],ecx; dec ecx; jnz loop
        "8b 45 fc 03 45 08 89 45 f8 "  # mov eax,[ebp-4]; add eax,[ebp+8]; mov [ebp-8],eax
        "c1 e0 02 89 45 f4 "  # shl eax,2; mov [ebp-0xc],eax
        "5f 5e c9 c3"  # pop edi; pop esi; leave; ret
    )
    target = body * 4  # ~120 bytes, realistic size
    import random

    rng = random.Random(7)
    candidates: list[bytes] = []
    for _ in range(400):
        c = bytearray(target)
        for _ in range(3):
            c[rng.randrange(len(c))] = rng.randrange(256)
        candidates.append(bytes(c))

    sink: list[Any] = []

    def run() -> None:
        for c in candidates:
            sink.append(score_candidate(target, c))

    repeat = _samples(5)
    row = measure(run, repeat=repeat)
    assert len(sink) == len(candidates) * (repeat + 1)
    # Every candidate in every timed run must score: a constant-score
    # shortcut (same score regardless of input) passes a bare ``> 0``
    # predicate. Require the real spread across candidates.
    assert all(s.byte_score > 0 or s.mnemonic_score > 0 for s in sink)
    # Per timed run, not pooled over the sink: pooled distinct values are
    # satisfied by the untimed warm-up alone while every timed run returns
    # one constant score.
    for run_index in range(1, repeat + 1):
        chunk = sink[run_index * len(candidates) : (run_index + 1) * len(candidates)]
        assert len({s.byte_score for s in chunk}) >= 3, (
            f"byte_score is constant in timed run {run_index}"
        )
        assert len({round(s.mnemonic_score, 9) for s in chunk}) >= 3, (
            f"mnemonic_score is constant in timed run {run_index}"
        )
    # Pin exact first-run scores: canned varying scores pass the spread
    # checks above while timing no scoring. Digest over (byte_score,
    # mnemonic_score, length_diff) of the warm-up run's 400 candidates.
    import hashlib
    import json as _json

    def _ga_digest(chunk: list[Any]) -> str:
        blob = _json.dumps(
            [(s.byte_score, round(s.mnemonic_score, 9), s.length_diff) for s in chunk]
        ).encode()
        return hashlib.sha256(blob).hexdigest()

    _expected_ga = "9b9a71751586cd1e711f96c599be3c375c4cf01f5f01d9f95f46fbc17df25bf9"
    for run_index in range(repeat + 1):
        chunk = sink[run_index * len(candidates) : (run_index + 1) * len(candidates)]
        assert _ga_digest(chunk) == _expected_ga, (
            f"ga_scoring timed run {run_index} returned wrong scores"
        )
    return {"ops": len(candidates), "output_sha256": _expected_ga, **row}


# ---------------------------------------------------------------------------
# Follow-on pass workloads (project scale)
# ---------------------------------------------------------------------------

_REAL_BODY = bytes.fromhex(
    "55 8b ec 83 ec 20 56 57 "
    "b9 10 00 00 00 "
    "01 4d fc 49 75 fa "
    "8b 45 fc 03 45 08 89 45 f8 "
    "c1 e0 02 89 45 f4 "
    "5f 5e c9 c3"
)


def bench_parse_tree() -> dict[str, Any]:
    """read_source_bindings + metadata merge over a 1000-function tree."""
    from rebrew.metadata.bindings import read_source_bindings

    count = _sized(1000)
    blocks = []
    for i in range(count):
        va = 0x10001000 + i * 0x100
        blocks.append(f"/* ADDRESS: SERVER 0x{va:x} */\nint f_{i}(int a) {{ return a; }}\n\n")
    with tempfile.TemporaryDirectory() as d:
        meta_dir = Path(d)
        src = meta_dir / "tree.c"
        src.write_text("".join(blocks), encoding="utf-8")
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            meta_dir,
            {
                ("SERVER", 0x10001000 + i * 0x100): {"status": "STUB", "size": 64}
                for i in range(count)
            },
        )

        sink: list[list[tuple[str, int]]] = []

        def run() -> None:
            # Sink only; full names/addresses compare runs after timing.
            anns = read_source_bindings(src, metadata_dir=meta_dir)
            sink.append([(a.name, a.va) for a in anns])

        repeat = _samples(5)
        row = measure(run, repeat=repeat, reset=_clear_parse_caches)
        # Full names and addresses, not only the count: 1000 placeholder
        # bindings would pass ``len == 1000`` while timing no parse/merge.
        expected = [(f"f_{i}", 0x10001000 + i * 0x100) for i in range(count)]
        assert len(sink) == repeat + 1, "every timed run must parse the tree"
        assert all(seen == expected for seen in sink), "parse tree returned wrong bindings"
        return {"ops": count, "output_sha256": _output_sha256(expected), **row}


def bench_diff_structural() -> dict[str, Any]:
    """diff_functions + structural_similarity over 200 realistic pairs.

    Cold per sample: ``structural_similarity`` runs register-aware, so
    ``measure``'s warm-up fills the register-mask LRU and every timed
    sample would hit it (detail-disasm per instruction skipped) while
    claiming the full diff work. The reset drops that LRU before each
    timed sample, as the other cold benches drop their memos.
    """
    from rebrew.matcher.scoring import (
        clear_register_mask_cache,
        diff_functions,
        structural_similarity,
    )

    target = _REAL_BODY * 4
    rng = random.Random(11)
    candidates: list[bytes] = []
    for _ in range(200):
        c = bytearray(target)
        for _ in range(3):
            c[rng.randrange(len(c))] = rng.randrange(256)
        candidates.append(bytes(c))

    sink: list[Any] = []

    def run() -> None:
        for c in candidates:
            sink.append(diff_functions(target, c, None, as_dict=True))
            sink.append(structural_similarity(target, c))

    repeat = _samples(5)
    row = measure(run, repeat=repeat, reset=clear_register_mask_cache)
    assert len(sink) == 2 * len(candidates) * (repeat + 1)
    # Pin every run to absolute expected totals/ratios, not the first
    # run: comparing repeats to the warm-up's own output passed a
    # shortcut that returns canned totals on *every* run (warm-up
    # included), because the canned shape was the reference. The pin
    # below is measured from the real scorer on this seeded input.
    # Re-pinned: stored structural ratios now floor
    # (``floor_places``, 71b0461c5) instead of rounding to nearest --
    # a semantics change, not drift. Cross-checked: rounding the same
    # ratios reproduces the previous pin 0b1232... bit-exact.
    _expected_diff = "837a07b3b56284101c10d7f2cefb3eea2248f152456be3cf58569ac80692d3e1"
    for run_index in range(repeat + 1):
        chunk = sink[run_index * 2 * len(candidates) : (run_index + 1) * 2 * len(candidates)]
        assert _output_sha256(_diff_structural_canonical(chunk)) == _expected_diff, (
            f"diff_structural timed run {run_index} returned wrong totals/ratios"
        )
    return {
        "ops": len(candidates),
        "output_sha256": _expected_diff,
        **row,
    }


def bench_registry_build() -> dict[str, Any]:
    """load_function_structure + build_function_registry over 2000 entries."""
    import json as _json

    from rebrew.catalog.loaders import clear_structure_json_cache, load_function_structure
    from rebrew.catalog.registry import build_function_registry

    count = _sized(2000)
    rows = [{"va": 0x401000 + i * 16, "size": 32 + i % 16, "name": f"f_{i}"} for i in range(count)]
    with tempfile.TemporaryDirectory() as d:
        fl = Path(d) / "function_structure.json"
        fl.write_text(_json.dumps(rows), encoding="utf-8")

        sink: list[Any] = []

        def run() -> None:
            funcs = [
                {"va": e.va, "size": e.size, "name": e.name} for e in load_function_structure(fl)
            ]
            sink.append(build_function_registry(funcs, None))

        repeat = _samples(5)
        row = measure(run, repeat=repeat, reset=clear_structure_json_cache)
        # Exact content, not only size: a right-sized registry of
        # placeholder entries passes ``len == 2000`` while timing no
        # registry build. Compare every entry's name and canonical size
        # (derived from the fixture rows) on every run, after timing.
        assert len(sink) == repeat + 1, "every timed run must build the registry"
        assert all(len(reg) == count for reg in sink), (
            f"registry holds wrong number of entries, want {count}"
        )
        for reg in sink:
            assert all(
                reg[entry["va"]]["list_name"] == entry["name"]
                and reg[entry["va"]]["canonical_size"] == entry["size"]
                for entry in rows
            ), "registry entries lost names or sizes on a timed run"
        return {"ops": count, "output_sha256": _output_sha256(rows), **row}


def bench_status_aggregation() -> dict[str, Any]:
    """collect_status over a synthetic 500-function project (no verify cache).

    Cold per sample: the reset drops parse, anchor, source-text, metadata,
    and metadata-index memos, so each sample re-reads and re-parses like a
    fresh `rebrew status` process (recorded figures before this reset timed
    five warm runs and read lower).
    """
    from rebrew.config import ProjectConfig
    from rebrew.status import collect_status

    count = _sized(500)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        _write_project_config(root)
        src_dir = root / "src" / "SERVER"
        src_dir.mkdir(parents=True)
        rows: list[dict[str, object]] = []
        for i in range(count):
            va = 0x10001000 + i * 0x100
            rows.append({"va": va, "size": 64, "name": f"f_{i}"})
            (src_dir / f"f_{i}.c").write_text(
                f"/* ADDRESS: SERVER 0x{va:x} */\nvoid f_{i}(void) {{}}\n", encoding="utf-8"
            )
        import json as _json2

        (src_dir / "function_structure.json").write_text(_json2.dumps(rows), encoding="utf-8")
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            root,
            {
                ("SERVER", 0x10001000 + i * 0x100): {"status": "STUB", "size": 64}
                for i in range(count)
            },
        )
        cfg = ProjectConfig(
            target_name="SERVER",
            target_binary=root / "nope.exe",
            arch="x86_32",
            root=root,
            reversed_dir=src_dir,
            module="SERVER",
            source_ext=".c",
        )

        sink: list[Any] = []

        def run() -> None:
            sink.append(collect_status(cfg))

        repeat = _samples(5)
        row = measure(run, repeat=repeat, reset=_clear_parse_caches)
        # Exact content, not only the total: a fabricated report with
        # total 500 and no aggregation passes ``total == 500`` while
        # timing nothing. Pin every field this fixture decides (500 STUB
        # functions in 500 files, all covered, 64 bytes each unmatched in
        # the SERVER module) on every run, after timing: the byte and
        # module fields are aggregation output of the same weight as the
        # counts, so leaving them unpinned let a totals-only shortcut
        # stand in for the aggregation.
        expected_status = (
            count,
            count,
            count,
            {"STUB": count},
            {"SERVER": {"STUB": count}},
            {"STUB": count * 64},
            count * 64,
        )

        def _status_pin(report: Any) -> tuple[Any, ...]:
            return (
                report.total_functions,
                report.covered_functions,
                report.source_files,
                report.status_counts,
                report.module_status,
                report.status_bytes,
                report.unmatched_bytes,
            )

        assert len(sink) == repeat + 1, "every timed run must aggregate the status"
        assert all(_status_pin(report) == expected_status for report in sink), (
            "status aggregation returned wrong content on a timed run"
        )
        return {"ops": count, "output_sha256": _output_sha256(list(expected_status)), **row}


def bench_compile_cache() -> dict[str, Any]:
    """CompileCache put + get round-trip over 1000 entries."""
    from rebrew.compiler.cache import CompileCache

    count = _sized(1000)
    with tempfile.TemporaryDirectory() as d:
        cc = CompileCache(Path(d) / "cache")
        try:
            keys = [f"k{i}" for i in range(count)]
            blobs = [f"obj{i}".encode() * 32 for i in range(count)]
            for k, b in zip(keys, blobs, strict=True):
                cc.put(k, b)
            # A disabled store (``_cache is None``) makes every ``get``
            # a miss returning ``None``; the exact-bytes check below
            # already fails that, but name the cause: what ran was an
            # empty dict lookup, not a cache read, and the figure would
            # have read as a cache speedup.
            assert cc.hits == 0 and cc.misses == 0, (cc.hits, cc.misses)

            sink: list[Any] = []

            def run() -> None:
                sink.extend(cc.get(k) for k in keys)

            repeat = _samples(5)
            row = measure(run, repeat=repeat)
            # Exact bytes, not only presence: a ``get`` returning a
            # constant/truncated blob would pass ``is not None`` while
            # timing no cache read. Every timed ``get`` must be a hit:
            # a store that silently disabled itself returns ``None``
            # per miss and the bytes check fails; a store serving from
            # an in-process memo instead of disk would also pass bytes,
            # so require the disk hit counter to account for all gets.
            assert sink == blobs * (repeat + 1), "compile cache returned wrong bytes"
            assert cc.hits == len(keys) * (repeat + 1) and cc.misses == 0, (
                f"compile cache hits={cc.hits} misses={cc.misses}; "
                "timed gets must all read the disk store"
            )
            # ``sink == blobs * 6`` above is positional over the whole sink;
            # pin each run's slice too so a repeat drifting one key's blob
            # fails named as a timed repeat.
            for run_index in range(repeat + 1):
                chunk = sink[run_index * len(keys) : (run_index + 1) * len(keys)]
                assert chunk == blobs, f"compile cache timed run {run_index} returned wrong bytes"
            return {
                "ops": len(keys),
                "output_sha256": _output_sha256([b.hex() for b in blobs]),
                **row,
            }
        finally:
            cc.close()


def bench_verify_cached() -> dict[str, Any]:
    """The incremental verify cache-hit check over 500 sources (source hash +
    header fingerprint — the per-entry cost of an incremental `rebrew verify`).

    Each source includes one distinct header, so the header-fingerprint path
    does its dependency walk instead of the no-dependencies fast path a
    headerless source takes. The reset drops the source memo and the
    include-closure memo before every timed sample: with only the source
    memo dropped, samples decayed across repeats (0.47s, 0.11s, 0.066s in
    one run) as closure hits replaced scans, so the median timed memo
    hits, not the fingerprint work this bench exists to price. Fixture
    files are backdated past the racy-stat window for the same reason:
    inside it the directory index never caches, so the first timed
    sample rebuilt it per lookup (0.59s) while later samples hit the
    aged index (0.12s) — a decay no reset can remove.
    """
    from rebrew.compiler.cache import clear_include_closure_memo
    from rebrew.config import ProjectConfig
    from rebrew.verify.hash import clear_source_memo, entry_headers_fp, source_hash

    def reset() -> None:
        clear_source_memo()
        clear_include_closure_memo()

    count = _sized(500)
    with tempfile.TemporaryDirectory() as d:
        src_dir = Path(d) / "src"
        src_dir.mkdir()
        paths: list[Path] = []
        for i in range(count):
            (src_dir / f"h_{i}.h").write_text(f"int g_{i};\n", encoding="utf-8")
            p = src_dir / f"f_{i}.c"
            p.write_text(
                f'#include "h_{i}.h"\n'
                f"/* ADDRESS: SERVER 0x{0x10001000 + i * 0x100:x} */\n"
                f"int f_{i}(void) {{ return g_{i}; }}\n",
                encoding="utf-8",
            )
            paths.append(p)
        # Backdate past the 2s racy-stat window (see docstring): aged
        # stats let the directory index cache, so cleared samples time
        # the same cold scan instead of decaying as the window lapses.
        aged_ns = time.time_ns() - 3_000_000_000
        for fixture_path in (*paths, *(src_dir / f"h_{i}.h" for i in range(count)), src_dir):
            os.utime(fixture_path, ns=(aged_ns, aged_ns))
        cfg = ProjectConfig(root=Path(d), compiler_includes=src_dir)

        sink: list[str] = []

        def run() -> None:
            for p in paths:
                sink.append(source_hash(p))
                sink.append(entry_headers_fp(cfg, p, "/O2"))

        repeat = _samples(5)
        row = measure(run, repeat=repeat, reset=reset)
        # Distinct per source, not merely non-empty: 500 copies of one hash
        # would pass ``all(sink)`` while every source after the first went
        # unread. Each run appends source hash then header fingerprint.
        # Every run (warm-up + 5 timed), not only the last: a shortcut
        # serving distinct hashes once then a constant would still pass a
        # last-run-only check while timing nothing.
        assert len(sink) == len(paths) * 2 * (repeat + 1), "every timed run must hash every source"
        assert all(sink), "verify_cached results must be non-empty hashes"
        for run_index in range(repeat + 1):
            start = run_index * len(paths) * 2
            run_hashes = sink[start : start + len(paths) * 2 : 2]
            assert len(set(run_hashes)) == len(paths), (
                f"verify_cached timed run {run_index} must hash distinct sources"
            )
        # Distinctness alone passes canned per-name strings that never read
        # a file (measured: ~0.1ms vs ~75ms real). Recompute each source
        # hash independently from the bytes and require it on every run.
        expected_hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
        expected_fps = [entry_headers_fp(cfg, p, "/O2") for p in paths]
        assert all(expected_fps) and len(set(expected_fps)) == len(paths), (
            "verify_cached header fingerprints must be non-empty and distinct per source"
        )
        for run_index in range(repeat + 1):
            start = run_index * len(paths) * 2
            run_hashes = sink[start : start + len(paths) * 2 : 2]
            run_fps = sink[start + 1 : start + len(paths) * 2 : 2]
            assert run_hashes == expected_hashes, (
                f"verify_cached timed run {run_index} hashed wrong source bytes"
            )
            # The header half was checked only for truthiness/distinctness
            # on the running thread's own memo: a constant-or-canned
            # fingerprint (skipping the include walk) timed as a speedup
            # and never entered the stored output hash. Pin it exactly,
            # recomputed outside the window like the source hashes.
            assert run_fps == expected_fps, (
                f"verify_cached timed run {run_index} returned wrong header fingerprints"
            )
        return {
            "ops": len(paths),
            "output_sha256": _output_sha256([expected_hashes, expected_fps]),
            **row,
        }


def bench_mutation_apply() -> dict[str, Any]:
    """mutate_code over a realistic function (the GA's per-candidate cost).

    The reset drops the AST parse memo before every timed sample, as the
    other cold benches do: without it every sample replays the warm-up's
    memoized trees for the unchanged seed body, so a parse-cost change
    between samples cannot appear in the verdict.
    """
    import random

    from rebrew.matcher.ast_engine import clear_parse_tree_memo
    from rebrew.matcher.mutator import mutate_code

    src = (
        "int add(int a, int b) {\n"
        "    int s = 0;\n"
        "    for (int i = 0; i < 10; i++) {\n"
        "        s += a * i + b;\n"
        "    }\n"
        "    return s;\n"
        "}\n"
    )

    sink: list[str] = []

    def run() -> None:
        rng = random.Random(42)
        for _ in range(200):
            sink.append(mutate_code(src, rng))

    # Cold per sample: the seeded run repeats identical source and
    # mutated texts, so the parse-tree memo warm-up fills would serve
    # every timed parse as a hit while the GA's per-candidate cost
    # parses each candidate's evolved body cold.
    repeat = _samples(5)
    row = measure(run, repeat=repeat, reset=clear_parse_tree_memo)
    assert len(sink) == 200 * (repeat + 1)
    # Every timed run (warm-up + 5 samples) must mutate: ``any`` over the
    # whole sink passes if only the warm-up mutated and timed runs returned
    # the source unchanged. Require a mutated majority per run and distinct
    # outputs overall (a constant-input shortcut repeats one output).
    for run_index in range(repeat + 1):
        chunk = sink[run_index * 200 : (run_index + 1) * 200]
        assert sum(1 for out in chunk if out != src) > 100, (
            f"mutation_apply timed run {run_index} returned the source unchanged"
        )
    # Per timed run: pooled distinct outputs are satisfied by the warm-up
    # alone while timed runs repeat one output.
    for run_index in range(1, repeat + 1):
        chunk = sink[run_index * 200 : (run_index + 1) * 200]
        assert len(set(chunk)) > 10, f"mutate_code outputs are constant in timed run {run_index}"
    # Pin exact outputs: canned distinct strings pass the count checks
    # above while timing no mutation. Digest over the seeded run.
    import hashlib

    _expected_mut = "2459927b889a14daa2d39761083aba97dea1c61ee4efe03e75b5304399b821b6"
    for run_index in range(repeat + 1):
        chunk = sink[run_index * 200 : (run_index + 1) * 200]
        assert hashlib.sha256("\n".join(chunk).encode()).hexdigest() == _expected_mut, (
            f"mutation_apply timed run {run_index} returned wrong outputs"
        )
    return {"ops": 200, "output_sha256": _expected_mut, **row}


def _binding_tree(data_count: int, anchors: bool) -> dict[str, Any]:
    """Scan 100 sources against small or large unrelated metadata inventories."""
    from rebrew.metadata.bindings import read_source_bindings
    from rebrew.metadata.data import save_data_metadata
    from rebrew.metadata.functions import save_metadata

    count = _sized(100)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        _write_project_config(root)
        paths = []
        functions = {}
        data = {}
        for i in range(count):
            path = root / f"f{i}.c"
            prefix = f"/* ADDRESS: SERVER 0x{0x10001000 + i * 64:x} */\n" if anchors else ""
            global_prefix = f"/* ADDRESS: SERVER 0x{0x10080000 + i * 4:x} */\n" if anchors else ""
            path.write_text(
                prefix
                + f"int f{i}(int x) {{ return x + {i}; }}\n"
                + global_prefix
                + f"int g{i} = {i};\n",
                encoding="utf-8",
            )
            paths.append(path)
            functions["SERVER", 0x10001000 + i * 64] = {
                "file": path.name,
                "name": f"f{i}",
                "symbol": f"_f{i}",
                "kind": "FUNCTION",
                "size": 16,
                "status": "STUB",
            }
        for i in range(_sized(data_count)):
            data["SERVER", 0x10080000 + i * 4] = {
                "file": f"f{i}.c" if i < count else "pool.c",
                "name": f"g{i}",
                "kind": "DATA",
                "size": 4,
                "type": "int",
                "section": ".data",
            }
        save_metadata(root, functions)
        save_data_metadata(root, data, expected_hash=None)

        sink: list[tuple[int, str, frozenset[str]]] = []

        def scan() -> None:
            for path in paths:
                # Sink VA, name and kind; checks run after timing (below).
                # ``len([b])`` sank nothing reached by the asserts or the
                # stored hash, so a timed repeat binding the right names
                # at wrong VAs read as a speedup over work it never proved.
                for b in read_source_bindings(path, metadata_dir=root):
                    sink.append((b.va, b.name, frozenset({b.kind})))

        repeat = _samples(7)
        row = measure(scan, repeat=repeat, reset=_clear_parse_caches)
        # Two bindings per path (FUNCTION + DATA), first name = stem.
        assert len(sink) == len(paths) * 2 * (repeat + 1), "every timed run must bind every source"
        for i, path in enumerate(paths):
            for run_index in range(repeat + 1):
                base = run_index * len(paths) * 2 + i * 2
                first, second = sink[base], sink[base + 1]
                # Pin VA beside name/kind on every run: name-only checks
                # pass a repeat binding every source at a wrong VA (the
                # anchor/metadata lookup this workload prices), and the
                # stored hash must cover the VAs or later baselines
                # compare timings of different bindings as one workload.
                assert first == (0x10001000 + i * 64, path.stem, frozenset({"FUNCTION"})), sink[
                    base
                ]
                assert second == (0x10080000 + i * 4, f"g{i}", frozenset({"DATA"})), sink[base + 1]
        # Hashing only the warm-up slice let a timed repeat bind the right
        # shape but a drifting VA past the per-run pin only if the pin
        # loosened; pin every run's slice to the first run's hash so the
        # stored proof covers the timed repeats, not only the warm-up.
        # Pin that hash absolutely, not from this run's own first slice:
        # a shortcut serving the same canned bindings on every run
        # (warm-up included) made the first run the reference, hashed it,
        # and read as a speedup over a real baseline whose stored hash
        # differed only by re-measurement. The sequence below is the
        # fixture-decided output (VA, name, kind per path, FUNCTION then
        # DATA), independent of the sink.
        _expected_bindings = [
            binding
            for i, path in enumerate(paths)
            for binding in (
                (0x10001000 + i * 64, path.stem, frozenset({"FUNCTION"})),
                (0x10080000 + i * 4, f"g{i}", frozenset({"DATA"})),
            )
        ]
        _run_hash = _output_sha256(_expected_bindings)
        _run_len = len(paths) * 2
        assert all(
            _output_sha256(sink[k * _run_len : (k + 1) * _run_len]) == _run_hash
            for k in range(repeat + 1)
        ), "binding timed run output differs from the fixture-decided bindings"
        return {"ops": len(paths), "output_sha256": _run_hash, **row}


def bench_bindings_small() -> dict[str, Any]:
    """Cold-per-sample source scan with anchors, 100 functions and 200 data rows."""
    return _binding_tree(200, True)


def bench_bindings_large() -> dict[str, Any]:
    """Cold-per-sample source scan with anchors, 100 functions and 2000 data rows."""
    return _binding_tree(2000, True)


def bench_bindings_metadata_only() -> dict[str, Any]:
    """Cold-per-sample source scan without anchors, 100 functions and 2000 data rows."""
    return _binding_tree(2000, False)


def bench_source_purposes() -> dict[str, Any]:
    """Repeated immutable source-purpose reads from a 200-definition document."""
    from rebrew.metadata.source_provenance import (
        AssemblyProvenance,
        SourceFilePurpose,
        clear_source_read_cache,
        load_source_files,
        replace_source_metadata,
    )

    count, repeat = _sized(100), _samples(7)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        _write_project_config(root)
        definitions = [
            AssemblyProvenance(f"f{i}.c", f"f{i}", "SERVER", "a" * 64, "Reviewed original assembly")
            for i in range(2 * count)
        ]
        purpose_count = _sized(20)
        purposes = [
            SourceFilePurpose(f"support{i}.c", "SERVER", "link support")
            for i in range(purpose_count)
        ]
        replace_source_metadata(root, definitions, purposes, expected_hash=None)

        sink: list[Any] = []

        def read() -> None:
            for _ in range(count):
                clear_source_read_cache()
                sink.append(load_source_files(root))

        row = measure(read, repeat=repeat)
        # Exact content, not only the count: 20 placeholder purposes pass
        # ``len == 20`` while timing no store read. Compare file, module
        # and purpose of every entry on every read, after timing.
        expected = [(f"support{i}.c", "SERVER", "link support") for i in range(purpose_count)]
        assert len(sink) == count * (repeat + 1), "every timed run must read the purposes"
        assert all([(p.file, p.module, p.purpose) for p in got] == expected for got in sink), (
            "source purposes returned wrong rows on a timed run"
        )
        return {"ops": count, "output_sha256": _output_sha256(expected), **row}


_BENCHES: dict[str, Callable[[], dict[str, Any]]] = {
    "source_purposes": bench_source_purposes,
    "bindings_small": bench_bindings_small,
    "bindings_large": bench_bindings_large,
    "bindings_metadata_only": bench_bindings_metadata_only,
    "annotation_parsing": bench_annotation_parsing,
    "metadata_load": bench_metadata_load,
    "catalog_grid": bench_catalog_grid,
    "verify_cache": bench_verify_cache,
    "near_diag": bench_near_diag,
    "cfg_blocks": bench_cfg_blocks,
    "signature_search": bench_signature_search,
    "binary_similarity": bench_binary_similarity,
    "ga_scoring": bench_ga_scoring,
    # Follow-on pass workloads (project scale).
    "parse_tree": bench_parse_tree,
    "diff_structural": bench_diff_structural,
    "registry_build": bench_registry_build,
    "status_aggregation": bench_status_aggregation,
    "compile_cache": bench_compile_cache,
    "verify_cached": bench_verify_cached,
    "mutation_apply": bench_mutation_apply,
}


def _check_workload_labels(name: str, row: dict[str, Any]) -> None:
    """Refuse a row whose cache/workload labels no runner emits.

    ``cache_state`` is the stored claim of which work a sample did
    (cold memo-miss vs warm repeat); a baseline carrying it edited,
    emptied, or retyped still verdicted against the current run's
    claim, comparing different work as the same workload. Runners
    that label it always emit ``cold:``/``warm:``-prefixed text, and
    ``dimensions``/``inputs`` always a non-empty mapping; rows
    carrying neither field (bench_hotpaths) are untouched.

    A non-dict row names no workload at all: ``"cache_state" in row``
    on an int raised ``TypeError`` out of the validators (exit 1
    traceback, not the refusal ``parser.error`` callers surface), so
    refuse it here as the ``ValueError`` every other malformed row
    raises.
    """
    if not isinstance(row, dict):
        raise ValueError(
            f"{name}: workload row is not an object ({row!r});"
            " refusing to verdict a row that states no work"
        )
    if "cache_state" in row:
        state = row["cache_state"]
        if not isinstance(state, str) or not state.startswith(("cold:", "warm:")):
            raise ValueError(
                f"{name}: cache_state {state!r} is not a cold:/warm: claim;"
                " refusing to verdict a row whose timed work is unstated"
            )
    for label in ("dimensions", "inputs"):
        if label in row and (not isinstance(row[label], dict) or not row[label]):
            raise ValueError(
                f"{name}: {label} {row[label]!r} is not a non-empty mapping;"
                " refusing a workload that states no work"
            )


def validate_current_rows(
    results: dict[str, Any],
    *,
    rows: dict[str, Any],
    outputs: dict[str, Any] | None = None,
    require_timing: bool = False,
) -> None:
    """Refuse current rows that cannot verdict or become baselines.

    *rows* maps each workload name to ``(cpu_median, cpu_samples,
    wall_median, wall_samples)`` as stored by the calling runner. Raises
    ``ValueError`` when a figure is present but does not recompute its
    median: ``compare_verdict`` reads such a row as inconclusive, so a CPU
    regression hid behind exit 0 and the saved report poisoned later
    baselines. Timing fields absent entirely are refused (a timing-free
    row decides nothing and read as a pass through a compare that
    never stamped verdicts); a present field must be clean, carry
    at least ``MIN_COMPARE_SAMPLES`` samples, and pair CPU/wall counts
    equal — the same refusals ``validate_compare_baseline`` makes of a
    saved baseline, mirrored here so a short or unpaired current row
    cannot verdict ``inconclusive`` (exit 0) over a real regression nor
    become a baseline a later ``--compare`` refuses whole. A present CPU
    figure without its wall pair likewise decides nothing (the wall veto
    cannot run), so it is refused rather than left to read inconclusive.
    *outputs*, when given, maps each name to its pinned ``output_sha256``
    and is the case list: measured names must equal those keys, or a
    dropped/renamed scenario emits a short report a gate reads as a
    pass. *require_timing* names the refusal as "no timing samples"
    (runners pass it so an emptied ``measure`` result fails closed);
    without it the same absence still refuses as "no timing figures".

    A timed row must also carry usable reaped-child samples under one of
    the runner key spellings (``child_cpu_samples``,
    ``child_cpu_samples_seconds``, or nested ``child_cpu_ns.samples``),
    count-matched to its CPU samples and all zero — the same refusal
    ``validate_compare_baseline`` makes of a saved baseline, mirrored
    here. Without it the candidate side could move work off-process
    (a subprocess/compiler driver) unread: self CPU falls, wall stays
    flat or falls with the smaller self figure, and ``compare_verdict``
    credited a speedup over work no deciding clock saw. Rows without
    timing figures are refused before this child check applies.

    An empty *results* is refused: a run that measured no workload
    carries no verdict, and an emptied workload table used to pass
    every gate reading ``$?`` while timing nothing
    (``compare_exit_code([])`` now refuses too; this refuses earlier).
    """
    if not results:
        raise ValueError(
            "run measured no workloads; refusing an empty report a gate would read as a pass"
        )
    if outputs is not None and set(results) != set(outputs):
        raise ValueError(
            f"measured {sorted(results)} of pinned cases {sorted(outputs)};"
            " refusing a short or misnamed report (fewer results than cases)"
        )
    if set(rows) != set(results):
        raise ValueError(
            "current rows do not match measured workloads"
            f" ({sorted(set(results) - set(rows))} missing timing rows,"
            f" {sorted(set(rows) - set(results))} unexpected timing rows);"
            " refusing to report a rate a gate would read as a verdict"
        )
    for name, row in results.items():
        # Every timed row must carry output proof, pinned or not: a row
        # without ``output_sha256`` compared ``None`` against a baseline
        # that also lacked one and read as the same work (runners that
        # pass ``outputs=`` also pin the digest; runners that pass
        # ``outputs=None`` still owe the field here), so a workload
        # that stopped proving its output on both sides still verdicted.
        # Require the field regardless, as ``validate_compare_baseline``
        # does of saved rows.
        _check_workload_labels(name, row)
        if not row.get("output_sha256"):
            raise ValueError(f"{name}: workload carries no output_sha256 proof")
        if outputs is not None and row.get("output_sha256") != outputs.get(name):
            raise ValueError(f"{name}: workload carries no pinned output_sha256 proof")
        try:
            cpu_median, cpu_samples, wall_median, wall_samples = rows[name]
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"{name}: timing row is malformed ({rows[name]!r}); refusing to report a rate"
            ) from exc
        cpu_present = cpu_median is not None or cpu_samples is not None
        wall_present = wall_median is not None or wall_samples is not None
        if require_timing and not cpu_present and not wall_present:
            raise ValueError(
                f"{name}: workload carries no timing samples;"
                " refusing to report a rate-free row a gate would read as a pass"
            )
        if cpu_present != wall_present:
            raise ValueError(
                f"{name}: cpu/wall figures present unpaired"
                f" (cpu={cpu_median!r}, wall={wall_median!r});"
                " refusing to report a rate the wall veto cannot check"
            )
        if (
            isinstance(cpu_samples, list)
            and isinstance(wall_samples, list)
            and not _cpu_wall_paired(cpu_samples, wall_samples)
        ):
            raise ValueError(
                f"{name}: cpu/wall sample counts differ or wall < cpu"
                f" ({len(cpu_samples)} != {len(wall_samples)});"
                " refusing to report a rate"
            )
        if not cpu_present and not wall_present:
            raise ValueError(
                f"{name}: workload carries no timing figures;"
                " refusing to report a run that timed nothing as a pass"
            )
        for label, median, samples in (
            ("cpu", cpu_median, cpu_samples),
            ("wall", wall_median, wall_samples),
        ):
            if not _samples_recompute_median(median, samples):
                raise ValueError(
                    f"{name}: {label} samples do not recompute its median"
                    f" ({median!r}); refusing to report a rate"
                )
            if len(samples) < MIN_COMPARE_SAMPLES:
                raise ValueError(
                    f"{name}: {label} carries too few samples"
                    f" ({len(samples)} < {MIN_COMPARE_SAMPLES});"
                    " a median over fewer samples has no spread and cannot"
                    " verdict a change over noise; refusing to report a rate"
                )
        # Child work beside self CPU, as on the baseline side: a timed
        # row with no usable child samples cannot show its work stayed
        # in-process, and nonzero child samples are off-process work the
        # self figure cannot verdict. Rows without timing never reach
        # here (refused above); timed rows from every runner carry one
        # of these spellings (see the perf10 timing loops). A candidate
        # that hands work to children drops self CPU while the child
        # samples beside it carry the moved work, so crediting its self
        # median would read off-process work as a speedup.
        _child_samples = None
        for _key in ("child_cpu_samples", "child_cpu_samples_seconds"):
            if _key in row:
                _child_samples = row[_key]
                break
        if _child_samples is None and isinstance(row.get("child_cpu_ns"), dict):
            _child_samples = row["child_cpu_ns"].get("samples")
        if not isinstance(_child_samples, list) or any(
            not _child_sample_usable(s) for s in _child_samples
        ):
            raise ValueError(
                f"{name}: current row carries no usable child_cpu_samples;"
                " refusing to report a rate that cannot show work stayed in-process"
            )
        if isinstance(cpu_samples, list) and len(_child_samples) != len(cpu_samples):
            raise ValueError(
                f"{name}: child_cpu sample count differs from cpu samples"
                f" ({len(_child_samples)} != {len(cpu_samples)});"
                " refusing to report a rate"
            )
        if any(s > 0 for s in _child_samples):
            raise ValueError(
                f"{name}: current row samples carry reaped-child CPU"
                f" ({_child_samples!r}); refusing to verdict off-process work"
                " on the self-CPU figure"
            )
        # A stored child median beside usable samples must recompute
        # from them (``child_cpu_seconds`` in hotpaths rows,
        # ``child_cpu_ns.median`` in matcher rows): a hand-edited
        # median passed every refusal above while the samples read
        # clean, so a report could state child work its deciding
        # figure denies. Absent medians stay tolerated (older rows).
        _child_median: Any = None
        _child_median_label = ""
        if "child_cpu_seconds" in row:
            _child_median, _child_median_label = row["child_cpu_seconds"], "child_cpu_seconds"
        elif isinstance(row.get("child_cpu_ns"), dict) and "median" in row["child_cpu_ns"]:
            _child_median = row["child_cpu_ns"]["median"]
            _child_median_label = "child_cpu_ns.median"
        if _child_median_label and not _child_median_recomputes(_child_median, _child_samples):
            raise ValueError(
                f"{name}: {_child_median_label} {_child_median!r} does not recompute"
                f" from its samples ({_child_samples!r});"
                " refusing to report a rate over unverifiable child figures"
            )


def validate_compare_baseline(
    before: Any,
    *,
    fingerprint: str,
    workload_names: Any,
    rows: dict[str, Any],
    outputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Refuse a saved report that cannot verdict against this runner.

    Returns the saved workload rows. *rows* maps each saved workload name to
    ``(cpu_median, cpu_samples, wall_median, wall_samples)`` as stored by
    the calling runner, so each runner keeps its own JSON shape. Raises
    ``ValueError`` with the refusal reason; callers surface it as a usage
    error before timing anything, so a mismatched baseline costs no run
    and prints no speedup.
    """
    if not isinstance(before, dict):
        raise ValueError("comparison baseline is not a JSON object")
    if before.get("benchmark_sha256") != fingerprint:
        raise ValueError(
            "comparison requires the same benchmark runner"
            f" ({before.get('benchmark_sha256')!r} != {fingerprint!r});"
            " re-measure the baseline with this runner"
        )
    if before.get("build_mode") != BUILD_MODE:
        raise ValueError(
            "comparison requires the same build mode"
            f" ({before.get('build_mode')!r} != {BUILD_MODE!r}); re-measure the baseline"
            " in the current mode: a report without a build_mode label cannot be"
            " shown to be the shipped (standard) mode"
        )
    if before.get("clock") != CLOCK:
        raise ValueError(
            "comparison requires the same primary clock"
            f" ({before.get('clock')!r} != {CLOCK!r}); re-measure the baseline"
            " with this runner: a self-only clock and a child-counted clock"
            " time different widths of work, so their medians do not compare"
        )
    # ``True == 1`` would let a bool label verdict as the one-thread
    # budget: refuse a non-int label outright, as for sample figures.
    if (
        not isinstance(before.get("native_threads"), int)
        or isinstance(before.get("native_threads"), bool)
        or before.get("native_threads") != NATIVE_THREAD_BUDGET
    ):
        raise ValueError(
            f"comparison requires the same native thread count ({NATIVE_THREAD_BUDGET})"
            f" ({before.get('native_threads')!r} != {NATIVE_THREAD_BUDGET}); re-measure the baseline"
            " with this runner"
        )
    # Hash order is part of the work: under randomization, set/dict
    # iteration order differs per process and so does the cost of code
    # that follows it. A baseline timed randomized against this run
    # (``PYTHONHASHSEED=0`` per the docs) compares two workloads under
    # one runner hash. Reports predating the label are refused whole.
    # The bool alone conflates distinct seeds (42 vs 43 both read 1);
    # also require the recorded seed to match. Reports predating the
    # seed label carry none and are refused whole. ``random`` never
    # matches, not even itself: it labels a per-process draw, so two
    # randomized runs iterating in different orders read equal here
    # while timing different workloads.
    # ``random`` is a per-process draw: two reports both labelled
    # ``random`` still timed different set/dict iteration orders, so
    # matching labels prove nothing. Refuse that case on its own (do
    # not print ``'random' != 'random'``, which reads as a seed
    # mismatch when both sides share the unusable label).
    if HASH_SEED == "random" or before.get("hash_seed") == "random":
        raise ValueError(
            "comparison requires a fixed hash seed"
            f" (baseline hash_seed={before.get('hash_seed')!r},"
            f" current hash_seed={HASH_SEED!r});"
            " a 'random' label is a per-process draw and cannot verdict"
            " equal workloads; re-measure with PYTHONHASHSEED=0"
        )
    # Bool labels read by equality alone accept an int stand-in
    # (``1 == True``, ``0 == False``): a hand-edited baseline stating the
    # counted clock / fixed-seed run as a bare number verdicted as that
    # run while its figures never named it. Require an actual bool,
    # as for the other labels above.
    if (
        not isinstance(before.get("hash_randomization"), bool)
        or before.get("hash_randomization") != HASH_RANDOMIZATION
        or before.get("hash_seed") != HASH_SEED
    ):
        raise ValueError(
            "comparison requires the same hash randomization and seed"
            f" (baseline hash_randomization={before.get('hash_randomization')!r},"
            f" hash_seed={before.get('hash_seed')!r} != {HASH_SEED!r});"
            " re-measure the baseline with this runner"
            " (canonical: PYTHONHASHSEED=0)"
        )
    # A counted baseline (child CPU included) vs an uncounted current run
    # (or the reverse) compares two clocks: work handed to a subprocess
    # vanishes from one side only and reads as a speedup. Reports
    # predating the label carry no field; refuse them whole, as with
    # build_mode above, rather than guess which clock timed them.
    saved_child = before.get("child_cpu_counted")
    if saved_child is None and isinstance(before.get("environment"), dict):
        saved_child = before["environment"].get("child_cpu_counted")
    if not isinstance(saved_child, bool) or saved_child != _child_cpu_counted():
        raise ValueError(
            "comparison requires the same child-CPU accounting"
            f" (baseline child_cpu_counted={saved_child!r} != {_child_cpu_counted()!r});"
            " re-measure the baseline with this runner"
        )
    if not _child_cpu_counted():
        # Matching labels are not enough: two self-only reports compare
        # exactly, but neither counted child work, so work moved to a
        # subprocess still reads as a speedup on both sides. A compare
        # verdict is a claim about total work; refuse it where the
        # counter cannot see off-process work. (Plain runs still
        # report, labelled self-only.)
        raise ValueError(
            "comparison refused: child CPU is not counted on this host"
            " (child_cpu_counted=False); a self-only clock cannot verdict"
            " work handed to subprocesses — off-process work would read"
            " as a speedup. Re-measure on a host with RUSAGE_CHILDREN."
        )
    for field, current in (("platform", platform.platform()), ("python", sys.version)):
        if before.get(field) != current:
            raise ValueError(
                f"comparison baseline {field} differs"
                f" ({before.get(field)!r} != {current!r});"
                " re-measure the baseline on this machine and interpreter"
            )
    # Provenance (revision + diff hash) ties a saved report to the code
    # it timed; equality across revisions is the point of a compare, so
    # only its shape is checked. A baseline stripped of it (or carrying
    # a non-hash diff) states no timed code beside its figures, exactly
    # like the predating-label reports refused above: refuse it whole.
    # ``bench_hotpaths`` nests both under ``environment``; sibling
    # runners stamp them top-level.
    _env = before.get("environment") if isinstance(before.get("environment"), dict) else {}
    _revision = before.get("revision", _env.get("revision"))
    _diff = before.get("diff_sha256", _env.get("diff_sha256"))
    if (
        not isinstance(_revision, str)
        or not _revision
        or not isinstance(_diff, str)
        or len(_diff) != 64
        or any(c not in "0123456789abcdef" for c in _diff)
    ):
        raise ValueError(
            "comparison baseline carries no usable provenance"
            f" (revision={_revision!r}, diff_sha256={_diff!r});"
            " re-measure the baseline with this runner"
        )
    saved = before.get("workloads")
    if not isinstance(saved, dict) or not saved:
        raise ValueError("comparison baseline carries no workload results")
    current_names = set(workload_names)
    missing = sorted(current_names - set(saved))
    if missing:
        raise ValueError(
            "comparison baseline is missing workloads: "
            + ", ".join(missing)
            + " (fewer results than cases; refusing to compare a short baseline)"
        )
    dropped = sorted(set(saved) - current_names)
    if dropped:
        raise ValueError(
            "comparison baseline lists workloads the current runner dropped: "
            + ", ".join(dropped)
            + " (a dropped or renamed scenario must not pass silently)"
        )
    for name in sorted(current_names):
        if name not in rows:
            raise ValueError(
                f"{name}: baseline row is not a workload object; "
                "refusing to compare against an unverifiable baseline"
            )
    # Output equality beside sample equality: a baseline whose timed
    # output differs from this run's did different work, so its timing
    # cannot verdict this run. ``outputs`` carries each workload's pinned
    # output hash as stored by the calling runner; a runner that stores
    # one must refuse a baseline carrying a different one (including
    # none). Even when ``outputs`` is omitted (hotpaths: digests are
    # fixture-derived at measure time), every saved row still owes a
    # non-empty ``output_sha256``: without it ``apply_compare_verdicts``
    # only refused after every workload timed, and a proofless baseline
    # row compared ``None`` against a current hash (or against another
    # ``None``) after the expensive work was already paid.
    for name in sorted(current_names):
        saved_row = saved.get(name) if isinstance(saved, dict) else None
        saved_output = saved_row.get("output_sha256") if isinstance(saved_row, dict) else None
        if not saved_output:
            raise ValueError(
                f"{name}: baseline carries no output_sha256 proof; "
                "refusing to compare timings of unverified work"
            )
        if outputs is None:
            continue
        if outputs.get(name) is None:
            # A caller that declares output proofs must supply one for
            # every workload: a partial dict (or an empty one) silently
            # skipped the check above and compared timings of different
            # work. Runners storing no proof pass ``outputs=None`` and
            # still require the baseline field above.
            raise ValueError(
                f"{name}: caller supplied no baseline output_sha256 proof; "
                "refusing to compare timings of unverified work"
            )
        if saved_output != outputs[name]:
            raise ValueError(
                f"{name}: baseline output_sha256 differs from this run"
                f" ({saved_output!r} != {outputs[name]!r});"
                " refusing to compare timings of different work;"
                " re-measure the baseline with this runner"
            )
    for name, row_tuple in rows.items():
        saved_row = saved.get(name)
        _child_samples: Any = None
        if isinstance(saved_row, dict):
            _check_workload_labels(name, saved_row)
            # A baseline whose samples already carried child CPU summed
            # into ``cpu_samples`` (report predating the split clock) or
            # carrying any reaped-child work at all cannot verdict a
            # self-CPU run: the summed shape attributes by reap time
            # (see ``_child_cpu_ns``), and nonzero child work belongs
            # off the deciding figure on both sides. Reports predating
            # the split clock carry no child samples; refuse them whole
            # rather than guess which clock summed them.
            for _key in ("child_cpu_samples", "child_cpu_samples_seconds"):
                if _key in saved_row:
                    _child_samples = saved_row[_key]
                    break
            if _child_samples is None and isinstance(saved_row.get("child_cpu_ns"), dict):
                _child_samples = saved_row["child_cpu_ns"].get("samples")
            if not isinstance(_child_samples, list) or any(
                not _child_sample_usable(s) for s in _child_samples
            ):
                raise ValueError(
                    f"{name}: baseline carries no usable child_cpu_samples;"
                    " refusing to compare a report predating the split clock"
                )
            if any(s > 0 for s in _child_samples):
                raise ValueError(
                    f"{name}: baseline samples carry reaped-child CPU"
                    f" ({_child_samples!r}); refusing to verdict off-process work"
                    " on the self-CPU figure — re-measure with a workload whose timed"
                    " region waits for its own children inside the window"
                )
        try:
            cpu_median, cpu_samples, wall_median, wall_samples = row_tuple
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"{name}: baseline timing row is malformed ({row_tuple!r});"
                " refusing to compare against an unverifiable baseline"
            ) from exc
        if (
            isinstance(cpu_samples, list)
            and isinstance(wall_samples, list)
            and not _cpu_wall_paired(cpu_samples, wall_samples)
        ):
            raise ValueError(
                f"{name}: baseline CPU/wall sample counts differ or wall < cpu"
                f" ({len(cpu_samples)} != {len(wall_samples)});"
                " refusing to compare against an unverifiable baseline"
            )
        for label, median, samples in (
            ("CPU", cpu_median, cpu_samples),
            ("wall", wall_median, wall_samples),
        ):
            if not _samples_recompute_median(median, samples):
                raise ValueError(
                    f"{name}: baseline {label} samples do not recompute its median"
                    f" ({median!r}); refusing to compare against an unverifiable baseline"
                )
            if len(samples) < MIN_COMPARE_SAMPLES:
                raise ValueError(
                    f"{name}: baseline {label} carries too few samples"
                    f" ({len(samples)} < {MIN_COMPARE_SAMPLES});"
                    " a median over fewer samples has no spread and cannot"
                    " verdict a change over noise; re-measure the baseline"
                )
        if _child_samples is not None and len(_child_samples) != len(cpu_samples):
            raise ValueError(
                f"{name}: baseline child_cpu sample count differs from cpu samples"
                f" ({len(_child_samples)} != {len(cpu_samples)});"
                " refusing to compare against an unverifiable baseline"
            )
        if isinstance(saved_row, dict) and isinstance(_child_samples, list) and _child_samples:
            # Mirror of the current-side recomputation: a hand-edited
            # child median beside clean samples stated child work the
            # deciding figure denies.
            _child_median: Any = None
            _child_median_label = ""
            if "child_cpu_seconds" in saved_row:
                _child_median = saved_row["child_cpu_seconds"]
                _child_median_label = "child_cpu_seconds"
            elif (
                isinstance(saved_row.get("child_cpu_ns"), dict)
                and "median" in saved_row["child_cpu_ns"]
            ):
                _child_median = saved_row["child_cpu_ns"]["median"]
                _child_median_label = "child_cpu_ns.median"
            if _child_median_label and not _child_median_recomputes(_child_median, _child_samples):
                raise ValueError(
                    f"{name}: baseline {_child_median_label} {_child_median!r} does not"
                    f" recompute from its samples ({_child_samples!r});"
                    " refusing to compare against an unverifiable baseline"
                )
    return saved


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    parser.add_argument("--output", type=Path, help="Save the complete measurement report")
    parser.add_argument("--compare", type=Path, help="Compare CPU medians with a saved report")
    parser.add_argument("--bench", action="append", choices=sorted(_BENCHES))
    args = parser.parse_args()
    refuse_optimized_mode(parser, BUILD_MODE)
    refuse_random_hash_seed(parser, saving=bool(args.compare or args.output))
    # ``--output`` writes the durable baseline; ``--compare`` verdicts it.
    # Both refuse on a self-only host before timing. ``--json`` to stdout
    # is a save by redirect (the documented reproduce form), so a full
    # ``--json`` run refusing matches the perf10 runners; only a
    # ``--json --bench`` subset and plain tables stay measurement-only
    # subsets that decide nothing (see ``refuse_uncounted_saving_run``).
    refuse_uncounted_saving_run(
        parser, saving=bool(args.compare or args.output or (args.json and not args.bench))
    )
    if args.bench and len(args.bench) != len(set(args.bench)):
        # A repeated name collapses in the results dict: the report carries
        # fewer results than cases requested, so a reader counting cases
        # against rows sees a short table pass. Refuse, as the perf10
        # runners refuse duplicate workload names.
        parser.error(
            "duplicate --bench selection; refusing a short report (fewer results than cases)"
        )
    if args.compare and args.bench:
        # A subset ``--compare`` verdicts only the named workloads and
        # exits 0 over regressions in every unselected one (reproduced:
        # selected case sped up, two others doubled, exit 0): ``$?`` reads
        # a gate pass for a run that never timed the regressed cases.
        # ``--bench`` without ``--compare`` stays a measurement subset;
        # verdicting needs the whole table, as an emptied table refuses.
        parser.error(
            "--compare cannot be combined with --bench: a subset verdict "
            "would exit 0 over regressions in the unselected workloads; "
            "run without --bench to verdict the whole table"
        )
    if args.output and args.bench:
        # A subset ``--output`` writes a short report whose later
        # ``--compare`` (which always verdicts every pinned workload)
        # refuses whole as missing cases. Saving that short table lets a
        # reader treat it as a baseline while it can never gate the full
        # suite; refuse the save, as ``--compare --bench`` refuses the
        # subset verdict. ``--bench`` alone (or with ``--json`` to stdout)
        # stays a measurement subset.
        parser.error(
            "--output cannot be combined with --bench: a subset report "
            "carries fewer results than cases and cannot baseline a full "
            "compare; run without --bench to save the whole table"
        )
    fingerprint = _runner_fingerprint()
    extract = lambda row: (  # ruff: ignore[lambda-assignment] -- bench timing keeps a lambda, not a def
        row.get("cpu_seconds"),
        row.get("cpu_samples"),
        row.get("wall_seconds"),
        row.get("wall_samples"),
    )
    saved: dict[str, Any] | None = None
    if args.compare:
        try:
            before = json.loads(args.compare.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            parser.error(f"cannot read comparison baseline {args.compare}: {exc}")
        if isinstance(before, dict):
            if before.get("schema") != 1:
                parser.error("comparison requires the same measurement schema (1)")
            # This report keeps its labels under ``environment`` and its rows
            # under ``benchmarks``; the shared validator reads both at the top.
            environment = before.get("environment")
            before = {
                **before,
                **(environment if isinstance(environment, dict) else {}),
                "workloads": before.get("benchmarks"),
            }
        rows = before.get("workloads") if isinstance(before, dict) else None
        try:
            saved = validate_compare_baseline(
                before,
                fingerprint=fingerprint,
                workload_names=_BENCHES,
                rows=timing_rows(rows if isinstance(rows, dict) else {}, extract),
            )
        except ValueError as exc:
            parser.error(str(exc))
    provenance = git_provenance()
    selected = args.bench or list(_BENCHES)
    results = {name: _BENCHES[name]() for name in selected}
    # The stamped fingerprint/provenance above were read before timing;
    # a runner, fixture or ``src/`` edit mid-run would verdict under
    # bytes that did not run. Refuse the drift before any verdict or
    # report write (see ``fingerprint_guard``/``provenance_guard``).
    fingerprint_guard(fingerprint, Path(__file__), took="timing", parser=parser)
    provenance_guard(provenance, took="timing", parser=parser)
    # Full-suite runs (no ``--bench``) must cover every registered case:
    # a short table from a mid-suite mutation of ``_BENCHES`` would
    # otherwise pass ``validate_current`` (no pinned case list) and, when
    # saved, become a baseline that never gates the dropped workloads.
    if not args.bench and set(results) != set(_BENCHES):
        parser.error(
            f"measured {sorted(results)} of registered cases {sorted(_BENCHES)};"
            " refusing a short or misnamed report (fewer results than cases)"
        )
    validate_current(parser, results, extract=extract)
    for name, row in results.items():
        ops = row.get("ops")
        if not isinstance(ops, int) or isinstance(ops, bool) or ops <= 0:
            parser.error(f"{name}: operation count is not positive ({ops!r})")
    if saved is not None:
        apply_compare_verdicts(
            parser,
            saved,
            results,
            cpu_median=lambda row: row["cpu_seconds"],
            verdict_keys=("cpu_seconds", "cpu_samples", "wall_seconds", "wall_samples"),
        )
        for name, row in results.items():
            if saved[name].get("ops") != row["ops"]:
                parser.error(f"{name}: workload operation count changed")
    for name, row in results.items():
        cpu = row["cpu_seconds"]
        row["ops_per_cpu_second"] = round(row["ops"] / cpu, 1)
        if not args.json:
            speedup = row.get("speedup")
            row_verdict = row.get("verdict")
            suffix = (
                f"  {speedup:.2f}x"
                if speedup is not None and row_verdict == "speedup"
                else f"  [{row_verdict}]"
                if row_verdict == "regression"
                else "  inconclusive"
                if row_verdict == "inconclusive"
                else ""
            )
            print(
                f"{name:24} CPU {cpu:.6f}s  wall {row['wall_seconds']:.6f}s{suffix}  [{BUILD_MODE}]"
            )
    if not args.json:
        print(clock_label())
    report = {
        "schema": 1,
        "clock": CLOCK,
        "benchmark_sha256": fingerprint,
        "environment": {
            "python": sys.version,
            "build_mode": BUILD_MODE,
            "platform": platform.platform(),
            "revision": provenance["revision"],
            "diff_sha256": provenance["diff_sha256"],
            "native_threads": NATIVE_THREAD_BUDGET,
            "hash_randomization": HASH_RANDOMIZATION,
            "hash_seed": HASH_SEED,
            "child_cpu_counted": _child_cpu_counted(),
        },
        "benchmarks": results,
    }
    rendered = json.dumps(report, indent=2, allow_nan=False) + "\n"
    if args.output:
        # Atomic replace: a crash mid-write left a torn benchmark report that
        # ``--compare`` then treated as the baseline.
        from rebrew.utils import atomic_write_text

        atomic_write_text(args.output, rendered, encoding="utf-8")
    if args.json:
        print(rendered, end="")
    # Measurement-only runs decide nothing about a baseline: exit 0
    # without consulting ``compare_exit_code`` (which refuses ``None``
    # stamps so a ``--compare`` that forgot to verdict cannot pass).
    # A regression verdict must fail the gate that reads ``$?``.
    if saved is None:
        return 0
    return compare_exit_code(row["verdict"] for row in results.values())


if __name__ == "__main__":
    raise SystemExit(main())
