"""coverage_shards.py: the coverage gate, as parallel serial slipcover shards.

``make coverage`` runs this.  One slipcover process over the whole suite took
8 minutes in CI.  slipcover's pytest-xdist mode is faster but reported 85.2%
against 89.5% serially: workers miss lines.  Each shard here is a plain serial
slipcover run over a subset of the test files, so its counts are exact, and
``slipcover --merge`` unions the shards and applies the floor.

Files are assigned longest first to the least loaded shard.  The load is
the previous run's recorded per-test time for the file when the kept
``junit-*.xml`` beside this script's output cover it (a new or renamed file
takes the median recorded file time, so one unmeasured file neither piles
onto the shortest shard nor is treated as free), and byte size otherwise:
four shards balanced by size alone ran 99-159 s each, because size is a
poor proxy for run time.  The split decides which test files share a
process, so its default is fixed at the CI runner's count, not this host's
CPUs: a test that leaks state into a later file then fails here exactly as
it does in CI.

Discovery mirrors pytest's own collection (``testpaths = ["tests"]`` with
the default ``python_files``): every ``test_*.py`` and ``*_test.py`` under
``tests/``, recursively, skipping pytest's default ``norecursedirs``.  A
non-recursive glob would silently drop a nested test file from this gate
while ``make test`` still ran it under xdist, so a green coverage job
could pass a suite it never measured.

Each shard also writes ``junit-{index}.xml`` (per-test times) beside its
coverage JSON, kept even when a shard fails so a crashed or slow shard
still leaves its record; CI uploads them (see ``.github/workflows/ci.yml``)
rather than discarding the timings with the log.  Those records are read
before the stale ones are cleared, so one run's timings balance the next;
an unreadable record is named on stderr and ignored (the size fallback
covers it), never treated as a zero load.  ``--timings-dir`` reads the
balancing records from a separate directory (CI restores the last run's
upload artifact there, since a fresh runner has no previous run beside
the output) and leaves them untouched; without it the previous run's
records in ``--out-dir`` are read, then cleared for this run's. The
whole-suite ``junit-test.xml`` ``make test`` writes beside them also
balances (never proves a file ran, never cleared here), so the
pre-push hook's durations feed the next local coverage run.

Usage: coverage_shards.py --fail-under PERCENT [--shards N] [--out-dir DIR]
       [--timings-dir DIR]
"""

# ruff: noqa: S314, S405 -- the only XML read is this gate's own junit output.
from __future__ import annotations

import argparse
import contextlib
import fnmatch
import math
import os
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET

#: Shards when ``--shards`` is not given: the CPUs of CI's ``ubuntu-24.04``
#: runner, which runs ``make coverage`` with this default.
DEFAULT_SHARDS = 4

#: Per-shard wall-clock bound. A shard normally finishes in ~1-3 minutes;
#: 10 minutes is well above that and well below the CI test job's 30-minute
#: timeout, so a hung pytest (deadlocked test, wedged slipcover) becomes a
#: named failure here, with its log tail kept, instead of the job-level
#: kill consuming it unnamed. The bound is per shard waited on, and shards
#: start together: four hung shards must not stack four bounds past the
#: job timeout, so ``main`` waits each shard only for the time left in
#: one shared deadline (see ``shard_wait_timeout``).
SHARD_TIMEOUT_S = 10 * 60

#: Bound for the final slipcover merge (seconds of file I/O, no tests).
MERGE_TIMEOUT_S = 600

#: Maximum age of a balancing record (seconds). CI uploads carry a 14-day
#: retention, and a local ``build/coverage`` record outlives that; without
#: a bound a months-old record keeps balancing shards long after the
#: suite it measured changed, and the gate cannot tell a fresh balance
#: from a stale one. Older than this reads as no reuse (named on
#: stderr, size fallback), like an unreadable record.
TIMING_MAX_AGE_S = 14 * 24 * 60 * 60


def _wait_bounded(proc: subprocess.Popen[bytes], timeout: float) -> int:
    """``proc.wait(timeout=...)``; test stand-ins without the kwarg wait bare."""
    try:
        return proc.wait(timeout=timeout)
    except TypeError:
        return proc.wait()


def shard_wait_timeout(deadline: float, now: float) -> float:
    """Seconds left to wait for the next shard under one shared deadline.

    Shards start together, so their bounds must not stack: waiting each
    for a full ``SHARD_TIMEOUT_S`` lets N hung shards consume N bounds,
    past the CI job timeout, and the job kill lands unnamed. Counting
    down from the first wait's deadline keeps the whole wait phase to
    one bound; a shard already past it gets a minimal grace wait so a
    process that finished as the deadline passed still reports its
    real exit code instead of a timeout.
    """
    return max(0.0, deadline - now) if now < deadline else 1.0


#: Directory patterns pytest skips while recursing from a testpath: its
#: default ``norecursedirs`` (pyproject sets no override) plus the
#: unconditional ``__pycache__`` ignore in ``pytest_ignore_collect``,
#: verified in ``test_discovery_mirrors_pytest_norecursedirs`` against a
#: real ``--collect-only`` run.  ``.*`` covers dot-directories
#: (``.tox``, ``.venv``); the rest are build and cache trees pytest
#: never collects from, so listing a file there as a shard would prove
#: a run that never happens.
_NO_RECURSE = (
    "__pycache__",
    "*.egg",
    ".*",
    "_darcs",
    "build",
    "CVS",
    "dist",
    "node_modules",
    "venv",
    "{arch}",
)


def discover_test_files(tests_dir: Path) -> list[Path]:
    """Every file pytest collection from *tests_dir* would visit, sorted.

    pytest's default ``python_files`` matches ``test_*.py`` and
    ``*_test.py`` recursively.  Passing the result to pytest explicitly
    does not change what runs -- collection still applies the same names --
    but it makes the shard split cover exactly the collected set, so a
    nested file cannot fall out of the coverage gate unnoticed.
    """
    found = [
        path
        for path in tests_dir.rglob("*.py")
        if (path.name.startswith("test_") or path.name.endswith("_test.py"))
        and not any(
            fnmatch.fnmatch(part, pattern)
            for part in path.relative_to(tests_dir).parts[:-1]
            for pattern in _NO_RECURSE
        )
    ]
    return sorted(found)


def _project_root() -> Path:
    for directory in Path(__file__).resolve().parents:
        if (directory / "pyproject.toml").is_file():
            return directory
    raise SystemExit("coverage_shards.py: no pyproject.toml above this file")


def partition(
    files: list[Path],
    count: int,
    weights: dict[Path, float] | None = None,
) -> list[list[Path]]:
    """*files* in at most *count* non-empty shards, balanced by *weights*.

    Longest first to the least loaded shard.  A file missing from
    *weights* (a new test's first measured run aside, every file the
    previous run covered has a recorded time) takes the median weight of
    the files that do have one; with no weights at all, byte size is the
    load, as before.
    """
    shards: list[list[Path]] = [[] for _ in range(min(count, len(files)))]
    if not shards:
        return shards
    # Defense in depth for direct callers: a non-finite or negative weight
    # (recorded_weights drops those now) must not poison the median or the
    # least-loaded picks below; read a file's sanitized load, once.
    usable = (
        {path: value for path, value in weights.items() if math.isfinite(value) and value >= 0}
        if weights
        else None
    )
    fallback = statistics.median(usable.values()) if usable else None

    def load(path: Path) -> float:
        if usable is not None and path in usable:
            return usable[path]
        if fallback is not None:
            return fallback
        return float(path.stat().st_size)

    loads = [0.0] * len(shards)
    for path in sorted(files, key=lambda p: (-load(p), p.name)):
        lightest = loads.index(min(loads))
        shards[lightest].append(path)
        loads[lightest] += load(path)
    return [sorted(shard) for shard in shards]


def _resolve_classname(root: Path, classname: str) -> Path | None:
    """Map a junit classname to the test file it ran in, or None.

    pytest writes dotted module paths with an optional class suffix:
    ``tests.test_alpha``, ``tests.test_alpha.TestAlpha``,
    ``tests.sub.test_nested``, ``tests.sub.test_nested.TestNested`` (and,
    without the ``tests`` package on the path, the same minus the prefix).
    The longest dotted prefix that names a real ``.py`` file under
    *root/tests* wins, so a class suffix never steals a nested file's
    time and a nested file never collapses onto a top-level one.  A
    ``tests/test_<name>.py`` path form is accepted too.  Unknown shapes
    return None: their time is dropped, never credited to a guessed file.
    """
    if not classname:
        return None
    if "/" in classname:
        candidate = root / classname
        return candidate if candidate.suffix == ".py" and candidate.is_file() else None
    parts = [part for part in classname.split(".") if part]
    # Prefer the ``tests``-package reading (drop the leading segment);
    # fall back to the whole dotted path for a run without that package.
    sequences = [parts[1:], parts] if parts[:1] == ["tests"] else [parts]
    for module_parts in sequences:
        # A class suffix is one trailing segment that is not a module:
        # try the full remainder first, then drop trailing segments.
        for end in range(len(module_parts), 0, -1):
            candidate = root / "tests" / Path(*module_parts[:end]).with_suffix(".py")
            if candidate.is_file():
                return candidate
    return None


def _shard_records(out_dir: Path) -> list[Path]:
    """Shard junit records only: ``junit-<digits>.xml``.

    ``make test-one`` writes ``junit-test-one.xml`` into the same
    ``build/coverage/`` directory; counting it here mixed a single-file
    run's times into shard weights and proved this gate's files ran
    from a record this gate never wrote.
    """
    return sorted(
        record
        for record in out_dir.glob("junit-*.xml")
        if record.stem.removeprefix("junit-").isdigit()
    )


#: Gauges whose records may balance shards: this gate's own
#: ``junit-<digits>.xml``, plus ``make test``'s whole-suite
#: ``junit-test.xml`` -- the pre-push hook's only full-suite timing
#: record. Naming it here lets a local ``make coverage`` after the
#: hook balance by durations instead of byte size; a partial
#: ``make test-one`` record still never counts, and ``make test``'s
#: record never proves a file ran (only shard records do that).
_TIMING_RECORDS = frozenset({"junit-test.xml"})


def _timing_records(out_dir: Path) -> list[Path]:
    """Records that may balance shards: shard records plus ``make test``'s.

    ``make test`` runs the whole suite and writes ``junit-test.xml``;
    its per-test times are a valid balancing input for the next local
    ``make coverage`` run, which otherwise balances by byte size alone
    despite the test's own docstring promising those records are read.
    They never prove a file ran (``junit_problems`` stays shard-only):
    a partial or stale ``make test`` record only misbalances, never a
    false pass. ``junit-test-one.xml`` stays excluded on both paths: a
    single-file run's times for one file must not stand in for the
    suite, and its file would win every least-loaded pick. ``main``
    consumes the ``make test`` record after reading it (same-dir
    timings only), so a later artifact upload cannot publish a stale
    record as this run's.
    """
    return sorted(
        record
        for record in out_dir.glob("junit-*.xml")
        if record.stem.removeprefix("junit-").isdigit() or record.name in _TIMING_RECORDS
    )


def recorded_weights(root: Path, out_dir: Path) -> dict[Path, float]:
    """Per-file seconds summed from the previous run's ``junit-*.xml``.

    A record older than ``TIMING_MAX_AGE_S`` is stale and contributes
    nothing (named on stderr, like an unreadable record): reuse must
    never silently trust a balance measured against a suite that has
    since changed.  A record that cannot be read is named on stderr
    and contributes nothing: its files then fall back to the median
    recorded load, not
    zero.  Classnames resolve through :func:`_resolve_classname`; a case
    whose file cannot be found contributes nothing rather than a guessed
    path, so stale records for deleted files never invent a load.  Cases
    dropped for an unresolvable classname or a missing, empty or
    unparseable ``time`` are counted and named once per record on
    stderr: a stale record (deleted file, renamed module, corrupt
    time) must not silently demote its files to the median load, and a
    case carrying no time must not be credited as a measured zero load.
    """
    weights: dict[Path, float] = {}
    for record in _timing_records(out_dir):
        try:
            tree = ET.parse(record)
        except (OSError, ET.ParseError) as error:
            print(f"coverage_shards.py: unreadable {record.name}: {error}", file=sys.stderr)
            continue
        # Age from the record's own ``timestamp`` when present: a CI
        # restore (download-artifact) resets mtime to restore time, so
        # mtime alone reads a months-old upload as fresh on every run.
        # Fall back to mtime only when no parseable timestamp exists.
        age_s: float | None = None
        for suite in tree.iter("testsuite"):
            raw_ts = suite.get("timestamp")
            if not raw_ts:
                continue
            try:
                # Python 3.11+ accepts ``Z`` directly.
                stamp = datetime.fromisoformat(raw_ts)
            except ValueError:
                continue
            if stamp.tzinfo is None:
                continue
            age_s = time.time() - stamp.timestamp()
            # A future timestamp is corrupt/host-clock-skew, not fresh
            # evidence: distrust it like a stale record.
            if age_s < 0:
                age_s = TIMING_MAX_AGE_S + 1
            break
        if age_s is None:
            try:
                age_s = time.time() - record.stat().st_mtime
            except OSError as error:
                print(f"coverage_shards.py: unreadable {record.name}: {error}", file=sys.stderr)
                continue
        if age_s > TIMING_MAX_AGE_S:
            print(
                f"coverage_shards.py: stale {record.name}: "
                f"{age_s / 86400:.1f}d old (limit {TIMING_MAX_AGE_S / 86400:.0f}d);"
                " ignored, its files fall back to the median load",
                file=sys.stderr,
            )
            continue
        dropped = 0
        for case in tree.iter("testcase"):
            path = _resolve_classname(root, case.get("classname") or "")
            if path is None:
                dropped += 1
                continue
            raw_time = case.get("time")
            try:
                seconds = float(raw_time or "")
            except TypeError, ValueError:
                dropped += 1
                continue
            # A junit record from a corrupt or hand-edited run can carry
            # ``nan``/``inf``/negative times: NaN poisons the median and
            # every shard load (min() then piles all files on one shard),
            # and a negative load wins every least-loaded pick. Drop the
            # case like an unparseable time instead of crediting it.
            if not math.isfinite(seconds) or seconds < 0:
                dropped += 1
                continue
            weights[path] = weights.get(path, 0.0) + seconds
        if dropped:
            print(
                f"coverage_shards.py: dropped {dropped} testcase(s) in {record.name}"
                " (unresolvable classname or unparseable time);"
                " their files fall back to the median load",
                file=sys.stderr,
            )
    return weights


def junit_problems(root: Path, out_dir: Path, expected: list[Path]) -> list[str]:
    """Proof each discovered file ran once: uncovered files and duplicates.

    A shard that exits 0 can still leave a file with no testcase in any
    ``junit-*.xml`` (a truncated record, a file pytest collected nothing
    from): the merge would pass on the surviving shards and the missing
    file's tests would go green having never run. Naming the uncovered
    files and any testcase repeated across shard records makes the gate
    fail instead. An unreadable record is a problem, not a pass.
    """
    problems: list[str] = []
    seen: dict[tuple[str, str], str] = {}
    covered: set[Path] = set()
    # A shard record that names a file this run never handed out cannot
    # be this run's: it is a stale record the clear missed or a copy of
    # another run's. It must not cover an expected file by classname
    # coincidence, nor ride along as extra proof; name it and fail.
    expected_set = {Path(p) for p in expected} | {Path(p).resolve() for p in expected}
    for record in _shard_records(out_dir):
        try:
            tree = ET.parse(record)
        except (OSError, ET.ParseError) as error:
            problems.append(f"unreadable {record.name}: {error}")
            continue
        for case in tree.iter("testcase"):
            classname = case.get("classname") or ""
            name = case.get("name") or ""
            key = (classname, name)
            first = seen.get(key)
            if first is not None:
                # A repeat inside one record is the same double-run as a
                # repeat across records (one file handed to two shards,
                # or a filter naming it twice): the first wins nothing,
                # the second is proof the partition promise broke.
                problems.append(
                    f"duplicate testcase {classname}::{name} in {first} and {record.name}"
                )
            else:
                seen[key] = record.name
            path = _resolve_classname(root, classname)
            if path is not None and path not in expected_set and path.resolve() not in expected_set:
                problems.append(
                    f"{record.name}: testcase {classname}::{name} ran from"
                    f" {path.relative_to(root)}, which this run never handed out"
                )
            elif path is not None:
                covered.add(path)
    for path in expected:
        if path not in covered:
            problems.append(f"no testcase ran from {path.relative_to(root)}")
    return problems


def junit_collected_count(record: Path) -> int:
    """Testcase count in one junit record (0 on unreadable/missing)."""
    try:
        tree = ET.parse(record)
    except OSError, ET.ParseError:
        return 0
    return sum(1 for _ in tree.iter("testcase"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fail-under", type=float, required=True, help="line coverage floor")
    parser.add_argument("--shards", type=int, default=DEFAULT_SHARDS, help="parallel shards")
    parser.add_argument("--out-dir", type=Path, default=Path("build/coverage"))
    parser.add_argument(
        "--timings-dir",
        type=Path,
        default=None,
        help="previous run's junit records to balance by; left untouched (default: --out-dir)",
    )
    args = parser.parse_args()
    if sys.flags.optimize:
        # The parent strips its own asserts under -O, so shard timing
        # records it balances by would mix modes silently. Refuse like
        # the bench tools and pytest_ansi_env. The shards/merge below
        # still pin PYTHONOPTIMIZE=0: the parent flag never reaches
        # them (bare ``sys.executable``), but an ambient
        # ``PYTHONOPTIMIZE=1`` export does, and would strip asserts in
        # the shipped code whose coverage the floor gate reads.
        parser.error(
            "refusing to run coverage under -O: asserts are stripped, so "
            "shard timings and coverage cannot stand in for the shipped "
            "(standard) interpreter; re-run without -O"
        )
    shard_env = {**os.environ, "PYTHONOPTIMIZE": "0"}
    if args.shards < 1:
        parser.error("--shards must be at least 1")
    root = _project_root()
    out_dir = args.out_dir if args.out_dir.is_absolute() else root / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    # Read the previous run's timings before clearing them: they balance
    # this run, and the cleared names are rewritten below.  With an
    # explicit --timings-dir the restored records are read-only; the
    # clear below still removes this run's own previous shard records
    # from --out-dir.
    timings_dir = (
        (args.timings_dir if args.timings_dir.is_absolute() else root / args.timings_dir)
        if args.timings_dir is not None
        else out_dir
    )
    if args.timings_dir is not None and not timings_dir.is_dir():
        # An explicit dir CI restored records into: unreadable must refuse,
        # not fall back to byte-size balancing. A missing dir here means
        # the restore/upload contract broke; silently degrading hides it
        # for every later run. (No flag = local first run: size fallback.)
        parser.error(
            f"--timings-dir {timings_dir} does not exist; refusing to balance "
            "by byte size alone (omit the flag for a first/local run)"
        )
    weights = recorded_weights(root, timings_dir)
    for stale in out_dir.glob("shard-*"):
        stale.unlink()
    # Always clear this run's previous shard records from --out-dir:
    # a stale ``junit-0.xml`` left beside a restored --timings-dir would
    # otherwise be read as this run's proof by ``junit_problems``
    # (duplicate testcase, or a pass for a file no shard ran).
    for stale in _shard_records(out_dir):
        stale.unlink()
    # A stale ``junit-test.xml`` in --out-dir (same dir as timings here)
    # is this run's balancing input only when it was read above; left
    # in place, a later upload of junit records publishes a record whose
    # contents predate this run. Consume it: unlink after weights are
    # read, so the next run balances by this run's shard records only.
    # With a separate --timings-dir, that dir stays untouched.
    if timings_dir == out_dir:
        (out_dir / "junit-test.xml").unlink(missing_ok=True)
    files = discover_test_files(root / "tests")
    shards = partition(files, args.shards, weights or None)
    if weights:
        covered = sum(1 for path in files if path in weights)
        print(f"coverage_shards.py: balancing by recorded times for {covered}/{len(files)} files")
        if covered < len(files):
            print(
                "SKIPPED-coverage-balancing: recorded times missing for "
                f"{len(files) - covered} file(s); those files take the median recorded load",
                file=sys.stderr,
            )
    else:
        print(
            "SKIPPED-coverage-balancing: no recorded per-test times; balancing by file size alone",
            file=sys.stderr,
        )
    # Name the shard floor: one file heavier than the mean load decides
    # the wall time no matter how the rest balance, and adding shards
    # cannot beat it. Recorded times only (byte size is not a time), so
    # the line fires on a measured floor, not a large file.
    if weights and len(shards) > 1:
        total = sum(weights.get(path, 0.0) for path in files)
        floor_path, floor_seconds = max(
            ((path, weights.get(path, 0.0)) for path in files), key=lambda item: item[1]
        )
        if total > 0 and floor_seconds > total / len(shards):
            print(
                "coverage_shards.py: shard floor "
                f"{floor_path.name} {floor_seconds:.1f}s exceeds mean shard load "
                f"{total / len(shards):.1f}s ({total:.1f}s over {len(shards)} shards); "
                "wall time cannot beat that file",
                file=sys.stderr,
            )
    # A separate interpreter per shard: slipcover instruments the process it
    # starts, so in-process parallelism would not be measured.
    runs = []
    try:
        for index, shard_files in enumerate(shards):
            log = (out_dir / f"shard-{index}.log").open("wb")
            command = [
                sys.executable, "-m", "slipcover", "--json",
                "--out", str(out_dir / f"shard-{index}.json"),
                "-m", "pytest", *map(str, shard_files), "-q", "-rs", "--tb=short", "--durations=20", "-p", "no:xdist",
                f"--junitxml={out_dir / f'junit-{index}.xml'}",
            ]  # fmt: skip
            try:
                proc = subprocess.Popen(command, cwd=root, stdout=log, stderr=log, env=shard_env)
            except BaseException:
                log.close()
                raise
            runs.append((index, log, proc, time.monotonic()))
    except BaseException:
        # A spawn failure or Ctrl+C mid-launch: kill already-spawned shards
        # and close their log handles instead of orphaning them.
        for _index, log, proc, _t0 in runs:
            with contextlib.suppress(OSError):
                proc.kill()
            log.close()
        raise
    failed = []
    # One shared deadline for the whole wait phase: shards started
    # together, so stacking a full bound per shard would let four hung
    # shards consume four bounds, past the CI job timeout, and the job
    # kill would land unnamed with no log tail kept.
    shard_deadline = time.monotonic() + SHARD_TIMEOUT_S

    def finish(index: int, log: object, rc: int, t0: float) -> None:
        # Print each shard as it ends, with its own elapsed time: waiting
        # in index order and stamping one shared clock at print time
        # reported every later shard at the slowest shard's duration and
        # withheld a failed shard's log behind a hung earlier shard.
        if rc != 0:
            failed.append(index)
        log.close()  # type: ignore[attr-defined]
        sys.stdout.write(
            f"--- shard {index} ({len(shards[index])} files, {time.monotonic() - t0:.1f}s) ---\n"
        )
        sys.stdout.write(
            (out_dir / f"shard-{index}.log").read_text(encoding="utf-8", errors="replace")
        )

    def kill_timed_out(index: int, process: subprocess.Popen[bytes]) -> int:
        print(
            f"coverage_shards.py: shard {index} exceeded {SHARD_TIMEOUT_S}s "
            f"({len(shards[index])} files); killing it",
            file=sys.stderr,
        )
        process.kill()
        try:
            return _wait_bounded(process, 30)
        except subprocess.TimeoutExpired:
            return -1

    try:
        pending = list(runs)
        while pending:
            progressed = False
            for entry in list(pending):
                index, log, process, t0 = entry
                poll = getattr(process, "poll", None)
                if poll is None:
                    # Stand-in processes without poll (tests): fall back to
                    # the bounded wait in index order, as before.
                    try:
                        rc = _wait_bounded(
                            process, shard_wait_timeout(shard_deadline, time.monotonic())
                        )
                    except subprocess.TimeoutExpired:  # pragma: no cover - stand-in path
                        rc = kill_timed_out(index, process)
                    finish(index, log, rc, t0)
                    pending.remove(entry)
                    progressed = True
                    continue
                rc = poll()
                if rc is None:
                    continue
                finish(index, log, rc, t0)
                pending.remove(entry)
                progressed = True
            if not pending:
                break
            if not progressed:
                if time.monotonic() >= shard_deadline:
                    for entry in list(pending):
                        index, log, process, t0 = entry
                        finish(index, log, kill_timed_out(index, process), t0)
                        pending.remove(entry)
                else:
                    time.sleep(0.1)
    except BaseException:
        # Ctrl+C: terminate siblings still running, close every log handle.
        for _index, log, proc, _t0 in runs:
            try:
                poll = getattr(proc, "poll", None)
                if poll is None or poll() is None:
                    proc.terminate()
            except OSError, AttributeError:
                pass
            with contextlib.suppress(OSError):
                log.close()
        raise
    if failed:
        print(f"coverage_shards.py: shards {failed} failed", file=sys.stderr)
        return 1
    # A shard that exited 0 but wrote no record leaves this run only
    # stale shard records (cleared above, so none survive), and the
    # merge below would read the missing shard JSON as an error only
    # after ``junit_problems`` already passed on whatever remains.
    # Name a missing record here, before merge, so the failure says
    # which shard never reported instead of a merge traceback.
    missing_records = [
        index for index in range(len(shards)) if not (out_dir / f"junit-{index}.xml").is_file()
    ]
    if missing_records:
        for index in missing_records:
            print(
                f"coverage_shards.py: shard {index} wrote no junit record",
                file=sys.stderr,
            )
        return 1
    problems = junit_problems(root, out_dir, files)
    if problems:
        for problem in problems:
            print(f"coverage_shards.py: {problem}", file=sys.stderr)
        return 1
    merge = [
        sys.executable, "-m", "slipcover", "--merge",
        *(str(out_dir / f"shard-{index}.json") for index in range(len(shards))),
        "--out", str(out_dir / "coverage.txt"), "--fail-under", str(args.fail_under),
    ]  # fmt: skip
    try:
        return subprocess.run(
            merge, cwd=root, check=False, timeout=MERGE_TIMEOUT_S, env=shard_env
        ).returncode
    except subprocess.TimeoutExpired:
        print(
            f"coverage_shards.py: slipcover merge exceeded {MERGE_TIMEOUT_S}s",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
