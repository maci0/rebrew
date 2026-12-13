"""coverage_shards.py: the coverage gate, as parallel serial slipcover shards.

``make coverage`` runs this. One slipcover process over the suite took 8
minutes in CI; slipcover's pytest-xdist mode is faster but reported 85.2% vs
89.5% serially (workers miss lines). Each shard is a plain serial slipcover
run over a subset of test files, so counts are exact; ``slipcover --merge``
unions them and applies the floor.

Files go longest first to the least loaded shard. Load is the file's recorded
per-test time from the previous run's kept ``junit-*.xml`` beside the output
(a new or renamed file takes the median recorded file time, so it neither
piles onto the shortest shard nor counts as free), else byte size: four
shards balanced by size alone ran 99-159 s each. The split decides which
files share a process, so the default shard count is CI's, not this host's
CPUs: a test leaking state into a later file fails here as in CI.

Discovery mirrors pytest collection (``testpaths = ["tests"]``, default
``python_files``): every ``test_*.py`` and ``*_test.py`` under ``tests/``,
recursively, skipping pytest's default ``norecursedirs``. A non-recursive
glob would drop nested files from this gate while ``make test`` still ran
them, so coverage could pass a suite it never measured.
``test_platforms.py`` is the one exception: ``make platforms`` and the CI
platforms job run it alone on every OS, so sharding it here too paid its
~12 s twice per push on the ubuntu leg for no new verdict. It stays in
:func:`discover_test_files` (the collection audits still prove pytest
collects it); only the shard list below drops it, and the junit proof
follows that same list.

Each shard also writes ``junit-{index}.xml`` (per-test times) beside its
coverage JSON, kept even when the shard fails; CI uploads them (see
``.github/workflows/ci.yml``). Records are read before stale ones are
cleared, so one run's timings balance the next; an unreadable record is named
on stderr and ignored (size fallback), never a zero load. ``--timings-dir``
reads balancing records from a separate directory, untouched (CI restores the
last run's artifact there, since a fresh runner has none); a missing, empty,
or wholly unusable explicit dir (every record unreadable, stale, or
yielding no resolvable times) refuses rather than size-balancing under a
broken restore. Without the flag, the previous records in ``--out-dir`` are
read, then cleared. ``make test``'s whole-suite ``junit-test.xml`` beside
them also balances (never proves a file ran, never cleared here), so
pre-push durations feed the next local run.

Usage: coverage_shards.py --fail-under PERCENT [--shards N] [--out-dir DIR]
       [--timings-dir DIR]
"""

# ruff: file-ignore[suspicious-xml-element-tree-usage, suspicious-xml-etree-import] -- the only XML read is this gate's own junit output.
from __future__ import annotations

import argparse
import contextlib
import fnmatch
import heapq
import math
import os
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import IO, Any
from xml.etree import ElementTree as ET

#: Default ``--shards``: CPUs of CI's ``ubuntu-24.04`` runner, which runs ``make coverage`` with it.
DEFAULT_SHARDS = 4

#: Ceiling on one junit record parsed by this module. Records are pytest
#: junit output restored from artifacts or uploaded after a run, so their
#: size is not trusted: ``ET.parse`` builds the whole DOM in memory (a
#: ~30 MB record balloons to hundreds of MB) and expands internal entities,
#: so an oversized or DTD-bearing record is unreadable, never parsed.
#: Real records run ~1-20 MB, so the cap leaves wide headroom while
#: bounding the parse to tens of MB. ``junit_problems`` names the refusal
#: as a gate failure; the weighing paths fall back to the median load.
JUNIT_MAX_BYTES = 64 * 1024 * 1024


class _JunitTooLarge(ValueError):
    """One record exceeds :data:`JUNIT_MAX_BYTES`."""


def _parse_junit(record: Path) -> ET.ElementTree:
    """Parse one junit *record* under the size cap and the DTD refusal.

    The bytes are read in at most ``JUNIT_MAX_BYTES + 1`` so an oversized
    file is refused before expat sees it, and a ``<!DOCTYPE``/``<!ENTITY``
    declaration refuses the record outright: pytest junit never emits a
    DTD, and an internal entity subset is the billion-laughs vector
    (expat's amplification cap bounds expansion only to a multiple of the
    input, which the size cap alone would scale to gigabytes). Raises
    :class:`OSError`, :class:`ET.ParseError` or :class:`_JunitTooLarge`;
    callers keep their fail-closed/fallback handling per error kind.
    """
    with record.open("rb") as stream:
        data = stream.read(JUNIT_MAX_BYTES + 1)
    if len(data) > JUNIT_MAX_BYTES:
        raise _JunitTooLarge(f"{record.name}: over {JUNIT_MAX_BYTES} bytes")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ET.ParseError(f"{record.name}: DTD/entity declarations are not junit")
    return ET.ElementTree(ET.fromstring(data))


#: Per-shard wall-clock bound. Shards normally take ~1-3 minutes; 10 is well
#: below the CI test job's 30-minute timeout, so a hung pytest (deadlocked
#: test, wedged slipcover) becomes a named failure with its log tail kept, not
#: an unnamed job kill. Shards start together, so ``main`` waits each only for
#: the time left in one shared deadline (see ``shard_wait_timeout``).
SHARD_TIMEOUT_S = 10 * 60

#: Bound for the final slipcover merge (seconds of file I/O, no tests).
MERGE_TIMEOUT_S = 600

#: Maximum balancing-record age (seconds). CI uploads keep 14 days, but a
#: local ``build/coverage`` record outlives that and would keep balancing
#: after the suite changed. Older records are treated like unreadable ones
#: (named on stderr, size fallback).
TIMING_MAX_AGE_S = 14 * 24 * 60 * 60

#: Interpreter build mode a timing record must name to balance shards.
#: ``-O`` strips asserts repo-wide, so its per-test times cannot stand in
#: for the shipped (standard) interpreter that ``make coverage`` shards
#: run. ``pytest_ansi_env`` stamps it as a junit testsuite property on
#: every record; a record with any other value (or none) is dropped like
#: a stale one. ``coverage_shards`` itself refuses ``-O``, so this
#: process always balances in standard mode.
TIMING_BUILD_MODE = "standard"


def _wait_bounded(proc: subprocess.Popen[bytes], timeout: float) -> int:
    """``proc.wait(timeout=...)``; test stand-ins without the kwarg wait bare."""
    try:
        return proc.wait(timeout=timeout)
    except TypeError:
        return proc.wait()


def _stop_shard(proc: subprocess.Popen[bytes], *, grace_s: float = 30) -> None:
    """Kill *proc* if still running and wait so it cannot outlive this gate.

    Spawn-failure and Ctrl+C paths used to kill/terminate without waiting:
    the shard became a zombie until this process exited, and a child that
    ignored SIGTERM kept running after the gate had moved on.
    """
    try:
        poll = getattr(proc, "poll", None)
        if poll is not None and poll() is not None:
            return
    except OSError, AttributeError:
        return
    with contextlib.suppress(OSError, AttributeError):
        proc.kill()
    with contextlib.suppress(OSError, AttributeError, subprocess.TimeoutExpired):
        _wait_bounded(proc, grace_s)


def shard_wait_timeout(deadline: float, now: float) -> float:
    """Seconds left to wait for the next shard under one shared deadline.

    Shards start together; a full ``SHARD_TIMEOUT_S`` each would let N hung
    shards stack N bounds past the CI job timeout. Counting down from the
    first wait's deadline keeps the wait phase to one bound; a shard past
    it gets a minimal grace wait so one that just finished reports its real
    exit code, not a timeout.
    """
    return max(0.0, deadline - now) if now < deadline else 1.0


#: Directories pytest skips recursing from a testpath: default
#: ``norecursedirs`` (no pyproject override) plus the unconditional
#: ``__pycache__`` ignore in ``pytest_ignore_collect``, verified by
#: ``test_discovery_mirrors_pytest_norecursedirs`` against real
#: ``--collect-only``. ``.*`` covers dot-directories (``.tox``, ``.venv``);
#: sharding a file in any of these would prove a run that never happens.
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

#: Exact ``norecursedirs`` names (no glob metacharacters): set membership instead
#: of ``fnmatch`` per directory on every discovery walk. ``.*`` is handled as a
#: leading-dot prefix check; remaining entries are true globs (``*.egg``).
_NO_RECURSE_EXACT = frozenset(
    pattern for pattern in _NO_RECURSE if not any(ch in pattern for ch in "*?[")
)
_NO_RECURSE_GLOBS = tuple(
    pattern for pattern in _NO_RECURSE if pattern not in _NO_RECURSE_EXACT and pattern != ".*"
)


def _is_norecurse_dir(name: str) -> bool:
    """True when *name* matches pytest's default ``norecursedirs`` (plus ``__pycache__``)."""
    if name in _NO_RECURSE_EXACT or name.startswith("."):
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in _NO_RECURSE_GLOBS)


def discover_test_files(tests_dir: Path) -> list[Path]:
    """Every file pytest collection from *tests_dir* would visit, sorted.

    Default ``python_files``: ``test_*.py`` and ``*_test.py``, recursively.
    Passing these explicitly does not change what runs, but makes the
    shards cover exactly the collected set, so no nested file drops out.

    Directories matching :data:`_NO_RECURSE` are pruned during the walk so
    ``rglob`` cannot descend into ``__pycache__`` / ``venv`` / ``build`` trees
    only to discard every path under them afterward.
    """
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(tests_dir):
        dirs[:] = sorted(d for d in dirs if not _is_norecurse_dir(d))
        for name in files:
            if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
                found.append(Path(dirpath) / name)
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

    Longest first to the least loaded shard. A file missing from *weights*
    (e.g. a new test) takes the median weight; with no weights, or when every
    resolved load is zero (junit ``time="0"`` across the suite), byte size
    is the load so shards stay non-empty.
    """
    shards: list[list[Path]] = [[] for _ in range(min(count, len(files)))]
    if not shards:
        return shards
    # Direct callers may pass non-finite, negative, or bool weights
    # (recorded_weights drops the first two; bool True is an int subclass
    # that would invent a 1.0s load). Sanitize each load once so the median
    # and picks stay sound.

    def _usable(value: Any) -> bool:
        if isinstance(value, bool):
            return False
        try:
            return math.isfinite(value) and value >= 0
        except OverflowError, TypeError:
            # Huge hand-edited ints past float range, or non-numeric
            # weights: isfinite raises instead of reading False.
            return False

    usable = (
        {path: float(value) for path, value in weights.items() if _usable(value)} or None
        if weights
        else None
    )
    fallback = statistics.median(usable.values()) if usable else None

    # All-zero loads (junit ``time="0"`` across the suite) never raise
    # ``loads``, so picking keeps shard 0 and leaves the rest empty —
    # pytest then exits "no tests collected" on those shards. Fall back
    # to byte size like a missing weight map. Deciding before the fill
    # avoids stat-ing every file only to discard a zeroed load map:
    # with sanitized non-negative weights, a zero median plus an
    # all-zero weight map means every resolved load would be zero.
    # Median zero alone is not enough: a minority of positive weights
    # under a zero median must keep balancing, so confirm all-zero.
    if fallback == 0 and usable is not None and all(load == 0 for load in usable.values()):
        usable = None
        fallback = None

    # Resolve each path's load once: the size fallback is a ``stat`` syscall,
    # and the pick loop must not re-enter it after the sort key already did.
    file_loads: dict[Path, float] = {}
    for path in files:
        if usable is not None and path in usable:
            file_loads[path] = usable[path]
        elif fallback is not None:
            file_loads[path] = fallback
        else:
            file_loads[path] = float(path.stat().st_size)

    # Min-heap of (load, shard index): the lowest index wins a tie, exactly
    # as ``loads.index(min(loads))`` did, so the partition is unchanged;
    # each pick is O(log shards) instead of an O(shards) min+index scan.
    heap = [(0.0, index) for index in range(len(shards))]
    heapq.heapify(heap)
    # Tie-break on the full path, not the basename: two nested files sharing
    # a name (a/test_x.py, b/test_x.py) would otherwise keep input order,
    # so the same tree sharded from a different walk order split differently.
    for path in sorted(files, key=lambda p: (-file_loads[p], p.as_posix())):
        load, lightest = heapq.heappop(heap)
        shards[lightest].append(path)
        heapq.heappush(heap, (load + file_loads[path], lightest))
    return [sorted(shard) for shard in shards]


def _resolve_classname(
    root: Path,
    classname: str,
    *,
    known_files: frozenset[Path] | set[Path] | None = None,
) -> Path | None:
    """Map a junit classname to the test file it ran in, or None.

    pytest writes dotted module paths with an optional class suffix
    (``tests.test_alpha``, ``tests.test_alpha.TestAlpha``,
    ``tests.sub.test_nested``, ``tests.sub.test_nested.TestNested``; without
    the ``tests`` package on the path, minus the prefix). The longest dotted
    prefix naming a real ``.py`` under *root/tests* wins, so class suffixes
    and nested files resolve correctly. ``tests/test_<name>.py`` is accepted
    too. Unknown shapes return None: time dropped, never guessed.

    *known_files*, when provided, is a set of existing paths under ``tests/``
    so each candidate is a set membership check instead of a ``stat`` syscall
    (junit records repeat classnames across thousands of cases).
    """
    if not classname:
        return None

    def _exists(candidate: Path) -> bool:
        return candidate in known_files if known_files is not None else candidate.is_file()

    if "/" in classname:
        candidate = root / classname
        return candidate if candidate.suffix == ".py" and _exists(candidate) else None
    parts = [part for part in classname.split(".") if part]
    # Prefer the ``tests``-package reading; else the whole dotted path.
    sequences = [parts[1:], parts] if parts[:1] == ["tests"] else [parts]
    for module_parts in sequences:
        # Try the full remainder, then drop trailing (class) segments.
        for end in range(len(module_parts), 0, -1):
            candidate = root / "tests" / Path(*module_parts[:end]).with_suffix(".py")
            if _exists(candidate):
                return candidate
    return None


#: One-slot reuse for :func:`_known_test_files`: ``main`` resolves classnames
#: before shards (balancing) and after (proof), against the same ``tests/``
#: tree. A full ``@cache`` would retain every tmp_path from the unit suite.
#: The lock keeps a concurrent fill from publishing a torn ``(root, set)``
#: pair or returning a set still being built. The walk itself runs outside
#: the lock: holding it across ``os.walk`` serialized every other root's
#: cache hit on one filesystem wait. The slot stores a ``frozenset`` so a
#: caller that mutates a returned collection cannot corrupt the shared cache.
_known_files_slot: tuple[Path, frozenset[Path]] | None = None
_known_files_slot_lock = threading.Lock()


def _known_test_files(root: Path) -> frozenset[Path]:
    """Existing ``.py`` paths under *root*/tests for classname resolution."""
    global _known_files_slot
    with _known_files_slot_lock:
        if _known_files_slot is not None and _known_files_slot[0] == root:
            return _known_files_slot[1]
    tests = root / "tests"
    if not tests.is_dir():
        known: frozenset[Path] = frozenset()
    else:
        found: set[Path] = set()
        for dirpath, dirs, files in os.walk(tests):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in files:
                if name.endswith(".py"):
                    found.add(Path(dirpath) / name)
        known = frozenset(found)
    with _known_files_slot_lock:
        # A peer may have published the same root while we walked; prefer
        # that finished set over ours so we never return a duplicate.
        if _known_files_slot is not None and _known_files_slot[0] == root:
            return _known_files_slot[1]
        _known_files_slot = (root, known)
        return known


def _shard_records(out_dir: Path) -> list[Path]:
    """Shard junit records only: ``junit-<digits>.xml``.

    Excludes ``make test-one``'s ``junit-test-one.xml`` in the same
    ``build/coverage/``: it would mix single-file times into weights and
    prove files ran from a record this gate never wrote.
    """
    return sorted(
        record
        for record in out_dir.glob("junit-*.xml")
        if ((suffix := record.stem.removeprefix("junit-")).isascii() and suffix.isdigit())
    )


#: Records that may balance shards: this gate's ``junit-<digits>.xml`` plus
#: ``make test``'s whole-suite ``junit-test.xml`` (the pre-push hook's only
#: full-suite timing record), so local ``make coverage`` after the hook
#: balances by duration. ``make test-one`` records never count, and only
#: shard records prove a file ran.
_TIMING_RECORDS = frozenset({"junit-test.xml"})


def _timing_records(out_dir: Path) -> list[Path]:
    """Records that may balance shards: shard records plus ``make test``'s.

    ``make test``'s whole-suite ``junit-test.xml`` balances the next local
    ``make coverage`` (else byte size), but never proves a file ran
    (``junit_problems`` stays shard-only): a partial or stale record only
    misbalances. ``junit-test-one.xml`` stays excluded on both paths: one
    file's times must not stand in for the suite, and that file would win
    every least-loaded pick. ``main`` consumes the ``make test`` record
    after reading (same-dir timings only), so a later upload cannot
    publish it as this run's.
    """
    return sorted(
        record
        for record in out_dir.glob("junit-*.xml")
        if (
            ((suffix := record.stem.removeprefix("junit-")).isascii() and suffix.isdigit())
            or record.name in _TIMING_RECORDS
        )
    )


#: One-shot :func:`_timing_records` result for the next :func:`recorded_weights`
#: call. ``main`` sets this after the ``--timings-dir`` nonempty check so that
#: call does not glob the same directory again; cleared on consume or in a
#: ``finally`` so a patched ``recorded_weights`` cannot leave a stale list.
_REUSE_TIMING_RECORDS: list[Path] | None = None
#: Guards the one-shot slot above: ``main`` sets it, ``recorded_weights``
#: consumes it, and ``main``'s ``finally`` clears it. Without the lock two
#: concurrent ``main``/``recorded_weights`` callers interleave so one
#: caller's consume or finally-clear steals/wipes the other's pending list
#: (the victim then re-globs the wrong directory).
_REUSE_TIMING_RECORDS_LOCK = threading.Lock()


def recorded_weights(root: Path, out_dir: Path) -> dict[Path, float]:
    """Per-file seconds summed from the previous run's ``junit-*.xml``.

    A record older than ``TIMING_MAX_AGE_S`` or unreadable is named on
    stderr and contributes nothing (its files fall back to the median, not
    zero). Classnames resolve via :func:`_resolve_classname`; a case whose
    file is not found contributes nothing, never a guessed path. Cases
    dropped for an unresolvable classname or a missing, empty or
    unparseable ``time`` are counted and named once per record on stderr,
    so stale records cannot silently demote files to the median and no
    timeless case counts as a measured zero.
    """
    global _REUSE_TIMING_RECORDS
    with _REUSE_TIMING_RECORDS_LOCK:
        records = _REUSE_TIMING_RECORDS
        _REUSE_TIMING_RECORDS = None
    weights: dict[Path, float] = {}
    resolved_cache: dict[str, Path | None] = {}
    known_files = _known_test_files(root)
    for record in records if records is not None else _timing_records(out_dir):
        try:
            tree = _parse_junit(record)
        except (OSError, ET.ParseError, _JunitTooLarge) as error:
            print(f"coverage_shards.py: unreadable {record.name}: {error}", file=sys.stderr)
            continue
        # Age from the record's ``timestamp``: a CI restore (download-artifact)
        # resets mtime, making old uploads look fresh. mtime only as fallback.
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
                # A naive stamp names the writing host's local wall time
                # (older junit writers emit no offset). ``astimezone()`` on a
                # naive value reads it as local time, folding the host zone
                # (DST offset included) into the instant; skipping it instead
                # fell back to the mtime a CI restore resets to now, reviving
                # month-old records as fresh.
                stamp = stamp.astimezone()
            age_s = time.time() - stamp.timestamp()
            # A future timestamp (corruption, clock skew) is treated as stale.
            if age_s < 0:
                age_s = TIMING_MAX_AGE_S + 1
            break
        if age_s is None:
            try:
                age_s = time.time() - record.stat().st_mtime
            except OSError as error:
                print(f"coverage_shards.py: unreadable {record.name}: {error}", file=sys.stderr)
                continue
            # A future mtime (backward clock step, preserved-mtime restore)
            # reads as fresh here while the stamp branch above reads the
            # same skew as stale; hold the fallback to the stamp rule.
            if age_s < 0:
                age_s = TIMING_MAX_AGE_S + 1
        if age_s > TIMING_MAX_AGE_S:
            print(
                f"coverage_shards.py: stale {record.name}: "
                f"{age_s / 86400:.1f}d old (limit {TIMING_MAX_AGE_S / 86400:.0f}d);"
                " ignored, its files fall back to the median load",
                file=sys.stderr,
            )
            continue
        # Mode from the record's testsuite properties: a record timed
        # under -O (or before stamping existed) cannot balance standard
        # shards, so drop it like a stale one instead of mixing modes.
        record_mode: str | None = None
        for suite in tree.iter("testsuite"):
            for prop in suite.iter("property"):
                if prop.get("name") == "build_mode":
                    record_mode = prop.get("value")
                    break
            if record_mode is not None:
                break
        if record_mode != TIMING_BUILD_MODE:
            print(
                f"coverage_shards.py: {record.name} timed in build_mode"
                f" {record_mode!r}, not {TIMING_BUILD_MODE!r};"
                " ignored, its files fall back to the median load",
                file=sys.stderr,
            )
            continue
        dropped = 0
        for case in tree.iter("testcase"):
            classname = case.get("classname") or ""
            if classname in resolved_cache:
                path = resolved_cache[classname]
            else:
                path = _resolve_classname(root, classname, known_files=known_files)
                resolved_cache[classname] = path
            if path is None:
                dropped += 1
                continue
            raw_time = case.get("time")
            try:
                seconds = float(raw_time or "")
            except TypeError, ValueError:
                dropped += 1
                continue
            # Drop ``nan``/``inf``/negative times like unparseable ones: NaN
            # poisons the median and every load (min() piles all files on one
            # shard), and a negative load wins every least-loaded pick.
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


def junit_skip_counts(out_dir: Path) -> dict[str, int]:
    """Count ``skipped``/``xfail`` junit records by type, keyed ``"<record>:<type>"``.

    Report skips and expected failures separately from executed testcases.
    Unreadable records are checked by ``junit_problems``.
    """
    counts: dict[str, int] = {}
    for record in _shard_records(out_dir):
        try:
            tree = _parse_junit(record)
        except OSError, ET.ParseError, _JunitTooLarge:
            continue
        for case in tree.iter("testcase"):
            skipped = case.find("skipped")
            if skipped is None:
                continue
            kind = skipped.get("type") or "pytest.skip"
            key = f"{record.name}:{kind}"
            counts[key] = counts.get(key, 0) + 1
    return counts


# These integration files require capabilities the coverage runner does not provision.
_OPTIONAL_TOOL_SKIPS = {
    "tests/test_binsync_roundtrip.py": "REBREW_BINSYNC_PYTHON does not name a Python with binsync",
    "tests/test_borland31_roundtrip.py": "vendored Turbo C++ 3.1 toolchain not present",
    "tests/test_relative_includes.py": "rebrew/msvc:6.0-win32 image not built",
    "tests/test_toolchain_roundtrip.py": "docker image not built",
}


def _optional_tool_skip(root: Path, path: Path, skipped: ET.Element) -> bool:
    reason = _OPTIONAL_TOOL_SKIPS.get(path.relative_to(root).as_posix())
    if reason is None or skipped.get("type") != "pytest.skip":
        return False
    message = skipped.get("message") or ""
    if reason == "docker image not built":
        return (
            message.startswith("msvc-")
            and " docker image not built (run `rebrew toolchain build " in message
        )
    return message.startswith(reason)


def junit_problems(root: Path, out_dir: Path, expected: list[Path]) -> list[str]:
    """Proof each discovered file ran once: uncovered files and duplicates.

    A shard exiting 0 can still leave a file with no testcase in any
    ``junit-*.xml`` (truncated record, nothing collected), and the merge
    would pass without it. Uncovered files, testcases repeated across shard
    records, and unreadable records all fail the gate. A testcase carrying
    a ``<skipped>`` child never executed its body, so it covers nothing:
    a file whose every case skipped fails by name except for explicitly
    named integration files that recorded their known missing-tool skips.
    The coverage floor still measures only executed lines.
    """
    problems: list[str] = []
    seen: dict[tuple[str, str], str] = {}
    covered: set[Path] = set()
    optional: set[Path] = set()
    unexpected_skips: set[Path] = set()
    resolved_cache: dict[str, Path | None] = {}
    known_files = _known_test_files(root)
    # A record naming a file this run never handed out is stale or another
    # run's; it must not cover an expected file by coincidence. Fail.
    # Resolve each expected path once up front; per-testcase ``Path.resolve``
    # was a syscall for every junit row whose classname path spelling differed.
    expected_set: set[Path] = set()
    for path in expected:
        as_path = Path(path)
        expected_set.add(as_path)
        with contextlib.suppress(OSError):
            expected_set.add(as_path.resolve())
    path_resolve_cache: dict[Path, Path | None] = {}

    def _cached_resolve(path: Path) -> Path | None:
        if path in path_resolve_cache:
            return path_resolve_cache[path]
        try:
            resolved: Path | None = path.resolve()
        except OSError:
            resolved = None
        path_resolve_cache[path] = resolved
        return resolved

    for record in _shard_records(out_dir):
        try:
            tree = _parse_junit(record)
        except (OSError, ET.ParseError, _JunitTooLarge) as error:
            problems.append(f"unreadable {record.name}: {error}")
            continue
        for case in tree.iter("testcase"):
            classname = case.get("classname") or ""
            name = case.get("name") or ""
            key = (classname, name)
            first = seen.get(key)
            if first is not None:
                # A repeat within one record is a double-run like one across
                # records (file in two shards, or named twice by a filter).
                problems.append(
                    f"duplicate testcase {classname}::{name} in {first} and {record.name}"
                )
            else:
                seen[key] = record.name
            if classname in resolved_cache:
                path = resolved_cache[classname]
            else:
                path = _resolve_classname(root, classname, known_files=known_files)
                resolved_cache[classname] = path
            if path is not None and path not in expected_set:
                resolved = _cached_resolve(path)
                if resolved is None or resolved not in expected_set:
                    problems.append(
                        f"{record.name}: testcase {classname}::{name} ran from"
                        f" {path.relative_to(root)}, which this run never handed out"
                    )
                    continue
            if path is None:
                continue
            skipped = case.find("skipped")
            if skipped is None:
                covered.add(path)
            elif _optional_tool_skip(root, path, skipped):
                optional.add(path)
            else:
                unexpected_skips.add(path)
    for path in expected:
        if path not in covered and (path not in optional or path in unexpected_skips):
            problems.append(f"no testcase ran from {path.relative_to(root)}")
    return problems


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
        # Refuse -O (like the bench tools and pytest_ansi_env): balancing
        # timings would silently mix modes. Shards/merge still pin
        # PYTHONOPTIMIZE=0: the parent flag does not reach them (bare
        # ``sys.executable``), but an ambient ``PYTHONOPTIMIZE=1`` export
        # would strip asserts in the code whose coverage the floor reads.
        parser.error(
            "refusing to run coverage under -O: asserts are stripped, so "
            "shard timings and coverage cannot stand in for the shipped "
            "(standard) interpreter; re-run without -O"
        )
    shard_env = {**os.environ, "PYTHONOPTIMIZE": "0"}
    if args.shards < 1:
        parser.error("--shards must be at least 1")
    # ``type=float`` accepts nan/inf/-1: nan comparisons never clear a
    # floor, negatives make any coverage "pass", and values above 100
    # always fail. Refuse those before spawning shards.
    if not math.isfinite(args.fail_under) or args.fail_under < 0 or args.fail_under > 100:
        parser.error("--fail-under must be a finite percentage in 0..100")
    root = _project_root()
    out_dir = args.out_dir if args.out_dir.is_absolute() else root / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    # Read the previous timings before clearing; they balance this run. An
    # explicit --timings-dir is read-only; the clear still empties --out-dir's
    # previous shard records.
    timings_dir = (
        (args.timings_dir if args.timings_dir.is_absolute() else root / args.timings_dir)
        if args.timings_dir is not None
        else out_dir
    )
    global _REUSE_TIMING_RECORDS
    timing_records: list[Path] | None = None
    if args.timings_dir is not None:
        # An explicit (CI-restored) dir that is missing, unreadable, or empty
        # means the restore/upload contract broke: refuse, never size-fallback.
        # (No flag = local first run: size fallback.) An empty restored tree
        # would otherwise print SKIPPED-coverage-balancing and balance by
        # size while the caller believed timings had been restored.
        if not timings_dir.is_dir():
            parser.error(
                f"--timings-dir {timings_dir} does not exist; refusing to balance "
                "by byte size alone (omit the flag for a first/local run)"
            )
        timing_records = _timing_records(timings_dir)
        if not timing_records:
            parser.error(
                f"--timings-dir {timings_dir} holds no junit records; refusing to "
                "balance by byte size alone (omit the flag for a first/local run)"
            )
        # Offer the already-listed records so recorded_weights does not glob
        # timings_dir again. Cleared below even when a test replaces the
        # function, so a later real call cannot consume a stale list.
        with _REUSE_TIMING_RECORDS_LOCK:
            _REUSE_TIMING_RECORDS = timing_records
    try:
        weights = recorded_weights(root, timings_dir)
    finally:
        # Identity-checked clear: a peer main() may have published its own
        # pending list while ours ran; clearing unconditionally would wipe it.
        # ``timing_records`` only exists on the --timings-dir path.
        with _REUSE_TIMING_RECORDS_LOCK:
            if args.timings_dir is not None and _REUSE_TIMING_RECORDS is timing_records:
                _REUSE_TIMING_RECORDS = None
    if args.timings_dir is not None and not weights:
        # Records were present (checked above) but none usable: unreadable,
        # stale, or every case dropped. Treat like an empty restore — never
        # size-fallback under a key the caller believed matched.
        parser.error(
            f"--timings-dir {timings_dir} holds no usable per-test times "
            "(unreadable, stale, or unresolvable); refusing to balance by "
            "byte size alone (omit the flag for a first/local run)"
        )
    for stale in out_dir.glob("shard-*"):
        stale.unlink()
    # Always clear previous shard records from --out-dir, or ``junit_problems``
    # would read a stale ``junit-0.xml`` as this run's proof.
    for stale in _shard_records(out_dir):
        stale.unlink()
    # Consume a ``junit-test.xml`` read from --out-dir (same-dir timings) so a
    # later upload cannot publish a record predating this run; the next run
    # balances by this run's shard records. A separate --timings-dir stays
    # untouched.
    if timings_dir == out_dir:
        (out_dir / "junit-test.xml").unlink(missing_ok=True)
    # ``test_platforms.py`` runs only under ``make platforms`` / the CI
    # platforms job (every OS); sharding it here ran it twice per push on
    # ubuntu. ``discover_test_files`` keeps it for the collection audits;
    # the junit proof below takes this same filtered list as ``expected``,
    # so the exclusion is visible, not a silent skip.
    discovered = discover_test_files(root / "tests")
    files = [p for p in discovered if p.name != "test_platforms.py"]
    if len(files) != len(discovered):
        print(
            "SKIPPED-test-platforms: tests/test_platforms.py excluded from coverage shards"
            " (runs under 'make platforms' / CI platforms job only; see module docstring)",
            file=sys.stderr,
        )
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
    # Name the shard floor: a file heavier than the mean load sets wall time
    # regardless of balance or shard count. Recorded times only, not size.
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
    # One interpreter per shard: slipcover instruments only the process it starts.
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
        # Spawn failure or Ctrl+C mid-launch: kill spawned shards, close logs.
        for _index, log, proc, _t0 in runs:
            _stop_shard(proc)
            with contextlib.suppress(OSError):
                log.close()
        raise
    failed = []
    # One shared deadline for the wait phase (see ``shard_wait_timeout``).
    shard_deadline = time.monotonic() + SHARD_TIMEOUT_S

    def finish(index: int, log: IO[bytes], rc: int, t0: float) -> None:
        # Report each shard as it ends with its own elapsed time; index-order
        # waits gave later shards the slowest one's duration and held a failed
        # shard's log behind a hung earlier one.
        if rc != 0:
            failed.append(index)
        log.close()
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
                    # Test stand-ins without poll: bounded wait in index order.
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
        # Ctrl+C: stop siblings still running, close every log handle.
        for _index, log, proc, _t0 in runs:
            _stop_shard(proc)
            with contextlib.suppress(OSError):
                log.close()
        raise
    if failed:
        print(f"coverage_shards.py: shards {failed} failed", file=sys.stderr)
        return 1
    # A shard exiting 0 without a record would surface only as a merge
    # traceback after ``junit_problems`` passed; name it here first.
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
    # Say what the green verdict counted: a file whose cases all
    # skipped (absent tool) or xfailed still proved covered above.
    for key, count in sorted(junit_skip_counts(out_dir).items()):
        record_name, _, kind = key.partition(":")
        print(
            f"SKIPPED-coverage: {record_name} counted {count} {kind} testcase(s) as covered",
            file=sys.stderr,
        )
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
