"""solutions.py – Cross-function solution transfer database.

Records GA solution fingerprints (cflags, size) when functions reach
EXACT match. Seeds new GA runs from solved functions of the closest size
(same target first, matching cflags as tie-break) to reduce convergence time.

Storage: ``.rebrew/ga_runs.jsonl`` — one log line per GA
outcome, appended on the fly.  A win record carries the full solution
fingerprint (cflags, size, source, mutations); ``load_solutions`` derives
the winning entry per ``(target, symbol)`` (newest win) from the log.
Losses stay for ``--skip-recent`` / ``match history``, capped at
``_LOSS_RECORD_RETENTION`` so the log does not grow without bound; wins are
never pruned.
"""

from __future__ import annotations

import contextlib
import functools
import logging
import threading
from dataclasses import dataclass
lazy import dataclasses
lazy import hashlib
lazy import heapq
lazy import json
lazy import math
lazy import os
lazy from collections.abc import Generator, Iterator
lazy from datetime import UTC, datetime
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec

from rebrew.utils import BoundedLRU
lazy from rebrew.utils import (
    atomic_write_bytes,
    file_bytes_equal,
    file_lock,
    floor_places,
    is_racy_stat,
    parse_int_literal,
    replace_lone_surrogates,
)

log = logging.getLogger(__name__)

_REBREW_DIR = ".rebrew"
_GA_RUNS_FILE = "ga_runs.jsonl"

#: Cap on ``.1``/``.2`` backup generations searched for a free rotation slot.
_GA_BACKUP_ROTATION_MAX = 1000

#: Serializes in-process appends to ``ga_runs.jsonl``.  Parallel
#: ``match batch -j N`` stubs all call :func:`record_ga_run`; O_APPEND is
#: only atomic for writes ≤ PIPE_BUF, and a buffered text write of a large
#: win record can interleave with a sibling stub's line.
_GA_RUNS_APPEND_LOCK = threading.Lock()


@contextlib.contextmanager
def _ga_runs_append_lock(path: Path) -> Generator[None]:
    """Thread + cross-process lock around one JSONL append.

    Same discipline as :func:`rebrew.metadata.storage.metadata_write_lock`: the thread
    lock covers in-process workers; an advisory ``flock`` on a ``.lock``
    sidecar covers concurrent processes.
    """
    with _GA_RUNS_APPEND_LOCK, file_lock(Path(str(path) + ".lock")):
        yield


def utc_now_iso(now: datetime | None = None) -> str:
    """An aware UTC instant as an ISO 8601 stamp.

    The default source for every ``solved_at`` / ``ts`` this module writes.
    A replay supplies the instant instead (the ``solved_at=`` / ``ts=``
    arguments), so a re-run of one seed leaves a byte-identical file.
    A zone-less *now* is read as UTC, the same rule readers of the field
    apply, so a naive stamp never leaks into the log without an offset.

    With no instant the stamp is :func:`rebrew.utils.wall_clock`, never
    ``SOURCE_DATE_EPOCH``.
    """
    if now is None:
        from rebrew.utils import wall_clock

        moment = wall_clock()
    else:
        moment = now
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


def _normalise_ts(value: str) -> str:
    """Parse *value* as an instant and re-render it as an aware UTC stamp.

    A caller-supplied *ts* / *solved_at* is a string, so any zone it
    carries survives storage and the readers' zone-less-as-UTC rule never
    sees it.  Normalising here keeps one rule at the writer: every stored
    stamp names its offset, unparseable input passes through unchanged.
    """
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        return value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


@dataclass
class SolutionEntry:
    """Fingerprint of a GA-solved function."""

    symbol: str
    """Mangled symbol name (e.g. ``_my_func``)."""

    cflags: str
    """Winning compiler flags (e.g. ``/nologo /c /O2 /Gd``)."""

    size: int
    """Target function byte size."""

    source_file: str
    """Path to the source ``.c`` file, **relative to the project root**.

    :func:`save_solution` normalizes whatever the caller passes into this form,
    because the only reader (``rebrew match batch`` seeding) resolves it as
    ``project_root / source_file``.  An absolute path outside the project root
    is stored absolute and still resolves correctly."""

    target: str = ""
    """Target module name (e.g. ``SERVER``).  Empty for legacy single-target
    records.  Solutions are deduped by ``(target, symbol)`` so multi-target
    projects keep one winning entry per target."""

    score: float = 0.0
    """Best GA fitness score (0.0 = exact byte match)."""

    solved_at: str = ""
    """ISO 8601 timestamp of when the match was found; ``""`` until stamped.

    Empty means unstamped: :func:`save_solution` stamps it at write time via
    :func:`utc_now_iso`, so constructing an entry (the default factory here
    formerly read the wall clock) is pure and an entry built in a replay
    needs no clock at all until it is persisted.  Readers treat ``""`` as
    missing, exactly as a legacy record without the field.
    """

    generations: int = 0
    """How many GA generations the winning run used."""

    mutations: tuple[str, ...] = ()
    """Distinct ``mut_*`` operators applied during the winning run (the GA's
    ``applied_mutations`` at the win site).  Cross-function learning: a later
    function solved from a similar source can bias its own GA toward the
    operators that worked here (see ``rebrew match run`` similar-solution
    seeding)."""

    source_sha: str = ""
    """SHA-256 of ``source_file`` at win time; empty when it could not be read.

    A solution is a claim about a specific source: its ``cflags`` and
    ``mutations`` were derived from those exact bytes.  Seeding a later GA
    from a file that has since changed hands back a stale seed, and a
    stale *successful* seed biases the run harder than no seed at all, so
    :func:`find_similar` drops a solution whose file no longer hashes to
    this value.  Empty means "unpinned" (a legacy record, or an unreadable
    file at win time) and is kept — the store degrades to its old
    behaviour instead of discarding every pre-existing win."""


def _runs_path(project_root: Path) -> Path:
    """Return the ga_runs.jsonl path (no side effects)."""
    return project_root / _REBREW_DIR / _GA_RUNS_FILE


def _ensure_runs_dir(project_root: Path) -> Path:
    """Return the ga_runs.jsonl path, creating the directory if needed."""
    d = project_root / _REBREW_DIR
    d.mkdir(parents=True, exist_ok=True)
    return d / _GA_RUNS_FILE


_SOLUTION_ENTRY_FIELDS: frozenset[str] | None = None
_SOLUTION_ENTRY_FIELDS_LOCK = threading.Lock()


def _entry_from_record(item: dict[str, Any]) -> SolutionEntry | None:
    """Build a SolutionEntry from a win record.

    Returns None when the record is not a usable win (missing fields, wrong
    types) — a malformed record must not break seeding for the whole batch.
    """
    global _SOLUTION_ENTRY_FIELDS
    known = _SOLUTION_ENTRY_FIELDS
    if known is None:
        with _SOLUTION_ENTRY_FIELDS_LOCK:
            if _SOLUTION_ENTRY_FIELDS is None:
                _SOLUTION_ENTRY_FIELDS = frozenset(
                    f.name for f in dataclasses.fields(SolutionEntry)
                )
            known = _SOLUTION_ENTRY_FIELDS
    try:
        entry = SolutionEntry(**{k: v for k, v in item.items() if k in known})
    except TypeError:
        return None  # missing required field
    # JSON round-trips the tuple-typed `mutations` field as a list —
    # normalize it so downstream seeding reads a tuple.
    if not isinstance(entry.mutations, tuple):
        if isinstance(entry.mutations, str):
            return None  # a bare string would splat per character
        try:
            entry = dataclasses.replace(entry, mutations=tuple(entry.mutations))
        except TypeError:
            return None
    # Type-check the fields the readers rely on: a malformed record
    # (e.g. {"size": "abc"}) constructs fine but would raise TypeError
    # inside find_similar's abs(e.size - size), which the per-stub
    # except Exception turns into "Solution lookup failed" for the whole
    # batch.  Skip bad records instead.
    if (
        not isinstance(entry.symbol, str)
        or not entry.symbol
        or not isinstance(entry.cflags, str)
        or not isinstance(entry.source_file, str)
        or not isinstance(entry.target, str)
        or not isinstance(entry.size, int)
        or isinstance(entry.size, bool)
        or not isinstance(entry.generations, int)
        or isinstance(entry.generations, bool)
        or not isinstance(entry.solved_at, str)
        or not isinstance(entry.source_sha, str)
    ):
        return None
    # A null score is a win whose GA fitness was not finite; the fingerprint
    # is still good, so the record seeds later runs with the field default
    # rather than being dropped.
    if entry.score is None:
        entry = dataclasses.replace(entry, score=0.0)
    elif not isinstance(entry.score, (int, float)) or isinstance(entry.score, bool):
        return None
    else:
        try:
            if not math.isfinite(entry.score):
                return None
        except OverflowError:
            return None
    if not all(isinstance(m, str) for m in entry.mutations):
        return None
    return entry


def _wins_from_records(path: Path) -> list[SolutionEntry]:
    """Newest winning entry per ``(target, symbol)`` from the run log at *path*.

    Records that are not usable wins are skipped; the log order makes the
    last entry for a key win.
    """
    wins: dict[tuple[str, str], SolutionEntry] = {}
    records = _iter_run_records(path)
    try:
        for rec in records:
            if not rec.get("matched"):
                continue
            entry = _entry_from_record(rec)
            if entry is not None:
                wins[(entry.target, entry.symbol)] = entry
    finally:
        _close_run_records(records)
    return sorted(wins.values(), key=lambda e: (e.target, e.symbol))


def load_solutions(project_root: Path) -> list[SolutionEntry]:
    """Load winning solution entries (newest win per ``(target, symbol)``).

    Derived from ``.rebrew/ga_runs.jsonl`` win records.  Returns [] when
    nothing is stored (never raises).
    """
    return _wins_from_records(_runs_path(project_root))


def _iter_run_records(path: Path) -> Generator[dict[str, Any]]:
    """Yield dict records from a JSONL file (skips malformed lines).

    The file stays open until this generator is exhausted or closed. Call
    ``close()`` when ending iteration early and retaining the generator.
    """
    if not path.exists():
        return
    try:
        fh = path.open(encoding="utf-8", errors="replace")
    except OSError:
        log.warning("Cannot read GA run log %s — solution seeding disabled", path, exc_info=True)
        return
    bad_lines = 0
    with fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = msgspec.json.decode(line)
            except ValueError:
                bad_lines += 1
                continue
            if isinstance(record, dict):
                yield record
    if bad_lines:
        # One corrupt line must not kill seeding, but zero signal would hide
        # a truncated write that drops every subsequent win record.
        log.warning(
            "Skipped %d malformed line(s) in GA run log %s — check for truncated writes",
            bad_lines,
            path,
        )


def _close_run_records(records: Iterator[dict[str, Any]]) -> None:
    """Close a run-record iterator so its file handle is released promptly.

    A consumer that stops early (a ``break``, an exception) leaves the
    generator suspended at its ``yield`` with the file open; ``close()``
    unwinds it through the ``with`` and frees the descriptor without
    waiting for the garbage collector.
    """
    close = getattr(records, "close", None)
    if close is not None:
        close()


def load_solutions_file(path: Path) -> list[SolutionEntry]:
    """Load solution entries from another project's run log.

    Supports cross-project seeding: ``rebrew match batch --seed-solutions-file
    ../other-project/.rebrew/ga_runs.jsonl`` transfers winning
    cflags/source fingerprints between projects sharing a compiler.
    Returns an empty list when the file is missing or malformed (never
    raises).
    """
    return _wins_from_records(path)


#: Bounded ``(path, mtime_ns, size, ino, ctime_ns) -> sha256`` memo for
#: :func:`_source_sha`.  Batch seeding calls :func:`find_similar` once per
#: stub with the same preloaded entry list, so without this the same handful
#: of sources would be re-hashed once per stub.
_SOURCE_SHA_CACHE_MAX = 128

#: Bounded cache for :func:`_normalize_cflags`; one entry per distinct
#: cflags string in the solution DB plus the caller's own.
_NORMALIZED_CFLAGS_CACHE = 256
_SOURCE_SHA_CACHE: BoundedLRU[tuple[str, int, int, int, int], str] = BoundedLRU(
    _SOURCE_SHA_CACHE_MAX
)


def _source_sha(path: Path) -> str:
    """SHA-256 of *path*, or "" when it cannot be read.

    Keyed on the file's inode metadata, so an in-place edit that changes size,
    mtime, or change time re-hashes; a missing or unreadable file returns "",
    which :func:`_is_stale` treats as "unverifiable, keep".
    """
    try:
        st = path.stat()
    except OSError:
        return ""
    # Inside the racily-clean window a same-size rewrite can share this key
    # with the bytes the memo holds (``utils.is_racy_stat``): never trust or
    # publish a stat-keyed digest there, or an edited source reads as the
    # bytes a win was recorded against.
    racy = is_racy_stat(st.st_mtime_ns)
    key = (str(path), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    if not racy:
        hit = _SOURCE_SHA_CACHE.get(key)
        if hit is not None:
            return hit
    try:
        with path.open("rb") as fh:
            digest = hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return ""
    if not racy:
        _SOURCE_SHA_CACHE.put(key, digest)
    return digest


def _is_stale(project_root: Path, entry: SolutionEntry) -> bool:
    """Whether *entry*'s source file changed since the win.

    Unpinned entries (no ``source_sha``, or a source that cannot be read) are
    never stale: the store keeps every pre-existing win rather than
    discarding wins it cannot verify.
    """
    if not entry.source_sha or not entry.source_file:
        return False
    p = Path(entry.source_file)
    if not p.is_absolute():
        p = project_root / p
    current = _source_sha(p)
    return bool(current) and current != entry.source_sha


def _relative_source(project_root: Path, source_file: str) -> str:
    """Normalize *source_file* to a path relative to *project_root*.

    Callers pass absolute paths, cwd-relative paths, or paths already relative
    to the project root.  Anything that resolves under the project root becomes
    root-relative.  An absolute path outside the root is stored absolute so it
    still resolves unambiguously; a relative path outside the root is kept as
    given and is assumed to be project-root-relative by the reader.
    """
    if not source_file:
        return source_file
    p = Path(source_file)
    try:
        resolved = p if p.is_absolute() else (Path.cwd() / p)
        return resolved.resolve().relative_to(project_root.resolve()).as_posix()
    except ValueError, OSError:
        return str(p) if p.is_absolute() else source_file


def save_solution(project_root: Path, entry: SolutionEntry) -> None:
    """Record a solution win (appended to the GA run log).

    A win is one record in ``ga_runs.jsonl`` carrying the full fingerprint —
    ``load_solutions`` derives the newest win per ``(target, symbol)`` from
    the log, so no dedup rewrite is needed here.

    ``entry.source_file`` is normalized to a project-root-relative path so all
    writers agree on the base the reader assumes.  The file's content hash is
    recorded at win time so :func:`find_similar` can drop the solution once
    the source moves on.

    An entry with no ``solved_at`` is stamped here — at the persist seam,
    not at construction — so the wall clock (never ``SOURCE_DATE_EPOCH``) is
    read once per write and a built-but-unsaved entry never carries a
    timestamp its replay twin would not share.
    """
    if not entry.solved_at:
        entry = dataclasses.replace(entry, solved_at=utc_now_iso())
    relative = _relative_source(project_root, entry.source_file)
    record_ga_run(
        project_root,
        target=entry.target,
        va="",
        symbol=entry.symbol,
        matched=True,
        score=entry.score,
        generations=entry.generations,
        cflags=entry.cflags,
        size=entry.size,
        source_file=relative,
        source_sha=entry.source_sha or _source_sha(project_root / relative),
        mutations=list(entry.mutations),
        solved_at=entry.solved_at,
    )


def save_solutions(project_root: Path, entries: list[SolutionEntry]) -> None:
    """Record solution wins (batch form — one append per entry, no rewrite).

    Same record as :func:`save_solution`; the log is append-only so a batch
    costs N line-appends, never a whole-file read-modify-write.

    Entries append in entry-identity order, not caller order: parallel
    batch workers fill the list in completion order, and
    :func:`find_similar` breaks ties by file order.
    """
    # The key is total over the entry, so two wins recorded for one
    # (target, symbol) land in the same order whichever thread finished
    # first.  Sorting on (target, symbol) alone left the duplicate pair in
    # caller order, and the log keeps the later of the pair — so under -j N
    # thread timing, not the seed, decided which win was kept.
    for entry in sorted(
        entries,
        key=lambda e: (
            e.target,
            e.symbol,
            e.source_file,
            e.score,
            e.source_sha,
            tuple(e.mutations),
            e.cflags,
            e.size,
            e.generations,
            e.solved_at,
        ),
    ):
        save_solution(project_root, entry)


def find_similar(
    project_root: Path,
    size: int,
    cflags: str = "",
    target: str = "",
    top_k: int = 5,
    entries: list[SolutionEntry] | None = None,
) -> list[SolutionEntry]:
    """Find solved functions most similar to the given target.

    Similarity heuristic (simple, deterministic, no ML):
      0. Prefer entries whose target equals *target*, including an empty name.
      1. Closest function size (absolute difference)
      2. Tie-break: prefer matching cflags (exact match after normalization)

    *entries* allows callers to pass a single preloaded solutions list when
    calling in a loop (e.g. the batch seeding loop), avoiding one file read
    + parse per stub.

    A solution whose source file has changed since the win is dropped: its
    ``cflags`` and ``mutations`` describe bytes that no longer exist, and
    seeding from it biases the run toward flags the file no longer needs.
    Ranking happens first, so *top_k* is filled from the freshest
    candidates rather than short when a near-size match went stale.

    Returns up to *top_k* entries, sorted by similarity (best first).
    """
    all_entries = list(load_solutions(project_root) if entries is None else entries)
    if not all_entries or top_k <= 0:
        return []
    cflags_norm = _normalize_cflags(cflags)

    def _sort_key(e: SolutionEntry) -> tuple[Any, ...]:
        size_diff = abs(e.size - size)
        # Cflags similarity: 0 if exact match, 1 otherwise
        e_cflags = _normalize_cflags(e.cflags)
        cflags_match = 0 if e_cflags == cflags_norm else 1
        same_target = 0 if e.target == target else 1
        # Total tie-break on content: entries equal on similarity must not
        # keep caller order (local-then-cross-project merges, parallel batch
        # completion), or the same seed picks a different seeding source.
        muts = e.mutations if isinstance(e.mutations, tuple) else tuple(e.mutations)
        return (
            same_target,
            size_diff,
            cflags_match,
            e.target,
            e.symbol,
            e.source_file,
            e.cflags,
            e.size,
            e.score,
            e.source_sha,
            muts,
        )

    fresh: list[SolutionEntry] = []
    if len(all_entries) > max(top_k * 8, 64):
        for e in heapq.nsmallest(top_k * 2, all_entries, key=_sort_key):
            if not _is_stale(project_root, e):
                fresh.append(e)
                if len(fresh) == top_k:
                    return fresh
        fresh.clear()

    all_entries.sort(key=_sort_key)
    for e in all_entries:
        if len(fresh) == top_k:
            break
        if not _is_stale(project_root, e):
            fresh.append(e)
    return fresh


@functools.lru_cache(maxsize=_NORMALIZED_CFLAGS_CACHE)
def _normalize_cflags(cflags: str) -> str:
    """Normalize cflags for comparison: strip /nologo /c /fo* /fe*, sort remainder case-insensitively.

    Cached: the result depends only on the string, and ranking a batch of
    solutions normalizes every entry on every call.
    """
    parts = cflags.split()
    skip = {"/nologo", "/c"}
    meaningful = sorted(
        (p for p in parts if p.lower() not in skip and not p.lower().startswith(("/fo", "/fe"))),
        key=str.lower,
    )
    return " ".join(meaningful)


# ---------------------------------------------------------------------------
# GA run log — one append-only JSONL for every outcome (wins + losses).
# ---------------------------------------------------------------------------
#
# Wins carry the full solution fingerprint, so `load_solutions` derives the
# winning entry per (target, symbol) from this same log — no second file.
#
# Replaying a stub (same seed, same source, same outcome) writes the same
# record again, so a repeat already in the log is dropped rather than
# appended: every consumer counts records (`--skip-recent`, `match history`),
# and a duplicate says "ran twice" where the truth is "ran once, re-entered".
# The check spans the whole tail window, not just the final line, because a
# batch (`match batch`) appends one record per stub and a replayed batch only
# ever matches its own last record, never the first one it repeats.

#: Fields that differ between two otherwise identical runs.
_VOLATILE_RECORD_FIELDS = frozenset({"ts", "solved_at"})

#: How far back the repeat check reads.  Sized to hold a full-project batch
#: replay (a record is a few hundred bytes); a repeat that falls outside it is
#: appended, which is safe: the only cost of a miss is the duplicate the drop
#: was meant to avoid.
_TAIL_READ_BYTES = 1024 * 1024

#: Bounded check for *any* record. The 1 MiB tail window above is sized for a
#: batch replay; a record older than that window (or pruned away) would
#: otherwise append a second copy on replay, and ``load_solutions`` derives
#: the newest win per ``(target, symbol)`` from the log. Wins are never
#: pruned, so a whole-file scan that stops at the first match closes that
#: gap; losses are retained (20k) so the scan stays bounded.
_WIN_SCAN_CHUNK_BYTES = 64 * 1024

#: How far before the window the tail read reaches to cover the record the
#: window opens inside.  A record is a few hundred bytes; this is the slack
#: that keeps one oversized line from putting the whole tail out of reach.
_TAIL_ALIGN_BYTES = 64 * 1024

#: Non-winning records the log keeps, and the log size that triggers a
#: prune.  The floor sits well above the repeat-check window, so a prune
#: never shrinks the log below what that window already read.
_LOSS_RECORD_RETENTION = 20_000
_PRUNE_MIN_BYTES = 4 * _TAIL_READ_BYTES


def _tail_records(path: Path) -> list[dict[str, Any]]:
    """Well-formed records in the tail window of *path*, oldest first.

    A torn or malformed line is skipped rather than aborting the scan: one
    unreadable line must not turn every later append into a duplicate.
    """
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - _TAIL_READ_BYTES)
            aligned = max(0, start - _TAIL_ALIGN_BYTES)
            fh.seek(aligned)
            tail = fh.read().decode("utf-8", errors="replace")
    except OSError as exc:
        if path.exists():
            log.warning("cannot read GA run log %s for tail scan: %s", path, exc)
        return []
    lines = tail.splitlines()
    if aligned:
        lines = lines[1:]
    records: list[dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = msgspec.json.decode(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _recent_run_keys(path: Path) -> set[str]:
    """Run keys in the tail window of *path*.

    The duplicate check only needs keys, not records: reading the whole
    tail and re-serializing every record on every append was O(tail) JSON
    work per GA run, paid again for every record in a batch replay.
    """
    return {_run_key(r) for r in _tail_records(path)}


def _win_present(path: Path, key: str) -> bool:
    """True when a record with run key *key* is anywhere in *path*.

    Streams the log in chunks (keeping the last partial line across a
    chunk), so the check stays bounded on an unbounded log and stops at
    the first match. Every record is scanned this way: a replay past the
    tail window is the case the tail check misses, and losses are capped
    at ``_LOSS_RECORD_RETENTION`` so the scan is bounded. A torn or
    malformed line is skipped, never fatal.
    """
    try:
        with path.open("rb") as fh:
            pending = b""
            while chunk := fh.read(_WIN_SCAN_CHUNK_BYTES):
                lines = (pending + chunk).splitlines(keepends=True)
                pending = lines.pop() if lines and not lines[-1].endswith(b"\n") else b""
                for raw in lines:
                    stripped = raw.decode("utf-8", errors="replace").strip()
                    if not stripped:
                        continue
                    try:
                        record = msgspec.json.decode(stripped)
                    except ValueError:
                        continue
                    if isinstance(record, dict) and _run_key(record) == key:
                        return True
            if pending.strip():
                try:
                    record = msgspec.json.decode(pending.decode("utf-8", errors="replace").strip())
                except ValueError:
                    record = None
                if isinstance(record, dict) and _run_key(record) == key:
                    return True
    except OSError as exc:
        if path.exists():
            log.warning("cannot read GA run log %s while checking for a prior win: %s", path, exc)
        return False
    return False


def _run_key(record: dict[str, Any]) -> str:
    """Identity of the run a record describes, clock fields aside.

    Sorted, so two records differing only in JSON key order compare equal.
    ``va`` is normalized to its integer value: callers pass it as an int,
    a ``0x…`` string or a decimal string for the same address, and those
    spellings must not look like different runs (or the same run twice).
    """
    fields = {k: v for k, v in record.items() if k not in _VOLATILE_RECORD_FIELDS}
    va = fields.get("va")
    if isinstance(va, str) and va:
        with contextlib.suppress(ValueError):
            fields["va"] = str(parse_int_literal(va.strip()))
    elif isinstance(va, int) and not isinstance(va, bool):
        fields["va"] = str(va)
    return json.dumps(fields, sort_keys=True, default=str)


def _line_matches_run_key(
    raw: bytes,
    key: str,
    target: str,
    symbol: str,
    matched: bool,
    symbol_needle: bytes | None,
) -> bool:
    """True when raw JSONL line *raw* encodes a record matching *key*."""
    if symbol_needle is not None and symbol_needle not in raw and b"\\u" not in raw:
        return False
    stripped = raw.strip()
    if not stripped:
        return False
    try:
        record = msgspec.json.decode(stripped)
    except ValueError:
        return False
    if not isinstance(record, dict):
        return False
    if (
        record.get("symbol") != symbol
        or record.get("target") != target
        or record.get("matched") != matched
    ):
        return False
    return _run_key(record) == key


def _record_present(path: Path, key: str, target: str, symbol: str, matched: bool) -> bool:
    """True when a record with run key *key* is already in *path*.

    Reads the tail window first; when the tail covers the entire file (size <=
    ``_TAIL_READ_BYTES + _TAIL_ALIGN_BYTES``), skips the full-file scan.
    Pre-filters raw lines by *symbol* and decoded records by
    ``(target, symbol, matched)`` before invoking :func:`_run_key`.
    """
    symbol_needle = (
        symbol.encode("ascii")
        if symbol and symbol.isascii() and '"' not in symbol and "\\" not in symbol
        else None
    )
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return False
            start = max(0, size - _TAIL_READ_BYTES)
            aligned = max(0, start - _TAIL_ALIGN_BYTES)
            fh.seek(aligned)
            tail_bytes = fh.read()
            lines = tail_bytes.splitlines()
            if aligned:
                lines = lines[1:]
            for raw in lines:
                if _line_matches_run_key(raw, key, target, symbol, matched, symbol_needle):
                    return True
            if aligned == 0:
                return False
            fh.seek(0)
            remaining = start
            pending = b""
            while remaining > 0:
                chunk = fh.read(min(_WIN_SCAN_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                chunk_lines = (pending + chunk).splitlines(keepends=True)
                pending = (
                    chunk_lines.pop()
                    if chunk_lines and not chunk_lines[-1].endswith(b"\n")
                    else b""
                )
                for raw in chunk_lines:
                    if _line_matches_run_key(raw, key, target, symbol, matched, symbol_needle):
                        return True
            if pending.strip() and _line_matches_run_key(
                pending, key, target, symbol, matched, symbol_needle
            ):
                return True
    except OSError as exc:
        if path.exists():
            log.warning("cannot read GA run log %s for duplicate check: %s", path, exc)
        return False
    return False


def record_ga_run(
    project_root: Path,
    *,
    target: str,
    va: str | int,
    symbol: str,
    matched: bool,
    score: float | None = None,
    generations: int = 0,
    rng_seed: int | None = None,
    cflags: str = "",
    size: int = 0,
    source_file: str = "",
    source_sha: str = "",
    mutations: list[str] | None = None,
    solved_at: str = "",
    ts: str = "",
) -> Path:
    """Append one GA outcome to ``.rebrew/ga_runs.jsonl`` (append-only).

    Win-only fields (*cflags*, *size*, *source_file*, *mutations*) turn the
    record into a solution fingerprint readable by ``load_solutions``.
    *rng_seed* is the seed the GA ran from; replay the stub with
    ``rebrew match run --seed <rng_seed>``.

    A record identical to one already in the log apart from
    *ts* / *solved_at* is a replay of a run already recorded, so it is
    dropped: re-running a seed, alone or as a batch, must not inflate the
    count ``--skip-recent`` and ``match history`` read. The tail check runs first. If it misses,
    search the full log for the run key before appending.

    The record is on disk before this returns (see :func:`_append_durable`):
    the log is the only copy of a run that cost hours to produce.

    *ts* / *solved_at* are the UTC instant the run itself finished, supplied
    by a batch worker that still holds it.  Stamping them here instead would
    date every record in a batch to the moment the batch ended, so a 30-hour
    ``match batch`` files 500 runs under one hour-30 timestamp and
    ``--skip-recent`` then re-runs the ones that finished 30 hours ago.
    """
    finished = ts or utc_now_iso()
    record: dict[str, Any] = {
        "ts": _normalise_ts(finished),
        "target": target,
        "va": str(va),
        "symbol": symbol,
        "matched": bool(matched),
    }
    if score is not None:
        # A non-finite score is stored as null: json.dumps would write a bare
        # Infinity, which is not valid JSON and breaks every later reader.
        # ``isfinite``/``float`` raise OverflowError on a huge int past float
        # range; that reads as non-finite here, not as a crash after the run.
        try:
            finite = (
                isinstance(score, (int, float))
                and not isinstance(score, bool)
                and math.isfinite(score)
            )
        except OverflowError:
            finite = False
        # Floor, not round: a persisted 0.0999999 rounded to 0.1 would
        # read back as not-exact in history/skip-recent consumers.
        record["score"] = floor_places(float(score), 2) if finite else None
    if generations:
        with contextlib.suppress(OverflowError, TypeError, ValueError):
            record["generations"] = int(generations)
    if rng_seed is not None:
        record["rng_seed"] = rng_seed
    if matched:
        # Solution fingerprint (see SolutionEntry) — only wins seed later runs.
        record["cflags"] = cflags
        record["size"] = size if isinstance(size, int) and not isinstance(size, bool) else 0
        if source_file:
            record["source_file"] = source_file
        if source_sha:
            record["source_sha"] = source_sha
        if mutations:
            record["mutations"] = list(mutations)
        record["solved_at"] = _normalise_ts(solved_at or finished)
    # A symbol or source path carrying surrogateescape code points (a
    # non-UTF-8 disk name, a legacy-encoded source read) makes
    # ``msgspec.json.encode`` raise UnicodeEncodeError after the GA run
    # already finished; replace them with U+FFFD first, as the metadata
    # writers do, so the record lands degraded instead of being lost.
    record = {
        key: (
            replace_lone_surrogates(value)
            if isinstance(value, str)
            else [
                replace_lone_surrogates(item) if isinstance(item, str) else item for item in value
            ]
            if isinstance(value, list)
            else value
        )
        for key, value in record.items()
    }
    p = _ensure_runs_dir(project_root)
    line = msgspec.json.encode(record).decode("utf-8") + "\n"
    key = _run_key(record)
    rec_target = str(record["target"])
    rec_symbol = str(record["symbol"])
    rec_matched = bool(record["matched"])
    with _ga_runs_append_lock(p):
        if _record_present(p, key, rec_target, rec_symbol, rec_matched):
            return p
        _append_durable(p, line)
        _prune_loss_records(p)
    return p


def _append_durable(path: Path, line: str) -> None:
    """Append *line* to *path* and return only once it has reached the disk.

    This log is the only record of a GA outcome: a win costs the run that
    produced it, hours of compile-and-compare, and it is the fingerprint later
    runs seed from.  A buffered append acknowledged at close survives the
    process dying but not the host losing power, so the win could be gone with
    nothing left to say it ever happened.  One fsync per recorded run is
    nothing beside the run itself, and the directory is synced when the log is
    created so the file does not vanish with its own directory entry.
    """
    existed = path.exists()
    # O_NOFOLLOW: a symlink planted at the log path must not redirect the
    # append outside the project (the atomic writers in rebrew.utils replace
    # such a link; an append cannot, so it refuses instead).  O_NOFOLLOW is
    # absent on some platforms (Windows); getattr keeps those hosts working.
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        # Terminate a torn tail left by a crash mid-append: without the
        # separator this record fuses onto the fragment as one undecodable
        # line, so a retry silently loses the run it just recorded (and
        # every re-run repeats the loss).  Same guard as collect-pairs.
        prefix = b""
        size = os.fstat(fd).st_size
        if size:
            os.lseek(fd, size - 1, os.SEEK_SET)
            if os.read(fd, 1) != b"\n":
                prefix = b"\n"
        view = memoryview(prefix + line.encode("utf-8"))
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    if not existed:
        # A file created but not yet linked into a synced directory can be
        # dropped by a crash although its own bytes were fsynced.  The open
        # is inside the suppress too: a directory that cannot be opened
        # O_RDONLY (some container overlay mounts) must not turn a durable win
        # into an exception from the caller.
        with contextlib.suppress(OSError):
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)


def _prune_loss_records(path: Path) -> None:
    """Drop all but the newest ``_LOSS_RECORD_RETENTION`` non-winning records.

    Wins are never pruned: each carries a solution fingerprint
    ``load_solutions`` reads back, and losing one would strand a solved
    function.  Losses are the bulk of the log and no consumer needs the
    whole of them (``--skip-recent`` and ``match history`` read a recent
    window), so an unpruned log grows forever.  A log under the size floor
    is left alone, so the cost of the check is a ``stat`` on the hot append
    path.  A line that does not parse is kept: pruning is housekeeping, not
    a filter, and dropping a record nobody can read loses data silently.
    """
    try:
        if path.stat().st_size <= _PRUNE_MIN_BYTES:
            return
    except OSError:
        return
    # Raw bytes, not a lossy text read: ``errors="replace"`` would turn an
    # undecodable byte into U+FFFD before the write below, permanently
    # corrupting a line that was only unreadable to this decode (a foreign
    # writer, a torn tail).  Unparseable lines are kept either way; the
    # JSON check below decodes strictly so an unreadable line stays unknown.
    try:
        raw_lines = path.read_bytes().splitlines(keepends=True)
    except OSError:
        log.warning("Cannot read GA run log %s for pruning", path, exc_info=True)
        return
    keep: list[bool] = []
    losses_kept = 0
    for raw_bytes in reversed(raw_lines):
        parsed: Any = None
        with contextlib.suppress(ValueError):
            parsed = msgspec.json.decode(raw_bytes.strip())
        is_loss = isinstance(parsed, dict) and not bool(parsed.get("matched"))
        keep_now = not is_loss or losses_kept < _LOSS_RECORD_RETENTION
        if is_loss and keep_now:
            losses_kept += 1
        keep.append(keep_now)
    kept = [raw for raw, keep_now in zip(raw_lines, reversed(keep), strict=True) if keep_now]
    if len(kept) == len(raw_lines):
        return
    # Publish through the shared atomic replace, not a hand-rolled
    # ``write_text`` + ``os.replace``: this rewrite republishes the whole log,
    # wins included, and a bare replace leaves the new inode's blocks in page
    # cache only.  A power cut can then leave the file published and empty,
    # dropping every win in it — the one store with no other copy.  The shared
    # helper fsyncs the temp file and the parent directory before and after the
    # replace, and removes its temp on failure, so the log survives a crash
    # mid-prune.  Kept lines are republished as their original bytes, so an
    # undecodable line survives a prune byte-for-byte instead of being
    # rewritten with U+FFFD replacements.
    try:
        atomic_write_bytes(path, b"".join(kept))
    except OSError:
        log.warning("Cannot prune GA run log %s", path, exc_info=True)


def load_ga_runs(
    project_root: Path,
    *,
    target: str = "",
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Read recent GA run records, newest first, optionally filtered by *target*.

    Malformed lines are skipped.  Returns at most *limit* records.

    Uses a bounded deque (maxlen=limit): the log is append-only and
    chronological, so only the newest ``limit`` records can be returned —
    keeping the whole (unbounded) history in memory per call was wasted
    work once the log grows past thousands of runs (``match history`` and
    batch ``--skip-recent`` read it every run).  A consumer that needs the
    whole log (an aggregate, not a tail) iterates :func:`iter_ga_runs`.
    """
    from collections import deque

    p = _runs_path(project_root)
    if not p.exists():
        return []
    # Bounded deque: the log is append-only and chronological, so only the
    # newest ``limit`` records can be returned.  The bound is applied AFTER
    # target filtering so "limit" means "up to limit records for this
    # target" (a filtered target must not lose its older records to other
    # targets' newer ones).
    records: deque[dict[str, Any]] = deque(maxlen=limit)
    try:
        for record in iter_ga_runs(project_root, target=target):
            records.append(record)
    except OSError:
        log.warning("Cannot read GA run log %s", p, exc_info=True)
        return []
    out = list(records)
    out.reverse()  # newest first
    return out


def iter_ga_runs(project_root: Path, *, target: str = "") -> Generator[dict[str, Any]]:
    """Yield every GA run record in *project_root*'s log, oldest first.

    Streams the append-only log, so a consumer that folds the records into
    an aggregate (the best score per function) sees the whole history
    instead of a newest-N window that silently drops an older, better run
    once the log grows past that N.  The target filter runs after decoding each record.

    The underlying file handle closes when this generator is closed, so a
    consumer that stops early releases the descriptor without waiting for
    collection.
    """
    records = _iter_run_records(_runs_path(project_root))
    try:
        for record in records:
            if target and record.get("target") != target:
                continue
            yield record
    finally:
        _close_run_records(records)


GA_BACKUP_FILENAME = "ga_runs.backup.jsonl"


def ga_runs_backup_path(backup_dir: Path) -> Path:
    """Path of the portable backup inside *backup_dir*."""
    return backup_dir / GA_BACKUP_FILENAME


def _require_ga_backup_off_tree(project_root: Path, backup_dir: Path) -> None:
    """Refuse a GA-log backup destination inside the project tree.

    The GA log is the only copy of wins that cost hours to produce, so a
    backup beside it shares its failure domain (tree loss, a stray
    ``rm -rf`` of the checkout, a destructive sweep): the copy would
    vanish with the original.  Same rule — and same resolve semantics —
    as ``metadata backup`` (``_require_off_tree``): a symlinked in-tree
    destination is refused too.
    """
    root_resolved = project_root.resolve()
    dest_resolved = backup_dir.resolve()
    if dest_resolved == root_resolved or dest_resolved.is_relative_to(root_resolved):
        raise ValueError(
            f"GA-log backup directory {backup_dir} is inside the project tree {project_root}; "
            "choose an off-tree directory so the copy survives loss of the tree"
        )


def backup_ga_runs(project_root: Path, backup_dir: Path) -> Path:
    """Copy the irreplaceable GA log to *backup_dir* and verify the copy.

    The log is gitignored and holds win fingerprints a re-run cannot
    reproduce, so losing the working tree loses that history.  This copy
    is the off-tree backup the docs ask the operator to arrange.  The
    destination is written through the shared atomic replace (fsync of
    temp file and directory), then re-read and compared byte-for-byte
    with the source; a short or torn copy raises instead of reporting
    success.  A missing log raises ``FileNotFoundError`` rather than
    writing an empty backup that a later restore would mistake for history.

    The destination must be off-tree (:func:`_require_ga_backup_off_tree`):
    a copy inside the project tree shares the log's failure domain and
    vanishes with it.  Repeat backups to the same directory rotate the
    previous copy aside to a ``.1`` / ``.2`` sibling instead of
    overwriting the only earlier generation.  The snapshot is taken
    under the append lock so a concurrent GA winner cannot land between
    the copy and its verification.
    """
    source = _runs_path(project_root)
    if not source.is_file():
        raise FileNotFoundError(f"no GA run log at {source}")
    _require_ga_backup_off_tree(project_root, backup_dir)
    with _ga_runs_append_lock(source):
        payload = source.read_bytes()
        dest = ga_runs_backup_path(backup_dir)
        # Hold the destination's transaction across rotate-write-verify:
        # two processes backing up different logs to one directory
        # otherwise interleave rotation/write and lose a generation or
        # fail verification on each other's bytes.  Lock order is
        # source -> dest everywhere here, so no inversion.
        from rebrew.metadata.locking import file_transaction

        with file_transaction(dest.parent, dest.name):
            previous = dest.read_bytes() if dest.is_file() else None
            if previous is not None and previous != payload:
                # Keep the earlier generation: a scheduled backup to the same
                # directory must not destroy the previous point-in-time copy.
                rotated = dest.with_name(dest.name + ".1")
                if rotated.is_file() and not file_bytes_equal(rotated, previous):
                    # Bound the rotation search: suffixes are distinct files,
                    # but an unbounded scan would run until the filesystem
                    # rejects an overlong name instead of failing cleanly.
                    for n in range(1, _GA_BACKUP_ROTATION_MAX + 1):
                        candidate = dest.with_name(f"{dest.name}.{n + 1}")
                        if not candidate.is_file() or file_bytes_equal(candidate, previous):
                            rotated = candidate
                            break
                    else:
                        raise ValueError(
                            f"GA run log backup rotation exhausted at {dest} "
                            f"({_GA_BACKUP_ROTATION_MAX} generations)"
                        )
                if not rotated.is_file() or not file_bytes_equal(rotated, previous):
                    atomic_write_bytes(rotated, previous, mode=0o644)
            atomic_write_bytes(dest, payload, mode=0o644)
            if not file_bytes_equal(dest, payload):
                raise ValueError(f"GA run log backup verification failed for {dest}")
    return dest


def restore_ga_runs(backup: Path, project_root: Path) -> Path:
    """Install a backup made by :func:`backup_ga_runs` back as the GA log.

    The current log, if any, is first preserved as
    ``ga_runs.jsonl.before-restore`` beside it, so a restore pointed at the
    wrong backup is itself reversible.  Malformed lines are carried as-is
    with a warning instead of refusing the restore: a crash mid-append
    tears the tail, the next append seals the fragment permanently, and
    the readers here already skip such lines — refusing would strand the
    log (and, through the bundle path, the stores beside it) unbacked
    after exactly that crash.  The preserve-and-replace runs under the append lock, so a concurrent
    :func:`record_ga_run` cannot append to the old inode after the sidecar
    was taken (losing its win) or land between the replace and the
    verification read (failing it).
    """
    if not backup.is_file():
        raise FileNotFoundError(f"no GA run log backup at {backup}")
    raw = backup.read_bytes()
    bad_lines = 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            parsed = msgspec.json.decode(line)
        except ValueError:
            bad_lines += 1
            continue
        if not isinstance(parsed, dict):
            bad_lines += 1
    if bad_lines:
        log.warning(
            "GA run log backup %s carries %d malformed line(s); installed as-is "
            "(readers skip them)",
            backup,
            bad_lines,
        )
    dest = _runs_path(project_root)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with _ga_runs_append_lock(dest):
        if dest.is_file():
            current = dest.read_bytes()
            # Keep every displaced log.  A re-run of the same restore finds the
            # sidecar already holding these bytes and does nothing; a later
            # restore of a different log rotates the sidecar aside, because it
            # is the only copy of what the first restore displaced.
            if current != raw:
                from rebrew.metadata.sqlite import preserve_displaced

                preserve_displaced(dest, current, 0o644)
        atomic_write_bytes(dest, raw, mode=0o644)
        if not file_bytes_equal(dest, raw):
            raise ValueError(f"GA run log restore verification failed for {dest}")
    return dest
