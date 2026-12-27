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
    counted,
    file_bytes_equal,
    file_lock,
    floor_places,
    is_racy_stat,
    parse_int_literal,
    replace_lone_surrogates,
    resolved_path,
    try_parse_int,
)

log = logging.getLogger(__name__)

_REBREW_DIR = ".rebrew"
_GA_RUNS_FILE = "ga_runs.jsonl"

#: Cap on ``.1``/``.2`` backup generations searched for a free rotation slot.
_GA_BACKUP_ROTATION_MAX = 1000

#: Serializes in-process ``ga_runs.jsonl`` appends: ``match batch -j N`` stubs
#: all call :func:`record_ga_run`, and O_APPEND is atomic only up to PIPE_BUF,
#: so a large win record can interleave with a sibling's line.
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


@dataclass(slots=True)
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


#: Field names of :class:`SolutionEntry`, built once at import.  Loading a
#: long ``ga_runs.jsonl`` filters every win record through this set.
#: ``None`` is only restored by tests that force a rebuild.  Every read takes
#: the lock (same shape as :func:`rebrew.utils.numpy_module`): an unlocked
#: warm-path load after a test-cleared republish can observe the frozenset
#: reference before its body is visible under free-threading.
_SOLUTION_ENTRY_FIELDS: frozenset[str] | None = frozenset(
    f.name for f in dataclasses.fields(SolutionEntry)
)
_SOLUTION_ENTRY_FIELDS_LOCK = threading.Lock()


_JSON_DECODER: Any = None
_MATCHED_PROBE_DECODER: Any = None
_DECODER_LOCK = threading.Lock()


def _json_decoders() -> tuple[Any, Any]:
    """Return lazily compiled ``(generic_decoder, matched_probe_decoder)``."""
    global _JSON_DECODER, _MATCHED_PROBE_DECODER
    with _DECODER_LOCK:
        if _JSON_DECODER is not None and _MATCHED_PROBE_DECODER is not None:
            return _JSON_DECODER, _MATCHED_PROBE_DECODER

    class _MatchedProbe(msgspec.Struct):
        matched: Any = False

    generic = msgspec.json.Decoder()
    probe = msgspec.json.Decoder(_MatchedProbe)
    with _DECODER_LOCK:
        if _JSON_DECODER is None:
            _JSON_DECODER = generic
        if _MATCHED_PROBE_DECODER is None:
            _MATCHED_PROBE_DECODER = probe
        return _JSON_DECODER, _MATCHED_PROBE_DECODER


def _entry_from_record(
    item: dict[str, Any], *, _ensure_fields: bool = True
) -> SolutionEntry | None:
    """Build a SolutionEntry from a win record.

    Returns None when the record is not a usable win (missing fields, wrong
    types) — a malformed record must not break seeding for the whole batch.
    """
    global _SOLUTION_ENTRY_FIELDS
    if _ensure_fields:
        # No unlocked warm path: the lock release that publishes is the barrier
        # every reader needs after a test-forced rebuild (or first publish).
        with _SOLUTION_ENTRY_FIELDS_LOCK:
            if _SOLUTION_ENTRY_FIELDS is None:
                _SOLUTION_ENTRY_FIELDS = frozenset(
                    f.name for f in dataclasses.fields(SolutionEntry)
                )
    try:
        symbol = item["symbol"]
        cflags = item["cflags"]
        size = item["size"]
        source_file = item["source_file"]
    except KeyError:
        return None  # missing required field
    target = item.get("target", "")
    score = item.get("score", 0.0)
    solved_at = item.get("solved_at", "")
    generations = item.get("generations", 0)
    mutations = item.get("mutations", ())
    source_sha = item.get("source_sha", "")
    # JSON round-trips the tuple-typed `mutations` field as a list:
    # normalize it so downstream seeding reads a tuple.
    if not isinstance(mutations, tuple):
        if isinstance(mutations, str):
            return None  # a bare string would splat per character
        try:
            mutations = tuple(mutations)
        except TypeError:
            return None
    # Type-check fields readers rely on and skip bad records: {"size": "abc"}
    # constructs fine but raises TypeError in find_similar's
    # abs(e.size - size), failing "Solution lookup" for the whole batch.
    if (
        not isinstance(symbol, str)
        or not symbol
        or not isinstance(cflags, str)
        or not isinstance(source_file, str)
        or not isinstance(target, str)
        or not isinstance(size, int)
        or isinstance(size, bool)
        or not isinstance(generations, int)
        or isinstance(generations, bool)
        or not isinstance(solved_at, str)
        or not isinstance(source_sha, str)
    ):
        return None
    # Null score = win with non-finite fitness; the fingerprint is good, so it
    # seeds later runs with the field default instead of being dropped.
    if score is None:
        score = 0.0
    elif not isinstance(score, (int, float)) or isinstance(score, bool):
        return None
    else:
        try:
            if not math.isfinite(score):
                return None
        except OverflowError:
            return None
    if mutations and not all(isinstance(m, str) for m in mutations):
        return None
    return SolutionEntry(
        symbol=symbol,
        cflags=cflags,
        size=size,
        source_file=source_file,
        target=target,
        score=score,
        solved_at=solved_at,
        generations=generations,
        mutations=mutations,
        source_sha=source_sha,
    )


def _wins_from_records(path: Path) -> list[SolutionEntry]:
    """Newest winning entry per ``(target, symbol)`` from the run log at *path*.

    Records that are not usable wins are skipped; the log order makes the
    last entry for a key win.
    """
    if not path.exists():
        return []
    try:
        fh = path.open("rb")
    except OSError:
        log.warning("Cannot read GA run log %s; solution seeding disabled", path, exc_info=True)
        return []
    decoder, probe_decoder = _json_decoders()
    wins: dict[tuple[str, str], SolutionEntry] = {}
    bad_lines = 0
    with fh:
        for raw in fh:
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                probe = probe_decoder.decode(stripped)
            except msgspec.ValidationError:
                continue  # valid JSON, not an object
            except msgspec.DecodeError:
                try:
                    probe = probe_decoder.decode(stripped.decode("utf-8", errors="replace"))
                except msgspec.ValidationError:
                    continue
                except msgspec.DecodeError:
                    bad_lines += 1
                    continue
            if not probe.matched:
                continue
            try:
                rec = decoder.decode(stripped)
            except ValueError:
                try:
                    rec = decoder.decode(stripped.decode("utf-8", errors="replace"))
                except ValueError:
                    bad_lines += 1
                    continue
            if isinstance(rec, dict):
                entry = _entry_from_record(rec, _ensure_fields=False)
                if entry is not None:
                    wins[entry.target, entry.symbol] = entry
    if bad_lines:
        log.warning(
            "Skipped %s in GA run log %s; check for truncated writes",
            counted(bad_lines, "malformed line"),
            path,
        )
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
        fh = path.open("rb")
    except OSError:
        log.warning("Cannot read GA run log %s; solution seeding disabled", path, exc_info=True)
        return
    decoder, _ = _json_decoders()
    bad_lines = 0
    with fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            try:
                record = decoder.decode(line)
            except ValueError:
                try:
                    record = decoder.decode(line.decode("utf-8", errors="replace"))
                except ValueError:
                    bad_lines += 1
                    continue
            if isinstance(record, dict):
                yield record
    if bad_lines:
        # One corrupt line must not kill seeding, but zero signal would hide
        # a truncated write that drops every subsequent win record.
        log.warning(
            "Skipped %s in GA run log %s; check for truncated writes",
            counted(bad_lines, "malformed line"),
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
#: :func:`_source_sha`: batch seeding calls :func:`find_similar` per stub on
#: one preloaded entry list, which would re-hash the same sources each time.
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
    # In the racily-clean window (``utils.is_racy_stat``) a same-size rewrite
    # can share this key: never trust or publish a stat-keyed digest there, or
    # an edited source reads as the bytes a win was recorded against.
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


def _relative_source(
    project_root: Path, source_file: str, *, _resolved_root: Path | None = None
) -> str:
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
        root = _resolved_root if _resolved_root is not None else resolved_path(project_root)
        # Source stays a fresh resolve: resolved_path keys on the final
        # file's lstat and would miss a parent-symlink retarget to a
        # hardlink of the same inode.
        return resolved.resolve().relative_to(root).as_posix()
    except ValueError, OSError:
        return str(p) if p.is_absolute() else source_file


def save_solution(
    project_root: Path,
    entry: SolutionEntry,
    *,
    _resolved_root: Path | None = None,
    now: datetime | None = None,
) -> None:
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
    timestamp its replay twin would not share.  *now* is the instant that
    stamp comes from when a replay supplies one (a ``datetime`` like
    :func:`utc_now_iso`'s argument, not a callable), so the same seed
    writes the same bytes; it is ignored when *entry* already carries a
    stamp.  The companion ``ts`` field comes from that same instant, so a
    replayed append is byte-identical rather than differing in ``ts`` alone.
    """
    if not entry.solved_at:
        entry = dataclasses.replace(entry, solved_at=utc_now_iso(now))
    relative = _relative_source(project_root, entry.source_file, _resolved_root=_resolved_root)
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
        ts=entry.solved_at,
    )


def save_solutions(
    project_root: Path, entries: list[SolutionEntry], *, now: datetime | None = None
) -> None:
    """Record solution wins (batch form — one append per entry, no rewrite).

    Same record as :func:`save_solution`; the log is append-only so a batch
    costs N line-appends, never a whole-file read-modify-write.

    Entries append in entry-identity order, not caller order: parallel
    batch workers fill the list in completion order, and
    :func:`find_similar` breaks ties by file order.
    """
    # Total key: two wins for one (target, symbol) sort the same whichever
    # thread finished first. On (target, symbol) alone caller order survives
    # and the log keeps the later one, so -j N timing, not the seed, decided.
    # One root resolve for the batch: save_solution otherwise re-resolves
    # the same project root per entry.
    resolved_root = resolved_path(project_root) if entries else None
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
        save_solution(project_root, entry, _resolved_root=resolved_root, now=now)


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
    all_entries = load_solutions(project_root) if entries is None else entries
    if not all_entries or top_k <= 0:
        return []
    cflags_norm = _normalize_cflags(cflags)

    def _sort_key(e: SolutionEntry) -> tuple[Any, ...]:
        size_diff = abs(e.size - size)
        # Cflags similarity: 0 if exact match, 1 otherwise
        e_cflags = _normalize_cflags(e.cflags)
        cflags_match = 0 if e_cflags == cflags_norm else 1
        same_target = 0 if e.target == target else 1
        # Total content tie-break: equal-similarity entries must not keep
        # caller order (local+cross-project merges, parallel completion), or
        # one seed picks different seeding sources.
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
        # Narrow candidates by the exact primary key prefix (same_target,
        # size_diff) before computing _normalize_cflags and the 11-tuple key.
        k = top_k * 2
        same = [e for e in all_entries if e.target == target]
        if len(same) >= k:
            max_diff = heapq.nsmallest(k, (abs(e.size - size) for e in same))[-1]
            candidates = [e for e in same if abs(e.size - size) <= max_diff]
            shortlist = heapq.nsmallest(k, candidates, key=_sort_key)
        else:
            need = k - len(same)
            other = [e for e in all_entries if e.target != target]
            if len(other) > need:
                max_diff = heapq.nsmallest(need, (abs(e.size - size) for e in other))[-1]
                other_cand = [e for e in other if abs(e.size - size) <= max_diff]
            else:
                other_cand = other
            same.sort(key=_sort_key)
            shortlist = same + heapq.nsmallest(need, other_cand, key=_sort_key)
        for e in shortlist:
            if not _is_stale(project_root, e):
                fresh.append(e)
                if len(fresh) == top_k:
                    return fresh
        fresh.clear()

    sorted_entries = sorted(all_entries, key=_sort_key)
    for e in sorted_entries:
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
# GA run log: one append-only JSONL for every outcome (wins + losses).
# ---------------------------------------------------------------------------
#
# Wins carry the full solution fingerprint, so `load_solutions` derives the
# winning entry per (target, symbol) from this log: no second file.
#
# A replayed stub (same seed, source, outcome) repeats its record, which is
# dropped, not appended: consumers count records (`--skip-recent`,
# `match history`), and a duplicate falsely says "ran twice". The check spans
# the whole tail window, not the last line, since `match batch` appends one
# record per stub and a replayed batch's first repeat is not the last line.

#: Fields that differ between two otherwise identical runs.
_VOLATILE_RECORD_FIELDS = frozenset({"ts", "solved_at"})

#: Tail window sized for a full-project batch replay. Older records are
#: scanned only after a miss.
_TAIL_READ_BYTES = 1024 * 1024

#: Read older records in chunks to avoid loading the whole log at once.
_RUN_SCAN_CHUNK_BYTES = 64 * 1024

#: Tail-read slack before the window, covering the record it opens inside
#: (records are a few hundred bytes; one oversized line must not hide the tail).
_TAIL_ALIGN_BYTES = 64 * 1024

#: Non-winning records kept, and the log size triggering a prune. The floor
#: sits well above the repeat-check window, so pruning never undercuts it.
_LOSS_RECORD_RETENTION = 20_000
_PRUNE_MIN_BYTES = 4 * _TAIL_READ_BYTES

#: Pruned losses keep a tombstone run-key in this sidecar so a replayed
#: batch stays dropped after its record was pruned; without it, replaying
#: a pruned loss re-appends it (and evicts a newer loss). Bounded at the
#: same retention as live losses: oldest tombstones roll off first, same
#: accepted horizon as live-record replay. One key per line.
_TOMBSTONE_FILE = "ga_runs.pruned-keys"
_TOMBSTONE_RETENTION = 20_000

_RUN_KEY_ENCODER: Any = None
_RUN_KEY_ENCODER_LOCK = threading.Lock()


def _run_key_encoder() -> Any:
    """Return a lazily cached JSONEncoder matching ``json.dumps(..., sort_keys=True, default=str)``."""
    global _RUN_KEY_ENCODER
    with _RUN_KEY_ENCODER_LOCK:
        if _RUN_KEY_ENCODER is not None:
            return _RUN_KEY_ENCODER
    encoder = json.JSONEncoder(sort_keys=True, default=str)
    with _RUN_KEY_ENCODER_LOCK:
        if _RUN_KEY_ENCODER is None:
            _RUN_KEY_ENCODER = encoder
        return _RUN_KEY_ENCODER


def _run_key(record: dict[str, Any]) -> str:
    """Identity of the run a record describes, clock fields aside.

    Sorted, so two records differing only in JSON key order compare equal.
    ``va`` is normalized to its integer value: callers pass it as an int,
    a ``0x…`` string or a decimal string for the same address, and those
    spellings must not look like different runs (or the same run twice).
    """
    fields = record.copy()
    fields.pop("ts", None)
    fields.pop("solved_at", None)
    va = fields.get("va")
    if isinstance(va, str) and va:
        with contextlib.suppress(ValueError):
            fields["va"] = str(parse_int_literal(va.strip()))
    elif isinstance(va, int) and not isinstance(va, bool):
        fields["va"] = str(va)
    return _run_key_encoder().encode(fields)


def _line_matches_run_key(
    raw: bytes,
    key: str,
    target: str,
    symbol: str,
    matched: bool,
    symbol_needle: bytes | None,
    decoder: Any = None,
) -> bool:
    """True when raw JSONL line *raw* encodes a record matching *key*."""
    if symbol_needle is not None and symbol_needle not in raw and b"\\u" not in raw:
        return False
    stripped = raw.strip()
    if not stripped:
        return False
    try:
        record = decoder.decode(stripped) if decoder is not None else msgspec.json.decode(stripped)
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
    Pre-filters raw chunks and lines by *symbol* and decoded records by
    ``(target, symbol, matched)`` before invoking :func:`_run_key`.
    """
    symbol_needle = (
        symbol.encode("ascii")
        if symbol and symbol.isascii() and '"' not in symbol and "\\" not in symbol
        else None
    )
    decoder, _ = _json_decoders()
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
            if symbol_needle is None or symbol_needle in tail_bytes or b"\\u" in tail_bytes:
                lines = tail_bytes.splitlines()
                if aligned:
                    lines = lines[1:]
                for raw in lines:
                    if _line_matches_run_key(
                        raw, key, target, symbol, matched, symbol_needle, decoder
                    ):
                        return True
            if aligned == 0:
                return False
            fh.seek(0)
            remaining = start
            pending = b""
            while remaining > 0:
                chunk = fh.read(min(_RUN_SCAN_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                buf = pending + chunk
                nl = buf.rfind(b"\n")
                if nl == -1:
                    pending = buf
                    continue
                complete = buf[: nl + 1]
                pending = buf[nl + 1 :]
                if symbol_needle is None or symbol_needle in complete or b"\\u" in complete:
                    for raw in complete.splitlines():
                        if _line_matches_run_key(
                            raw, key, target, symbol, matched, symbol_needle, decoder
                        ):
                            return True
            if pending.strip() and (
                symbol_needle is None or symbol_needle in pending or b"\\u" in pending
            ):
                for raw in pending.splitlines():
                    if _line_matches_run_key(
                        raw, key, target, symbol, matched, symbol_needle, decoder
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
        # Non-finite scores store as null (a bare Infinity is invalid JSON
        # and breaks readers). OverflowError from ``isfinite``/``float`` on a
        # huge int reads as non-finite, not a post-run crash.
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
    parsed_generations = try_parse_int(generations)
    if parsed_generations is not None and parsed_generations > 0:
        record["generations"] = parsed_generations
    # type() rejects bool: isinstance(True, int) is true, and JSON would
    # store true/false; Random(True) is Random(1), so a bool seed lies.
    if type(rng_seed) is int:
        record["rng_seed"] = rng_seed
    if matched:
        # Solution fingerprint (see SolutionEntry): only wins seed later runs.
        record["cflags"] = cflags
        record["size"] = size if isinstance(size, int) and not isinstance(size, bool) else 0
        if source_file:
            record["source_file"] = source_file
        if source_sha:
            record["source_sha"] = source_sha
        if mutations:
            record["mutations"] = list(mutations)
        record["solved_at"] = _normalise_ts(solved_at or finished)
    # surrogateescape code points in a symbol or path (non-UTF-8 disk name,
    # legacy-encoded source) make ``msgspec.json.encode`` raise after the run;
    # replace with U+FFFD like the metadata writers so the record lands
    # degraded instead of lost.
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
        if key in _pruned_keys(p) or _record_present(p, key, rec_target, rec_symbol, rec_matched):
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
    # O_NOFOLLOW: a planted symlink must not redirect the append outside the
    # project (rebrew.utils atomic writers replace such links; an append
    # refuses). getattr covers platforms without it (Windows).
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        # Terminate a torn tail from a crash mid-append, else this record
        # fuses onto the fragment as one undecodable line and every retry
        # silently loses its run. Same guard as collect-pairs.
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
        # A new file in an unsynced directory can vanish in a crash despite
        # fsynced bytes. The open is inside the suppress too: a directory not
        # openable O_RDONLY (some container overlays) must not turn a durable
        # win into a caller exception.
        with contextlib.suppress(OSError):
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)


def _tombstone_path(path: Path) -> Path:
    return path.with_name(_TOMBSTONE_FILE)


def _pruned_keys(path: Path) -> set[str]:
    try:
        return set(_tombstone_path(path).read_text(encoding="utf-8").splitlines())
    except OSError:
        return set()


def _record_pruned_keys(path: Path, keys: list[str]) -> None:
    """Append pruned run-keys to the tombstone sidecar, bounded at retention."""
    try:
        existing = _tombstone_path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        existing = []
    merged = [*existing, *keys][-_TOMBSTONE_RETENTION:]
    body = "".join(f"{k}\n" for k in merged)
    try:
        atomic_write_bytes(_tombstone_path(path), body.encode("utf-8"))
    except OSError:
        log.warning("Cannot write GA pruned-key tombstones for %s", path, exc_info=True)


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
    # Raw bytes: ``errors="replace"`` would write U+FFFD back, permanently
    # corrupting a line merely unreadable here (foreign writer, torn tail).
    # Unparseable lines are kept; the JSON check decodes strictly so they
    # stay unknown.
    try:
        raw_lines = path.read_bytes().splitlines(keepends=True)
    except OSError:
        log.warning("Cannot read GA run log %s for pruning", path, exc_info=True)
        return
    decoder, probe_decoder = _json_decoders()
    keep: list[bool] = []
    pruned_keys_rev: list[str] = []
    losses_kept = 0
    for raw_bytes in reversed(raw_lines):
        stripped = raw_bytes.strip()
        is_loss = False
        if stripped:
            try:
                if stripped.isascii():
                    probe = probe_decoder.decode(stripped)
                    is_loss = not bool(probe.matched)
                else:
                    parsed = decoder.decode(stripped)
                    is_loss = isinstance(parsed, dict) and not bool(parsed.get("matched"))
            except ValueError:
                is_loss = False
        keep_now = not is_loss or losses_kept < _LOSS_RECORD_RETENTION
        if is_loss:
            if keep_now:
                losses_kept += 1
            else:
                parsed_pruned: Any = None
                with contextlib.suppress(ValueError):
                    parsed_pruned = decoder.decode(stripped)
                if isinstance(parsed_pruned, dict):
                    pruned_keys_rev.append(_run_key(parsed_pruned))
        keep.append(keep_now)
    kept = [raw for raw, keep_now in zip(raw_lines, reversed(keep), strict=True) if keep_now]
    if len(kept) == len(raw_lines):
        return
    # Tombstone pruned losses before the rewrite publishes: a crash between
    # the two leaves a dropped replay (safe) over a duplicated record.
    if pruned_keys_rev:
        pruned_keys_rev.reverse()
        _record_pruned_keys(path, pruned_keys_rev)
    # Shared atomic replace, not ``write_text`` + ``os.replace``: this
    # republishes the whole log, wins included (no other copy), and a bare
    # replace leaves blocks in page cache, so a power cut can publish an empty
    # file. The helper fsyncs temp file and parent directory around the
    # replace and removes its temp on failure. Kept lines republish as their
    # original bytes, so undecodable lines survive byte-for-byte (no U+FFFD).
    try:
        atomic_write_bytes(path, b"".join(kept))
    except OSError:
        log.warning("Cannot prune GA run log %s", path, exc_info=True)


def load_ga_runs(project_root: Path, *, target: str = "", limit: int = 100) -> list[dict[str, Any]]:
    """Read recent GA run records, newest first, optionally filtered by *target*.

    Malformed lines are skipped.  Returns at most *limit* records.

    Uses a bounded deque (maxlen=limit): the log is append-only and
    chronological, so only the newest ``limit`` records can be returned —
    keeping the whole (unbounded) history in memory per call was wasted
    work once the log grows past thousands of runs (``match history`` and
    batch ``--skip-recent`` read it every run).  A consumer that needs the
    whole log (an aggregate, not a tail) iterates :func:`iter_ga_runs`.
    """
    p = _runs_path(project_root)
    if limit <= 0:
        return []
    try:
        size = p.stat().st_size
    except FileNotFoundError:
        return []
    except OSError as exc:
        # Missing log is empty history; unreadable must warn, or a permission
        # error reads as "no runs yet" and batch --skip-recent re-runs all.
        log.warning("Cannot stat GA run log %s: %s", p, exc)
        return []
    if size == 0:
        return []
    # Tail-first: the log is append-only chronological, so the newest
    # ``limit`` matching records sit at the end.  Seek to a window sized
    # for ``limit`` records (plus align slack for the partial first line,
    # as in ``_record_present``) and collect backwards; only when the
    # window holds fewer than ``limit`` matches fall back to the full
    # forward scan, which also reports malformed lines.  A filtered
    # target with sparse recent records therefore still scans the whole
    # log, but the common unfiltered / dense case reads ~64 KiB instead
    # of the entire (wins-unbounded) history on every ``match history``.
    window = max(_TAIL_ALIGN_BYTES, min(size, limit * 4096 + _TAIL_ALIGN_BYTES))
    tail = _tail_ga_records(p, size, window, target=target, limit=limit)
    if tail is not None and len(tail) >= limit:
        return tail[:limit]
    if tail is not None and window >= size:
        # Whole file was the window: the tail pass already saw every line.
        return tail
    from collections import deque

    # Bounded deque over the chronological log keeps the newest ``limit``
    # records, applied AFTER target filtering so other targets' newer records
    # never crowd out a filtered target's.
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


def _tail_ga_records(
    path: Path, size: int, window: int, *, target: str, limit: int | None = None
) -> list[dict[str, Any]] | None:
    """Newest-first matching records in the last *window* bytes, or ``None``.

    ``None`` on read error (caller falls back to the streaming scan, which
    logs).  Mirrors :func:`_iter_run_records` decoding (lossy UTF-8,
    malformed / non-dict lines skipped, target filter after decode) but
    never logs the malformed-line count: a tail hit that satisfies the
    limit has not seen the whole file, so the count would be meaningless.
    """
    try:
        with path.open("rb") as fh:
            fh.seek(max(0, size - window))
            raw = fh.read()
    except OSError:
        return None
    target_needle = (
        target.encode("ascii")
        if target and target.isascii() and '"' not in target and "\\" not in target
        else None
    )
    decoder, _ = _json_decoders()
    out: list[dict[str, Any]] = []
    for line in reversed(raw.splitlines()):
        if target_needle is not None and target_needle not in line and b"\\u" not in line:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = decoder.decode(stripped)
        except ValueError:
            try:
                record = decoder.decode(stripped.decode("utf-8", errors="replace"))
            except ValueError:
                continue
        if not isinstance(record, dict):
            continue
        if target and record.get("target") != target:
            continue
        out.append(record)
        if limit is not None and len(out) >= limit:
            break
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
GA_TOMBSTONE_BACKUP_FILENAME = "ga_runs.pruned-keys.backup"
#: Integrity manifest beside a standalone GA-log backup: size+sha256 per
#: shipped file (log, and the tombstone when present), mirroring
#: ``rebrew.metadata.sqlite._write_backup_manifest`` for the bundle path.
#: Without it a truncated or bit-rotted copy restored as a valid but
#: shorter log — wins silently missing, no signal. Restore verifies the
#: manifest when present; a backup made before the manifest shipped has
#: none beside it and still restores (bytes carried as-is, warned).
GA_BACKUP_MANIFEST_FILENAME = "ga_runs.backup.manifest.json"
_GA_BACKUP_MANIFEST_VERSION = 1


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

    The pruned-key tombstone sidecar rides beside the log as
    ``ga_runs.pruned-keys.backup``: restoring the log alone would let a
    replayed batch re-append pruned losses (evicting newer live losses),
    the same failure the bundle backup already guards by carrying both.
    A ``ga_runs.backup.manifest.json`` beside them lists size+sha256 per
    shipped file so a later truncated or bit-rotted off-host copy is
    refused at restore instead of installing silently shorter history.
    """
    source = _runs_path(project_root)
    if not source.is_file():
        raise FileNotFoundError(f"no GA run log at {source}")
    _require_ga_backup_off_tree(project_root, backup_dir)
    with _ga_runs_append_lock(source):
        payload = source.read_bytes()
        tombstone = _tombstone_path(source)
        tombstone_payload = tombstone.read_bytes() if tombstone.is_file() else None
        dest = backup_dir / GA_BACKUP_FILENAME
        # Hold the destination transaction across rotate-write-verify, else
        # two processes backing up different logs to one directory interleave
        # and lose a generation or fail verification. Lock order is always
        # source -> dest.
        from rebrew.metadata.locking import file_transaction

        with file_transaction(dest.parent, dest.name):
            _write_ga_backup_file(dest, payload)
            if tombstone_payload is None:
                tomb_dest = backup_dir / GA_TOMBSTONE_BACKUP_FILENAME
                tomb_dest.unlink(missing_ok=True)
            else:
                _write_ga_backup_file(backup_dir / GA_TOMBSTONE_BACKUP_FILENAME, tombstone_payload)
            shipped = [(GA_BACKUP_FILENAME, payload)]
            if tombstone_payload is not None:
                shipped.append((GA_TOMBSTONE_BACKUP_FILENAME, tombstone_payload))
            _write_ga_backup_manifest(backup_dir / GA_BACKUP_MANIFEST_FILENAME, shipped)
    return dest


def _write_ga_backup_manifest(dest: Path, shipped: list[tuple[str, bytes]]) -> None:
    """Write the standalone GA backup manifest (size+sha256 per file)."""
    entries = [
        {"path": name, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        for name, payload in shipped
    ]
    document = {"version": _GA_BACKUP_MANIFEST_VERSION, "files": entries}
    atomic_write_bytes(
        dest, (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o644
    )


def _verify_ga_backup_manifest(backup: Path) -> None:
    """Refuse a truncated/bit-rotted GA backup whose shipped manifest no longer matches.

    A manifest beside *backup* hashes every shipped file; a missing,
    size-mismatched or digest-mismatched listed file fails closed
    naming it — the copy on the disaster host is not the backup that
    published.  No manifest beside *backup* (a backup made before the
    manifest shipped, or a hand-copied log) warns and carries the bytes
    as-is: refusing the only surviving copy over a missing sidecar
    would strand the history after exactly the crash that tore it.
    Manifest entries naming paths outside the backup directory are
    refused (an absolute or ``..`` entry must never steer restore).
    """
    manifest = backup.with_name(GA_BACKUP_MANIFEST_FILENAME)
    if not manifest.is_file():
        log.warning(
            "GA log backup %s has no %s beside it; restoring unverified "
            "(re-run match solutions --backup to mint a manifest)",
            backup,
            GA_BACKUP_MANIFEST_FILENAME,
        )
        return
    try:
        document = json.loads(manifest.read_bytes())
    except (ValueError, OSError) as exc:
        raise ValueError(f"{manifest}: corrupt GA backup manifest: {exc}") from exc
    if not isinstance(document, dict) or document.get("version") != _GA_BACKUP_MANIFEST_VERSION:
        raise ValueError(f"{manifest}: unsupported GA backup manifest version")
    entries = document.get("files")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{manifest}: corrupt GA backup manifest: files is not a list")
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"{manifest}: corrupt GA backup manifest: entry is not an object")
        rel = entry.get("path")
        size = entry.get("size")
        digest = entry.get("sha256")
        if not isinstance(rel, str) or type(size) is not int or not isinstance(digest, str):
            raise ValueError(f"{manifest}: corrupt GA backup manifest: entry is incomplete")
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts or len(rel_path.parts) != 1:
            raise ValueError(f"{manifest}: corrupt GA backup manifest: unsafe path {rel!r}")
        target = backup.parent / rel_path
        try:
            payload = target.read_bytes()
        except OSError as exc:
            raise ValueError(f"{target}: GA backup manifest lists a missing file") from exc
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError(f"{target}: GA backup manifest verification failed")


def _write_ga_backup_file(dest: Path, payload: bytes) -> None:
    """Rotate-then-write one GA backup file and verify the copy byte-for-byte."""
    previous = dest.read_bytes() if dest.is_file() else None
    if previous is not None and previous != payload:
        # Keep the earlier generation: a scheduled backup to the same
        # directory must not destroy the previous point-in-time copy.
        rotated = dest.with_name(dest.name + ".1")
        if rotated.is_file() and not file_bytes_equal(rotated, previous):
            # Bounded rotation search: unbounded, it would run until
            # the filesystem rejects an overlong name.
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

    A ``ga_runs.pruned-keys.backup`` beside *backup* (written by
    :func:`backup_ga_runs`) restores as the tombstone sidecar, displaced
    live tombstones preserved the same way. A backup made before the
    sidecar rode along restores only the log, leaving live tombstones in
    place — a replayed pruned loss then re-appends, as before that pairing.

    A ``ga_runs.backup.manifest.json`` beside *backup* (written by
    :func:`backup_ga_runs`) is verified before anything installs: a
    truncated or bit-rotted off-host copy refuses naming the mismatched
    file instead of silently installing shorter history. No manifest
    warns and installs as-is (see :func:`_verify_ga_backup_manifest`).
    """
    if not backup.is_file():
        raise FileNotFoundError(f"no GA run log backup at {backup}")
    _verify_ga_backup_manifest(backup)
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
            "GA run log backup %s carries %s; installed as-is (readers skip them)",
            backup,
            counted(bad_lines, "malformed line"),
        )
    dest = _runs_path(project_root)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tomb_backup = backup.with_name(GA_TOMBSTONE_BACKUP_FILENAME)
    tomb_raw = tomb_backup.read_bytes() if tomb_backup.is_file() else None
    if tomb_raw is not None:
        try:
            tomb_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"GA pruned-key backup {tomb_backup} is not UTF-8: {exc}") from exc
        if b"\x00" in tomb_raw:
            raise ValueError(f"GA pruned-key backup {tomb_backup}: NUL byte in tombstone file")
    with _ga_runs_append_lock(dest):
        if dest.is_file():
            current = dest.read_bytes()
            # Keep every displaced log. Re-running a restore finds the sidecar
            # holding these bytes and does nothing; restoring a different log
            # rotates the sidecar (the only copy of the first displacement).
            if current != raw:
                from rebrew.metadata.sqlite import preserve_displaced

                preserve_displaced(dest, current, 0o644)
        if tomb_raw is not None:
            tomb_dest = _tombstone_path(dest)
            if tomb_dest.is_file():
                tomb_current = tomb_dest.read_bytes()
                if tomb_current != tomb_raw:
                    from rebrew.metadata.sqlite import preserve_displaced

                    preserve_displaced(tomb_dest, tomb_current, 0o644)
            atomic_write_bytes(tomb_dest, tomb_raw, mode=0o644)
            if not file_bytes_equal(tomb_dest, tomb_raw):
                raise ValueError(f"GA pruned-key restore verification failed for {tomb_dest}")
        atomic_write_bytes(dest, raw, mode=0o644)
        if not file_bytes_equal(dest, raw):
            raise ValueError(f"GA run log restore verification failed for {dest}")
    return dest
