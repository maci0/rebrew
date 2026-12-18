"""compiler/temp_dirs.py: scratch directories that survive a hard-killed run.

Compile sandboxes prefer the user cache, then the editable checkout's cache,
then the system temp directory. DOSBox callers require a non-RAM filesystem.
This module also reclaims abandoned sandboxes in Rebrew's cache directories.
"""

import threading
from pathlib import Path
lazy import logging
lazy import math
lazy import os
lazy import re
lazy import time
lazy from collections.abc import Callable

lazy from rebrew.utils import SOURCE_CHECKOUT, remove_tree, xdg_cache_home

__all__ = [
    "STALE_TEMP_DIR_AGE_S",
    "on_ram_filesystem",
    "remove_temp_dir",
    "sweep_stale_temp_dirs",
    "writable_temp_dir",
    "xdg_cache_home",
]


#: ``/proc/self/mountinfo`` (not ``/proc/mounts``): it lists every mount in
#: this process's mount namespace with its own mount point, so a bind-mounted
#: subdirectory is reported as such.  ``/proc/mounts`` collapses a bind mount
#: into the parent filesystem's entry and would answer "real disk" for a
#: tmpfs bind mount.
_MOUNTINFO = Path("/proc/self/mountinfo")

#: RAM-backed filesystems DOSBox 0.74-3 cannot drive (see :mod:`rebrew.compiler.dosbox`).
#: ``ramfs`` is tmpfs's non-size-limited twin and breaks it the same way.
_RAM_FS_TYPES = frozenset({"tmpfs", "ramfs"})
_OCTAL_ESCAPE_RE = re.compile(r"\\(\d{3})")


def on_ram_filesystem(path: Path) -> bool:
    """True when *path* resolves onto a RAM-backed filesystem.

    Answers "no" when ``/proc`` is unavailable (a namespace without it cannot
    be probed, and refusing every dir there would break the common case), and
    matches the *longest* mount point that prefixes *path* so a nested mount
    wins over its parent.
    """
    try:
        lines = _MOUNTINFO.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    try:
        target = path.resolve()
    except OSError:
        return False
    best: tuple[int, str] | None = None
    for line in lines:
        fields = line.split(" ")
        # mountinfo fields: id, parent, maj:min, root, mount point, ... - fstype ...
        try:
            sep = fields.index("-")
            mount_point = fields[4]
            fstype = fields[sep + 1]
        except IndexError, ValueError:
            continue
        # The kernel octal-escapes space, tab, newline and backslash.
        mount_point = _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), mount_point)
        if target != Path(mount_point) and not target.is_relative_to(mount_point):
            continue
        if best is None or len(mount_point) > best[0]:
            best = (len(mount_point), fstype)
    return best is not None and best[1] in _RAM_FS_TYPES


#: A sandbox left in the shared base is presumed abandoned once nothing under
#: it has been touched for this long.  Long enough that a live rebrew process
#: (whose compiles are bounded by ``--timeout-min``) never has its own sandbox
#: swept from under it, short enough that a host that hard-kills runs does not
#: fill the cache dir with multi-GB stragglers.  Measured over the subtree
#: (:func:`_newest_mtime`), because a run's writes land in the directories it
#: created at setup, not in the sandbox root.
STALE_TEMP_DIR_AGE_S = 24 * 60 * 60

#: Every prefix a shipped sandbox is created under, so a sweep of a shared base
#: (``SOURCE_CHECKOUT/.cache``) touches rebrew scratch and nothing else that
#: happens to live there.  Declared rather than assumed: the DOSBox sandboxes
#: keep short 8.3-safe prefixes (``delphi16-``) because the path is mounted as the
#: DOSBox C: drive, so they cannot be renamed under a common prefix, and a
#: sweep keyed on one prefix would never see the multi-GB dirs it exists to
#: reclaim.  ``tests/test_temp_dir_prefixes.py`` pins every shipped caller to
#: this set, so a new sandbox cannot join the sweep by accident.
_TEMP_DIR_PREFIXES: tuple[str, ...] = (
    "rebrew",
    "matcher_",
    "test_multi_",
    "delphi16-",
)

_TEMP_SWEEP_LOCK = threading.Lock()
#: Bases already swept by this process, with the sweep time.  A long-lived
#: worker visiting many project roots can name unbounded distinct bases
#: (one ``.cache`` per checkout), so the registry is capped: evicting the
#: oldest only costs that base a re-walk on its next use.  Insertion order
#: is the eviction order (dict preserves it); membership stays O(1).
#: A claimed base is re-swept once this long has passed: sandboxes a peer
#: process strands after our first sweep (SIGKILL mid-batch) otherwise
#: accumulate in a long-lived worker until it exits, however often it
#: compiles.  An hour bounds the re-walk cost (one ``iterdir`` plus
#: stat-per-entry per base per hour) far below the 24h staleness threshold.
_TEMP_SWEEP_INTERVAL_S = 3600.0
_TEMP_SWEPT_BASES_MAX = 32
_temp_swept_bases: dict[Path, float] = {}


def _newest_mtime(root: Path, *, not_after: float | None = None) -> float | None:
    """The newest mtime anywhere under *root*, or ``None`` when it cannot be read.

    A directory's mtime records the last change to its own entry list, not to
    anything written inside it.  A sandbox that creates ``workdir/rel`` once
    and then only writes files below it therefore keeps a creation-time root
    mtime for the whole run, so liveness is measured over the whole subtree.
    An unreadable subtree leaves the age unknown, so the sandbox is kept.

    *not_after* bounds plausible mtimes: a stamp past it (a restored tarball
    entry, a file stamped under a since-corrected clock) is corrupt evidence,
    not liveness, and is ignored for the newest computation — otherwise one
    far-future file pins an abandoned sandbox against every future sweep.
    Stamps within the bound still count, and a tree whose every stamp is past
    it reads ``None`` (age unknown, kept), as a backward-stepped live tree
    must.
    """

    def _plausible(stamp: float) -> bool:
        return not_after is None or stamp <= not_after

    def unreadable(error: OSError) -> None:
        raise error

    try:
        root_mtime = root.stat().st_mtime
        newest: float | None = root_mtime if _plausible(root_mtime) else None
        for parent, directories, files in os.walk(root, onerror=unreadable):
            current = Path(parent)
            # Inside overlay-work at any depth, open the owned mode-000
            # directories overlayfs leaves (``work`` and ``work/incompat``) so
            # they do not hide the age of the sandbox.
            if (
                root.name.startswith("rebrew_unshare_")
                and hasattr(os, "getuid")
                and "overlay-work" in current.relative_to(root).parts
            ):
                for name in directories:
                    metadata = current / name
                    if metadata.is_symlink():
                        continue
                    info = metadata.stat()
                    if info.st_uid == os.getuid() and info.st_mode & 0o777 == 0:
                        metadata.chmod(0o700)
            for path in (current, *(current / name for name in files)):
                # lstat: a dangling link (a Wine prefix's ``Documents``) still
                # has its own age, and a link out of the sandbox is not its age.
                stamp = path.lstat().st_mtime
                if _plausible(stamp) and (newest is None or stamp > newest):
                    newest = stamp
    except OSError:
        return None
    return newest


def sweep_stale_temp_dirs(
    base: Path,
    age_s: float = STALE_TEMP_DIR_AGE_S,
    *,
    now: float | None = None,
    prefixes: tuple[str, ...] = _TEMP_DIR_PREFIXES,
) -> list[Path]:
    """Remove abandoned rebrew sandbox dirs from *base*; return what was removed.

    ``remove_temp_dir`` and the atexit hooks release a sandbox on every path a
    run can take, so what is left here is what a run that never got to clean up
    stranded: SIGKILL, an OOM kill, a host reboot, a container killed mid
    batch.  Each of those leaves a staged toolchain and a container workdir
    behind, and nothing in the codebase ever looks at the parent again, so the
    base grows by one full sandbox per lost run.

    A dir counts as abandoned when nothing under it has been touched for
    *age_s*.  The sandbox root's own mtime is not that value: a directory's
    mtime moves only when its *immediate* entries change, so a run whose work
    is confined to the subdirectories it created at setup (staged headers,
    ``rel/`` sources, the container workdir) leaves the root stamped at
    creation time for the whole batch.  Reading the root alone therefore
    sweeps a live batch out from under itself once it crosses *age_s*; the
    newest mtime anywhere in the subtree is the one that says whether anything
    is still happening.

    *now* overrides the age reference, so a replay or a test decides the same
    sweep from a fixed instant instead of from when the process happened to run.
    *prefixes* replaces the owned-name filter for a caller whose sandboxes live
    under a directory of their own (a sweep's per-round scratch, a dry-run
    staging dir) rather than in a compile base, and so cannot be named by the
    shared table; it keeps the same rule, that the sweep only ever removes a
    name the caller declares.
    """
    if now is None:
        now = time.time()
    # A non-finite or negative threshold is not an age: NaN makes every
    # comparison False and sweeps live sandboxes, and a large negative
    # threshold does the same past the 1h tolerance floor below. Fall
    # back to the default threshold instead of deleting today's work.
    try:
        _age_s = float(age_s)
    except TypeError, ValueError, OverflowError:
        _age_s = float(STALE_TEMP_DIR_AGE_S)
    if not math.isfinite(_age_s) or _age_s < 0:
        _age_s = float(STALE_TEMP_DIR_AGE_S)
    age_s = _age_s
    # Forward NTP steps can age live sandboxes past age_s. Backward steps
    # understate age and can future-date touched. Require wall-clock age
    # beyond age_s plus the plausible step and reject future newest mtimes.
    # A manual ``date`` set or VM snapshot resume often steps 2h+ (past a
    # timezone/DST-sized jump), so a live run idle 23h into a 24h batch could
    # lose its workdir mid-compile under a 2h step. Half the threshold,
    # clamped to [1h, 12h], covers that while still reclaiming abandoned dirs
    # promptly at small thresholds.
    _CLOCK_STEP_TOLERANCE_S = min(max(age_s / 2, 3600.0), 12 * 3600.0)
    removed: list[Path] = []
    try:
        # Sorted: iterdir yields readdir order, which the filesystem chooses,
        # so an unsorted walk makes the same tree sweep to a different list.
        entries = sorted(base.iterdir())
    except OSError as exc:
        # Returning [] would let ``_sweep_base_once`` mark the base swept, so a
        # transiently unreadable (or not yet created) base would never be
        # retried and its abandoned sandboxes would accumulate silently.
        raise OSError(f"stale temp-dir sweep could not list {base}: {exc}") from exc
    # Bases this process still owns (dosbox-tracked) are never swept, however
    # idle their mtimes: the hourly re-sweep must not remove a live batch's
    # base mid-run. A peer's orphan is not tracked here and is reclaimed.
    try:
        from rebrew.compiler.dosbox import tracked_sandbox_paths

        _live_tracked = tracked_sandbox_paths()
    except Exception as exc:
        # Fail-open here would sweep a live batch's base: the hourly
        # re-sweep deletes tracked sandboxes however idle their mtimes.
        # Refuse the whole sweep (``_sweep_base_once`` leaves the base
        # unclaimed and retries) instead of deleting with no live set.
        raise OSError(
            f"stale temp-dir sweep of {base} aborted: live sandbox registry unreadable: {exc}"
        ) from exc
    for entry in entries:
        if not entry.name.startswith(prefixes) or entry.is_symlink():
            continue
        try:
            if not entry.is_dir():
                continue
            # The subtree's newest plausible mtime is at least the root's, so a
            # plausible root younger than the age limit keeps the sandbox
            # without walking it.
            root_mtime = entry.stat().st_mtime
            if root_mtime <= now + _CLOCK_STEP_TOLERANCE_S and (
                root_mtime > now or now - root_mtime < age_s + _CLOCK_STEP_TOLERANCE_S
            ):
                continue
            # Mtimes past now + step tolerance name no plausible write: a
            # live write under a backward-stepped clock lands within the
            # tolerance, so anything beyond it is corrupt evidence that
            # must not pin the sandbox forever (see _newest_mtime).
            touched = _newest_mtime(entry, not_after=now + _CLOCK_STEP_TOLERANCE_S)
        except OSError:
            continue
        try:
            _resolved_entry = entry.resolve()
        except OSError:
            _resolved_entry = entry
        if _resolved_entry in _live_tracked:
            continue
        # A future timestamp leaves the true age unknown. The extra tolerance
        # after age_s protects live sandboxes from forward clock steps.
        if touched is None or touched > now or now - touched < age_s + _CLOCK_STEP_TOLERANCE_S:
            continue
        try:
            if entry.name.startswith("rebrew_unshare_"):
                # A killed overlay leaves mode-000 work directories in this owned scratch tree.
                # os.getuid is POSIX-only (Windows has no uid); passwd-less / non-POSIX
                # hosts keep the chmod best-effort via the capability probe, matching
                # toolchain.py / cmake_tc.py.
                for parent, directories, _ in os.walk(entry, followlinks=False):
                    for name in directories:
                        directory = Path(parent) / name
                        if directory.is_symlink():
                            continue
                        mode_uid = directory.stat()
                        if hasattr(os, "getuid") and mode_uid.st_uid != os.getuid():
                            continue
                        directory.chmod(mode_uid.st_mode | 0o700)
            remove_tree(entry)
            # A swept entry may be a dosbox-tracked sandbox base (its
            # ``delphi16-`` prefix is in the sweep table): drop it from the
            # dosbox registries, or the dead path is retained until exit.
            from rebrew.compiler.dosbox import untrack_sandbox

            untrack_sandbox(entry)
        except OSError as exc:
            # Busy mount or a peer recreated it: leave it for the next run
            # instead of failing the compile. WARNING, not DEBUG: an
            # unremovable sandbox otherwise fills the cache base with
            # multi-GB stragglers silently.
            logging.getLogger(__name__).warning(
                "could not sweep stale temp dir %s (leaving for next run): %s", entry, exc
            )
            continue
        removed.append(entry)
    return removed


def _sweep_base_once(base: Path) -> None:
    """Sweep *base* of abandoned sandboxes, at most once an hour per process.

    Every compile asks for a workdir, so an unguarded sweep would re-walk the
    base (and re-``stat`` every leftover in it) once per compile.  The lock is
    held across the walk, not just the claim, so a second thread waits instead
    of creating its sandbox in a base this thread is still removing entries
    from.  Concurrent processes each sweep at most hourly, and the losers
    simply find the dir already gone.  The hourly re-arm bounds sandboxes a
    peer strands after our first sweep; without it a long-lived worker never
    reclaims them (see :data:`_TEMP_SWEEP_INTERVAL_S`).
    """
    with _TEMP_SWEEP_LOCK:
        swept_at = _temp_swept_bases.get(base)
        if swept_at is not None and time.monotonic() - swept_at < _TEMP_SWEEP_INTERVAL_S:
            return
        try:
            sweep_stale_temp_dirs(base)
        except OSError as exc:
            # A sweep failure must not fail the compile; the base stays
            # unclaimed so a later compile retries. WARNING, not DEBUG: until
            # then the base keeps growing, which the sweep exists to bound.
            logging.getLogger(__name__).warning(
                "stale temp-dir sweep of %s failed (will retry): %s", base, exc
            )
            return
        # Claimed only after the walk, so a peer thread that arrives mid-sweep
        # still waits for this one instead of walking the base in parallel.
        # Re-insert on re-sweep so eviction stays oldest-first.
        _temp_swept_bases.pop(base, None)
        _temp_swept_bases[base] = time.monotonic()
        while len(_temp_swept_bases) > _TEMP_SWEPT_BASES_MAX:
            del _temp_swept_bases[next(iter(_temp_swept_bases))]


def writable_temp_dir(prefix: str, *, require_real_disk: bool = False) -> Path:
    """Create a writable compile sandbox in the first usable location.

    Try the user cache, the source checkout's ``.cache`` for editable installs,
    then the system temp directory.

    Cache sandboxes live under ``$XDG_CACHE_HOME/rebrew/tmp`` when that
    variable is set, otherwise ``~/.cache/rebrew/tmp``, so that a straggler
    left behind by a hard-killed run stays out of ``~`` and is trivially
    sweepable.  The first two candidates are swept of abandoned sandboxes
    once per process on the way in (see :func:`sweep_stale_temp_dirs`); the
    system temp dir is left alone, since it is shared with every other tool.

    *require_real_disk* additionally rejects a candidate sitting on tmpfs or
    ramfs, for the callers that mount the dir into DOSBox (see
    :mod:`rebrew.compiler.dosbox`); preference order alone does not enforce it, since
    ``XDG_CACHE_HOME`` and the system temp dir are both commonly tmpfs.  The
    error names the constraint instead of handing back a dir DOSBox cannot
    drive, which fails much later and much less legibly.

    Raises :class:`OSError` when no candidate is writable."""
    import tempfile

    candidates = [(xdg_cache_home() / "rebrew" / "tmp", True)]
    if SOURCE_CHECKOUT is not None:
        candidates.append((SOURCE_CHECKOUT / ".cache", True))
    try:
        # Shared with every other tool on the box: never swept.
        candidates.append((Path(tempfile.gettempdir()), False))
    except Exception as exc:
        logging.getLogger(__name__).debug(
            "system temp dir unavailable (%s); skipping candidate", exc
        )
    ram_only: list[Path] = []
    failures: list[str] = []
    last_exc: OSError | None = None
    for base, sweepable in candidates:
        try:
            base.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            last_exc = exc
            failures.append(f"{base}: {exc}")
            continue
        if require_real_disk and on_ram_filesystem(base):
            ram_only.append(base)
            continue
        if sweepable:
            _sweep_base_once(base)
        try:
            return Path(tempfile.mkdtemp(prefix=prefix, dir=base))
        except OSError as exc:
            last_exc = exc
            failures.append(f"{base}: {exc}")
            continue
    if ram_only and not failures:
        raise OSError(
            f"no candidate for temp dir {prefix!r} is on a real disk; "
            f"{', '.join(str(b) for b in ram_only)} "
            f"{'is' if len(ram_only) == 1 else 'are'} tmpfs or ramfs, which DOSBox cannot mount. "
            "Point XDG_CACHE_HOME at a real-disk directory."
        ) from last_exc
    detail = "; ".join(failures)
    if ram_only:
        detail += (
            f"; {', '.join(str(b) for b in ram_only)} rejected as tmpfs/ramfs "
            "(DOSBox requires a real disk)"
        )
    if not detail:
        detail = "no candidate base could be created"
    raise OSError(f"no writable directory for temp dir {prefix!r} ({detail})") from last_exc


def remove_temp_dir(
    path: Path,
    retries: int = 5,
    delay: float = 0.2,
    *,
    sleep: Callable[[float], None] | None = None,
) -> None:
    """Remove a temp dir created by :func:`writable_temp_dir`.

    A container that has not released its mount yet makes the top-level
    dir non-removable ("Device or resource busy") even after its contents
    are gone; the short retry absorbs the unmount race so sandboxes do not
    accumulate empty shells in their parent.  Raises :class:`ValueError` when
    *retries* is below 1, and :class:`OSError` when the dir is still busy
    after *retries* attempts.

    *sleep* is the retry gap's only time source, the same seam
    :func:`rebrew.compiler.recompile_client.compile_source` takes: inject a stepper to
    replay the unmount race from virtual time.  Left unset it reads
    :func:`time.sleep` per attempt, so a patched clock is honoured.
    """
    # retries=0 would make the loop below vacuous: the dir would be neither
    # removed nor reported, silently stranding a temp dir.
    if retries < 1:
        raise ValueError(f"retries must be at least 1, got {retries}")
    nap = sleep if sleep is not None else time.sleep
    for attempt in range(retries):
        try:
            remove_tree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt == retries - 1:
                raise
            nap(delay)
