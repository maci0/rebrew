"""decompiler.py - Pluggable decompiler backend for skeleton generation.

Provides a unified interface to fetch pseudo-C decompilation from multiple
backends (r2ghidra/rz-ghidra, r2dec/rz-dec, Ghidra via ReVa MCP, Kuna, angr, and m2c for
MIPS/PPC/ARM/SH targets).  Used by rebrew skeleton when the ``--decomp``
flag is set.

The executable search checks ``rz``, then ``r2``, then ``rizin`` on PATH.  The ``ghidra`` backend connects to a
running Ghidra instance through the ReVa MCP bridge.  The ``m2c`` backend
decompiles console-era MIPS/PPC/ARM/SH assembly (optional dependency, see
:func:`fetch_m2c`).

Usage (internal)::

    from rebrew.decompiler import fetch_decompilation

    code, backend = fetch_decompilation("auto", binary_path, va, root)
    if code:
        print(code)
"""

import logging
import threading
from dataclasses import dataclass
from typing import Any, Literal
lazy import atexit
lazy import contextlib
lazy import importlib.util
lazy import os
lazy import re
lazy import shutil
lazy import subprocess
lazy import sys
lazy import tempfile
lazy import time
lazy import warnings
lazy from collections.abc import Callable, Mapping
lazy from pathlib import Path
lazy from types import MappingProxyType

lazy from rich.text import Text

from rebrew.errors import RebrewError
lazy from rebrew import ghidra
lazy from rebrew.c_syntax.parser import CALLING_CONVENTION
lazy from rebrew.config import KUNA_SPECS_ENV, config_warn, expand_env_path, warn_env_dir
lazy from rebrew.registry import RegistryError
lazy from rebrew.utils import (
    argv_operand,
    atomic_write_text,
    binary_fingerprint,
    console,
    process_env_snapshot,
    remove_tree,
    run_process_group,
    sha256_file,
    split_source_lines,
    tail_text,
    truncate_text,
    untrusted_literal,
)

# Auto-probe order when backend="auto" (ghidra is available for explicit
# use but not auto-probed; use backend='ghidra' with MCP configuration).
# kuna (the agent-first Ghidra-port decompiler) is probed before m2c; m2c is
# last: an optional dependency that only serves MIPS/PPC/ARM/SH binaries
# (it degrades to None fast on x86 or when not installed).
BACKENDS = ("r2ghidra", "r2dec", "kuna", "m2c")


def _timeout_detail(exc: subprocess.TimeoutExpired, *, verb: str) -> str:
    """Operator context for a decompiler tool timeout.

    ``TimeoutExpired`` carries no stdout/stderr text, so name what was
    killed (the command's first token) and the bound that fired, plus the
    partially captured output when the runner supplied it; the bare
    ``"<tool> timed out"`` warning otherwise leaves a hang, a slow binary,
    and a misconfigured tool indistinguishable.
    """
    cmd = getattr(exc, "cmd", None)
    tool = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else str(cmd or "tool")
    detail = f"{tool} timed out {verb} after {exc.timeout}s"
    captured = ""
    for attr in ("output", "stderr"):
        value = getattr(exc, attr, None)
        if value:
            captured = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
            break
    if captured.strip():
        detail += f"; partial output: {truncate_text(captured.strip(), 200)}"
    return detail


def _clean_output(text: str) -> str | None:
    """Strip ANSI codes and trim blank leading/trailing lines."""
    if "\x1b" in text:
        text = Text.from_ansi(text).plain
    # ``split_source_lines`` (``\n`` only), not ``str.splitlines``: tool
    # output carrying U+2028/U+0085/VT/FF inside a diagnostic or literal
    # must not gain fabricated lines when rejoined below.
    lines = split_source_lines(text)
    start = 0
    end = len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return "\n".join(lines[start:end]) if start < end else None


def _find_re_tool() -> str | None:
    """Return the radare2/rizin binary name available on PATH.

    Prefers rizin (``rz``) over radare2 (``r2``); the ``rizin`` name (the
    upstream binary on Debian/Ubuntu and some distros) is probed too.
    Returns ``None`` if none is installed.
    """
    for name in ("rz", "r2", "rizin"):
        if shutil.which(name):
            return name
    return None


_ALLOWED_RE_CMDS = frozenset({"pdg", "pdd"})

#: Wall-clock cap for one ``aaa`` analysis (:func:`_re_init_project`).
_RE_ANALYSIS_TIMEOUT_S = 300
#: How long a caller waits on another caller's in-flight analysis before
#: rechecking the cache. The analysis timeout plus slack bounds each wait.
_RE_ANALYSIS_WAIT_S = _RE_ANALYSIS_TIMEOUT_S + 30
#: Total bound on :func:`_re_cached_project` waiting on successive leaders
#: for one key. Each single wait is bounded by :data:`_RE_ANALYSIS_WAIT_S`,
#: but without an overall deadline a queue of leaders (each timing out or
#: failing to publish) would keep a waiter looping forever. Three waits
#: cover a leader, its successor, and one retry claim; past that the
#: caller fails closed (`None`) instead of parking forever.
_RE_CACHE_WAIT_DEADLINE_S = 3 * _RE_ANALYSIS_WAIT_S

#: Per-process rizin/radare2 project dirs, keyed by
#: ``(resolved binary path, tool)``.  The first ``_run_re`` call for a binary
#: pays the full ``aaa`` analysis (bounded by :data:`_RE_ANALYSIS_TIMEOUT_S`), then
#: stores the analyzed project ``dir``; later calls reopen the project
#: (``-p``) so analysis runs once per binary per process instead of once per
#: function.  Entries are removed when the project export fails or the tool
#: vanishes, so a later call retries from scratch.
#: Guarded: concurrent callers (batch skeleton / name-decomp) must not both
#: miss and both spawn ``aaa``.  A double-check on publish alone still let two
#: racers each run a full multi-minute analysis and each build a full rizin DB
#: for the same binary; :data:`_RE_PROJECT_INFLIGHT` collapses them to one.
#: Cap keeps a long-lived process from retaining one full rizin DB per binary
#: touched across a multi-target session; eviction rmtree's the dir.
_RE_PROJECT_DIRS: dict[tuple[str, str], str] = {}
_RE_PROJECT_DIRS_MAX = 8
_RE_PROJECT_DIRS_LOCK = threading.Lock()
#: Live borrows per project dir: one per caller that got a dir back from
#: :func:`_re_cached_project` and has not finished running ``r2 -p <dir>`` on
#: it yet.  A dir being queried is not a dir that may be deleted, so eviction
#: skips borrowed dirs and a retired one waits for its last borrower.
_RE_PROJECT_BORROWS: dict[str, int] = {}
#: Dirs unlinked from :data:`_RE_PROJECT_DIRS` whose last borrower has not
#: released them yet; :func:`_re_release_project` deletes them.
_RE_PROJECT_RETIRED: set[str] = set()
#: Per-key singleflight for the ``aaa`` run.  Entries are removed in a
#: ``finally``, so a failed analysis does not wedge the key for the process.
_RE_PROJECT_INFLIGHT: dict[tuple[str, str], threading.Event] = {}
#: atexit sweep armed once, with the first cached project dir (registering at
#: import would run work at module load before any dir exists).
_RE_PROJECT_ATEXIT_REGISTERED = False
#: Bumped only by the atexit wrapper.  A leader that claimed before the bump
#: must not republish after the sweep (the dir would leak: atexit already
#: ran).  Live clears leave the generation alone so a late publish after a
#: test-hook clear still lands.
_RE_PROJECT_SWEEP_GEN = 0


def _re_project_key(binary: Path, tool: str) -> tuple[str, str]:
    """Cache key for the session dir: resolved binary path + tool name."""
    try:
        resolved = str(binary.resolve())
    except OSError:
        resolved = str(binary)
    return (resolved, tool)


#: Tool digest keyed by ``(tool, resolved exe path, stat identity)``. One
#: ``_run_re`` call per function re-hashed the whole r2/rizin binary
#: (multi-MB) to validate a cache it had just validated; the stat identity
#: changes on upgrade/replace, so the digest is recomputed only then.
_RE_ANALYSIS_KEY_CACHE: dict[tuple[str, str, int, int, int], str] = {}
_RE_ANALYSIS_KEY_LOCK = threading.Lock()


def _re_analysis_key(tool: str) -> str:
    """Hash of the tool binary, so a tool upgrade invalidates stale projects."""
    exe = shutil.which(tool)
    if exe is None:
        return ""
    exe_path = Path(exe)
    try:
        st = exe_path.stat()
    except OSError:
        return ""
    cache_key = (tool, exe, st.st_ino, st.st_mtime_ns, st.st_size)
    with _RE_ANALYSIS_KEY_LOCK:
        cached = _RE_ANALYSIS_KEY_CACHE.get(cache_key)
        if cached is not None:
            return cached
    try:
        digest = sha256_file(exe_path)[:16]
    except OSError:
        return ""
    with _RE_ANALYSIS_KEY_LOCK:
        if len(_RE_ANALYSIS_KEY_CACHE) >= 16:
            _RE_ANALYSIS_KEY_CACHE.pop(next(iter(_RE_ANALYSIS_KEY_CACHE)))
        _RE_ANALYSIS_KEY_CACHE[cache_key] = digest
    return digest


#: Project dirs a delete left behind (still busy).  Bounded like
#: ``compiler.compile._BATCH_OBJ_DIRS``: without a ceiling a long-lived
#: process whose rmtree keeps failing re-queues one full rizin DB dir per
#: analysis and never retries any of them before exit.  Past the cap the
#: oldest queued dirs are dropped for the stale sweep to reclaim.
_re_unremoved: list[str] = []
_re_unremoved_lock = threading.Lock()
_RE_UNREMOVED_MAX = 64


def _re_remove_project_dir(proj_dir: str | None) -> None:
    """Delete a project dir, or keep it queued when the tree is still busy."""
    if not proj_dir:
        return
    try:
        remove_tree(Path(proj_dir))
    except OSError as exc:
        logger.warning("could not remove r2 project dir %s: %s", proj_dir, exc)
    if Path(proj_dir).is_dir():
        with _re_unremoved_lock:
            if proj_dir not in _re_unremoved:
                _re_unremoved.append(proj_dir)
                # Past the cap, drop the oldest queued dirs: a dir still
                # busy after a flush retry is handed to the stale sweep's
                # eventual reclaim rather than pinned for the process life.
                while len(_re_unremoved) > _RE_UNREMOVED_MAX:
                    _re_unremoved.pop(0)


def _re_flush_unremoved() -> None:
    """Retry project dirs a previous delete left behind."""
    with _re_unremoved_lock:
        pending = _re_unremoved[:]
        _re_unremoved.clear()
    for proj_dir in pending:
        _re_remove_project_dir(proj_dir)


def _re_project_path(proj_dir: str, tool: str) -> str:
    """Return the project file inside the temporary directory."""
    if Path(tool).name in ("rz", "rizin"):
        return str(Path(proj_dir, "analysis.rzdb"))
    return str(Path(proj_dir, "analysis.r2"))


def _run_capture(
    argv: list[str], *, timeout: float, **extra: Any
) -> subprocess.CompletedProcess[str]:
    return run_process_group(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        **extra,
    )


class RadareProjectError(RebrewError):
    """radare2 could not save its analysis project."""


def _re_init_project(binary: Path, tool: str, root: Path) -> str | None:
    """Run full ``aaa`` analysis once and persist the project; return its dir."""
    digest = _re_analysis_key(tool)
    try:
        # writable_temp_dir, not system mkdtemp: the XDG cache base is swept
        # of stale sandboxes on the way in, so a hard-killed run's rizin
        # project dirs (up to the 8-entry cache, plus any borrowed) do not
        # accumulate in /tmp forever.  tempfile.mkdtemp stays the fallback
        # when the cache bases are unwritable (sandboxed homes / CI).
        from rebrew.compiler.temp_dirs import writable_temp_dir

        try:
            proj_dir = str(writable_temp_dir("rebrew_re_"))
        except OSError:
            proj_dir = tempfile.mkdtemp(prefix="rebrew_re_")
    except OSError as e:
        warnings.warn(f"{tool} could not create project dir: {e}", stacklevel=3)
        return None
    # The project dir is spliced into an r2 ``-c`` command script, where ``;``
    # separates commands, ``!`` runs a host shell, and the shell metacharacters
    # reach a further shell.  It comes from TMPDIR, so it is untrusted text even
    # though mkdtemp picked the name.
    if any(ch in proj_dir for ch in "; \t\n!\"'`$&|<>()"):
        _re_remove_project_dir(proj_dir)
        warnings.warn(
            f"{tool} skipped project reuse: TMPDIR path has unsafe characters", stacklevel=3
        )
        return None
    project_path = _re_project_path(proj_dir, tool)
    try:
        result = _run_capture(
            [
                tool,
                "-q",
                "-c",
                f"aaa; Ps {project_path}; q",
                argv_operand(binary),
            ],
            cwd=root,
            timeout=_RE_ANALYSIS_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        warnings.warn(f"{_timeout_detail(exc, verb='analyzing')} {binary.name}", stacklevel=3)
        _re_remove_project_dir(proj_dir)
        return None
    except (OSError, subprocess.SubprocessError) as e:
        warnings.warn(f"{tool} failed analyzing {binary.name}: {e}", stacklevel=3)
        _re_remove_project_dir(proj_dir)
        return None
    except BaseException:
        _re_remove_project_dir(proj_dir)
        raise
    if Path(tool).name not in ("rz", "rizin") and (
        result.returncode != 0 or not Path(project_path).is_file()
    ):
        _re_remove_project_dir(proj_dir)
        diagnostic = (
            result.stderr.strip() or result.stdout.strip() or "project file was not created"
        )
        raise RadareProjectError(
            f"{tool} could not save the analysis project: {tail_text(untrusted_literal(diagnostic), 500)}"
        )
    if result.returncode != 0:
        warnings.warn(
            f"{tool} exited {result.returncode} analyzing {binary.name}: "
            f"{tail_text(result.stderr.strip(), 500)}",
            stacklevel=3,
        )
        _re_remove_project_dir(proj_dir)
        return None
    try:
        bin_fp = binary_fingerprint(binary)
        # Atomic replace: a crash mid-write left a torn marker that later
        # workers treated as a cache hit for the wrong tool/binary digest.
        # ``atomic_write_text`` encodes without newline translation, so the
        # marker stays byte-identical across platforms (CRLF would diverge).
        atomic_write_text(
            Path(proj_dir, "rebrew_tool.sha256"),
            f"{tool}\n{digest}\n{bin_fp}\n",
            encoding="utf-8",
            durable=False,
        )
    except OSError as e:
        warnings.warn(f"{tool} could not stamp project dir {proj_dir}: {e}", stacklevel=3)
        _re_remove_project_dir(proj_dir)
        return None
    except BaseException:
        # A non-OSError stamp failure (e.g. ValueError from stat on a hostile
        # path) must not leak the analyzed dir: no caller owns it yet.
        _re_remove_project_dir(proj_dir)
        raise
    return proj_dir


def _re_cached_digest_ok(
    proj_dir: str, tool: str, tool_digest: str, binary: Path | None, bin_fp: str
) -> bool:
    """True when a cached project's recorded tool digest and target binary are still current.

    The marker (``rebrew_tool.sha256``) records the tool name, a hash of the
    tool binary and the target binary's stat fingerprint. A marker without
    the binary fingerprint is stale when the caller requires it.

    ``tool_digest`` and ``bin_fp`` are computed by the caller, outside
    :data:`_RE_PROJECT_DIRS_LOCK`: hashing the tool binary is a multi-MB read,
    and the lock is process-wide.  Callers must also invoke this helper
    outside that lock: the marker read itself would otherwise serialize every
    other binary's decompile on one filesystem wait.
    """
    try:
        lines = Path(proj_dir, "rebrew_tool.sha256").read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    if len(lines) < 2 or lines[0] != tool or lines[1] != tool_digest:
        return False
    return not (binary is not None and (len(lines) < 3 or lines[2] != bin_fp))


def _re_borrow_locked(proj_dir: str) -> None:
    """Record that a caller holds *proj_dir* while it queries it (lock held)."""
    _RE_PROJECT_BORROWS[proj_dir] = _RE_PROJECT_BORROWS.get(proj_dir, 0) + 1


def _re_discard_locked(proj_dir: str) -> str | None:
    """Return *proj_dir* for rmtree, or ``None`` when a borrower still holds it.

    A dir no longer reachable from :data:`_RE_PROJECT_DIRS` is tracked in
    :data:`_RE_PROJECT_RETIRED` until its last :func:`_re_release_project`, so
    a concurrent ``r2 -p`` never reads a database that is being deleted.
    """
    if _RE_PROJECT_BORROWS.get(proj_dir, 0) > 0:
        _RE_PROJECT_RETIRED.add(proj_dir)
        return None
    return proj_dir


def _re_release_project(proj_dir: str) -> None:
    """Drop the borrow taken on *proj_dir*, deleting it if it was retired."""
    with _RE_PROJECT_DIRS_LOCK:
        held = _RE_PROJECT_BORROWS.get(proj_dir, 0)
        # A double release (or release without borrow) must not treat a missing
        # count as "last borrower" and delete a dir still in RETIRED for a peer.
        if held <= 0:
            return
        held -= 1
        if held > 0:
            _RE_PROJECT_BORROWS[proj_dir] = held
            return
        _RE_PROJECT_BORROWS.pop(proj_dir, None)
        retired = proj_dir in _RE_PROJECT_RETIRED
        _RE_PROJECT_RETIRED.discard(proj_dir)
    if retired:
        _re_remove_project_dir(proj_dir)


def _re_evictable_key_locked() -> tuple[str, str] | None:
    """The oldest cached key whose dir nobody is querying, else ``None``."""
    for key, proj_dir in _RE_PROJECT_DIRS.items():
        if _RE_PROJECT_BORROWS.get(proj_dir, 0) == 0:
            return key
    return None


def _re_cached_project(binary: Path, tool: str, root: Path) -> str | None:
    """Return the analyzed project dir for (*binary*, *tool*), creating it once.

    Singleflight per key: the first caller for a binary runs ``aaa`` (up to
    300 s) while the others wait on its event and then take the published dir.

    The returned dir is borrowed for the caller's ``r2 -p`` run and must be
    handed back with :func:`_re_release_project`; eviction and the stale-drop
    paths skip a borrowed dir so a peer cannot delete the database out from
    under a live query.
    """
    key = _re_project_key(binary, tool)
    tool_digest = _re_analysis_key(tool)
    bin_fp = binary_fingerprint(binary)
    # Overall bound on waiting for successive leaders: each wait below is
    # capped at _RE_ANALYSIS_WAIT_S, but a chain of leaders that time out
    # or fail to publish would otherwise keep this caller re-looping
    # forever. Past the deadline fail closed (None, like a failed init).
    wait_deadline = time.monotonic() + _RE_CACHE_WAIT_DEADLINE_S
    while True:
        stale: str | None = None
        # Snapshot under the lock; re-read the marker *outside* it.  Holding
        # ``_RE_PROJECT_DIRS_LOCK`` across ``_re_cached_digest_ok`` (a marker
        # file read) starved every other binary's decompile that shares this
        # map (same shape as walk-up / TOML cache validation).
        with _RE_PROJECT_DIRS_LOCK:
            cached = _RE_PROJECT_DIRS.get(key)
        if cached is not None:
            if _re_cached_digest_ok(cached, tool, tool_digest, binary, bin_fp):
                with _RE_PROJECT_DIRS_LOCK:
                    # Peer may have replaced or dropped this dir while we
                    # re-read the marker outside the lock.
                    if _RE_PROJECT_DIRS.get(key) == cached:
                        _re_borrow_locked(cached)
                        return cached
                continue
            with _RE_PROJECT_DIRS_LOCK:
                # Drop only the stale entry we rejected; leave a peer's
                # fresher publish for the next lookup.
                if _RE_PROJECT_DIRS.get(key) == cached:
                    del _RE_PROJECT_DIRS[key]
                    stale = _re_discard_locked(cached)
            # Unlinked from the map, so no new caller can reach it, and removed
            # without the lock: a rizin database is thousands of files, and every
            # other binary's decompile serializes on that lock.  A dir a peer is
            # still querying is left for its own release.
            if stale is not None:
                _re_remove_project_dir(stale)

        claim_gen = 0
        with _RE_PROJECT_DIRS_LOCK:
            # A peer may have published while we validated or discarded;
            # prefer that entry over starting ``aaa``.
            if key in _RE_PROJECT_DIRS:
                continue
            leader = key not in _RE_PROJECT_INFLIGHT
            event = _RE_PROJECT_INFLIGHT.setdefault(key, threading.Event())
            # Snapshot under the lock with the claim: an atexit sweep that
            # lands during ``aaa`` bumps the generation, and publish compares.
            claim_gen = _RE_PROJECT_SWEEP_GEN

        if not leader:
            # A leader is already running ``aaa`` for this key.  Wait for it
            # for up to _RE_ANALYSIS_WAIT_S (and no past the overall wait
            # deadline), then recheck the cache and claim.
            remaining_wait_s = wait_deadline - time.monotonic()
            if remaining_wait_s <= 0:
                return None
            event.wait(min(_RE_ANALYSIS_WAIT_S, remaining_wait_s))
            continue

        try:
            # Analyze outside the lock: ``aaa`` can take minutes, and holding
            # the lock would stall every other binary's decompile for the
            # duration.  The singleflight claim above keeps two callers
            # off ``aaa``; the double-check below still guards a dir published
            # while this one was starting.
            proj_dir = _re_init_project(binary, tool, root)
            if proj_dir is None:
                return None
            superseded: list[str | None] = []
            published: str | None = None
            while published is None:
                with _RE_PROJECT_DIRS_LOCK:
                    existing = _RE_PROJECT_DIRS.get(key)
                if existing is not None and _re_cached_digest_ok(
                    existing, tool, tool_digest, binary, bin_fp
                ):
                    with _RE_PROJECT_DIRS_LOCK:
                        if _RE_PROJECT_DIRS.get(key) == existing:
                            superseded.append(_re_discard_locked(proj_dir))
                            published = existing
                            _re_borrow_locked(published)
                            break
                    continue
                with _RE_PROJECT_DIRS_LOCK:
                    # atexit emptied the map after we claimed; publishing now
                    # would leave a dir nobody sweeps (the handler already
                    # ran).  Live clears leave the generation alone.
                    if claim_gen != _RE_PROJECT_SWEEP_GEN:
                        superseded.append(_re_discard_locked(proj_dir))
                        break
                    current = _RE_PROJECT_DIRS.get(key)
                    if current is not None and current != existing:
                        # Peer published a different dir during the marker
                        # check; re-validate that entry instead of overwriting.
                        continue
                    if current is not None:
                        del _RE_PROJECT_DIRS[key]
                        superseded.append(_re_discard_locked(current))
                    # Evict oldest insertion when at capacity so batch decomp of many
                    # binaries does not retain every analysis DB until process exit.
                    # A dir a peer is querying is skipped; if every cached dir is in
                    # use the cap is exceeded, which costs disk but not a live run.
                    while (
                        key not in _RE_PROJECT_DIRS
                        and len(_RE_PROJECT_DIRS) >= _RE_PROJECT_DIRS_MAX
                    ):
                        victim = _re_evictable_key_locked()
                        if victim is None:
                            break
                        superseded.append(_re_discard_locked(_RE_PROJECT_DIRS.pop(victim)))
                    global _RE_PROJECT_ATEXIT_REGISTERED
                    if not _RE_PROJECT_ATEXIT_REGISTERED:
                        try:
                            # Register before publishing: a failed registration
                            # (interpreter shutting down) must discard this dir
                            # instead of publishing it with no sweep registered.
                            atexit.register(_atexit_clear_re_projects)
                        except BaseException:
                            superseded.append(_re_discard_locked(proj_dir))
                            break
                        _RE_PROJECT_ATEXIT_REGISTERED = True
                    _RE_PROJECT_DIRS[key] = proj_dir
                    published = proj_dir
                    _re_borrow_locked(published)
            # Same reason as the stale drop above: the removals are already
            # unlinked from the map, and rmtree-ing a database under the lock
            # stalls every other binary's decompile for its duration.
            _re_flush_unremoved()
            for path in superseded:
                if path is not None:
                    _re_remove_project_dir(path)
            return published
        finally:
            with _RE_PROJECT_DIRS_LOCK:
                # By identity, not by key: a forced clear (:func:`_clear_re_projects`,
                # the atexit sweep) can drop our claim while ``aaa`` is still
                # running, and the next caller then registers a *new* event for
                # this key.  Popping by key there would retire that successor's
                # claim, so every later caller would start its own analysis.
                if _RE_PROJECT_INFLIGHT.get(key) is event:
                    del _RE_PROJECT_INFLIGHT[key]
            event.set()


def _re_drop_project(binary: Path, tool: str, proj_dir: str | None = None) -> None:
    """Forget the cached project dir (analysis failed; retry fresh next call).

    *proj_dir* is the dir the failing query actually ran on.  When the key now
    holds a different dir, a peer re-analyzed the binary while this query was
    in flight: that fresh project is good, and dropping it would throw away a
    multi-minute analysis, so this call leaves it alone.
    """
    with _RE_PROJECT_DIRS_LOCK:
        key = _re_project_key(binary, tool)
        current = _RE_PROJECT_DIRS.get(key)
        if current is None or (proj_dir is not None and current != proj_dir):
            return
        del _RE_PROJECT_DIRS[key]
        dropped = _re_discard_locked(current)
    if dropped is not None:
        # A busy tree stays queued. Forgetting it here leaks the dir until exit.
        _re_remove_project_dir(dropped)


def _clear_re_projects(*, shutting_down: bool = False) -> None:
    """Remove every cached rizin/radare2 project dir (test hook + atexit).

    Wakes any caller waiting on an in-flight singleflight so a forced clear
    (or an atexit sweep) cannot leave a waiter blocked for the full analysis
    timeout on a project that no longer exists.  A dir a caller is still
    querying survives until that caller releases it.

    *shutting_down* is True only for the atexit wrapper: it bumps
    :data:`_RE_PROJECT_SWEEP_GEN` so a late ``aaa`` cannot republish.
    """
    global _RE_PROJECT_SWEEP_GEN
    _re_flush_unremoved()
    with _RE_PROJECT_DIRS_LOCK:
        if shutting_down:
            _RE_PROJECT_SWEEP_GEN += 1
        dirs = [_re_discard_locked(d) for d in _RE_PROJECT_DIRS.values()]
        _RE_PROJECT_DIRS.clear()
        events = list(_RE_PROJECT_INFLIGHT.values())
        # Drop the claims too: a waiter that woke onto a still-registered key
        # would re-arm as a waiter and spin on an already-set event.
        _RE_PROJECT_INFLIGHT.clear()
    for event in events:
        event.set()
    for proj_dir in dirs:
        if proj_dir is not None:
            _re_remove_project_dir(proj_dir)


def _atexit_clear_re_projects() -> None:
    """atexit entry: bump the sweep generation so a late ``aaa`` cannot republish."""
    _clear_re_projects(shutting_down=True)


def _run_re(binary: Path, va: int, cmd: str, root: Path) -> str | None:
    """Run a radare2/rizin command and return cleaned output.

    Automatically detects whether ``rz`` or ``r2`` is on PATH.
    ``cmd`` must be one of the allowed radare2 commands (pdg, pdd).

    Full ``aaa`` analysis runs once per binary per process (cached project
    dir); each call reopens the analyzed project and only seeks + decompiles,
    so batch decompilation of many functions pays analysis once.
    """
    if cmd not in _ALLOWED_RE_CMDS:
        raise ValueError(f"disallowed radare2 command: {cmd!r}")
    tool = _find_re_tool()
    if tool is None:
        return None
    proj_dir = _re_cached_project(binary, tool, root)
    if proj_dir is None:
        return None
    try:
        result = _run_capture(
            [
                tool,
                "-q",
                "-p",
                _re_project_path(proj_dir, tool),
                "-c",
                f"s 0x{va:08x}; af; {cmd}",
                argv_operand(binary),
            ],
            cwd=root,
            timeout=120,
        )
        if result.returncode == 0 and result.stdout:
            output = _clean_output(result.stdout)
            if output is not None and output.strip() == "failed to read database file":
                warnings.warn(
                    f"{tool} failed to read database file decompiling 0x{va:08x}", stacklevel=2
                )
                _re_drop_project(binary, tool, proj_dir)
                return None
            return output
    except subprocess.TimeoutExpired as exc:
        warnings.warn(f"{_timeout_detail(exc, verb='decompiling')} 0x{va:08x}", stacklevel=2)
    except (OSError, subprocess.SubprocessError) as e:
        warnings.warn(f"{tool} failed decompiling 0x{va:08x}: {e}", stacklevel=2)
    else:
        if result.returncode != 0:
            # The cached project may be stale (tool upgrade, truncated export);
            # drop it so the next call re-analyzes instead of failing forever.
            _re_drop_project(binary, tool, proj_dir)
    finally:
        _re_release_project(proj_dir)
    return None


def _fetch_re(binary: Path, va: int, root: Path, backend: str, command: str) -> str | None:
    if not binary.exists() or backend_state(backend, endpoint=None).state != "available":
        return None
    return _run_re(binary, va, command, root)


def fetch_r2ghidra(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
    """Fetch decompilation using the ghidra decompiler plugin (``pdg``).

    Works with both r2ghidra (radare2) and rz-ghidra (rizin).
    Requires ``r2`` or ``rz`` on PATH with the ghidra plugin installed.
    """
    return _fetch_re(binary, va, root, "r2ghidra", "pdg")


def fetch_r2dec(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
    """Fetch decompilation using the jsdec plugin (``pdd``).

    Works with both r2dec (radare2) and rz-dec (rizin).
    Requires ``r2`` or ``rz`` on PATH with the jsdec/dec plugin installed.
    """
    return _fetch_re(binary, va, root, "r2dec", "pdd")


#: ``KUNA_SPECS`` values already reported as non-directories.  The override is
#: read once per decompiled function, so without this a bad path would print
#: the same warning for every function in a GA run.  The latch is a
#: check-then-act, so it needs the lock: seeding runs from the batch pools, and
#: two workers resolving one bad path would both warn.
_WARNED_KUNA_SPECS_LOCK = threading.Lock()
#: Bounded like ``_temp_swept_bases``: a long-lived worker re-reading the env
#: per function must not retain every distinct bad path forever.  Evicting the
#: oldest only re-warns for that path on its next miss.  Dict insertion order
#: is the eviction order.
_WARNED_KUNA_SPECS_MAX = 32
_WARNED_KUNA_SPECS: dict[str, None] = {}


def _kuna_specs_override() -> str | None:
    """The operator's ``KUNA_SPECS``, or None when unset, blank, or not a directory.

    A path that is not a directory — or is relative, resolving against the
    operator's cwd — is not honored: handed to kuna, an export left behind
    by a moved checkout fails every decompile.  Warn once, the same
    treatment every other directory-valued env knob gets in
    :func:`rebrew.config.env_dir_path`, which also raises the error
    ``rebrew cfg effective`` reports for a set-but-unusable ``KUNA_SPECS``.
    """
    raw = os.environ.get(KUNA_SPECS_ENV, "")
    path = expand_env_path(raw)
    if path is None:
        return None
    if not path.is_absolute():
        with _WARNED_KUNA_SPECS_LOCK:
            first = str(path) not in _WARNED_KUNA_SPECS
            _WARNED_KUNA_SPECS[str(path)] = None
            while len(_WARNED_KUNA_SPECS) > _WARNED_KUNA_SPECS_MAX:
                del _WARNED_KUNA_SPECS[next(iter(_WARNED_KUNA_SPECS))]
        if first:
            config_warn(
                f"{KUNA_SPECS_ENV}={raw.strip()!r} must be an absolute path (resolved to {path})"
            )
        return None
    if not path.is_dir():
        with _WARNED_KUNA_SPECS_LOCK:
            first = str(path) not in _WARNED_KUNA_SPECS
            _WARNED_KUNA_SPECS[str(path)] = None
            while len(_WARNED_KUNA_SPECS) > _WARNED_KUNA_SPECS_MAX:
                del _WARNED_KUNA_SPECS[next(iter(_WARNED_KUNA_SPECS))]
        # Warned outside the lock: the add above already made exactly one
        # caller the warner, and the warning writes to the console.
        if first:
            warn_env_dir(KUNA_SPECS_ENV, raw)
        return None
    return str(path)


#: kuna v1.993+ refuses an address that is an IAT import slot (v1.160 printed an
#: "external symbol" comment and exited 0).
_KUNA_IMPORT_RE: Any = None


def _get_kuna_import_re() -> Any:
    global _KUNA_IMPORT_RE
    if _KUNA_IMPORT_RE is None:
        _KUNA_IMPORT_RE = re.compile(
            r"identifies import (\S+) at 0x[0-9a-fA-F]+; the IAT slot contains a loader-written "
            r"pointer, not a function body"
        )
    return _KUNA_IMPORT_RE


class KunaProcessError(RebrewError):
    """Kuna could not start or finish its invocation."""


class KunaNoBodyError(RebrewError, ValueError):
    """kuna reports that the address is an import slot, not a function body."""


#: How kuna reads one NE segment as a flat 16-bit protected-mode image at base 0.
_KUNA_NE_ARGS = ("--raw-image", "--target", "x86:LE:16:Protected Mode", "--base", "0x0")
_NE_SEGMENT_SHIFT = 16
_NE_OFFSET_MASK = 0xFFFF


def fetch_kuna(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
    """Fetch decompilation from the Kuna decompiler (agent-first Ghidra port).

    Requires the ``kuna`` binary on PATH (github.com/Noelo-Lab/kuna, a
    single Rust binary).  Runs ``kuna decompile <binary> 0x<va> --addr``
    (Kuna's CLI takes an address with ``--addr``) and returns the cleaned C
    printed to stdout.  Returns ``None`` when kuna is unavailable or fails (a
    failure is reported as a warning carrying kuna's first stderr line), exactly
    like the other optional backends.  Raises :class:`KunaNoBodyError` when the
    address is an import slot, and :class:`KunaProcessError` on launch failure
    or timeout.

    A 16-bit NE executable is not a format kuna loads: ``va`` is the flat address
    ``((segment - 1) << 16) | offset`` and kuna decompiles that segment's bytes, with its
    relocations applied, as a raw image (:func:`_fetch_kuna_ne`).  A kuna without ``--raw-image``
    (before v1.993) raises :class:`~rebrew.formats.binary_loader.UnsupportedBinaryFormat`.

    Kuna finds its SLEIGH specs itself: v1.820+ carries them in the binary, and
    ``KUNA_SPECS`` names another specs root (the directory holding
    ``Ghidra/Processors``; v1.993+ rejects anything else).  Nothing is injected.  A
    ``KUNA_SPECS`` that is blank or not a directory is kept from kuna, so it reads
    its own specs instead of failing on the value.
    """
    if not binary.exists():
        return None
    kuna = shutil.which("kuna")
    if kuna is None:
        return None
    env = None
    if KUNA_SPECS_ENV in os.environ and _kuna_specs_override() is None:
        env = {k: v for k, v in process_env_snapshot().items() if k != KUNA_SPECS_ENV}
    from rebrew.formats.binary_loader import is_ne

    if is_ne(binary):
        return _fetch_kuna_ne(kuna, binary, va, root, env)
    return _run_kuna(
        [kuna, "decompile", argv_operand(binary), f"0x{va:x}", "--addr"], va, root, env
    )


#: Relocated NE segment slices keyed by ``(resolved path, st_ino, st_mtime_ns,
#: st_size, segment)``. Bounded LRU so batch NE decompilation does not re-read,
#: re-parse, and re-relocate the entire NE binary per function.
_NE_SLICE_CACHE_MAX = 8
_NE_SLICE_CACHE: dict[tuple[str, int, int, int, int], Any] = {}
_NE_SLICE_CACHE_LOCK = threading.Lock()


def _cached_ne_slice(binary: Path, segment: int) -> Any:
    """Return the relocated :class:`NeSlice` for *segment*, cached by file identity."""
    from rebrew.formats.binary_model import read_binary_capped
    from rebrew.formats.ne_relocations import build_ne_slice

    try:
        resolved = str(binary.resolve())
        st = Path(resolved).stat()
        cache_key: tuple[str, int, int, int, int] | None = (
            resolved,
            st.st_ino,
            st.st_mtime_ns,
            st.st_size,
            segment,
        )
    except OSError:
        cache_key = None
    if cache_key is not None:
        with _NE_SLICE_CACHE_LOCK:
            cached = _NE_SLICE_CACHE.pop(cache_key, None)
            if cached is not None:
                _NE_SLICE_CACHE[cache_key] = cached
                return cached
    sliced = build_ne_slice(read_binary_capped(binary, what="NE"), segment)
    if cache_key is not None:
        with _NE_SLICE_CACHE_LOCK:
            if cache_key in _NE_SLICE_CACHE:
                _NE_SLICE_CACHE.pop(cache_key)
            elif len(_NE_SLICE_CACHE) >= _NE_SLICE_CACHE_MAX:
                _NE_SLICE_CACHE.pop(next(iter(_NE_SLICE_CACHE)))
            _NE_SLICE_CACHE[cache_key] = sliced
    return sliced


def _fetch_kuna_ne(
    kuna: str, binary: Path, va: int, root: Path, env: dict[str, str] | None
) -> str | None:
    """Decompile the NE function at flat address *va* from its relocated segment slice."""
    from rebrew.formats.ne_loader import NeParseError

    segment, offset = (va >> _NE_SEGMENT_SHIFT) + 1, va & _NE_OFFSET_MASK
    try:
        sliced = _cached_ne_slice(binary, segment)
    except (OSError, NeParseError, ValueError) as exc:
        warnings.warn(f"kuna cannot read NE segment {segment} for 0x{va:08x}: {exc}", stacklevel=3)
        return None
    if offset >= sliced.length:
        warnings.warn(
            f"0x{va:08x} is outside NE segment {segment} ({sliced.length} bytes)", stacklevel=3
        )
        return None
    with tempfile.TemporaryDirectory(prefix="rebrew-ne-") as scratch:
        image = Path(scratch) / f"segment{segment}.bin"
        image.write_bytes(sliced.image)
        code = _run_kuna(
            [kuna, "decompile", argv_operand(image), f"0x{offset:x}", "--addr", *_KUNA_NE_ARGS],
            va,
            root,
            env,
            raw_image=True,
        )
    if code is None:
        return None
    return f"{sliced.name_calls(code)}\n{sliced.summary()}"


def _run_kuna(
    cmd: list[str], va: int, root: Path, env: dict[str, str] | None, *, raw_image: bool = False
) -> str | None:
    """Run one ``kuna decompile`` and return its cleaned stdout, reporting every failure."""
    try:
        result = _run_capture(cmd, cwd=root, timeout=180, env=env)
        if result.returncode == 0:
            code = _clean_output(result.stdout or "")
            if code is None:
                detail = (result.stderr or "").strip().splitlines()
                warnings.warn(
                    f"kuna printed no code for 0x{va:08x} (exit 0): "
                    f"{detail[0] if detail else 'no message'}",
                    stacklevel=3,
                )
            return code
        stderr = result.stderr or ""
        if raw_image and "unknown option --raw-image" in stderr:
            from rebrew.formats.binary_loader import UnsupportedBinaryFormat

            raise UnsupportedBinaryFormat(
                "this kuna cannot decompile a 16-bit NE executable: it has no --raw-image "
                "(kuna v1.993 or later is needed)",
                magic="4d5a",
            )
        refusal = _get_kuna_import_re().search(stderr)
        if refusal is not None:
            raise KunaNoBodyError(
                f"kuna has no function body at 0x{va:08x}: import {refusal.group(1)}"
            )
        detail = stderr.strip().splitlines()
        warnings.warn(
            f"kuna failed decompiling 0x{va:08x} (exit {result.returncode}): "
            f"{detail[0] if detail else 'no message'}",
            stacklevel=3,
        )
    except subprocess.TimeoutExpired as exc:
        raise KunaProcessError(f"{_timeout_detail(exc, verb='decompiling')} 0x{va:08x}") from exc
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise KunaProcessError(f"kuna could not start for 0x{va:08x}: {reason}") from exc
    except subprocess.SubprocessError as exc:
        raise KunaProcessError(f"kuna process failed for 0x{va:08x}") from exc
    return None


def fetch_ghidra(
    binary: Path,
    va: int,
    **kwargs: Any,
) -> str | None:
    """Fetch decompilation from Ghidra via ReVa MCP ``get-decompilation`` tool.

    Requires a running ReVa MCP server connected to Ghidra.
    """
    import httpx  # Defer to save ~46 ms on non-MCP startup.

    endpoint: str = (
        kwargs.get("endpoint") or configured_ghidra_endpoint() or ghidra.DEFAULT_MCP_ENDPOINT
    )
    program_path: str = kwargs.get("program_path") or f"/{binary.name}"

    try:
        with (
            httpx.Client(timeout=ghidra.MCP_REQUEST_TIMEOUT_S, trust_env=False) as client,
            contextlib.ExitStack() as cleanup,
        ):
            session_id = ghidra.init_mcp_session(client, endpoint)
            cleanup.callback(ghidra.end_mcp_session, client, endpoint, session_id)
            result = ghidra.fetch_mcp_tool_raw(
                client,
                endpoint,
                "get-decompilation",
                {
                    "programPath": program_path,
                    "functionNameOrAddress": f"0x{va:08X}",
                },
                request_id=1,
                session_id=session_id,
            )

            if isinstance(result, str):
                return _clean_output(result)
            if isinstance(result, dict):
                for key in ("decompilation", "text", "code"):
                    candidate = result.get(key)
                    if isinstance(candidate, str) and candidate.strip():
                        return _clean_output(candidate)
            return None
    except (OSError, ValueError, KeyError, TypeError, httpx.HTTPError) as e:
        # Bare ConnectionError() has an empty str; include the type name so logs
        # and pytest warnings stay actionable.
        detail = str(e).strip() or type(e).__name__
        warnings.warn(
            f"Ghidra MCP decompilation failed for 0x{va:08x}: {detail}",
            stacklevel=2,
        )
        return None


#: Kuna renders every address as a label it never declares: ``s_<hex>`` for a
#: string/rodata base, ``dat_<hex>`` for a data global, ``sub_<hex>`` for a
#: callee.  Without a declaration the seed fails to compile and the GA drops
#: it, so ``--seed-kuna`` silently contributes nothing.
_KUNA_LABEL_RE: Any = None
#: Storage-class line up to the semicolon.  Labels inside it are already
#: declared. Collect every name before the semicolon in one scan.
_KUNA_STORAGE_RE: Any = None
#: A definition or prototype whose declarator is an address label.
# A parenthesized pointer (``(*dat_…)``, ``(__cdecl *dat_…)``,
# ``(* const dat_…)``) already declares the label. The name is not
# a fresh ``extern int``. Compiled lazily so importing ``rebrew.decompiler``
# does not eagerly load ``rebrew.c_syntax.parser`` for ``CALLING_CONVENTION``.
_KUNA_DECL_LINE_RE: Any = None
#: C99 spellings mapped in one pass in :func:`kuna_seed_source`.
_KUNA_C99_RE: Any = None
_KUNA_C99_SUBS = {"bool": "int", "true": "1", "false": "0", "NULL": "0"}
#: Kuna renders a call through a computed function pointer as
#: ``(int)(**(void **)(EXPR))(args)``: an int cast applied to a dereferenced
#: pointer and then called, which no compiler accepts (and the second ``*``
#: dereferences a ``void *``).  The intended shape is a cast to a function
#: pointer over a single dereference, followed by the call.
_KUNA_INDIRECT_CALL_RE: Any = None


def _get_kuna_label_re() -> Any:
    global _KUNA_LABEL_RE
    if _KUNA_LABEL_RE is None:
        _KUNA_LABEL_RE = re.compile(r"\b((?:s|dat|sub)_[0-9a-f]{6,})\b")
    return _KUNA_LABEL_RE


def _get_kuna_storage_re() -> Any:
    global _KUNA_STORAGE_RE
    if _KUNA_STORAGE_RE is None:
        _KUNA_STORAGE_RE = re.compile(r"\b(?:extern|static|typedef)\b[^;\n]*")
    return _KUNA_STORAGE_RE


def _get_kuna_decl_line_re() -> Any:
    global _KUNA_DECL_LINE_RE
    if _KUNA_DECL_LINE_RE is None:
        _KUNA_DECL_LINE_RE = re.compile(
            r"^[ \t]*(?!(?:return|if|else|while|for|do|switch|goto|case|sizeof|break|continue)\b)"
            r"(?:[A-Za-z_]\w*[ \t]+)+"
            r"(?:\**[ \t]*|\(\s*" + CALLING_CONVENTION + r"\*+\s*(?:(?:const|volatile)\b\s*)*)"
            r"((?:s|dat|sub)_[0-9a-f]{6,})\b",
            re.MULTILINE,
        )
    return _KUNA_DECL_LINE_RE


def _get_kuna_c99_re() -> Any:
    global _KUNA_C99_RE
    if _KUNA_C99_RE is None:
        _KUNA_C99_RE = re.compile(r"\b(bool|true|false|NULL)\b")
    return _KUNA_C99_RE


def _get_kuna_indirect_call_re() -> Any:
    global _KUNA_INDIRECT_CALL_RE
    if _KUNA_INDIRECT_CALL_RE is None:
        _KUNA_INDIRECT_CALL_RE = re.compile(
            r"\(\s*(?P<ret>[A-Za-z_]\w*(?:\s*\*)*)\s*\)\s*"
            r"\(\s*\*\*\(\s*void\s*\*\*\s*\)\s*"
            r"\((?P<expr>(?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)\s*\)\s*\("
        )
    return _KUNA_INDIRECT_CALL_RE


def _kuna_indirect_calls(source: str) -> str:
    """Rewrite Kuna's indirect-call rendering into a callable cast."""
    if "**" not in source or "void" not in source:
        return source
    return _get_kuna_indirect_call_re().sub(
        lambda m: f"(({m.group('ret')} (*)())(*(void **)({m.group('expr')})))( ",
        source,
    )


def _kuna_declarations(source: str) -> list[str]:
    """Declarations for the address labels *source* references.

    Only names with no declaration already present are emitted, so a snippet
    that defines its own label is left alone.  An assignment (``dat_x = 1``)
    is not a declaration: the line patterns require a type before the name.
    A label inside a function body or after ``=`` is a use, even on a line
    that starts with ``static``.
    """
    if "s_" not in source and "dat_" not in source and "sub_" not in source:
        return []
    label_re = _get_kuna_label_re()
    name_set = set(label_re.findall(source))
    if not name_set:
        return []
    names = sorted(name_set)
    declared: set[str] = set()
    # One scan collects declared labels; both declaration shapes are anchored
    # to a label, so intersect with referenced names before building strings.
    # The storage scan needs a storage keyword anywhere in the text; without
    # one it can collect nothing, and the substring gate (C-speed memmem)
    # skips its full-text scan on the common seed shape.
    if "extern" in source or "static" in source or "typedef" in source:
        for match in _get_kuna_storage_re().finditer(source):
            # `{` opens a body and `=` an initializer. Labels there are uses.
            # `extern int a, b;` has neither, so every declarator on the line counts.
            head = match.group(0)
            cut = len(head)
            for marker in ("{", "="):
                at = head.find(marker)
                if at != -1 and at < cut:
                    cut = at
            declared.update(label_re.findall(head[:cut]))
    declared.update(match.group(1) for match in _get_kuna_decl_line_re().finditer(source))
    declared &= name_set
    out: list[str] = []
    for name in names:
        if name in declared:
            continue
        # Prefix-cut templates avoid a ``str.format`` parse per label.
        if name.startswith("s_"):
            out.append(f"extern char {name}[];")
        elif name.startswith("dat_"):
            out.append(f"extern int {name};")
        else:
            out.append(f"int {name}();")
    return out


def _strip_kuna_comments(text: str) -> str:
    """Drop kuna's ``//`` annotations (register and stack slot per variable) from a seed.

    They are 1.6 KB of a typical v1.994 seed and count against ``MAX_SEED_CHARS``. The mask is
    string-aware, so ``"http://x"`` survives. It also applies trigraphs and line splices, which
    would rewrite a literal such as ``"??="``; text containing either is returned unchanged.
    """
    from rebrew.compiler.cache import mask_preprocessor_comments

    if "??" in text or "\\\n" in text or "\\\r" in text:
        return text
    # ``split_source_lines`` (``\n`` only): ``str.splitlines`` also breaks
    # on VT/FF/NEL/U+2028/U+2029, which are legal inside a C literal, so
    # the join below would rewrite one inside ``"a\u2028b"`` to a newline.
    lines = [line.rstrip() for line in split_source_lines(mask_preprocessor_comments(text))]
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def kuna_seed_source(binary: Path, va: int, root: Path) -> str | None:
    """Fetch Kuna's decompilation of *va* and make it compilable (rebrew source fix).

    Two repairs beyond :func:`rebrew.c_syntax.pseudo_c.sanitize_tokens` are needed for Kuna output: its
    address labels (``s_``/``dat_``/``sub_``) must be declared, and its C99-isms
    (``bool``, ``NULL``, ``true``/``false``) must be spelled for msvc-6.0's C89.
    Without them the seed never compiles and is discarded from the GA.

    The ``//`` annotations are dropped (:func:`_strip_kuna_comments`); full-text
    output such as ``skeleton --decomp`` keeps them.

    Returns the fixup'd C (a GA seed candidate) or ``None`` when kuna is
    unavailable or fails. Invalid C raises ValueError with the rejection reason.
    """
    raw = fetch_kuna(binary, va, root)
    if not raw:
        return None
    from rebrew.c_syntax.parser import function_source_error
    from rebrew.c_syntax.pseudo_c import sanitize_tokens

    raw = _strip_kuna_comments(raw)

    fixed, _ = sanitize_tokens(raw)
    fixed = _get_kuna_c99_re().sub(lambda m: _KUNA_C99_SUBS[m.group(1)], fixed)
    fixed = _kuna_indirect_calls(fixed)
    declarations = _kuna_declarations(fixed)
    if declarations:
        fixed = "\n".join(declarations) + "\n\n" + fixed
    reason = function_source_error(fixed, allow_declarations=True)
    if reason is not None:
        raise ValueError(f"Kuna output rejected: {reason}")
    return fixed


# ---------------------------------------------------------------------------
# m2c backend for MIPS/PPC/ARM/SH decompilation
# ---------------------------------------------------------------------------

#: m2c (github.com/matt-kempster/m2c) decompiles GNU-as assembly into C that
#: byte-matches the original compiler (IDO for N64, MWCC for GC/Wii).  It is
#: installed from git, not PyPI (the index name is an unrelated OpenAPI
#: package); hence the ``find_spec`` guard below rather than a hard
#: dependency.  :func:`fetch_m2c` carries the commit-pinned install command;
#: ``tests/test_packaging.py`` keeps that rev, the ``m2c`` dependency group,
#: ``uv.lock`` and ``NOTICE`` in step.
_M2C_RUN_CMD = "from m2c.main import main; main()"

#: m2c ``--target`` per rebrew arch.  m2c's PPC id is ``ppc-mwcc-c`` (no
#: little-endian target name); disassembly itself follows the image via
#: :func:`rebrew.formats.binary_loader.capstone_config_for`.  MIPS big-endian is IDO
#: by default (little-endian MIPS, PlayStation, is selected from the
#: binary's own endianness in :func:`_m2c_target`).
_M2C_TARGETS: dict[str, str] = {
    "mips64": "mipsee-gcc-c",  # m2c's only 64-bit MIPS target (eabi64, LE)
    "ppc32": "ppc-mwcc-c",
    "ppc64": "ppc-mwcc-c",
    "arm32": "arm-gcc-c",
    "arm32-thumb": "arm-gcc-c",
    "thumb": "arm-gcc-c",
    "sh2": "sh2-gcc-c",
}

#: Call mnemonics whose target operand is an immediate address.  Branch/jump
#: mnemonics are caught generically via the capstone ``CS_GRP_JUMP`` group
#: (universal across arches); calls are NOT in that group on every arch
#: (MIPS ``jal`` is group 137, not ``CS_GRP_CALL``=2; that id is x86-only),
#: so they are listed here per-arch-invariant.  Register-indirect calls
#: (``jalr $t9``, ``blr``, ...) have no immediate operand and are skipped by
#: the operand scan regardless.
_M2C_CALL_MNEMONICS = frozenset({"jal", "jalrc", "bl", "blx", "bsr", "jsr", "bcl", "bctrl"})


def _m2c_target(info: Any) -> str | None:
    """m2c ``--target`` string for the binary's arch/endianness, or ``None``.

    ``None`` means m2c has no target for the arch (x86; use r2ghidra/kuna).
    """
    arch = getattr(info, "arch", "") or ""
    if arch == "mips32":
        if getattr(info, "endian", "") == "little":
            return "mipsel-gcc-c"
        return "mips-ido-c"
    return _M2C_TARGETS.get(arch)


def _m2c_fn_name(va: int) -> str:
    """The ``func_<hex>`` label used for the function (matches decomp.me)."""
    return f"func_{va:x}"


def _m2c_is_ctrl_flow(insn: Any) -> bool:
    """True for branch/jump/call instructions (those with a target operand).

    Branches/jumps carry the universal ``CS_GRP_JUMP`` group in capstone 5
    (group id 1 on every arch); calls are arch-specific (MIPS ``jal`` is
    group 137, not ``CS_GRP_CALL``=2), so their mnemonics are listed in
    :data:`_M2C_CALL_MNEMONICS`.
    """
    return bool(insn.group(1)) or insn.mnemonic in _M2C_CALL_MNEMONICS


def _render_m2c_asm(info: Any, va: int, raw: bytes) -> str | None:
    """Render a function's bytes as m2c's expected GNU-as text.

    Capstone disassembly (arch-aware via
    ``rebrew.formats.binary_loader.capstone_config_for``) is re-rendered with
    symbolic labels: branch/jump/call targets inside the function become
    ``loc_<addr>`` labels, external call/tail targets become ``func_<addr>``
    symbols (m2c emits their prototypes under ``--globals=used``).  MIPS
    functions are prefixed with ``.set noreorder`` so branch delay slots are
    honored.  Returns ``None`` when the region does not cleanly disassemble.
    """
    import capstone

    from rebrew.binary.analysis import capstone_handle
    from rebrew.formats.binary_loader import capstone_config_for
    from rebrew.utils import parse_int_literal

    cs_arch, mode = capstone_config_for(info)
    md = capstone_handle(cs_arch, mode, detail=True, skipdata=False)
    insns = list(md.disasm(raw, va))
    if not insns:
        return None

    # Collect jump/branch/call targets that land inside the function; those
    # become labels; anything else stays a literal or an external symbol.
    end = va + len(raw)
    targets: set[int] = set()
    for insn in insns:
        if _m2c_is_ctrl_flow(insn):
            for op in insn.operands:
                if op.type == capstone.CS_OP_IMM and va <= op.imm < end:
                    targets.add(op.imm)

    labels = {addr: f"loc_{addr:x}" for addr in sorted(targets)}
    lines: list[str] = []
    if getattr(info, "arch", "") in ("mips32", "mips64"):
        lines += [".set noat", ".set noreorder"]
    lines.append(f"{_m2c_fn_name(va)}:")
    for insn in insns:
        if insn.address in labels:
            lines.append(f"{labels[insn.address]}:")
        ops = insn.op_str
        if _m2c_is_ctrl_flow(insn):
            parts = [part.strip() for part in ops.split(",")]
            for i in range(len(parts) - 1, -1, -1):
                try:
                    val = parse_int_literal(parts[i])
                except ValueError:
                    continue
                if val in labels:
                    parts[i] = labels[val]
                else:
                    # A jump/call to an address outside this function is an
                    # external call or tail target; a bare immediate would
                    # be treated as a literal, so name it like a function.
                    parts[i] = _m2c_fn_name(val)
                break
            ops = ", ".join(parts)
        lines.append(f"    {insn.mnemonic} {ops}".rstrip())
    return "\n".join(lines) + "\n"


def fetch_m2c(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
    """Fetch m2c decompilation for MIPS/PPC/ARM/SH targets.

    The function is disassembled arch-aware, rendered in m2c's GNU-as format
    (``func_<va>``/``loc_<va>`` labels), and piped to m2c on stdin with the
    ``rebrew export context`` output as ``--context`` when a ``ctx.c`` exists in the
    project root (run ``rebrew export context`` first to populate it).

    Requires the ``m2c`` package, which is not on PyPI under its real name
    (the index name is an unrelated OpenAPI package).  Install with ``uv sync
    --group m2c``, or with the audited commit spelled out:

        uv pip install "m2c @ git+https://github.com/matt-kempster/m2c.git@c632946b8cfbe8fce442b522dba92dfa72f1f317"

    The rev is not decoration: it is the commit ``NOTICE`` records the
    GPL-3.0-only grant against, and a bare branch would let upstream change
    the decompiler under an unreviewed HEAD.  Returns ``None`` when
    m2c is unavailable, the arch has no m2c target (x86), the function does
    not cleanly disassemble, or m2c fails.  Disassembly follows the image
    endianness: MIPS, PPC, and SH2 default to big-endian, and a little-endian
    header clears ``CS_MODE_BIG_ENDIAN``.  PPC is fed to m2c's ``ppc-mwcc-c``
    target.
    """
    if not binary.exists():
        return None
    if importlib.util.find_spec("m2c") is None:
        return None
    from rebrew.formats.binary_loader import (
        extract_bytes_at_va,
        function_extent_from_disasm,
        load_binary,
    )

    info = load_binary(binary)
    target = _m2c_target(info)
    if target is None:
        return None
    extent = function_extent_from_disasm(binary, va)
    if not extent:
        return None
    raw = extract_bytes_at_va(info, va, extent)
    if not raw:
        return None
    asm = _render_m2c_asm(info, va, raw)
    if not asm:
        return None

    args = [
        "--target",
        target,
        "--valid-syntax",
        "--no-cache",
        "-f",
        _m2c_fn_name(va),
        "-",
    ]
    ctx = Path(root) / "ctx.c"
    if ctx.exists():
        args += ["--context", str(ctx)]
    try:
        result = _run_capture(
            [sys.executable, "-P", "-c", _M2C_RUN_CMD] + args, input=asm, cwd=root, timeout=180
        )
        if result.returncode == 0 and result.stdout:
            return _clean_output(result.stdout)
    except subprocess.TimeoutExpired as exc:
        warnings.warn(f"{_timeout_detail(exc, verb='decompiling')} 0x{va:08x}", stacklevel=2)
    except (OSError, subprocess.SubprocessError) as e:
        warnings.warn(f"m2c failed decompiling 0x{va:08x}: {e}", stacklevel=2)
    return None


def fetch_angr(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:  # ruff: ignore[unused-function-parameter] -- kwargs kept for decompiler backend call shape
    """Decompile a recovered function at its linked VA with the optional [prove] extra."""
    from rebrew.angr_analysis import AngrImage

    try:
        image = AngrImage(binary)
        addr = image.mapped(va)
        main_object: Any = image.project.loader.main_object
        if not main_object.contains_addr(addr):
            return None
        cfg = image.cfg
        function = cfg.kb.functions.get(addr)
        if function is None:
            return None
        codegen = image.project.analyses.Decompiler(function, cfg=cfg.model).codegen
    except Exception as exc:  # optional loader and analysis plugins raise backend-specific errors
        logger.warning("angr could not decompile 0x%x: %s", va, untrusted_literal(str(exc)))
        return None
    return _clean_output(codegen.text) if codegen and codegen.text else None


# Backends share the (binary, va, root) core plus optional keyword args;
# fetch_ghidra ignores root (the MCP server holds its own project).
#: The packaged backends every discovery pass starts from.  A refresh must
#: seed from this, not from the published :data:`_BACKEND_MAP`: re-merging
#: entry points into a map that already holds them raised a duplicate on
#: every refresh, so a plugin backend kept its first-loaded callable and lost
#: its ``__rebrew_auto_probe__`` slot in the republished probe order.
#: ``MappingProxyType``: a public mutable dict here is the seed every
#: refresh copies from, so any importer writing to it (or racing a reader
#: iterating it under load) would silently seed later generations with
#: foreign backends. The proxy keeps the seed immutable; ``dict(...)``
#: copies at each merge preserve the publishing discipline.
PACKAGED_BACKEND_MAP: Mapping[str, Callable[..., str | None]] = MappingProxyType(
    {
        "r2ghidra": fetch_r2ghidra,
        "r2dec": fetch_r2dec,
        "ghidra": fetch_ghidra,
        "kuna": fetch_kuna,
        "m2c": fetch_m2c,
        "angr": fetch_angr,
    }
)
_BACKEND_MAP: dict[str, Callable[..., str | None]] = dict(PACKAGED_BACKEND_MAP)

#: Selectable backend names for the ``--decompiler``
#: help strings, in the order the map declares them.  Derived from the map so a
#: registered backend cannot go undocumented: ``m2c`` shipped selectable on
#: every command while three of the four help strings omitted it.
BACKEND_HELP_CHOICES = "auto, " + ", ".join(_BACKEND_MAP)

#: setuptools entry-point group whose members register extra decompiler
#: backends.  A member is a callable with the backend signature ``fn(
#: binary, va, root, **kwargs) -> str | None``, keyed by its entry-point
#: name. Set ``__rebrew_auto_probe__`` on the callable to join automatic probing.
DECOMPILER_ENTRY_POINT_GROUP = "rebrew.decompiler_backends"


logger = logging.getLogger(__name__)


def _merge_entry_point_backends() -> tuple[dict[str, Callable[..., str | None]], tuple[str, ...]]:
    """The backend map + auto-probe order: packaged + ``rebrew.decompiler_backends``.

    Merging order: packaged backends first, then entry-point providers in
    discovery order.  An optional registry: a broken or conflicting plugin
    backend is skipped with a warning (backends degrade to the packaged
    set) instead of bricking ``rebrew skeleton --decomp``.

    The second element is the ``"auto"`` backend probe order: the curated packaged
    ``BACKENDS`` plus every plugin backend whose callable carries the
    ``__rebrew_auto_probe__ = True`` marker (a plugin backend may opt into
    auto-probing; without the marker it stays name-selectable only)."""
    from rebrew.registry import iter_optional_callables, merge_into

    merged = dict(PACKAGED_BACKEND_MAP)
    auto_probe: list[str] = []
    for reg, backend_fn in iter_optional_callables(
        DECOMPILER_ENTRY_POINT_GROUP, logger, expected="backend"
    ):
        try:
            merge_into(merged, reg.name, backend_fn, reg.origin, group=reg.group)
        except RegistryError as exc:
            logger.warning("skipping %s registration %r: %s", reg.group, reg.name, exc)
            continue
        if getattr(backend_fn, "__rebrew_auto_probe__", False):
            auto_probe.append(reg.name)
    return merged, (*BACKENDS, *auto_probe)


_BACKEND_MAP, _AUTO_PROBE_BACKENDS = _merge_entry_point_backends()
#: Guards the *pair*.  ``refresh_backends`` binds two globals, and a reader
#: that lands between the two stores sees a new auto-probe list beside the old
#: map, so an auto probe raised ``KeyError`` on a backend it had just been told
#: to try.  Both the publish and the read take this lock, so a reader always
#: sees one generation.  It also keeps a refresh from interleaving with another
#: refresh: two concurrent rebinds could otherwise publish the probe list of
#: one discovery beside the map of the other.
_BACKEND_REFRESH_LOCK = threading.Lock()


def refresh_backends() -> dict[str, Callable[..., str | None]]:
    """Re-run discovery and refresh the :data:`_BACKEND_MAP` snapshot.

    Long-lived processes can pick up decompiler backends installed after
    startup without a restart."""
    global _BACKEND_MAP, _AUTO_PROBE_BACKENDS

    merged, auto_probe = _merge_entry_point_backends()
    with _BACKEND_REFRESH_LOCK:
        _BACKEND_MAP, _AUTO_PROBE_BACKENDS = merged, auto_probe
        return dict(merged)


def complete_backends(incomplete: str) -> list[str]:
    """Complete selectable backend names from the current registry snapshot."""
    with _BACKEND_REFRESH_LOCK:
        return [name for name in ("auto", *_BACKEND_MAP) if name.startswith(incomplete)]


# ---------------------------------------------------------------------------
# Which backends can run here
# ---------------------------------------------------------------------------

#: A packaged backend's state in this process: it can run, it is not installed
#: (a fixed :data:`DecompilerReason` says what is missing), or the Ghidra
#: endpoint it is configured with did not answer (an outage, retried later).
DecompilerState = Literal["available", "not-installed", "unreachable"]

#: Reasons that pair with ``not-installed``: the backend is absent from this host.
_NOT_INSTALLED_REASONS: frozenset[str] = frozenset(
    {"no-rizin", "no-plugin", "no-kuna", "no-m2c", "no-angr", "no-endpoint"}
)

#: Reasons that pair with ``unreachable``: the backend exists but cannot be
#: reached now (an outage, retried later).
_UNREACHABLE_REASONS: frozenset[str] = frozenset({"endpoint-unreachable", "probe-timed-out"})

#: Stable reasons used by doctor and the dispatch schema.
#: ``probe-timed-out`` is a waiter that gave up behind a stuck leader probe;
#: it is unreachable (fail-closed, retryable) without naming a Ghidra endpoint
#: for a plugin/kuna/module backend that has none.
DecompilerReason = Literal[
    "no-rizin",
    "no-plugin",
    "no-kuna",
    "no-m2c",
    "no-angr",
    "no-endpoint",
    "endpoint-unreachable",
    "probe-timed-out",
]


#: What a not-available backend lacks, by :data:`DecompilerReason`: the fixed
#: sentence every refusal and listing gives.
REASON_TEXT: dict[str, str] = {
    "no-rizin": "neither rizin nor radare2 is installed",
    "no-plugin": "rizin loads no plugin for it",
    "no-kuna": "kuna is not installed",
    "no-m2c": "m2c is not installed",
    "no-angr": "angr requires the [prove] extra",
    "no-endpoint": "no Ghidra endpoint is configured",
    "endpoint-unreachable": "the configured Ghidra endpoint did not answer",
    "probe-timed-out": "the availability probe did not finish in time",
}


@dataclass(frozen=True, slots=True)
class BackendState:
    """Whether one packaged backend can run here, and if not, why."""

    name: str
    state: DecompilerState
    #: ``None`` exactly when :attr:`state` is ``available``.
    reason: DecompilerReason | None = None

    def __post_init__(self) -> None:
        if self.state == "available":
            if self.reason is not None:
                raise ValueError(f"backend state {self.state!r} with reason {self.reason!r}")
        elif self.state == "not-installed":
            if self.reason not in _NOT_INSTALLED_REASONS:
                raise ValueError(f"backend state {self.state!r} with reason {self.reason!r}")
        elif self.state == "unreachable":
            if self.reason not in _UNREACHABLE_REASONS:
                raise ValueError(f"backend state {self.state!r} with reason {self.reason!r}")
        else:
            raise ValueError(f"unknown backend state {self.state!r}")

    def to_dict(self) -> dict[str, str]:
        """``{"name", "state"}`` plus ``reason`` when it is not available."""
        return {
            "name": self.name,
            "state": self.state,
            **({} if self.reason is None else {"reason": self.reason}),
        }


#: Seconds a backend's state is kept before it is checked again: a plugin
#: installed or a Ghidra brought up is seen within this window.
STATE_WINDOW_SECONDS = 30.0

#: Seconds a rizin plugin probe or a Ghidra endpoint probe may take.
_PROBE_TIMEOUT_S = 10

#: The rizin/radare2 command each plugin backend runs.
_PLUGIN_COMMANDS = {"r2ghidra": "pdg", "r2dec": "pdd"}

#: (name, endpoint) -> (monotonic time checked, state).  Bounded FIFO:
#: endpoint strings are caller/bookkeeping input, so a long-lived ops
#: server probing many endpoints must not retain one row per endpoint
#: ever seen (expiry alone keeps fresh rows forever).  Evicting a fresh
#: row only costs a re-probe on next ask.
_STATES_MAX = 64
_states: dict[tuple[str, str | None], tuple[float, BackendState]] = {}
_states_lock = threading.Lock()
#: One live refresh per backend key.  The ops server is threaded, so an expired
#: availability row otherwise sends every concurrent request through the same
#: subprocess or Ghidra session probe.
_state_inflight: dict[tuple[str, str | None], threading.Event] = {}
#: Bounds one wait, not the refresh: a slow leader keeps owning the probe.
_STATE_WAIT_TIMEOUT_S = 2 * _PROBE_TIMEOUT_S
#: Overall bound on waiting for successive leaders in ``backend_state``;
#: past it the waiter fails closed as unreachable instead of parking
#: behind a chain of probes that die before publishing.
_STATE_WAIT_DEADLINE_S = 3 * _STATE_WAIT_TIMEOUT_S


def cli_backend_state(name: str) -> BackendState:
    """:func:`backend_state` for a CLI run: Ghidra at the configured endpoint, else the default.

    Every ``--endpoint`` option offers :data:`rebrew.ghidra.DEFAULT_MCP_ENDPOINT`,
    so a CLI run has an endpoint even when none is configured; ``rebrew ops``
    has none then.
    """
    return backend_state(name, endpoint=configured_ghidra_endpoint() or ghidra.DEFAULT_MCP_ENDPOINT)


def configured_ghidra_endpoint() -> str | None:
    """The Ghidra MCP endpoint :data:`~rebrew.config.GHIDRA_MCP_ENDPOINT_ENV` names, or ``None``.

    Raises :class:`~rebrew.config.ConfigError` for a value that is not an
    ``http(s)`` URL with a host and without credentials.
    """
    from rebrew.config import GHIDRA_MCP_ENDPOINT_ENV, validate_http_url

    return (
        validate_http_url(os.environ.get(GHIDRA_MCP_ENDPOINT_ENV, ""), GHIDRA_MCP_ENDPOINT_ENV)
        or None
    )


def _plugin_loaded(tool: str, command: str) -> bool:
    """Whether *tool* answers ``<command>?`` with its help, so a plugin serves *command*."""
    try:
        result = _run_capture([tool, "-qc", f"{command}?", "--"], timeout=_PROBE_TIMEOUT_S)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning(
            "%s plugin probe for %s failed: %s",
            tool,
            command,
            truncate_text(untrusted_literal(str(exc)), 200),
        )
        return False
    stdout = result.stdout or ""
    plain = Text.from_ansi(stdout).plain if "\x1b" in stdout else stdout
    return command in plain


def _ghidra_answers(endpoint: str) -> bool:
    """Whether the ReVa MCP server at *endpoint* opens a session; the failure is logged, bounded."""
    import httpx

    try:
        with httpx.Client(timeout=_PROBE_TIMEOUT_S, trust_env=False) as client:
            session = ghidra.init_mcp_session(client, endpoint)
            ghidra.end_mcp_session(client, endpoint, session)
    except (ghidra.McpError, httpx.HTTPError, OSError) as exc:
        logger.warning(
            "Ghidra MCP endpoint did not answer: %s",
            truncate_text(untrusted_literal(str(exc)), 200),
        )
        return False
    return True


def _check(name: str, endpoint: str | None) -> BackendState:
    if name in _PLUGIN_COMMANDS:
        tool = _find_re_tool()
        if tool is None:
            return BackendState(name, "not-installed", "no-rizin")
        if not _plugin_loaded(tool, _PLUGIN_COMMANDS[name]):
            return BackendState(name, "not-installed", "no-plugin")
        return BackendState(name, "available")
    if name == "kuna":
        if shutil.which("kuna") is None:
            return BackendState(name, "not-installed", "no-kuna")
        return BackendState(name, "available")
    if name == "angr":
        from rebrew.angr_analysis import angr_available

        return (
            BackendState(name, "available")
            if angr_available()
            else BackendState(name, "not-installed", "no-angr")
        )
    if name == "m2c":
        if importlib.util.find_spec("m2c") is None:
            return BackendState(name, "not-installed", "no-m2c")
        return BackendState(name, "available")
    if name == "ghidra":
        if endpoint is None:
            return BackendState(name, "not-installed", "no-endpoint")
        if not _ghidra_answers(endpoint):
            return BackendState(name, "unreachable", "endpoint-unreachable")
        return BackendState(name, "available")
    raise ValueError(f"no availability check for decompiler backend {name!r}")


def backend_state(name: str, *, endpoint: str | None) -> BackendState:
    """Whether the packaged backend *name* can run here, checked at most every :data:`STATE_WINDOW_SECONDS`.

    A plugin backend (``r2ghidra``, ``r2dec``) needs rizin or radare2 on PATH
    and a plugin serving its command; ``kuna`` needs ``kuna`` on PATH; ``m2c``
    and ``angr`` need their modules; ``ghidra`` an *endpoint* (``None``: not configured) whose
    ReVa MCP server opens a session.  Raises :class:`ValueError` for a name
    that is not a packaged backend.
    """
    key = (name, endpoint)
    wait_deadline = time.monotonic() + _STATE_WAIT_DEADLINE_S
    while True:
        with _states_lock:
            cached = _states.get(key)
            if cached is not None and time.monotonic() - cached[0] < STATE_WINDOW_SECONDS:
                return cached[1]
            event = _state_inflight.get(key)
            if event is None:
                event = threading.Event()
                _state_inflight[key] = event
                break
        # Re-check after every bounded wait.  A timeout must not start a second
        # probe while the leader is still alive.
        remaining_wait_s = wait_deadline - time.monotonic()
        if remaining_wait_s <= 0:
            return BackendState(name, "unreachable", "probe-timed-out")
        event.wait(timeout=min(_STATE_WAIT_TIMEOUT_S, remaining_wait_s))
    try:
        state = _check(name, endpoint)
        now = time.monotonic()
        with _states_lock:
            _states[key] = (now, state)
            # Expired rows are re-probed on next ask, so retaining them only
            # grows the map by every endpoint ever probed in this process.
            for stale in [
                k for k, (checked, _s) in _states.items() if now - checked >= STATE_WINDOW_SECONDS
            ]:
                del _states[stale]
            while len(_states) > _STATES_MAX:
                del _states[next(iter(_states))]
        return state
    finally:
        with _states_lock:
            if _state_inflight.get(key) is event:
                del _state_inflight[key]
        event.set()


def fetch_decompilation(
    backend: str,
    binary_path: Path,
    va: int,
    root: Path,
    *,
    endpoint: str | None = None,
    program_path: str | None = None,
) -> tuple[str | None, str]:
    """Fetch pseudo-C decompilation from the specified backend.

    Args:
        backend: A registered name (see :func:`complete_backends`) or ``"auto"``.
        binary_path: Absolute path to the target binary.
        va: Virtual address of the function.
        root: Project root directory.
        endpoint: ReVa MCP endpoint URL (used by ``ghidra`` backend only).
        program_path: Ghidra project path for the binary within ReVa MCP.
            The target's ``ghidra_program_path``; ``None``/empty means
            ``/<binary name>``.

    Returns:
        A tuple of ``(decompiled_code, backend_name)`` where backend_name is
        the name of the backend that produced the output (useful for ``auto``).
        If decompilation failed, ``(None, backend_name)`` is returned, where
        backend_name is ``"auto"`` when no auto-mode backend succeeded, or
        the requested backend name when a specific backend was requested.

    Auto mode preserves a Kuna process or radare2 project-save error if
    no backend succeeds.

    """
    if backend == "auto":
        # One lock, one read each: the probe list and the map must come from
        # the same discovery, or a name can be missing from the map.
        with _BACKEND_REFRESH_LOCK:
            backends = _BACKEND_MAP
            auto_probe = _AUTO_PROBE_BACKENDS
        process_error: KunaProcessError | RadareProjectError | None = None
        for name in auto_probe:
            fn = backends[name]
            try:
                result = fn(
                    binary_path, va, root=root, endpoint=endpoint, program_path=program_path
                )
            except (KunaProcessError, RadareProjectError) as exc:
                process_error = exc
                continue
            except Exception:
                # A raising backend must not abort the probe; degrade to
                # the next one (a plugin backend is optional; the packaged
                # backends return None on failure).
                logger.debug(
                    "auto-probe backend %r raised for %s", name, binary_path, exc_info=True
                )
                result = None
            if result:
                return result, name
        if process_error is not None:
            raise process_error
        return None, "auto"

    with _BACKEND_REFRESH_LOCK:
        backends = _BACKEND_MAP
    backend_fn = backends.get(backend)
    if backend_fn is None:
        console.print(
            f"[yellow]note:[/yellow] decompiler: unknown backend "
            f"'{untrusted_literal(backend)}'. Available: {', '.join(backends)}, auto"
        )
        return None, backend

    try:
        code = backend_fn(binary_path, va, root=root, endpoint=endpoint, program_path=program_path)
    except KunaNoBodyError as exc:
        console.print(f"[yellow]note:[/yellow] decompiler: {untrusted_literal(str(exc))}")
        return None, backend
    return code, backend
