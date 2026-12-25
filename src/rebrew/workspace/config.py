"""Project-root lookup and shared target configuration vocabulary.

Missing configuration reads as an empty mapping; malformed present files raise
WorkspaceConfigError. Live coverage reads belong to rebrew.coverage.project; portable
export directories are explicit caller inputs, not workspace configuration.
"""

from __future__ import annotations

from _thread import allocate_lock
from functools import lru_cache
lazy import os
lazy import tomllib
lazy import unicodedata
lazy from pathlib import Path
lazy from stat import S_ISREG
lazy from typing import Any

from rebrew.errors import RebrewError

CONFIG_NAME = "rebrew-project.toml"


def config_path(rel: str | Path) -> Path:
    """Build a :class:`~pathlib.Path` from a config / YAML / CLI path string.

    Project files and splat YAML may use Windows separators.  On POSIX,
    ``Path("src\\\\foo.c")`` is a single name component containing a
    literal backslash, so ``src\\\\foo.c`` never resolves to ``src/foo.c``.
    Absolute Windows drive paths (``C:/…``) stay non-absolute on POSIX and
    are left for the caller to reject.
    """
    raw = os.fspath(rel)
    if "\\" in raw:
        return Path(raw.replace("\\", "/"))
    return rel if isinstance(rel, Path) else Path(raw)


#: Default reversed-source root when a target sets no ``reversed_dir``.
DEFAULT_REVERSED_ROOT = "src"


class WorkspaceNotFound(RebrewError, FileNotFoundError):
    """No directory containing ``rebrew-project.toml`` was found."""


class WorkspaceConfigError(RebrewError):
    """``rebrew-project.toml`` exists but cannot be read as TOML.

    Distinct from :class:`WorkspaceNotFound`: the workspace is there, so
    there is nothing to search for, and every path this module resolves is
    about to be a guess.
    """


#: Memo for :func:`walk_up_to_root`, keyed on the resolved start plus a stamp of
#: every ``rebrew-project.toml`` stat on the walk (create/edit/remove re-walks).
#: Discovery walks per source file (10,900-file trees: ``address_comments_for_file``
#: per file); a walk is one ``resolve`` plus one ``stat`` per ancestor.
_WALK_UP_MAX = 512
_WALK_UP_LOCK = allocate_lock()
_WALK_UP_CACHE: dict[
    str, tuple[tuple[tuple[Path, tuple[int, int, int, int] | None], ...], Path | None]
] = {}


@lru_cache(maxsize=_WALK_UP_MAX)
def _config_path_str(candidate: Path) -> str:
    return str(candidate / CONFIG_NAME)


def _walk_up_stamp(candidate: Path) -> tuple[int, int, int, int] | None:
    try:
        st = os.stat(_config_path_str(candidate))  # ruff: ignore[os-stat] -- walk-up hot path, no Path per stat
    except OSError:
        return None
    if not S_ISREG(st.st_mode):
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _walk_up_uncached(
    candidate: Path,
) -> tuple[Path | None, tuple[tuple[Path, tuple[int, int, int, int] | None], ...]]:
    entries: list[tuple[Path, tuple[int, int, int, int] | None]] = []
    while candidate != candidate.parent:
        stamp = _walk_up_stamp(candidate)
        entries.append((candidate, stamp))
        if stamp is not None:
            return candidate, tuple(entries)
        candidate = candidate.parent
    entries.append((candidate, _walk_up_stamp(candidate)))
    return None, tuple(entries)


def walk_up_to_root(start: Path | str) -> Path | None:
    """Walk up from *start* (inclusive) looking for ``rebrew-project.toml``.

    Returns the directory containing the configuration file, or ``None`` when the
    walk reaches the filesystem root without finding one.  The configuration must be
    a regular file, so a directory named ``rebrew-project.toml`` does not
    satisfy the search.
    """
    # resolved_path memoizes on lstat identity: discovery asks walk_up per
    # source file (10,900-file trees), and a repeat resolve per file dominated.
    from rebrew.utils import resolved_path

    candidate = resolved_path(start if isinstance(start, Path) else Path(start))
    key = str(candidate)
    # Snapshot under the lock; re-stat the walk *outside* it.  Holding
    # ``_WALK_UP_LOCK`` across ``_walk_up_stamp`` (one stat per ancestor)
    # starved every other discovery/verify worker that shares this memo
    # (same shape as include-fingerprint validation).
    with _WALK_UP_LOCK:
        hit = _WALK_UP_CACHE.get(key)
    if hit is not None:
        stamps, found = hit
        matched = True
        for ancestor, stamp in stamps:
            if _walk_up_stamp(ancestor) != stamp:
                matched = False
                break
        if matched:
            with _WALK_UP_LOCK:
                peer = _WALK_UP_CACHE.get(key)
                # Promote only when the memo still holds the snapshot we
                # validated (or an identical peer republish).  A third
                # entry means our stamps no longer describe the map.
                if peer is hit or (peer is not None and peer[0] == stamps):
                    del _WALK_UP_CACHE[key]
                    _WALK_UP_CACHE[key] = peer
                    return peer[1]
        else:
            with _WALK_UP_LOCK:
                # Drop only the stale entry we rejected; leave a peer's
                # fresher publish for the next lookup.
                if _WALK_UP_CACHE.get(key) is hit:
                    del _WALK_UP_CACHE[key]
    found, stamps = _walk_up_uncached(candidate)
    # Refuse to publish a walk whose stamps already disagree with disk
    # (rewrite during the walk): otherwise a slow walk that started on an
    # older tree can finish after a peer's fresher publish and clobber it
    # with a stale ``(stamps, found)`` until the next hit-path revalidation
    # (same live-stamp guard as the COFF / project-toml memos).
    for ancestor, stamp in stamps:
        if _walk_up_stamp(ancestor) != stamp:
            return found
    with _WALK_UP_LOCK:
        peer = _WALK_UP_CACHE.get(key)
        # Do not clobber a peer with different stamps: that peer may be the
        # fresher walk that saw a rewrite we raced. Identical stamps (or an
        # empty slot) are safe to publish; the hit path still revalidates.
        if peer is None or peer[0] == stamps:
            _WALK_UP_CACHE[key] = (stamps, found)
            while len(_WALK_UP_CACHE) > _WALK_UP_MAX:
                del _WALK_UP_CACHE[next(iter(_WALK_UP_CACHE))]
    return found


def find_root(start: Path | str | None = None) -> Path:
    """Return the workspace root holding ``rebrew-project.toml``.

    *start*, when given, is checked first and returned as-is (resolved) if it
    carries the configuration; otherwise the walk-up proceeds from *start*.  With no
    *start* the walk begins at the current working directory.

    Raises :class:`WorkspaceNotFound` when no ancestor carries the configuration.
    Unlike ``rebrew.config.find_root``, which treats an explicit *start* as
    the project root verbatim, this one checks the configuration and walks up.
    """
    if start is None:
        origin = Path.cwd()
    else:
        from rebrew.utils import resolved_path

        origin = resolved_path(Path(start))
    found = walk_up_to_root(origin)
    if found is None:
        raise WorkspaceNotFound(
            f"Could not find {CONFIG_NAME} in any parent of {origin}. "
            f"Run this command from within a project that contains {CONFIG_NAME}."
        )
    return found


def read_config(root: Path | str) -> dict[str, Any]:
    """Parse ``<root>/rebrew-project.toml``.

    Returns ``{}`` when there is no config file, so a caller that only wants
    a default path does not have to know whether the workspace has one.
    Raises :class:`WorkspaceConfigError` when the file is present but is not
    readable UTF-8 TOML (bad syntax, wrong encoding, a directory or an
    unreadable path under that name): every value this module reads from it
    would then come from a default that names a different workspace.
    """
    path = Path(root) / CONFIG_NAME
    try:
        # Call-time import: utils is the leaf layer, which this package may not
        # import at module scope.
        # The stat-fingerprint TOML memo stops target loops (read_config once,
        # load_config per target) parsing the file N+1 times.
        from rebrew.utils import load_tomllib

        return load_tomllib(path)
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        raise WorkspaceConfigError(f"cannot read {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise WorkspaceConfigError(f"{path} is not valid TOML: {exc}") from exc


def project_table(config: dict[str, Any]) -> dict[str, Any]:
    """The ``[project]`` table, or ``{}`` when it is absent or not a table."""
    project = config.get("project")
    return project if isinstance(project, dict) else {}


def targets_table(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The ``[targets]`` entries that are tables, keyed by target name.

    Keys are NFC: ``rebrew.config.schema.normalized_targets`` already re-keys
    the same table to NFC and fails on an NFD/NFC collision, so every
    reader built on this table — including ``default_target`` and the
    coverage project — agrees with the config loader on one spelling.
    """
    targets = config.get("targets")
    if not isinstance(targets, dict):
        return {}
    return {
        (name if name.isascii() else unicodedata.normalize("NFC", name)): entry
        for name, entry in targets.items()
        if isinstance(name, str) and isinstance(entry, dict)
    }


def default_target(config: dict[str, Any]) -> str | None:
    """``[project].default_target`` when it names a target, else the first one."""
    targets = targets_table(config)
    configured = project_table(config).get("default_target")
    if isinstance(configured, str):
        # ASCII target names are already NFC (the common project-config path).
        configured = (
            configured if configured.isascii() else unicodedata.normalize("NFC", configured)
        )
        if configured in targets:
            return configured
    return next(iter(targets), None)


def target_reversed_dir(root: Path, name: str, entry: dict[str, Any]) -> Path:
    """Reversed-source directory: ``reversed_dir``, else ``root/src/<name>``."""
    configured = entry.get("reversed_dir")
    if isinstance(configured, str) and configured.strip():
        return root / config_path(configured)
    return root / DEFAULT_REVERSED_ROOT / name


def target_binary(root: Path, entry: dict[str, Any]) -> Path | None:
    """The target binary: ``binary`` resolved against *root*, or ``None``.

    An absolute ``binary`` is returned unchanged; a missing or empty value
    yields ``None`` (callers decide whether that is fatal).
    """
    configured = entry.get("binary")
    if not isinstance(configured, str) or not configured.strip():
        return None
    path = config_path(configured)
    return path if path.is_absolute() else root / path
