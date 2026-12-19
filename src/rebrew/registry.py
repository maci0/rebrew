"""registry.py — declarative component registration for rebrew.

Packaged components and installed entry-point registrations are resolved
when each registry loads. Some registries also accept declarative files,
such as toolchain TOML overlays selected by an environment variable.

The packaged built-ins remain the base registry; discovered components
merge on top.  Conflict policy (single-source discipline): a name belongs to
exactly one source, and what happens to a second claim on it depends on the
registry's role, since a wrong component is worse than a missing one for some
groups and the reverse for others.

**Identity-critical** toolchains keep the loud :class:`RegistryError` on a
duplicate name (a wrong compiler produces wrong bytes).  **CLI** plugin name
clashes against a built-in are warn+skip (discovery has no console yet; see
``entry_point_components``).  **Optional/tuning** registries (decompiler
backends, GA mutations, flag sets, library presets, detectors, binary loaders,
cache backends, discoverers) skip the broken or duplicate entry with a
warning, so a bad plugin must not brick the importing module: this is
:func:`load_registration_optional` catching the :class:`RegistryError` that
:func:`merge_into` raises, and matches the CLI's stub-degradation for broken
command plugins.  Tuning groups that are meant to be overridden
(``flag_sets``, ``library_presets``, ``msvc_versions``) extend/replace by
name instead of treating a second source as a conflict.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
lazy import importlib
lazy import logging
lazy import os
lazy import stat
lazy import sys
lazy from collections.abc import Callable, Iterator
lazy from importlib.metadata import EntryPoints, entry_points
lazy from pathlib import Path
lazy from typing import Any

from rebrew.errors import RebrewError
lazy from rebrew.utils import is_racy_stat


class RegistryError(RebrewError, RuntimeError):
    """A plugin registration is malformed, conflicts, or fails to load.

    Structured fields (when known) let plugin authors recover without
    string-matching the message:

    - ``group`` — entry-point / registry group (e.g. ``rebrew.toolchains``)
    - ``name`` — the colliding or unloadable registration name
    - ``origin`` — where the failing registration came from
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "origin")

    def __init__(
        self,
        message: str,
        *,
        group: str = "",
        name: str = "",
        origin: str = "",
    ) -> None:
        super().__init__(message)
        self.group = group
        self.name = name
        self.origin = origin


@dataclass(frozen=True, slots=True)
class Registration:
    """One declared component: ``name = module:attr`` in group *group*."""

    name: str
    module: str
    attr: str
    group: str
    origin: str  # e.g. "entry-point" or "data-file <path>"

    @property
    def target(self) -> str:
        """``module:attr`` — the value a registration carries."""
        return f"{self.module}:{self.attr}" if self.attr else self.module


#: ``(key, entry_points())`` from the last scan; see :func:`_installed_entry_points`.
_entry_points_snapshot: tuple[tuple[Any, ...], Any] | None = None
#: ``(eps, {group: tuple[EntryPoint, ...]})`` index for stdlib ``EntryPoints``.
_entry_points_by_group: tuple[Any, dict[str, tuple[Any, ...]]] | None = None
_entry_points_lock = threading.Lock()


_IMPORT_DIRECTORY_CONTENTS: dict[
    str, tuple[tuple[int, ...], tuple[Any, ...], tuple[str, ...], bool]
] = {}
_ABS_SYS_PATH_CACHE: dict[str, tuple[Path, str]] = {}
_IMPORT_DIRECTORY_LOCK = threading.Lock()


_DIST_METADATA_SUFFIXES = (".dist-info", ".egg-info")
_DIST_INFO_TAIL = ("o", "O")


def _is_dist_metadata(name: str) -> bool:
    if not name.endswith(_DIST_INFO_TAIL):
        return False
    if name.endswith(_DIST_METADATA_SUFFIXES) or name == "egg-info":
        return True
    low = name.lower()
    return low.endswith(_DIST_METADATA_SUFFIXES) or low == "egg-info"


def _sys_path_fingerprint() -> tuple[tuple[Any, ...], ...]:
    """Track distribution entries, ignoring unrelated project-output churn.

    Stat each import path, listing it only when its directory changes. Adding,
    removing or replacing distribution metadata invalidates discovery; creating
    a report or a cache file beside it does not re-read every installed package.
    A rename of a distribution directory inside one timestamp tick keeps the
    parent's stamp (same size, link count and tick), so directories whose stamp
    was still inside the racy stat window at scan time are rechecked by name
    before reuse and promoted to settled only after a post-window recheck;
    entries already settled at scan time skip the redundant ``os.scandir`` walk.

    The directory stamp includes the directory's size and link count, and the
    listing records each entry's size as well: a distribution installed or
    edited in place inside one timestamp tick does not reliably bump mtime on
    every filesystem, so mtime/ctime/inode alone can keep serving the previous
    entry-point set after a plugin install. The fingerprint also carries the
    raw ``sys.path`` spelling list, so an insertion or reordering that lands
    on an already-cached directory still changes the key.
    """
    out: list[tuple[Any, ...]] = []
    seen_in_call: dict[str, Any] = {}
    for entry in sys.path:
        entry_str = entry if type(entry) is str else str(entry)
        resolved: tuple[Path, str] | None = None
        if type(entry) is str:
            with _IMPORT_DIRECTORY_LOCK:
                resolved = _ABS_SYS_PATH_CACHE.get(entry)
        if resolved is None:
            raw_path = Path(entry)
            path = raw_path.absolute()
            path_str = str(path)
            if type(entry) is str and raw_path.is_absolute():
                with _IMPORT_DIRECTORY_LOCK:
                    _ABS_SYS_PATH_CACHE[entry] = (path, path_str)
                    if len(_ABS_SYS_PATH_CACHE) > 256:
                        del _ABS_SYS_PATH_CACHE[next(iter(_ABS_SYS_PATH_CACHE))]
        else:
            path, path_str = resolved
        if path_str in seen_in_call:
            out.append((entry_str, path_str, seen_in_call[path_str]))
            continue
        try:
            info = path.stat()
        except OSError:
            seen_in_call[path_str] = None
            out.append((entry_str, path_str, None))
            continue
        stamp = (info.st_mtime_ns, info.st_ctime_ns, info.st_ino, info.st_size, info.st_nlink)
        if not stat.S_ISDIR(info.st_mode):
            seen_in_call[path_str] = stamp
            out.append((entry_str, path_str, stamp))
            continue
        with _IMPORT_DIRECTORY_LOCK:
            cached = _IMPORT_DIRECTORY_CONTENTS.get(path_str)
        members: tuple[Any, ...] = ()
        if cached is not None and cached[0] != stamp:
            cached = None
        if cached is not None:
            if cached[3]:
                members = cached[1]
            else:
                # Cached while the directory was still inside the racy stat
                # window (or after an OSError): recheck names in one pass so a
                # same-tick rename cannot linger once the window expires.
                matched: list[os.DirEntry[str]] | None = None
                try:
                    with os.scandir(path) as entries:
                        matched = [item for item in entries if _is_dist_metadata(item.name)]
                except OSError:
                    matched = None
                if matched is None:
                    members = (stamp,)
                else:
                    matched.sort(key=lambda item: item.name)
                    names = tuple(item.name for item in matched)
                    now_settled = not is_racy_stat(max(stamp[0], stamp[1]))
                    if names == cached[2]:
                        members = cached[1]
                        if now_settled:
                            with _IMPORT_DIRECTORY_LOCK:
                                raced = _IMPORT_DIRECTORY_CONTENTS.get(path_str)
                                if raced is None or (raced[0] == stamp and raced[2] == names):
                                    _IMPORT_DIRECTORY_CONTENTS[path_str] = (
                                        stamp,
                                        members,
                                        names,
                                        True,
                                    )
                    else:
                        scan_ok = False
                        try:
                            members = tuple(
                                (item.name, st.st_mtime_ns, item.inode(), st.st_size)
                                for item in matched
                                if (st := item.stat()) is not None
                            )
                            scan_ok = True
                        except OSError:
                            members = (stamp,)
                        if scan_ok:
                            with _IMPORT_DIRECTORY_LOCK:
                                raced = _IMPORT_DIRECTORY_CONTENTS.get(path_str)
                                if raced is not None and raced[0][0] > stamp[0]:
                                    members = raced[1]
                                else:
                                    _IMPORT_DIRECTORY_CONTENTS[path_str] = (
                                        stamp,
                                        members,
                                        names,
                                        now_settled,
                                    )
                                    while len(_IMPORT_DIRECTORY_CONTENTS) > 128:
                                        del _IMPORT_DIRECTORY_CONTENTS[
                                            next(iter(_IMPORT_DIRECTORY_CONTENTS))
                                        ]
        else:
            # The scan and both stats stay outside the lock: a directory on a
            # slow or network filesystem would otherwise stall every other
            # fingerprint reader for the whole listing, and the lock is also
            # what guards the dict's own mutations.
            names = ()
            settled = False
            scan_ok = False
            try:
                with os.scandir(path) as entries:
                    members = tuple(
                        sorted(
                            (item.name, st.st_mtime_ns, item.inode(), st.st_size)
                            for item in entries
                            if _is_dist_metadata(item.name) and (st := item.stat()) is not None
                        )
                    )
                names = tuple(member[0] for member in members)
                settled = not is_racy_stat(max(stamp[0], stamp[1]))
                scan_ok = True
            except OSError:
                members = (stamp,)
            if scan_ok:
                with _IMPORT_DIRECTORY_LOCK:
                    # A peer may have stored during the scan. Adopt its entry if
                    # its mtime is strictly newer; overwriting it with this scan
                    # (taken before a mid-scan plugin install) would cache older
                    # members and return a stale fingerprint. Equal mtimes keep
                    # this scan: a same-tick rename keeps the mtime, and this
                    # scan saw it. Compare mtime, not the full stamp: a removal
                    # drops the link count, reading as "older". Past the cap,
                    # evict the oldest path, not the whole map (a clear drops
                    # directories a peer just scanned).
                    raced = _IMPORT_DIRECTORY_CONTENTS.get(path_str)
                    if raced is not None and raced[0][0] > stamp[0]:
                        members = raced[1]
                    else:
                        _IMPORT_DIRECTORY_CONTENTS[path_str] = (stamp, members, names, settled)
                        while len(_IMPORT_DIRECTORY_CONTENTS) > 128:
                            del _IMPORT_DIRECTORY_CONTENTS[next(iter(_IMPORT_DIRECTORY_CONTENTS))]
        seen_in_call[path_str] = members
        out.append((entry_str, path_str, members))
    return tuple(out)


def _installed_entry_points() -> Any:
    """``entry_points()``, rescanned only when an import directory changes.

    Each ``entry_points()`` call re-reads every installed distribution's
    metadata, and one CLI start queries about ten groups.  The key includes
    the discovery function itself, so a replaced ``entry_points`` takes
    effect on the next call.

    The fingerprint is computed outside the lock (directory scans); the
    snapshot check and publish stay under it. An unlocked warm-path load of
    ``_entry_points_snapshot`` is intentionally absent: under free-threading
    that check-then-read can observe the tuple reference before its body is
    visible (same barrier rule as :func:`rebrew.utils.numpy_module`).
    """
    global _entry_points_snapshot, _entry_points_by_group
    key = (entry_points, _sys_path_fingerprint())
    with _entry_points_lock:
        snapshot = _entry_points_snapshot
        if snapshot is not None and snapshot[0] == key:
            return snapshot[1]
        eps = entry_points()
        _entry_points_snapshot = (key, eps)
        _entry_points_by_group = None
        return eps


def _select_entry_points(eps: Any, group: str) -> Any:
    """Select *group* from *eps*, indexing stdlib ``EntryPoints`` once."""
    global _entry_points_by_group
    if not isinstance(eps, EntryPoints):
        return eps.select(group=group)
    with _entry_points_lock:
        indexed = _entry_points_by_group
        if indexed is not None and indexed[0] is eps:
            return indexed[1].get(group, ())
    grouped: dict[str, list[Any]] = {}
    for ep in eps:
        grouped.setdefault(ep.group, []).append(ep)
    table = {grp: tuple(items) for grp, items in grouped.items()}
    with _entry_points_lock:
        if _entry_points_snapshot is not None and _entry_points_snapshot[1] is eps:
            _entry_points_by_group = (eps, table)
    return table.get(group, ())


def entry_point_registrations(group: str) -> list[Registration]:
    """Every entry point declared in *group*, as registrations.

    Entry-point *values* follow the ``module`` or ``module:attr`` shape; a
    malformed value (no module) is skipped with a warning naming the group
    and name — one broken declaration must not abort discovery of the whole
    group (a bad plugin must not brick the importing module).
    """
    out: list[Registration] = []
    log: logging.Logger | None = None
    for ep in _select_entry_points(_installed_entry_points(), group):
        module, sep, attr = ep.value.partition(":")
        if not module:
            if log is None:
                log = logging.getLogger(__name__)
            log.warning(
                "skipping bad registration in group %r: %s = %r "
                "(expected 'module' or 'module:attr')",
                group,
                ep.name,
                ep.value,
            )
            continue
        out.append(
            Registration(
                name=ep.name,
                module=module,
                attr=attr if sep else "",
                group=group,
                origin="entry-point",
            )
        )
    return out


def import_registration(reg: Registration) -> Any:
    """Import the object a registration names (module or module:attr).

    Wraps import and attribute lookup exceptions in :class:`RegistryError`
    with the registration's origin. Process-control exceptions propagate.
    """

    def _err(detail: str, exc: Exception) -> RegistryError:
        return RegistryError(
            f"cannot load {reg.group} registration {reg.name!r} from {reg.origin}: "
            f"{detail} ({type(exc).__name__}: {exc})",
            group=reg.group,
            name=reg.name,
            origin=reg.origin,
        )

    try:
        mod = importlib.import_module(reg.module)
    except Exception as exc:
        raise _err(f"module {reg.module!r} not importable", exc) from exc
    if not reg.attr:
        return mod
    try:
        return getattr(mod, reg.attr)
    except Exception as exc:
        raise _err(f"{reg.module!r} has no usable attribute {reg.attr!r}", exc) from exc


def load_registration_optional(reg: Registration, log: logging.Logger) -> Any | None:
    """Import a registration for an optional registry, skipping on failure.

    Optional registries (decompiler backends, GA mutations, flag sets,
    library presets, detectors, binary loaders, cache backends, discoverers)
    must not brick the importing module when a plugin is broken: the entry is
    skipped with a warning and ``None`` returned.  Toolchains use
    :func:`import_registration` directly and keep the loud
    :class:`RegistryError`.  CLI command plugins call
    :func:`import_registration` but degrade to an ``[unavailable]`` stub
    on failure (and warn+skip on duplicate names)."""
    try:
        return import_registration(reg)
    except RegistryError as exc:
        log.warning("skipping broken %s registration %r: %s", reg.group, reg.name, exc)
        return None


def iter_optional_callables(
    group: str,
    log: logging.Logger,
    *,
    expected: str,
    sort_key: Callable[[Registration], Any] | None = None,
) -> Iterator[tuple[Registration, Any]]:
    """Yield ``(reg, member)`` for each callable member of optional *group*.

    The shared body of every optional callable registry (decompiler backends,
    GA mutations, discoverers, binary loaders, binary detectors, cache
    backends): a member that fails to import or is not callable is skipped
    with a warning, and *expected* names the kind in that warning.  Order is
    discovery order unless *sort_key* ranks the registrations."""
    regs = entry_point_registrations(group)
    seen: set[str] = set()
    if sort_key is not None:
        regs = sorted(regs, key=sort_key)
    for reg in regs:
        if reg.name in seen:
            log.warning("skipping duplicate %s registration %r", reg.group, reg.name)
            continue
        member = load_registration_optional(reg, log)
        if member is None:
            continue
        if not callable(member):
            log.warning(
                "skipping %s registration %r: expected a callable %s, got %s",
                reg.group,
                reg.name,
                expected,
                type(member).__name__,
            )
            continue
        seen.add(reg.name)
        yield reg, member


def iter_optional_provider_dicts(
    group: str, log: logging.Logger, *, expected: str
) -> Iterator[tuple[Registration, dict[str, Any]]]:
    """Yield ``(reg, provided)`` for each provider function in optional *group*.

    A provider that fails to import, raises, or returns a non-dict is skipped
    with a warning; *expected* names the dict shape in that warning.  Entries
    must have nonempty string keys; callers validate the registry-specific
    value shapes."""
    for reg in entry_point_registrations(group):
        provider = load_registration_optional(reg, log)
        if provider is None:
            continue
        try:
            provided = provider()
        except Exception as exc:
            log.warning(
                "skipping %s provider %r: %s: %s",
                reg.group,
                reg.name,
                type(exc).__name__,
                exc,
            )
            continue
        if not isinstance(provided, dict):
            log.warning(
                "skipping %s provider %r: expected %s, got %s",
                reg.group,
                reg.name,
                expected,
                type(provided).__name__,
            )
            continue
        valid: dict[str, Any] = {}
        for name, value in provided.items():
            if not isinstance(name, str) or not name:
                log.warning(
                    "skipping %s provider %r key %r: expected a nonempty string",
                    reg.group,
                    reg.name,
                    name,
                )
                continue
            valid[name] = value
        yield reg, valid


def merge_into(
    registry: dict[str, Any],
    name: str,
    value: Any,
    origin: str,
    *,
    group: str = "",
) -> None:
    """Insert *name* → *value* into *registry*, enforcing single-source.

    A name already present (from any earlier source, built-in or
    discovered) is a conflict: :class:`RegistryError` names the incoming origin."""
    if name in registry:
        raise RegistryError(
            f"duplicate {group or 'registry'} registration {name!r}: {origin} "
            f"conflicts with an existing registration (single-source discipline)",
            group=group,
            name=name,
            origin=origin,
        )
    registry[name] = value


def merge_provider_dict(
    registry: dict[str, Any],
    provider: Callable[[], dict[str, Any]],
    origin: str,
    *,
    group: str,
) -> None:
    """Merge every entry a provider function yields into *registry*.

    The provider returns ``{name: component}``; each name is checked for
    conflicts against everything already registered."""
    try:
        provided = provider()
    except Exception as exc:
        raise RegistryError(
            f"bad {group} provider from {origin}: {type(exc).__name__}: {exc}",
            group=group,
            origin=origin,
        ) from exc
    if not isinstance(provided, dict):
        raise RegistryError(
            f"bad {group} provider from {origin}: expected dict[str, component], "
            f"got {type(provided).__name__}",
            group=group,
            origin=origin,
        )
    for name, value in provided.items():
        merge_into(registry, name, value, origin, group=group)


#: Serializes the composite refresh.  The per-group ``refresh_*`` helpers take
#: their own locks, but a caller that needs every registry republished together
#: (this function) must not interleave with another such caller: two composites
#: running at once could leave toolchains from one discovery beside mutations
#: from the other, and a reader could observe that mixed system.

#: Steps a registry module declares so :func:`refresh_all` composes them
#: without importing every registry.  Each entry is
#: ``(group, module, refresh_name, count_mode)``: *group* without the
#: ``rebrew.`` prefix, *module* imported lazily, *refresh_name* the
#: zero-argument refresh function, and *count_mode* how that refresh's
#: return value maps to the reported count (``"len"`` for a mapping/list,
#: ``"first_len"`` for a tuple whose first element is counted,
#: ``"update"`` for a dict of counts, ``None`` for a memo invalidation).
#: Adding a registry is one row here, not another import in
#: ``refresh_all``.
_REFRESH_STEPS: tuple[tuple[str, str, str, str | None], ...] = (
    ("toolchains", "rebrew.compiler.toolchain", "refresh_toolchain_registry", "len"),
    ("decompiler_backends", "rebrew.decompiler", "refresh_backends", "len"),
    ("mutations", "rebrew.matcher.mutator", "refresh_mutations", "len"),
    ("flag_sets", "rebrew.matcher.compiler", "refresh_flag_sets", "first_len"),
    ("docker_backed_profiles", "rebrew.matcher.compiler", "refresh_docker_backed_profiles", None),
    ("library_presets", "rebrew.metadata.functions", "refresh_library_presets", "len"),
    ("metadata_backends", "rebrew.metadata.storage", "refresh_metadata_backends", "len"),
    ("binary_detectors", "rebrew.toolchain_detect", "refresh_detection_tables", "update"),
    ("binary_loaders", "rebrew.formats.binary_loader", "refresh_loaders", "len"),
    ("cache_backends", "rebrew.compiler.cache", "refresh_cache_backends", "len"),
    ("discoverers", "rebrew.binary.discover", "refresh_discoverers", "len"),
)

_REFRESH_ALL_LOCK = threading.Lock()


def refresh_all() -> dict[str, int]:
    """Re-run discovery for every registry module and refresh its snapshot.

    Registration is import-time by default; a long-lived process (a
    dashboard, an agent harness) that installs a plugin after startup calls
    this to pick it up without a restart.  Returns ``{group: entry
    count}``, keyed by entry-point group without the ``rebrew.`` prefix
    (``toolchains``, ``binary_detectors``, ...).  CLI command groups are not
    refreshed: the umbrella app mounts them once.  Each module also exposes a
    single-registry ``refresh_*`` (e.g.
    :func:`rebrew.compiler.toolchain.refresh_toolchain_registry`).

    The refreshes run as one composition under a single lock, so two
    concurrent calls cannot interleave and leave a mixture of two composite
    refreshes.  It does not order a refresh against a reader: each module
    publishes under its own lock, so a reader that takes only those sees each
    group at whatever generation it had reached. Snapshot accessors
    (``registry_snapshot``, ``detection_tables``) guarantee consistency within
    their owning group, not an atomic generation spanning different groups.

    """
    global _entry_points_snapshot, _entry_points_by_group

    with _REFRESH_ALL_LOCK:
        with _entry_points_lock:
            _entry_points_snapshot = None
            _entry_points_by_group = None
        counts: dict[str, int] = {}
        modules: dict[str, Any] = {}
        for group, module, refresh, how in _REFRESH_STEPS:
            mod = modules.get(module)
            if mod is None:
                mod = importlib.import_module(module)
                modules[module] = mod
            if how is None:
                getattr(mod, refresh)()
            elif how == "update":
                counts.update(getattr(mod, refresh)())
            elif how == "first_len":
                counts[group] = len(getattr(mod, refresh)()[0])
            else:
                counts[group] = len(getattr(mod, refresh)())
        return counts


__all__ = [
    "Registration",
    "RegistryError",
    "entry_point_registrations",
    "import_registration",
    "iter_optional_callables",
    "iter_optional_provider_dicts",
    "load_registration_optional",
    "merge_into",
    "merge_provider_dict",
    "refresh_all",
]
