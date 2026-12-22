"""Live coverage views derived from project inputs, without snapshot files.

The catalog and portable exporter share normalization and immutable snapshot
construction. This reader never compiles, changes metadata or writes exports.
Unchanged inputs reuse the same view; a failed target does not hide healthy ones.
"""

from __future__ import annotations

import contextlib
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
lazy import hashlib
lazy import os
lazy import time
lazy from collections.abc import Generator, Iterable, Mapping
lazy from pathlib import Path
lazy from types import MappingProxyType
lazy from typing import Any

from rebrew.errors import RebrewError
lazy from rebrew.catalog.pipeline import build_catalog_data as build_catalog_data
lazy from rebrew.config import ProjectConfig, inventory_path_for, load_config, target_module
lazy from rebrew.coverage.db import import_verify_rows
lazy from rebrew.coverage.toml import (
    CoverageSnapshot,
    coverage_document,
    previous_measurements,
    snapshot_from_document,
)
lazy from rebrew.data.ownership import ownership_inputs
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.metadata.bindings import SourceRefusal
lazy from rebrew.metadata.document import stamp_now
lazy from rebrew.metadata.functions import load_status_history
lazy from rebrew.metadata.storage import (
    Fingerprint,
    metadata_inputs,
    metadata_store,
    project_metadata_stores,
)
lazy from rebrew.source.discovery import scan_file_strs
lazy from rebrew.source.discovery import scan_files as scan_files
lazy from rebrew.utils import stat_identity
lazy from rebrew.verify.cache import CACHE_FILENAME, cache_path_for
lazy from rebrew.workspace import read_config, targets_table

__all__ = [
    "ProjectCoverageError",
    "ProjectCoverageView",
    "coverage_inputs",
    "load_project_coverage",
    "trusted_project_coverage",
]

log = logging.getLogger(__name__)

_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, RebrewError)

_LIBRARY_OVERRIDES_NAME = "rebrew-libraries.toml"


def _is_library_overrides_path(path_str: str) -> bool:
    """Whether *path_str* names a ``rebrew-libraries.toml`` on any host spelling.

    ``paths_set`` holds ``os.fspath`` spellings, so on Windows the separator
    is a backslash and a ``"/"`` suffix test misses every absolute path: the
    pgsql remote fingerprint then omits the overrides file.  Test the final
    component under either separator instead.
    """
    final = path_str.replace("\\", "/").rsplit("/", 1)[-1]
    return final == _LIBRARY_OVERRIDES_NAME


class ProjectCoverageError(RebrewError):
    """Project inputs cannot produce a coherent coverage view."""


@dataclass(frozen=True, slots=True)
class ProjectCoverageView:
    """One coherent view, including per-target failures and change tokens."""

    snapshots: Mapping[str, CoverageSnapshot]
    failures: Mapping[str, str]
    #: targets whose failure is a source the person can correct (:class:`SourceRefusal`), with
    #: that source's ``(path, line)``
    refused: Mapping[str, tuple[str, int | None]]
    versions: tuple[tuple[str, str, int], ...]


@dataclass(slots=True)
class _Target:
    fingerprint: Fingerprint
    baseline: dict[str, Any]
    snapshot: CoverageSnapshot


@dataclass(slots=True)
class _Project:
    config_key: tuple[int, int, int, int]
    configs: dict[str, ProjectConfig]
    targets: dict[str, _Target] = field(default_factory=dict)
    failures: dict[str, str] = field(default_factory=dict)
    refused: dict[str, tuple[str, int | None]] = field(default_factory=dict)
    view: ProjectCoverageView | None = None
    checked_at: float = 0.0
    lock: Any = field(default_factory=threading.RLock)
    #: Resolved root, set on first full check so the 250ms fast path skips
    #: ``Path.resolve()`` (a filesystem walk).
    resolved_root: Path | None = None
    #: Coherent ``(view, checked_at, config_key, resolved_root)`` published as
    #: one tuple assign so the unlocked fast path cannot pair a fresh
    #: ``checked_at`` with a cleared ``view`` (or the reverse) under
    #: free-threading. ``None`` until the first publish under ``lock``.
    _fast: (
        tuple[ProjectCoverageView | None, float, tuple[int, int, int, int], Path | None] | None
    ) = None


def _publish_fast(state: _Project) -> None:
    """Publish a coherent fast-path snapshot; call under ``state.lock``."""
    state._fast = (state.view, state.checked_at, state.config_key, state.resolved_root)


_PROJECTS: OrderedDict[Path, _Project] = OrderedDict()
_LOCK = threading.RLock()
_MAX_PROJECTS = 4
# Amortizes source-tree stats across concurrent requests.
_POLL_INTERVAL = 0.25


_META_INPUTS_TLS = threading.local()


@contextlib.contextmanager
def _meta_inputs_scope() -> Generator[None]:
    """Memoize ``metadata_inputs``, scan string tuples, and stats within one coverage poll."""
    prev_meta = getattr(_META_INPUTS_TLS, "meta_input_strs", None)
    prev_stat = getattr(_META_INPUTS_TLS, "stat_cache", None)
    prev_strs = getattr(_META_INPUTS_TLS, "scan_strs", None)
    prev_resolved = getattr(_META_INPUTS_TLS, "resolved_roots", None)
    prev_lib = getattr(_META_INPUTS_TLS, "lib_input_strs", None)
    _META_INPUTS_TLS.meta_input_strs = {}
    _META_INPUTS_TLS.stat_cache = {}
    _META_INPUTS_TLS.scan_strs = {}
    _META_INPUTS_TLS.resolved_roots = {}
    _META_INPUTS_TLS.lib_input_strs = {}
    try:
        yield
    finally:
        _META_INPUTS_TLS.meta_input_strs = prev_meta
        _META_INPUTS_TLS.stat_cache = prev_stat
        _META_INPUTS_TLS.scan_strs = prev_strs
        _META_INPUTS_TLS.resolved_roots = prev_resolved
        _META_INPUTS_TLS.lib_input_strs = prev_lib


def _stat_identity_str(path_str: str) -> tuple[int, int, int, int]:
    """``(mtime_ns, ctime_ns, size, ino)`` for *path_str*, all 0 when unreadable."""
    try:
        st = os.stat(path_str)  # ruff: ignore[os-stat] -- coverage walk hot path, no Path per stat
    except OSError:
        return (0, 0, 0, 0)
    return (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)


def coverage_inputs(
    cfg: ProjectConfig,
    scans: dict[Path, tuple[Path, ...]] | None = None,
) -> Fingerprint:
    """Stat-identity tuples for every file the coverage frame reads.

    Covers config, target binary, reversed/shared sources, metadata stores,
    library tables and the link map, to detect input changes between reads.
    """
    scan_strs_cache: dict[Path, tuple[str, ...]] | None = getattr(
        _META_INPUTS_TLS, "scan_strs", None
    )
    if scan_strs_cache is None and getattr(_META_INPUTS_TLS, "stat_cache", None) is not None:
        scan_strs_cache = {}
        _META_INPUTS_TLS.scan_strs = scan_strs_cache
    resolved_cache: dict[Path, Path] | None = getattr(_META_INPUTS_TLS, "resolved_roots", None)
    lib_inputs_cache: dict[Path, tuple[str, ...]] | None = getattr(
        _META_INPUTS_TLS, "lib_input_strs", None
    )
    if lib_inputs_cache is None and getattr(_META_INPUTS_TLS, "stat_cache", None) is not None:
        lib_inputs_cache = {}
        _META_INPUTS_TLS.lib_input_strs = lib_inputs_cache
    use_str_scan = getattr(scan_files, "__module__", "") == "rebrew.source.discovery"

    def _resolve(root: Path) -> Path:
        if resolved_cache is not None:
            hit = resolved_cache.get(root)
            if hit is not None:
                return hit
            res = root.resolve()
            resolved_cache[root] = res
            return res
        return root.resolve()

    def _scan_strs(root: Path) -> tuple[str, ...] | list[str]:
        resolved = _resolve(root)
        if scans is None:
            # A poll scope (``_meta_inputs_scope``) memoizes the walk; reuse it
            # verbatim instead of re-walking shared roots for every target.
            # Outside a scope there is no scan cache and the walk stays fresh.
            if scan_strs_cache is not None:
                cached = scan_strs_cache.get(resolved)
                if cached is not None:
                    return cached
                strs = (
                    tuple(scan_file_strs(resolved))
                    if use_str_scan
                    else tuple(os.fspath(p) for p in scan_files(resolved))
                )
                scan_strs_cache[resolved] = strs
                return strs
            if use_str_scan:
                return scan_file_strs(resolved)
            return [os.fspath(p) for p in scan_files(resolved)]
        if resolved in scans:
            if scan_strs_cache is not None:
                cached = scan_strs_cache.get(resolved)
                if cached is not None:
                    return cached
            strs = tuple(os.fspath(p) for p in scans[resolved])
            if scan_strs_cache is not None:
                scan_strs_cache[resolved] = strs
            return strs
        if scan_strs_cache is not None:
            cached = scan_strs_cache.get(resolved)
            if cached is not None:
                return cached
        if use_str_scan:
            strs = tuple(scan_file_strs(resolved))
            if scan_strs_cache is not None:
                scan_strs_cache[resolved] = strs
            return strs
        scanned_paths = tuple(scan_files(resolved))
        scans[resolved] = scanned_paths
        strs = tuple(os.fspath(p) for p in scanned_paths)
        if scan_strs_cache is not None:
            scan_strs_cache[resolved] = strs
        return strs

    paths_set: set[str] = set()
    add_path = paths_set.add
    update_paths = paths_set.update

    def _add(p: Path) -> None:
        add_path(os.fspath(p))

    def _add_all(items: Iterable[Path]) -> None:
        for p in items:
            add_path(os.fspath(p))

    _add_all(
        (
            cfg.root / "rebrew-project.toml",
            cfg.target_binary,
            inventory_path_for(cfg.reversed_dir, cfg),
            # Reads use the selected (possibly legacy) path, so a verdict written
            # to either the selected file or the legacy fallback retires the frame.
            cache_path_for(cfg),
            cache_path_for(cfg, for_read=True),
            # A matching legacy cache can be read before the first isolated write.
            cfg.root / ".rebrew" / CACHE_FILENAME,
        )
    )
    meta_dir = cfg.metadata_dir
    meta_cache: dict[Path, tuple[str, ...]] | None = getattr(
        _META_INPUTS_TLS, "meta_input_strs", None
    )
    if meta_cache is None and getattr(_META_INPUTS_TLS, "stat_cache", None) is not None:
        meta_cache = {}
        _META_INPUTS_TLS.meta_input_strs = meta_cache
    if meta_cache is not None:
        cached_meta = meta_cache.get(meta_dir)
        if cached_meta is None:
            cached_meta = tuple(os.fspath(p) for p in metadata_inputs(meta_dir))
            meta_cache[meta_dir] = cached_meta
        update_paths(cached_meta)
    else:
        _add_all(metadata_inputs(meta_dir))
    _add_all(ownership_inputs(cfg))
    roots = {cfg.reversed_dir}
    if cfg.shared_dir is not None:
        roots.add(cfg.shared_dir)
    for external in (cfg.compiler_includes, cfg.compiler_libs):
        if external != Path() and external.is_dir() and _resolve(external) != cfg.root:
            update_paths(_scan_strs(external))
    for root in roots:
        # An absent shared_dir (default src/shared) is not an input: the readset
        # contract (rebrew_coverage_paths) is built from this set and retained
        # envelopes never name it. Its files enter the fingerprint once they exist.
        if root != cfg.shared_dir or root.is_dir():
            update_paths(_scan_strs(root))
        for parent in (root, *root.parents):
            library = parent / "rebrew-libraries.toml"
            _add(library)
            if lib_inputs_cache is not None:
                cached_lib = lib_inputs_cache.get(library)
                if cached_lib is None:
                    cached_lib = tuple(os.fspath(p) for p in metadata_store(library).inputs())
                    lib_inputs_cache[library] = cached_lib
                update_paths(cached_lib)
            else:
                _add_all(metadata_store(library).inputs())
    if cfg.raw_link is not None:
        _add(cfg.raw_link)
        _add(cfg.raw_link.with_suffix(".map"))
    remote = {}
    if "pgsql" in getattr(
        cfg, "metadata_read_backends", (getattr(cfg, "metadata_backend", "toml"),)
    ):
        remote = {
            store.path: store for store in project_metadata_stores(cfg.metadata_dir, recursive=True)
        }
        for path_str in paths_set:
            if _is_library_overrides_path(path_str):
                path = Path(path_str)
                store = metadata_store(path)
                if store.name == "pgsql":
                    remote[path] = store
    # Match ``Path.__lt__`` (``p.parts``) order; on POSIX when every path is
    # absolute, ``s.replace("/", "\0")`` orders identically to ``s.split("/")``
    # (POSIX paths cannot contain NUL, and NUL sorts below every byte).
    if os.name == "posix" and all(s.startswith("/") for s in paths_set):
        ordered_strs = sorted(paths_set, key=lambda s: s.replace("/", "\0"))
    else:
        ordered_strs = [
            os.fspath(p) for p in sorted((Path(s) for s in paths_set), key=lambda p: p.parts)
        ]
    stat_cache: dict[str, tuple[int, int, int, int]] | None = getattr(
        _META_INPUTS_TLS, "stat_cache", None
    )
    if stat_cache is not None:
        # Inside a poll scope the stat memo is the scope's freshness unit:
        # reuse it verbatim whether or not the caller shared a ``scans`` walk,
        # so final validation and single-target retries do not re-stat every
        # path. Clearing it here made each such call re-stat the whole set.
        stat_get = stat_cache.get
        local_rows: list[tuple[str, int, int, int, int]] = []
        append_row = local_rows.append
        for path_str in ordered_strs:
            ident = stat_get(path_str)
            if ident is None:
                ident = _stat_identity_str(path_str)
                stat_cache[path_str] = ident
            append_row((path_str, *ident))
        local_fp = tuple(local_rows)
    else:
        local_fp = tuple((path_str, *_stat_identity_str(path_str)) for path_str in ordered_strs)
    if not remote:
        return local_fp
    return local_fp + tuple(
        part
        for path in sorted(remote, key=lambda p: p.parts)
        for part in remote[path].fingerprint()
    )


_inputs = coverage_inputs


def _configs(root: Path) -> tuple[dict[str, ProjectConfig], dict[str, str]]:
    configs: dict[str, ProjectConfig] = {}
    failures: dict[str, str] = {}
    targets = targets_table(read_config(root))
    if not targets:
        raise ProjectCoverageError(f"{root}: no configured targets")
    for target in targets:
        try:
            configs[target] = load_config(root, target=target)
        except _READ_ERRORS as exc:
            failures[target] = str(exc)
            log.warning("coverage_project: target %s failed to load config: %r", target, str(exc))
    return configs, failures


def _target_view(
    cfg: ProjectConfig,
    old: _Target | None,
    trusted: Any = None,
    *,
    scans: dict[Path, tuple[Path, ...]] | None = None,
    initial_fingerprint: Any = None,
) -> _Target:
    # Never publish a frame assembled across an input change. One retry covers
    # an ordinary atomic metadata replacement; a busy writer stays explicit.
    for attempt in range(2):
        # Attempt 0 reuses the caller's already-loaded config: load_config
        # costs ~1ms of TOML parse + clone + validate per target on every
        # poll, and the caller (load_project_coverage) loaded it moments
        # ago under the same stat key that gates this rebuild. Attempt 1
        # (inputs moved under us) reloads so the retry sees fresh config.
        if attempt > 0:
            cfg = load_config(cfg.root, target=cfg.target_name)
        if not cfg.target_binary.is_file():
            raise ProjectCoverageError(
                f"{cfg.target_name}: target binary missing: {cfg.target_binary}"
            )
        # The poll's memoized metadata file list is only good for the first
        # read; the retry and every after-build read list the stores afresh,
        # or a store created during the build goes unseen until publication.
        if attempt == 0 and initial_fingerprint is not None and _inputs is coverage_inputs:
            before = initial_fingerprint
        else:
            with contextlib.nullcontext() if attempt == 0 else _meta_inputs_scope():
                before = _inputs(cfg, scans if attempt == 0 else None)
        # Reuse the already-walked reversed_dir file list on attempt 0 so
        # build_catalog_data -> scan_reversed_dir skips a redundant directory walk.
        rev_scanned: list[Path] | None = None
        if attempt == 0:
            rev_dir = Path(cfg.reversed_dir)
            resolved_cache = getattr(_META_INPUTS_TLS, "resolved", None)
            rev_resolved = (
                resolved_cache.get(rev_dir) if resolved_cache is not None else None
            ) or rev_dir.resolve()
            if scans is not None and rev_resolved in scans:
                rev_scanned = list(scans[rev_resolved])
            else:
                scan_strs_cache = getattr(_META_INPUTS_TLS, "scan_strs", None)
                if scan_strs_cache is not None and rev_resolved in scan_strs_cache:
                    rev_scanned = [Path(s) for s in scan_strs_cache[rev_resolved]]
        # Parse once; the catalog build would otherwise re-parse for text_size and the grid.
        bin_info = load_binary(cfg.target_binary)
        data = build_catalog_data(
            cfg, progress=False, trusted=trusted, bin_info=bin_info, scanned=rev_scanned
        )["data"]
        previous = old.baseline if old is not None else {}
        rows = (
            import_verify_rows(
                cfg.root,
                cfg.target_name,
                previous_measurements(previous),
                stamp_now(None),
                cfg=cfg,
            )
            if trusted is None
            else []
        )
        document = coverage_document(
            cfg.target_name,
            data,
            verify_rows=rows,
            history=load_status_history(cfg.metadata_dir, target_module(cfg))
            if trusted is None
            else [],
        )
        snapshot = snapshot_from_document(
            cfg.root / "rebrew-project.toml", document, cfg.target_name
        )
        with _meta_inputs_scope():
            after = _inputs(cfg)
        if before == after:
            baseline = {
                "version": document["version"],
                "verify_results": document["verify_results"],
            }
            return _Target(after, baseline, snapshot)
    raise ProjectCoverageError(f"{cfg.target_name}: inputs changed while coverage was being read")


def trusted_project_coverage(cfg: ProjectConfig, trusted: Any) -> CoverageSnapshot:
    """Build one uncached snapshot using only the supplied validated verdicts.

    Reloads the caller's config first: unlike the poll path, whose caller
    gates the config on the project file's stat identity, nothing here
    proves the supplied config still matches disk, so reusing it could
    publish a frame for a target layout the project no longer declares.
    """
    fresh = load_config(cfg.root, target=cfg.target_name)
    return _target_view(fresh, None, trusted).snapshot


def load_project_coverage(root: Path, *, refresh: bool = False) -> ProjectCoverageView:
    """Read live project coverage, reusing the cached view for 250 milliseconds.

    Later calls check inputs; ``refresh`` forces a check. Failed targets are
    retried each poll without replacing successful siblings with a stale
    whole-project export. The immutable view is reused by identity when
    nothing changed.
    """
    # Fast path skips resolve(). The dict is keyed by resolved root; a relative
    # or symlinked spelling misses and the slow path resolves once and re-keys.
    with _LOCK:
        state = _PROJECTS.get(root)
        if state is None:
            # Try the absolute spelling before paying for resolve().
            state = _PROJECTS.get(root.absolute())
        if state is not None and state.resolved_root is not None:
            _PROJECTS.move_to_end(state.resolved_root)
    # Read the published tuple outside state.lock so a rebuild that cleared
    # the view forces this poll to wait below, without blocking every hit on
    # the rebuild's lock. The tuple is one assign, so free-threaded readers
    # never pair a fresh checked_at with a cleared view.
    fast = state._fast if state is not None else None
    if fast is not None:
        view, checked_at, config_key, resolved_root = fast
        if (
            view is not None
            and resolved_root is not None
            and config_key != (0, 0, 0, 0)
            and not refresh
            and time.monotonic() - checked_at < _POLL_INTERVAL
        ):
            return view
    root = root.resolve()
    with _LOCK:
        state = _PROJECTS.get(root)
        if state is None:
            state = _Project((0, 0, 0, 0), {})
            _PROJECTS[root] = state
        _PROJECTS.move_to_end(root)
        while len(_PROJECTS) > _MAX_PROJECTS:
            _PROJECTS.popitem(last=False)
    with state.lock:
        state.resolved_root = root
        stamp = time.monotonic()
        # A rebuild that cleared the view and then raised leaves view None: rebuild.
        if (
            state.view is not None
            and state.config_key != (0, 0, 0, 0)
            and not refresh
            and stamp - state.checked_at < _POLL_INTERVAL
        ):
            _publish_fast(state)
            return state.view
        try:
            key = stat_identity(root / "rebrew-project.toml")
            if key == (0, 0, 0, 0):
                raise ProjectCoverageError(f"{root}: no rebrew-project.toml")
            if state.config_key != key:
                configs, failures = _configs(root)
                state.config_key = key
                state.configs = configs
                state.targets.clear()
                state.failures = failures
                state.refused = {}
                state.view = None
                _publish_fast(state)
        except _READ_ERRORS as exc:
            state.config_key = (0, 0, 0, 0)
            _publish_fast(state)
            raise ProjectCoverageError(f"{root}: cannot read project coverage: {exc}") from exc
        changed = state.view is None
        failures = dict(state.failures)
        refused = dict(state.refused)
        scans: dict[Path, tuple[Path, ...]] = {}
        with _meta_inputs_scope():
            for target in sorted(state.configs.keys() | state.failures.keys()):
                cfg = state.configs.get(target)
                old = state.targets.get(target)
                try:
                    fingerprint = _inputs(cfg, scans) if cfg is not None else None
                    if old is not None and old.fingerprint == fingerprint:
                        failures.pop(target, None)
                        refused.pop(target, None)
                        continue
                    if cfg is None:
                        cfg = load_config(root, target=target)
                    state.configs[target] = cfg
                    current = _target_view(cfg, old, scans=scans, initial_fingerprint=fingerprint)
                    state.targets[target] = current
                    failures.pop(target, None)
                    refused.pop(target, None)
                    changed = True
                except _READ_ERRORS as exc:
                    is_new_failure = target in state.targets or failures.get(target) != str(exc)
                    if is_new_failure:
                        changed = True
                    state.targets.pop(target, None)
                    failures[target] = str(exc)
                    if isinstance(exc, SourceRefusal):
                        refused[target] = (exc.path, exc.line)
                    else:
                        refused.pop(target, None)
                    # Log on transition only: the log carries the detail the
                    # wire payload withholds on a non-loopback bind, but not
                    # at poll rate.
                    if is_new_failure:
                        log.warning("coverage_project: target %s failed: %r", target, str(exc))
        # A shared input can change after an earlier target finished: validate
        # the whole frame before publishing any target. A single-target project
        # already verified its own before==after inside _target_view.
        if changed and len(state.targets) > 1:
            final_scans: dict[Path, tuple[Path, ...]] = {}
            with _meta_inputs_scope():
                for target, item in list(state.targets.items()):
                    try:
                        if item.fingerprint == _inputs(state.configs[target], final_scans):
                            continue
                        reason = f"{target}: inputs changed while project coverage was being read"
                    except _READ_ERRORS as exc:
                        reason = str(exc)
                    if target not in failures or failures[target] != reason:
                        log.warning("coverage_project: target %s failed: %r", target, reason)
                    state.targets.pop(target, None)
                    failures[target] = reason
                    refused.pop(target, None)
                    changed = True
        if failures != state.failures:
            changed = True
        state.failures = failures
        state.refused = refused
        if stat_identity(root / "rebrew-project.toml") != state.config_key:
            state.config_key = (0, 0, 0, 0)
            _publish_fast(state)
            raise ProjectCoverageError(
                f"{root}: configuration changed while coverage was being read"
            )
        if changed:
            # Explicit surrogateescape: a failure reason is str(exc) over a
            # path that may carry one of those code points for a non-UTF-8
            # disk byte, which a bare .encode() refuses (the same hazard
            # metadata_transfer._rows spells out).  repr(fingerprint) alone
            # would escape them, but the reason line interpolates verbatim.
            versions = tuple(
                (
                    f"project:{target}",
                    hashlib.sha256(
                        repr(item.fingerprint).encode("utf-8", errors="surrogateescape")
                    ).hexdigest(),
                    sum(row[3] for row in item.fingerprint),
                )
                for target, item in sorted(state.targets.items())
            ) + tuple(
                (
                    f"project:{target}",
                    hashlib.sha256(
                        f"{state.config_key!r}:{reason}".encode("utf-8", errors="surrogateescape")
                    ).hexdigest(),
                    0,
                )
                for target, reason in sorted(failures.items())
            )
            state.view = ProjectCoverageView(
                MappingProxyType({target: item.snapshot for target, item in state.targets.items()}),
                MappingProxyType(dict(failures)),
                MappingProxyType(dict(refused)),
                versions,
            )
        state.checked_at = time.monotonic()
        assert state.view is not None
        _publish_fast(state)
        return state.view
