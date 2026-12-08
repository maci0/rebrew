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
from typing import Any
lazy import hashlib
lazy import time
lazy from collections.abc import Generator, Mapping
lazy from pathlib import Path
lazy from types import MappingProxyType

from rebrew.config import ProjectConfig, inventory_path_for, load_config, target_module
from rebrew.coverage.toml import (
    CoverageSnapshot,
    coverage_document,
    previous_measurements,
    snapshot_from_document,
)
from rebrew.errors import RebrewError
lazy from rebrew.catalog.pipeline import build_catalog_data as build_catalog_data
lazy from rebrew.coverage.db import import_verify_rows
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


class ProjectCoverageError(RebrewError):
    """Project inputs cannot produce a coherent coverage view."""


@dataclass(frozen=True)
class ProjectCoverageView:
    """One coherent view, including per-target failures and change tokens."""

    snapshots: Mapping[str, CoverageSnapshot]
    failures: Mapping[str, str]
    #: targets whose failure is a source the person can correct (:class:`SourceRefusal`)
    refused: frozenset[str]
    versions: tuple[tuple[str, str, int], ...]


@dataclass
class _Target:
    fingerprint: Fingerprint
    baseline: dict[str, Any]
    snapshot: CoverageSnapshot


@dataclass
class _Project:
    config_key: tuple[int, int, int, int]
    configs: dict[str, ProjectConfig]
    targets: dict[str, _Target] = field(default_factory=dict)
    failures: dict[str, str] = field(default_factory=dict)
    refused: set[str] = field(default_factory=set)
    view: ProjectCoverageView | None = None
    checked_at: float = 0.0
    lock: Any = field(default_factory=threading.RLock)
    #: Resolved root, filled on first full check. The 250ms fast path then
    #: needs no ``Path.resolve()`` (a filesystem walk) per poll.
    resolved_root: Path | None = None


_PROJECTS: OrderedDict[Path, _Project] = OrderedDict()
_LOCK = threading.RLock()
_MAX_PROJECTS = 4
# A bounded polling delay amortizes source-tree stats across concurrent requests.
_POLL_INTERVAL = 0.25


_META_INPUTS_TLS = threading.local()


@contextlib.contextmanager
def _meta_inputs_scope() -> Generator[None]:
    """Memoize ``metadata_inputs`` and ``stat_identity`` within one coverage poll on this thread."""
    prev_meta = getattr(_META_INPUTS_TLS, "cache", None)
    prev_stat = getattr(_META_INPUTS_TLS, "stat_cache", None)
    _META_INPUTS_TLS.cache = {}
    _META_INPUTS_TLS.stat_cache = {}
    try:
        yield
    finally:
        _META_INPUTS_TLS.cache = prev_meta
        _META_INPUTS_TLS.stat_cache = prev_stat


def coverage_inputs(
    cfg: ProjectConfig,
    scans: dict[Path, tuple[Path, ...]] | None = None,
) -> Fingerprint:
    """Stat-identity tuples for every file the coverage frame reads.

    Covers config, target binary, reversed/shared sources, metadata stores,
    library tables, and the link map; used to detect input changes between
    frame reads.
    """

    def _scan(root: Path) -> tuple[Path, ...]:
        root = root.resolve()
        if scans is None:
            return tuple(scan_files(root))
        if root not in scans:
            scans[root] = tuple(scan_files(root))
        return scans[root]

    paths = {
        cfg.root / "rebrew-project.toml",
        cfg.target_binary,
        inventory_path_for(cfg.reversed_dir, cfg),
        # Reads go through the selected (possibly legacy) path, so both the
        # selected file and the legacy fallback are inputs; a verdict written
        # to either must retire the cached frame.
        cache_path_for(cfg),
        cache_path_for(cfg, for_read=True),
        # A matching legacy cache can be read before the first isolated write.
        cfg.root / ".rebrew" / CACHE_FILENAME,
    }
    meta_dir = cfg.metadata_dir
    meta_cache: dict[Path, tuple[Path, ...]] | None = getattr(_META_INPUTS_TLS, "cache", None)
    if meta_cache is not None:
        cached_meta = meta_cache.get(meta_dir)
        if cached_meta is None:
            cached_meta = tuple(metadata_inputs(meta_dir))
            meta_cache[meta_dir] = cached_meta
        paths.update(cached_meta)
    else:
        paths.update(metadata_inputs(meta_dir))
    paths.update(ownership_inputs(cfg))
    roots = {cfg.reversed_dir}
    if cfg.shared_dir is not None:
        roots.add(cfg.shared_dir)
    for external in (cfg.compiler_includes, cfg.compiler_libs):
        if external != Path() and external.is_dir() and external.resolve() != cfg.root:
            paths.update(_scan(external))
    for root in roots:
        # shared_dir defaults to src/shared and a project without shared sources has none. The
        # absent path is not an input: the coverage readset contract (rebrew_coverage_paths)
        # is built from this set, and retained envelopes never name it. Its files enter the
        # fingerprint once they exist.
        if root != cfg.shared_dir or root.is_dir():
            paths.update(_scan(root))
        for parent in (root, *root.parents):
            library = parent / "rebrew-libraries.toml"
            paths.add(library)
            paths.update(metadata_store(library).inputs())
    if cfg.raw_link is not None:
        paths.update((cfg.raw_link, cfg.raw_link.with_suffix(".map")))
    remote = {}
    if "pgsql" in getattr(
        cfg, "metadata_read_backends", (getattr(cfg, "metadata_backend", "toml"),)
    ):
        remote = {
            store.path: store for store in project_metadata_stores(cfg.metadata_dir, recursive=True)
        }
        for path in paths:
            if path.name == "rebrew-libraries.toml":
                store = metadata_store(path)
                if store.name == "pgsql":
                    remote[path] = store
    # Sorting by ``p.parts`` matches ``Path.__lt__`` order while calling
    # ``parts`` once per path instead of O(N log N) ``Path.__lt__`` comparisons.
    ordered_paths = sorted(paths, key=lambda p: p.parts)
    stat_cache: dict[Path, tuple[int, int, int, int]] | None = getattr(
        _META_INPUTS_TLS, "stat_cache", None
    )
    if stat_cache is not None and scans is not None:
        local_rows: list[tuple[str, int, int, int, int]] = []
        for path in ordered_paths:
            ident = stat_cache.get(path)
            if ident is None:
                ident = stat_identity(path)
                stat_cache[path] = ident
            local_rows.append((str(path), *ident))
        local_fp = tuple(local_rows)
    else:
        if stat_cache is not None:
            stat_cache.clear()
        local_fp = tuple((str(path), *stat_identity(path)) for path in ordered_paths)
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
            log.warning("coverage_project: target %s failed to load config: %s", target, exc)
    return configs, failures


def _target_view(
    cfg: ProjectConfig,
    old: _Target | None,
    trusted: Any = None,
    *,
    scans: dict[Path, tuple[Path, ...]] | None = None,
) -> _Target:
    # Never publish a frame assembled across an input change. One retry covers
    # an ordinary atomic metadata replacement; a busy writer stays explicit.
    for attempt in range(2):
        cfg = load_config(cfg.root, target=cfg.target_name)
        if not cfg.target_binary.is_file():
            raise ProjectCoverageError(
                f"{cfg.target_name}: target binary missing: {cfg.target_binary}"
            )
        before = _inputs(cfg, scans if attempt == 0 else None)
        # Validate once and hand the parse to the catalog build, which
        # otherwise re-parses for text_size and again for the grid.
        bin_info = load_binary(cfg.target_binary)
        data = build_catalog_data(cfg, progress=False, trusted=trusted, bin_info=bin_info)["data"]
        previous = old.baseline if old is not None else {}
        rows = (
            import_verify_rows(
                cfg.root,
                cfg.target_name,
                previous_measurements(previous),
                stamp_now(None),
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
        after = _inputs(cfg)
        if before == after:
            baseline = {
                "version": document["version"],
                "verify_results": document["verify_results"],
            }
            return _Target(after, baseline, snapshot)
    raise ProjectCoverageError(f"{cfg.target_name}: inputs changed while coverage was being read")


def trusted_project_coverage(cfg: ProjectConfig, trusted: Any) -> CoverageSnapshot:
    """Build one uncached snapshot using only the supplied validated verdicts."""
    return _target_view(cfg, None, trusted).snapshot


def load_project_coverage(root: Path, *, refresh: bool = False) -> ProjectCoverageView:
    """Read live project coverage, reusing the cached view for 250 milliseconds.

    The next call after that window checks inputs. ``refresh`` forces a check. Failed targets are retried on each
    poll, without replacing successful siblings with a stale whole-project export.
    The view remains immutable and is reused by identity when nothing changed.
    """
    # Fast path first: a poll inside the window must not pay a resolve()
    # walk. The dict is keyed by the resolved root, so probe by root
    # spelling: an already-resolved root hits its own entry; a relative
    # or symlinked spelling misses and takes the slow path below, which
    # resolves once and re-keys.
    with _LOCK:
        state = _PROJECTS.get(root)
        if state is None:
            # A relative spelling of a cached root: match by absolute
            # spelling before paying for resolve().
            state = _PROJECTS.get(root.absolute())
        if state is not None and state.resolved_root is not None:
            _PROJECTS.move_to_end(state.resolved_root)
    if (
        state is not None
        and state.resolved_root is not None
        and state.config_key != (0, 0, 0, 0)
        and not refresh
        and time.monotonic() - state.checked_at < _POLL_INTERVAL
    ):
        assert state.view is not None
        return state.view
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
        if (
            state.config_key != (0, 0, 0, 0)
            and not refresh
            and stamp - state.checked_at < _POLL_INTERVAL
        ):
            assert state.view is not None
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
                state.refused = set()
                state.view = None
        except _READ_ERRORS as exc:
            state.config_key = (0, 0, 0, 0)
            raise ProjectCoverageError(f"{root}: cannot read project coverage: {exc}") from exc
        changed = state.view is None
        failures = dict(state.failures)
        refused = set(state.refused)
        scans: dict[Path, tuple[Path, ...]] = {}
        with _meta_inputs_scope():
            for target in sorted(state.configs.keys() | state.failures.keys()):
                cfg = state.configs.get(target)
                old = state.targets.get(target)
                try:
                    fingerprint = _inputs(cfg, scans) if cfg is not None else None
                    if old is not None and old.fingerprint == fingerprint:
                        failures.pop(target, None)
                        refused.discard(target)
                        continue
                    if cfg is None:
                        cfg = load_config(root, target=target)
                    state.configs[target] = cfg
                    current = _target_view(cfg, old, scans=scans)
                    state.targets[target] = current
                    failures.pop(target, None)
                    refused.discard(target)
                    changed = True
                except _READ_ERRORS as exc:
                    is_new_failure = target in state.targets or failures.get(target) != str(exc)
                    if is_new_failure:
                        changed = True
                    state.targets.pop(target, None)
                    failures[target] = str(exc)
                    if isinstance(exc, SourceRefusal):
                        refused.add(target)
                    else:
                        refused.discard(target)
                    # Log on transition only: a broken target is retried every
                    # poll, and the wire payload withholds the reason on a
                    # non-loopback bind ("inspect the server log"), so the log
                    # must carry the detail — but not at poll rate.
                    if is_new_failure:
                        log.warning("coverage_project: target %s failed: %s", target, exc)
        # A shared input can change after an earlier target finished. Validate
        # the complete project frame before publishing any successful target.
        if changed:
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
                        log.warning("coverage_project: target %s failed: %s", target, reason)
                    state.targets.pop(target, None)
                    failures[target] = reason
                    refused.discard(target)
                    changed = True
        if failures != state.failures:
            changed = True
        state.failures = failures
        state.refused = refused
        if stat_identity(root / "rebrew-project.toml") != state.config_key:
            state.config_key = (0, 0, 0, 0)
            raise ProjectCoverageError(
                f"{root}: configuration changed while coverage was being read"
            )
        if changed:
            versions = tuple(
                (
                    f"project:{target}",
                    hashlib.sha256(repr(item.fingerprint).encode()).hexdigest(),
                    sum(row[3] for row in item.fingerprint),
                )
                for target, item in sorted(state.targets.items())
            ) + tuple(
                (
                    f"project:{target}",
                    hashlib.sha256(f"{state.config_key!r}:{reason}".encode()).hexdigest(),
                    0,
                )
                for target, reason in sorted(failures.items())
            )
            state.view = ProjectCoverageView(
                MappingProxyType({target: item.snapshot for target, item in state.targets.items()}),
                MappingProxyType(dict(failures)),
                frozenset(refused),
                versions,
            )
        state.checked_at = time.monotonic()
        assert state.view is not None
        return state.view
