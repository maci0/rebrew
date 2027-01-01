"""Backend-neutral storage for functions, data, types and libraries.

Project configuration stays in TOML. Domain owners validate documents and earn
verdicts; backends own persistence, input discovery, snapshots and transactions.
"""

import contextlib
import contextvars
import logging
import threading
from collections.abc import Callable, Generator
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable
lazy import os

from cachetools import LRUCache

lazy from rebrew.metadata.files import METADATA_FILENAMES
lazy from rebrew.metadata.files import TomlStore as TomlStore
lazy from rebrew.metadata.files import metadata_fingerprint as metadata_fingerprint
lazy from rebrew.metadata.locking import project_transaction
lazy from rebrew.metadata.pgsql import PgsqlStore, validate_pgsql_settings
lazy from rebrew.metadata.replication import JOURNAL_PATH, RoutedStore
lazy from rebrew.metadata.sqlite import SqliteStore
lazy from rebrew.metadata.sqlite import database_token as database_token
lazy from rebrew.registry import iter_optional_provider_dicts
lazy from rebrew.utils import load_tomllib, sha256_file
lazy from rebrew.workspace.config import CONFIG_NAME, walk_up_to_root

Fingerprint = tuple[tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str], ...]
Validator = Callable[[Any], Any]
_ConfigIdentity = tuple[int, int, int, int, int]
_ProjectRoute = tuple[Path, Path, _ConfigIdentity | None]
_MarkerProbe = tuple[str, str]


@runtime_checkable
class MetadataStore(Protocol):
    """A logical metadata document with transactional persistence."""

    name: str
    path: Path
    root: Path
    location: Path

    def read(
        self, description: str, *, validate: Validator | None = None, roundtrip: bool = False
    ) -> dict[str, Any]:
        """Read without creating storage; validate physical members and the combined document."""
        ...

    def write(self, doc: dict[str, Any], description: str) -> None:
        """Write a document atomically within the active transaction."""
        ...

    def text(self) -> str | None:
        """Exact TOML text of the logical document; None means absent."""
        ...

    def write_text(self, content: str) -> None:
        """Write already-rendered TOML text atomically within the active transaction."""
        ...

    def provisioned(self) -> bool:
        """Whether the backend's storage exists; an unprovisioned replica cannot answer reads."""
        ...

    def exists(self) -> bool:
        """Whether this logical document exists."""
        ...

    def documents(self, *, recursive: bool = False) -> tuple[Path, ...]:
        """Existing logical document paths in this directory or its subtree."""
        ...

    def inputs(self) -> tuple[Path, ...]:
        """Physical paths and discovery locations used by file watchers."""
        ...

    def fingerprint(self) -> Fingerprint:
        """Cheap change token; empty means absent."""
        ...

    def snapshot(self) -> bytes | None:
        """Complete snapshot for review guards; None means absent."""
        ...

    def digest(self) -> str | None:
        """SHA-256 of the complete snapshot."""
        ...

    def transaction(self) -> contextlib.AbstractContextManager[None]:
        """Serialize a complete read/modify/write, reentrantly."""
        ...

    def remove(self) -> None:
        """Remove this logical document and its physical fragments."""
        ...


_PINNED_STORES: contextvars.ContextVar[dict[Path, MetadataStore] | None] = contextvars.ContextVar(
    "rebrew_pinned_metadata_stores", default=None
)


BackendFactory = Callable[[Path, Path], MetadataStore]
_BACKENDS: dict[str, BackendFactory] | None = None
_BACKEND_LOCK = threading.Lock()
logger = logging.getLogger(__name__)


def refresh_metadata_backends() -> dict[str, BackendFactory]:
    """Publish built-in and optional entry-point backends as one snapshot."""
    global _BACKENDS
    merged: dict[str, BackendFactory] = {
        "toml": TomlStore,
        "sqlite": cast("BackendFactory", SqliteStore),
        "pgsql": cast("BackendFactory", PgsqlStore),
    }
    for registration, provided in iter_optional_provider_dicts(
        "rebrew.metadata_backends", logger, expected="dict[str, backend factory]"
    ):
        for name, factory in provided.items():
            if name in merged or not callable(factory):
                logger.warning(
                    "skipping metadata backend %r from %s: duplicate name or invalid factory",
                    name,
                    registration.origin,
                )
                continue
            merged[name] = factory
    with _BACKEND_LOCK:
        _BACKENDS = merged
    return dict(merged)


def _current_backends() -> dict[str, BackendFactory]:
    with _BACKEND_LOCK:
        current = _BACKENDS
    return refresh_metadata_backends() if current is None else current


def available_metadata_backends() -> tuple[str, ...]:
    """Registered backend names."""
    return tuple(sorted(_current_backends()))


_BUILTIN_BACKEND_NAMES: frozenset[str] = frozenset({"toml", "sqlite", "pgsql"})
_METADATA_SECTION_KEYS: frozenset[str] = frozenset(
    {"backend", "read_backends", "write_backends", "pgsql"}
)


def backend_routes(raw: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Validate independent ordered readers and replicated write destinations."""
    if not isinstance(raw, dict) or not _METADATA_SECTION_KEYS.issuperset(raw):
        raise ValueError("[metadata] accepts backend, read_backends, write_backends and pgsql")
    if "backend" in raw and "read_backends" in raw:
        raise ValueError("choose backend or read_backends, not both")
    reads = raw.get("read_backends", [raw.get("backend", "toml")])
    writes = raw.get("write_backends", reads)
    known: tuple[str, ...] | None = None
    for key, names in (("read_backends", reads), ("write_backends", writes)):
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) for name in names)
        ):
            if known is None:
                known = available_metadata_backends()
            raise ValueError(
                f"unknown metadata backend in {key}; expected a nonempty list from {', '.join(known)}"
            )
        if not _BUILTIN_BACKEND_NAMES.issuperset(names):
            if known is None:
                known = available_metadata_backends()
            if any(name not in known for name in names):
                raise ValueError(
                    f"unknown metadata backend in {key}; expected a nonempty list from {', '.join(known)}"
                )
        if len(names) > 1 and len(set(names)) != len(names):
            raise ValueError(f"[metadata].{key} must not contain duplicates")
    assert isinstance(reads, list)
    assert isinstance(writes, list)
    if "pgsql" in reads or "pgsql" in writes or "pgsql" in raw:
        validate_pgsql_settings(raw.get("pgsql"))
    return tuple(reads), tuple(writes)


@lru_cache(maxsize=64)
def _configured_routes(
    path: Path, _fingerprint: _ConfigIdentity
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return backend_routes(load_tomllib(path).get("metadata", {}))


#: Watch nearer markers and the selected config. Markers above a live project
#: cannot take precedence. A directory without a project is never cached.
_PROJECT_ROOTS_MAX = 256
_PROJECT_ROOTS: LRUCache[str, tuple[_ProjectRoute, str, tuple[_MarkerProbe, ...]]] = LRUCache(
    maxsize=_PROJECT_ROOTS_MAX
)
_PROJECT_ROOTS_LOCK = threading.Lock()


def _config_identity(
    path: str | Path, missing: type[OSError] = FileNotFoundError
) -> _ConfigIdentity | None:
    """Stat identity for routing, including rewrites that preserve mtime."""
    try:
        st = os.stat(path)  # ruff: ignore[os-stat] -- cached marker paths are strings
    except missing:
        return None
    return (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino, st.st_dev)


def _nearer_markers(directory: str, project: str) -> tuple[_MarkerProbe, ...] | None:
    """Watch missing markers between the source directory and its project."""
    markers: list[_MarkerProbe] = []
    current = directory
    while current != project:
        marker = os.path.join(current, CONFIG_NAME)  # ruff: ignore[os-path-join] -- the marker cache uses strings
        parent = str(Path(current).parent)
        if (
            parent == current
            or os.path.islink(current)  # ruff: ignore[os-path-islink] -- the marker cache uses strings
            or _config_identity(marker, OSError) is not None
        ):
            return None
        markers.append((current, marker))
        current = parent
    return tuple(markers)


def _project_root(directory: Path) -> _ProjectRoute:
    """Find the project and reuse the config identity checked by the marker walk."""
    spelling = os.fspath(directory)
    with _PROJECT_ROOTS_LOCK:
        cached = _PROJECT_ROOTS.get(spelling)
    if cached is not None:
        cached_route, config_str, cached_markers = cached
        if _config_identity(config_str, OSError) == cached_route[2]:
            if not cached_markers:
                return cached_route
            for marker_dir, marker_path in cached_markers:
                if (
                    os.path.islink(marker_dir)  # ruff: ignore[os-path-islink] -- the marker cache uses strings
                    or _config_identity(marker_path, OSError) is not None
                ):
                    break
            else:
                return cached_route
    walked = walk_up_to_root(directory)
    project = directory if walked is None else walked
    config = project / CONFIG_NAME
    identity = _config_identity(config)
    result = (project, config, identity)
    if walked is None or identity is None:
        return result
    markers = _nearer_markers(spelling, os.fspath(project))
    if markers is None:
        return result
    with _PROJECT_ROOTS_LOCK:
        _PROJECT_ROOTS[spelling] = (result, os.fspath(config), markers)
    return result


def _backend_factory(backend: str) -> BackendFactory:
    """The registered factory for *backend*, refreshing the registry once."""
    if backend == "toml":
        return TomlStore
    if backend == "sqlite":
        return cast("BackendFactory", SqliteStore)
    if backend == "pgsql":
        return cast("BackendFactory", PgsqlStore)
    current = _current_backends()
    factory = current.get(backend)
    if factory is None:
        known = ", ".join(sorted(current))
        raise ValueError(f"unknown metadata backend {backend!r}; known: {known}")
    return factory


#: ``path -> (config identity, store)`` for the project-selected backend.
#: Populated only when config exists, so a later-created config is found.

_SELECTED_STORES_MAX = 128
_SELECTED_STORES: LRUCache[Path, tuple[_ConfigIdentity, MetadataStore]] = LRUCache(
    maxsize=_SELECTED_STORES_MAX
)
_SELECTED_STORES_LOCK = threading.Lock()


@lru_cache(maxsize=128)
def _builtin_store(path: Path, backend: str, project: Path) -> MetadataStore:
    """One stateless built-in store instance per identity and project.

    ``state``/``root`` are plain paths and the backend contract is stateless, so
    repeated resolution need not allocate a new object on every cached read.
    """
    if backend == "toml":
        return TomlStore(path, project)
    if backend == "sqlite":
        return cast("MetadataStore", SqliteStore(path, project))
    if backend == "pgsql":
        return cast("MetadataStore", PgsqlStore(path, project))
    raise KeyError(backend)


def _lazy_sqlite_store(path: Path, root: Path) -> MetadataStore:
    return cast("MetadataStore", SqliteStore(path, root))


def _is_builtin_sqlite_factory(factory: BackendFactory) -> bool:
    if factory is _lazy_sqlite_store:
        return True
    if factory is TomlStore:
        return False
    return factory is SqliteStore


def _select_store_for_root(
    path: Path,
    project: Path,
    config: Path,
    config_identity: _ConfigIdentity | None,
    *,
    backend: str | None,
    routes: tuple[tuple[str, ...], tuple[str, ...]] | None = None,
) -> MetadataStore:
    if backend is None and config_identity is not None:
        # Common case in one lookup: the project selects the backend and its
        # config is unchanged since the store was built.
        with _SELECTED_STORES_LOCK:
            selected = _SELECTED_STORES.get(path)
        if selected is not None and selected[0] == config_identity and selected[1].root == project:
            return selected[1]
        reads, writes = _configured_routes(config, config_identity) if routes is None else routes
        store: MetadataStore
        if len(reads) > 1 or len(writes) > 1 or reads != writes:
            factories = {
                name: (_lazy_sqlite_store if name == "sqlite" else _backend_factory(name))
                for name in dict.fromkeys((*reads, *writes))
            }
            store = cast("MetadataStore", RoutedStore(path, project, reads, writes, factories))
            # Built-in backends only, as below: a plugin factory may be replaced.
            if not all(f is TomlStore or _is_builtin_sqlite_factory(f) for f in factories.values()):
                return store
        else:
            backend = reads[0]
            factory = _backend_factory(backend)
            if factory not in (TomlStore, SqliteStore):
                selected_store = factory(path, project)
                if not isinstance(selected_store, MetadataStore):
                    raise ValueError(
                        f"metadata backend {backend!r} does not implement MetadataStore"
                    )
                return selected_store
            store = _builtin_store(path, backend, project)
        with _SELECTED_STORES_LOCK:
            selected = _SELECTED_STORES.get(path)
            if (
                selected is not None
                and selected[0] == config_identity
                and selected[1].root == project
            ):
                return selected[1]
            _SELECTED_STORES[path] = (config_identity, store)
        return store
    if backend is None:
        backend = "toml"
    factory = _backend_factory(backend)
    if factory in (TomlStore, SqliteStore):
        return _builtin_store(path, backend, project)
    store = factory(path, project)
    if not isinstance(store, MetadataStore):
        raise ValueError(f"metadata backend {backend!r} does not implement MetadataStore")
    return store


def metadata_store(
    path: Path, *, backend: str | None = None, root: Path | None = None
) -> MetadataStore:
    """Resolve a logical filename to the project's selected storage backend.

    An explicit backend is for reviewed imports/exports and backend tests. Every
    normal caller uses the project selection. Non-metadata files retain TOML
    locking, especially rebrew-project.toml itself.
    """
    if not path.is_absolute():
        path = path.absolute()
    if path.name not in METADATA_FILENAMES:
        return TomlStore(path, path.parent)
    pinned_map = _PINNED_STORES.get()
    if pinned_map is not None and backend is None:
        pinned = pinned_map.get(path)
        if pinned is not None and (root is None or root.resolve() == pinned.root):
            return pinned
    if root is None:
        project, config, config_identity = _project_root(path.parent)
    else:
        project = root.resolve()
        config = project / CONFIG_NAME
        config_identity = _config_identity(config)
    if backend is None and config_identity is not None:
        with _SELECTED_STORES_LOCK:
            selected = _SELECTED_STORES.get(path)
        if selected is not None and selected[0] == config_identity and selected[1].root == project:
            return selected[1]
    return _select_store_for_root(path, project, config, config_identity, backend=backend)


def read_metadata_readonly(store: MetadataStore, description: str) -> dict[str, Any]:
    """Read *store* reusing its parsed cache; callers receive an owned copy."""
    if isinstance(store, (TomlStore, SqliteStore, RoutedStore)):
        return store.read(description, clone=False)
    return store.read(description)


@contextlib.contextmanager
def pin_metadata_stores(stores: list[MetadataStore]) -> Generator[None]:
    """Keep owner APIs on the transaction's already-selected stores."""
    selected = dict(_PINNED_STORES.get() or {})
    for store in stores:
        path = store.path.absolute()
        previous = selected.get(path)
        if previous is not None and (previous.name != store.name or previous.root != store.root):
            raise ValueError("conflicting pinned metadata stores")
        selected[path] = store
    token = _PINNED_STORES.set(selected)
    try:
        yield
    finally:
        _PINNED_STORES.reset(token)


def metadata_stores_pinned() -> bool:
    """Return whether the current context has any pinned metadata stores."""
    return _PINNED_STORES.get() is not None


@contextlib.contextmanager
def metadata_write_lock(directory: Path, filename: str) -> Generator[None]:
    """Hold the selected store's transaction across a domain read/modify/write."""
    if Path(filename).name != filename or "/" in filename or "\\" in filename:
        raise ValueError(f"invalid metadata filename: {filename!r}")
    path = directory / filename
    selected = metadata_store(path)
    # Migration may have changed the selection while this writer waited.
    with project_transaction(selected.root, filename), metadata_store(path).transaction():
        yield


def _discover_project_metadata_stores(
    directory: Path, *, backend: str | None = None, recursive: bool = False
) -> tuple[MetadataStore, tuple[MetadataStore, ...]]:
    selected = metadata_store(directory / "rebrew-functions.toml", backend=backend)
    paths = selected.documents(recursive=recursive)
    if any(path.name not in METADATA_FILENAMES for path in paths):
        raise ValueError(f"{selected.location}: unrecognized managed metadata document")
    if not paths:
        return selected, ()
    project = selected.root
    config = project / CONFIG_NAME
    config_identity = _config_identity(config)
    routes = (
        _configured_routes(config, config_identity)
        if backend is None and config_identity is not None
        else None
    )
    pinned_map = _PINNED_STORES.get()
    stores: list[MetadataStore] = []
    for path in paths:
        abs_path = path if path.is_absolute() else path.absolute()
        if pinned_map is not None and backend is None:
            pinned = pinned_map.get(abs_path)
            if pinned is not None and pinned.root == project:
                stores.append(pinned)
                continue
        stores.append(
            _select_store_for_root(
                abs_path,
                project,
                config,
                config_identity,
                backend=backend,
                routes=routes,
            )
        )
    return selected, tuple(stores)


def project_metadata_stores(
    directory: Path, *, backend: str | None = None, recursive: bool = False
) -> tuple[MetadataStore, ...]:
    """Discover logical metadata documents without exposing physical backend layout."""
    _, stores = _discover_project_metadata_stores(directory, backend=backend, recursive=recursive)
    return stores


def metadata_inputs(directory: Path) -> tuple[Path, ...]:
    """Physical metadata inputs for live caches, build dependencies and watchers."""
    selected, stores = _discover_project_metadata_stores(directory)
    return tuple(sorted({path for store in (*stores, selected) for path in store.inputs()}))


def snapshot_input(path: Path) -> bytes:
    """Snapshot a mixed source/config/metadata review input through its owning API."""
    if path.name in METADATA_FILENAMES:
        content = metadata_store(path).snapshot()
        if content is None:
            raise FileNotFoundError(path)
        return content
    return path.read_bytes()


def input_digest(path: Path) -> str:
    """Hash a mixed review input without bypassing metadata storage."""
    if path.name in METADATA_FILENAMES:
        digest = metadata_store(path).digest()
        if digest is None:
            raise FileNotFoundError(path)
        return digest
    return sha256_file(path)


def input_exists(path: Path) -> bool:
    """Test a logical metadata input or an ordinary file."""
    return metadata_store(path).exists() if path.name in METADATA_FILENAMES else path.is_file()


def named_documents_token(
    root: Path, name: str, *, selected: MetadataStore | None = None
) -> tuple[object, ...] | None:
    """Exact change token for every document named *name*; None when not cacheable.

    Covers a SQLite or PostgreSQL store and a replicated store whose first read
    backend is a provisioned SQLite or PostgreSQL database: the ``(path, content
    SHA-256)`` of each such document plus the replication journal's stat.  Other
    backends, and an unprovisioned replica whose reads fall back to TOML, return None.

    A store just selected by normal routing can supply the database reader for
    the same resolved root. Transaction pins can differ per path.
    """
    store: MetadataStore
    if (
        selected is not None
        and type(selected) is not TomlStore
        and (
            type(selected) in (SqliteStore, PgsqlStore)
            or (
                type(selected) is RoutedStore
                and (
                    _is_builtin_sqlite_factory(selected.factories[selected.name])
                    or selected.factories[selected.name] is PgsqlStore
                )
            )
        )
        and name in METADATA_FILENAMES
        and not _PINNED_STORES.get()
        and os.fspath(root) == os.fspath(selected.root) == os.path.realpath(root)
    ):
        store = selected
    else:
        store = metadata_store(root / name, root=root)
    if type(store) is TomlStore:
        return None
    journal: tuple[object, ...] = ()
    if isinstance(store, RoutedStore):
        journal = metadata_fingerprint(root / JOURNAL_PATH)
        primary = store.read_backends[0]
        if type(store) is RoutedStore and _is_builtin_sqlite_factory(store.factories[primary]):
            store = _builtin_store(store.path, "sqlite", store.root)
        elif type(store) is RoutedStore and store.factories[primary] is PgsqlStore:
            store = _builtin_store(store.path, "pgsql", store.root)
        else:
            store = store.store(primary, store.key)
    if not isinstance(store, (SqliteStore, PgsqlStore)):
        return None
    documents = store.provisioned_documents_named(name)
    return None if documents is None else (journal, documents)


def metadata_store_paths(directory: Path) -> tuple[Path, ...]:
    """Logical metadata paths for backend-independent review snapshots."""
    return tuple(store.path for store in project_metadata_stores(directory))


def repartition_function_toml(
    directory: Path, root: Path, modules: set[str], *, dry_run: bool, expected_digest: str | None
) -> dict[str, Any]:
    """Repartition the local TOML representation without switching backends."""
    from rebrew.metadata.files import split_function_toml

    return split_function_toml(
        directory, root, modules, dry_run=dry_run, expected_digest=expected_digest
    )


def toml_fragment_paths(store: MetadataStore) -> tuple[Path, ...]:
    """Return physical fragments for owner-level exception rollback."""
    if store.name != "toml":
        raise ValueError("physical fragment paths require a TOML store")
    from rebrew.metadata.files import metadata_paths

    return metadata_paths(store.path)


def managed_metadata_filenames() -> frozenset[str]:
    """Return names of logical managed metadata collections."""
    return METADATA_FILENAMES


def clear_store_digest_memo() -> None:
    """Drop the TOML backend's stat-keyed CRC digest memo, if loaded.

    Domain callers clear cold-read memos through here so they never import
    the file backend module. Only clears when already in sys.modules:
    a cold clear must not pull the backend in just to empty an empty memo.
    """
    import sys

    module = sys.modules.get("rebrew.metadata.files")
    if module is not None:
        module.clear_digest_stat_memo()


def clear_store_parsed_members() -> None:
    """Drop TOML backend parsed-member memo if loaded (see digest memo)."""
    import sys

    m = sys.modules.get("rebrew.metadata.files")
    if m is not None:
        f = getattr(m, "clear_parsed_members", None)
        if f is not None:
            f()


def digest_sidecar_path(path: Path) -> Path:
    """Digest sidecar beside *path*; delegates to the loaded TOML backend."""
    import sys

    module = sys.modules.get("rebrew.metadata.files")
    if module is not None:
        return module.digest_sidecar_file(path)
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.digest.json"
