"""Coordinated metadata and source-file edits with failure rollback."""

from contextlib import ExitStack, contextmanager
from stat import S_ISLNK, S_ISREG
lazy import hashlib
lazy import json
lazy import logging
lazy import os
lazy import tempfile
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path

lazy from rebrew.metadata.locking import file_transaction
lazy from rebrew.metadata.storage import (
    managed_metadata_filenames,
    metadata_store,
    pin_metadata_stores,
    toml_fragment_paths,
)
lazy from rebrew.source.discovery import fold_suffix, is_folded_suffix
lazy from rebrew.utils import (
    atomic_write_bytes,
    fsync_path,
    path_identity,
    publish_new_file,
    resolved_path,
    sha256_file,
    unlink_readonly,
)

_DISCOVERY_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")
_DISCOVERY_SUFFIXES_SET = frozenset(_DISCOVERY_SUFFIXES)


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except OSError:
        return None


def _has_discovery_suffix(name: str) -> bool:
    if not name:
        return False
    if name[0] == ".":
        return is_folded_suffix(Path(name), *_DISCOVERY_SUFFIXES)
    dot = name.rfind(".")
    if dot <= 0:
        return False
    suffix = name[dot:]
    if suffix in _DISCOVERY_SUFFIXES_SET:
        return True
    if suffix.isascii():
        return suffix.lower() in _DISCOVERY_SUFFIXES_SET
    return is_folded_suffix(Path(name), *_DISCOVERY_SUFFIXES)


def _classify_discovery_entry(entry: os.DirEntry[str], name: str) -> int:
    """Return 1 for a non-symlink directory, 2 for a matching source file, else 0."""
    try:
        if entry.is_dir(follow_symlinks=False):
            return 1
        if _has_discovery_suffix(name) and entry.is_file(follow_symlinks=True):
            return 2
    except OSError:
        return 0
    return 0


def _discover_source_names(root: Path) -> list[str]:
    names: list[str] = []
    sep = os.sep
    stack: list[tuple[str | Path, str]] = [(root, "")]
    while stack:
        current, prefix = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    name = entry.name
                    kind = _classify_discovery_entry(entry, name)
                    if kind == 1:
                        stack.append((entry.path, f"{prefix}{name}{sep}"))
                    elif kind == 2:
                        names.append(f"{prefix}{name}")
        except OSError:
            continue
    names.sort()
    return names


def _unlink_one_name(
    name: Path, *, survivor: Path | None = None, survivor_mode: int | None = None
) -> None:
    """Unlink one hard-link name without widening a surviving name's mode.

    Windows DeleteFile refuses a read-only inode, and the read-only bit is
    per-inode: clearing it to drop *name* would also widen the surviving
    name sharing the inode (publish temp -> published path, rollback held
    -> restored path).  Drop the name, then put the survivor's mode back.
    With no survivor the plain read-only unlink suffices.
    """
    if survivor is None:
        unlink_readonly(name, missing_ok=True)
        return
    try:
        name.unlink(missing_ok=True)
    except PermissionError:
        mode = name.stat().st_mode
        if not mode & 0o200:
            Path(name).chmod(mode | 0o200)
        name.unlink(missing_ok=True)
        if survivor_mode is not None:
            Path(survivor).chmod(survivor_mode)


def path_identity_digest(path: Path) -> str:
    """Pin the spelling and every symlink traversed while resolving an input."""
    return json.dumps(path_identity(path), sort_keys=True)


def source_inputs(
    sources: list[Path], *, watched: list[Path] | None = None
) -> dict[str, str | None]:
    """Hash selected and read-only inputs alone."""
    result: dict[str, str | None] = {}
    for path in sorted({p.absolute() for p in [*sources, *(watched or [])]}):
        result["path-identity:" + str(path)] = path_identity_digest(path)
    # One resolve per path: sources recur across the digest and mode loops.
    # One stat per resolved source serves the digest gate and the mode
    # entry; is_file() + stat() per loop was three stats per source.
    resolved_sources = sorted({resolved_path(p) for p in sources})
    source_stats: dict[Path, os.stat_result | None] = {}
    for path in resolved_sources:
        try:
            source_stats[path] = path.stat()
        except OSError:
            source_stats[path] = None
    # Hoist the managed-name set out of the per-path loop: it is a constant
    # frozenset, so re-fetching/re-testing it per source was pure overhead.
    managed_names = managed_metadata_filenames()
    for path in sorted({*resolved_sources, *(resolved_path(p) for p in watched or [])}):
        stat = source_stats.get(path)
        if stat is None and path not in source_stats:
            try:
                stat = path.stat()
            except OSError:
                stat = None
        result[str(path)] = (
            metadata_store(path).digest()
            if path.name in managed_names
            else sha256_file(path, _st=stat)
            if stat is not None and S_ISREG(stat.st_mode)
            else None
        )
    for path in resolved_sources:
        stat = source_stats[path]
        result["source-mode:" + str(path)] = (
            oct(stat.st_mode & 0o777) if stat is not None and S_ISREG(stat.st_mode) else None
        )
    return result


def coordinated_inputs(
    directory: Path,
    sources: list[Path],
    *,
    watched: list[Path] | None = None,
    discovery_roots: list[Path] | None = None,
) -> dict[str, str | None]:
    """Hash selected and read-only inputs, source discovery sets, and metadata."""
    directory = directory.resolve()
    result = source_inputs(sources, watched=watched)
    for root in sorted({resolved_path(p) for p in discovery_roots or []}):
        if not root.is_dir():
            raise ValueError(f"source discovery root is missing: {root}")
        names = _discover_source_names(root)
        result["discovery:" + str(root)] = hashlib.sha256(
            json.dumps(names).encode("utf-8")
        ).hexdigest()
    project_root: Path | None = None
    for name in sorted(managed_metadata_filenames()):
        doc_path = directory / name
        store = metadata_store(doc_path)
        if name == "rebrew-functions.toml":
            project_root = store.root
        result[str(doc_path)] = store.digest()
    if project_root is None:
        project_root = metadata_store(directory / "rebrew-functions.toml").root
    config = project_root / "rebrew-project.toml"
    result["path-identity:" + str(config.absolute())] = path_identity_digest(config)
    try:
        config_stat = config.stat()
    except OSError:
        config_stat = None
    result[str(config)] = (
        sha256_file(config, _st=config_stat)
        if config_stat is not None and S_ISREG(config_stat.st_mode)
        else None
    )
    return result


class CoordinatedStage(dict[Path, Path]):
    """Staged originals and exclusively published source outputs."""

    def __init__(self, stage_paths: list[Path]) -> None:
        super().__init__()
        self.stage_paths = set(stage_paths)
        self.published: dict[Path, tuple[int, int, str, int]] = {}

    def publish(self, path: Path, content: bytes, *, mode: int | None = None) -> None:
        """Publish without replacing a file created by another writer."""
        path = path.absolute()
        if path not in self.stage_paths or path in self.published:
            raise ValueError(f"source output was not uniquely selected for publication: {path}")
        if mode is None:
            mode = self[path].stat().st_mode & 0o777 if path in self else 0o644
        fd, temporary = tempfile.mkstemp(prefix=".rebrew-publish-", dir=path.parent)
        temp = Path(temporary)
        try:
            # os.fdopen owns *fd* only once it succeeds; close it on a
            # construction failure or it leaks (finally below drops the name).
            try:
                output = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with output:
                output.write(content)
                output.flush()
                # os.fchmod is Unix-only; Windows has only the read-only bit,
                # which os.chmod by path expresses portably. Apply the mode
                # after close there so the published mode still holds on POSIX.
                if hasattr(os, "fchmod"):
                    os.fchmod(output.fileno(), mode)
                os.fsync(output.fileno())
            if not publish_new_file(temp, path):
                raise FileExistsError(f"output exists at {path}")
            if not hasattr(os, "fchmod"):
                # Publish while the temp is still writable, drop the temp
                # name, then apply the final mode to the published name:
                # applying a read-only mode first would make the temp name
                # undeletable on Windows (DeleteFile honors the bit).
                _unlink_one_name(temp, survivor=path, survivor_mode=mode)
                Path(path).chmod(mode)
            else:
                temp.unlink(missing_ok=True)
            # The directory entry is not durable until the parent is synced;
            # a loss here would drop a source the transaction references.
            fsync_path(path.parent)
            stat = path.lstat()
            self.published[path] = (
                stat.st_dev,
                stat.st_ino,
                hashlib.sha256(content).hexdigest(),
                stat.st_mode & 0o777,
            )
        finally:
            if path not in self.published:
                # Failure before linking completed: the temp is the only
                # name, so dropping it may widen its own mode freely.
                _unlink_one_name(temp)

    def is_unchanged_publication(self, path: Path) -> bool:
        """True only when the path still contains the inode and bytes we published."""
        expected = self.published.get(path)
        if expected is None:
            return False
        stat = _lstat_or_none(path)
        if stat is None or not S_ISREG(stat.st_mode):
            return False
        if (stat.st_dev, stat.st_ino, stat.st_mode & 0o777) != (
            expected[0],
            expected[1],
            expected[3],
        ):
            return False
        return sha256_file(path, _st=stat) == expected[2]

    def remove_publication(self, path: Path) -> None:
        """Quarantine the current path before checking whether it is ours."""
        expected = self.published.get(path)
        if expected is None:
            raise FileExistsError(f"output preserved at {path}")
        fd, name = tempfile.mkstemp(prefix=".rebrew-rollback-", dir=path.parent)
        os.close(fd)
        held = Path(name)
        try:
            Path(path).replace(held)
        except BaseException:
            held.unlink(missing_ok=True)
            raise
        try:
            stat = held.lstat()
            unchanged = (
                S_ISREG(stat.st_mode)
                and (stat.st_dev, stat.st_ino, stat.st_mode & 0o777)
                == (expected[0], expected[1], expected[3])
                and sha256_file(held, _st=stat) == expected[2]
            )
            if unchanged:
                _unlink_one_name(held)
                return
            # *held* is verified a regular non-symlink above. On a
            # hardlink-less filesystem the exclusive copy republishes the
            # same bytes under the name it just vacated.
            if not publish_new_file(held, path):
                raise FileExistsError(
                    f"concurrent output retained at {held}; output exists at {path}"
                )
            _unlink_one_name(held, survivor=path, survivor_mode=stat.st_mode & 0o777)
            raise FileExistsError(f"concurrent output preserved at {path}")
        except BaseException:
            if _lstat_or_none(held) is not None:
                logging.getLogger(__name__).warning("rollback retained output at %s", held)
            raise


@contextmanager
def coordinated_transaction(
    directory: Path,
    sources: list[Path],
    *,
    expected_inputs: dict[str, str | None],
    stage: list[Path] | None = None,
    watched: list[Path] | None = None,
    discovery_roots: list[Path] | None = None,
    validate: Callable[[], None] | None = None,
    validate_after: Callable[[], None] | None = None,
    allow_unconfigured: bool = False,
    extra_suffixes: frozenset[str] = frozenset(),
) -> Generator[CoordinatedStage]:
    """Lock stores, stage existing sources and restore inputs on exceptions.

    Concurrent replacements are retained for reconciliation. This does not
    provide crash recovery or isolate editors with open file handles.

    Sources must be explicitly selected inside the project; include the output
    path even when absent. ``stage`` selects which reviewed sources are moved
    aside (defaults to all). ``watched`` hashes additional read-only files;
    ``discovery_roots`` also fingerprints discovered C/C++ path names. The
    caller publishes outputs using the yielded mapping's ``publish`` method;
    staged originals remain available through its original-to-backup mapping.
    ``allow_unconfigured`` admits a config-less project and callers must guard
    config creation themselves. ``extra_suffixes`` admits named additional file
    kinds needed by the calling operation.
    Metadata writes must use their normal owner APIs. SQL backends use a shared
    transaction; TOML fragments are journaled byte-for-byte while the store locks
    are held.
    """
    directory = directory.resolve()
    if any(".." in p.parts for p in sources):
        raise ValueError("source paths must not contain parent traversal")
    paths = sorted({p.absolute() for p in sources})
    stage_paths = sorted({p.absolute() for p in (stage if stage is not None else sources)})
    if not set(stage_paths) <= set(paths):
        raise ValueError("staged files must be included in selected source inputs")
    managed_names = managed_metadata_filenames()
    base = [directory / name for name in sorted(managed_names)]
    project_root = metadata_store(base[0]).root
    # Resolve each watched path once: the filter and the value both need
    # it, and the comprehension otherwise stats the same path twice.
    store_paths = sorted(
        {
            *base,
            *(
                resolved
                for p in watched or []
                if p.name in managed_names
                for resolved in (p.resolve(),)
                if resolved.is_relative_to(project_root)
            ),
        }
    )
    stores = [metadata_store(path) for path in store_paths]
    # ``fold_suffix`` (NFC + casefold), not plain ``lower()``: an NFD suffix
    # from a decomposing volume must match the NFC ``extra_suffixes`` the
    # caller configured, as discovery already folds it.
    admitted = (
        _DISCOVERY_SUFFIXES_SET | {fold_suffix(suffix) for suffix in extra_suffixes}
        if extra_suffixes
        else _DISCOVERY_SUFFIXES_SET
    )
    # One memoized resolve per path: the containment check here and the
    # staged-key lookups below share the same resolved spelling.
    resolved_paths: dict[Path, Path] = {path: resolved_path(path) for path in paths}
    for path in paths:
        if fold_suffix(path.suffix) not in admitted:
            raise ValueError(f"only C/C++ source files can be staged: {path}")
        st = _lstat_or_none(path)
        if (st is not None and S_ISLNK(st.st_mode)) or not resolved_paths[path].is_relative_to(
            project_root
        ):
            raise ValueError(f"source must be a non-symlink inside the project: {path}")
        if st is not None and not S_ISREG(st.st_mode):
            raise ValueError(f"source is not a regular file: {path}")
    if any(store.name != stores[0].name for store in stores) or stores[0].name not in {
        "toml",
        "sqlite",
        "pgsql",
    }:
        raise ValueError("coordinated edits require one supported metadata backend")
    if not allow_unconfigured and not (project_root / "rebrew-project.toml").is_file():
        raise ValueError("coordinated edits require a project configuration")
    staged = CoordinatedStage(stage_paths)
    absent: set[Path] = set()
    original: dict[Path, tuple[bytes, int]] = {}
    snapshotted = False
    # Keep the project lock until after database commit or source restoration.
    with file_transaction(project_root, "rebrew-project.toml"):
        current_stores = [metadata_store(path) for path in store_paths]
        if any(
            a.name != b.name or a.root != b.root
            for a, b in zip(stores, current_stores, strict=True)
        ):
            raise ValueError("metadata backend changed; review a new plan")
        try:
            with ExitStack() as locks:
                locks.enter_context(pin_metadata_stores(stores))
                for store in stores:
                    locks.enter_context(store.transaction())
                if (
                    coordinated_inputs(
                        directory, paths, watched=watched, discovery_roots=discovery_roots
                    )
                    != expected_inputs
                ):
                    raise ValueError("coordinated inputs changed; review a new plan")
                if validate is not None:
                    validate()
                if stores[0].name == "toml":
                    for store in stores:
                        for path in toml_fragment_paths(store):
                            frag_stat = path.lstat()
                            if S_ISLNK(frag_stat.st_mode):
                                raise ValueError(f"metadata fragment is a symlink: {path}")
                            original[path] = (path.read_bytes(), frag_stat.st_mode & 0o777)
                snapshotted = True
                # Resolved spellings key expected_inputs; reuse the resolves
                # above and the same key after the yield.
                resolved_keys = {path: str(resolved_paths[path]) for path in stage_paths}
                for path in stage_paths:
                    key = resolved_keys[path]
                    expected = expected_inputs.get(key)
                    expected_mode = expected_inputs.get("source-mode:" + key)
                    if expected is None:
                        if _lstat_or_none(path) is not None:
                            raise FileExistsError(
                                f"unreviewed source appeared during staging: {path}"
                            )
                        absent.add(path)
                        continue
                    live_check = _lstat_or_none(path)
                    if live_check is None or not S_ISREG(live_check.st_mode):
                        raise ValueError(f"source changed or disappeared during staging: {path}")
                    fd, name = tempfile.mkstemp(prefix=".rebrew-stage-", dir=path.parent)
                    os.close(fd)
                    backup = Path(name)
                    try:
                        with path.open("rb") as original_file:
                            original_stat = os.fstat(original_file.fileno())
                            staged_digest = hashlib.file_digest(original_file, "sha256").hexdigest()
                            live = path.lstat()
                            if (
                                staged_digest != expected
                                or not os.path.samestat(original_stat, live)
                                or live.st_mtime_ns != original_stat.st_mtime_ns
                                or live.st_ctime_ns != original_stat.st_ctime_ns
                                or oct(live.st_mode & 0o777) != expected_mode
                            ):
                                raise ValueError(f"source changed during staging: {path}")
                            Path(path).replace(backup)
                    except BaseException:
                        _unlink_one_name(backup)
                        raise
                    staged[path] = backup
                    backup_stat = _lstat_or_none(backup)
                    if (
                        backup_stat is None
                        or not S_ISREG(backup_stat.st_mode)
                        or not os.path.samestat(original_stat, backup_stat)
                        or oct(backup_stat.st_mode & 0o777) != expected_mode
                        or sha256_file(backup, _st=backup_stat) != expected
                    ):
                        raise ValueError(f"source changed during staging; edit preserved: {path}")
                for path in stage_paths:
                    if _lstat_or_none(path) is not None:
                        raise FileExistsError(
                            f"source reappeared during staging; edit preserved: {path}"
                        )
                yield staged
                if validate_after is not None:
                    validate_after()
                for path, backup in staged.items():
                    key = resolved_keys[path]
                    backup_stat = _lstat_or_none(backup)
                    if (
                        backup_stat is None
                        or not S_ISREG(backup_stat.st_mode)
                        or oct(backup_stat.st_mode & 0o777)
                        != expected_inputs.get("source-mode:" + key)
                        or sha256_file(backup, _st=backup_stat) != expected_inputs.get(key)
                    ):
                        raise ValueError(f"staged original changed during edit: {path}")
                for path in stage_paths:
                    if path in staged.published:
                        if not staged.is_unchanged_publication(path):
                            raise ValueError(
                                f"published source changed during edit; edit preserved: {path}"
                            )
                    elif _lstat_or_none(path) is not None:
                        raise FileExistsError(
                            f"source reappeared during edit; edit preserved: {path}"
                        )
                for path in set(paths) - set(stage_paths):
                    key = str(resolved_paths[path])
                    try:
                        ro_stat = path.stat()
                    except OSError:
                        ro_stat = None
                    if ro_stat is not None and S_ISREG(ro_stat.st_mode):
                        source_mode: str | None = oct(ro_stat.st_mode & 0o777)
                        if source_mode != expected_inputs.get("source-mode:" + key):
                            raise ValueError(f"read-only source changed during edit: {path}")
                        digest: str | None = sha256_file(path, _st=ro_stat)
                    else:
                        if expected_inputs.get("source-mode:" + key) is not None:
                            raise ValueError(f"read-only source changed during edit: {path}")
                        digest = None
                    if digest != expected_inputs.get(key):
                        raise ValueError(f"read-only source changed during edit: {path}")
        except BaseException as original_error:
            failures: list[BaseException] = []
            if stores[0].name == "toml" and snapshotted:
                current = {path for store in stores for path in toml_fragment_paths(store)}
                for path in current - original.keys():
                    try:
                        unlink_readonly(path)
                    except OSError as exc:
                        failures.append(exc)
                for path, (content, mode) in original.items():
                    try:
                        atomic_write_bytes(path, content, mode=mode)
                    except OSError as exc:
                        failures.append(exc)
            for path in stage_paths:
                try:
                    if path not in staged and path not in staged.published:
                        continue
                    if _lstat_or_none(path) is not None:
                        try:
                            staged.remove_publication(path)
                        except OSError as exc:
                            detail = (
                                f"; staged original retained at {staged[path]}"
                                if path in staged
                                else ""
                            )
                            failures.append(FileExistsError(f"{exc}{detail}"))
                            continue
                    if path in staged:
                        # Staged backups are regular files (mkstemp + replace
                        # of a checked regular source). publish_new_file
                        # falls back to an exclusive copy where the volume
                        # has no hard links; a lost race keeps the backup.
                        backup_path = staged[path]
                        if not publish_new_file(backup_path, path):
                            raise FileExistsError(f"output exists at {path}")
                        _unlink_one_name(
                            backup_path,
                            survivor=path,
                            survivor_mode=backup_path.stat().st_mode & 0o777,
                        )
                except OSError as exc:
                    failures.append(exc)
            if failures:
                raise BaseExceptionGroup(
                    "coordinated edit and rollback failed", [original_error, *failures]
                ) from original_error
            raise
        else:
            for backup in staged.values():
                try:
                    _unlink_one_name(backup)
                except OSError:
                    logging.getLogger(__name__).warning("could not remove staged backup %s", backup)
