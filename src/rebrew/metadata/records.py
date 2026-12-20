"""Record boundaries of a logical metadata document, shared by every backend."""

lazy from collections.abc import Iterator
lazy from pathlib import Path
lazy from typing import Any

from rebrew.errors import RebrewError

DATABASE_FILENAME = "rebrew-metadata.sqlite3"


class MetadataStorageError(RebrewError, ValueError):
    """Raised when a metadata database is unusable or violates its schema."""


class MetadataUnavailableError(MetadataStorageError):
    """Raised when a metadata backend is transiently unavailable."""


def resolve_contained_dir(
    resolved_root: Path,
    rel: str,
    dir_cache: dict[str, tuple[Path, bool]],
    error_message: str,
) -> tuple[Path, bool]:
    """Resolve a relative directory under *resolved_root*, caching per component.

    Returns ``(path, exists)``; a missing directory has no symlinks under it,
    and a non-symlink child of an already-contained directory stays contained
    without re-checking. Raises :class:`MetadataStorageError` when a symlink
    (or an un-stat-able path) resolves outside *resolved_root*.
    """
    import stat as stat_mod

    from rebrew.utils import resolved_path

    cached = dir_cache.get(rel)
    if cached is not None:
        return cached
    parent_rel, sep, name = rel.rpartition("/")
    parent, parent_exists = (
        resolve_contained_dir(resolved_root, parent_rel, dir_cache, error_message)
        if sep
        else (resolved_root, True)
    )
    candidate = parent / name
    if not parent_exists:
        entry = (candidate, False)
    else:
        try:
            lst = candidate.lstat()
        except FileNotFoundError:
            entry = (candidate, False)
        except OSError:
            resolved = resolved_path(candidate)
            if not resolved.is_relative_to(resolved_root):
                raise MetadataStorageError(error_message) from None
            entry = (resolved, True)
        else:
            if stat_mod.S_ISLNK(lst.st_mode):
                resolved = resolved_path(candidate)
                if not resolved.is_relative_to(resolved_root):
                    raise MetadataStorageError(error_message)
                entry = (resolved, True)
            else:
                entry = (candidate, True)
    dir_cache[rel] = entry
    return entry


def check_contained_leaf(resolved_root: Path, parent: Path, name: str, error_message: str) -> None:
    """Raise :class:`MetadataStorageError` when *parent / name* escapes *resolved_root*."""
    import stat as stat_mod

    from rebrew.utils import resolved_path

    candidate = parent / name
    try:
        lst = candidate.lstat()
    except FileNotFoundError:
        return
    except OSError:
        if not resolved_path(candidate).is_relative_to(resolved_root):
            raise MetadataStorageError(error_message) from None
        return
    if stat_mod.S_ISLNK(lst.st_mode) and not resolved_path(candidate).is_relative_to(resolved_root):
        raise MetadataStorageError(error_message)


_RECORD_DEPTHS: dict[str, dict[str, int]] = {
    "rebrew-source.toml": {"definitions": 4, "files": 3},
    "rebrew-types.toml": {"types": 3},
}


def metadata_records(doc: Any, path: Path) -> Iterator[tuple[tuple[str, ...], Any]]:
    """Walk record boundaries, keeping shared schema containers separate from records."""
    name = path.name
    depths = _RECORD_DEPTHS.get(name)
    is_functions = name == "rebrew-functions.toml"

    def walk(
        value: Any, keys: tuple[str, ...], depth: int
    ) -> Iterator[tuple[tuple[str, ...], Any]]:
        if len(keys) == depth:
            yield keys, value
        elif not isinstance(value, dict):
            raise MetadataStorageError(
                f"{name}: expected a table at {'.'.join(keys)}, got {type(value).__name__}"
            )
        else:
            for key, child in value.items():
                yield from walk(child, (*keys, key), depth)

    if not isinstance(doc, dict):
        raise MetadataStorageError(f"{name}: expected a table, got {type(doc).__name__}")
    if depths is None and not is_functions:
        for key, value in doc.items():
            if key != "format":
                yield (key,), value
        return
    for key, value in doc.items():
        if key == "source" and is_functions:
            if not isinstance(value, dict):
                raise MetadataStorageError(
                    f"{name}: expected a table at source, got {type(value).__name__}"
                )
            for kind, records in value.items():
                yield from walk(records, (key, kind), 5 if kind == "definitions" else 4)
        elif key != "format":
            depth = depths.get(key, 1) if depths is not None else 1
            if depth == 1:
                yield (key,), value
            else:
                yield from walk(value, (key,), depth)
