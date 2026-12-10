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
        else:
            for key, child in value.items():
                yield from walk(child, (*keys, key), depth)

    for key, value in doc.items():
        if key == "source" and is_functions:
            for kind, records in value.items():
                yield from walk(records, (key, kind), 5 if kind == "definitions" else 4)
        elif key != "format":
            depth = depths.get(key, 1) if depths is not None else 1
            if depth == 1:
                yield (key,), value
            else:
                yield from walk(value, (key,), depth)
