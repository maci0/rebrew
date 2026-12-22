"""Persistent whole-image reference scans.

``scan_references`` with no filter depends only on the image bytes, the
section layout and this package's classifier, yet disassembles every code
section. Inside a command scope (:func:`~rebrew.formats.binary_loader.cache_pe_layouts`)
its PE result is kept under ``$XDG_CACHE_HOME/rebrew/pe-xrefs/``, one
checksummed entry per binary path, like the PE layout and import caches.
"""

from __future__ import annotations

import threading
from pathlib import Path
lazy import contextlib
lazy import hashlib
lazy import importlib.metadata
lazy import os

lazy import msgspec

lazy from rebrew.formats.binary_loader import persistent_pe_caches
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import atomic_write_bytes, resolved_path, xdg_cache_home

#: Entry size bound; the scan of a larger image is not stored. A 3 MB PE with
#: 110k references takes 1 MB.
_ENTRY_LIMIT = 64 << 20
#: Kinds, source addresses and target addresses, one item per reference.
type XrefColumns = tuple[list[str], list[int], list[int]]

_source_digest: str | None = None
_source_digest_lock = threading.Lock()


def _source_identity() -> str:
    """Digest of the scanner's source: a development install keeps one release."""
    global _source_digest
    with _source_digest_lock:
        if _source_digest is None:
            digest = hashlib.sha256()
            for name in ("analysis.py", "xref_cache.py"):
                digest.update(Path(__file__).with_name(name).read_bytes())
            _source_digest = digest.hexdigest()
        return _source_digest


def xref_entry(
    info: BinaryInfo, slots: frozenset[int], *, include_indexed: bool = False
) -> tuple[Path, list[str]] | None:
    """Cache entry and key for the unfiltered scan of *info*, or None when it is not kept.

    *slots* are the import slots the scan reads from the file on disk; they
    join the key because *info* may hold other bytes. The scan with indexed
    displacements has an entry of its own.
    """
    if info.format != "pe" or not persistent_pe_caches():
        return None
    from rebrew import __version__

    try:
        capstone_version = importlib.metadata.version("capstone")
        source = _source_identity()
        cache_home = xdg_cache_home()
    except OSError, importlib.metadata.PackageNotFoundError:
        return None
    layout = msgspec.json.encode([info.arch, list(info.sections.values()), sorted(slots)])
    name = hashlib.sha256(os.fsencode(resolved_path(info.path))).hexdigest()
    name += ".indexed.cache" if include_indexed else ".cache"
    key = [
        hashlib.sha256(info.data).hexdigest(),
        hashlib.sha256(layout).hexdigest(),
        capstone_version,
        __version__,
        source,
    ]
    return cache_home / "rebrew" / "pe-xrefs" / name, key


def read_xrefs(entry: Path, key: list[str]) -> XrefColumns | None:
    """Reference columns from a complete, checksummed entry for *key*, else None."""
    try:
        with entry.open("rb") as stream:
            blob = stream.read(_ENTRY_LIMIT + 1)
        if len(blob) > _ENTRY_LIMIT or blob[:32] != hashlib.sha256(blob[32:]).digest():
            return None
        stored_key, kinds, sources, targets = msgspec.msgpack.decode(
            memoryview(blob)[32:], type=tuple[list[str], list[str], list[int], list[int]]
        )
    except OSError, ValueError:
        return None
    if stored_key != key or not len(kinds) == len(sources) == len(targets):
        return None
    return kinds, sources, targets


def store_xrefs(entry: Path, key: list[str], columns: XrefColumns) -> None:
    """Persist *columns* under *key*; a failed write only costs the next process a scan."""
    payload = msgspec.msgpack.encode((key, *columns))
    if len(payload) + 32 <= _ENTRY_LIMIT:
        with contextlib.suppress(OSError):
            atomic_write_bytes(
                entry, hashlib.sha256(payload).digest() + payload, mode=0o600, durable=False
            )
