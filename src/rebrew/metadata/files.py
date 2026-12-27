"""Discovery and ownership-preserving edits for metadata TOML drop-in directories."""

import contextlib
import logging
lazy import hashlib
lazy import json
lazy import os
lazy import time
lazy import tomllib
lazy import zlib
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path
lazy from typing import Any, cast

lazy import tomlkit
lazy from tomlkit import TOMLDocument
lazy from tomlkit.exceptions import InternalParserError, ParseError

from rebrew.utils import BoundedLRU
lazy from rebrew.metadata import rendered_toml
lazy from rebrew.metadata.lazydoc import loads as lazydoc_loads
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render, segment_records, split_records
lazy from rebrew.metadata.locking import file_transaction, project_transaction
lazy from rebrew.metadata.records import metadata_records
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_locked,
    clone_plain,
    is_racy_stat,
    read_toml_text,
    unlink_readonly,
)
lazy from rebrew.utils import load_toml_for_write_strict as load_toml_for_write_strict
lazy from rebrew.utils import sha256_file as sha256_file

logger = logging.getLogger(__name__)

#: Stat-keyed CRC digest memo for :func:`metadata_cache_digest`. Lives here,
#: beside its only writer; :mod:`rebrew.metadata.document` clears it through
#: :func:`clear_digest_stat_memo` instead of importing this backend module.
#: ``BoundedLRU`` carries its own lock, so no separate lock guards it.
DIGEST_STAT_MEMO: BoundedLRU[tuple[str, tuple[tuple[str, int, int, int, int], ...]], str] = (
    BoundedLRU(64)
)


def clear_digest_stat_memo() -> None:
    """Drop every memoized cache digest (see :data:`DIGEST_STAT_MEMO`)."""
    DIGEST_STAT_MEMO.clear()


#: The four managed metadata collections, one main TOML plus its ``.d`` drop-ins.
METADATA_FILENAMES = frozenset(
    {
        "rebrew-functions.toml",
        "rebrew-data.toml",
        "rebrew-types.toml",
        "rebrew-libraries.toml",
    }
)


def _dropins_dir(path: Path) -> str:
    """Return ``path.with_suffix('.d')`` as a string without Path segment rebuilds."""
    raw = os.fspath(path)
    if raw.endswith(".toml"):
        return raw[:-5] + ".d"
    return os.fspath(path.with_suffix(".d"))


def _crc64_file(path: Path) -> str:
    """Fast 64-bit dual-stream CRC32 + length content token for a single file."""
    crc32 = zlib.crc32
    c0 = 0
    c1 = 0
    total = 0
    idx = 0
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            if idx & 1:
                c1 = crc32(chunk, c1)
            else:
                c0 = crc32(chunk, c0)
            total += len(chunk)
            idx += 1
    return f"crc64:{c0:08x}{c1:08x}:{total:x}"


def metadata_paths(path: Path) -> tuple[Path, ...]:
    """Return the optional main TOML followed by direct, sorted ``.d/*.toml`` files.

    ``scandir`` entries answer ``is_file`` from the directory record on most
    filesystems, so listing a sharded store costs no per-member stat; this
    runs on every cached metadata read.
    """
    try:
        path.stat()
    except FileNotFoundError:
        paths: list[Path] = []
    else:
        paths = [path]
    try:
        with os.scandir(_dropins_dir(path)) as entries:
            members = sorted(
                (
                    Path(entry.path)
                    for entry in entries
                    if entry.name.casefold().endswith(".toml")
                    and len(entry.name) > len(".toml")
                    and entry.is_file()
                ),
                key=lambda member: member.name,
            )
    except FileNotFoundError, NotADirectoryError:
        members = []
    paths.extend(members)
    return tuple(paths)


def metadata_fingerprint(
    path: Path,
) -> tuple[tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str], ...]:
    """Identify all input files, including additions, removals and atomic replacements.

    Stats each input exactly once: the main file, then every direct `.d/*.toml`.
    ``metadata_paths`` would stat the main file again and stat every fragment
    once just to answer ``is_file``, and this runs on every cached metadata read.
    """

    def _fingerprint_entry(
        label: str, target: Path, st: os.stat_result
    ) -> tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str]:
        entry: tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str] = (
            label,
            st.st_mtime_ns,
            st.st_ctime_ns,
            st.st_size,
            st.st_ino,
        )
        if is_racy_stat(st.st_mtime_ns):
            try:
                entry = (*entry, _crc64_file(target))
            except OSError as exc:
                logger.debug("metadata fingerprint: cannot hash %s: %s", label, exc)
                entry = (*entry, "unreadable")
        return entry

    result: list[tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str]] = []
    try:
        stat = path.stat()
    except FileNotFoundError:
        pass
    else:
        result.append(_fingerprint_entry(os.fspath(path), path, stat))
    try:
        with os.scandir(_dropins_dir(path)) as entries:
            members = sorted(
                (
                    entry
                    for entry in entries
                    if entry.name.casefold().endswith(".toml") and entry.is_file()
                ),
                key=lambda entry: entry.name,
            )
            for entry in members:
                try:
                    stat = entry.stat()
                except FileNotFoundError:
                    continue
                result.append(_fingerprint_entry(entry.path, Path(entry.path), stat))
    except FileNotFoundError, NotADirectoryError:
        pass
    return tuple(result)


def metadata_bytes(path: Path) -> bytes | None:
    """Snapshot a store; preserve the original byte digest for a single main file."""
    paths = metadata_paths(path)
    if not paths:
        return None
    if paths == (path,):
        return path.read_bytes()
    chunks = [b"rebrew metadata collection\0"]
    for member in paths:
        name, content = (
            member.relative_to(path.parent).as_posix().encode("utf-8", errors="surrogateescape"),
            member.read_bytes(),
        )
        for part in (name, content):
            chunks.extend((str(len(part)).encode(), b":", part))
    return b"".join(chunks)


def _hash_collection(path: Path, factory: Callable[[], Any]) -> str | None:
    """Hash a metadata collection (single file or sharded .d/) using *factory*."""
    paths = metadata_paths(path)
    if not paths:
        return None
    if paths == (path,):
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, factory).hexdigest()
    # Same byte stream as metadata_bytes(), hashed per fragment so a sharded
    # store is never joined in memory for a digest.
    digest = factory()
    digest.update(b"rebrew metadata collection\0")
    for member in paths:
        name = member.relative_to(path.parent).as_posix().encode("utf-8", errors="surrogateescape")
        digest.update(str(len(name)).encode())
        digest.update(b":")
        digest.update(name)
        size = member.stat().st_size
        digest.update(str(size).encode())
        digest.update(b":")
        with member.open("rb") as fh:
            while chunk := fh.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()


def metadata_digest(path: Path) -> str | None:
    """Hash every file and its name; ``None`` means the whole store is absent."""
    return _hash_collection(path, hashlib.sha256)


_DIGEST_SIDECAR_VERSION = 1
_DIGEST_SIDECAR_MIN_BYTES = 64 * 1024
_DIGEST_RACY_MARGIN_NS = 2_000_000_000


def _crc64_collection_paths(path: Path, paths: tuple[Path, ...]) -> str:
    """Fast 64-bit dual-stream CRC32 + length token for pre-resolved *paths*."""
    if paths == (path,):
        return _crc64_file(path)
    crc32 = zlib.crc32
    c0 = 0
    c1 = 0
    total = 0
    idx = 0
    header = b"rebrew metadata collection\0"
    c0 = crc32(header, c0)
    total += len(header)
    for member in paths:
        name = member.relative_to(path.parent).as_posix().encode("utf-8", errors="surrogateescape")
        size = member.stat().st_size
        framing = f"{len(name)}:".encode() + name + f"{size}:".encode()
        c0 = crc32(framing, c0)
        total += len(framing)
        with member.open("rb") as fh:
            while chunk := fh.read(1024 * 1024):
                if idx & 1:
                    c1 = crc32(chunk, c1)
                else:
                    c0 = crc32(chunk, c0)
                total += len(chunk)
                idx += 1
    return f"crc64:{c0:08x}{c1:08x}:{total:x}"


def digest_sidecar_file(path: Path) -> Path:
    """CRC digest sidecar beside *path* (single owner of the sidecar layout)."""
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.digest.json"


def metadata_cache_digest(path: Path) -> str | None:
    """Fast internal content token for cache/sidecar validation (dual-stream CRC32 + length).

    Public :func:`metadata_digest` stays SHA-256; cache layers only need a
    fast change token paired with the stat fingerprint to detect same-stat
    rewrites of an aged store.  When every member's ``mtime`` and ``ctime``
    are strictly older than the 2s racy window and match the recorded stat
    tuple in ``.rebrew/metadata-doc/<name>.digest.json`` (written strictly
    after the store settled), the cached token is returned without reading
    the store bytes.
    """
    paths = metadata_paths(path)
    if not paths:
        return None
    stat_rows: list[tuple[str, int, int, int, int]] = []
    total_size = 0
    max_ts = 0
    for member in paths:
        st = member.stat()
        rel = member.name if member == path else member.relative_to(path.parent).as_posix()
        stat_rows.append((rel, st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino))
        total_size += st.st_size
        max_ts = max(max_ts, st.st_mtime_ns)
        max_ts = max(max_ts, st.st_ctime_ns)
    # Wall age alone certifies a same-tick rewrite after a forward
    # NTP/manual step (+1h ages a fresh stamp past the margin); the
    # monotonic anchor in ``is_racy_stat`` keeps post-step stamps racy.
    racy_clean = max_ts < time.time_ns() - _DIGEST_RACY_MARGIN_NS and not is_racy_stat(max_ts)
    memo_key = (os.fspath(path), tuple(stat_rows))
    if racy_clean:
        cached = DIGEST_STAT_MEMO.get(memo_key)
        if cached is not None:
            return cached
        if total_size >= _DIGEST_SIDECAR_MIN_BYTES:
            sidecar = digest_sidecar_file(path)
            try:
                sc_stat = sidecar.stat()
                if sc_stat.st_mtime_ns >= max_ts + _DIGEST_RACY_MARGIN_NS:
                    payload = json.loads(sidecar.read_bytes())
                    if (
                        isinstance(payload, dict)
                        and payload.get("version") == _DIGEST_SIDECAR_VERSION
                        and payload.get("stat") == [list(row) for row in stat_rows]
                        and isinstance(payload.get("digest"), str)
                    ):
                        digest = payload["digest"]
                        DIGEST_STAT_MEMO.put(memo_key, digest)
                        return digest
            except (OSError, ValueError) as exc:
                # A corrupt or unreadable sidecar is only a digest miss (the
                # CRC below recomputes it), but say which sidecar and why so
                # a permission problem is not mistaken for corruption.
                logger.debug(
                    "metadata digest sidecar %s unreadable (%s); recomputing", sidecar, exc
                )
    digest = _crc64_collection_paths(path, paths)
    if racy_clean:
        DIGEST_STAT_MEMO.put(memo_key, digest)
        if total_size >= _DIGEST_SIDECAR_MIN_BYTES:
            sidecar = digest_sidecar_file(path)
            try:
                encoded = json.dumps(
                    {
                        "version": _DIGEST_SIDECAR_VERSION,
                        "stat": [list(row) for row in stat_rows],
                        "digest": digest,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                atomic_write_bytes(sidecar, encoded, durable=False)
            except OSError as exc:
                logger.debug("metadata digest sidecar write skipped for %s: %s", sidecar, exc)
    return digest


def _set_record(doc: Any, keys: tuple[str, ...], value: Any, *, clone: bool = True) -> None:
    if not keys:
        raise ValueError("metadata record key path must not be empty")
    if keys[0] == "source":
        source = doc.setdefault("source", {})
        source.setdefault("definitions", {})
        source.setdefault("files", {})
    parent = doc
    for key in keys[:-1]:
        parent = parent.setdefault(key, tomlkit.table() if isinstance(parent, TOMLDocument) else {})
    parent[keys[-1]] = clone_plain(value) if clone else value


def _delete_record(doc: Any, keys: tuple[str, ...]) -> None:
    if not keys:
        raise ValueError("metadata record key path must not be empty")
    parent = doc
    for key in keys[:-1]:
        parent = parent[key]
    del parent[keys[-1]]
    # Keep required schema containers; remove empty identity containers.
    # ``depth`` counts key components: ``keys[: depth - 1]`` walks to the
    # container and ``keys[depth - 1]`` names its child.
    for depth in range(len(keys) - 1, 2 if keys[0] == "source" else 1, -1):
        parent = doc
        for key in keys[: depth - 1]:
            parent = parent[key]
        if not parent[keys[depth - 1]]:
            del parent[keys[depth - 1]]


_PARSED_MEMBERS_MAX = 8
_PARSED_MEMBERS: BoundedLRU[tuple[Path, tuple[int, int, int, int], str], dict[str, Any]] = (
    BoundedLRU(_PARSED_MEMBERS_MAX)
)


def clear_parsed_members() -> None:
    """Drop every retained parsed TOML member; the next load re-parses."""
    from rebrew.metadata.lazydoc import clear_caches as clear_lazydoc_caches

    _PARSED_MEMBERS.clear()
    clear_lazydoc_caches()


def _load_member(path: Path, raw: bytes | None = None) -> dict[str, Any]:
    """Parse one metadata TOML file through :func:`rendered_toml.loads`."""
    if raw is None:
        return rendered_toml.loads(read_toml_text(path))
    # utf-8-sig strips a BOM, matching read_toml_text, without the codec wrapper overhead.
    text = raw[3:].decode("utf-8") if raw.startswith(b"\xef\xbb\xbf") else raw.decode("utf-8")
    return rendered_toml.loads(text)


def _parsed_member(
    path: Path, fingerprint: tuple[int, int, int, int], *, clone: bool = True
) -> dict[str, Any]:
    """Reuse parsed input; callers always receive owned copies.

    When ``clone=False`` misses the cache, return the freshly parsed document
    directly without caching or cloning it (avoids a full ``clone_plain`` on
    one-shot read-only lint passes while preserving non-aliasing).
    """
    # A same-size rewrite in one stat tick, or one restoring mtime, keeps the
    # fingerprint, so hash the content on every read. Hash the parsed bytes:
    # a second read would race the key against the parse.
    try:
        raw = path.read_bytes()
    except OSError as exc:
        logger.debug(
            "metadata member %s unreadable (%s); treating as unreadable in cache key", path, exc
        )
        raw = None
    if not clone:
        with _PARSED_MEMBERS.lock:
            has_entries = bool(_PARSED_MEMBERS._cache)
        if not has_entries:
            return _load_member(path, raw)
    content = hashlib.blake2b(raw, digest_size=16).hexdigest() if raw is not None else "unreadable"
    key = (path, fingerprint, content)
    cached = _PARSED_MEMBERS.get(key)
    if cached is not None:
        # Clone under the cache lock: clone_plain walks the retained
        # document, and a peer clone/replace on the same retained entry
        # must not interleave with that walk (a LazyDocument retained
        # here would otherwise be parsed/deepcopied concurrently).
        with _PARSED_MEMBERS.lock:
            return cast("dict[str, Any]", clone_plain(cached))
    document = _load_member(path, raw)
    if not clone:
        return document
    retained = _PARSED_MEMBERS.replace_where(key, document, lambda k: k[0] == path)
    # Copy under the same lock as the get-hit path above: ``replace_where``
    # returns ours or a concurrent winner's, and cloning must not walk a
    # retained document a peer is cloning or replacing.
    with _PARSED_MEMBERS.lock:
        return cast("dict[str, Any]", clone_plain(retained))


def _load_roundtrip(
    member: Path, description: str, validate: Callable[[Any], Any] | None
) -> dict[str, Any]:
    """Open one store file for editing; see :func:`load_toml_for_write_strict` for refusal."""
    try:
        text = _member_text(member, description)
    except FileNotFoundError:
        doc = tomlkit.document()
        if validate is not None:
            validate(doc)
        return doc
    return _roundtrip_member(member, text, description, validate)


def _member_text(member: Path, description: str, raw: bytes | None = None) -> str:
    """Decode *member* as TOML text; *raw* skips a second disk read when already buffered."""
    try:
        # utf-8-sig + no newline translation matches :func:`read_toml_text`.
        return raw.decode("utf-8-sig") if raw is not None else read_toml_text(member)
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"refusing to overwrite unparseable {description} {member}: {exc}"
        ) from exc


def _plain_member(member: Path, text: str, description: str) -> dict[str, Any]:
    """Plain values of one member for ownership checks; refuses text that is not TOML."""
    try:
        return rendered_toml.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(
            f"refusing to overwrite unparseable {description} {member}: {exc}"
        ) from exc


def _roundtrip_member(
    member: Path,
    text: str,
    description: str,
    validate: Callable[[Any], Any] | None = None,
) -> dict[str, Any]:
    try:
        return parse_roundtrip(text, validate)
    except InternalParserError:
        raise
    except ParseError as exc:
        raise ValueError(
            f"refusing to overwrite unparseable {description} {member}: {exc}"
        ) from exc


def load_metadata_collection(
    path: Path,
    description: str,
    *,
    validate: Callable[[Any], Any] | None = None,
    roundtrip: bool = True,
    clone: bool = True,
) -> dict[str, Any]:
    """Merge validated records, refusing duplicates rather than hiding durable state."""
    paths = metadata_paths(path)
    clone_member = clone or validate is not None

    if len(paths) == 1:
        if roundtrip:
            return _load_roundtrip(paths[0], description, validate)
        stat = paths[0].stat()
        fingerprint = (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino)
        doc = _parsed_member(paths[0], fingerprint, clone=clone_member)
        if validate is not None:
            validate(doc)
        return doc
    if not paths:
        return {}
    # Split .d/ collections: write_metadata_collection diffs against
    # original_records and opens only modified drop-ins via _roundtrip_member,
    # so no eager tomlkit.parse here.  ``_parsed_member(..., clone=False)``
    # still returns an owned, detached document (cloned on cache hit, freshly
    # parsed and uncached on miss), so multi-file cold reads skip redundant
    # ``clone_plain`` passes.
    merged: dict[str, Any] = {}
    owners: dict[tuple[str, ...], Path] = {}
    has_format = False
    first_format: Any = None
    first_doc: dict[str, Any] | None = None
    first_member: Path | None = None
    extra_members: list[tuple[Path, dict[str, Any]]] = []
    path_name = path.name
    is_flat_store = path_name in ("rebrew-functions.toml", "rebrew-data.toml")
    is_functions = path_name == "rebrew-functions.toml"
    for member in paths:
        stat = member.stat()
        fingerprint = (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino)
        doc = _parsed_member(member, fingerprint, clone=clone)
        if "format" in doc:
            member_format = doc["format"]
            if has_format and member_format != first_format:
                if validate is not None:
                    if first_doc is not None:
                        validate(first_doc)
                    validate(doc)
                raise ValueError(f"{member}: inconsistent metadata format")
            if not has_format:
                has_format = True
                first_format = member_format
                first_doc = doc
            merged["format"] = member_format
        elif validate is not None:
            validate(doc)
        if is_flat_store:
            member_has_source = "source" in doc
            if member_has_source and not isinstance(doc["source"], dict) and validate is not None:
                validate(doc)
            if first_member is None:
                first_member = member
                fmt_val = merged.get("format")
                has_fmt_in_merged = "format" in merged
                merged = doc
                if has_fmt_in_merged:
                    merged["format"] = fmt_val
                else:
                    merged.pop("format", None)
                if is_functions and member_has_source:
                    src_val = merged.pop("source")
                    merged["source"] = {"definitions": {}, "files": {}}
                    for keys, subvalue in metadata_records({"source": src_val}, path):
                        if keys in owners:
                            raise ValueError(
                                f"duplicate metadata record {keys!r} in {owners[keys]} and {member}"
                            )
                        owners[keys] = member
                        _set_record(merged, keys, subvalue, clone=False)
                continue
            doc.pop("format", None)
            if is_functions and member_has_source:
                src_val = doc.pop("source")
                merged.setdefault("source", {"definitions": {}, "files": {}})
                for keys, subvalue in metadata_records({"source": src_val}, path):
                    if keys in owners:
                        raise ValueError(
                            f"duplicate metadata record {keys!r} in {owners[keys]} and {member}"
                        )
                    owners[keys] = member
                    _set_record(merged, keys, subvalue, clone=False)
            elif member_has_source:
                merged.setdefault("source", {"definitions": {}, "files": {}})
            for container in ("definitions", "files", "types"):
                if container in doc and container not in merged:
                    merged[container] = {}
            if not merged.keys().isdisjoint(doc):
                for key in doc:
                    if key in merged:
                        owner = first_member
                        for prev_member, prev_doc in extra_members:
                            if key in prev_doc:
                                owner = prev_member
                                break
                        raise ValueError(
                            f"duplicate metadata record {(key,)!r} in {owner} and {member}"
                        )
            merged.update(doc)
            extra_members.append((member, doc))
        else:
            for container in ("definitions", "files", "types"):
                if container in doc and container not in merged:
                    merged[container] = {}
            if "source" in doc:
                if not isinstance(doc["source"], dict) and validate is not None:
                    validate(doc)
                merged.setdefault("source", {"definitions": {}, "files": {}})
            for keys, value in metadata_records(doc, path):
                if keys in owners:
                    raise ValueError(
                        f"duplicate metadata record {keys!r} in {owners[keys]} and {member}"
                    )
                owners[keys] = member
                if len(keys) == 1:
                    merged[keys[0]] = value
                else:
                    _set_record(merged, keys, value, clone=False)
    if validate is not None:
        validate(merged)
    return merged


def write_metadata_collection(path: Path, doc: dict[str, Any], description: str) -> None:
    """Write under the caller's store lock, retaining each existing record's owner."""
    paths = metadata_paths(path)
    if not any(member != path for member in paths):
        atomic_write_locked(path, render(doc))
        return
    # Prepare every file before writing any, so malformed input never leaves a
    # partial edit. Writers share the main store's lock. Ownership and
    # comparison use plain values (one fast parse per member); only changed
    # members open for round-trip editing, large ones split at records and
    # re-dump only touched records.
    before = {member: member.read_bytes() for member in paths}
    texts = {
        member: _member_text(member, description, raw=payload) for member, payload in before.items()
    }
    plain = {member: _plain_member(member, text, description) for member, text in texts.items()}
    owners: dict[tuple[str, ...], Path] = {}
    original_records: dict[tuple[str, ...], Any] = {}
    for member, original in plain.items():
        for keys, value in metadata_records(original, path):
            if keys in owners:
                raise ValueError(
                    f"duplicate metadata record {keys!r} in {owners[keys]} and {member}"
                )
            owners[keys] = member
            original_records[keys] = value
    updated: dict[Path, Any] = {}

    def writable(member: Path) -> Any:
        value = updated.get(member)
        if value is None:
            if member in texts:
                value = _roundtrip_member(member, texts[member], description)
            else:
                value = tomlkit.document()
                if "format" in doc:
                    value["format"] = doc["format"]
                for container in ("definitions", "files", "types"):
                    if container in doc:
                        value[container] = tomlkit.table()
            updated[member] = value
        return value

    remaining = dict(metadata_records(doc, path))
    for keys, member in owners.items():
        if keys not in remaining:
            _delete_record(writable(member), keys)
    for keys, value in remaining.items():
        if keys in original_records and original_records[keys] == value:
            continue
        _set_record(writable(owners.get(keys, path)), keys, value)
    for member in (*paths, *(m for m in updated if m not in plain)):
        value = updated[member] if member in updated else plain[member]
        if "format" in doc and value.get("format") != doc["format"]:
            writable(member)["format"] = doc["format"]
        if "source" in value:
            for container in ("definitions", "files"):
                if not value["source"].get(container):
                    writable(member)["source"][container] = tomlkit.table()
        for container in ("definitions", "files", "types"):
            if container in doc and not value.get(container):
                writable(member)[container] = tomlkit.table()
    rendered = []
    for member, value in updated.items():
        content = render(value)
        if content == texts.get(member):
            continue
        rendered.append((member, content))
    _publish(rendered, before)


def _publish(rendered: list[tuple[Path, str]], before: dict[Path, bytes]) -> None:
    """Write each member; on failure restore every member already written to its prior bytes."""
    written = []
    try:
        for member, content in rendered:
            written.append(member)
            atomic_write_locked(member, content)
    except BaseException as original_error:
        # Restore every written member even if one restore fails; chain
        # restore failures so none masks the original error.
        restore_errors: list[BaseException] = []
        for member in reversed(written):
            try:
                if member in before:
                    atomic_write_bytes(member, before[member], mode=0o444)
                else:
                    unlink_readonly(member, missing_ok=True)
            except BaseException as exc:  # rollback must not mask the original error
                restore_errors.append(exc)
        if restore_errors:
            raise BaseExceptionGroup(
                "metadata write and rollback failed", [original_error, *restore_errors]
            ) from original_error
        raise


def split_function_toml(
    directory: Path,
    root: Path,
    modules: set[str],
    *,
    dry_run: bool,
    expected_digest: str | None,
) -> dict[str, Any]:
    """Move qualified function records into module drop-ins without editing their contents."""
    path = directory / "rebrew-functions.toml"
    dropins = path.with_suffix(".d")
    store = TomlStore(path, root)
    with contextlib.nullcontext() if dry_run else store.transaction():
        if path.is_symlink() or dropins.is_symlink():
            raise ValueError("function TOML and its drop-in directory must be regular paths")
        members = metadata_paths(path)
        if any(member.is_symlink() for member in members):
            raise ValueError("function TOML drop-ins must be regular files")
        digest = store.digest()
        if digest is None:
            raise ValueError("function TOML store does not exist")
        if not dry_run and expected_digest != digest:
            raise ValueError(
                "the function records changed since the preview, or --expected-digest is missing; "
                "run the command with --dry-run and pass its input digest"
            )
        before = {member: member.read_bytes() for member in members}
        merged = store.read("function metadata", roundtrip=False)
        moved: dict[str, int] = {}
        if path not in before:
            return {"input_digest": digest, "items": [], "total": 0}
        split = split_records(before[path].decode("utf-8-sig"))
        if split is None or merged.get("format") != 3:
            raise ValueError("cannot safely segment this format-3 function TOML")
        preamble, _, records = split
        pieces: dict[Path, list[str]] = {path: [preamble]}
        for key, raw, _ in records:
            if key == "source":
                pieces[path].append(raw)
                continue
            module, separator, address = key.partition(".0x")
            if (
                not separator
                or not module.isascii()
                or not module.replace("_", "").isalnum()
                or not address
                or any(char not in "0123456789abcdefABCDEF" for char in address)
            ):
                raise ValueError(f"not a qualified function record: {key!r}")
            name = f"{module}.toml" if not modules or module in modules else "other-modules.toml"
            member = dropins / name
            if member.is_symlink():
                raise ValueError(f"refusing symlinked drop-in {member}")
            if member not in pieces:
                prior = before.get(member, b"format = 3\n").decode("utf-8-sig")
                pieces[member] = [prior]
            pieces[member].append(raw)
            moved[name] = moved.get(name, 0) + 1
        rendered = [
            (
                member,
                "".join(
                    piece if not piece or piece.endswith("\n") else piece + "\n" for piece in chunks
                ),
            )
            for member, chunks in pieces.items()
        ]
        texts = {member: text.decode("utf-8-sig") for member, text in before.items()} | dict(
            rendered
        )
        records_after = {}
        for member, text in texts.items():
            doc = _plain_member(member, text, "function metadata")
            for key_parts, value in metadata_records(doc, path):
                if key_parts in records_after:
                    raise ValueError(f"duplicate function metadata record {key_parts!r}")
                records_after[key_parts] = value
        if records_after != dict(metadata_records(merged, path)) or store.digest() != digest:
            raise ValueError("repartitioning would change function metadata or its input changed")
        if moved and not dry_run:
            dropins.mkdir(exist_ok=True)
            _publish(rendered, before)
        items = [{"file": name, "records": count} for name, count in sorted(moved.items())]
        return {"input_digest": digest, "items": items, "total": sum(moved.values())}


def _write_changed_records(path: Path, content: str) -> bool:
    """Route rendered store text to its members by record text; False to take the parsing path.

    A replica write hands over the whole store. Records whose text a member
    already holds (up to trailing blank lines) are skipped by string comparison;
    a changed record replaces
    its text in the member that owns it, a new one is appended to the main
    file, a missing one is removed. Existing records reuse the split parse cache,
    and a member is written only when its parse holds
    exactly the expected records with the new values. Any layout this cannot
    route exactly (unsegmentable text, a key in two members, a preamble that
    differs from the rendered one) returns False before writing anything.
    """
    segmented = segment_records(content)
    if segmented is None:
        return False
    preamble, records = segmented
    try:
        head = rendered_toml.loads(preamble)
    except tomllib.TOMLDecodeError:
        return False
    texts: dict[Path, str] = {}
    raws_bytes: dict[Path, bytes] = {}
    preambles: dict[Path, str] = {}
    keys: dict[Path, list[str]] = {}
    raws: dict[Path, list[str]] = {}
    owner: dict[str, tuple[Path, int]] = {}
    for member in metadata_paths(path):
        raw_bytes = member.read_bytes()
        raws_bytes[member] = raw_bytes
        texts[member] = raw_bytes.decode("utf-8-sig")
        split = split_records(texts[member])
        if split is None:
            return False
        member_preamble, member_head, member_records = split
        if member_head != head:
            return False
        preambles[member] = member_preamble
        keys[member] = [key for key, _raw, _value in member_records]
        raws[member] = [raw for _key, raw, _value in member_records]
        for index, key in enumerate(keys[member]):
            if key in owner:
                return False
            owner[key] = (member, index)
    expected: dict[Path, dict[str, str | None]] = {}
    seen: set[str] = set()
    for key, raw in records:
        seen.add(key)
        member, index = owner.get(key, (path, -1))
        if index >= 0 and raws[member][index].rstrip() == raw.rstrip():
            continue
        if member not in raws:
            preambles[member], keys[member], raws[member] = preamble, [], []
        if index >= 0:
            raws[member][index] = raw
        else:
            keys[member].append(key)
            raws[member].append(raw)
        expected.setdefault(member, {})[key] = raw
    for key, (member, index) in owner.items():
        if key not in seen:
            raws[member][index] = ""
            expected.setdefault(member, {})[key] = None
    rendered = []
    for member, changes in expected.items():
        parts = [preambles[member]]
        for raw in raws[member]:
            if raw and parts[-1] and not parts[-1].endswith("\n"):
                parts.append("\n")
            parts.append(raw)
        text = "".join(parts)
        try:
            wanted = {key: rendered_toml.loads(raw) for key, raw in changes.items() if raw}
        except tomllib.TOMLDecodeError:
            return False
        if any(list(record) != [key] or key in head for key, record in wanted.items()):
            return False
        # Untouched chunks came from split_records(texts[member]); if every
        # changed non-empty chunk starts with a standalone '[' header line,
        # the result parses to untouched + wanted records exactly, so skip
        # re-parsing the 25+ MB document.
        standalone = all(raw.lstrip(" \t\r\n").startswith("[") for raw in changes.values() if raw)
        if not standalone:
            try:
                values = rendered_toml.loads(text)
            except tomllib.TOMLDecodeError:
                return False
            kept = set(head) | {
                key for key, raw in zip(keys[member], raws[member], strict=True) if raw
            }
            if set(values) != kept or any(
                values[key] != record[key] for key, record in wanted.items()
            ):
                return False
        rendered.append((member, text))
    # Rollback uses the raw bytes captured above.
    _publish(
        rendered,
        {member: raws_bytes[member] for member, _text in rendered if member in texts},
    )
    return True


def project_metadata_paths(directory: Path) -> tuple[Path, ...]:
    """List project metadata inputs for review guards and live coverage caches."""
    paths = set(directory.glob("rebrew-*.toml"))
    for dropins in directory.glob("rebrew-*.d"):
        if dropins.is_dir():
            paths.update(metadata_paths(dropins.with_suffix(".toml")))
    return tuple(sorted(path for path in paths if path.is_file()))


def _joined_text(texts: list[str]) -> str | None:
    """The members' texts as one document, or None when joining would change its values.

    The first member is kept whole; each later one contributes its records
    verbatim, its preamble dropped. That holds the merged collection's values
    only when every member splits exactly at its records, no top-level key is in
    two members, a later preamble holds nothing but the first one's ``format``,
    and a ``source`` table already has both containers the merged view adds.
    Reading it parses nothing a split already cached, unlike a tomlkit render
    of the merged document.
    """
    splits = []
    for text in texts:
        split = split_records(text)
        if split is None:
            return None
        splits.append(split)
    head = splits[0][1]
    seen = set(head) | {key for key, _raw, _value in splits[0][2]}
    pieces = [texts[0]]
    for _preamble, values, records in splits[1:]:
        if any(key != "format" or head.get(key) != value for key, value in values.items()):
            return None
        for key, raw, value in records:
            if key in seen:
                return None
            if key == "source" and not ("definitions" in value and "files" in value):
                return None
            seen.add(key)
            if not pieces[-1].endswith("\n"):
                pieces.append("\n")
            pieces.append(raw)
    source = next((value for key, _raw, value in splits[0][2] if key == "source"), None)
    if source is not None and not ("definitions" in source and "files" in source):
        return None
    return "".join(pieces)


class TomlStore:
    """Managed TOML document with optional ownership-preserving drop-ins."""

    name = "toml"
    #: ``read()`` clones every member before ``validate`` sees the final view.
    #: ``load_metadata_doc`` can reuse those validated rows.
    detaches_validated_rows = True

    def __init__(self, path: Path, root: Path) -> None:
        self.path = path
        self.root = root
        self.location = path

    def read(
        self,
        description: str,
        *,
        validate: Callable[[Any], Any] | None = None,
        roundtrip: bool = False,
        clone: bool = True,
    ) -> dict[str, Any]:
        """Read the current document, validating fragments and the combined view."""
        return load_metadata_collection(
            self.path, description, validate=validate, roundtrip=roundtrip, clone=clone
        )

    def write(self, doc: dict[str, Any], description: str) -> None:
        """Publish a document under the collection transaction."""
        with self.transaction():
            write_metadata_collection(self.path, doc, description)

    def text(self) -> str | None:
        """Return the collection's TOML text, or ``None`` if it has no members.

        Return a single main file verbatim. Join a fragmented collection when
        the join preserves the merged values, otherwise render the merged TOML.
        """
        paths = metadata_paths(self.path)
        if not paths:
            return None
        if paths == (self.path,):
            # newline="": a CRLF TOML keeps its CRs; callers compare/write
            # it as stored text.
            return self.path.read_text(encoding="utf-8", newline="")
        joined = _joined_text([read_toml_text(member) for member in paths])
        if joined is not None:
            return joined
        return tomlkit.dumps(self.read("metadata document", roundtrip=True))

    def write_text(self, content: str, description: str | None = None) -> None:
        """Publish rendered text; only a store with fragments routes records through them.

        *description* names the document for the parsed-write path's errors;
        direct text writes ignore it.
        """
        with self.transaction():
            if any(member != self.path for member in metadata_paths(self.path)):
                if not _write_changed_records(self.path, content):
                    write_metadata_collection(
                        self.path, lazydoc_loads(content), description or "metadata document"
                    )
            else:
                atomic_write_locked(self.path, content)

    def provisioned(self) -> bool:  # ruff: ignore[unused-self] -- instance method required by the storage protocol
        """Return true for the TOML backend, even when this collection is absent."""
        return True

    def exists(self) -> bool:
        """Whether any member of this store exists."""
        return bool(metadata_paths(self.path))

    def documents(self, *, recursive: bool = False) -> tuple[Path, ...]:
        """Discover logical TOML collections, excluding caches and nested projects."""
        names = METADATA_FILENAMES
        if not recursive:
            return tuple(
                path for path in project_metadata_paths(self.path.parent) if path.name in names
            )
        paths = set()
        for directory, folders, files in os.walk(self.path.parent):
            parent = Path(directory)
            if parent != self.path.parent and "rebrew-project.toml" in files:
                folders[:] = []
                continue
            for name in files:
                if name in names:
                    paths.add(parent / name)
            for name in folders:
                candidate = Path(name).with_suffix(".toml")
                if name.endswith(".d") and candidate.name in names:
                    path = parent / candidate
                    if metadata_paths(path):
                        paths.add(path)
            folders[:] = [
                name
                for name in folders
                if not name.startswith(".")
                and name not in {"node_modules", "__pycache__"}
                and Path(name).with_suffix(".toml").name not in names
            ]
        return tuple(sorted(paths))

    def inputs(self) -> tuple[Path, ...]:
        """Files and discovery locations to watch for changes."""
        return tuple(
            dict.fromkeys((self.path, self.path.with_suffix(".d"), *metadata_paths(self.path)))
        )

    def fingerprint(
        self,
    ) -> tuple[tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str], ...]:
        """Stat every input without parsing its contents."""
        return metadata_fingerprint(self.path)

    def snapshot(self) -> bytes | None:
        """Take the complete input snapshot used by reviewed edits."""
        return metadata_bytes(self.path)

    def digest(self) -> str | None:
        """Hash the complete input snapshot."""
        return metadata_digest(self.path)

    def cache_digest(self) -> str | None:
        """Fast internal content token for cache/sidecar validation."""
        return metadata_cache_digest(self.path)

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        """Serialize a read/modify/write, reentrantly across threads and processes."""
        with (
            project_transaction(self.root, self.path.name),
            file_transaction(self.path.parent, self.path.name),
        ):
            yield

    def remove(self) -> None:
        """Remove the main file and drop-ins under the store lock, rolling back on failure."""
        with self.transaction():
            before = {member: member.read_bytes() for member in metadata_paths(self.path)}
            removed = []
            try:
                for member in before:
                    unlink_readonly(member, missing_ok=True)
                    removed.append(member)
            except BaseException as original_error:
                # Restore every removed member; a failed restore must not
                # mask the original error.

                restore_errors: list[BaseException] = []
                for member in removed:
                    try:
                        atomic_write_bytes(member, before[member], mode=0o444)
                    except BaseException as exc:
                        restore_errors.append(exc)
                if restore_errors:
                    raise BaseExceptionGroup(
                        "metadata remove and rollback failed",
                        [original_error, *restore_errors],
                    ) from original_error
                raise
