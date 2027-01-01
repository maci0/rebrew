"""Target-scoped original-assembly evidence for source definitions without VAs."""

from __future__ import annotations

import logging
import threading
lazy import contextlib
lazy import hashlib
lazy import os
lazy from collections.abc import Collection, Mapping, Sequence
lazy from contextlib import nullcontext
lazy from dataclasses import replace
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec
lazy import tomlkit

from rebrew.metadata.functions import (
    FUNCTION_IDENTITY_FIELDS,
    METADATA_FIELDS,
    invalidate_metadata_cache_for,
)
lazy from rebrew.c_syntax.conditionals import compiled_view, inactive_spans, mask_commented_macros
lazy from rebrew.c_syntax.parser import (
    find_function_name_in_node,
    function_definition_bounded,
    mask_msvc_syntax,
    mask_old_style_parameters,
    mask_va_arg_types,
    parse_c_source,
    recall_source_value,
    recovered_trees,
    store_source_value,
)
lazy from rebrew.metadata.document import (
    FUNCTION_FORMAT_VERSION,
    load_metadata_for_write,
    metadata_format,
    parse_metadata_doc,
    resolved_store_path,
)
lazy from rebrew.metadata.source_schema import (
    AssemblyProvenance,
    SourceFilePurpose,
    nfc_source_section,
    validate_identity_file,
    validate_source_document,
    validate_source_files,
    validate_source_metadata,
)
lazy from rebrew.metadata.storage import (
    Fingerprint,
    MetadataStore,
    metadata_store,
    metadata_write_lock,
    read_metadata_readonly,
)
lazy from rebrew.utils import (
    is_safe_c_ident,
    preset_module_key,
    read_source_text,
    resolved_path,
)

logger = logging.getLogger(__name__)

__all__ = [
    "SOURCE_PROVENANCE_FILENAME",
    "AssemblyProvenance",
    "SourceFilePurpose",
    "clear_source_read_cache",
    "consolidate_source_metadata",
    "definition_spans",
    "definition_versions",
    "document_assembly",
    "function_definition_hashes",
    "load_source_files",
    "load_source_provenance",
    "metadata_write_lock",
    "move_definition_provenance",
    "move_source_provenance",
    "plan_source_rehome",
    "remove_source_files",
    "rename_source_provenance",
    "replace_source_metadata",
    "set_source_file",
]

SOURCE_PROVENANCE_FILENAME = "rebrew-functions.toml"
_FUNCTION_FIELDS = METADATA_FIELDS | frozenset(k.upper() for k in FUNCTION_IDENTITY_FIELDS)


_FILE_SCOPE_CONTAINERS: frozenset[str] = frozenset(
    {
        "translation_unit",
        "preproc_if",
        "preproc_ifdef",
        "preproc_elif",
        "preproc_elifdef",
        "preproc_else",
    }
)
_FN_DEF_QUERY: Any = None
_FN_DEF_QUERY_LOCK = threading.Lock()


def _fn_def_query() -> Any:
    """Return compiled C-level ``(function_definition) @fn`` query lazily."""
    global _FN_DEF_QUERY
    # Warm and cold paths both take the lock: an unlocked warm-path load can
    # observe the query reference before its body is visible under
    # free-threading (same barrier rule as BinaryInfo.data). Build the query
    # outside the lock so concurrent first callers do not hold it across
    # tree-sitter construction; last coherent publish wins.
    with _FN_DEF_QUERY_LOCK:
        cached = _FN_DEF_QUERY
        if cached is not None:
            return cached
    import tree_sitter_c
    from tree_sitter import Language, Query

    query = Query(Language(tree_sitter_c.language()), "(function_definition) @fn")
    with _FN_DEF_QUERY_LOCK:
        if _FN_DEF_QUERY is None:
            _FN_DEF_QUERY = query
        return _FN_DEF_QUERY


def _has_file_scope_compound(root: Any) -> bool:
    """True when *root* contains a file-scope ``compound_statement`` (K&R pointer trigger)."""
    containers = _FILE_SCOPE_CONTAINERS
    pending = [root]
    while pending:
        node = pending.pop()
        for child in node.named_children:
            ctype = child.type
            if ctype == "compound_statement":
                return True
            if ctype in containers:
                pending.append(child)
    return False


def _has_outer_fn_def(node: Any) -> bool:
    """True when *node* is nested inside an enclosing ``function_definition``."""
    cur = node.parent
    while cur is not None:
        if cur.type == "function_definition":
            return True
        cur = cur.parent
    return False


def definition_spans(source: str) -> dict[str, tuple[tuple[int, int, bool], ...]]:
    """``{name: ((start, end, bounded), ...)}`` byte spans of the definitions in *source*.

    Memoized per thread by exact source text (``definition_versions_memo``).
    Sources over the memo's size cap stay uncached. Callers must not mutate it.
    """
    cached = recall_source_value("definition_versions_memo", source)
    if isinstance(cached, dict):
        return cached
    from tree_sitter import QueryCursor

    masked = mask_msvc_syntax(mask_commented_macros(source))
    tree, parsed = parse_c_source(masked)
    if (
        "*" in masked
        and "{" in masked
        and ";" in masked
        and _has_file_scope_compound(tree.root_node)
    ):
        kr_masked = mask_old_style_parameters(masked)
        if kr_masked != masked:
            masked = kr_masked
            tree, parsed = parse_c_source(masked)
    if "va_arg" in masked:
        va_masked = mask_va_arg_types(masked)
        if va_masked != masked:
            tree, parsed = parse_c_source(va_masked)
    spans: dict[str, list[tuple[int, int, bool]]] = {}
    # Top-level nodes inside a reparsed block are judged from that block alone.
    recovered = list(recovered_trees(tree, parsed))
    cursor = QueryCursor(_fn_def_query())
    fn_nodes: list[Any] = []
    if recovered:
        for child in tree.root_node.children:
            if any(
                child.start_byte < end and start < child.end_byte for _, start, end in recovered
            ):
                continue
            if child.type == "function_definition":
                fn_nodes.append(child)
            else:
                captured = cursor.captures(child).get("fn")
                if captured:
                    fn_nodes.extend(captured)
        for block, _start, _end in recovered:
            captured = cursor.captures(block.root_node).get("fn")
            if captured:
                fn_nodes.extend(captured)
    else:
        captured = cursor.captures(tree.root_node).get("fn")
        if captured:
            fn_nodes = captured
    for node in fn_nodes:
        if _has_outer_fn_def(node):
            continue
        declarator = node.child_by_field_name("declarator")
        name = find_function_name_in_node(declarator, parsed) if declarator else None
        if not name:
            continue
        span = (node.start_byte, node.end_byte, function_definition_bounded(node))
        spans.setdefault(name, []).append(span)
    result = {name: tuple(found) for name, found in spans.items()}
    store_source_value("definition_versions_memo", source, result)
    return result


def definition_versions(source: str) -> dict[str, tuple[str, ...]]:
    """Hash every definition of each name, in source order.

    ``#if`` branches can define one name several times. A name with a body or
    declarator the grammar cannot bound is left out.
    """
    raw = source.encode("utf-8", errors="surrogateescape")
    return {
        name: tuple(hashlib.sha256(raw[start:end]).hexdigest() for start, end, _ in spans)
        for name, spans in definition_spans(source).items()
        if all(bounded for _, _, bounded in spans)
    }


def function_definition_hashes(
    source: str, condition: tuple[Mapping[str, str], Collection[str]] | None = None
) -> dict[str, str]:
    """Hash unique bounded definitions; ambiguous or malformed bodies are excluded.

    Header-macro ERROR nodes that ``function_definition_bounded`` accepts do
    not by themselves make a definition ambiguous. Two definitions of one
    name, a prototype, or a body or declarator the grammar cannot bound still
    produce no hash. The digest is the original source bytes of the node.

    *condition*, a target's :func:`~rebrew.c_syntax.conditionals.compile_condition`,
    selects the definition the target compiles, including bodies that span
    branches of a resolved conditional.
    """
    hashes = {
        name: found[0] for name, found in definition_versions(source).items() if not found[1:]
    }
    if condition is None:
        return hashes
    raw = source.encode("utf-8", errors="surrogateescape")
    compiled = bytearray(raw)
    for start, end in inactive_spans(raw, *condition):
        compiled[start:end] = b"".join(b"\n" if byte == 10 else b" " for byte in raw[start:end])

    def add_selected(view: bytes | bytearray) -> None:
        selected = definition_spans(view.decode("utf-8", errors="surrogateescape"))
        for name, spans in selected.items():
            if name not in hashes and len(spans) == 1 and spans[0][2]:
                hashes[name] = hashlib.sha256(raw[spans[0][0] : spans[0][1]]).hexdigest()

    if compiled != raw:
        add_selected(compiled)
    # A conditional branch can open a statement closed after the #endif.
    flattened, _ = compiled_view(raw, *condition, preserve_unsettled=True)
    if flattened not in (raw, compiled):
        add_selected(flattened)
    return hashes


_READ_CACHE: dict[
    tuple[Path, str, Path, Fingerprint],
    tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]],
] = {}
_FILES_CACHE: dict[tuple[Path, str, Path, Fingerprint], tuple[SourceFilePurpose, ...]] = {}
_READ_CACHE_LOCK = threading.Lock()


def clear_source_read_cache(*, cold: bool = False) -> None:
    """Drop memoized source reads, so the next read re-parses the store.

    ``cold=True`` also deletes the on-disk source sidecars beside the
    stores this process has read, so the next read re-parses the TOML
    instead of decoding the sidecar a prior read wrote. Without it the
    in-memory clear still hits the disk JSON, passing a parse regression
    unseen under a cold claim (mirrors ``clear_metadata_cache``).
    """
    sidecars: list[Path] = []
    with _READ_CACHE_LOCK:
        if cold:
            # Track read stores via cache keys (repopulated on hit).
            seen: set[Path] = set()
            for key in (*_READ_CACHE, *_FILES_CACHE, *_PATHS_CACHE):
                store_path = key[0]
                if isinstance(store_path, Path) and store_path not in seen:
                    seen.add(store_path)
                    sidecars.append(_source_cache_file(store_path))
                    sidecars.append(_source_files_cache_file(store_path))
        _READ_CACHE.clear()
        _FILES_CACHE.clear()
        _PATHS_CACHE.clear()
    for sidecar in sidecars:
        sidecar.unlink(missing_ok=True)


def _invalidate_after_write(path: Path) -> None:
    """Drop this module's read memos and the shared doc-cache entry for *path*.

    Writers here replace the store under the write lock; without this a
    later read in the same process can serve the pre-write parse (and its
    ``.source.json`` sidecar) when the rewrite lands in the same stat slot.
    """
    clear_source_read_cache()
    invalidate_metadata_cache_for(path)


_SOURCE_CACHE_VERSION = 1
_SOURCE_CACHE_PAYLOAD_TYPE: Any = None
_SOURCE_FILES_CACHE_PAYLOAD_TYPE: Any = None


def _source_cache_path_str(path: Path, suffix: str) -> str:
    parent, name = os.path.split(os.fspath(path))
    return f"{parent}/.rebrew/metadata-doc/{name}{suffix}"


def _source_cache_file(path: Path) -> Path:
    """Validated source-section sidecar beside the project metadata cache."""
    return Path(_source_cache_path_str(path, ".source.json"))


def _source_files_cache_file(path: Path) -> Path:
    """Validated source-files-only sidecar beside the project metadata cache."""
    return Path(_source_cache_path_str(path, ".source-files.json"))


def _source_cache_payload_type() -> Any:
    global _SOURCE_CACHE_PAYLOAD_TYPE
    # Warm and cold paths both take the lock: an unlocked warm-path load can
    # observe the class reference before its body is visible under
    # free-threading (same barrier rule as BinaryInfo.data). Build the class
    # outside the lock so concurrent first callers do not hold the read-cache
    # lock across msgspec.Struct construction; last coherent publish wins.
    with _READ_CACHE_LOCK:
        cached = _SOURCE_CACHE_PAYLOAD_TYPE
        if cached is not None:
            return cached

    class _SourceCachePayload(msgspec.Struct):
        version: int
        store_name: str
        store_root: str
        fingerprint: list[Any]
        digest: str
        definitions: list[tuple[str, str, str, str, str]]
        files: list[tuple[str, str, str]]

    with _READ_CACHE_LOCK:
        if _SOURCE_CACHE_PAYLOAD_TYPE is None:
            _SOURCE_CACHE_PAYLOAD_TYPE = _SourceCachePayload
        return _SOURCE_CACHE_PAYLOAD_TYPE


def _source_files_cache_payload_type() -> Any:
    global _SOURCE_FILES_CACHE_PAYLOAD_TYPE
    with _READ_CACHE_LOCK:
        cached = _SOURCE_FILES_CACHE_PAYLOAD_TYPE
        if cached is not None:
            return cached

    class _SourceFilesCachePayload(msgspec.Struct):
        version: int
        store_name: str
        store_root: str
        fingerprint: list[Any]
        digest: str
        files: list[tuple[str, str, str]]

    with _READ_CACHE_LOCK:
        if _SOURCE_FILES_CACHE_PAYLOAD_TYPE is None:
            _SOURCE_FILES_CACHE_PAYLOAD_TYPE = _SourceFilesCachePayload
        return _SOURCE_FILES_CACHE_PAYLOAD_TYPE


def _fingerprint_matches(stored: list[Any], fingerprint: Fingerprint) -> bool:
    if len(stored) != len(fingerprint):
        return False
    if len(fingerprint) == 1:
        return list(fingerprint[0]) == stored[0]
    return all(list(part) == raw_part for part, raw_part in zip(fingerprint, stored, strict=True))


def _fingerprint_digest(store: MetadataStore, fingerprint: Fingerprint) -> str | None:
    if len(fingerprint) == 1 and type(store).__name__ == "TomlStore":
        entry = fingerprint[0]
        if (
            len(entry) == 6
            and entry[0] == os.fspath(store.path)
            and isinstance(entry[5], str)
            and entry[5].startswith("crc64:")
        ):
            return entry[5]
    cache_digest_fn = getattr(store, "cache_digest", None)
    return cache_digest_fn() if cache_digest_fn is not None else store.digest()


def _read_sidecar_bytes(path_str: str) -> bytes | None:
    try:
        fd = os.open(path_str, os.O_RDONLY)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        return chunks[0] if len(chunks) == 1 else b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_source_sidecar(
    store: MetadataStore,
    fingerprint: Fingerprint,
    digest: str | None,
) -> tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]] | None:
    if digest is None:
        return None
    cache_path = _source_cache_path_str(store.path, ".source.json")
    raw = _read_sidecar_bytes(cache_path)
    if raw is None:
        return None

    try:
        payload = msgspec.json.decode(raw, type=_source_cache_payload_type())
    except (ValueError, TypeError, msgspec.DecodeError) as exc:
        logger.debug("source provenance sidecar %s unreadable (%s); recomputing", cache_path, exc)
        return None
    if (
        payload.version != _SOURCE_CACHE_VERSION
        or payload.store_name != store.name
        or payload.store_root != os.fspath(store.root)
        or payload.digest != digest
        or not _fingerprint_matches(payload.fingerprint, fingerprint)
    ):
        return None
    defs = tuple([AssemblyProvenance(*row) for row in payload.definitions])
    files = tuple([SourceFilePurpose(*row) for row in payload.files])
    return defs, files


def _read_files_sidecar(
    store: MetadataStore,
    fingerprint: Fingerprint,
    digest: str | None,
) -> tuple[SourceFilePurpose, ...] | None:
    if digest is None:
        return None
    cache_path = _source_cache_path_str(store.path, ".source-files.json")
    raw = _read_sidecar_bytes(cache_path)
    if raw is None:
        return None

    try:
        payload = msgspec.json.decode(raw, type=_source_files_cache_payload_type())
    except (ValueError, TypeError, msgspec.DecodeError) as exc:
        logger.debug("source files sidecar %s unreadable (%s); recomputing", cache_path, exc)
        return None
    if (
        payload.version != _SOURCE_CACHE_VERSION
        or payload.store_name != store.name
        or payload.store_root != os.fspath(store.root)
        or payload.digest != digest
        or not _fingerprint_matches(payload.fingerprint, fingerprint)
    ):
        return None
    return tuple([SourceFilePurpose(*row) for row in payload.files])


def _write_source_sidecar(
    store: MetadataStore,
    fingerprint: Fingerprint,
    digest: str | None,
    result: tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]],
) -> None:
    if digest is None:
        return

    from rebrew.utils import atomic_write_bytes

    cache_path = _source_cache_file(store.path)
    files_cache_path = _source_files_cache_file(store.path)
    defs, files = result
    fp_list = [list(part) for part in fingerprint]
    files_rows = [[r.file, r.module, r.purpose] for r in files]
    store_root = os.fspath(store.root)
    payload = {
        "version": _SOURCE_CACHE_VERSION,
        "store_name": store.name,
        "store_root": store_root,
        "fingerprint": fp_list,
        "digest": digest,
        "definitions": [[r.file, r.symbol, r.module, r.source_hash, r.evidence] for r in defs],
        "files": files_rows,
    }
    files_payload = {
        "version": _SOURCE_CACHE_VERSION,
        "store_name": store.name,
        "store_root": store_root,
        "fingerprint": fp_list,
        "digest": digest,
        "files": files_rows,
    }
    try:
        atomic_write_bytes(cache_path, msgspec.json.encode(payload), durable=False)
        atomic_write_bytes(files_cache_path, msgspec.json.encode(files_payload), durable=False)
    except OSError as exc:
        logger.debug("source provenance sidecar write skipped for %s: %s", cache_path, exc)
        return


def _write_files_sidecar(
    store: MetadataStore,
    fingerprint: Fingerprint,
    digest: str | None,
    files: tuple[SourceFilePurpose, ...],
) -> None:
    if digest is None:
        return

    from rebrew.utils import atomic_write_bytes

    files_cache_path = _source_files_cache_file(store.path)
    files_payload = {
        "version": _SOURCE_CACHE_VERSION,
        "store_name": store.name,
        "store_root": os.fspath(store.root),
        "fingerprint": [list(part) for part in fingerprint],
        "digest": digest,
        "files": [[r.file, r.module, r.purpose] for r in files],
    }
    try:
        atomic_write_bytes(files_cache_path, msgspec.json.encode(files_payload), durable=False)
    except OSError as exc:
        logger.debug("source files sidecar write skipped for %s: %s", files_cache_path, exc)


def _read(
    store: MetadataStore, fingerprint: Fingerprint
) -> tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]]:
    key = (store.path, store.name, store.root, fingerprint)
    with _READ_CACHE_LOCK:
        cached = _READ_CACHE.get(key)
    if cached is not None:
        return cached
    digest = _fingerprint_digest(store, fingerprint)
    sidecar = _read_source_sidecar(store, fingerprint, digest)
    if sidecar is not None:
        with _READ_CACHE_LOCK:
            if key not in _READ_CACHE and len(_READ_CACHE) >= 16:
                _READ_CACHE.pop(next(iter(_READ_CACHE)))
            _READ_CACHE[key] = sidecar
            if key not in _FILES_CACHE and len(_FILES_CACHE) >= 16:
                _FILES_CACHE.pop(next(iter(_FILES_CACHE)))
            _FILES_CACHE[key] = sidecar[1]
        return sidecar
    document = read_metadata_readonly(store, "source metadata")
    parse_metadata_doc(
        document,
        known_fields=_FUNCTION_FIELDS,
        source=str(store.path),
        version=FUNCTION_FORMAT_VERSION,
        deepcopy=False,
        validate_source=False,
    )
    source = document.get("source", {"definitions": {}, "files": {}})
    result = validate_source_document(source)
    _write_source_sidecar(store, fingerprint, digest, result)
    with _READ_CACHE_LOCK:
        if key not in _READ_CACHE and len(_READ_CACHE) >= 16:
            _READ_CACHE.pop(next(iter(_READ_CACHE)))
        _READ_CACHE[key] = result
        if key not in _FILES_CACHE and len(_FILES_CACHE) >= 16:
            _FILES_CACHE.pop(next(iter(_FILES_CACHE)))
        _FILES_CACHE[key] = result[1]
    return result


def _read_files(store: MetadataStore, fingerprint: Fingerprint) -> tuple[SourceFilePurpose, ...]:
    key = (store.path, store.name, store.root, fingerprint)
    with _READ_CACHE_LOCK:
        cached_files = _FILES_CACHE.get(key)
        if cached_files is not None:
            return cached_files
        cached_full = _READ_CACHE.get(key)
        if cached_full is not None:
            return cached_full[1]
    digest = _fingerprint_digest(store, fingerprint)
    files = _read_files_sidecar(store, fingerprint, digest)
    if files is not None:
        with _READ_CACHE_LOCK:
            if key not in _FILES_CACHE and len(_FILES_CACHE) >= 16:
                _FILES_CACHE.pop(next(iter(_FILES_CACHE)))
            _FILES_CACHE[key] = files
        return files
    result = _read(store, fingerprint)
    if not _source_files_cache_file(store.path).exists():
        _write_files_sidecar(store, fingerprint, digest, result[1])
    return result[1]


def _load(directory: Path) -> tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]]:
    path = resolved_store_path(directory, SOURCE_PROVENANCE_FILENAME)
    metadata_format(path)
    store = metadata_store(path)
    fingerprint = store.fingerprint()
    return _read(store, fingerprint) if fingerprint else ((), ())


def load_source_provenance(directory: Path) -> tuple[AssemblyProvenance, ...]:
    """Read immutable records, rejecting malformed stores instead of trusting evidence."""
    return _load(directory)[0]


def document_assembly(
    directory: Path,
    file: Path,
    symbol: str,
    module: str,
    evidence: str | None,
    *,
    dry_run: bool = False,
    condition: tuple[Mapping[str, str], Collection[str]] | None = None,
) -> dict[str, Any]:
    """Record or clear evidence atomically; never write target identities or verdicts.

    *condition* selects the target's definition when branches of the file
    define *symbol* several times (see :func:`function_definition_hashes`).
    """
    directory = directory.resolve()
    file = (directory / file).resolve()
    relative = file.relative_to(directory).as_posix()
    validate_identity_file(relative)
    if not is_safe_c_ident(symbol) or not module.strip():
        raise ValueError("a C symbol and target module are required")
    module = preset_module_key(module)
    entry = None
    if evidence is not None:
        source, _ = read_source_text(file)
        hashes = function_definition_hashes(source, condition)
        if symbol not in hashes:
            raise ValueError(f"{symbol!r} has no unique parseable definition in {relative}")
        entry = {"source_hash": hashes[symbol], "evidence": evidence.strip()}
        validate_source_metadata(
            {"definitions": {relative: {symbol: {module: entry}}}, "files": {}}
        )
    path = directory / SOURCE_PROVENANCE_FILENAME
    report = {
        "file": relative,
        "symbol": symbol,
        "module": module,
        "evidence": entry,
        "cleared": entry is None,
        "dry_run": dry_run,
    }
    if dry_run:
        load_source_provenance(directory)
        return report
    with metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME):
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        doc = store.setdefault("source", {"definitions": {}, "files": {}})
        nfc_source_section(doc)
        definitions = doc.setdefault("definitions", {})
        modules = definitions.get(relative, {}).get(symbol, {})
        if modules.get(module) == entry:
            return report
        if entry is None:
            del modules[module]
            if not modules:
                del definitions[relative][symbol]
            if not definitions[relative]:
                del definitions[relative]
            if not definitions:
                doc["definitions"] = tomlkit.table()
        else:
            definitions.setdefault(relative, {}).setdefault(symbol, {})[module] = entry
        metadata_store(path).write(store, "function metadata")
        _invalidate_after_write(path)
    return report


#: Definition and support-file paths of a validated ``source`` table by store
#: fingerprint: a rename checks them before its transaction and again inside it.
_PATHS_CACHE: dict[
    tuple[Path, str, Path, Fingerprint],
    tuple[frozenset[str], frozenset[str]],
] = {}
_PATHS_CACHE_MAX = 16


def _source_paths(path: Path, version: int) -> tuple[frozenset[str], frozenset[str]]:
    """Paths under ``source.definitions`` and ``source.files``, after validating the store."""
    reader = metadata_store(path)
    fingerprint = reader.fingerprint()
    key = (reader.path, reader.name, reader.root, fingerprint)
    with _READ_CACHE_LOCK:
        cached = _PATHS_CACHE.get(key)
    if cached is not None:
        return cached
    if version == FUNCTION_FORMAT_VERSION and fingerprint and len(fingerprint) <= 1:
        defs, files = _read(reader, fingerprint)
        result = frozenset(r.file for r in defs), frozenset(r.file for r in files)
    else:
        current = reader.read(
            "function metadata",
            validate=lambda member: parse_metadata_doc(
                member,
                known_fields=_FUNCTION_FIELDS,
                source=str(path),
                version=version,
                deepcopy=False,
            ),
        )
        parse_metadata_doc(
            current,
            known_fields=_FUNCTION_FIELDS,
            source=str(path),
            version=version,
            deepcopy=False,
        )
        source = current.get("source", {"definitions": {}, "files": {}})
        nfc_source_section(source)
        result = frozenset(source["definitions"]), frozenset(source["files"])
    if fingerprint and reader.fingerprint() == fingerprint:
        with _READ_CACHE_LOCK:
            if key not in _PATHS_CACHE and len(_PATHS_CACHE) >= _PATHS_CACHE_MAX:
                _PATHS_CACHE.pop(next(iter(_PATHS_CACHE)))
            _PATHS_CACHE[key] = result
    return result


def _counterpart_hash_pairs(
    before: str, after: str, old_symbol: str, new_symbol: str
) -> dict[str, list[tuple[str, str]]]:
    """Pair interleaved definitions in source order under their original names."""
    before_spans = definition_spans(before)
    originals = sorted(
        (start, end, symbol, bounded)
        for symbol in (old_symbol, new_symbol)
        for start, end, bounded in before_spans.get(symbol, ())
    )
    after_spans = definition_spans(after)
    successors = sorted(after_spans.get(new_symbol, ()))
    if (
        after_spans.get(old_symbol)
        or len(originals) != len(successors)
        or not all(item[-1] for item in (*originals, *successors))
    ):
        return {}
    before_bytes, after_bytes = (
        source.encode("utf-8", errors="surrogateescape") for source in (before, after)
    )
    partitions: dict[str, list[tuple[str, str]]] = {}
    for (start, end, symbol, _), (new_start, new_end, _) in zip(originals, successors, strict=True):
        previous = hashlib.sha256(before_bytes[start:end]).hexdigest()
        current = hashlib.sha256(after_bytes[new_start:new_end]).hexdigest()
        partitions.setdefault(symbol, []).append((previous, current))
    return partitions


def rename_source_provenance(
    directory: Path,
    edits: dict[Path, tuple[str, str]],
    *,
    symbol_rename: tuple[str, str] | None = None,
    move: tuple[Path, Path] | None = None,
    dry_run: bool = False,
) -> None:
    """Follow mechanical source renames without making stale evidence current."""
    directory = directory.resolve()
    path = directory / SOURCE_PROVENANCE_FILENAME
    if (not edits and move is None) or not metadata_store(path).exists():
        return
    with nullcontext() if dry_run else metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME):
        definition_paths, file_paths = _source_paths(path, metadata_format(path))
        edit_paths = {
            resolved.relative_to(directory).as_posix()
            for file in edits
            if (resolved := resolved_path(file)).is_relative_to(directory)
        }
        # Resolve the move pair once for the early exit, files remap, each
        # edit's destination test, and the pure-move definitions remap.
        resolved_move = (resolved_path(move[0]), resolved_path(move[1])) if move else None
        move_path = resolved_move[0].relative_to(directory).as_posix() if resolved_move else None
        if resolved_move:
            resolved_move[1].relative_to(directory)
        if not (
            edit_paths.intersection(definition_paths)
            or (move_path and move_path in file_paths)
            or (move_path and not edits and move_path in definition_paths)
        ):
            return
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        doc = store.setdefault("source", {"definitions": {}, "files": {}})
        nfc_source_section(doc)
        definitions = doc["definitions"]
        changed = False
        if move and resolved_move is not None:
            old_relative = resolved_move[0].relative_to(directory).as_posix()
            new_relative = resolved_move[1].relative_to(directory).as_posix()
            files = doc["files"]
            if old_relative != new_relative and old_relative in files:
                if new_relative in files:
                    raise ValueError(f"source file metadata already exists for {new_relative}")
                files[new_relative] = files.pop(old_relative)
                changed = True
        for file, (before, after) in edits.items():
            file = resolved_path(file)
            if not file.is_relative_to(directory):
                continue
            relative = file.relative_to(directory).as_posix()
            records = definitions.get(relative)
            if not records:
                continue
            destination = resolved_move[1] if resolved_move and file == resolved_move[0] else file
            new_relative = destination.relative_to(directory).as_posix()
            if new_relative != relative and new_relative in definitions:
                raise ValueError(f"source provenance already exists for {new_relative}")
            old_versions, new_versions = (definition_versions(text) for text in (before, after))
            old_symbol, new_symbol = symbol_rename or ("", "")
            rekey = old_symbol in records and old_symbol != new_symbol
            if rekey:
                overlaps = records[old_symbol].keys() & records.get(new_symbol, {}).keys()
                if overlaps:
                    modules = ", ".join(sorted(overlaps))
                    raise ValueError(
                        f"source provenance already exists for {relative}:{new_symbol} ({modules})"
                    )
            counterpart = (
                _counterpart_hash_pairs(before, after, old_symbol, new_symbol)
                if symbol_rename
                and old_symbol != new_symbol
                and new_symbol in definition_spans(before)
                else None
            )
            for symbol, entries in records.items():
                if counterpart is not None and symbol in (old_symbol, new_symbol):
                    pairs = counterpart.get(symbol, ())
                else:
                    target_symbol = new_symbol if rekey and symbol == old_symbol else symbol
                    old_hashes = old_versions.get(symbol, ())
                    new_hashes = new_versions.get(target_symbol, ())
                    if len(old_hashes) != len(new_hashes):
                        continue
                    pairs = zip(old_hashes, new_hashes, strict=True)
                # Follow source order, but do not guess when identical originals diverge.
                destinations: dict[str, set[str]] = {}
                for previous, current in pairs:
                    destinations.setdefault(previous, set()).add(current)
                for entry in entries.values():
                    digests = destinations.get(entry["source_hash"])
                    if digests and len(digests) == 1:
                        (digest,) = digests
                        if digest != entry["source_hash"]:
                            entry["source_hash"] = digest
                            changed = True
            if rekey:
                records.setdefault(new_symbol, {}).update(records.pop(old_symbol))
                changed = True
            if new_relative != relative:
                del definitions[relative]
                definitions[new_relative] = records
                changed = True
        if move and not edits and resolved_move is not None:
            # A pure move keeps definitions and hashes and rekeys the path,
            # else evidence stays filed under a path nobody reads.
            old_relative = resolved_move[0].relative_to(directory).as_posix()
            new_relative = resolved_move[1].relative_to(directory).as_posix()
            if old_relative != new_relative and old_relative in definitions:
                if new_relative in definitions:
                    raise ValueError(f"source provenance already exists for {new_relative}")
                definitions[new_relative] = definitions.pop(old_relative)
                changed = True
        if changed and not dry_run:
            metadata_store(path).write(store, "function metadata")
            _invalidate_after_write(path)


def move_source_provenance(
    directory: Path, moves: Sequence[tuple[Path, Path]], *, dry_run: bool = False
) -> None:
    """Move matching definition evidence and support-file purposes in one locked write."""
    _move_source_provenance(directory, moves, dry_run=dry_run)


def move_definition_provenance(
    directory: Path, moves: Sequence[tuple[Path, Path, str, str]], *, dry_run: bool = False
) -> None:
    """Follow definition moves selected by old path, new path, symbol and module."""
    _move_source_provenance(directory, moves, dry_run=dry_run)


def _move_source_provenance(
    directory: Path,
    moves: Sequence[tuple[Path, Path] | tuple[Path, Path, str, str]],
    *,
    dry_run: bool = False,
) -> None:
    """Follow several byte-preserving source moves, in order, in one locked write.

    A path pair moves all records at that path. Adding a symbol and module
    selects only the evidence for that definition and target. All or nothing:
    a move whose records would stay behind (the destination already holds
    evidence, or lies outside *directory*) raises :class:`ValueError` naming
    it, and nothing is written.  *dry_run* runs the same checks and writes
    nothing, so a caller can refuse before its own writes.
    """
    directory = directory.resolve()
    path = directory / SOURCE_PROVENANCE_FILENAME
    if not moves or not metadata_store(path).exists():
        return
    relative: list[tuple[str, str | None, tuple[str, str] | None]] = []
    for move in moves:
        old_path, new_path = resolved_path(move[0]), resolved_path(move[1])
        if not old_path.is_relative_to(directory):
            continue  # no record can be filed under it
        relative.append(
            (
                old_path.relative_to(directory).as_posix(),
                new_path.relative_to(directory).as_posix()
                if new_path.is_relative_to(directory)
                else None,
                (move[2], preset_module_key(move[3])) if len(move) == 4 else None,
            )
        )
    # A dry run is a check: the real move re-checks under the lock and raises.
    lock = (
        contextlib.nullcontext()
        if dry_run
        else metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME)
    )
    with lock:
        definition_paths, file_paths = _source_paths(path, metadata_format(path))
        # A later move can start where an earlier one ended.
        reached = definition_paths | file_paths | {new for _, new, _ in relative if new}
        if not any(old_rel in reached for old_rel, _, _ in relative):
            return
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        doc = store.setdefault("source", {"definitions": {}, "files": {}})
        nfc_source_section(doc)
        files, definitions = doc["files"], doc["definitions"]
        refused: list[str] = []
        changed = False
        for old_rel, new_rel, selected in relative:
            if old_rel == new_rel:
                continue
            if selected is not None:
                symbol, module = selected
                old_symbols = definitions.get(old_rel, {})
                old_modules = old_symbols.get(symbol, {})
                if module not in old_modules:
                    continue
                if new_rel is None:
                    refused.append(f"{old_rel}: {symbol} ({module}) would leave the metadata tree")
                    continue
                new_modules = definitions.setdefault(new_rel, {}).setdefault(symbol, {})
                if module in new_modules:
                    refused.append(f"{new_rel} already holds evidence for {symbol} ({module})")
                    continue
                new_modules[module] = old_modules.pop(module)
                if not old_modules:
                    del old_symbols[symbol]
                if not old_symbols:
                    del definitions[old_rel]
                changed = True
                continue
            if old_rel not in files and old_rel not in definitions:
                continue
            if new_rel is None:
                refused.append(f"{old_rel}: its evidence would leave the metadata tree")
                continue
            conflicts = [
                f"{new_rel} already holds evidence for {symbol} ({module})"
                for symbol, modules in definitions.get(old_rel, {}).items()
                for module, entry in modules.items()
                if definitions.get(new_rel, {}).get(symbol, {}).get(module, entry) != entry
            ]
            conflicts += [
                f"{new_rel} already has a purpose ({module})"
                for module, entry in files.get(old_rel, {}).items()
                if files.get(new_rel, {}).get(module, entry) != entry
            ]
            if conflicts:
                refused += conflicts
                continue
            for module, entry in files.pop(old_rel, {}).items():
                files.setdefault(new_rel, {})[module] = entry
            for symbol, modules in definitions.pop(old_rel, {}).items():
                definitions.setdefault(new_rel, {}).setdefault(symbol, {}).update(modules)
            changed = True
        if refused:
            raise ValueError("source evidence cannot follow: " + "; ".join(refused))
        if changed and not dry_run:
            metadata_store(path).write(store, "function metadata")
            _invalidate_after_write(path)


def load_source_files(directory: Path) -> tuple[SourceFilePurpose, ...]:
    """Read validated file metadata; source comments never supply file purpose."""
    path = resolved_store_path(directory, SOURCE_PROVENANCE_FILENAME)
    metadata_format(path)
    store = metadata_store(path)
    fingerprint = store.fingerprint()
    return _read_files(store, fingerprint) if fingerprint else ()


def set_source_file(directory: Path, file: str, module: str, purpose: str) -> None:
    """Record a support file's purpose under the shared metadata lock."""
    path = directory / SOURCE_PROVENANCE_FILENAME
    module_key = preset_module_key(module)
    entry = {file: {module_key: {"purpose": purpose}}}
    validate_source_files(entry)
    with metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME):
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        doc = store.setdefault("source", {"definitions": {}, "files": {}})
        nfc_source_section(doc)
        modules = doc["files"].setdefault(file, {})
        if modules.get(module_key) == {"purpose": purpose}:
            return
        modules[module_key] = {"purpose": purpose}
        validate_source_metadata(doc)
        metadata_store(path).write(store, "function metadata")
        _invalidate_after_write(path)


def remove_source_files(directory: Path, entries: Sequence[tuple[str, str]]) -> int:
    """Remove support-file purposes ``(file, module)`` in one locked write; return the count.

    A file left with no module purpose loses its entry. Absent entries are no-ops.
    """
    path = directory / SOURCE_PROVENANCE_FILENAME
    with metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME):
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        source = store.get("source", {})
        nfc_source_section(source)
        files = source.get("files", {})
        removed = 0
        for file, module in entries:
            modules = files.get(file)
            if modules is None or modules.pop(preset_module_key(module), None) is None:
                continue
            removed += 1
            if not modules:
                del files[file]
        if removed:
            validate_source_metadata(store["source"])
            metadata_store(path).write(store, "function metadata")
            _invalidate_after_write(path)
        return removed


def plan_source_rehome(
    directory: Path,
    source_texts: dict[str, str],
    destination: str,
    merged_text: str,
) -> tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]]:
    """Plan rehoming reviewed source evidence without making stale records current.

    Inputs are metadata-relative source identities and their exact source text.
    Conflicting destination evidence or purposes are refused, never overwritten.
    The returned full records can be published with ``replace_source_metadata``
    under the same reviewed metadata transaction as source and binding edits.
    """
    validate_identity_file(destination)
    for path in source_texts:
        validate_identity_file(path)
    provenance_records, file_records = _load(directory)
    definitions: dict[tuple[str, str, str], AssemblyProvenance] = {}
    files: dict[tuple[str, str], SourceFilePurpose] = {}
    new_versions: dict[str, tuple[str, ...]] | None = None
    old_versions: dict[str, dict[str, tuple[str, ...]]] = {}
    for record in provenance_records:
        if record.file == destination and destination not in source_texts:
            raise ValueError(f"destination {destination} has unselected source evidence")
        if record.file in source_texts:
            if new_versions is None:
                new_versions = definition_versions(merged_text)
            merged_hashes = new_versions.get(record.symbol, ())
            if not merged_hashes:
                raise ValueError(f"merged output has no parseable definition for {record.symbol}")
            if record.file not in old_versions:
                old_versions[record.file] = definition_versions(source_texts[record.file])
            source_hash = record.source_hash
            if (
                source_hash in old_versions[record.file].get(record.symbol, ())
                and source_hash not in merged_hashes
            ):
                if len(merged_hashes) > 1:
                    raise ValueError(
                        f"merged output changes the reviewed definition of {record.symbol}"
                    )
                source_hash = merged_hashes[0]
            record = replace(record, file=destination, source_hash=source_hash)
        key = (record.file, record.symbol, record.module)
        if key in definitions and definitions[key] != record:
            raise ValueError(
                f"conflicting source evidence for {record.file}:{record.symbol}:{record.module}"
            )
        definitions[key] = record
    for file_record in file_records:
        if file_record.file == destination and destination not in source_texts:
            raise ValueError(f"destination {destination} has an unselected support purpose")
        if file_record.file in source_texts:
            file_record = replace(file_record, file=destination)
        file_key = (file_record.file, file_record.module)
        if file_key in files and files[file_key] != file_record:
            raise ValueError(
                f"conflicting source purposes for {file_record.file}:{file_record.module}"
            )
        files[file_key] = file_record
    return tuple(definitions.values()), tuple(files.values())


def replace_source_metadata(
    directory: Path,
    definitions: Sequence[AssemblyProvenance],
    files: Sequence[SourceFilePurpose],
    *,
    expected_hash: str | None,
) -> None:
    """Replace source metadata from reviewed records, requiring the prior byte digest."""
    doc = tomlkit.document()
    doc.update({"definitions": {}, "files": {}})
    for record in definitions:
        modules = doc["definitions"].setdefault(record.file, {}).setdefault(record.symbol, {})
        if record.module in modules:
            raise ValueError(f"duplicate definition {record.file}:{record.symbol}:{record.module}")
        modules[record.module] = {"source_hash": record.source_hash, "evidence": record.evidence}
    for file_record in files:
        modules = doc["files"].setdefault(file_record.file, {})
        if file_record.module in modules:
            raise ValueError(f"duplicate source file {file_record.file}:{file_record.module}")
        modules[file_record.module] = {"purpose": file_record.purpose}
    validate_source_metadata(doc)
    path = directory / SOURCE_PROVENANCE_FILENAME
    with metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME):
        current = metadata_store(path).digest()
        if current != expected_hash:
            raise ValueError(f"{path} changed since its records were reviewed")
        store = load_metadata_for_write(path, "function metadata", known_fields=_FUNCTION_FIELDS)
        store["source"] = doc
        metadata_store(path).write(store, "function metadata")
        _invalidate_after_write(path)


def consolidate_source_metadata(
    directory: Path, *, dry_run: bool = False, expected_digest: str | None = None
) -> dict[str, Any]:
    """Upgrade reviewed format-2 functions and source evidence to the single format-3 store."""
    directory = directory.resolve()
    function_path = directory / SOURCE_PROVENANCE_FILENAME
    selected = metadata_store(function_path)
    if selected.name != "toml":
        raise ValueError("source consolidation requires the TOML backend; migrate to toml first")
    legacy = metadata_store(directory / "rebrew-source.toml")
    source_path = legacy.path
    with (
        nullcontext() if dry_run else metadata_write_lock(directory, SOURCE_PROVENANCE_FILENAME),
        nullcontext() if dry_run else metadata_write_lock(directory, source_path.name),
    ):
        function_raw = selected.snapshot()
        source_raw = legacy.snapshot()
        digest = hashlib.sha256()
        for name, raw in ((function_path.name, function_raw), (source_path.name, source_raw)):
            # ``surrogateescape``: non-UTF-8 filenames hash raw bytes instead
            # of raising; valid UTF-8 hashes identically.
            digest.update(name.encode("utf-8", errors="surrogateescape"))
            digest.update(b"\0missing\0" if raw is None else b"\0present\0" + raw)
        input_digest = digest.hexdigest()
        if function_raw is not None:
            store: dict[str, Any] = (
                dict(read_metadata_readonly(selected, "legacy function metadata"))
                if dry_run
                else selected.read("legacy function metadata", roundtrip=True)
            )
        else:
            store = tomlkit.document()
        version = store.get("format", 2)
        if (not isinstance(version, int) or isinstance(version, bool)) or version not in {
            2,
            FUNCTION_FORMAT_VERSION,
        }:
            raise ValueError("source consolidation requires format-2 or current format-3 functions")
        parsed_functions: dict[Any, Any] | None = None
        if function_raw is not None:
            parsed_functions = parse_metadata_doc(
                store,
                known_fields=_FUNCTION_FIELDS,
                source=str(function_path),
                version=version,
                deepcopy=False,
            )
        imported: dict[str, Any] = {"definitions": {}, "files": {}}
        if source_raw is not None:
            old_source = (
                read_metadata_readonly(legacy, "legacy source metadata")
                if dry_run
                else legacy.read("legacy source metadata", roundtrip=True)
            )
            if (
                set(old_source) != {"format", "definitions", "files"}
                or (
                    not isinstance(old_source["format"], int)
                    or isinstance(old_source["format"], bool)
                )
                or old_source["format"] != 2
            ):
                raise ValueError(
                    "source consolidation requires format = 2, definitions and files in rebrew-source.toml"
                )
            imported = {"definitions": old_source["definitions"], "files": old_source["files"]}
            validate_source_metadata(imported)
            if "source" in store and store["source"] != imported:
                raise ValueError(
                    "function source section conflicts with rebrew-source.toml; no files changed"
                )
            store["source"] = imported
        records, files = validate_source_document(
            store.get("source", {"definitions": {}, "files": {}})
        )
        changed = (
            function_raw is None or version != FUNCTION_FORMAT_VERSION or source_raw is not None
        )
        store["format"] = FUNCTION_FORMAT_VERSION
        if changed or parsed_functions is None:
            parsed_functions = parse_metadata_doc(
                store,
                source=str(function_path),
                version=FUNCTION_FORMAT_VERSION,
                deepcopy=False,
            )
        report = {
            "dry_run": dry_run,
            "input_digest": input_digest,
            "changed": changed,
            "functions": len(parsed_functions),
            "definitions": len(records),
            "files": len(files),
            "retired_source_store": source_raw is not None,
        }
        if not dry_run:
            if expected_digest != input_digest:
                raise ValueError(
                    "the source records changed since the preview, or --expected-digest is missing; "
                    "run the command with --dry-run and pass its input digest"
                )
            if changed:
                selected.write(store, "function metadata")
                _invalidate_after_write(function_path)
                try:
                    legacy.remove()
                except OSError as original_error:
                    # The function store already holds the imported source.
                    # A failing rollback must not replace the removal error,
                    # or the log would name only the second failure.
                    try:
                        if function_raw is None:
                            selected.remove()
                        else:
                            selected.write(
                                tomlkit.parse(function_raw.decode("utf-8")),
                                "function metadata",
                            )
                        _invalidate_after_write(function_path)
                    except OSError as rollback_error:
                        raise OSError(
                            f"source consolidation could not retire {source_path.name} "
                            f"({original_error}) and could not roll the function "
                            f"store back ({rollback_error})"
                        ) from original_error
                    raise
        return report
