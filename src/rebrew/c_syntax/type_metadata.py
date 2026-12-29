"""Stable type identities with target-specific compiler and native layout evidence."""

import re
from functools import lru_cache
lazy import hashlib
lazy import json
lazy import shlex
lazy from dataclasses import replace
lazy from pathlib import Path
lazy from tempfile import TemporaryDirectory
lazy from typing import Any

lazy import tomlkit

lazy from rebrew.c_syntax.conditionals import compile_condition, compiled_view
lazy from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.functions import validate_identity_file
lazy from rebrew.metadata.storage import metadata_store, metadata_write_lock
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import (
    path_identity,
    preset_module_key,
    read_source_text,
    resolved_path,
    sha256_file,
    within_char_limit,
)
lazy from rebrew.verify.hash import entry_headers_fp

TYPE_METADATA_FILENAME = "rebrew-types.toml"
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
_TYPE_IDENTITY_RE = re.compile(r"[A-Za-z_][A-Za-z_0-9.-]*")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


_HASH_FIELDS = ("source_hash", "headers_hash", "context_hash", "binary_hash")
_FIELDS = frozenset(
    (
        "file",
        "symbol",
        "size",
        "native_size",
        "extent",
        "evidence",
        "offsets",
        "cflags",
        *_HASH_FIELDS,
    )
)
_DOC_KEYS = frozenset(("format", "types"))
_ALLOWED_FIELDS = _FIELDS | frozenset(("path_history", "path_revalidation_required"))
_HISTORY_FIELDS = _FIELDS | frozenset(("freshness",))
_EXTENTS = frozenset(("allocation", "stride"))
_BAD_FILE_RE = re.compile(r'[\\"\n\r]')


@lru_cache(maxsize=16)
def _struct_spec_query(language: Any) -> Any:
    """Return a cached tree-sitter query matching struct specifiers."""
    from tree_sitter import Query

    return Query(language, "(struct_specifier) @s")


@lru_cache(maxsize=16)
def _typedef_decl_query(language: Any) -> Any:
    """Return a cached tree-sitter query matching typedef declarators."""
    from tree_sitter import Query

    return Query(language, "(type_definition declarator: (_) @d)")


def struct_definition_names(source: str) -> set[str]:
    """Find unique parseable struct definitions by their typedef or tag name."""
    if "struct" not in source:
        return set()
    from tree_sitter import QueryCursor

    tree, raw = parse_c_source(mask_msvc_syntax(source))
    counts: dict[str, int] = {}
    for node in (
        QueryCursor(_struct_spec_query(tree.language)).captures(tree.root_node).get("s", ())
    ):
        if node.child_by_field_name("body") is None:
            continue
        inc = 2 if node.has_error else 1
        tag = node.child_by_field_name("name")
        tag_name = (
            raw[tag.start_byte : tag.end_byte].decode("utf-8", errors="surrogateescape")
            if tag is not None and tag.type == "type_identifier"
            else None
        )
        parent = node.parent
        decl = (
            parent.child_by_field_name("declarator")
            if parent is not None and parent.type == "type_definition"
            else None
        )
        decl_name = (
            raw[decl.start_byte : decl.end_byte].decode("utf-8", errors="surrogateescape")
            if decl is not None and decl.type == "type_identifier"
            else None
        )
        if tag_name is not None:
            counts[tag_name] = counts.get(tag_name, 0) + inc
        if decl_name is not None and decl_name != tag_name:
            counts[decl_name] = counts.get(decl_name, 0) + inc
    return {name for name, count in counts.items() if count == 1}


def validate_type_document(doc: Any) -> list[dict[str, Any]]:
    """Validate a parsed ``rebrew-types.toml`` document and flatten its rows.

    *doc* must be exactly ``{"format": 1, "types": {...}}``.  Module names must
    already be in ``preset_module_key`` form, every row carries the complete
    field set (a contained ``.c``/``.h`` file, a C-identifier symbol, positive
    ``size`` within ``native_size``, an ``allocation``/``stride`` extent,
    non-empty evidence, offsets inside the C view, and SHA-256 hashes), and one
    ``(module, file, symbol)`` binding cannot belong to two type identities.
    Returns one row per type/module pair with the identity under ``"id"``, or
    raises ``ValueError`` for the first violation.
    """
    if (
        not isinstance(doc, dict)
        or doc.keys() != _DOC_KEYS
        or not isinstance(doc["format"], int)
        or isinstance(doc["format"], bool)
        or doc["format"] != 1
        or not isinstance(doc["types"], dict)
    ):
        raise ValueError("type metadata requires format = 1 and a types table")
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    valid_modules: set[str] = set()
    valid_files: set[str] = set()
    type_id_match = _TYPE_IDENTITY_RE.fullmatch
    ident_match = _IDENTIFIER.fullmatch
    sha_match = _SHA256_HEX_RE.fullmatch
    bad_file_search = _BAD_FILE_RE.search
    for identity, modules in doc["types"].items():
        if (
            not isinstance(identity, str)
            or not type_id_match(identity)
            or not isinstance(modules, dict)
            or not modules
        ):
            raise ValueError(f"invalid type identity {identity!r}")
        for module, entry in modules.items():
            if not isinstance(module, str) or not module:
                raise ValueError(f"invalid type record {identity!r}:{module!r}")
            if module not in valid_modules:
                if preset_module_key(module) != module:
                    raise ValueError(f"invalid type record {identity!r}:{module!r}")
                valid_modules.add(module)
            if not isinstance(entry, dict) or not (_FIELDS <= entry.keys() <= _ALLOWED_FIELDS):
                raise ValueError(f"invalid type record {identity!r}:{module!r}")
            file, symbol = entry["file"], entry["symbol"]
            if not isinstance(file, str) or not file:
                raise ValueError("type file must be a contained C source or header")
            if file not in valid_files:
                if (
                    validate_identity_file(file) != file
                    or not is_folded_suffix(Path(file), ".c", ".h")
                    or bad_file_search(file) is not None
                ):
                    raise ValueError("type file must be a contained C source or header")
                valid_files.add(file)
            if not isinstance(symbol, str) or not ident_match(symbol):
                raise ValueError("type symbol must be a C identifier")
            size = entry["size"]
            native_size = entry["native_size"]
            if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
                raise ValueError("type size must be a positive integer")
            if (
                not isinstance(native_size, int)
                or isinstance(native_size, bool)
                or native_size <= 0
            ):
                raise ValueError("type native_size must be a positive integer")
            extent = entry["extent"]
            if size > native_size or not isinstance(extent, str) or extent not in _EXTENTS:
                raise ValueError("C view must fit the evidenced native allocation or stride")
            evidence = entry["evidence"]
            if (
                not isinstance(evidence, str)
                or not evidence.strip()
                or not within_char_limit(evidence, 2000)
            ):
                raise ValueError("type evidence must contain 1 to 2,000 characters")
            if not isinstance(entry["cflags"], str):
                raise ValueError("type cflags must be a string")
            offsets = entry["offsets"]
            if not isinstance(offsets, dict):
                raise ValueError("type offsets require member identifiers within the C view")
            for k, v in offsets.items():
                if (
                    not isinstance(k, str)
                    or not ident_match(k)
                    or not isinstance(v, int)
                    or isinstance(v, bool)
                    or not 0 <= v < size
                ):
                    raise ValueError("type offsets require member identifiers within the C view")
            for field in _HASH_FIELDS:
                hval = entry[field]
                if not isinstance(hval, str) or not sha_match(hval):
                    raise ValueError(f"invalid type {field}")
            if (
                "path_revalidation_required" in entry
                and entry["path_revalidation_required"] is not True
            ):
                raise ValueError("type path revalidation marker must be true")
            history = entry.get("path_history")
            if history is not None:
                if not isinstance(history, list) or not history:
                    raise ValueError("type path history must be a nonempty list")
                for prior in history:
                    if (
                        not isinstance(prior, dict)
                        or prior.keys() != _HISTORY_FIELDS
                        or prior["freshness"] != "unassessed"
                    ):
                        raise ValueError("invalid type path history")
                    validate_type_document(
                        {"format": 1, "types": {"prior": {module: {k: prior[k] for k in _FIELDS}}}}
                    )
            if entry.get("path_revalidation_required") and not history:
                raise ValueError("type path revalidation requires path history")
            binding = (module, file, symbol)
            if binding in seen:
                raise ValueError(
                    f"{module}:{file}:{symbol} is already bound to another type identity"
                )
            seen.add(binding)
            records.append({"id": identity, "module": module, **entry})
    return records


def _read_validated_types(
    store: Any, *, roundtrip: bool = False
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    """Read *store* and capture flattened rows from the single validation pass."""
    validated_doc: Any = None
    validated_rows: list[dict[str, Any]] | None = None

    def _validate(doc: Any) -> list[dict[str, Any]]:
        nonlocal validated_doc, validated_rows
        rows = validate_type_document(doc)
        validated_doc = doc
        validated_rows = rows
        return rows

    doc = store.read("type metadata", validate=_validate, roundtrip=roundtrip)
    if validated_doc is doc and validated_rows is not None:
        return doc, validated_rows
    return doc, None


def load_types(directory: Path) -> list[dict[str, Any]]:
    """Read and validate the managed store, without creating it."""
    path = directory / TYPE_METADATA_FILENAME
    store = metadata_store(path)
    if not store.exists():
        return []
    doc, rows = _read_validated_types(store)
    return rows if rows is not None else validate_type_document(doc)


_CONTEXT_KEYS = (
    "compiler_profile",
    "base_cflags",
    "compiler_includes",
    "shared_dir",
    "defines",
    "compiler_command",
    "compiler_runner",
    "recompile_url",
)


def _context_digest(cfg: ProjectConfig, cflags: str, *, portable: bool) -> str:
    """Digest of the compiler context a type layout was checked under.

    *portable* spells paths under the project root relative to it, so the digest
    does not depend on the checkout location. Earlier releases hashed absolute
    paths; ``portable=False`` reproduces those digests so ``check_types`` and
    ``migrate_context_hashes`` can recognise them.
    """
    root = resolved_path(Path(cfg.root)) if portable and getattr(cfg, "root", None) else None
    root_prefix = f"{root}/" if root is not None else ""

    def spell(value: object) -> str:
        if root is not None and isinstance(value, (str, Path)) and str(value):
            p = Path(value)
            resolved = resolved_path(p)
            if p.is_absolute() and resolved.is_relative_to(root):
                return resolved.relative_to(root).as_posix()
        return str(value).replace(root_prefix, "") if root is not None else str(value)

    context = {key: spell(getattr(cfg, key, "")) for key in _CONTEXT_KEYS}
    context["cflags"] = cflags
    return hashlib.sha256(json.dumps(context, sort_keys=True).encode("utf-8")).hexdigest()


def _file_source_info(file: Path) -> tuple[set[str], str]:
    """Read *file* once and return ``(struct_names, source_sha256)``."""
    source, encoding = read_source_text(file)
    names = struct_definition_names(source)
    # Hash the bytes just decoded instead of re-reading the file: the caller
    # already holds the whole text, so a second open+read per type row (the
    # migrate/check loops call this once per record) is pure I/O.  Safe only
    # when the decode was lossless: read_source_text decodes with
    # errors="replace", so an unmappable byte became U+FFFD and would hash
    # differently — those files keep hashing the bytes on disk.
    source_hash: str | None = None
    if "\ufffd" not in source:
        try:
            source_hash = hashlib.sha256(source.encode(encoding, errors="strict")).hexdigest()
        except UnicodeEncodeError, LookupError:
            source_hash = None
    if source_hash is None:
        source_hash = sha256_file(file)
    return names, source_hash


def _target_type_source(cfg: ProjectConfig, source: str, cflags: str) -> str:
    defines, undefined = compile_condition(cfg, (cflags,))
    raw = source.encode("utf-8", errors="surrogateescape")
    view, _ = compiled_view(raw, defines, undefined)
    return view.decode("utf-8", errors="surrogateescape")


def _inputs(
    cfg: ProjectConfig,
    file: Path,
    symbol: str,
    cflags: str,
    *,
    binary_hash: str | None = None,
    file_cache: dict[Path, tuple[set[str], str]] | None = None,
    headers_cache: dict[tuple[Path, str], str] | None = None,
    context_cache: dict[tuple[str, bool], str] | None = None,
) -> dict[str, str]:
    if file_cache is not None and file in file_cache:
        names, source_hash = file_cache[file]
    else:
        names, source_hash = _file_source_info(file)
        if file_cache is not None:
            file_cache[file] = (names, source_hash)
    if symbol not in names:
        source, _ = read_source_text(file)
        active_source = _target_type_source(cfg, source, cflags)
        if symbol not in struct_definition_names(active_source):
            raise ValueError(f"{symbol!r} has no unique parseable struct definition in {file}")
    if headers_cache is not None:
        hkey = (file, cflags)
        headers_hash = headers_cache.get(hkey)
        if headers_hash is None:
            headers_hash = headers_cache[hkey] = entry_headers_fp(cfg, file, cflags)
    else:
        headers_hash = entry_headers_fp(cfg, file, cflags)
    if context_cache is not None:
        ckey = (cflags, True)
        context_hash = context_cache.get(ckey)
        if context_hash is None:
            context_hash = context_cache[ckey] = _context_digest(cfg, cflags, portable=True)
    else:
        context_hash = _context_digest(cfg, cflags, portable=True)
    return {
        "source_hash": source_hash,
        "headers_hash": headers_hash,
        "context_hash": context_hash,
        "binary_hash": binary_hash or sha256_file(cfg.target_binary),
    }


def compile_type(cfg: ProjectConfig, record: dict[str, Any]) -> None:
    """Compile C89 sizeof/offsetof assertions with the target compiler; never link."""
    from rebrew.compiler.compile import compile_to_obj, resolve_include_flags
    from rebrew.utils import safe_shlex_split

    file = (cfg.metadata_dir / record["file"]).resolve()
    file.relative_to(cfg.metadata_dir.resolve())
    source, _ = read_source_text(file)
    source = _target_type_source(cfg, source, record["cflags"])
    # A bare tag requires `struct`; a typedef name is already a type expression.
    spelling = record["symbol"]
    typedef = False
    if "typedef" in source:
        from tree_sitter import QueryCursor

        tree, raw = parse_c_source(mask_msvc_syntax(source))
        spelling_bytes = spelling.encode("utf-8", errors="surrogateescape")
        for declarator in (
            QueryCursor(_typedef_decl_query(tree.language)).captures(tree.root_node).get("d", ())
        ):
            if raw[declarator.start_byte : declarator.end_byte] == spelling_bytes:
                typedef = True
                break
    if not typedef:
        spelling = "struct " + spelling
    assertions = [f"sizeof({spelling}) == {record['size']}"]
    assertions.extend(
        f"offsetof({spelling}, {name}) == {offset}" for name, offset in record["offsets"].items()
    )
    with TemporaryDirectory(prefix="rebrew-types-") as temp:
        workdir = Path(temp) / "obj"
        workdir.mkdir()
        probe = Path(temp) / "layout.c"
        probe.write_text(
            '#include <stddef.h>\n#include "'
            + file.as_posix()
            + '"\n'
            + "\n".join(
                f"typedef char rebrew_layout_{i}[({expr}) ? 1 : -1];"
                for i, expr in enumerate(assertions)
            )
            + "\n",
            encoding="utf-8",
            newline="",
        )
        flags = resolve_include_flags(safe_shlex_split(record["cflags"]), file.parent, cfg.root)
        cfg = replace(
            cfg,
            base_cflags=shlex.join(
                resolve_include_flags(safe_shlex_split(cfg.base_cflags), file.parent, cfg.root)
            ),
        )
        includes = [str(file.parent)]
        if cfg.shared_dir and file.parent.is_relative_to(Path(cfg.shared_dir).resolve()):
            includes.append(str(cfg.shared_dir))
        obj, error = compile_to_obj(
            cfg, probe, flags, workdir, extra_include_dirs=includes, use_cache=False
        )
        if not obj:
            raise ValueError(f"type layout compile failed for {record['symbol']}: {error}")


def bind_type(
    cfg: ProjectConfig,
    identity: str,
    file: Path,
    symbol: str,
    size: int,
    native_size: int,
    extent: str,
    evidence: str,
    offsets: dict[str, int],
    *,
    cflags: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Bind or refresh one stable identity after compiler validation, atomically."""
    directory = cfg.metadata_dir.resolve()
    path = directory / TYPE_METADATA_FILENAME
    selected_store = metadata_store(path)
    root = Path(getattr(cfg, "root", None) or selected_store.root)
    config = root / "rebrew-project.toml"

    def config_snapshot() -> tuple[bytes | None, dict[str, Any]]:
        return (config.read_bytes() if config.is_file() else None, path_identity(config))

    initial_config = config_snapshot()
    if initial_config[0] is not None and isinstance(cfg, ProjectConfig):
        from rebrew.config import load_config

        current = load_config(cfg.root, target=cfg.target_name)
        if config_snapshot() != initial_config or current.as_dict() != cfg.as_dict():
            raise ValueError("type target configuration changed; reload and review")
    file = (directory / file).resolve()
    relative = file.relative_to(directory).as_posix()
    module = preset_module_key(cfg.module)
    flags = cfg.cflags if cflags is None else cflags
    entry = {
        "file": relative,
        "symbol": symbol,
        "size": size,
        "native_size": native_size,
        "extent": extent,
        "evidence": evidence.strip(),
        "offsets": offsets,
        "cflags": flags,
        **_inputs(cfg, file, symbol, flags),
    }
    record = validate_type_document({"format": 1, "types": {identity: {module: entry}}})[0]
    before_digest = selected_store.digest()
    preview, preview_rows = _read_validated_types(selected_store, roundtrip=False)
    if selected_store.exists():
        if preview_rows is None:
            validate_type_document(preview)
    else:
        preview["format"] = 1
        preview["types"] = {}
    previous = preview["types"].get(identity, {}).get(module, {})
    if previous.get("path_history"):
        entry["path_history"] = previous["path_history"]
    preview["types"].setdefault(identity, {})[module] = entry
    validate_type_document(preview)
    if not dry_run:
        if selected_store.name not in {"toml", "sqlite"}:
            raise ValueError("type binding requires the TOML or SQLite backend")
        compile_type(cfg, record)
    report = {**record, "dry_run": dry_run, "compiler_checked": not dry_run}
    if dry_run:
        return report
    from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction

    if config_snapshot() != initial_config:
        raise ValueError("type project configuration changed during compilation")
    watched = [file]
    binary = getattr(cfg, "target_binary", None)
    if binary is not None and Path(binary).is_file():
        watched.append(Path(binary))
    expected = coordinated_inputs(directory, [], watched=watched)

    def validate_inputs() -> None:
        if config_snapshot() != initial_config:
            raise ValueError("type project configuration changed during compilation")
        if _inputs(cfg, file, symbol, flags) != {key: entry[key] for key in _HASH_FIELDS}:
            raise ValueError("type inputs changed during compilation; retry after reviewing them")

    with coordinated_transaction(
        directory,
        [],
        expected_inputs=expected,
        watched=watched,
        validate=validate_inputs,
        validate_after=validate_inputs,
        allow_unconfigured=True,
    ):
        tx_store = metadata_store(path)
        doc, doc_rows = _read_validated_types(tx_store, roundtrip=True)
        if tx_store.exists():
            if doc_rows is None:
                validate_type_document(doc)
        else:
            doc["format"] = 1
            doc["types"] = tomlkit.table()
        if tx_store.digest() != before_digest:
            raise ValueError("type metadata changed during compilation; retry after reviewing it")
        if doc["types"].get(identity, {}).get(module) == entry:
            return report
        doc["types"].setdefault(identity, {})[module] = entry
        validate_type_document(doc)
        tx_store.write(doc, "type metadata")
    return report


def _inputs_match(
    cfg: ProjectConfig,
    record: dict[str, Any],
    inputs: dict[str, str],
    *,
    context_cache: dict[tuple[str, bool], str] | None = None,
) -> bool:
    """True when *record* is fresh; a context digest stored with absolute paths counts in place."""
    stale = {key for key, value in inputs.items() if record[key] != value}
    if not stale:
        return True
    if stale != {"context_hash"}:
        return False
    cflags = record["cflags"]
    if context_cache is not None:
        ckey = (cflags, False)
        legacy = context_cache.get(ckey)
        if legacy is None:
            legacy = context_cache[ckey] = _context_digest(cfg, cflags, portable=False)
    else:
        legacy = _context_digest(cfg, cflags, portable=False)
    return bool(record["context_hash"] == legacy)


def migrate_context_hashes(cfg: ProjectConfig, *, dry_run: bool = False) -> list[str]:
    """Rewrite absolute-path context digests of this target's fresh rows to the portable form.

    Only rows whose source, headers and binary still match and whose stored
    context digest equals the legacy digest at this checkout location change;
    stale or unrecognised rows are left for a reviewed rebind. Returns the
    migrated type identities.
    """
    directory = cfg.metadata_dir
    module = preset_module_key(cfg.module)
    with metadata_write_lock(directory, TYPE_METADATA_FILENAME):
        store = metadata_store(directory / TYPE_METADATA_FILENAME)
        if not store.exists():
            return []
        doc, records = _read_validated_types(store, roundtrip=False)
        if records is None:
            records = validate_type_document(doc)
        updates: list[tuple[str, str]] = []
        resolved_directory = resolved_path(directory)
        # Every row measures the same target binary; hash once, as in check_types.
        binary_hash: str | None = None
        file_cache: dict[Path, tuple[set[str], str]] = {}
        headers_cache: dict[tuple[Path, str], str] = {}
        context_cache: dict[tuple[str, bool], str] = {}
        for record in records:
            if record["module"] != module or record.get("path_revalidation_required"):
                continue
            file = resolved_path(directory / record["file"])
            file.relative_to(resolved_directory)
            if binary_hash is None:
                binary_hash = sha256_file(cfg.target_binary)
            cflags = record["cflags"]
            inputs = _inputs(
                cfg,
                file,
                record["symbol"],
                cflags,
                binary_hash=binary_hash,
                file_cache=file_cache,
                headers_cache=headers_cache,
                context_cache=context_cache,
            )
            legacy_key = (cflags, False)
            legacy = context_cache.get(legacy_key)
            if legacy is None:
                legacy = context_cache[legacy_key] = _context_digest(cfg, cflags, portable=False)
            if record["context_hash"] == legacy != inputs["context_hash"] and all(
                record[key] == inputs[key] for key in _HASH_FIELDS if key != "context_hash"
            ):
                updates.append((record["id"], inputs["context_hash"]))
        if updates and not dry_run:
            roundtrip_doc = store.read(
                "type metadata", validate=validate_type_document, roundtrip=True
            )
            for type_id, context_hash in updates:
                roundtrip_doc["types"][type_id][module]["context_hash"] = context_hash
            validate_type_document(roundtrip_doc)
            store.write(roundtrip_doc, "type metadata")
        return [type_id for type_id, _ in updates]


def check_types(cfg: ProjectConfig, *, compile_layouts: bool = False) -> list[dict[str, str]]:
    """Report invalid/stale bindings; compile only fresh records when requested."""
    findings = []
    try:
        records = load_types(cfg.metadata_dir)
    except (ValueError, OSError) as exc:
        return [{"id": "", "module": cfg.module, "issue": f"invalid type store: {exc}"}]
    target_module = preset_module_key(cfg.module)
    known = {preset_module_key(m) for m in (getattr(cfg, "target_modules", None) or [cfg.module])}
    # Every record measures the same target binary, and many records share one
    # header or cflags; cache file parses, header fingerprints, and context
    # digests across the loop instead of repeating them per record.
    binary_hash: str | None = None
    file_cache: dict[Path, tuple[set[str], str]] = {}
    headers_cache: dict[tuple[Path, str], str] = {}
    context_cache: dict[tuple[str, bool], str] = {}
    resolved_metadata_dir = resolved_path(cfg.metadata_dir)
    for record in records:
        issue = ""
        if record["module"] not in known:
            issue = "unknown target module"
        elif record["module"] != target_module:
            continue
        elif record.get("path_revalidation_required"):
            issue = "stale type evidence: source path changed; review and rebind"
        else:
            try:
                file = resolved_path(cfg.metadata_dir / record["file"])
                file.relative_to(resolved_metadata_dir)
                if binary_hash is None:
                    binary_hash = sha256_file(cfg.target_binary)
                inputs = _inputs(
                    cfg,
                    file,
                    record["symbol"],
                    record["cflags"],
                    binary_hash=binary_hash,
                    file_cache=file_cache,
                    headers_cache=headers_cache,
                    context_cache=context_cache,
                )
                if not _inputs_match(cfg, record, inputs, context_cache=context_cache):
                    issue = "stale type evidence: source, headers, compiler context or native binary changed; review and rebind"
                elif compile_layouts:
                    compile_type(cfg, record)
            except (ValueError, OSError) as exc:
                issue = f"type binding cannot be checked: {exc}"
        if issue:
            findings.append({"id": record["id"], "module": record["module"], "issue": issue})
    return findings
