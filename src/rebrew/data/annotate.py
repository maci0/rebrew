"""Data-row binding and header generation.

Binds a data row's ``file`` to the declaration that owns it, applies declared
global types, and generates ``rebrew_globals.h`` from the data metadata and
source declarations. It does not write binding lines.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.c_syntax.parser import find_extern_variables
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.metadata.data import iter_data_symbols, load_data_document
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    atomic_write_text,
    c_comment_safe,
    clamped_nonneg_int,
    is_safe_c_ident,
    read_source_text,
    strip_generated_timestamp,
)

log = logging.getLogger(__name__)

#: Label for an empty section name, shared by the header and the report.
_UNKNOWN_SECTION_LABEL = "(unknown section)"
#: A metadata C type: word chars, whitespace and declarator punctuation; quotes
#: for ``sizeof`` literals (``sizeof(L"hi")``, ``sizeof(L'A')``). ``;``,
#: braces, ``#`` and ``\`` are excluded: they end or escape the declaration.
_SAFE_TYPE_RE = re.compile(r"""\A[A-Za-z0-9_ \t*(),[\]'"]+\Z""")
#: C identifier token scanner used to skip tree-sitter parsing on files that
#: contain none of the unclaimed global names.
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def annotate_globals(
    src_dir: Path,
    metadata: Path,
    dry_run: bool = False,
    cfg: ProjectConfig | None = None,
) -> tuple[dict[str, int], int]:
    """Bind ``file`` on named data rows that do not have one yet.

    Existing file bindings are preserved. New GLOBAL rows use their stored
    module and the first matching declaration's source path.

    Returns ``(per_file, skipped_unnamed)``. *skipped_unnamed* counts rows
    with no ``name``: the declaration is what locates them.
    """

    from rebrew.metadata.data import (
        module_visible_in_scope,
        record_data_rows,
        target_scope,
    )
    from rebrew.metadata.functions import identity_file
    from rebrew.utils import rel_display_path

    db = load_data_document(metadata)
    scope = target_scope(cfg)
    skipped_unnamed = 0
    candidates: dict[str, list[tuple[str, int, bool]]] = {}
    for module, addr, val in iter_data_symbols(db, section=None, deepcopy=False):
        if not module_visible_in_scope(module, scope):
            continue
        if not val.get("name"):
            skipped_unnamed += 1
            continue
        candidates.setdefault(str(val["name"]), []).append(
            (module, addr, bool(str(val.get("file") or "").strip()))
        )
    # Keep only unique names that still lack a file binding: files cannot claim
    # ambiguous names or rows that already have a file.
    unclaimed: dict[str, tuple[str, int]] = {
        name: (matches[0][0], matches[0][1])
        for name, matches in candidates.items()
        if len(matches) == 1 and not matches[0][2]
    }
    if not unclaimed:
        return {}, skipped_unnamed

    # Fast pre-filter for small unclaimed sets: a short-circuit regex search
    # avoids tree-sitter parsing on non-matching files without allocating a
    # token list per file (which would dominate when thousands of names remain).
    quick_search: Any = None
    if len(unclaimed) <= 64 and all(_IDENT_RE.fullmatch(n) is not None for n in unclaimed):
        quick_search = re.compile(
            r"\b(?:" + "|".join(re.escape(n) for n in unclaimed) + r")\b"
        ).search

    use_ident_prefilter = len(unclaimed) > 64 and all(
        _IDENT_RE.fullmatch(n) is not None for n in unclaimed
    )

    meta_dir = metadata.parent
    rows: list[dict[str, Any]] = []
    per_file: dict[str, int] = {}
    for f in iter_sources(src_dir, cfg):
        if not unclaimed:
            break
        text, _encoding = read_source_text(f)
        if quick_search is not None and quick_search(text) is None:
            continue
        if use_ident_prefilter and not any(
            m.group(0) in unclaimed for m in _IDENT_RE.finditer(text)
        ):
            continue
        bound_here = 0
        for declaration in find_extern_variables(text, include_definitions=True, file_scope=True):
            name = declaration.name
            target = unclaimed.pop(name, None)
            if target is None:
                continue
            module, addr = target
            bound_here += 1
            if not dry_run:
                rows.append(
                    {
                        "module": module,
                        "va": addr,
                        "identity": {
                            "file": identity_file(f, meta_dir),
                            "kind": "GLOBAL",
                            "name": name,
                        },
                    }
                )
        if bound_here:
            per_file[rel_display_path(f, src_dir)] = bound_here
    if rows:
        record_data_rows(meta_dir, rows)
    return per_file, skipped_unnamed


@lru_cache(maxsize=2048)
def _abstract_declarator_insert_pos(
    type_str: str,
) -> tuple[int, bool] | None:
    """Return ``(offset, in_paren)`` where an identifier belongs inside *type_str*.

    Parses ``void _f(<masked_type>);`` with ``tree-sitter-c`` and walks down
    the abstract declarator chain to the innermost placeholder position.
    Returns ``None`` when the type cannot be parsed cleanly.
    """
    from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source

    masked = mask_msvc_syntax(type_str)
    prefix = "void _f("
    probe = f"{prefix}{masked});"
    tree, _data = parse_c_source(probe)
    root = tree.root_node
    if root.has_error:
        return None
    decl_nodes = [c for c in root.named_children if c.type == "declaration"]
    if len(decl_nodes) != 1:
        return None
    fn_decl = decl_nodes[0].child_by_field_name("declarator")
    if fn_decl is None or fn_decl.type != "function_declarator":
        return None
    params = fn_decl.child_by_field_name("parameters")
    if params is None:
        return None
    param_decls = [c for c in params.named_children if c.type == "parameter_declaration"]
    if len(param_decls) != 1:
        return None
    param = param_decls[0]
    declarator = param.child_by_field_name("declarator")
    if declarator is None:
        return len(type_str), False

    prefix_len = len(prefix.encode("utf-8", errors="surrogateescape"))
    in_paren = False
    cur = declarator
    # Cap descents at the declarator depth so a malformed cyclic tree fails
    # fast (a guard; tree-sitter trees are acyclic). tree-sitter 0.27 dropped
    # ``Node.depth``, so count parents.
    _depth = 0
    _node = declarator
    while _node.parent is not None:
        _depth += 1
        _node = _node.parent
    for _step in range(_depth + 1):
        kind = cur.type
        if kind == "abstract_parenthesized_declarator":
            in_paren = True
            inner_children = [c for c in cur.named_children if c.type != "comment"]
            if not inner_children:
                return int(cur.end_byte) - prefix_len - 1, True
            cur = inner_children[0]
            continue
        if kind == "abstract_pointer_declarator":
            child = cur.child_by_field_name("declarator")
            if child is None:
                return int(cur.end_byte) - prefix_len, in_paren
            cur = child
            continue
        if kind in ("abstract_array_declarator", "abstract_function_declarator"):
            child = cur.child_by_field_name("declarator")
            if child is None:
                return int(cur.start_byte) - prefix_len, in_paren
            cur = child
            continue
        return None
    return None


def _emit_extern_decl(row: dict[str, Any]) -> str | None:
    """Format an `extern` declaration honoring an explicit `type` when given.

    Returns `None` for an untyped global (left out, not guessed). The
    declarator is assembled around *name*: `struct T x[18]` and
    `void (*x)(int)`, not `struct T[18] x` or `void (*)(int) x` (seen in a
    generated header nothing included, so it never compiled).
    """
    type_str = (row.get("type") or "").strip()
    name = row["name"]
    if not type_str:
        # No type: leave it to its declaring TU; a guessed `char` conflicts
        # with the real declaration.
        return None
    # Metadata types may come from external BinSync state; only declarator
    # characters reach the header (`;`, `{`, `}`, `#` would start top-level code).
    if not _SAFE_TYPE_RE.match(type_str):
        return None
    inserted = _abstract_declarator_insert_pos(type_str)
    if inserted is not None:
        pos, in_paren = inserted
        head = type_str[:pos]
        tail = type_str[pos:]
        if in_paren:
            joiner = "" if head[-1:] in {"*", " ", "\t"} else " "
            return f"extern {head}{joiner}{name}{tail};"
        return f"extern {head.rstrip()} {name}{tail};"
    return f"extern {type_str} {name};"


def patch_data_fields(
    cfg: ProjectConfig,
    specifications: dict[str, list[str]],
    *,
    dry_run: bool = False,
    expected_digest: str | None = None,
) -> dict[str, Any]:
    """Normalize CLI fields, then preview/apply one locked non-verdict patch."""
    from rebrew.metadata.data import patch_data_fields_batch

    updates, rows = data_field_updates(cfg, specifications)
    report = patch_data_fields_batch(
        cfg.metadata_dir, updates, dry_run=dry_run, expected_digest=expected_digest
    )
    return {**report, "set": rows}


def data_field_updates(
    cfg: ProjectConfig, specifications: dict[str, list[str]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The data patch updates and per-row summaries ``rebrew data set`` options name.

    Raises ValueError naming the first specification it rejects, before any
    metadata is read: a malformed ``0xVA=VALUE``, a value outside its field's
    vocabulary (``validate_data_field``), or a ``--file`` that names no source.
    """
    from rebrew.metadata.bindings import DATA_KINDS
    from rebrew.metadata.data import validate_data_field
    from rebrew.metadata.functions import identity_file, validate_identity_file

    module = target_module(cfg) or ""
    if not module:
        raise ValueError("no target module configured to address the data metadata")
    updates: list[dict[str, Any]] = []
    rows: dict[int, dict[str, Any]] = {}
    for field, specs in specifications.items():
        for spec in specs:
            va_s, sep, text = spec.partition("=")
            value: Any = text.strip()
            option = "--" + field.replace("_", "-")
            placeholder = {"file": "PATH", "size": "BYTES"}.get(field, field.upper())
            if not sep or (not value and field in {"note", "kind", "file"}):
                raise ValueError(f"{option} wants 0xVA={placeholder}, got {spec!r}")
            va = int(va_s, 16)
            if field == "size":
                from rebrew.utils import parse_int_literal

                value = parse_int_literal(value)
                if value <= 0:
                    raise ValueError(f"{option} wants a positive byte count, got {text!r}")
            elif field == "name" and not is_safe_c_ident(value):
                raise ValueError(f"{option} wants a C identifier, got {value!r}")
            elif field == "kind" and value not in DATA_KINDS:
                raise ValueError(
                    f"{option} wants one of {', '.join(sorted(DATA_KINDS))}, got {value!r}"
                )
            elif field == "section" and value not in _DATA_SECTIONS:
                raise ValueError(
                    f"{option} wants one of {', '.join(_DATA_SECTIONS)}, got {value!r}"
                )
            elif field == "file":
                source = Path(value)
                if not source.is_absolute():
                    source = cfg.root / source
                if not source.is_file():
                    raise ValueError(f"--file names a missing source: {value}")
                value = validate_identity_file(identity_file(source, cfg.metadata_dir))
            value = validate_data_field(field, value)
            updates.append({"module": module, "va": va, "fields": {field: value}})
            row = rows.setdefault(va, {"va": f"0x{va:x}", "module": module})
            row[field] = value
    return updates, list(rows.values())


#: Storage kinds a compiler literal at the same VA may replace (an object is
#: refined to the literal); an alias, span or import slot is reported instead.
_LITERAL_REPLACEABLE_KINDS = ("", "object", "literal")


def mark_literal_rows(
    cfg: ProjectConfig, symbols: Sequence[Any], *, dry_run: bool = False
) -> dict[str, Any]:
    """Mark data rows at a compiler literal's linked VA as ``storage_kind = "literal"``.

    *symbols* are :class:`rebrew.data.ownership.LinkSymbol` rows of a link
    whose layout matches the reference, so a map VA names a reference row.
    Each marked row also records the literal's ``link_symbol``. A VA holding
    two different literal symbols, or a row whose storage kind is not
    replaceable, is returned under ``conflicts`` and left unchanged.
    """
    from rebrew.data.ownership import is_compiler_literal
    from rebrew.metadata.data import load_data_metadata, set_data_fields_batch

    module = target_module(cfg) or ""
    if not module:
        raise ValueError("no target module configured to address the data metadata")
    literals: dict[int, set[str]] = {}
    for sym in symbols:
        if not sym.is_function and is_compiler_literal(sym.name):
            literals.setdefault(sym.va, set()).add(sym.name)
    marked: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unchanged = 0
    updates: list[dict[str, Any]] = []
    matching: list[tuple[int, dict[str, Any], set[str]]] = []
    for (row_module, va), row in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        if row_module != module:
            continue
        names = literals.get(va)
        if not names:
            continue
        matching.append((va, row, names))
    matching.sort(key=lambda item: item[0])
    for va, row, names in matching:
        if len(names) > 1:
            conflicts.append(
                {"va": f"0x{va:x}", "symbols": sorted(names), "reason": "several literal symbols"}
            )
            continue
        symbol = next(iter(names))
        kind = str(row.get("storage_kind") or "")
        link = str(row.get("link_symbol") or "")
        if kind not in _LITERAL_REPLACEABLE_KINDS:
            conflicts.append(
                {"va": f"0x{va:x}", "symbol": symbol, "reason": f"storage_kind is {kind}"}
            )
            continue
        if kind == "literal" and link == symbol:
            unchanged += 1
            continue
        marked.append(
            {
                "va": f"0x{va:x}",
                "symbol": symbol,
                "storage_kind_was": kind or None,
                "link_symbol_was": link or None,
            }
        )
        updates.append(
            {
                "module": module,
                "va": va,
                "fields": {"storage_kind": "literal", "link_symbol": symbol},
                "updated_by": "data",
            }
        )
    if not dry_run:
        set_data_fields_batch(cfg.metadata_dir, updates)
    return {"module": module, "marked": marked, "unchanged": unchanged, "conflicts": conflicts}


_DATA_SECTIONS = (".data", ".rdata", ".bss", ".text")

_VA_COMMENT_RE = re.compile(r"/\*\s*(0x[0-9a-fA-F]+)")


def _source_decls_by_va(
    src_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    extra_files: list[Path | None] | None = None,
    scanned: list[Path] | None = None,
    target_vas: set[int] | None = None,
) -> dict[int, tuple[str, str]]:
    """Index VA → ``(name, type)`` from VA-anchored source declarations.

    Sources are authoritative: their spelling compiles to matching bytes,
    while metadata types can be wrong (``float`` for a ``double`` constant).
    Only lines with an explicit VA comment count, so unanchored decls never
    leak across globals; unparseable declarations contribute no type.

    *extra_files* are also scanned (e.g. the stub TU outside the reversed tree).
    When *target_vas* is given, only comments whose VA is in *target_vas*
    trigger tree-sitter parsing.
    """

    found: dict[int, tuple[str, str]] = {}
    if target_vas is not None and not target_vas:
        return found
    files = (
        list(scanned)
        if scanned is not None
        else sorted(iter_sources(src_dir, cfg))
        if src_dir.exists()
        else []
    )
    seen_files = set(files)
    for extra in extra_files or []:
        if extra is not None and extra.is_file() and extra not in seen_files:
            files.append(extra)
            seen_files.add(extra)
    va_finditer = _VA_COMMENT_RE.finditer
    for cfile in files:
        if target_vas is not None and len(found) == len(target_vas):
            break
        try:
            text, _ = read_source_text(cfile)
        except OSError as exc:
            # A skipped file drops its globals from the header; name it.
            log.warning("skipping unreadable source %s: %s", cfile, exc)
            continue
        if "/*" not in text:
            continue
        # One regex pass over the whole text instead of a search per line:
        # VA comments are sparse, so this avoids per-line call overhead on
        # every source line. Line bounds come from the match offsets.
        # Collect first, then parse the whole file once: parsing each
        # anchored declaration separately paid one tree-sitter parse (plus
        # skeleton memo work) per VA, hundreds per file. A whole-file parse
        # yields the same (name, type) per declaration; line spans join a
        # VA comment to the declaration ending on its line, and only the
        # first declarator of a multi-declarator declaration is claimed,
        # matching the per-declaration probe's first hit.
        anchored: list[tuple[int, int, int]] = []  # (va, comment offset, 1-based line)
        # finditer offsets increase, so count newlines only since the last
        # kept match: one pass over the text instead of a fresh count from
        # offset 0 per anchor.
        last_offset = 0
        last_line = 1
        for m in va_finditer(text):
            va = int(m.group(1), 16)
            if va in found or (target_vas is not None and va not in target_vas):
                continue
            offset = m.start()
            line_no = last_line + text.count("\n", last_offset, offset)
            anchored.append((va, offset, line_no))
            last_offset = offset
            last_line = line_no
        if not anchored:
            continue
        try:
            ext_vars = find_extern_variables(text, include_definitions=True)
        except Exception:
            # WARNING, not DEBUG (dropped by default): a failed whole-file
            # parse drops every VA-anchored global in this file from the
            # header, so silence would read as "no globals", exactly like
            # the unreadable-file case above that already warns.
            log.warning("extern-variable parse failed for %s", cfile, exc_info=True)
            ext_vars = []
        # First declarator per declaration (end_line), in parse order: the
        # probe returned the first declarator of its single declaration.
        by_end_line: dict[int, tuple[str, str]] = {}
        for var in ext_vars:
            by_end_line.setdefault(var.end_line, (var.name, var.type_str))
        for va, offset, line_no in anchored:
            if va in found:
                continue
            hit = by_end_line.get(line_no)
            if hit is None:
                # Spans the whole-file parse does not surface at this line
                # (a function-local definition, or a second declaration
                # sharing the line after another anchored one) keep the
                # single-declaration probe.
                line_start = text.rfind("\n", 0, offset) + 1
                decl = text[line_start:offset].strip().rstrip(";").strip()
                if not decl:
                    continue
                try:
                    probe_vars = find_extern_variables(decl + ";", include_definitions=True)
                except Exception:
                    # WARNING, not DEBUG: this VA loses its source
                    # name/type and falls back to metadata (or is dropped).
                    log.warning(
                        "extern-variable parse failed for %r in %s", decl, cfile, exc_info=True
                    )
                    continue
                if not probe_vars:
                    continue
                hit = (probe_vars[0].name, probe_vars[0].type_str)
            if hit[0] and hit[1]:
                found[va] = hit
    return found


def gen_globals_header(
    cfg: ProjectConfig,
    src_dir: Path,
    out_path: Path | None = None,
    force: bool = False,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Generate rebrew_globals.h from ADDRESS-bound declarations and data metadata.

    Write extern declarations for globals with usable names and types,
    grouped by section. Uses local declarations and metadata.

    Args:
        cfg: Project configuration.
        src_dir: Reversed sources directory (used for annotation scanning).
        out_path: Output file path.  ``None`` (default) writes
            ``src_dir/rebrew_globals.h``.
        force: When False (default), refuses to overwrite an existing file with
            differing content. Pass True to allow overwriting.
        dry_run: When True, report what would be written without touching disk.

    Returns:
        ``path``, ``written``, ``dry_run``, ``globals`` (count) and
        ``sections`` (count per section, in emission order).

    Raises:
        FileExistsError: ``out_path`` exists with differing content and ``force`` is False.

    """
    import os
    import unicodedata

    from rebrew.metadata.bindings import iter_source_bindings
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata, resolve_metadata_dir
    from rebrew.utils import posix_child, resolved_path

    target_module_name = target_module(cfg)
    metadata_dir = cfg.metadata_dir
    metadata = load_data_metadata(metadata_dir, deepcopy=False)
    # Read the store once, not per source.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)

    # VA-anchored source declarations beat metadata for name and type. Scan
    # the stub TU (src/link_stubs.c, linked but outside reversed_dir) too:
    # stub-held globals (e.g. .rdata constants of the rdata_restore blob) are
    # bound and declared only there.
    stub_path = cfg.root / "src" / "link_stubs.c"
    # One tree walk feeds both: scan_files once, iter_sources filters it.
    from rebrew.source.discovery import scan_files

    scanned = scan_files(src_dir) if src_dir.exists() else []
    header_sources = sorted(iter_sources(src_dir, cfg, scanned=scanned)) if scanned else []
    if stub_path is not None and stub_path.is_file() and stub_path not in set(header_sources):
        header_sources.append(stub_path)

    # Files present in the function store but absent from the data store yield
    # only function bindings (all discarded by ``if ann.is_function: continue``),
    # so skip them from ``iter_source_bindings`` to avoid constructing thousands
    # of unused function SourceBindings.
    fn_files = {str(e["file"]) for e in function_entries.values() if e.get("file")}
    data_files = {str(e["file"]) for e in metadata.values() if e.get("file")}
    fn_only_files = fn_files - data_files
    meta_root = resolve_metadata_dir(metadata_dir).resolve()
    meta_root_str = str(meta_root)
    binding_sources: list[Path] = []
    for f in header_sources:
        if fn_only_files:
            f_str = os.fspath(f)
            if f.is_absolute() and "/../" not in f"{f_str}/":
                child = posix_child(f_str, meta_root_str)
                if child is not None:
                    store_rel = child or "."
                else:
                    store_rel = os.path.relpath(resolved_path(f), meta_root).replace(os.sep, "/")
            else:
                store_rel = os.path.relpath(resolved_path(f), meta_root).replace(os.sep, "/")
            if not store_rel.isascii():
                store_rel = unicodedata.normalize("NFC", store_rel)
            if store_rel in fn_only_files:
                continue
        binding_sources.append(f)

    data_bindings: list[Any] = []
    seen_va: set[int] = set()
    for _src, bindings in iter_source_bindings(
        binding_sources,
        target=target_module_name,
        metadata_dir=metadata_dir,
        project_root=getattr(cfg, "root", None),
        function_entries=function_entries,
        include_evidence=False,
    ):
        for ann in bindings:
            if ann.is_function:
                continue
            va = ann.va
            if va in seen_va:
                continue
            seen_va.add(va)
            data_bindings.append(ann)

    source_decls = (
        _source_decls_by_va(
            src_dir, cfg, extra_files=[stub_path], scanned=header_sources, target_vas=seen_va
        )
        if seen_va
        else {}
    )

    rows: list[dict[str, Any]] = []
    for ann in data_bindings:
        va = ann.va
        # Merge from metadata: section, size, note, name, type
        sk = (ann.module, va)
        se = metadata.get(sk, {})

        # Name priority: VA-anchored source declaration, annotation,
        # metadata, address.
        decl_hit = source_decls.get(va)
        src_name = decl_hit[0] if decl_hit is not None else ""
        if src_name:
            raw_name = src_name
        elif ann.name:
            raw_name = ann.name
        elif str(se.get("name", "")):
            # Metadata names are C names (`_FPinit`, `_osver`, `__sbh_*`), not decorated.
            raw_name = str(se["name"])
        else:
            # Strip the compiler's leading underscore from an object-file symbol.
            raw_name = ann.symbol or ""
            if raw_name.startswith("_"):
                raw_name = raw_name[1:]
        name = raw_name or f"g_{va:08x}"

        # Skip non-C identifiers, e.g. IAT slot `__imp__GetLocalTime@4`
        # (the import library supplies it; in C it is a syntax error).
        if not is_safe_c_ident(name):
            continue

        section = ann.section or str(se.get("section", ""))
        raw_size = ann.size if ann.size else se.get("size", 0)
        size = clamped_nonneg_int(raw_size)
        note = str(se.get("note", ""))
        type_str = (decl_hit[1] if decl_hit is not None else "") or str(se.get("type", ""))

        rows.append(
            {
                "va": va,
                "name": name,
                "section": section,
                "size": size,
                "note": note,
                "type": type_str,
            }
        )

    rows.sort(key=lambda x: int(x["va"]))

    by_section: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_section.setdefault(row["section"] or "", []).append(row)

    from rebrew.metadata.document import generated_stamp

    generated = generated_stamp()
    header_lines = [
        "/* Auto-generated by rebrew data header. DO NOT EDIT.",
        " * Source: ADDRESS-bound declarations + rebrew-data.toml",
        f" * Generated: {generated}",
        " */",
        "",
        "#ifndef REBREW_GLOBALS_H",
        "#define REBREW_GLOBALS_H",
        "",
    ]

    def _emit_section(label: str, items: list[dict[str, Any]]) -> None:
        # Sanitize free text: ``*/`` would end the comment and leak C into the header.
        header_lines.append(f"/* {c_comment_safe(label)} */")
        for row in items:
            note_parts = [f"0x{row['va']:08X}"]
            if row["size"]:
                note_parts.append(f"{row['size']} bytes")
            if row["note"]:
                note_parts.append(c_comment_safe(row["note"]))
            decl = _emit_extern_decl(row)
            if decl is not None:
                header_lines.append(f"{decl} /* {', '.join(note_parts)} */")
        header_lines.append("")

    section_order = (".data", ".rdata", ".bss", "")
    ordered_sections = [sec for sec in section_order if sec in by_section]
    ordered_sections += sorted(sec for sec in by_section if sec not in section_order)
    for sec in ordered_sections:
        _emit_section(sec or _UNKNOWN_SECTION_LABEL, by_section[sec])

    header_lines += ["#endif /* REBREW_GLOBALS_H */", ""]

    out = out_path if out_path is not None else src_dir / "rebrew_globals.h"
    content = "\n".join(header_lines)

    # Skip the write when only the "Generated:" timestamp would change (no git churn).
    is_identical = False
    if out.exists():
        try:
            # newline="": universal-newline translation would collapse CRLF
            # on Windows, hiding a real line-ending change from the compare.
            existing = out.read_text(encoding="utf-8", newline="")
            is_identical = strip_generated_timestamp(existing) == strip_generated_timestamp(content)
        except OSError, UnicodeDecodeError:
            existing = ""
        if not is_identical and not force:
            raise FileExistsError(f"{out} already exists. Use --force to overwrite.")

    written = not (dry_run or is_identical)
    if written:
        atomic_write_text(out, content, encoding="utf-8")
    return {
        "path": str(out),
        "written": written,
        "dry_run": dry_run,
        "globals": len(rows),
        "sections": {
            (sec or _UNKNOWN_SECTION_LABEL): len(by_section[sec]) for sec in ordered_sections
        },
    }
