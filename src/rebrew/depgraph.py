"""depgraph.py - Function dependency graph visualization.

Builds a call graph from extern function declarations in reversed .c files,
then outputs it as Mermaid or DOT for visualization. Highlights reversed vs.
unreversed nodes and their match status.

Usage:
    rebrew source graph                          # Mermaid output to stdout
    rebrew source graph --format dot             # DOT output
    rebrew source graph --focus FuncName         # Show only neighbours of FuncName
    rebrew source graph --output graph.md        # Write to file
    rebrew source graph --include-dispatch       # Add dispatch-table edges
    rebrew source graph --from-binary            # Add call edges from binary xrefs
"""

import json
import logging
import re
from typing import Any, Literal, TypedDict
lazy import bisect
lazy import contextlib
lazy import operator
lazy from collections import Counter, defaultdict
lazy from heapq import nlargest, nsmallest
lazy from itertools import chain
lazy from pathlib import Path

import typer

from rebrew.cli import (
    EXIT_ERROR,
    MIN_TABLE_LEN_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_window,
    require_config,
    require_non_negative,
)
from rebrew.theme import TOKENS
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.fact_cache import command_facts
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.status_style import DISPLAY_STATUSES, STATUS_HEX
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    fold_ident,
    read_source_text,
    try_parse_int,
)
lazy from rebrew.workspace.names import is_placeholder_name

log = logging.getLogger(__name__)

_NODE_ID_RE = re.compile(r"[^a-zA-Z0-9_]")

#: Text form of ``ADDRESS_BYTES_MODULE_RE`` so the unindexed-source probe can
#: go through :func:`read_source_text` (and its mtime memo) instead of a raw
#: ``read_bytes`` that forces ``_parse_one`` to hit the disk again.
_ADDRESS_MODULE_RE = re.compile(r"ADDRESS:\s+(\S+)\s+0[xX][0-9a-fA-F]+")

# Mermaid init directive, so a graph opened in any viewer is painted the report
# chrome rather than Mermaid's stock theme (Trebuchet labels, its own edge
# grey, HTML foreignObject labels). ``htmlLabels: false`` is what puts the
# token font on the node labels at all.
_MERMAID_INIT = (
    "%%{init: "
    + json.dumps(
        {
            "theme": "base",
            "themeVariables": {
                "fontFamily": TOKENS["mono"],
                "background": TOKENS["surface"],
                "primaryColor": TOKENS["sunken"],
                "primaryTextColor": TOKENS["ink"],
                "primaryBorderColor": TOKENS["ink"],
                "lineColor": TOKENS["line"],
                "secondaryColor": TOKENS["sunken"],
                "tertiaryColor": TOKENS["surface"],
                "textColor": TOKENS["ink"],
                "mainBkg": TOKENS["surface"],
                "nodeBorder": TOKENS["ink"],
                "edgeLabelBackground": TOKENS["surface"],
                "clusterBkg": TOKENS["surface"],
                "clusterBorder": TOKENS["line"],
            },
            "flowchart": {"htmlLabels": False, "curve": "linear"},
        }
    )
    + "}%%"
)

# Graphviz resolves one font family by name, not a CSS stack, so the DOT
# font is the mono token's first family: the same face the report mono
# stack leads with, never a generic fallback shipped as the identity.
_DOT_FONT = TOKENS["mono"].split(",", 1)[0].strip().strip('"')

# Standard library / compiler intrinsics filtered out of the call graph to
# reduce visual noise: they show up in nearly every reversed function and
# rarely teach you anything about the program's own structure.
_NOISE_CALLEES: frozenset[str] = frozenset(
    {
        "memset",
        "memmove",
        "memcpy",
        "memcmp",
        "strlen",
        "strcmp",
        "strncmp",
        "strcpy",
        "strncpy",
        "strcat",
        "strchr",
        "strrchr",
        "strstr",
        "strpbrk",
        "strcspn",
        "sprintf",
        "printf",
        "fprintf",
        "sscanf",
        "malloc",
        "calloc",
        "realloc",
        "free",
        "rand",
        "srand",
        "abs",
        "atoi",
        "atof",
        "__ftol",
        "__CxxFrameHandler",
    }
)


class NodeInfo(TypedDict):
    """Type-safe node info for dependency graph nodes."""

    status: str
    va: int | None
    size: int
    file: str
    symbol: str


def _register_spellings(name_lookup: dict[str, str], label: str, key: str) -> None:
    """Record *label* under every spelling a call site may use for it.

    Keys are ``fold_ident`` (NFC + casefold), matching every other symbol-name
    lookup in the tree: a symbol stored NFD and declared NFC in a library
    header resolves to one node, and ``STRASSE`` reaches ``straße``.  The
    C name is registered too: ``hook@@12`` answers a call to ``hook``, and
    ``__foo`` answers ``_foo`` rather than ``foo``.
    """
    if label.isascii() and "@" not in label:
        lower = label.lower()
        name_lookup.setdefault(lower, key)
        if lower.startswith("_"):
            bare = lower[1:]
            name_lookup.setdefault(bare, key)
        else:
            name_lookup.setdefault(f"_{lower}", key)
        return
    bare = c_name_from_symbol(label)
    for spelling in (label, bare, f"_{bare}"):
        name_lookup.setdefault(fold_ident(spelling), key)


def _sanitize_id(name: str) -> str:
    """Sanitize a function name for use as a graph node ID."""
    base = _NODE_ID_RE.sub("_", name).strip("_") or "node"
    if name.isascii():
        raw = name.encode("ascii")
        total = sum(map(operator.mul, range(1, len(raw) + 1), raw, strict=True))
    else:
        total = sum((i + 1) * ord(ch) for i, ch in enumerate(name))
    return f"n_{base}_{total & 0xFFFFFFFF:08x}"


_MERMAID_LABEL_TRANS = str.maketrans({"\\": "\\\\", '"': "&quot;", "\r": " ", "\n": " "})
_DOT_LABEL_TRANS = str.maketrans({"\\": "\\\\", '"': '\\"', "\r": " ", "\n": " "})


def _mermaid_label(label: str) -> str:
    """Escape a quoted Mermaid node label.

    Symbol names come straight from the binary, so a ``"`` in one would
    close the label and append further Mermaid statements to the graph.
    """
    return label.translate(_MERMAID_LABEL_TRANS)


def _dot_label(label: str) -> str:
    """Escape a double-quoted Graphviz DOT label."""
    return label.translate(_DOT_LABEL_TRANS)


_EXTERN_FUNC_CANDIDATE_RE = re.compile(r"\bextern\b[^;]*\(")
_DEPGRAPH_QUERY: Any = None
_TRIVIAL_TOP_LEVEL = frozenset(
    {"comment", "type_definition", "struct_specifier", "enum_specifier", "union_specifier"}
)


def _depgraph_ts_query() -> Any:
    """Return the cached tree-sitter query matching identifiers and declarations."""
    global _DEPGRAPH_QUERY
    if _DEPGRAPH_QUERY is None:
        import tree_sitter_c
        from tree_sitter import Language, Query

        _DEPGRAPH_QUERY = Query(
            Language(tree_sitter_c.language()), "(identifier) @id (declaration) @decl"
        )
    return _DEPGRAPH_QUERY


def _fast_parse_externs_and_uses(
    text: str,
    cached_externs: list[str] | None,
    cursor: Any,
    strip_cc_fn: Any,
    parse_c_source_fn: Any,
    find_fn_name: Any,
) -> tuple[list[str], list[str], dict[str, set[str]], set[str]] | None:
    """Single-pass tree-sitter extraction of extern functions and per-function uses.

    Returns ``(raw_names, externs, fn_uses_by_name, global_uses)`` when the file
    is plain error-free C without ``#`` directives, ``asm``, or shadowed externs;
    returns ``None`` to fall back to the full ``find_extern_function_names`` +
    ``find_variable_roles`` path.
    """
    if '"C"' in text or "#" in text or "asm" in text:
        return None
    cleaned = strip_cc_fn(text)
    if cached_externs is None and "extern" not in cleaned:
        return [], [], {}, set()
    try:
        tree, src_bytes = parse_c_source_fn(cleaned)
    except ImportError:
        return [], [], {}, set()
    root = tree.root_node
    if root.has_error:
        return None

    raw_names: list[str] = []
    fn_defs: list[tuple[str, Any, Any]] = []
    global_inits: list[Any] = []
    need_externs = cached_externs is None
    trivial = _TRIVIAL_TOP_LEVEL

    for child in root.named_children:
        ctype = child.type
        if ctype == "declaration":
            has_extern = False
            saw_fn = False
            for sub in child.named_children:
                stype = sub.type
                if (
                    stype == "storage_class_specifier"
                    and sub.end_byte - sub.start_byte == 6
                    and src_bytes[sub.start_byte : sub.end_byte] == b"extern"
                ):
                    has_extern = True
                elif stype == "function_declarator":
                    if need_externs and has_extern and not saw_fn:
                        decl_id = sub.child_by_field_name("declarator")
                        if decl_id is not None and decl_id.type == "identifier":
                            raw_names.append(
                                src_bytes[decl_id.start_byte : decl_id.end_byte].decode(
                                    "utf-8", errors="surrogateescape"
                                )
                            )
                        else:
                            fn_n = find_fn_name(sub, src_bytes)
                            if fn_n:
                                raw_names.append(fn_n)
                        saw_fn = True
                elif stype == "init_declarator":
                    if has_extern:
                        return None
                    val = sub.child_by_field_name("value")
                    if val is not None:
                        global_inits.append(val)
                elif has_extern and stype in ("pointer_declarator", "parenthesized_declarator"):
                    return None
        elif ctype == "function_definition":
            body = child.child_by_field_name("body")
            if body is None:
                return None
            if need_externs and b"extern" in src_bytes[body.start_byte : body.end_byte]:
                return None
            decl = child.child_by_field_name("declarator")
            if decl is None:
                return None
            if decl.type == "function_declarator":
                decl_id = decl.child_by_field_name("declarator")
                if decl_id is not None and decl_id.type == "identifier":
                    fn_name: str | None = src_bytes[decl_id.start_byte : decl_id.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                else:
                    fn_name = find_fn_name(decl, src_bytes)
            else:
                fn_name = find_fn_name(decl, src_bytes)
            if fn_name:
                fn_defs.append((fn_name, decl, body))
        elif ctype not in trivial:
            return None

    externs = (
        [n for n in raw_names if n not in _NOISE_CALLEES]
        if need_externs
        else (cached_externs or [])
    )
    if not externs:
        return raw_names, externs, {}, set()

    bytes_to_name = {n.encode("utf-8"): n for n in externs}
    b2n_get = bytes_to_name.get
    captures = cursor.captures
    global_uses: set[str] = set()
    for init_node in global_inits:
        for id_node in captures(init_node).get("id", ()):
            hit = b2n_get(src_bytes[id_node.start_byte : id_node.end_byte])
            if hit is not None:
                global_uses.add(hit)

    fn_uses_by_name: dict[str, set[str]] = {}
    for fn_name, decl, body in fn_defs:
        params = decl.child_by_field_name("parameters")
        if params is not None:
            for p_child in params.named_children:
                if p_child.type == "parameter_declaration":
                    pdecl = p_child.child_by_field_name("declarator")
                    if pdecl is None:
                        continue
                    if pdecl.type == "identifier":
                        if src_bytes[pdecl.start_byte : pdecl.end_byte] in bytes_to_name:
                            return None
                    else:
                        for id_node in captures(p_child).get("id", ()):
                            if src_bytes[id_node.start_byte : id_node.end_byte] in bytes_to_name:
                                return None
                elif p_child.type != "variadic_parameter":
                    for id_node in captures(p_child).get("id", ()):
                        if src_bytes[id_node.start_byte : id_node.end_byte] in bytes_to_name:
                            return None
        caps = captures(body)
        if "decl" in caps:
            for local_decl in caps["decl"]:
                if local_decl.named_child_count == 2:
                    d1 = local_decl.named_child(1)
                    if d1 is not None and d1.type == "identifier":
                        if src_bytes[d1.start_byte : d1.end_byte] in bytes_to_name:
                            return None
                        continue
                for id_node in captures(local_decl).get("id", ()):
                    if src_bytes[id_node.start_byte : id_node.end_byte] in bytes_to_name:
                        return None
        used: set[str] = set()
        used_add = used.add
        for id_node in caps.get("id", ()):
            hit = b2n_get(src_bytes[id_node.start_byte : id_node.end_byte])
            if hit is not None:
                used_add(hit)
        prev = fn_uses_by_name.get(fn_name)
        if prev is None:
            fn_uses_by_name[fn_name] = used
        else:
            prev.update(used)

    return raw_names, externs, fn_uses_by_name, global_uses


def binary_call_edges(info: Any, ranges: list[tuple[int, int, str]]) -> list[tuple[str, str]]:
    """Call/jmp edges between known function ranges from the binary xrefs.

    ``ranges`` maps ``(lo, hi, name)``; a reference from a call site inside
    one range to a target inside another becomes an edge (deduplicated).
    Lookup is a binary search over the sorted range starts.
    """
    from rebrew.binary.analysis import scan_references

    ordered = sorted(ranges, key=lambda r: r[0])
    starts = [lo for lo, _, _ in ordered]
    prefix_max_hi: list[int] = []
    max_hi = -1
    for _lo, hi, _name in ordered:
        max_hi = max(max_hi, hi)
        prefix_max_hi.append(max_hi)

    def range_index_at(va: int) -> int:
        idx = bisect.bisect_right(starts, va) - 1
        # A shorter range nested in a longer one must not hide the outer tail;
        # prefix_max_hi stops the scan as soon as no earlier range can reach va.
        while idx >= 0:
            if va < ordered[idx][1]:
                return idx
            if prefix_max_hi[idx] <= va:
                break
            idx -= 1
        return -1

    edges: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    caller_low = caller_high = 0
    caller = None
    for ref in scan_references(info):
        if ref.kind not in ("call", "jmp"):
            continue
        if not caller_low <= ref.from_va < caller_high:
            caller_index = range_index_at(ref.from_va)
            if caller_index < 0:
                continue
            caller_low, caller_high, caller = ordered[caller_index]
            # A later range start can change which function owns the address.
            if caller_index + 1 < len(starts):
                caller_high = min(caller_high, starts[caller_index + 1])
        if not caller:
            continue
        callee_index = range_index_at(ref.to_va)
        if callee_index < 0:
            continue
        callee = ordered[callee_index][2]
        if callee and caller != callee:
            edge = (caller, callee)
            if edge not in seen:
                seen.add(edge)
                edges.append(edge)
    return edges


def build_graph(
    reversed_dir: Path,
    cfg: ProjectConfig | None = None,
    dispatch_tables: list[Any] | None = None,
    *,
    scanned: list[Path] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> tuple[dict[str, NodeInfo], list[tuple[str, str]], list[tuple[str, str]]]:
    """Build a call graph from reversed source files.

    Nodes key on the function VA (``va:0x<VA>``) when known, else the raw
    symbol (``sym:<symbol>``): two spellings of one function (``_foo`` vs
    ``foo``) share one node instead of colliding.  Renderers show the raw
    symbol as the label.  Callees come from each
    annotation's own block, so a merged multi-function file attributes
    each ``extern`` to the function whose block declares it.

    Args:
        reversed_dir: Directory containing reversed .c source files.
        cfg: Optional project configuration.
        dispatch_tables: Optional list of ``DispatchTable`` objects (from
            ``rebrew.data.scan.find_dispatch_tables``).  When provided, a virtual
            ``dispatch_0x<VA>`` node is created per table and connected to each
            entry function target via dispatch edges.
        scanned: Optional pre-walked file list from
            :func:`rebrew.source.discovery.scan_files` to share across passes.
        function_entries: Optional preloaded function metadata map to avoid
            re-reading ``rebrew-functions.toml``.

    Returns a ``(nodes, edges, dispatch_edges)`` tuple: *nodes* maps
    node keys to ``NodeInfo`` (``status``, ``va`` (``None`` when unknown),
    ``size``, ``file``, ``symbol``), *edges* lists
    ``(caller_key, callee_key)`` direct extern-call edges, and
    *dispatch_edges* lists ``(dispatch_node_key, callee_key)`` indirect
    dispatch edges.

    """
    nodes: dict[str, NodeInfo] = {}
    edges: list[tuple[str, str]] = []
    name_lookup: dict[str, str] = {}  # spelling -> node key
    # (node_key, callee names) per annotation, in source order
    file_callers: list[tuple[str, list[str]]] = []

    # Single pass: collect all reversed functions and cache file text.
    # Uses iter_source_bindings(inventory_only=True) first so files belonging to
    # other targets in a multi-target tree are skipped without disk reads or AST parses.
    import os
    import unicodedata

    from rebrew.c_syntax.parser import (
        find_extern_function_names,
        find_function_name_in_node,
        find_variable_roles,
        parse_c_source,
        strip_cc,
    )
    from rebrew.metadata.bindings import (
        DATA_KINDS,
        iter_source_bindings,
        min_valid_va_for,
    )
    from rebrew.metadata.functions import as_metadata_int
    from rebrew.source.discovery import is_library_header_name, iter_library_headers, scan_files
    from rebrew.todo.models import (
        begin_extern_cache,
        extern_cache_dir,
        extern_cache_remember,
        extern_path_key,
        flush_extern_cache,
    )
    from rebrew.utils import (
        is_racy_stat,
        posix_child,
        posix_dir_prefix,
        preset_module_key,
        rel_display_path,
        resolved_parent_str,
        resolved_path,
    )
    from rebrew.workspace.status import stored_status_str

    # Both loops below visit a whole tree; resolve the store root and module
    # once instead of per source and per library header.
    metadata_dir = cfg.metadata_dir if cfg else None
    target = target_module(cfg)
    target_key = preset_module_key(target) if target else ""
    project_root = getattr(cfg, "root", None)
    if function_entries is None and metadata_dir is not None:
        from rebrew.metadata.functions import load_metadata

        function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)

    if scanned is None:
        scanned = scan_files(reversed_dir)
    reversed_root_str = os.fspath(resolved_path(reversed_dir))
    sources = list(iter_sources(reversed_dir, cfg, scanned=scanned))

    extern_cache = begin_extern_cache(extern_cache_dir(cfg)) if cfg is not None else None
    files_snapshot: dict[str, dict[str, Any]] = {}
    if extern_cache is not None:
        with extern_cache["lock"]:
            files_snapshot = dict(extern_cache["files"])
    snapshot_get = files_snapshot.get

    # Lightweight tuple for bound function rows: (va, symbol, name, status, size)
    type _FnRow = tuple[int | None, str, str, str, int]

    def _raw_to_fn_row(va: int, entry: dict[str, Any]) -> _FnRow:
        get = entry.get
        status_str = stored_status_str(get("status"))
        raw_size = get("size")
        if type(raw_size) is int:
            size_val = raw_size
        elif raw_size is None:
            size_val = 0
        else:
            try:
                size_val = as_metadata_int(raw_size)
            except ValueError, TypeError:
                size_val = 0
        sym = get("symbol", "")
        sym_str = sym if type(sym) is str else str(sym)
        nm = get("name", "")
        nm_str = nm if type(nm) is str else str(nm)
        return (va, sym_str, nm_str, status_str, size_val)

    file_records: list[tuple[Path, str, list[_FnRow], list[str] | None, list[int] | None]] = []
    parse_indices: list[int] = []
    is_posix = os.sep == "/"
    os_stat = os.stat

    def _add_file_record(cfile: Path, cfile_str: str, fn_annos: list[_FnRow]) -> None:
        rel_name = posix_child(cfile_str, reversed_root_str) or rel_display_path(
            cfile, reversed_dir
        )
        cached_externs: list[str] | None = None
        stamp: list[int] | None = None
        if extern_cache is not None:
            try:
                st = os_stat(cfile_str)
                stamp = [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]
            except OSError:
                stamp = None
            if stamp is None:
                # Preserve unreadable-source warning behavior on missing/unreadable files.
                try:
                    read_source_text(cfile)
                except OSError as exc:
                    log.warning("skipping unreadable source %s: %s", cfile, exc)
                return
            key_str = (
                cfile_str if (is_posix and cfile_str.startswith("/")) else extern_path_key(cfile)
            )
            hit = snapshot_get(key_str)
            if (
                hit is not None
                and hit["stamp"] == stamp
                # Wall age alone certifies a fresh file after a forward
                # clock step; only the monotonic-anchored check decides.
                and not is_racy_stat(stamp[0])
            ):
                cached_externs = [n for n in hit["names"] if n not in _NOISE_CALLEES]
        idx = len(file_records)
        file_records.append((cfile, rel_name, fn_annos, cached_externs, stamp))
        if cached_externs is None or cached_externs:
            parse_indices.append(idx)

    def _add_unindexed(files: list[Path]) -> None:
        for cfile, annos in iter_source_bindings(
            files,
            target=target,
            metadata_dir=metadata_dir,
            project_root=project_root,
            inventory_only=True,
            function_entries=function_entries,
            include_evidence=False,
        ):
            fn_rows: list[_FnRow] = [
                (e.va, e.symbol, e.name, e.status, e.size) for e in annos if not e.is_data
            ]
            if fn_rows:
                _add_file_record(cfile, os.fspath(cfile), fn_rows)

    lib_file_index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    same_roots = True
    dir_cache: dict[str, str] = {}
    meta_rel_dir_cache: dict[str, str] = {}
    proj_rel_dir_cache: dict[str, str] = {}
    metadata_root_str = ""
    project_root_str = ""

    if metadata_dir is not None and function_entries is not None:
        metadata_root_str = os.fspath(resolved_path(metadata_dir))
        project_root_str = (
            os.fspath(resolved_path(project_root))
            if project_root is not None
            else metadata_root_str
        )
        same_roots = project_root_str == metadata_root_str

        indexed_files: set[str] = set()
        indexed_lib_files: set[str] = set()
        file_index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
        for (module, va), entry in function_entries.items():
            raw_file = entry.get("file")
            if not raw_file or type(raw_file) is not str:
                continue
            norm = raw_file if "\\" not in raw_file else raw_file.replace("\\", "/")
            if not norm.isascii():
                norm = unicodedata.normalize("NFC", norm)
            is_lib = entry.get("kind") == "LIBRARY"
            if same_roots:
                indexed_files.add(norm)
            elif is_lib:
                indexed_lib_files.add(norm)
            else:
                indexed_files.add(norm)
            if is_lib:
                lbucket = lib_file_index.get(norm)
                if lbucket is None:
                    lib_file_index[norm] = [(module, va, entry)]
                else:
                    lbucket.append((module, va, entry))
            if (same_roots or not is_lib) and (
                not target_key
                or not module
                or module == target
                or preset_module_key(module) == target_key
            ):
                bucket = file_index.get(norm)
                if bucket is None:
                    file_index[norm] = [(module, va, entry)]
                else:
                    bucket.append((module, va, entry))

        unindexed: list[Path] = []
        for cfile in sources:
            cfile_str = os.fspath(cfile)
            res_parent, fname = resolved_parent_str(cfile_str, dir_cache)
            fname_nfc = fname if fname.isascii() else unicodedata.normalize("NFC", fname)
            meta_rel = (
                posix_dir_prefix(res_parent, metadata_root_str, meta_rel_dir_cache) + fname_nfc
            )
            if same_roots:
                if meta_rel not in indexed_files:
                    unindexed.append(cfile)
                    continue
                rows = file_index.get(meta_rel)
            else:
                proj_rel = (
                    posix_dir_prefix(res_parent, project_root_str, proj_rel_dir_cache) + fname_nfc
                )
                if meta_rel not in indexed_files and proj_rel not in indexed_lib_files:
                    unindexed.append(cfile)
                    continue
                rows = file_index.get(meta_rel)
                lib_rows = lib_file_index.get(proj_rel)
                if rows and lib_rows:
                    seen_keys = {(r[0], r[1]) for r in rows}
                    rows = [*rows, *(r for r in lib_rows if (r[0], r[1]) not in seen_keys)]
                elif lib_rows:
                    rows = lib_rows
            if not rows:
                continue
            fn_annos: list[_FnRow] = []
            for _mod, va, entry in rows:
                kind = entry.get("kind", "FUNCTION")
                kind_str = kind if type(kind) is str else str(kind)
                if kind_str in DATA_KINDS or kind_str.upper() in DATA_KINDS:
                    continue
                fn_annos.append(_raw_to_fn_row(va, entry))
            if fn_annos:
                _add_file_record(cfile, cfile_str, fn_annos)

        if unindexed:
            custom_syntax = bool(getattr(cfg, "address_comments", None))

            anchored_unindexed: list[Path] = []
            for cfile in unindexed:
                # Prefer read_source_text so the later _parse_one pass hits the
                # path+mtime memo instead of paying a second full-file read.
                try:
                    text = read_source_text(cfile)[0]
                except OSError as exc:
                    log.warning("skipping unreadable source %s: %s", cfile, exc)
                    continue
                if not custom_syntax:
                    if "ADDRESS:" not in text:
                        continue
                    if target_key and not any(
                        (mod_s := m.group(1)) == target or preset_module_key(mod_s) == target_key
                        for m in _ADDRESS_MODULE_RE.finditer(text)
                    ):
                        continue
                anchored_unindexed.append(cfile)
            if anchored_unindexed:
                _add_unindexed(anchored_unindexed)
    else:
        _add_unindexed(sources)

    ts_cursor: Any = None
    if parse_indices:
        try:
            from tree_sitter import QueryCursor

            ts_cursor = QueryCursor(_depgraph_ts_query())
        except ImportError:
            ts_cursor = None

    def _callee_facts(text: str, cached_externs: list[str] | None) -> list[Any]:
        """``[extern names, callees, uses by function, uses outside functions]`` of *text*.

        The uses are limited to the callees. The first item is None when
        *cached_externs* supplies them.
        """
        raw_names: list[str] | None = None
        fn_uses: dict[str, set[str]] = {}
        global_uses: set[str] = set()
        fast = ts_cursor and _fast_parse_externs_and_uses(
            text,
            cached_externs,
            ts_cursor,
            strip_cc,
            parse_c_source,
            find_function_name_in_node,
        )
        if fast:
            names, externs, fn_uses, global_uses = fast
            raw_names = names if cached_externs is None else None
        else:
            if cached_externs is None:
                raw_names = find_extern_function_names(text)
                externs = [n for n in raw_names if n not in _NOISE_CALLEES]
            else:
                externs = cached_externs
            if externs:
                lines_by_name: dict[str, int] = {}
                function_uses: dict[int, set[str]] = {}
                find_variable_roles(
                    text,
                    function_uses=function_uses,
                    global_uses=global_uses,
                    function_lines=lines_by_name,
                )
                fn_uses = {
                    name: function_uses.get(line, set()) for name, line in lines_by_name.items()
                }
        extern_names = set(externs)
        return [
            raw_names,
            externs,
            {name: sorted(uses & extern_names) for name, uses in fn_uses.items()},
            sorted(global_uses & extern_names),
        ]

    def _parse_one(
        rec_idx: int,
    ) -> tuple[
        int,
        bool,
        list[str],
        dict[str, set[str]],
        set[str],
    ]:
        cfile, _rel_name, _fn_annos, cached_externs, stamp = file_records[rec_idx]
        try:
            text = read_source_text(cfile)[0]
        except OSError as exc:
            log.warning("skipping unreadable source %s: %s", cfile, exc)
            return rec_idx, False, [], {}, set()
        if cached_externs is None and (
            "extern" not in text
            or "(" not in text
            or ('"C"' not in text and _EXTERN_FUNC_CANDIDATE_RE.search(text) is None)
        ):
            if extern_cache is not None and stamp is not None:
                extern_cache_remember(extern_cache, cfile, stamp, [])
            return rec_idx, True, [], {}, set()
        key = f"{cached_externs!r}\0{text}".encode("utf-8", errors="surrogateescape")
        raw_names, externs, fn_uses, global_uses = facts.get(
            key, lambda: _callee_facts(text, cached_externs)
        )
        if cached_externs is None and extern_cache is not None and stamp is not None:
            extern_cache_remember(extern_cache, cfile, stamp, raw_names)
        fn_uses_by_name = {name: set(uses) for name, uses in fn_uses.items()}
        return rec_idx, True, externs, fn_uses_by_name, set(global_uses)

    facts = command_facts("callees", __file__)
    parsed_by_idx: dict[int, tuple[bool, list[str], dict[str, set[str]], set[str]]] = {}
    for rec_idx in parse_indices:
        _, ok, externs, fn_uses_by_name, global_uses = _parse_one(rec_idx)
        parsed_by_idx[rec_idx] = (ok, externs, fn_uses_by_name, global_uses)

    if extern_cache is not None:
        flush_extern_cache(extern_cache)

    for rec_idx, (cfile, rel_name, fn_annos, _cached_externs, _stamp) in enumerate(file_records):
        parsed = parsed_by_idx.get(rec_idx)
        if parsed is not None:
            ok, externs, fn_uses_by_name, global_uses = parsed
            if not ok:
                continue
        else:
            externs = []
            fn_uses_by_name = {}
            global_uses = set()

        stem = cfile.stem
        global_callees = [n for n in externs if n in global_uses] if global_uses else []
        # Sparse uses can be sorted by declaration order. Repeated extern
        # declarations must retain every occurrence in their original positions.
        order = (
            {n: i for i, n in enumerate(externs)}
            if len(fn_annos) > 1 and len(externs) >= 16
            else {}
        )
        sparse_limit = len(externs) // 4 if len(order) == len(externs) else 0
        for va, sym, name, status, size in fn_annos:
            key = f"va:0x{int(va):08x}" if va is not None else f"sym:{sym or stem}"
            label = sym or stem
            nodes[key] = {
                "status": status,
                "va": va,
                "size": size,
                "file": rel_name,
                "symbol": label,
            }
            # Every spelling of the symbol resolves to this node
            _register_spellings(name_lookup, label, key)
            if not externs:
                callees: list[str] = []
            else:
                fn_uses = fn_uses_by_name.get(name)
                if fn_uses is not None:
                    if not fn_uses:
                        callees = global_callees
                    elif len(fn_uses) + len(global_uses) <= sparse_limit:
                        callees = sorted(fn_uses | global_uses, key=order.__getitem__)
                    else:
                        callees = [n for n in externs if n in global_uses or n in fn_uses]
                else:
                    callees = externs
            file_callers.append((key, callees))

    # library_*.h entries (rebrew library identify / rebrew library crt-match --fix-source) are
    # counted by the summary and now listed in the function table, so the graph
    # must show them too.  Library rows need library_bindings_for_file with no
    # target filter (the source binding reader scopes rows to the active
    # target's module), and headers carry no bodies, so only nodes are added.
    min_va = min_valid_va_for(cfg)
    lib_headers = list(iter_library_headers(reversed_dir, cfg, scanned=scanned))
    existing_header_rels: set[str] = set()
    existing_header_names: set[str] = set()
    if lib_headers and metadata_dir is not None and function_entries is not None:
        for header in lib_headers:
            header_str = os.fspath(header)
            res_parent, fname = resolved_parent_str(header_str, dir_cache)
            header_rel = posix_child(header_str, reversed_root_str) or rel_display_path(
                header, reversed_dir
            )
            existing_header_rels.add(header_rel)
            existing_header_names.add(fname)
            fname_nfc = fname if fname.isascii() else unicodedata.normalize("NFC", fname)
            proj_rel = (
                posix_dir_prefix(res_parent, project_root_str, proj_rel_dir_cache) + fname_nfc
            )
            lib_rows = lib_file_index.get(proj_rel)
            if not same_roots:
                meta_rel = (
                    posix_dir_prefix(res_parent, metadata_root_str, meta_rel_dir_cache) + fname_nfc
                )
                extra = lib_file_index.get(meta_rel)
                if lib_rows and extra:
                    seen_keys = {(r[0], r[1]) for r in lib_rows}
                    lib_rows = [*lib_rows, *(r for r in extra if (r[0], r[1]) not in seen_keys)]
                elif extra:
                    lib_rows = extra
            if not lib_rows:
                continue
            h_stem = header.stem
            for _mod, va, entry in lib_rows:
                if va < min_va:
                    continue
                _va, sym, _nm, status, size = _raw_to_fn_row(va, entry)
                key = f"va:0x{int(va):08x}"
                label = sym or h_stem
                nodes[key] = {
                    "status": status,
                    "va": va,
                    "size": size,
                    "file": header_rel,
                    "symbol": label,
                }
                _register_spellings(name_lookup, label, key)

    if metadata_dir is not None and function_entries is not None:
        # Match library_inventory_bindings without O(N) stat syscalls or SourceBinding allocations.
        for norm_file, lib_rows in lib_file_index.items():
            fname = norm_file.rsplit("/", 1)[-1]
            if not is_library_header_name(fname):
                continue
            if norm_file in existing_header_rels or fname in existing_header_names:
                continue
            if (reversed_dir / norm_file).is_file() or (reversed_dir / fname).is_file():
                existing_header_rels.add(norm_file)
                existing_header_names.add(fname)
                continue
            h_stem = fname.rsplit(".", 1)[0] or "library"
            for _mod, va, entry in lib_rows:
                if va < min_va:
                    continue
                key = f"va:0x{int(va):08x}"
                if key in nodes:
                    continue
                _va, sym, _nm, status, size = _raw_to_fn_row(va, entry)
                label = sym or h_stem
                nodes[key] = {
                    "status": status,
                    "va": va,
                    "size": size,
                    "file": norm_file,
                    "symbol": label,
                }
                _register_spellings(name_lookup, label, key)

    name_lookup_get = name_lookup.get
    edges_append = edges.append
    for caller_key, callees in file_callers:
        for callee in callees:
            folded = callee.lower() if callee.isascii() else fold_ident(callee)
            callee_key = name_lookup_get(folded, callee)
            if callee_key not in nodes:
                nodes[callee_key] = {
                    "status": "UNKNOWN",
                    "va": None,
                    "size": 0,
                    "file": "",
                    "symbol": callee,
                }
            if caller_key != callee_key:  # no self-edges
                edges_append((caller_key, callee_key))

    va_lookup = {va: name for name, info in nodes.items() if (va := info["va"]) is not None}

    dispatch_edges: list[tuple[str, str]] = []
    if dispatch_tables:
        for tbl in dispatch_tables:
            dispatch_node = f"dispatch_0x{tbl.va:08x}"
            nodes[dispatch_node] = {
                "status": "DISPATCH",
                "va": tbl.va,
                "size": 0,
                "file": "",
                "symbol": dispatch_node,
            }
            for entry in tbl.entries:
                target_name = va_lookup.get(entry.target_va)
                if target_name is None:
                    # Fall back to entry's resolved name or a VA-based placeholder
                    target_name = entry.name or f"fn_0x{entry.target_va:08x}"
                if target_name not in nodes:
                    nodes[target_name] = {
                        "status": entry.status or "UNKNOWN",
                        "va": entry.target_va,
                        "size": 0,
                        "file": "",
                        "symbol": target_name,
                    }
                dispatch_edges.append((dispatch_node, target_name))

    return nodes, edges, dispatch_edges


def _focus_graph(
    nodes: dict[str, NodeInfo],
    edges: list[tuple[str, str]],
    focus: str,
    depth: int = 1,
    dispatch_edges: list[tuple[str, str]] | None = None,
) -> tuple[dict[str, NodeInfo], list[tuple[str, str]], list[tuple[str, str]]]:
    """Filter graph to only show neighbours of the focus node.

    Returns:
        filtered_nodes, filtered_edges, filtered_dispatch_edges

    """
    dispatch_edges = dispatch_edges or []

    # Find focus node: exact name (key or symbol label), then (for
    # hex-looking input) VA match, then partial name; a placeholder name
    # (`fn_0x<hex>`) must not shadow the real function at the VA.
    #
    # fold_ident (NFC + casefold), not str.lower, matching every other
    # symbol-name lookup (cli.select_annotation, rebrew.matching.sweep, naming): a
    # symbol stored NFD ("café") and typed NFC must resolve, and
    # "STRASSE" must match "straße".
    focus_folded = fold_ident(focus.strip())
    va_int: int | None = None
    if focus_folded.startswith("0x"):
        with contextlib.suppress(ValueError):
            va_int = int(focus_folded, 16)
    # One pass: record exact/VA/substring first hits in dict order; every
    # fold happens once. Priority stays exact > VA > substring, but a
    # substring hit recorded before an exact later hit is discarded, and
    # placeholder hits are dropped whenever a VA focus was parsed.
    focus_name = None
    va_name = None
    substr_name = None
    for name, info in nodes.items():
        folded_name = fold_ident(name)
        folded_symbol = fold_ident(info.get("symbol", "") or "")
        if focus_folded in (folded_name, folded_symbol):
            focus_name = name
            break
        if va_name is None and va_int is not None and info["va"] == va_int:
            va_name = name
        if (
            substr_name is None
            and (focus_folded in folded_name or focus_folded in folded_symbol)
            and (va_int is None or not is_placeholder_name(name))
        ):
            substr_name = name
    if focus_name is None:
        focus_name = va_name if va_name is not None else substr_name
    if not focus_name:
        return {}, [], []

    visited = {focus_name}
    if depth == 1:
        for a, b in chain(edges, dispatch_edges):
            if a == focus_name:
                visited.add(b)
            elif b == focus_name:
                visited.add(a)
    elif depth > 1:
        # Build adjacency once when traversal can reach multiple layers.
        adj: dict[str, set[str]] = defaultdict(set)
        for a, b in chain(edges, dispatch_edges):
            adj[a].add(b)
            adj[b].add(a)

        frontier = visited.copy()
        for _ in range(depth):
            next_frontier: set[str] = set()
            for node in frontier:
                for neighbour in adj.get(node, ()):
                    if neighbour not in visited:
                        next_frontier.add(neighbour)
                        visited.add(neighbour)
            if not next_frontier:
                break
            frontier = next_frontier

    filtered_nodes = {k: v for k, v in nodes.items() if k in visited}
    filtered_edges = [(a, b) for a, b in edges if a in visited and b in visited]
    filtered_dispatch = [(a, b) for a, b in dispatch_edges if a in visited and b in visited]
    return filtered_nodes, filtered_edges, filtered_dispatch


# Mermaid class per status. PROVEN must not share EXACT's fill: it is not a
# byte match. Fills themselves live in ``STATUS_HEX``.
_MERMAID_CLASS: dict[str, str] = {
    "EXACT": "exact",
    "RELOC": "reloc",
    "PROVEN": "proven",
    "NEAR_MATCHING": "matching",
    "STUB": "stub",
    "UNKNOWN": "unknown",
    "DISPATCH": "dispatch",
}

# Statuses that carry no mermaid class of their own and share one fill, keyed
# by the STATUS whose ``STATUS_HEX`` value fills them.  A machine verdict on a
# call-graph node is still a verdict: DOT paints it (STATUS_HEX lookup), so
# Mermaid must not fall back to UNKNOWN gray.  Listed in the emitted classDefs
# after _MERMAID_CLASS, deduped by class name.
_MERMAID_SHARED_CLASS: dict[str, str] = {
    "SIZE_MISMATCH": "unmatched",
    "SKIP": "parked",
    "COMPILE_ERROR": "tooling_error",
    "EXTRACT_ERROR": "tooling_error",
    "MISSING_FILE": "annotation_error",
    "MISSING_SIZE": "annotation_error",
    "INVALID_VA": "annotation_error",
    "INTERNAL_ERROR": "tooling_error",
    "NOT_RUN": "tooling_error",
}


def _mermaid_class_defs() -> list[str]:
    """Return one ``classDef`` line per class, shared classes emitted once."""
    fills: dict[str, str] = {}
    for status, cls in (*_MERMAID_CLASS.items(), *_MERMAID_SHARED_CLASS.items()):
        fills.setdefault(cls, STATUS_HEX[status])
    return [
        f"    classDef {cls} fill:{fill},stroke:{TOKENS['ink']},color:{TOKENS['surface']}"
        for cls, fill in fills.items()
    ]


def _graph_node_id(name: str, ids: dict[str, str]) -> str:
    """Resolve each node ID once, including endpoints absent from the node table."""
    if (node_id := ids.get(name)) is None:
        node_id = ids[name] = _sanitize_id(name)
    return node_id


def render_mermaid(
    nodes: dict[str, NodeInfo],
    edges: list[tuple[str, str]],
    dispatch_edges: list[tuple[str, str]] | None = None,
) -> str:
    """Render graph as Mermaid flowchart markup.

    Direct call edges are rendered as solid arrows (``-->``).
    Dispatch-table edges (when *dispatch_edges* is provided) are rendered as
    dashed arrows (``..>``), matching Mermaid's linkStyle for indirect calls.
    """
    lines = [_MERMAID_INIT, "graph LR"]

    # STATUS_HEX fills. White type meets WCAG AA on each; stroke is header ink.
    lines.extend(_mermaid_class_defs())
    lines.append("")

    seen_edges: set[tuple[str, str]] = set()
    nid_by_name: dict[str, str] = {}

    for name, info in sorted(nodes.items()):
        nid = _sanitize_id(name)
        nid_by_name[name] = nid
        status = info["status"]
        label = info.get("symbol", "") or name
        if status not in ("UNKNOWN", ""):
            label = f"{label} [{status}]"
        lines.append(
            f'    {nid}["{_mermaid_label(label)}"]:::'
            f"{_MERMAID_CLASS.get(status) or _MERMAID_SHARED_CLASS.get(status, 'unknown')}"
        )

    lines.append("")

    for arrow, edge_list in (("-->", edges), ("..>", dispatch_edges or ())):
        for caller, callee in edge_list:
            key = (_graph_node_id(caller, nid_by_name), _graph_node_id(callee, nid_by_name))
            if key not in seen_edges:
                seen_edges.add(key)
                lines.append(f"    {key[0]} {arrow} {key[1]}")

    return "\n".join(lines)


def render_dot(
    nodes: dict[str, NodeInfo],
    edges: list[tuple[str, str]],
    dispatch_edges: list[tuple[str, str]] | None = None,
) -> str:
    """Render graph as Graphviz DOT format.

    Direct call edges are rendered as solid arrows.
    Dispatch-table edges (when *dispatch_edges* is provided) are rendered with
    ``style=dashed`` to visually distinguish indirect calls through dispatch tables.
    """
    lines = [
        "digraph G {",
        "    rankdir=LR;",
        f'    node [shape=box, style=filled, fontname="{_DOT_FONT}"];',
        f'    edge [color="{TOKENS["line"]}"];',
        "",
    ]

    nid_by_name: dict[str, str] = {}
    for name, info in sorted(nodes.items()):
        nid = nid_by_name[name] = _sanitize_id(name)
        status = info["status"]
        # Unknown statuses stay on the UNKNOWN mark, not a second gray.
        color = STATUS_HEX.get(status, STATUS_HEX["UNKNOWN"])
        shown = _dot_label(info.get("symbol", "") or name)
        label = (
            f"{shown}\\n[{_dot_label(status)}]" if status not in ("UNKNOWN", "DISPATCH") else shown
        )
        lines.append(
            f'    {nid} [label="{label}", fillcolor="{color}", color="{TOKENS["ink"]}", '
            f'fontcolor="{TOKENS["surface"]}"];'
        )

    lines.append("")

    seen: set[tuple[str, str]] = set()
    for caller, callee in edges:
        key = (_graph_node_id(caller, nid_by_name), _graph_node_id(callee, nid_by_name))
        if key not in seen:
            seen.add(key)
            lines.append(f"    {key[0]} -> {key[1]};")

    # Dispatch edges, dashed to distinguish indirect calls
    for caller, callee in dispatch_edges or []:
        key = (_graph_node_id(caller, nid_by_name), _graph_node_id(callee, nid_by_name))
        if key not in seen:
            seen.add(key)
            lines.append(f"    {key[0]} -> {key[1]} [style=dashed];")

    lines.append("}")
    return "\n".join(lines)


def render_summary(
    nodes: dict[str, NodeInfo],
    edges: list[tuple[str, str]],
    dispatch_edges: list[tuple[str, str]] | None = None,
) -> str:
    """Render a text summary of the graph statistics."""
    by_status: dict[str, int] = {}
    for info in nodes.values():
        s = info["status"]
        by_status[s] = by_status.get(s, 0) + 1

    total_reversed = sum(v for k, v in by_status.items() if k not in ("UNKNOWN", "DISPATCH"))
    total_unknown = by_status.get("UNKNOWN", 0)
    total_dispatch = by_status.get("DISPATCH", 0)

    lines = [
        f"Nodes: {len(nodes)} ({total_reversed} reversed, {total_unknown} unreversed"
        + (f", {total_dispatch} dispatch" if total_dispatch else "")
        + ")",
        f"Edges: {len(edges)}"
        + (f" direct, {len(dispatch_edges or [])} dispatch" if dispatch_edges else ""),
        "By status:",
    ]
    for status in (*DISPLAY_STATUSES, "UNKNOWN", "DISPATCH"):
        count = by_status.get(status, 0)
        if count:
            lines.append(f"  {status}: {count}")
    for status in sorted(set(by_status) - {*DISPLAY_STATUSES, "UNKNOWN", "DISPATCH"}):
        count = by_status[status]
        if count:
            lines.append(f"  {status}: {count}")

    # Find leaf functions (no outgoing calls) that are reversed
    dispatch = dispatch_edges or ()
    callers = set(map(operator.itemgetter(0), chain(edges, dispatch)))
    callee_counts = Counter(map(operator.itemgetter(1), chain(edges, dispatch)))
    leaves = [
        n
        for n in nodes
        if n not in callers
        and n in callee_counts
        and nodes[n]["status"] not in ("UNKNOWN", "DISPATCH")
    ]
    if leaves:
        lines.append(f"\nLeaf functions (reversed, no outgoing calls): {len(leaves)}")
        lines.extend(f"  - {name} [{nodes[name]['status']}]" for name in nsmallest(10, leaves))
        if len(leaves) > 10:
            lines.append(f"  ... and {len(leaves) - 10} more")

    top_blockers = nlargest(
        10,
        (
            (callee, count)
            for callee, count in callee_counts.items()
            if (info := nodes.get(callee)) and info["status"] == "UNKNOWN"
        ),
        key=operator.itemgetter(1),
    )
    if top_blockers:
        lines.append("\nTop unreversed blockers (called by most):")
        for name, count in top_blockers:
            lines.append(f"  - {name}: called by {counted(count, 'function')}")

    return "\n".join(lines)


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew source graph  # Mermaid diagram of all functions\n\n"
    "  rebrew source graph --format dot  # Graphviz DOT format\n\n"
    "  rebrew source graph --format summary  # Text summary only\n\n"
    "  # Neighborhood around one function\n"
    "  rebrew source graph --focus _my_func --depth 2\n\n"
    "  rebrew source graph --output graph.md  # Write output to file\n\n"
    "  rebrew source graph --cu-map  # Compilation unit boundary map\n\n"
    "  rebrew source graph --cu-map --offset 20 --limit 10 --json\n\n"
    "  # Fold dispatch-table edges into the graph\n"
    "  rebrew source graph --include-dispatch\n\n"
    "  # Require ≥5 entries per table\n"
    "  rebrew source graph --include-dispatch --min-table-len 5\n\n"
    "[bold]Output formats:[/bold]\n\n"
    "  mermaid  Mermaid flowchart (default; paste into docs)\n\n"
    "  dot  Graphviz DOT (pipe to 'dot -Tpng')\n\n"
    "  summary  Text breakdown by component"
)

app = typer.Typer(
    help="Print the call graph of the project's functions.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    fmt: Literal["mermaid", "dot", "summary"] = typer.Option(
        "mermaid", "--format", "-f", help="Output format: mermaid, dot, summary", metavar="FORMAT"
    ),
    focus: str | None = typer.Option(
        None, "--focus", help="Focus on a specific function and its neighbors"
    ),
    depth: int = typer.Option(1, "--depth", help="Neighborhood depth for --focus"),
    cu_map: bool = typer.Option(
        False, "--cu-map", help="Show compilation unit boundary map; excludes --output"
    ),
    include_dispatch: bool = typer.Option(
        False,
        "--include-dispatch",
        help=("Add a node per dispatch table with a dashed edge to each function it points to"),
    ),
    min_table_len: int = typer.Option(
        3,
        "--min-table-len",
        help=f"{MIN_TABLE_LEN_HELP} (--include-dispatch)",
    ),
    max_pointer_stride: int = typer.Option(
        4,
        "--max-pointer-stride",
        help="Maximum byte stride between pointer slots when scanning tables (--include-dispatch)",
    ),
    from_binary: bool = typer.Option(
        False,
        "--from-binary",
        help=(
            "Add call edges from the target binary's xrefs to source-derived edges. Supports 16-bit NE."
        ),
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file (default: stdout); excludes --cu-map",
        metavar="<path>",
    ),
    limit: int | None = typer.Option(
        None,
        "--limit",
        help="Maximum --cu-map clusters to list (0 = none; omitted = unlimited)",
    ),
    offset: int = typer.Option(
        0, "--offset", help="Skip this many --cu-map clusters before listing"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Print the call graph of the project's functions."""
    # Before any scanning: an unknown format is a usage error, and the graph
    # build is the expensive part.  Same order as `rebrew diff`.
    if fmt not in ("mermaid", "dot", "summary"):
        error_exit(
            f"Unknown format: {fmt}. Use mermaid, dot, or summary.",
            json_mode=json_output,
            code=EXIT_ERROR,
        )
    if include_dispatch:
        # Mirrors `rebrew data dispatch`: a table length below 1 qualifies
        # every run (len >= -1), and a stride below 1 splits every run, so
        # both silently reported a graph with no dispatch edges.
        if min_table_len < 1:
            error_exit(
                f"--min-table-len must be at least 1, got {min_table_len}",
                json_mode=json_output,
                kind="usage",
            )
        if max_pointer_stride < 1:
            error_exit(
                f"--max-pointer-stride must be at least 1, got {max_pointer_stride}",
                json_mode=json_output,
                kind="usage",
            )
    cfg = require_config(target=target, json_mode=json_output)
    # range(-1) walks zero rounds, so a negative depth prints the focus node
    # alone under exit 0 and reads as "nothing calls it".
    depth = require_non_negative(depth, "--depth", json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    if (limit_val is not None or offset_val) and not cu_map:
        error_exit(
            "--offset / --limit apply only with --cu-map",
            json_mode=json_output,
            kind="usage",
        )

    if cu_map:
        from rebrew.cu_map_cli import report_cu_map

        if output is not None:
            error_exit(
                "--output is not supported with --cu-map (the compilation-unit "
                "report prints to stdout; redirect it instead)",
                json_mode=json_output,
            )
        # Default --cu-map keeps the two-arg call so older callers/mocks that
        # only accept (cfg, json_output=) still bind; a non-default page passes
        # the paging kwargs.
        if offset_val or limit_val is not None:
            report_cu_map(cfg, json_output=json_output, offset=offset_val, limit=limit_val)
        else:
            report_cu_map(cfg, json_output=json_output)
        return

    reversed_dir = cfg.reversed_dir

    # One BinaryInfo when both --include-dispatch and --from-binary need the
    # image; loading twice was N+1 disk/parse work for the same path.
    binary_info = None
    bin_path = None
    if include_dispatch or from_binary:
        bin_path = cfg.target_binary
        if not bin_path.exists():
            flag = "--include-dispatch" if include_dispatch else "--from-binary"
            error_exit(
                f"{flag} requires a target binary (target_binary not set or missing).",
                json_mode=json_output,
            )

    dispatch_tables = None
    if include_dispatch:
        assert bin_path is not None  # gated with include_dispatch above
        try:
            from rebrew.data.scan import build_source_known_functions, find_dispatch_tables
            from rebrew.formats.binary_loader import load_binary, section_dict

            binary_info = load_binary(bin_path)
            sec_dict = section_dict(binary_info)

            known_functions = build_source_known_functions(cfg, reversed_dir)

            dispatch_tables = find_dispatch_tables(
                binary_info.data,
                sec_dict,
                known_functions,
                min_entries=min_table_len,
                max_stride=max_pointer_stride,
                info=binary_info,
            )
        except (ImportError, OSError, ValueError) as exc:
            error_exit(f"Failed to load dispatch tables: {exc}", json_mode=json_output)

    nodes, edges, dispatch_edges = build_graph(
        reversed_dir, cfg=cfg, dispatch_tables=dispatch_tables
    )

    # --from-binary: augment with call edges discovered in the target binary's
    # xrefs (the source graph is empty for stub-only projects like an
    # intake'd NE target).  Only edges between known function VAs are kept.
    if from_binary:
        assert bin_path is not None  # gated with from_binary above
        try:
            from rebrew.formats.binary_loader import load_binary
            from rebrew.formats.ne_loader import enumerate_ne_functions

            info = binary_info if binary_info is not None else load_binary(bin_path)
            # Map a VA to its containing function name (call sites are inside
            # function bodies, not at the prolog).  For NE, the enumerated
            # functions are authoritative; otherwise use the node VAs.
            ranges: list[tuple[int, int, str]] = []
            if info.format == "ne":
                by_va = {n["va"]: name for name, n in nodes.items() if n["va"] is not None}
                for f in enumerate_ne_functions(info):
                    name = by_va.get(f.va, f"fcn_{f.va:08x}")
                    ranges.append((f.va, f.va + f.size, name))
                    # A function with no source node gets one from the binary:
                    # without a node every edge below dangles, and a stub-only
                    # project (the case this option exists for) reports no
                    # functions at all.
                    nodes.setdefault(
                        name,
                        {
                            "status": "UNKNOWN",
                            "va": f.va,
                            "size": f.size,
                            "file": "",
                            "symbol": name,
                        },
                    )
            else:
                for name, n in nodes.items():
                    va = n["va"]
                    if va is not None:
                        # Size the range from the annotated function size:
                        # a 1-byte span would never contain the call sites
                        # inside the body, so every edge resolved to None.
                        size = max(try_parse_int(n.get("size") or 0) or 0, 1)
                        ranges.append((va, va + size, name))
            edges.extend(binary_call_edges(info, ranges))
        except (ImportError, OSError, ValueError) as exc:
            error_exit(f"Failed to scan binary call edges: {exc}", json_mode=json_output)

    if not nodes:
        error_exit("No functions found.", json_mode=json_output)

    if focus:
        nodes, edges, dispatch_edges = _focus_graph(nodes, edges, focus, depth, dispatch_edges)
        if not nodes:
            error_exit(f"No function matching '{focus}' found.", json_mode=json_output)

    result = ""
    if output or not json_output:
        if fmt == "mermaid":
            result = render_mermaid(nodes, edges, dispatch_edges)
        elif fmt == "dot":
            result = render_dot(nodes, edges, dispatch_edges)
        else:
            result = render_summary(nodes, edges, dispatch_edges)

    if output:
        try:
            atomic_write_text(Path(output), result + "\n", encoding="utf-8")
        except OSError as exc:
            error_exit(f"Cannot write graph to {output}: {exc}", json_mode=json_output)

    if json_output:
        by_status: dict[str, int] = {}
        for node in nodes.values():
            s = node["status"]
            by_status[s] = by_status.get(s, 0) + 1
        json_print(
            {
                "total_nodes": len(nodes),
                "total_edges": len(edges),
                "total_dispatch_edges": len(dispatch_edges),
                "by_status": by_status,
                "nodes": {
                    name: {
                        "status": info["status"],
                        "va": f"0x{info['va']:08x}" if info["va"] is not None else None,
                        "file": info["file"],
                        "symbol": info.get("symbol", "") or name,
                    }
                    for name, info in sorted(nodes.items())
                },
                "edges": [{"caller": a, "callee": b} for a, b in edges],
                "dispatch_edges": [{"dispatch": a, "target": b} for a, b in dispatch_edges],
                "output": output,
            }
        )
        return

    if output:
        console.print(f"Wrote {output}")
    else:
        print(result)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
