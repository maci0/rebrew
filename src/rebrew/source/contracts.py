"""Target-scoped C declaration contracts, independent of byte-match verdicts."""

from __future__ import annotations

from dataclasses import asdict, dataclass
lazy import hashlib
lazy import json
lazy import os
lazy from collections import defaultdict
lazy from contextlib import nullcontext
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.c_syntax.parser import (
    array_type_shape,
    declares_function,
    prototype_name_span,
    prototype_type_key,
    replace_function_prototype,
    type_from_declaration,
)
lazy from rebrew.c_syntax.parser import (
    find_extern_variables as find_extern_variables,
)
lazy from rebrew.c_syntax.types import type_size
lazy from rebrew.compiler.cache import scan_include_closure
lazy from rebrew.compiler.compile import effective_compile_flags, extract_include_dirs
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.compiler.toolchain import ToolchainError, get_toolchain
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.fact_cache import FactCache
lazy from rebrew.metadata.bindings import iter_source_bindings
lazy from rebrew.metadata.storage import (
    input_digest,
    metadata_store_paths,
    metadata_write_lock,
    snapshot_input,
)
lazy from rebrew.source.c_rename import (
    ParsedSource,
    declarator_name,
)
lazy from rebrew.source.c_rename import (
    non_external_function_declarations as non_external_function_declarations,
)
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.source.rename_ops import FileChange, RenamePlan, SourceEdit, apply_rename_plan
lazy from rebrew.source.rewrite_gate import reviewed_link_check, rewrite_diff
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import (
    detect_source_encoding,
    read_source_bytes_text,
    read_source_text,
    resolved_path,
    source_newline,
)

# Incomplete contexts named in a reconcile refusal; the rest are counted.
_UNKNOWN_SHOWN = 5


@dataclass
class ContractSite:
    """One physical signature/declaration and the translation unit that sees it."""

    name: str
    kind: str
    file: str
    context: str
    line: int
    start: int
    end: int
    prototype: str
    key: str
    definition: bool
    static: bool
    conditional: bool


_CONDITIONAL_PREPROC_TYPES = frozenset(
    {"preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif"}
)
_UNSET_GUARD: Any = object()


def _nodes(node: Any) -> Any:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        if current.named_child_count:
            pending.extend(reversed(current.named_children))


def _header_guard(node: Any, path: Path) -> bool:
    if (
        not is_folded_suffix(path, ".h")
        or node.type != "preproc_ifdef"
        or node.parent.type != "translation_unit"
        or not node.text.startswith(b"#ifndef")
        or node.child_by_field_name("alternative") is not None
    ):
        return False
    name = node.child_by_field_name("name")
    if name is None:
        return False
    roots = [child for child in node.parent.named_children if child.type != "comment"]
    definitions = [child for child in node.named_children if child.type == "preproc_def"]
    return roots == [node] and bool(
        definitions
        and definitions[0].child_by_field_name("name") is not None
        and definitions[0].child_by_field_name("name").text == name.text
    )


def _header_guard_id(root_node: Any, path: Path) -> int | None:
    """Return the node id of *path*'s single outer header guard, or None."""
    if not is_folded_suffix(path, ".h"):
        return None
    roots = [child for child in root_node.named_children if child.type != "comment"]
    if len(roots) != 1:
        return None
    node = roots[0]
    if (
        node.type != "preproc_ifdef"
        or not node.text.startswith(b"#ifndef")
        or node.child_by_field_name("alternative") is not None
    ):
        return None
    name = node.child_by_field_name("name")
    if name is None:
        return None
    for child in node.named_children:
        if child.type == "preproc_def":
            def_name = child.child_by_field_name("name")
            return node.id if def_name is not None and def_name.text == name.text else None
    return None


def _conditional(node: Any, path: Path, *, guard_id: Any = _UNSET_GUARD) -> bool:
    parent = node.parent
    if guard_id is _UNSET_GUARD:
        while parent is not None:
            if parent.type in _CONDITIONAL_PREPROC_TYPES and not _header_guard(parent, path):
                return True
            parent = parent.parent
        return False
    while parent is not None:
        if parent.type in _CONDITIONAL_PREPROC_TYPES and parent.id != guard_id:
            return True
        parent = parent.parent
    return False


def _extract_function_site(
    node: Any,
    path: Path,
    path_str: str,
    context_str: str,
    parsed: ParsedSource,
    guard_id: int | None,
) -> ContractSite | None:
    declarators = node.children_by_field_name("declarator")
    if len(declarators) != 1 or not declares_function(declarators[0]):
        return None
    name = declarator_name(declarators[0], parsed)
    if not name:
        return None
    body = node.child_by_field_name("body")
    end = body.start_byte if body is not None else node.end_byte
    proto = (
        parsed.data[node.start_byte : end]
        .decode("utf-8", errors="surrogateescape")
        .strip()
        .rstrip(";")
    )
    key = prototype_type_key(proto)
    if not key:
        return None
    for storage in ("extern ", "static ", "inline "):
        key = key.removeprefix(storage)
    return ContractSite(
        name,
        "function",
        path_str,
        context_str,
        node.start_point[0] + 1,
        node.start_byte,
        end,
        proto,
        key,
        body is not None,
        any(
            c.type == "storage_class_specifier" and parsed.node_text(c) == "static"
            for c in node.named_children
        ),
        _conditional(node, path, guard_id=guard_id),
    )


def _functions(
    path: Path,
    context: Path,
    text: str,
    parsed: ParsedSource | None = None,
    *,
    fn_nodes: list[Any] | None = None,
    guard_id: Any = _UNSET_GUARD,
    target_name: str | None = None,
) -> list[ContractSite]:
    # Whole-tree callers already parsed *text* for include/call extraction;
    # re-parsing here cost one extra tree-sitter parse per file.
    if parsed is None:
        parsed = ParsedSource.parse(text)
    root = parsed.tree.root_node
    resolved_guard = _header_guard_id(root, path) if guard_id is _UNSET_GUARD else guard_id
    path_str = str(path)
    context_str = str(context)
    sites: list[ContractSite] = []
    candidates = (
        fn_nodes
        if fn_nodes is not None
        else (n for n in _nodes(root) if n.type in {"function_definition", "declaration"})
    )
    for node in candidates:
        if target_name is not None:
            declarators = node.children_by_field_name("declarator")
            if len(declarators) != 1 or not declares_function(declarators[0]):
                continue
            if declarator_name(declarators[0], parsed) != target_name:
                continue
        site = _extract_function_site(node, path, path_str, context_str, parsed, resolved_guard)
        if site is not None:
            sites.append(site)
    return sites


def contract_contexts(
    cfg: ProjectConfig,
    *,
    selected_sources: set[Path] | None = None,
    scanned: Any = None,
    observed_contents: dict[Path, bytes] | None = None,
    lexical_includes: list[tuple[Path, Path]] | None = None,
    observed_identities: dict[Path, dict[str, Any]] | None = None,
    include_shadows: list[tuple[str, str, tuple[str, ...]]] | None = None,
    include_probes: list[tuple[str, tuple[str, ...]]] | None = None,
    image_headers: Any = None,
    raw_cache: dict[Path, bytes] | None = None,
) -> tuple[dict[Path, set[Path]], list[dict[str, Any]]]:
    """Read target providers and include closure; optionally capture bytes and lookup evidence."""
    module_name = target_module(cfg)
    metadata_dir = cfg.metadata_dir
    if selected_sources is not None:
        # Pass only the selected candidates so selection skips the full tree
        # walk (measured ~45x on 300 files) on the per-target review paths
        # that filter to a handful of files. Selection still indexes every
        # compiled row, so a foreign-bound file stays foreign below.
        candidates = [Path(p) for p in selected_sources if Path(p).is_file()]
        if candidates:
            own, _foreign = collect_target_sources(cfg, module_name, sources=candidates)
            keep = {resolved_path(source) for source in own}
            sources = [source for source in candidates if resolved_path(source) in keep]
        else:
            sources = []
    elif scanned is not None:
        from rebrew.source.discovery import iter_sources

        discovered = iter_sources(cfg.reversed_dir, cfg, scanned=scanned)
        sources, _foreign = collect_target_sources(cfg, module_name, sources=discovered)
    else:
        sources, _foreign = collect_target_sources(cfg, module_name)
    contexts: dict[Path, set[Path]] = {}
    unknown = []
    backend = getattr(cfg, "execution_backend", "")
    from rebrew.metadata.functions import load_metadata

    # Read the store once per closure. Otherwise read_source_bindings repeats
    # resolution and fingerprinting per source.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    bindings_by_source = {
        os.fspath(path): anns
        for path, anns in iter_source_bindings(
            sources,
            target=module_name,
            metadata_dir=metadata_dir,
            project_root=cfg.root,
            inventory_only=True,
            function_entries=function_entries,
            include_evidence=False,
        )
    }
    from rebrew.compiler.overrides import batch_override_scope

    # Memoize per-(parent, toolchain, cflags) -> (msvc_include_parents, includes_tuple,
    # unknown_profile, text of the headers that /FI forces in)
    # so thousands of TUs sharing one directory/flag set avoid repeated toolchain & flag parsing.
    include_cfg_cache: dict[
        tuple[str, str | None, str], tuple[bool, tuple[str, ...], str | None, str]
    ] = {}
    resolved_cache: dict[str, Path] = {}
    units_by_spelling: dict[str, set[Path]] = {}
    # One stat-keyed header-read memo for every TU's closure scan: shared
    # project headers were re-read (and re-hashed) once per including TU.
    # Entries miss on any stat change, and the observed_contents race guard
    # below still compares bytes, so a mid-scan edit stays an error.
    include_read_cache: dict[
        str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]
    ] = {}
    with batch_override_scope():
        for source in sources:
            source_str = os.fspath(source)
            # One read serves the race guard; read_source_bytes_text also
            # publishes the source-text memo.
            if observed_contents is not None:
                source_bytes, text, _encoding = read_source_bytes_text(source)
                cached_source = resolved_cache.get(source_str)
                if cached_source is None:
                    cached_source = resolved_path(source)
                    resolved_cache[source_str] = cached_source
                previous = observed_contents.setdefault(cached_source, source_bytes)
                if previous != source_bytes:
                    raise ValueError(f"{source}: source changed while scanning includes")
                if raw_cache is not None:
                    raw_cache.setdefault(cached_source, source_bytes)
            elif raw_cache is not None:
                source_bytes, text, _encoding = read_source_bytes_text(source)
                cached_source = resolved_cache.get(source_str)
                if cached_source is None:
                    cached_source = resolved_path(source)
                    resolved_cache[source_str] = cached_source
                raw_cache.setdefault(cached_source, source_bytes)
            else:
                text, _encoding = read_source_text(source)
            annotations = bindings_by_source.get(source_str, [])
            parent = source.parent
            parent_str = os.fspath(parent)
            flags = {
                resolve_compile_overrides_cached(
                    cfg, parent, a.toolchain or None, a.cflags or None, a.module
                )
                for a in annotations
                if a.kind in {"FUNCTION", "STUB", "LIBRARY"}
            }
            if not flags:
                flags = {resolve_compile_overrides_cached(cfg, parent, None, None, module_name)}
            headers: set[str] = {source_str}
            for toolchain, cflags in sorted(flags, key=repr):
                cfg_key = (parent_str, toolchain, cflags)
                cached_inc = include_cfg_cache.get(cfg_key)
                if cached_inc is None:
                    profile = toolchain or cfg.compiler_profile
                    unknown_profile: str | None = None
                    try:
                        msvc_include_parents = get_toolchain(profile).family == "msvc"
                    except ToolchainError:
                        msvc_include_parents = False
                        unknown_profile = profile
                    effective = effective_compile_flags(cfg, None, cflags, source.parent)
                    includes = extract_include_dirs(effective)
                    if cfg.compiler_includes != Path():
                        includes.append(str(cfg.compiler_includes))
                    # CL reads ``/FIname`` as ``#include "name"`` on the first line.
                    forced = [
                        flag
                        for flag in effective
                        if msvc_include_parents and flag.startswith(("/FI", "-FI")) and flag[3:]
                    ]
                    forced_text = "".join(f'#include "{flag[3:]}"\n' for flag in forced)
                    if image_headers is not None:
                        if any(
                            flag.lower() in {"/x", "-x"}
                            or flag.lower().startswith(("/fi", "-fi"))
                            or flag.startswith("@")
                            or flag.lower().startswith(("-include", "-imacros", "-isystem"))
                            for flag in effective
                            if flag not in forced
                        ):
                            raise ValueError(
                                f"{source}: unsupported include-affecting compiler flag"
                            )
                        runtime = backend if backend != "host" else None
                        includes.append(str(image_headers.get(profile, runtime=runtime)))
                    cached_inc = (
                        msvc_include_parents,
                        tuple(includes),
                        unknown_profile,
                        forced_text,
                    )
                    include_cfg_cache[cfg_key] = cached_inc
                msvc_include_parents, includes_tuple, unknown_profile, forced_text = cached_inc
                if unknown_profile is not None:
                    unknown.append(
                        {
                            "context": str(source),
                            "reason": f"unknown compiler profile: {unknown_profile}",
                            "missing": [],
                        }
                    )
                misses: list[tuple[str, tuple[str, ...]]] = []
                contents: dict[str, bytes] = {}
                paths, fallback, _stats, consistent = scan_include_closure(
                    forced_text + text,
                    str(source.parent),
                    includes_tuple,
                    unresolved=misses,
                    contents=contents if observed_contents is not None else None,
                    lexical=lexical_includes,
                    identities=observed_identities,
                    shadow=include_shadows,
                    probes=include_probes,
                    msvc_include_parents=msvc_include_parents,
                    read_cache=include_read_cache,
                )
                if observed_contents is not None:
                    for header_path, raw in contents.items():
                        previous = observed_contents.setdefault(Path(header_path), raw)
                        if previous != raw:
                            raise ValueError(
                                f"{header_path}: header changed while scanning includes"
                            )
                headers.update(paths)
                if fallback or not consistent or misses:
                    unknown.append(
                        {
                            "context": str(source),
                            "reason": "include closure is incomplete or changed",
                            "missing": [name for name, _ in misses],
                        }
                    )
            for path_str in sorted(headers):
                # Headers repeat across every source that includes them, so
                # each spelling is resolved once.
                units = units_by_spelling.get(path_str)
                if units is None:
                    hit = resolved_cache.get(path_str) or resolved_path(Path(path_str))
                    resolved_cache[path_str] = hit
                    units = units_by_spelling[path_str] = contexts.setdefault(hit, set())
                units.add(source)
    if raw_cache is not None:
        for path_str, (_before, _after, raw) in include_read_cache.items():
            hit = resolved_cache.get(path_str)
            if hit is None:
                hit = resolved_path(Path(path_str))
                resolved_cache[path_str] = hit
            raw_cache.setdefault(hit, raw)
    return contexts, unknown


def _difference(left: str, right: str) -> str:
    if left == right:
        return "equal"
    # Treat pointee spelling changes as reviewable views, never as ABI proof.
    if (
        "*" in left
        and "*" in right
        and left.count("*") == right.count("*")
        and all(c not in left + right for c in "([]")
    ):
        return "pointer_view"
    if ("*" in left) != ("*" in right):
        return "pointer_value"
    base_a, dimensions_a = array_type_shape(left)
    base_b, dimensions_b = array_type_shape(right)
    if (
        dimensions_a
        and dimensions_b
        and base_a == base_b
        and len(dimensions_a) == len(dimensions_b)
        and all(
            a == b or a is None or b is None
            for a, b in zip(dimensions_a, dimensions_b, strict=True)
        )
    ):
        return "incomplete_array_view"
    if left != "void" and right != "void" and (type_size(left) is None or type_size(right) is None):
        return "unresolved_type"
    return "value_type"


def _signature_differences(left: str, right: str) -> list[str]:
    a, separator_a, args_a = left.partition("(")
    b, separator_b, args_b = right.partition("(")
    if not separator_a or not separator_b or "(" in args_a + args_b:
        return ["signature"]
    changes = []
    conventions = (
        "__stdcall",
        "__fastcall",
        "__thiscall",
        "__vectorcall",
        "WINAPI",
        "CALLBACK",
        "APIENTRY",
    )
    convention_a = next((cc for cc in conventions if cc in a), "__cdecl")
    convention_b = next((cc for cc in conventions if cc in b), "__cdecl")
    if convention_a != convention_b:
        changes.append("calling_convention")
    for cc in conventions:
        a, b = a.replace(cc, "").strip(), b.replace(cc, "").strip()
    if (difference := _difference(a, b)) != "equal":
        changes.append("return_" + difference)
    params_a, params_b = args_a.rstrip(")").split(","), args_b.rstrip(")").split(",")
    if len(params_a) != len(params_b):
        changes.append("argument_count")
    else:
        for index, (param_a, param_b) in enumerate(zip(params_a, params_b, strict=True)):
            if (difference := _difference(param_a, param_b)) != "equal":
                changes.append(f"argument_{index}_{difference}")
    return changes


_RECORD_SPECIFIERS = frozenset({"struct_specifier", "union_specifier", "enum_specifier"})


def _typedef_rows(parsed: ParsedSource, path: Path) -> list[list[Any]]:
    """``[name, value, callback]`` of each typedef in *path*, in file order.

    An empty value marks a meaning the audit cannot state. A callback is
    ``[declaration, start, end]`` with the span of the name in it.
    """
    rows: list[list[Any]] = []
    root = parsed.tree.root_node
    guard_id = _header_guard_id(root, path)
    pending = [root]
    while pending:
        node = pending.pop()
        ntype = node.type
        if ntype == "function_definition":
            continue
        if ntype == "type_definition":
            for declarator in node.children_by_field_name("declarator"):
                name = declarator_name(declarator, parsed)
                if not name:
                    continue
                declaration = parsed.node_text(node).removeprefix("typedef").lstrip().rstrip(";")
                value = type_from_declaration(declaration, name) or ""
                callback = None
                kind = node.child_by_field_name("type")
                if kind is not None and kind.type in _RECORD_SPECIFIERS:
                    tag = kind.child_by_field_name("name")
                    if tag is not None:
                        record = kind.type.removesuffix("_specifier") + " " + parsed.node_text(tag)
                        declaration = (
                            parsed.data[node.start_byte : kind.start_byte]
                            + record.encode("utf-8", errors="surrogateescape")
                            + parsed.data[kind.end_byte : node.end_byte]
                        ).decode("utf-8", errors="surrogateescape")
                        declaration = declaration.removeprefix("typedef").lstrip().rstrip(";")
                        value = type_from_declaration(declaration, name) or ""
                    else:
                        value = ""
                if "(" in value:
                    span = prototype_name_span(declaration)
                    key = prototype_type_key(f"void callback_type({declaration});")
                    if (
                        span is not None
                        and span[0] == name
                        and key is not None
                        and not declares_function(declarator)
                        and any(n.type == "pointer_declarator" for n in _nodes(declarator))
                    ):
                        value = key[len("void(") : -1]
                        callback = (
                            declaration.encode("utf-8", errors="surrogateescape"),
                            span[1],
                            span[2],
                        )
                    else:
                        value = ""
                if _conditional(node, path, guard_id=guard_id) or any(
                    token in value for token in ("[", "{")
                ):
                    value = ""
                rows.append([name, value, callback if value else None])
            continue
        if node.named_child_count:
            pending.extend(reversed(node.named_children))
    return rows


def _resolve_contract_sites(
    sites: list[dict[str, Any]],
    contexts: dict[Path, set[Path]],
    typedefs: dict[Path, list[list[Any]]],
) -> list[dict[str, Any]]:
    """Resolve site keys in place and report uncertain typedef meanings."""
    aliases: dict[str, dict[str, str]] = {}
    callbacks: dict[tuple[str, str, str], tuple[bytes, int, int]] = {}
    callback_names: set[str] = set()
    selected_units = {site["context"] for site in sites}
    for path, rows in typedefs.items():
        for unit in contexts[path]:
            unit_str = str(unit)
            if unit_str not in selected_units:
                continue
            local = aliases.setdefault(unit_str, {})
            for name, value, callback in rows:
                # Identical declarations agree. Once ambiguous or
                # unresolved, a later declaration cannot restore certainty.
                if local.setdefault(name, value) != value:
                    local[name] = ""
                if callback is not None:
                    callback_names.add(name)
                    callbacks.setdefault((unit_str, name, value), tuple(callback))

    # Memoize ParsedSource + type_identifier extraction per unique prototype string
    # so a header declaration seen across N translation units is parsed once, not N times.
    proto_idents_cache: dict[
        str, tuple[bytes, list[tuple[str, int, int, bool, int, int, bytes]]]
    ] = {}
    key_cache: dict[tuple[str, str, str], str | None] = {}
    empty_aliases: dict[str, str] = {}

    def _get_proto_idents(
        src_text: str,
    ) -> tuple[bytes, list[tuple[str, int, int, bool, int, int, bytes]]]:
        hit = proto_idents_cache.get(src_text)
        if hit is not None:
            return hit
        parsed_proto = ParsedSource.parse(src_text.rstrip(";") + ";")
        idents: list[tuple[str, int, int, bool, int, int, bytes]] = []
        for node in _nodes(parsed_proto.tree.root_node):
            if node.type != "type_identifier":
                continue
            parent = node.parent
            if parent.type in _RECORD_SPECIFIERS:
                continue
            ident_name = parsed_proto.node_text(node)
            is_cb_param = False
            p_start = 0
            p_end = 0
            decl_bytes = b""
            if parent.type == "parameter_declaration":
                declarator = parent.child_by_field_name("declarator")
                if (
                    declarator is not None
                    and declarator.type == "identifier"
                    and not any(c.type == "type_qualifier" for c in parent.named_children)
                ):
                    is_cb_param = True
                    p_start = parent.start_byte
                    p_end = parent.end_byte
                    decl_bytes = declarator.text
            idents.append(
                (
                    ident_name,
                    node.start_byte,
                    node.end_byte,
                    is_cb_param,
                    p_start,
                    p_end,
                    decl_bytes,
                )
            )
        entry = (parsed_proto.data, idents)
        proto_idents_cache[src_text] = entry
        return entry

    # The typedef names a prototype's expansion looked up, and its result for each
    # set of meanings: most units give a header's typedefs the same ones.
    names_of: dict[str, dict[str, None]] = {}
    expansions: dict[tuple[str, tuple[Any, ...]], tuple[str, list[str]]] = {}

    def _meanings(names: dict[str, None], ctx: str) -> tuple[Any, ...]:
        local = aliases.get(ctx, empty_aliases)
        values: list[Any] = [local.get(name) for name in names]
        if not callback_names.isdisjoint(names):
            values.extend([callbacks.get((ctx, name, local.get(name, ""))) for name in names])
        return tuple(values)

    def _expand(prototype: str, ctx: str) -> tuple[str, list[str]]:
        """*prototype* with its typedefs expanded as *ctx* sees them, and the uncertain names."""
        names = names_of.setdefault(prototype, {})
        known = expansions.get((prototype, _meanings(names, ctx)))
        if known is not None:
            return known
        ctx_aliases = aliases.get(ctx, empty_aliases)
        source = prototype
        seen: set[str] = set()
        uncertain: set[str] = set()
        for _depth in range(16):
            if source in seen:
                uncertain.add("cyclic typedef")
                break
            seen.add(source)
            raw, idents = _get_proto_idents(source)
            if not idents:
                break
            names.update(dict.fromkeys(ident[0] for ident in idents))
            edits: list[tuple[int, int, bytes]] = []
            for (
                ident_name,
                n_start,
                n_end,
                is_cb_param,
                p_start,
                p_end,
                decl_bytes,
            ) in idents:
                value = ctx_aliases.get(ident_name)
                if not value:
                    uncertain.add(ident_name)
                    continue
                callback = callbacks.get((ctx, ident_name, value))
                if callback is not None:
                    if not is_cb_param:
                        uncertain.add(ident_name)
                        continue
                    template, start, end = callback
                    replacement = template[:start] + decl_bytes + template[end:]
                    edits.append((p_start, p_end, replacement))
                else:
                    edits.append(
                        (
                            n_start,
                            n_end,
                            value.encode("utf-8", errors="surrogateescape"),
                        )
                    )
            if not edits:
                break
            parts_td: list[bytes] = []
            pos = 0
            for start, end, replacement_bytes in sorted(edits):
                if start < pos:
                    continue
                parts_td.append(raw[pos:start])
                parts_td.append(replacement_bytes)
                pos = end
            parts_td.append(raw[pos:])
            source = b"".join(parts_td).decode("utf-8", errors="surrogateescape")
        else:
            uncertain.add("typedef expansion depth")
        result = source, sorted(uncertain)
        expansions[prototype, _meanings(names, ctx)] = result
        return result

    unknown: list[dict[str, Any]] = []
    for site in sites:
        prototype = site["prototype"]
        if site["kind"] == "function" and not _get_proto_idents(prototype)[1]:
            continue
        ctx = site["context"]
        source, uncertain = _expand(prototype, ctx)
        if uncertain:
            unknown.append(
                {
                    "context": ctx,
                    "file": site["file"],
                    "name": site["name"],
                    "reason": "unresolved context-specific typedef",
                    "types": list(uncertain),
                }
            )
        if source == prototype and site["kind"] == "function":
            continue
        cache_key = (site["kind"], site["name"], source)
        if cache_key in key_cache:
            resolved_key = key_cache[cache_key]
        else:
            raw_key = (
                prototype_type_key(source)
                if site["kind"] == "function"
                else type_from_declaration(source, site["name"])
            )
            if raw_key:
                for storage in ("extern ", "static ", "inline "):
                    raw_key = raw_key.removeprefix(storage)
                resolved_key = "".join(raw_key.split()) if site["kind"] == "object" else raw_key
            else:
                resolved_key = None
            key_cache[cache_key] = resolved_key
        if resolved_key and resolved_key != site["key"]:
            site["key"] = resolved_key
    return unknown


def audit_contracts(
    cfg: ProjectConfig,
    *,
    name: str | None = None,
    selected_sources: set[Path] | None = None,
    use_image_headers: bool = False,
) -> dict[str, Any]:
    """Audit contracts, optionally resolving SDK includes from admitted compiler images."""

    from rebrew.compiler.image_headers import ImageHeaders
    from rebrew.metadata.document import pause_cyclic_gc, resume_cyclic_gc

    with ImageHeaders() if use_image_headers else nullcontext() as headers:
        # The audit keeps every row it builds, so a collection frees nothing.
        pause_cyclic_gc()
        try:
            report = _audit_contracts(
                cfg, name=name, selected_sources=selected_sources, image_headers=headers
            )
        finally:
            resume_cyclic_gc()
        if headers is not None:
            headers.verify()
            report["compiler_images"] = headers.image_ids()
            report = headers.normalize(report)
        return report


def _header_duplicates(
    sites: list[dict[str, Any]],
    unknown: list[dict[str, Any]],
    direct_includes: dict[tuple[str, str], int],
) -> list[dict[str, Any]]:
    """Find equivalent declarations in one visible header for each C declaration."""
    incomplete = {item["context"] for item in unknown}
    # Only a declaration in the translation unit can duplicate a header.
    # Keep every claim for those names, including declarations seen earlier,
    # without indexing each unrelated header symbol in every including unit.
    scopes: dict[tuple[str, str, str], list[dict[str, Any]]] = {
        (site["context"], site["kind"], site["name"]): []
        for site in sites
        if site["file"] == site["context"]
        and not site["definition"]
        and site["context"] not in incomplete
    }
    if not scopes:
        return []
    for site in sites:
        claims = scopes.get((site["context"], site["kind"], site["name"]))
        if claims is not None:
            claims.append(site)
    results = []
    for (context, _kind, _name), claims in sorted(scopes.items()):
        if any(site["static"] or site["conditional"] for site in claims):
            continue
        if len({site["key"] for site in claims}) != 1:
            continue
        headers = {
            site["file"]
            for site in claims
            if site["file"] != context
            and not site["definition"]
            and is_folded_suffix(Path(site["file"]), ".h")
        }
        if len(headers) != 1:
            continue
        header = next(iter(headers))
        include_line = direct_includes.get((context, header))
        if include_line is None:
            continue
        for site in claims:
            if site["file"] == context and not site["definition"] and include_line < site["line"]:
                results.append(
                    {
                        "name": site["name"],
                        "kind": site["kind"],
                        "source": site["file"],
                        "line": site["line"],
                        "header": header,
                    }
                )
    return sorted(results, key=lambda row: (row["source"], row["line"], row["name"]))


def _syntax_facts(text: str, path: Path, *, parsed: ParsedSource | None = None) -> dict[str, Any]:
    """Whether *path* parses cleanly, its quoted includes and its typedefs."""
    if parsed is None:
        parsed = ParsedSource.parse(text)
    root = parsed.tree.root_node
    includes = []
    for node in root.named_children:
        if node.type != "preproc_include":
            continue
        include = node.child_by_field_name("path")
        if include is not None and include.type == "string_literal":
            includes.append([parsed.node_text(include)[1:-1], node.start_point[0] + 1])
    return {
        "errors": root.has_error,
        "includes": includes,
        "typedefs": _typedef_rows(parsed, path) if "typedef" in text else [],
    }


def _declaration_facts(
    text: str, path: Path, name: str | None, *, parsed: ParsedSource | None = None
) -> dict[str, Any]:
    """Declarations and calls in *path*, of *name* alone when given, without file or context."""
    if parsed is None:
        parsed = ParsedSource.parse(text)
    root = parsed.tree.root_node
    guard_id = _header_guard_id(root, path)
    fn_nodes: list[Any] = []
    declarations_by_line: dict[int, list[Any]] = {}
    multiple_count = 0
    call_templates: list[dict[str, Any]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        ntype = node.type
        if ntype == "function_definition":
            fn_nodes.append(node)
        elif ntype == "declaration":
            declarations_by_line.setdefault(node.start_point[0] + 1, []).append(node)
            declarators = node.children_by_field_name("declarator")
            n_decl = len(declarators)
            if n_decl == 1:
                fn_nodes.append(node)
            elif (
                n_decl > 1
                and any(declares_function(d) for d in declarators)
                and (name is None or any(declarator_name(d, parsed) == name for d in declarators))
            ):
                multiple_count += 1
        elif ntype == "call_expression":
            callee = node.child_by_field_name("function")
            if callee is not None and callee.type == "identifier":
                symbol = parsed.node_text(callee)
                if name is None or symbol == name:
                    arguments = node.child_by_field_name("arguments")
                    parent = node.parent
                    while parent is not None and parent.type == "parenthesized_expression":
                        parent = parent.parent
                    if arguments is not None:
                        arg_children = arguments.named_children
                        arg_texts = [parsed.node_text(arg) for arg in arg_children]
                        arg_kinds = [arg.type for arg in arg_children]
                    else:
                        arg_texts = []
                        arg_kinds = []
                    call_templates.append(
                        {
                            "name": symbol,
                            "file": "",
                            "line": node.start_point[0] + 1,
                            "return_used": parent is not None
                            and parent.type != "expression_statement",
                            "arguments": arg_texts,
                            "argument_kinds": arg_kinds,
                            "conditional": _conditional(node, path, guard_id=guard_id),
                        }
                    )
        if node.named_child_count:
            pending.extend(reversed(node.named_children))
    function_sites = _functions(
        path, path, text, parsed, fn_nodes=fn_nodes, guard_id=guard_id, target_name=name
    )
    variables = list(find_extern_variables(text, include_definitions=True))
    if name is not None:
        variables = [variable for variable in variables if variable.name == name]
    non_external = bool(name and non_external_function_declarations(parsed, name))
    variable_templates: list[ContractSite] = []
    for variable in variables:
        candidates = declarations_by_line.get(variable.line, [])
        static = bool(
            candidates
            and any(
                c.type == "storage_class_specifier" and parsed.node_text(c) == "static"
                for c in candidates[0].named_children
            )
        )
        variable_templates.append(
            ContractSite(
                variable.name,
                "object",
                "",
                "",
                variable.line,
                0,
                0,
                variable.declaration,
                "".join(variable.type_str.split()),
                variable.is_definition,
                static,
                _conditional(candidates[0], path, guard_id=guard_id) if candidates else True,
            )
        )
    return {
        "functions": [vars(site) for site in function_sites],
        "variables": [vars(site) for site in variable_templates],
        "multiple": multiple_count,
        "calls": call_templates,
        "non_external": non_external,
    }


def _in_context(rows: list[dict[str, Any]], context: str) -> list[dict[str, Any]]:
    """A copy of each template row for one translation unit.

    A header reaches thousands of units, so this runs once per report row:
    ``dict.copy`` is a tenth of the cost of building the row field by field.
    """
    copies = [row.copy() for row in rows]
    for row in copies:
        row["context"] = context
    return copies


def _audit_contracts(
    cfg: ProjectConfig,
    *,
    name: str | None = None,
    selected_sources: set[Path] | None = None,
    image_headers: Any = None,
) -> dict[str, Any]:
    """Compare physical declarations, definitions and return-consuming call sites."""
    selection_inputs = list(metadata_store_paths(cfg.metadata_dir))
    if (cfg.root / "rebrew-project.toml").is_file():
        selection_inputs.append(cfg.root / "rebrew-project.toml")
    input_hashes = {str(p): input_digest(p) for p in selection_inputs}
    raw_cache: dict[Path, bytes] = {}
    contexts, unknown = contract_contexts(
        cfg,
        selected_sources=selected_sources,
        image_headers=image_headers,
        raw_cache=raw_cache,
    )
    source_units = sorted({str(unit) for units in contexts.values() for unit in units})
    sites: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    typedefs: dict[Path, list[list[Any]]] = {}
    direct_includes: dict[tuple[str, str], int] = {}
    unit_order = {unit: i for i, unit in enumerate(sorted(set().union(*contexts.values())))}
    modules = (__file__, ParsedSource.parse.__func__.__code__.co_filename)
    with FactCache(cfg.root, "contracts", *modules) as facts:
        for path, units in contexts.items():
            cached_raw = raw_cache.get(path)
            decoded_text: str | None = None
            if cached_raw is not None:
                before = cached_raw
            else:
                before, decoded_text, _encoding = read_source_bytes_text(path)
            path_str = str(path)
            digest = hashlib.sha256(before).hexdigest()
            input_hashes[path_str] = digest
            file_parsed: ParsedSource | None = None

            def _get_text(raw: bytes = before) -> str:
                nonlocal decoded_text
                if decoded_text is None:
                    if raw.isascii():
                        decoded_text = raw.decode("utf-8")
                    else:
                        encoding = detect_source_encoding(raw)
                        decoded_text = (
                            raw.decode(encoding, errors="replace")
                            if encoding != "utf-8"
                            else raw.decode(encoding)
                        )
                return decoded_text

            def _get_parsed() -> ParsedSource:
                nonlocal file_parsed
                if file_parsed is None:
                    file_parsed = ParsedSource.parse(_get_text())
                return file_parsed

            fact_key = f"{digest}:{is_folded_suffix(path, '.h'):d}:"
            syntax = facts.get(
                fact_key.encode(),
                lambda p=path, gt=_get_text, gp=_get_parsed: _syntax_facts(gt(), p, parsed=gp()),
            )
            if syntax["typedefs"]:
                typedefs[path] = syntax["typedefs"]
            unit_strs = [str(unit) for unit in sorted(units, key=unit_order.__getitem__)]
            if syntax["errors"]:
                unknown.extend(
                    {
                        "context": unit_str,
                        "file": path_str,
                        "reason": "C syntax contains parse errors or missing tokens",
                    }
                    for unit_str in unit_strs
                )
            # Absence skips extraction only: closure, parse, typedef and snapshot checks stay.
            if name is not None and name not in _get_text():
                continue
            if path in units:
                for spelling, line in syntax["includes"]:
                    included = resolved_path(path.parent / spelling)
                    if included in contexts and path in contexts[included]:
                        direct_includes.setdefault((path_str, str(included)), line)
            found = facts.get(
                f"{fact_key}{'*' if name is None else '=' + name}".encode(errors="surrogateescape"),
                lambda p=path, gt=_get_text, gp=_get_parsed: _declaration_facts(
                    gt(), p, name, parsed=gp()
                ),
            )
            for row in (*found["functions"], *found["variables"], *found["calls"]):
                row["file"] = path_str
            # Instance dictionaries share their field names, and so do copies of them.
            function_rows = [vars(ContractSite(**row)) for row in found["functions"]]
            variable_rows = [vars(ContractSite(**row)) for row in found["variables"]]
            for unit_str in unit_strs:
                sites.extend(_in_context(function_rows, unit_str))
                if found["non_external"]:
                    unknown.append(
                        {
                            "context": unit_str,
                            "file": path_str,
                            "reason": "selected name has a non-external-function declaration",
                        }
                    )
                for _ in range(found["multiple"]):
                    unknown.append(
                        {
                            "context": unit_str,
                            "file": path_str,
                            "reason": "multi-declarator function declaration requires explicit review",
                        }
                    )
                sites.extend(_in_context(variable_rows, unit_str))
                calls.extend(_in_context(found["calls"], unit_str))
    if name is not None:
        sites = [site for site in sites if site["name"] == name]
    unknown.extend(_resolve_contract_sites(sites, contexts, typedefs))
    del typedefs
    groups: defaultdict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    internal = {(site["kind"], site["name"], site["context"]) for site in sites if site["static"]}
    for site in sites:
        local = (site["kind"], site["name"], site["context"])
        key = local if local in internal else (site["kind"], site["name"], "")
        groups[key].append(site)
    findings = []
    # A linkage conflict needs a static claim. Such names already have
    # exactly one group per translation unit, in first-claim order.
    for (kind, symbol, scope), claims in groups.items():
        if kind != "function" or not scope:
            continue
        if all(site["static"] for site in claims):
            continue
        # A scoped group has a static claim by construction. Its first
        # file and the minimum offset can come from different claims.
        first_file = next(site["file"] for site in claims if site["static"])
        first_start = min(site["start"] for site in claims if site["static"])
        if any(
            not site["static"] and (site["file"] != first_file or site["start"] < first_start)
            for site in claims
        ):
            findings.append(
                {
                    "kind": "function",
                    "name": symbol,
                    "differences": ["linkage"],
                    "severity": "error",
                    "sites": [site.copy() for site in claims],
                }
            )
    for (kind, symbol, _scope), claims in sorted(groups.items()):
        keys = sorted({site["key"] for site in claims})
        if len(keys) < 2:
            continue
        differences = sorted(
            {
                difference
                for key in keys[1:]
                for difference in (
                    _signature_differences(keys[0], key)
                    if kind == "function"
                    else [_difference(keys[0], key)]
                )
            }
        )
        findings.append(
            {
                "kind": kind,
                "name": symbol,
                "differences": differences,
                "severity": "review"
                if all(
                    d.endswith(("pointer_view", "incomplete_array_view", "unresolved_type"))
                    for d in differences
                )
                else "error",
                "sites": [site.copy() for site in claims],
            }
        )
    if any(input_digest(Path(path)) != digest for path, digest in input_hashes.items()):
        raise ValueError("contract inputs changed during audit")
    duplicates = _header_duplicates(sites, unknown, direct_includes)
    return {
        "input_hashes": input_hashes,
        "source_units": source_units,
        "target": cfg.target_name,
        "findings": findings,
        # Findings have independent copies, so editing one view cannot affect another.
        "sites": sites,
        "header_duplicates": duplicates,
        "calls": calls,
        "unknown": unknown,
        "verdicts_changed": False,
        "preprocessed": False,
    }


def _parameter_names(parsed: Any) -> list[str | None]:
    """Parameter names from an already-parsed prototype (``ParsedSource``)."""
    for node in _nodes(parsed.tree.root_node):
        if node.type == "function_declarator":
            params = node.child_by_field_name("parameters")
            if params is None:
                return []
            return [
                declarator_name(p.child_by_field_name("declarator"), parsed)
                for p in params.named_children
                if p.type == "parameter_declaration" and parsed.node_text(p) != "void"
            ]
    raise ValueError("prototype has no supported function declarator")


def _definition_prototype(prototype: str, original: str) -> str:
    names = _parameter_names(ParsedSource.parse(original.rstrip(";") + ";"))
    canonical = ParsedSource.parse(prototype.rstrip(";") + ";")
    if len(names) != len(_parameter_names(canonical)):
        raise ValueError("reviewed signature must preserve definition parameter count")
    edits = []
    params = next(n for n in _nodes(canonical.tree.root_node) if n.type == "parameter_list")
    parameters = [
        p
        for p in params.named_children
        if p.type == "parameter_declaration" and canonical.node_text(p) != "void"
    ]
    for name, param in zip(names, parameters, strict=True):
        declarator = param.child_by_field_name("declarator")
        proposed_name = declarator_name(declarator, canonical)
        if name is None or proposed_name is None:
            raise ValueError("reviewed definition signatures require named parameters")
        identifiers = [
            n
            for n in _nodes(declarator)
            if n.type == "identifier" and canonical.node_text(n) == proposed_name
        ]
        if len(identifiers) != 1:
            raise ValueError("ambiguous parameter declarator")
        ident = identifiers[0]
        edits.append(
            (ident.start_byte, ident.end_byte, name.encode("utf-8", errors="surrogateescape"))
        )
    raw = _apply_byte_edits(canonical.data, edits)
    return raw.decode("utf-8", errors="surrogateescape").rstrip(";")


def _apply_byte_edits(raw: bytes, edits: list[tuple[int, int, bytes]]) -> bytes:
    if not edits:
        return raw
    parts: list[bytes] = []
    pos = 0
    for start, end, replacement in sorted(edits):
        if start < pos:
            continue
        parts.append(raw[pos:start])
        parts.append(replacement)
        pos = end
    parts.append(raw[pos:])
    return b"".join(parts)


def reconcile_contract(
    cfgs: list[ProjectConfig],
    name: str,
    header: Path,
    prototype: str,
    *,
    dry_run: bool = False,
    expected_digest: str | None = None,
    use_image_headers: bool = False,
    verify: bool = False,
    link_check: Path | None = None,
) -> dict[str, Any]:
    """Reconcile a reviewed contract with optional image-bound SDK include resolution."""

    from rebrew.compiler.image_headers import ImageHeaders

    with ImageHeaders() if use_image_headers else nullcontext() as headers:
        report = _reconcile_contract(
            cfgs,
            name,
            header,
            prototype,
            dry_run=dry_run,
            expected_digest=expected_digest,
            image_headers=headers,
            verify=verify,
            link_check=link_check,
        )
        if headers is not None:
            report = headers.normalize(report)
        return report


def _reconcile_contract(
    cfgs: list[ProjectConfig],
    name: str,
    header: Path,
    prototype: str,
    *,
    dry_run: bool = False,
    expected_digest: str | None = None,
    image_headers: Any = None,
    verify: bool = False,
    link_check: Path | None = None,
) -> dict[str, Any]:
    """Preview/apply one explicitly reviewed signature across every selected context.

    Source edits use the existing rollback/provenance writer. Conditional or
    ambiguous sites are refused; caller expressions are reported for verification.
    No byte-match status is manufactured by this source-only operation.
    """
    root = resolved_path(cfgs[0].root) if cfgs else None
    if root is None or any(resolved_path(cfg.root) != root for cfg in cfgs):
        raise ValueError("contract reconciliation requires one project")
    linked = reviewed_link_check(root, link_check, verify)
    header = resolved_path(root / header)
    if (
        not header.is_relative_to(root)
        or not header.is_file()
        or not is_folded_suffix(header, ".h")
    ):
        raise ValueError("the canonical header must be a .h file that exists in the project")
    canonical_sites = _functions(header, header, prototype.rstrip(";") + ";")
    if (
        len(canonical_sites) != 1
        or canonical_sites[0].name != name
        or canonical_sites[0].definition
        or canonical_sites[0].static
        or "..." in prototype
    ):
        raise ValueError(
            "provide one non-static, non-variadic reviewed prototype for the selected name"
        )
    # Reject extra declarations/macros hidden after the selected prototype.
    parsed_prototype = ParsedSource.parse(prototype.rstrip(";") + ";")
    if (
        parsed_prototype.tree.root_node.has_error
        or len(parsed_prototype.tree.root_node.named_children) != 1
    ):
        raise ValueError("reviewed prototype must contain exactly one declaration")
    reports = [_audit_contracts(cfg, name=name, image_headers=image_headers) for cfg in cfgs]
    unknown = [item for report in reports for item in report["unknown"]]
    if unknown:
        shown = "; ".join(
            f"{item.get('file') or item['context']}: {item['reason']}"
            for item in unknown[:_UNKNOWN_SHOWN]
        )
        more = (
            f"; and {len(unknown) - _UNKNOWN_SHOWN} more" if len(unknown) > _UNKNOWN_SHOWN else ""
        )
        raise ValueError(
            f"resolve incomplete source/include contexts before reconciliation: {shown}{more}"
        )
    sites = {
        (site["file"], site["start"], site["end"]): site
        for report in reports
        for site in report["sites"]
        if site["kind"] == "function"
    }
    header_raw, header_text, _header_encoding = read_source_bytes_text(header)
    parsed_header = ParsedSource.parse(header_text)
    if parsed_header.tree.root_node.has_error:
        raise ValueError("canonical header contains C parse errors or missing tokens")
    for header_site in _functions(header, header, header_text, parsed_header):
        if header_site.name == name:
            sites[header_site.file, header_site.start, header_site.end] = asdict(header_site)
    if any(not resolved_path(Path(site["file"])).is_relative_to(root) for site in sites.values()):
        raise ValueError("contract reconciliation cannot edit external headers or sources")
    if not sites or not any(site["definition"] for site in sites.values()):
        raise ValueError("no selected definition-owned contract")
    if any(
        site["static"]
        or "..." in site["prototype"]
        or site["conditional"]
        or (site["definition"] and Path(site["file"]) == header)
        for site in sites.values()
    ):
        raise ValueError(
            "static or target-conditional signatures require an explicit source repair"
        )
    inputs = {Path(site["file"]) for site in sites.values()} | {header}
    for report in reports:
        inputs.update(Path(call["file"]) for call in report["calls"])
    # Include every audited input and authoritative selection input in the guard.
    for cfg in cfgs:
        contexts, _unknown = contract_contexts(cfg, image_headers=image_headers)
        inputs.update(contexts)
        inputs.update(metadata_store_paths(cfg.metadata_dir))
        if (cfg.root / "rebrew-project.toml").is_file():
            inputs.add(cfg.root / "rebrew-project.toml")
    original = {path: snapshot_input(path) for path in inputs}
    if original[header] != header_raw:
        raise ValueError("canonical header changed after audit")
    for audit in reports:
        if any(
            hashlib.sha256(original[Path(path)]).hexdigest() != digest
            for path, digest in audit["input_hashes"].items()
        ):
            raise ValueError("contract inputs changed after audit")
    input_hashes = {str(p): hashlib.sha256(raw).hexdigest() for p, raw in sorted(original.items())}
    digest_payload: dict[str, Any] = input_hashes
    compiler_images = {}
    if image_headers is not None:
        image_headers.verify()
        compiler_images = image_headers.image_ids()
        digest_payload = {
            "inputs": image_headers.normalize(input_hashes),
            "compiler_images": compiler_images,
        }
    if verify:
        digest_payload = {
            "inputs": digest_payload,
            "verify": True,
            "name": name,
            "header": str(header),
            "prototype": prototype,
            "targets": [cfg.target_name for cfg in cfgs],
            "link_check": [str(linked[0]), linked[1]] if linked else None,
        }
    digest = hashlib.sha256(json.dumps(digest_payload, sort_keys=True).encode("utf-8")).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("contract inputs changed; review a new preview")
    edits: dict[Path, list[tuple[int, int, bytes]]] = {}
    texts: dict[Path, tuple[str, str]] = {}
    for path, raw in original.items():
        encoding = detect_source_encoding(raw)
        texts[path] = (raw.decode(encoding), encoding)
    canonical = prototype.rstrip().rstrip(";") + ";"
    for site in sites.values():
        path = Path(site["file"])
        if site["definition"]:
            replacement = _definition_prototype(prototype, site["prototype"])
            updated = replace_function_prototype(
                site["prototype"] + " {}", name, replacement
            ).removesuffix("{}")
            edits.setdefault(path, []).append(
                (site["start"], site["end"], updated.encode("utf-8", errors="surrogateescape"))
            )
        else:
            edits.setdefault(path, []).append((site["start"], site["end"], b""))
    proposed_key = canonical_sites[0].key
    parameter_key = proposed_key.partition("(")[2].rstrip(")")
    if "(" in parameter_key:
        raise ValueError("function-pointer contracts require an explicit source repair")
    proposed_parameters = [] if not parameter_key else parameter_key.split(",")
    proposed_declaration = parsed_prototype.tree.root_node.named_children[0]
    return_type = proposed_declaration.child_by_field_name("type")
    declarator = proposed_declaration.child_by_field_name("declarator")
    returns_void = (
        return_type is not None
        and parsed_prototype.node_text(return_type) == "void"
        and declarator is not None
        and declarator.type == "function_declarator"
    )
    for audit in reports:
        if any(len(call["arguments"]) != len(proposed_parameters) for call in audit["calls"]):
            raise ValueError("reviewed signature contradicts a caller argument count")
    for site in sites.values():
        if not site["definition"]:
            continue
        path = Path(site["file"])
        parsed = ParsedSource.parse(texts[path][0])
        definition = next(
            node
            for node in _nodes(parsed.tree.root_node)
            if node.type == "function_definition" and node.start_byte == site["start"]
        )
        returns = [
            node
            for node in _nodes(definition.child_by_field_name("body"))
            if node.type == "return_statement"
        ]
        if (returns_void and any(node.named_children for node in returns)) or (
            not returns_void and (not returns or any(not node.named_children for node in returns))
        ):
            raise ValueError("definition return statements require an explicit body repair")
    # Keep an existing canonical header declaration at its original position.
    header_sites = [
        site for site in sites.values() if Path(site["file"]) == header and not site["definition"]
    ]
    if len(header_sites) > 1:
        raise ValueError("canonical header has duplicate signatures; reconcile them explicitly")
    if header_sites:
        site = header_sites[0]
        edits[header] = [edit for edit in edits.get(header, []) if edit[0] != site["start"]]
        edits[header].append(
            (site["start"], site["end"], canonical.encode("utf-8", errors="surrogateescape"))
        )
    else:
        text = texts[header][0]
        parsed = ParsedSource.parse(text)
        guards = [
            node for node in parsed.tree.root_node.named_children if _header_guard(node, header)
        ]
        offset = len(parsed.data)
        if guards:
            ends = [n for n in guards[0].children if n.type == "#endif"]
            if not ends:
                raise ValueError("canonical header guard is incomplete")
            offset = ends[-1].start_byte
        newline = source_newline(text)
        edits.setdefault(header, []).append(
            (
                offset,
                offset,
                (newline + canonical + newline).encode("utf-8", errors="surrogateescape"),
            )
        )
    affected = sorted(
        {Path(site["context"]) for report in reports for site in report["sites"]}
        | {Path(call["context"]) for report in reports for call in report["calls"]}
    )
    changes = []
    for path in sorted(set(edits) | set(affected)):
        text, encoding = texts[path]
        raw = _apply_byte_edits(text.encode("utf-8", errors="surrogateescape"), edits.get(path, []))
        updated = raw.decode("utf-8", errors="surrogateescape")
        if path != header:
            include = Path(os.path.relpath(header, path.parent)).as_posix()
            directive = f'#include "{include}"'
            parsed_updated = ParsedSource.parse(updated)
            has_include = any(
                n.type == "preproc_include"
                and not _conditional(n, path)
                and n.child_by_field_name("path") is not None
                and parsed_updated.node_text(n.child_by_field_name("path")) == f'"{include}"'
                for n in _nodes(parsed_updated.tree.root_node)
            )
            if not has_include:
                # Insert at the first removed declaration to retain TU order.
                position = min((start for start, _end, _new in edits.get(path, [])), default=0)
                prefix = raw[:position]
                updated = (
                    prefix
                    + (directive + source_newline(text)).encode("utf-8", errors="surrogateescape")
                    + raw[position:]
                ).decode("utf-8", errors="surrogateescape")
        if updated != text:
            changes.append(
                FileChange(path, text, updated, encoding, [SourceEdit(1, 1, "contract")])
            )
    calls = [
        {
            "target": report["target"],
            **call,
            "reviewed_parameters": proposed_parameters,
            "conversions": [
                {
                    "expression": expression,
                    "parameter_type": proposed_parameters[index],
                    "source_type": "unknown; requires compiler check",
                }
                for index, expression in enumerate(call["arguments"])
            ],
            "conversion_check": "requires compiler and affected-function verification",
        }
        for report in reports
        for call in report["calls"]
    ]
    report = {
        "dry_run": dry_run,
        "applied": not dry_run and bool(changes),
        "input_digest": digest,
        "input_hashes": input_hashes,
        **({"compiler_images": compiler_images} if image_headers is not None else {}),
        "name": name,
        "header": str(header),
        "prototype": canonical,
        "targets": [cfg.target_name for cfg in cfgs],
        "files": [
            {
                "file": str(change.path),
                "before": change.old_text,
                "after": change.new_text,
                "diff": rewrite_diff(change.path, root, change.old_text, change.new_text),
                "reason": f"Use the reviewed declaration of {name} from {header.relative_to(root)}",
            }
            for change in changes
        ],
        "calls": calls,
        "verification_required": True,
        "verdicts_changed": False,
    }
    if any(snapshot_input(path) != raw for path, raw in original.items()):
        raise ValueError("contract inputs changed during planning")
    if image_headers is not None:
        image_headers.verify()

    def validate_publication() -> None:
        if image_headers is not None:
            image_headers.verify()
        if any(snapshot_input(path) != raw for path, raw in original.items()):
            raise ValueError("contract inputs changed before publication")
        for cfg, audit in zip(cfgs, reports, strict=True):
            current, _ = collect_target_sources(cfg, target_module(cfg))
            if sorted(str(p) for p in current) != audit["source_units"]:
                raise ValueError("target provider scope changed before publication")

    if not dry_run and verify:
        from rebrew.source.rewrite_gate import apply_verified_rewrite

        if expected_digest is None:
            raise ValueError("verified reconciliation requires the reviewed --expected-digest")
        if changes:
            apply_verified_rewrite(
                root,
                cfgs[0].metadata_dir,
                {
                    change.path: (original[change.path], change.new_text.encode(change.encoding))
                    for change in changes
                },
                affected,
                validate=validate_publication,
                link_check=linked,
                watch=set(original),
            )
            report["native_verified"] = True
            report["linked_verified"] = linked is not None
    elif not dry_run:
        with metadata_write_lock(cfgs[0].metadata_dir, "rebrew-functions.toml"):
            validate_publication()
            apply_rename_plan(cfgs[0], RenamePlan("contract", name, name, files=changes))
    return report
