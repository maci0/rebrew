"""Separate library ancestry from compiled sources and prebuilt link providers."""

from __future__ import annotations

lazy import os
lazy from collections.abc import Mapping, Sequence
lazy from collections.abc import Set as AbstractSet
lazy from dataclasses import replace
lazy from pathlib import Path, PureWindowsPath
lazy from typing import Any

lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.metadata.bindings import DATA_KINDS, SourceBinding
lazy from rebrew.metadata.functions import (
    apply_metadata_entry,
    identity_file,
    load_metadata,
    stored_file_matches,
    validate_identity_file,
)
lazy from rebrew.source.discovery import contained_path, source_roots
lazy from rebrew.source.discovery import fold_suffix as fold_suffix
lazy from rebrew.utils import (
    fold_ident,
    preset_module_key,
    rel_display_path,
)
lazy from rebrew.utils import (
    join_under as _join_under,
)


def select_source_bindings(
    cfg: ProjectConfig, entries: Sequence[SourceBinding]
) -> tuple[list[SourceBinding], list[tuple[int, str, str]]]:
    """Select one function provider per VA, retaining data and duplicate diagnostics.

    Managed file, kind and symbol bindings win over conflicting candidates.
    Without a managed provider, preserve the first source before headers.
    Both compile selection and operand catalogs must use this same decision.
    """
    seen_vas: set[int] = set()
    dup_vas: set[int] = set()
    for entry in entries:
        if entry.kind not in DATA_KINDS:
            va = entry.va
            if va in seen_vas:
                dup_vas.add(va)
            else:
                seen_vas.add(va)

    if not dup_vas:
        # No duplicate function VAs: skip loading metadata, resolving source roots,
        # and building the managed lookup table.
        selected = sorted(
            entries, key=lambda entry: (entry.va, _is_header_path(getattr(entry, "filepath", "")))
        )
        return selected, []

    metadata_dir = getattr(cfg, "metadata_dir", None)
    # Only index managed rows for VAs that actually need duplicate disambiguation.
    managed = {
        (preset_module_key(module), va): row
        for (module, va), row in (
            load_metadata(metadata_dir, deepcopy=False) if metadata_dir else {}
        ).items()
        if va in dup_vas
    }
    default_module = target_module(cfg)
    roots = source_roots(cfg)

    def rank(entry: SourceBinding) -> tuple[int, bool, bool, bool, bool]:
        """Resolve source paths only when a duplicate needs disambiguation."""
        filepath = getattr(entry, "filepath", "")
        if entry.kind in DATA_KINDS or entry.va not in dup_vas:
            return entry.va, False, False, False, _is_header_path(filepath)
        row = managed.get((preset_module_key(entry.module or default_module), entry.va), {})
        path = contained_path(roots, filepath)
        bound = bool(
            metadata_dir
            and path
            and stored_file_matches(str(row.get("file", "")), identity_file(path, metadata_dir))
        )
        return (
            entry.va,
            not bound,
            bound and entry.kind != row.get("kind", entry.kind),
            bound and bool(row.get("symbol")) and entry.symbol != row["symbol"],
            _is_header_path(filepath),
        )

    selected = []
    kept: dict[int, SourceBinding] = {}
    duplicates: list[tuple[int, str, str]] = []
    for entry in sorted(entries, key=rank):
        if entry.kind in DATA_KINDS:
            selected.append(entry)
        elif entry.va in kept:
            duplicates.append((entry.va, kept[entry.va].filepath, entry.filepath))
        else:
            kept[entry.va] = entry
            selected.append(entry)
    return selected, duplicates


def bind_compiled_source(
    cfg: ProjectConfig,
    entry: SourceBinding,
    metadata: dict[str, Any],
    *,
    metadata_dir: Path | None = None,
) -> SourceBinding:
    """Resolve an explicit source identity, retaining its function classification.

    Header annotations name reference functions; a managed ``file``/``symbol``
    identity names the translation unit and native symbol we compile. Missing
    files remain candidates so verification fails instead of silently skipping.
    A loop over many rows passes *metadata_dir* once: resolving it probes the
    store on every access.
    """
    stored = str(metadata.get("file", ""))
    if not stored or not compiled_suffix(stored):
        return entry
    validate_identity_file(stored)
    # cfg.metadata_dir walks the ancestors for a store: read it only when used.
    root = Path(cfg.root if hasattr(cfg, "root") else (metadata_dir or cfg.metadata_dir)).resolve()
    base = (
        root
        if metadata.get("kind", entry.kind) == "LIBRARY"
        else Path(metadata_dir or cfg.metadata_dir)
    )
    source = (base / stored.replace("\\", "/")).resolve()
    if not source.is_relative_to(root):
        raise ValueError(f"function source {stored!r} escapes the project")
    return replace(
        entry,
        filepath=rel_display_path(source, cfg.reversed_dir),
        symbol=str(metadata.get("symbol") or entry.symbol),
        status=str(metadata.get("status") or "STUB"),
    )


_COMPILED_SUFFIXES = frozenset({".c", ".cpp", ".cc", ".cxx"})


def compiled_suffix(stored: str) -> bool:
    """True when *stored* is a compiled C/C++ identity path (``.c``/``.cpp``/…)."""
    dot = stored.rfind(".")
    if dot < 0:
        return False
    suffix = stored[dot:]
    # No non-ASCII code point casefolds to ASCII c/p/x, so lower() matches fold_suffix().
    return suffix in _COMPILED_SUFFIXES or suffix.lower() in _COMPILED_SUFFIXES


def _is_header_path(filepath: str) -> bool:
    """True when *filepath*'s final suffix is ``.h`` (``Path.suffix`` rules, no ``Path``)."""
    # No non-ASCII code point casefolds to ASCII 'h'; len > 2 and prev char not a
    # separator matches ``Path("foo.h").suffix == ".h"`` and rejects ``.h`` / ``a/.h``.
    return len(filepath) > 2 and filepath.endswith((".h", ".H")) and filepath[-3] not in "/\\"


def _parent_is_real(parent: str, cache: dict[str, bool]) -> bool:
    """True when *parent* and its ancestors contain no symlink."""
    found = cache.get(parent)
    if found is None:
        found = os.path.realpath(parent) == parent
        cache[parent] = found
    return found


def _base_binding_facts(root: Path, base: Path, reversed_dir: Path) -> tuple[bool, str | None, str]:
    """Containment and display prefix for rows whose stored path starts at *base*.

    ``validate_identity_file`` rejects absolute and ``..`` identities, so a base
    that is lexically inside *root* keeps every row inside it. The prefix is the
    stored-path spelling of ``reversed_dir`` relative to the same base, which
    turns the common in-directory row into a slice instead of a path walk.
    """
    if not base.is_absolute():
        return False, None, str(base)
    inside = base.is_relative_to(root)
    if not reversed_dir.is_absolute():
        return inside, None, str(base)
    prefix = os.path.relpath(reversed_dir, base).replace(os.sep, "/")
    if prefix == ".":
        return inside, "", str(base)
    if prefix == ".." or prefix.startswith("../"):
        return inside, None, str(base)
    return inside, prefix + "/", str(base)


def _plain_relative(norm: str) -> bool:
    """True when *norm* needs no path normalization before slicing its prefix."""
    return "/./" not in norm and "//" not in norm and not norm.startswith("./")


def bind_compiled_row(
    cfg: ProjectConfig,
    entry: SourceBinding,
    metadata: dict[str, Any],
    *,
    root: Path,
    metadata_base: Path,
    reversed_dir: Path,
    real_parents: dict[str, bool],
    base_facts: dict[Path, tuple[bool, str | None, str]],
) -> SourceBinding:
    """Same result as :func:`bind_compiled_source` without resolving a plain path.

    A stored relative path under a real directory matches the resolved display
    path. A symlink, or a path that is not lexically inside the project, still
    goes through the resolving binder. Containment and the display prefix are
    facts of the base, computed once per batch instead of a path walk per row.
    """
    stored = str(metadata.get("file", ""))
    if not stored or not compiled_suffix(stored):
        return entry
    validate_identity_file(stored)
    norm = stored if "\\" not in stored else stored.replace("\\", "/")
    base = root if metadata.get("kind", entry.kind) == "LIBRARY" else metadata_base
    inside, prefix, base_text = base_facts[base]
    # Path objects dominated this per-row loop; rows need only the syscall
    # spelling, and unusual ones fall back below. Stored identities are
    # project-relative, so a leading separator must not make os.path.join
    # discard the base (as it does on Windows).
    source_text = _join_under(base_text, norm)
    if (
        not inside
        or os.path.islink(source_text)  # ruff: ignore[os-path-islink] -- string-path walk stays on os.path
        or not _parent_is_real(os.path.dirname(source_text), real_parents)  # ruff: ignore[os-path-dirname] -- string-path walk stays on os.path
    ):
        return bind_compiled_source(cfg, entry, metadata, metadata_dir=metadata_base)
    if prefix is not None and norm.startswith(prefix) and _plain_relative(norm):
        entry.filepath = norm.removeprefix(prefix)
    else:
        entry.filepath = rel_display_path(Path(source_text), reversed_dir)
    entry.symbol = str(metadata.get("symbol") or entry.symbol)
    entry.status = str(metadata.get("status") or "STUB")
    return entry


def resolve_compiled_source_location(
    stored: str,
    kind: str,
    *,
    root: Path,
    metadata_base: Path,
    reversed_dir: Path,
    real_parents: dict[str, bool],
    base_facts: dict[Path, tuple[bool, str | None, str]],
) -> tuple[Path, str]:
    """Return ``(resolved_source_path, display_filepath)`` for a compiled row.

    Matches :func:`bind_compiled_source` + ``resolved_path(cfg.reversed_dir / filepath)``
    while avoiding repeated ``Path.resolve()`` walks on plain non-symlink paths.
    """
    validate_identity_file(stored)
    norm = stored if "\\" not in stored else stored.replace("\\", "/")
    base = root if kind == "LIBRARY" else metadata_base
    inside, prefix, base_text = base_facts[base]
    source_text = _join_under(base_text, norm)
    if (
        not inside
        or os.path.islink(source_text)  # ruff: ignore[os-path-islink] -- string-path walk stays on os.path
        or not _parent_is_real(os.path.dirname(source_text), real_parents)  # ruff: ignore[os-path-dirname] -- string-path walk stays on os.path
    ):
        source = (base / norm).resolve()
        if not source.is_relative_to(root):
            raise ValueError(f"function source {stored!r} escapes the project")
        return source, rel_display_path(source, reversed_dir)
    if prefix is not None and norm.startswith(prefix) and _plain_relative(norm):
        rel = norm.removeprefix(prefix)
    else:
        rel = rel_display_path(Path(source_text), reversed_dir)
    return Path(source_text), rel


def compiled_source_binder_context(
    cfg: ProjectConfig,
    *,
    metadata_dir: Path | None = None,
) -> tuple[Path, Path, Path, dict[str, bool], dict[Path, tuple[bool, str | None, str]]]:
    """Precompute resolved roots and base facts once for batch compiled-source binding."""
    m_dir = Path(metadata_dir) if metadata_dir is not None else Path(cfg.metadata_dir)
    root = Path(getattr(cfg, "root", m_dir)).resolve()
    reversed_dir = Path(cfg.reversed_dir)
    real_parents: dict[str, bool] = {}
    base_facts = {
        m_dir: _base_binding_facts(root, m_dir, reversed_dir),
        root: _base_binding_facts(root, root, reversed_dir),
    }
    return root, m_dir, reversed_dir, real_parents, base_facts


def compiled_source_annotations(
    cfg: ProjectConfig,
    *,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    include_evidence: bool = True,
    skip_vas: AbstractSet[int] | None = None,
    kinds: AbstractSet[str] | None = None,
    only_files: AbstractSet[str] | None = None,
    only_vas: AbstractSet[int] | None = None,
) -> list[SourceBinding]:
    """Read target-scoped compiled identities independently of source-tree discovery.

    Binding replaces a migrated header's file identity with its compiled source.
    The source can sit outside reversed_dir; missing sources remain candidates.
    Pass *skip_vas* to omit VAs already bound from in-tree sources.
    Pass *kinds*, *only_files*, or *only_vas* to restrict returned rows before
    allocating bindings.
    """
    if metadata is None:
        metadata_dir = getattr(cfg, "metadata_dir", None)
        if metadata_dir is None:
            return []
        metadata = load_metadata(metadata_dir, deepcopy=False)
    target_module_name = preset_module_key(target_module(cfg))
    root, metadata_base, reversed_dir, real_parents, base_facts = compiled_source_binder_context(
        cfg
    )
    allowed_kinds = kinds if kinds is not None else frozenset({"FUNCTION", "LIBRARY"})
    filepath_cache: dict[tuple[bool, str], str] = {}
    results: list[SourceBinding] = []
    append_result = results.append
    sb_cls = SourceBinding
    last_module: str | None = None
    last_module_ok = False
    for (module, va), entry in metadata.items():
        if only_vas is not None and va not in only_vas:
            continue
        if skip_vas is not None and va in skip_vas:
            continue
        kind = entry.get("kind")
        if kind not in allowed_kinds:
            continue
        if module != last_module:
            last_module = module
            last_module_ok = preset_module_key(module) == target_module_name
        if not last_module_ok:
            continue
        stored = entry.get("file") or ""
        if not isinstance(stored, str):
            stored = str(stored)
        if only_files is not None and stored.replace("\\", "/") not in only_files:
            continue
        is_lib = kind == "LIBRARY"
        cache_key = (is_lib, stored)
        cached_rel = filepath_cache.get(cache_key)
        if cached_rel is None and not compiled_suffix(stored):
            continue
        name = entry.get("name") or ""
        sym = entry.get("symbol") or ""
        annotation = sb_cls(
            va,
            0,
            name if type(name) is str else str(name),
            sym if type(sym) is str else str(sym),
            module,
            kind=kind if type(kind) is str else str(kind),
        )
        apply_metadata_entry(annotation, entry, include_evidence=include_evidence)
        if cached_rel is not None:
            annotation.filepath = cached_rel
            sym_val = entry.get("symbol") or annotation.symbol
            annotation.symbol = sym_val if type(sym_val) is str else str(sym_val)
            status_val = entry.get("status") or "STUB"
            annotation.status = status_val if type(status_val) is str else str(status_val)
            append_result(annotation)
            continue
        bound = bind_compiled_row(
            cfg,
            annotation,
            entry,
            root=root,
            metadata_base=metadata_base,
            reversed_dir=reversed_dir,
            real_parents=real_parents,
            base_facts=base_facts,
        )
        filepath_cache[cache_key] = bound.filepath
        results.append(bound)
    return results


def resolve_library_providers(
    cfg: ProjectConfig,
    entries: list[SourceBinding],
    headers: Mapping[int, Mapping[str, str]],
    library_vas: frozenset[int],
) -> list[dict[str, Any]]:
    """Describe actual providers independently of library-origin markers.

    A source identity establishes compiled ownership. Only a unique native
    symbol in a configured external archive's raw link map establishes a
    prebuilt provider; an archive name alone does not mean it was prebuilt.
    An unmatched declaration stays unresolved; its name or VA is not evidence.
    """
    from rebrew.data.ownership import cached_parse_link_map

    rows: dict[int, dict[str, Any]] = {
        va: {"va": f"0x{va:08x}", "name": row.get("name", ""), "provider": "unresolved"}
        for va, row in headers.items()
    }
    for entry in entries:
        if entry.va in library_vas:
            rows[entry.va] = {
                "va": f"0x{entry.va:08x}",
                "name": entry.name,
                "provider": "compiled",
                "file": entry.filepath,
                "symbol": entry.symbol,
            }
    raw = getattr(cfg, "raw_link", None)
    image = Path(raw) if raw else None
    link_map = image.with_suffix(".map") if image else None
    symbols: dict[str, set[tuple[str, str, str]]] = {}
    prebuilt_archives = {
        fold_ident(PureWindowsPath(spec).stem)
        for spec in (getattr(cfg, "external_libs", None) or {}).values()
        if spec
    }
    if link_map is not None and link_map.is_file():
        for symbol in cached_parse_link_map(link_map, image=image)[0]:
            if symbol.is_function:
                symbols.setdefault(symbol.name, set()).add(
                    (symbol.library, symbol.member, symbol.object)
                )
    empty_matches: set[tuple[str, str, str]] = set()
    link_map_str = str(link_map)
    lib_prebuilt_cache: dict[str, bool] = {}
    for va, row in rows.items():
        if row["provider"] == "compiled":
            continue
        name = headers[va].get("symbol", "")
        # Avoid ``get(..., set()) | get(..., set())``: that allocated two fresh
        # empties on every unresolved library VA. Union only when both sides hit.
        left = symbols.get(name) if name else None
        right = symbols.get("_" + name) if name else None
        matches = left | right if left and right else left or right or empty_matches
        if len(matches) == 1:
            library, member, _ = next(iter(matches))
            is_prebuilt = lib_prebuilt_cache.get(library)
            if is_prebuilt is None:
                is_prebuilt = fold_ident(PureWindowsPath(library).stem) in prebuilt_archives
                lib_prebuilt_cache[library] = is_prebuilt
            if is_prebuilt:
                row.update(provider="prebuilt", library=library, member=member, map=link_map_str)
    return [rows[va] for va in sorted(rows)]
