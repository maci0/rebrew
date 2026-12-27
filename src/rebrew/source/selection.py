"""Shared target participation for build providers and source-context audits."""

import re
lazy import os
lazy import stat
lazy import unicodedata
lazy from collections.abc import Sequence
lazy from pathlib import Path

lazy from rebrew.config import ProjectConfig
lazy from rebrew.function_providers import (
    compiled_source_binder_context,
    resolve_compiled_source_location,
)
lazy from rebrew.metadata.binding_history import historical_source_paths, retired_keys
lazy from rebrew.metadata.data import data_file_index, load_data_metadata
lazy from rebrew.metadata.functions import identity_file, load_metadata
lazy from rebrew.metadata.source_provenance import load_source_files
lazy from rebrew.source.discovery import fold_suffix, iter_source_strs, sort_path_strs
lazy from rebrew.source.discovery import iter_sources as iter_sources
lazy from rebrew.utils import preset_module_key, resolved_path

_COMPILED_SUFFIXES = frozenset({".c", ".cpp", ".cc", ".cxx"})
_COMPILED_KINDS = frozenset({"FUNCTION", "LIBRARY"})
_CLEAN_REL_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$")
_WIN_RESERVED_PART_RE = re.compile(
    r"(?:^|/)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|/|$)",
    re.IGNORECASE,
)


def _read(path: Path) -> str:
    # newline="" keeps CRLF bytes: the default universal-newline read
    # collapses them to LF, and any later write-back of this source would
    # silently change its line endings (read_compile_source's contract).
    return path.read_text(encoding="utf-8", errors="surrogateescape", newline="")


def collect_target_source_strs(
    cfg: ProjectConfig,
    target_module_name: str,
    *,
    sources: Sequence[Path] | None = None,
    source_strs: list[str] | None = None,
    unbound_out: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """String-path core of :func:`collect_target_sources`, avoiding ``Path`` churn."""
    own: list[str] = []
    foreign: list[str] = []
    # Library providers are project-root relative; FUNCTION rows use metadata-relative
    # paths. Retain every module's bindings
    # before deciding a body is an unannotated helper shared by all targets.
    retired_sources: set[Path] | None = None
    # ``metadata_dir`` probes the ancestors for the store on every access, and
    # the loop below visits every source in the tree.
    metadata_dir = cfg.metadata_dir
    # One read for the whole tree: read_source_bindings otherwise re-resolves
    # and re-fingerprints the store once per source below.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    if sources is not None:
        discovered_strs_list = [os.fspath(p) for p in sources]
    elif source_strs is not None:
        discovered_strs_list = source_strs
    else:
        discovered_strs_list = iter_source_strs(cfg.reversed_dir, cfg)
    # iter_source_strs already proved every yielded path is an existing non-symlink
    # file; when reversed_dir (and shared_dir, if configured) are themselves
    # resolved paths on POSIX, every discovered path is already canonical and
    # real, so matching rows skip lstat + Path.resolve() completely.
    discovered_strs = set(discovered_strs_list)
    discovered_existing: set[str] | frozenset[str] = (
        discovered_strs if sources is None else frozenset()
    )
    is_posix = os.sep == "/"
    discovered_resolved = False
    if sources is None and is_posix:
        rev_path = Path(cfg.reversed_dir)
        shared_dir = getattr(cfg, "shared_dir", None)
        discovered_resolved = os.fspath(resolved_path(rev_path)) == os.fspath(rev_path) and (
            shared_dir is None
            or not Path(shared_dir).is_dir()
            or os.fspath(resolved_path(Path(shared_dir))) == os.fspath(Path(shared_dir))
        )
    binder_root, binder_meta_base, binder_rev_dir, real_parents, base_facts = (
        compiled_source_binder_context(cfg, metadata_dir=metadata_dir)
    )
    meta_inside, _, meta_base_text = base_facts[binder_meta_base]
    root_inside, _, root_base_text = base_facts[binder_root]
    meta_join_prefix = (
        (meta_base_text if meta_base_text.endswith("/") else f"{meta_base_text}/")
        if is_posix and meta_inside
        else ""
    )
    root_join_prefix = (
        (root_base_text if root_base_text.endswith("/") else f"{root_base_text}/")
        if is_posix and root_inside
        else ""
    )
    # Cache (is_library, stored) -> resolved_source_str and track only whether
    # each path is bound to target_key (True) or only other modules (False):
    # collect_target_sources never inspects the full module set, so avoiding
    # per-file set allocations and SourceBinding objects saves most of the work.
    target_key = preset_module_key(target_module_name)
    retired_candidates: dict[tuple[str, int], dict[str, object]] = {}
    deferred_rows: list[tuple[tuple[str, int], bool, str, str]] = []
    compiled_kinds = _COMPILED_KINDS
    compiled_suffixes = _COMPILED_SUFFIXES
    resolved_cache: dict[tuple[bool, str], str] = {}
    resolved_cache_get = resolved_cache.get
    # source_str -> True if bound to target_key, False if bound only to other modules.
    compiled_modules: dict[str, bool] = {}
    compiled_modules_get = compiled_modules.get
    mod_is_target: dict[str, bool] = {}
    mod_is_target_get = mod_is_target.get
    real_parents_get = real_parents.get
    lstat = os.lstat
    realpath = os.path.realpath
    is_reg = stat.S_ISREG
    clean_path_match = _CLEAN_REL_PATH_RE.match
    win_reserved_search = _WIN_RESERVED_PART_RE.search

    def _resolve_compiled(is_lib: bool, stored: str) -> str:
        cache_key = (is_lib, stored)
        source_str = resolved_cache_get(cache_key)
        if source_str is not None:
            return source_str
        join_prefix = root_join_prefix if is_lib else meta_join_prefix
        if join_prefix:
            if (
                discovered_resolved
                and "\\" not in stored
                and ".." not in stored
                and not stored.startswith("/")
                and (len(stored) < 2 or stored[1] != ":")
                and stored.isascii()
                and stored == stored.strip()
            ):
                candidate_str = join_prefix + stored
                if candidate_str in discovered_existing:
                    resolved_cache[cache_key] = candidate_str
                    return candidate_str
            # Caller-supplied sources (e.g. contract_contexts) do not populate
            # discovered_existing, so verify clean relative POSIX paths via a
            # cached parent realpath check + single lstat instead of full
            # validate_identity_file + Path.resolve() per file.
            if (
                clean_path_match(stored) is not None
                and ".." not in stored
                and "./" not in stored
                and not stored.endswith(".")
                and win_reserved_search(stored) is None
            ):
                candidate_str = join_prefix + stored
                parent_dir = candidate_str.rsplit("/", 1)[0]
                parent_real = real_parents_get(parent_dir)
                if parent_real is None:
                    parent_real = realpath(parent_dir) == parent_dir
                    real_parents[parent_dir] = parent_real
                if parent_real:
                    try:
                        st = lstat(candidate_str)
                    except OSError:
                        st = None
                    if st is not None and is_reg(st.st_mode):
                        resolved_cache[cache_key] = candidate_str
                        return candidate_str
        source, _rel_filepath = resolve_compiled_source_location(
            stored,
            "LIBRARY" if is_lib else "FUNCTION",
            root=binder_root,
            metadata_base=binder_meta_base,
            reversed_dir=binder_rev_dir,
            real_parents=real_parents,
            base_facts=base_facts,
        )
        source_str = os.fspath(source)
        if source_str not in discovered_existing and not source.is_file():
            raise ValueError(
                f"compiled source is missing: {source}; restore it, or run "
                "'rebrew source rehome' if it moved"
            )
        resolved_cache[cache_key] = source_str
        return source_str

    for key, row in function_entries.items():
        kind = row.get("kind")
        if kind not in compiled_kinds:
            continue
        stored = row.get("file") or ""
        if type(stored) is not str:
            stored = str(stored)
        if not stored.endswith(".c"):
            if not stored or stored.endswith(".h"):
                continue
            dot = stored.rfind(".")
            if dot < 0 or (
                stored[dot:] not in compiled_suffixes
                and fold_suffix(stored[dot:]) not in compiled_suffixes
            ):
                continue
        is_lib = kind == "LIBRARY"
        module = key[0]
        bh = row.get("binding_history")
        if bh and (
            type(bh) is not list or (isinstance(bh[-1], dict) and bh[-1].get("action") == "retire")
        ):
            retired_candidates[key] = row
            deferred_rows.append((key, is_lib, module, stored))
            continue
        source_str = resolved_cache_get((is_lib, stored))
        if source_str is None:
            source_str = _resolve_compiled(is_lib, stored)
        is_target = mod_is_target_get(module)
        if is_target is None:
            is_target = mod_is_target[module] = preset_module_key(module) == target_key
        prev = compiled_modules_get(source_str)
        if prev is None:
            compiled_modules[source_str] = is_target
        elif is_target and not prev:
            compiled_modules[source_str] = True

    if deferred_rows:
        retired_set = retired_keys(retired_candidates)
        for key, is_lib, module, stored in deferred_rows:
            if key not in retired_set:
                source_str = resolved_cache_get((is_lib, stored))
                if source_str is None:
                    source_str = _resolve_compiled(is_lib, stored)
                is_target = mod_is_target_get(module)
                if is_target is None:
                    is_target = mod_is_target[module] = preset_module_key(module) == target_key
                prev = compiled_modules_get(source_str)
                if prev is None:
                    compiled_modules[source_str] = is_target
                elif is_target and not prev:
                    compiled_modules[source_str] = True

    # data_file_index keys by the NFC, "/"-separated spelling identity_file
    # answers below, as the bindings do.
    data_modules_by_rel: dict[str, bool] = {}
    data_by_rel_get = data_modules_by_rel.get
    for rel, rows in data_file_index(metadata_dir, copy=False, data_entries=data_entries).items():
        has_target = False
        for module, _va, _row in rows:
            is_target = mod_is_target_get(module)
            if is_target is None:
                is_target = mod_is_target[module] = preset_module_key(module) == target_key
            if is_target:
                has_target = True
                break
        data_modules_by_rel[rel] = has_target

    # One store read for the whole tree: probing it per unbound source made the
    # walk stat and glob the metadata collection once per file. Loaded only
    # when a source has no annotation, so a fully bound tree pays nothing.
    support_modules: dict[str, set[str]] | None = None
    metadata_root = resolved_path(metadata_dir)
    meta_root_str = os.fspath(metadata_root)
    meta_prefix = (
        (meta_root_str if meta_root_str.endswith("/") else meta_root_str + "/")
        if is_posix and meta_root_str.startswith("/")
        else ""
    )
    meta_prefix_len = len(meta_prefix)
    source_file_strs = sorted(discovered_strs | compiled_modules.keys())
    custom_syntax = bool(getattr(cfg, "address_comments", None))
    own_append = own.append
    foreign_append = foreign.append
    has_data_modules = bool(data_modules_by_rel)
    for src_str in source_file_strs:
        if src_str in compiled_modules or (discovered_resolved and src_str in discovered_existing):
            resolved_str = src_str
        else:
            resolved_str = os.fspath(resolved_path(Path(src_str)))
        compiled_own = compiled_modules_get(resolved_str)
        if compiled_own is True:
            own_append(resolved_str)
            continue
        data_own: bool | None = None
        relative = ""
        if has_data_modules:
            if meta_prefix and resolved_str.startswith(meta_prefix) and "\\" not in resolved_str:
                # Stored ``file`` values are NFC, as identity_file returns them.
                relative = resolved_str[meta_prefix_len:]
                if not relative.isascii():
                    relative = unicodedata.normalize("NFC", relative)
            else:
                relative = identity_file(Path(resolved_str), metadata_root)
            data_own = data_by_rel_get(relative)
        if compiled_own is None and data_own is None:
            if unbound_out is not None:
                unbound_out.append(src_str)
            # An anchor that resolved to no live row still names a module: a
            # leftover of another target's claim must not join this build as a
            # shared helper, or it drags that target's unbound callees in.
            src_path = Path(src_str)
            resolved = Path(resolved_str)
            text = _read(src_path)
            if custom_syntax or "ADDRESS:" in text:
                from rebrew.metadata.anchors import parse_address_anchors

                try:
                    raw = parse_address_anchors(text, syntax=getattr(cfg, "address_comments", None))
                except ValueError as exc:
                    raise ValueError(f"{src_path}: {exc}") from exc
                modules_named = {preset_module_key(a.module) for a in raw}
                if modules_named and target_key not in modules_named:
                    foreign_append(resolved_str)
                    continue
            if not relative:
                relative = identity_file(resolved, metadata_root)
            if support_modules is None:
                support_modules = {}
                for record in load_source_files(metadata_dir):
                    support_modules.setdefault(record.file, set()).add(record.module)
            modules = support_modules.get(relative, set())
            if not modules:
                if retired_sources is None:
                    retired_sources = historical_source_paths(
                        function_entries, metadata_dir, cfg.root
                    )
                if resolved in retired_sources:
                    foreign_append(resolved_str)
                    continue
            if not modules or target_key in modules:
                own_append(resolved_str)
            else:
                foreign_append(resolved_str)
            continue
        if data_own is True:
            own_append(resolved_str)
        else:
            foreign_append(resolved_str)
    return sort_path_strs(own), sort_path_strs(foreign)


def collect_target_sources(
    cfg: ProjectConfig,
    target_module_name: str,
    *,
    sources: Sequence[Path] | None = None,
) -> tuple[list[Path], list[Path]]:
    """``(own, foreign)`` absolute source paths for *target_module_name*.

    *own* holds target-bound identities, target-scoped support files, and
    unbound helpers. *foreign* holds files bound only to other targets.
    *sources* is an already-discovered source list; the walk runs only when
    a caller has none.
    """
    own_strs, foreign_strs = collect_target_source_strs(cfg, target_module_name, sources=sources)
    return [Path(s) for s in own_strs], [Path(s) for s in foreign_strs]
