"""Shared target participation for build providers and source-context audits."""

lazy import os
lazy from collections.abc import Sequence
lazy from pathlib import Path

lazy from rebrew.config import ProjectConfig
lazy from rebrew.function_providers import (
    compiled_source_binder_context,
    resolve_compiled_source_location,
)
lazy from rebrew.metadata.functions import identity_file, load_metadata
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import preset_module_key, resolved_path


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="surrogateescape")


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
    from rebrew.metadata.source_provenance import load_source_files

    own: list[Path] = []
    foreign: list[Path] = []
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
    from rebrew.metadata.data import load_data_metadata

    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    discovered = list(sources) if sources is not None else list(iter_sources(cfg.reversed_dir, cfg))
    # iter_sources already proved every yielded path is an existing file;
    # checking membership directly avoids O(files) resolved_path() lstats when
    # reversed_dir has no symlink indirection, while any symlinked target still
    # falls back cleanly to source.is_file().
    discovered_existing: set[Path] = set(discovered) if sources is None else set()
    compiled_suffixes = frozenset({".c", ".cpp", ".cc", ".cxx"})
    compiled_kinds = frozenset({"FUNCTION", "LIBRARY"})
    binder_root, binder_meta_base, binder_rev_dir, real_parents, base_facts = (
        compiled_source_binder_context(cfg, metadata_dir=metadata_dir)
    )
    # Cache (is_library, stored) -> resolved_source and track only module keys
    # per path: collect_target_sources only inspects module membership, so
    # allocating tens of thousands of SourceBinding objects is pure overhead.
    from rebrew.metadata.binding_history import retired_keys

    retired_set = retired_keys(function_entries)
    resolved_cache: dict[tuple[bool, str], Path] = {}
    compiled_modules: dict[Path, set[str]] = {}
    for key, row in function_entries.items():
        kind = row.get("kind")
        if kind not in compiled_kinds:
            continue
        if key in retired_set:
            continue
        module = key[0]
        stored = row.get("file") or ""
        if not isinstance(stored, str):
            stored = str(stored)
        dot = stored.rfind(".")
        if dot < 0 or stored[dot:].lower() not in compiled_suffixes:
            continue
        cache_key = (kind == "LIBRARY", stored)
        source = resolved_cache.get(cache_key)
        if source is None:
            source, _rel_filepath = resolve_compiled_source_location(
                stored,
                str(kind),
                root=binder_root,
                metadata_base=binder_meta_base,
                reversed_dir=binder_rev_dir,
                real_parents=real_parents,
                base_facts=base_facts,
            )
            if source not in discovered_existing and not source.is_file():
                raise ValueError(f"compiled source is missing: {source}")
            resolved_cache[cache_key] = source
        mod_key = preset_module_key(module)
        mods = compiled_modules.get(source)
        if mods is None:
            compiled_modules[source] = {mod_key}
        else:
            mods.add(mod_key)

    data_modules_by_rel: dict[str, set[str]] = {}
    for (module, _va), row in data_entries.items():
        stored = row.get("file") or ""
        if not stored:
            continue
        rel_key = stored if isinstance(stored, str) else str(stored)
        mod_key = preset_module_key(module)
        dmods = data_modules_by_rel.get(rel_key)
        if dmods is None:
            data_modules_by_rel[rel_key] = {mod_key}
        else:
            dmods.add(mod_key)

    # One store read for the whole tree: probing it per unbound source made the
    # walk stat and glob the metadata collection once per file. Loaded only
    # when a source has no annotation, so a fully bound tree pays nothing.
    support_modules: dict[str, set[str]] | None = None
    metadata_root = resolved_path(metadata_dir)
    source_files = sorted(set(discovered) | set(compiled_modules), key=os.fspath)
    target_key = preset_module_key(target_module_name)
    for src in source_files:
        resolved = src if src in compiled_modules else resolved_path(src)
        mods = compiled_modules.get(resolved)
        src_dmods: set[str] | None = None
        if data_modules_by_rel:
            relative = identity_file(resolved, metadata_root)
            src_dmods = data_modules_by_rel.get(relative)
        else:
            relative = ""
        if not mods and not src_dmods:
            # An anchor that resolved to no live row still names a module: a
            # leftover of another target's claim must not join this build as a
            # shared helper, or it drags that target's unbound callees in.
            from rebrew.metadata.anchors import parse_address_anchors

            raw = parse_address_anchors(_read(src), syntax=getattr(cfg, "address_comments", None))
            modules_named = {preset_module_key(a.module) for a in raw}
            if modules_named and target_key not in modules_named:
                foreign.append(resolved)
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
                    from rebrew.metadata.binding_history import historical_source_paths

                    retired_sources = historical_source_paths(
                        function_entries, metadata_dir, cfg.root
                    )
                if resolved in retired_sources:
                    foreign.append(resolved)
                    continue
            if not modules or target_key in modules:
                own.append(resolved)
            else:
                foreign.append(resolved)
            continue
        if (mods and target_key in mods) or (src_dmods and target_key in src_dmods):
            own.append(resolved)
        else:
            foreign.append(resolved)
    return sorted(own, key=os.fspath), sorted(foreign, key=os.fspath)
