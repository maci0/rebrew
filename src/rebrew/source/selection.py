"""Shared target participation for build providers and source-context audits."""

lazy import os
lazy from collections.abc import Sequence
lazy from pathlib import Path

lazy from rebrew.config import ProjectConfig
lazy from rebrew.function_providers import (
    compiled_source_binder_context,
    resolve_compiled_source_location,
)
lazy from rebrew.metadata.bindings import SourceBinding, iter_source_bindings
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
    library_entries: dict[Path, list[SourceBinding]] = {}
    # ``metadata_dir`` probes the ancestors for the store on every access, and
    # the loop below visits every source in the tree.
    metadata_dir = cfg.metadata_dir
    project_root = getattr(cfg, "root", None)
    # One read for the whole tree: read_source_bindings otherwise re-resolves
    # and re-fingerprints the store once per source below.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    compiled_suffixes = frozenset({".c", ".cpp", ".cc", ".cxx"})
    compiled_kinds = frozenset({"FUNCTION", "LIBRARY"})
    binder_root, binder_meta_base, binder_rev_dir, real_parents, base_facts = (
        compiled_source_binder_context(cfg, metadata_dir=metadata_dir)
    )
    # Cache (is_library, stored) -> (resolved_source, rel_filepath): thousands
    # of functions share the same translation units, so resolving and statting
    # once per unique file avoids tens of thousands of realpath/lstat calls.
    resolved_cache: dict[tuple[bool, str], tuple[Path, str]] = {}
    for (module, va), row in function_entries.items():
        kind = row.get("kind")
        if kind not in compiled_kinds:
            continue
        stored = row.get("file") or ""
        if not isinstance(stored, str):
            stored = str(stored)
        dot = stored.rfind(".")
        if dot < 0 or stored[dot:].lower() not in compiled_suffixes:
            continue
        cache_key = (kind == "LIBRARY", stored)
        cached_loc = resolved_cache.get(cache_key)
        if cached_loc is None:
            source, rel_filepath = resolve_compiled_source_location(
                stored,
                str(kind),
                root=binder_root,
                metadata_base=binder_meta_base,
                reversed_dir=binder_rev_dir,
                real_parents=real_parents,
                base_facts=base_facts,
            )
            if not source.is_file():
                raise ValueError(f"compiled source is missing: {source}")
            resolved_cache[cache_key] = (source, rel_filepath)
        else:
            source, rel_filepath = cached_loc
        bound = SourceBinding(
            module=module,
            va=va,
            kind=str(kind),
            filepath=rel_filepath,
            symbol=str(row.get("symbol") or ""),
            status=str(row.get("status") or "STUB"),
        )
        library_entries.setdefault(source, []).append(bound)
    # One store read for the whole tree: probing it per unbound source made the
    # walk stat and glob the metadata collection once per file. Loaded only
    # when a source has no annotation, so a fully bound tree pays nothing.
    support_modules: dict[str, set[str]] | None = None
    metadata_root = resolved_path(metadata_dir)
    discovered = sources if sources is not None else iter_sources(cfg.reversed_dir, cfg)
    source_files = sorted(set(discovered) | set(library_entries), key=os.fspath)
    target_key = preset_module_key(target_module_name)
    # Batch-resolve all source bindings via inventory_only=True (reuses function
    # and data file indexes in memory; only parses files absent from both stores).
    bindings_by_src: dict[Path, list[SourceBinding]] = dict(
        iter_source_bindings(
            source_files,
            metadata_dir=metadata_dir,
            project_root=project_root,
            inventory_only=True,
            function_entries=function_entries,
            include_evidence=False,
        )
    )
    for src in source_files:
        resolved = src if src in library_entries else resolved_path(src)
        anns = list(bindings_by_src.get(src, ()))
        anns.extend(library_entries.get(resolved, ()))
        if not anns:
            # An anchor that resolved to no live row still names a module: a
            # leftover of another target's claim must not join this build as a
            # shared helper, or it drags that target's unbound callees in.
            from rebrew.metadata.anchors import parse_address_anchors

            raw = parse_address_anchors(_read(src), syntax=getattr(cfg, "address_comments", None))
            modules_named = {preset_module_key(a.module) for a in raw}
            if modules_named and target_key not in modules_named:
                foreign.append(resolved)
                continue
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
        if any(preset_module_key(a.module) == target_key for a in anns):
            own.append(resolved)
        else:
            foreign.append(resolved)
    return sorted(own), sorted(foreign)
