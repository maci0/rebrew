"""Read-only all-target source organization and independent raw-link validation."""

from __future__ import annotations

lazy import hashlib
lazy import json
lazy from graphlib import CycleError, TopologicalSorter
lazy from itertools import pairwise
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.binary.gate import compare_snapshots, snapshot_binary
lazy from rebrew.c_syntax.parser import (
    find_extern_variables,
    function_definition_spans,
    function_signatures,
)
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE, pe_layout
lazy from rebrew.metadata.bindings import FUNCTION_KINDS, iter_source_bindings
lazy from rebrew.metadata.storage import input_exists, metadata_store_paths, snapshot_input
lazy from rebrew.source.c_rename import ParsedSource, c_name_from_symbol
lazy from rebrew.source.contracts import contract_contexts
lazy from rebrew.source.discovery import fold_suffix, iter_source_strs, scan_files
lazy from rebrew.source.discovery import iter_sources as iter_sources
lazy from rebrew.source.selection import collect_target_source_strs
lazy from rebrew.source.selection import collect_target_sources as collect_target_sources
lazy from rebrew.utils import (
    detect_source_encoding,
    file_bytes_equal,
    resolved_path,
    same_byte_count,
)
lazy from rebrew.workspace.config import read_config, targets_table


def organization_configs(cfg: ProjectConfig) -> list[ProjectConfig]:
    """Load every target before drawing cross-target organization conclusions."""
    if not (cfg.root / "rebrew-project.toml").is_file():
        return [cfg]
    return [
        load_config(root=cfg.root, target=name) for name in targets_table(read_config(cfg.root))
    ] or [cfg]


def review_organization(
    cfgs: list[ProjectConfig],
    files: list[Path],
    *,
    destination: Path | None = None,
    shared: bool = False,
) -> dict[str, Any]:
    """Preview providers, original TU inputs, native order constraints and risks.

    The common order is a constraint result, not a proposed source rewrite.
    Headers, macros and attached comments retain their original TU context in
    the input inventory; no definitions or directives are moved by this audit.
    """
    if not cfgs or not files:
        raise ValueError("organization review requires targets and source files")
    root = cfgs[0].root.resolve()
    if any(cfg.root.resolve() != root for cfg in cfgs):
        raise ValueError("organization targets must belong to one project")
    paths = sorted({(root / path).resolve() for path in files})
    if any(
        not path.is_relative_to(root)
        or not path.is_file()
        or fold_suffix(path.suffix) not in {".c", ".cc", ".cpp", ".cxx"}
        for path in paths
    ):
        raise ValueError("review existing C/C++ sources inside the project")
    destination = (root / destination).resolve() if destination is not None else None
    if destination is not None and not destination.is_relative_to(root):
        raise ValueError("organization destination must stay inside the project")
    inputs: dict[Path, bytes] = {path: path.read_bytes() for path in paths}
    absent_inputs: set[Path] = set()
    source_rel: dict[Path, str] = {path: path.relative_to(root).as_posix() for path in paths}
    candidates: set[Path] = set()
    root_parent = resolved_path(cfgs[0].root).parent
    for source in paths:
        for parent in (source.parent, *source.parents):
            if parent == root_parent:
                break
            candidates.add(parent / "rebrew-libraries.toml")
    seen_meta_dirs: set[Path] = set()
    for cfg in cfgs:
        candidates.add(cfg.root / "rebrew-project.toml")
        metadata_dir = cfg.metadata_dir
        if metadata_dir not in seen_meta_dirs:
            seen_meta_dirs.add(metadata_dir)
            for name in (
                "rebrew-functions.toml",
                "rebrew-data.toml",
                "rebrew-types.toml",
            ):
                candidates.add(metadata_dir / name)
            candidates.update(metadata_store_paths(metadata_dir))
    for candidate in candidates:
        if candidate in inputs or candidate in absent_inputs:
            continue
        if input_exists(candidate):
            inputs[candidate] = snapshot_input(candidate)
        else:
            absent_inputs.add(candidate)
    definitions: dict[str, dict[str, Any]] = {}
    by_file: dict[Path, list[str]] = {}
    storage: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    for path in paths:
        raw = inputs[path]
        text = raw.decode(detect_source_encoding(raw))
        signatures = function_signatures(text)
        spans = function_definition_spans(text)
        text_bytes = text.encode("utf-8", errors="surrogateescape")
        seen: set[str] = set()
        ids = []
        rel_prefix = "" if shared else f"{source_rel[path]}::"
        for name, start, end in spans:
            identifier = name if shared else f"{rel_prefix}{name}"
            if name in seen:
                problems.append({"kind": "duplicate_definition", "file": str(path), "name": name})
            seen.add(name)
            body = text_bytes[start:end]
            digest = hashlib.sha256(body).hexdigest()
            if identifier in definitions and definitions[identifier]["body_hash"] != digest:
                problems.append({"kind": "different_shared_bodies", "definition": identifier})
            item = definitions.setdefault(
                identifier,
                {
                    "id": identifier,
                    "name": name,
                    "sources": [],
                    "body_hash": digest,
                    "prototype": signatures.get(name, ""),
                    "bindings": [],
                },
            )
            item["sources"].append(str(path))
            ids.append(identifier)
        parsed_source = ParsedSource.parse(text)
        if parsed_source.tree.root_node.has_error:
            unknown.append(
                {"file": str(path), "reason": "C syntax contains parse errors or missing tokens"}
            )
        from rebrew.source.c_rename import all_definitions_by_name

        source_defs_by_name = all_definitions_by_name(parsed_source)
        for variable in find_extern_variables(text, include_definitions=True):
            if variable.is_definition:
                owner_definitions = source_defs_by_name.get(variable.name, ())
                storage.append(
                    {
                        "name": variable.name,
                        "source": str(path),
                        "line": variable.line,
                        "type": variable.type_str,
                        "static": any(owner.static for owner in owner_definitions),
                        "declaration": variable.declaration,
                    }
                )
        by_file[path] = ids
        if not spans:
            unknown.append({"file": str(path), "reason": "no bounded C function definitions"})
    if destination is not None:
        namespace: dict[str, set[str]] = {}
        for item in definitions.values():
            namespace.setdefault(item["name"], set()).update(item["sources"])
        for item in storage:
            namespace.setdefault(item["name"], set()).add(item["source"])
        storage_names = {item["name"] for item in storage}
        for name, owners in namespace.items():
            if len(owners) > 1 and (not shared or name in storage_names):
                problems.append(
                    {
                        "kind": "merged_ordinary_namespace_collision",
                        "name": name,
                        "sources": sorted(owners),
                    }
                )
    graph: dict[str, set[str]] = {identifier: set() for identifier in definitions}
    edges = []
    targets = []
    all_ids = set(definitions)
    from rebrew.source.c_rename import all_definitions_by_name

    # Shared headers are pinned in ``inputs[header]`` once; reuse their syntax
    # error status and static definitions across targets instead of re-parsing
    # every header 3x per target.
    header_parse_cache: dict[str, tuple[bool, list[tuple[str, str, int]]]] = {}
    path_by_str: dict[str, Path] = {str(p): p for p in paths}
    paths_strs = set(path_by_str)
    # One walk feeds every target's selection below (the shared tree is the
    # same for all cfgs sharing root/reversed_dir); per-target collect would
    # re-walk it N times.
    _scanned_by_dir: dict[str, Any] = {}
    _discovered_by_key: dict[tuple[str, str, str], list[str]] = {}
    _precomputed_hashes: dict[Path, str] = {}

    def _scanned_for(dir_path: Any) -> Any:
        key = str(dir_path)
        hit = _scanned_by_dir.get(key)
        if hit is None:
            hit = scan_files(dir_path)
            _scanned_by_dir[key] = hit
        return hit

    for cfg in cfgs:
        metadata_dir = cfg.metadata_dir
        target = target_module(cfg)
        _rev_scanned = _scanned_for(cfg.reversed_dir)
        _shared_dir = getattr(cfg, "shared_dir", None)
        _shared_scanned = _scanned_for(_shared_dir) if _shared_dir is not None else None
        disc_key = (
            str(cfg.reversed_dir),
            str(_shared_dir) if _shared_dir is not None else "",
            str(getattr(cfg, "source_ext", ".c")),
        )
        discovered_strs = _discovered_by_key.get(disc_key)
        if discovered_strs is None:
            discovered_strs = iter_source_strs(
                cfg.reversed_dir, cfg, scanned=_rev_scanned, shared_scanned=_shared_scanned
            )
            _discovered_by_key[disc_key] = discovered_strs
        own_strs, _foreign_strs = collect_target_source_strs(
            cfg, target, source_strs=discovered_strs
        )
        active = {path_by_str[s] for s in own_strs if s in path_by_str}
        participating = bool(active)
        compiled = {identifier for path in active for identifier in by_file[path]}
        leaks = sorted(all_ids - compiled) if participating else []
        if destination is not None and leaks:
            problems.append(
                {
                    "kind": "foreign_definitions_in_merged_tu",
                    "target": cfg.target_name,
                    "definitions": leaks,
                }
            )
        contexts, missing = contract_contexts(cfg, selected_sources=active, scanned=_rev_scanned)
        unknown.extend({"target": cfg.target_name, **item} for item in missing)
        for path in contexts:
            if path not in inputs:
                inputs[path] = snapshot_input(path)
        header_locals: list[dict[str, Any]] = []
        for header, users in contexts.items():
            header_str = str(header)
            if header_str in paths_strs:
                continue
            cached_header = header_parse_cache.get(header_str)
            if cached_header is None:
                raw = inputs[header]
                text = raw.decode(detect_source_encoding(raw))
                parsed_header = ParsedSource.parse(text)
                has_error = parsed_header.tree.root_node.has_error
                local_names = {
                    variable.name
                    for variable in find_extern_variables(text, include_definitions=True)
                    if variable.is_definition
                } | set(function_signatures(text))
                header_defs_by_name = all_definitions_by_name(parsed_header)
                static_defs = [
                    (name, owner.kind, owner.line)
                    for name in sorted(local_names)
                    for owner in header_defs_by_name.get(name, ())
                    if owner.static
                ]
                cached_header = (has_error, static_defs)
                header_parse_cache[header_str] = cached_header
            has_error, static_defs = cached_header
            if has_error:
                unknown.append(
                    {
                        "file": str(header),
                        "reason": "C syntax contains parse errors or missing tokens",
                    }
                )
            for name, owner_kind, owner_line in static_defs:
                item = {
                    "name": name,
                    "header": str(header),
                    "kind": owner_kind,
                    "line": owner_line,
                    "contexts": sorted(str(user) for user in users),
                }
                header_locals.append(item)
                if destination is not None and len(users) > 1:
                    problems.append(
                        {
                            **item,
                            "declaration_kind": item["kind"],
                            "kind": "header_local_instances_would_change",
                            "target": cfg.target_name,
                        }
                    )
        native_order = []
        flags: list[dict[str, Any]] = []
        ordered_active = sorted(active)
        if ordered_active:
            from rebrew.compiler.overrides import batch_override_scope
            from rebrew.metadata.functions import load_metadata

            # Read the store once per tree. Otherwise read_source_bindings repeats
            # resolution and fingerprinting per source.
            function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
            # Invert header->users once: per-source scans below were O(sources x headers).
            includes_by_source: dict[Path, list[Path]] = {}
            for header_path, users in contexts.items():
                for user in users:
                    if user != header_path:
                        includes_by_source.setdefault(user, []).append(header_path)
            bindings_by_source = dict(
                iter_source_bindings(
                    ordered_active,
                    target=target,
                    metadata_dir=metadata_dir,
                    project_root=cfg.root,
                    inventory_only=True,
                    function_entries=function_entries,
                    include_evidence=False,
                )
            )
            with batch_override_scope():
                for source in ordered_active:
                    annotations = bindings_by_source.get(source, [])
                    settings = set()
                    bound_names = set()
                    # ``by_file`` holds lists; set() per annotation rebuilt the
                    # same set for every row of this source (O(anns x funcs)).
                    source_ids = set(by_file[source])
                    src_rel_prefix = "" if shared else f"{source_rel[source]}::"
                    for ann in annotations:
                        if ann.kind not in FUNCTION_KINDS:
                            continue
                        candidate_ids = {
                            name if shared else f"{src_rel_prefix}{name}"
                            for name in {ann.name, c_name_from_symbol(ann.symbol)}
                        } & source_ids
                        identifier = next(iter(candidate_ids)) if len(candidate_ids) == 1 else ""
                        if not identifier:
                            unknown.append(
                                {
                                    "target": cfg.target_name,
                                    "file": str(source),
                                    "name": ann.name,
                                    "reason": "binding has no bounded selected definition",
                                }
                            )
                            continue
                        bound_names.add(identifier)
                        native_order.append((ann.va, identifier))
                        definitions[identifier]["bindings"].append(
                            {
                                "target": cfg.target_name,
                                "module": ann.module,
                                "va": ann.va,
                                "symbol": ann.symbol,
                            }
                        )
                        settings.add(
                            resolve_compile_overrides_cached(
                                cfg,
                                source.parent,
                                ann.toolchain or None,
                                ann.cflags or None,
                                ann.module,
                            )
                        )
                    for identifier in sorted(source_ids - bound_names):
                        unknown.append(
                            {
                                "target": cfg.target_name,
                                "definition": identifier,
                                "reason": "definition has no native binding; retain original TU context",
                            }
                        )
                    if not settings:
                        settings.add(
                            resolve_compile_overrides_cached(cfg, source.parent, None, None, target)
                        )
                    flags.append(
                        {
                            "source": str(source),
                            "settings": [
                                {"toolchain": toolchain, "cflags": cflags}
                                for toolchain, cflags in sorted(settings, key=str)
                            ],
                            "includes": sorted(str(p) for p in includes_by_source.get(source, ())),
                        }
                    )
        if (
            destination is not None
            and len(
                {
                    (entry["toolchain"], entry["cflags"])
                    for source in flags
                    for entry in source["settings"]
                }
            )
            > 1
        ):
            problems.append({"kind": "incompatible_tu_compile_settings", "target": cfg.target_name})
        ordered = [identifier for _va, identifier in sorted(native_order)]
        for before, after in pairwise(ordered):
            if before == after:
                continue
            graph[after].add(before)
            edges.append({"target": cfg.target_name, "before": before, "after": after})
        for path in metadata_store_paths(metadata_dir):
            if path not in inputs:
                inputs[path] = snapshot_input(path)
        project_toml = cfg.root / "rebrew-project.toml"
        if project_toml not in inputs and project_toml.is_file():
            inputs[project_toml] = project_toml.read_bytes()
        raw_link = cfg.raw_link
        baseline: dict[str, Any] = {"path": str(raw_link) if raw_link else None, "available": False}
        if raw_link is not None and raw_link.is_file():
            if raw_link not in inputs:
                inputs[raw_link] = raw_link.read_bytes()
            raw_hash = _precomputed_hashes.get(raw_link)
            if raw_hash is None:
                raw_hash = _precomputed_hashes[raw_link] = hashlib.sha256(
                    inputs[raw_link]
                ).hexdigest()
            baseline.update(
                available=True,
                sha256=raw_hash,
                size=len(inputs[raw_link]),
            )
        targets.append(
            {
                "target": cfg.target_name,
                "active_inputs": [str(path) for path in ordered_active],
                "definition_order": ordered,
                "contexts": flags,
                "storage_providers": [item for item in storage if Path(item["source"]) in active],
                "header_local_instances": header_locals,
                "external_archives": list((cfg.external_libs or {}).items()),
                "raw_link_before": baseline,
                "raw_link_after": "requires a raw rebuild and organize check; object matches do not prove placement",
            }
        )
    cycle = []
    try:
        common = list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        common = []
        cycle = list(exc.args[1])
        problems.append(
            {
                "kind": "conflicting_target_orders",
                "cycle": cycle,
                "resolution": "review native bindings or split source units; do not choose one target's order",
            }
        )
    if any(snapshot_input(path) != raw for path, raw in inputs.items()) or any(
        input_exists(path) for path in absent_inputs
    ):
        raise ValueError("organization review inputs changed while reading")
    input_hashes = {
        str(path): _precomputed_hashes.get(path) or hashlib.sha256(raw).hexdigest()
        for path, raw in sorted(inputs.items())
    }
    return {
        "input_digest": hashlib.sha256(
            json.dumps(input_hashes, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "input_hashes": input_hashes,
        "destination": str(destination) if destination else None,
        "definitions": list(definitions.values()),
        "storage_definitions": storage,
        "targets": targets,
        "order_constraints": edges,
        "order_policy": "stored native VA constraints; COMDAT/linker policies require raw-link validation",
        "common_definition_order": common,
        "cycle": cycle,
        "problems": problems,
        "unknown": unknown,
        "verification_required": [
            "compile every affected target with its original TU settings",
            "compare raw links including full .text and initialized data",
            "verify affected definitions, callers and data; retained STATUS is historical",
        ],
        "safe_to_reorganize": False,
        "source_changed": False,
        "verdicts_changed": False,
    }


def check_reorganization(before: Path, after: Path) -> dict[str, Any]:
    """Compare complete raw links and region placement without earning source STATUS."""
    if before.resolve() == after.resolve() or before.samefile(after):
        raise ValueError(
            "preserve an independent before artifact; raw links must be distinct files"
        )
    validated: list[bytes] = []
    expected_section_counts: list[int] = []
    for path in (before, after):
        raw = path.read_bytes()
        validated.append(raw)
        layout = pe_layout(raw)
        if layout is None or layout.magic not in {0x10B, 0x20B}:
            raise ValueError("raw organization checks currently require complete PE images")
        if (
            not layout.number_of_sections
            or layout.section_table_offset + layout.number_of_sections * SECTION_ENTRY_SIZE
            > len(raw)
            or len(layout.sections) != layout.number_of_sections
        ):
            raise ValueError("raw PE section table is incomplete")
        if any(
            section.pointer_to_raw_data + section.size_of_raw_data > len(raw)
            for section in layout.sections
        ):
            raise ValueError("raw PE section is not fully file-backed")
        expected_section_counts.append(layout.number_of_sections)
        names = [section.name for section in layout.sections]
        if len(set(names)) != len(names):
            raise ValueError(
                "duplicate PE section names cannot establish complete region accounting"
            )
    snapshots = [snapshot_binary(path) for path in (before, after)]
    if any(snapshot["file"] != raw for snapshot, raw in zip(snapshots, validated, strict=True)):
        raise ValueError("raw links changed after section validation")
    comparison = compare_snapshots(*snapshots)
    if comparison["errors"]:
        return {**comparison, "regions": [], "reference_verified": False, "verdicts_changed": False}
    images = [load_binary(path) for path in (before, after)]
    if any(
        image.data != raw or len(image.sections) != count
        for image, raw, count in zip(images, validated, expected_section_counts, strict=True)
    ):
        raise ValueError("raw image parser returned incomplete or changed sections")
    regions = []
    for name in sorted(set(images[0].sections) | set(images[1].sections)):
        left, right = (image.sections.get(name) for image in images)
        values = []
        for image, section in zip(images, (left, right), strict=True):
            if section is None:
                values.append(b"")
                continue
            start, end = section.file_offset, section.file_offset + section.raw_size
            if start < 0 or end > len(image.data):
                raise ValueError(f"section {name} is not fully file-backed")
            values.append(image.data[start:end])
        a, b = values
        same = same_byte_count(a, b)
        regions.append(
            {
                "section": name,
                "same_bytes": same,
                "different_or_missing": max(len(a), len(b)) - same,
                "before_bytes": len(a),
                "after_bytes": len(b),
                "same_placement": left is not None
                and right is not None
                and (left.va, left.file_offset, left.size, left.raw_size)
                == (right.va, right.file_offset, right.size, right.raw_size),
                "bss_bytes_verified": 0,
            }
        )
    if any(
        not file_bytes_equal(path, snapshot["file"])
        for path, snapshot in zip((before, after), snapshots, strict=True)
    ):
        raise ValueError("raw links changed while comparing")
    return {
        **comparison,
        "regions": regions,
        "before_hash": hashlib.sha256(snapshots[0]["file"]).hexdigest(),
        "after_hash": hashlib.sha256(snapshots[1]["file"]).hexdigest(),
        "reference_verified": False,
        "verdicts_changed": False,
    }
