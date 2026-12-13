"""overlay.py: overlay a related target's BinSync data onto matched functions.

Two targets in one project (a DLL/EXE pair, or two versions) can share code at
different VAs.  This command structurally matches the related target's BinSync
functions against this target's unmatched functions (reusing the
:mod:`rebrew.cross_import` matcher, so no compilation is needed) and overlays
the BinSync names, prototypes, and notes field by field.

Direction: the target the command runs against is the DESTINATION; the state
directory names the SOURCE, from ``--from`` or the state ``manifest.toml``
``target`` key.  A conflict (both sides carry a meaningful, differing value)
follows the ``rebrew binsync import`` conflict policy: ``--accept-binsync`` takes the remote
value, ``--accept-local`` keeps the local one and records the remote value as
``GHIDRA`` provenance, and with neither the conflicting field stays local
(exit 1). Other eligible fields and definitions can still be applied.

Globals are address-keyed to the source binary, so they are matched by exact
content instead: the source global's bytes are searched in the destination
binary's same-named section and mapped only when they occur exactly once.
Globals are opt-in via ``--fields global`` (or ``--fields name,prototype,note,global``).

With ``types`` selected, unknown struct, enum, and typedef definitions import
into the destination's ``binsync_types.h`` (known names are never overwritten).

Typical flow::

    rebrew binsync overlay ../v1/state --dry-run     # preview
    rebrew binsync overlay ../v1/state --accept-binsync
"""

from __future__ import annotations

import logging
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    run_standalone,
)
lazy from rebrew.binsync.importer import (
    apply_binsync_func_name,
    apply_binsync_prototype,
    import_type_definitions,
    is_meaningful,
    is_safe_prototype,
    normalize_stack_vars,
    resolve_state_dir,
    same_function_name,
    strip_cdecl_prefix,
    type_definition_scan,
)
lazy from rebrew.binsync.serial import DeclibUnavailable, require_declib
lazy from rebrew.binsync.state import (
    load_binsync_comments,
    load_binsync_enums,
    load_binsync_state,
    load_binsync_structs,
    load_binsync_typedefs,
    load_manifest,
    module_predicate,
    normalize_prototype,
)
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.cross_import import (
    annotations_by_va,
    cross_match,
    disasm_sizes,
    registry,
    signatures_for,
    target_bytes_by_va,
    unmatched_dest_bytes,
)
lazy from rebrew.source.discovery import contained_path, source_roots
lazy from rebrew.utils import (
    TerminalTable,
    floor_places,
    fold_ident,
    preset_module_key,
    strip_body,
    try_parse_int,
    va_hex,
)

log = logging.getLogger(__name__)

#: Overlayable fields, in report order. ``global`` is not in the default
#: ``--fields`` set: it needs both binaries, not just function catalogs.
_VALID_FIELDS: tuple[str, ...] = (
    "name",
    "prototype",
    "note",
    "stack_vars",
    "comments",
    "types",
    "global",
)

#: Keys the ``--json`` payload carries (in emission order).
_JSON_KEYS: tuple[str, ...] = (
    "state_dir",
    "from_target",
    "target",
    "dry_run",
    "matches",
    "applied_names",
    "applied_prototypes",
    "applied_notes",
    "applied_globals",
    "applied_structs",
    "applied_enums",
    "applied_typedefs",
    "applied_locals",
    "applied_comments",
    "applied_ghidra",
    "skipped",
    "touched_vas",
    "conflicts",
    "proposed",
)

# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def _parse_fields(raw: str, *, json_mode: bool) -> set[str]:
    """Parse and validate the ``--fields`` comma list."""
    requested = {part.strip().lower() for part in raw.split(",") if part.strip()}
    unknown = requested - set(_VALID_FIELDS)
    if unknown:
        error_exit(
            f"unknown --fields value(s): {', '.join(sorted(unknown))} "
            f"(valid: {', '.join(_VALID_FIELDS)})",
            json_mode=json_mode,
        )
    return requested


def _conflict(dst_va: int, src_va: int, field: str, local: str, remote: str) -> dict[str, str]:
    return {
        "va": va_hex(dst_va),
        "src_va": va_hex(src_va),
        "field": field,
        "local": local,
        "remote": remote,
    }


def _proposal(
    dst_va: int, src_va: int, field: str, local: str, remote: str, action: str
) -> dict[str, str]:
    return {**_conflict(dst_va, src_va, field, local, remote), "action": action}


def match_globals_by_content(
    src_bytes: dict[int, bytes], spans: list[tuple[int, bytes]]
) -> dict[int, int]:
    """Map source global VAs to destination VAs by unique exact content.

    *spans* is ``(span_va, span_bytes)`` pairs (one per destination section).
    For each source VA the number of exact occurrences of its bytes across
    every span is counted; the VA maps to ``span_va + offset`` only when the
    content occurs exactly once in total.  A duplicate (two occurrences) or an
    absent blob leaves the source VA unmapped, never guessed.
    """
    by_needle: dict[bytes, list[int]] = {}
    for src_va, needle in src_bytes.items():
        if needle:
            by_needle.setdefault(needle, []).append(src_va)
    if not by_needle or not spans:
        return {}

    needle_hits: dict[bytes, int | None] = {}
    long_needles: list[bytes] = []
    short_needles: list[bytes] = []
    for needle in by_needle:
        if len(needle) >= 4:
            long_needles.append(needle)
        else:
            short_needles.append(needle)

    total_span_bytes = sum(len(s) for _, s in spans)
    if len(long_needles) >= 32 and total_span_bytes >= 65536:
        import numpy as np

        bloom = np.zeros(1 << 20, dtype=np.bool_)
        prefix_map: dict[int, list[bytes]] = {}
        for needle in long_needles:
            p4 = int.from_bytes(needle[:4], "little")
            bloom[p4 & 0xFFFFF] = True
            prefix_map.setdefault(p4, []).append(needle)

        # Track per-needle hit: absent = unseen, >=0 = unique VA, -1 = duplicate.
        hit_state: dict[bytes, int] = {}
        chunk_bytes = 4 * 1024 * 1024
        for span_va, span in spans:
            span_len = len(span)
            if span_len < 4:
                continue
            mv = memoryview(span)
            for chunk_start in range(0, span_len, chunk_bytes):
                chunk_end = min(span_len, chunk_start + chunk_bytes + 3)
                sub = mv[chunk_start:chunk_end]
                sub_len = len(sub)
                for align in range(4):
                    n_words = (sub_len - align) // 4
                    if n_words <= 0:
                        continue
                    view = np.frombuffer(sub, dtype="<u4", count=n_words, offset=align)
                    cand_idx = np.flatnonzero(bloom[view & 0xFFFFF])
                    for idx in cand_idx.tolist():
                        off = chunk_start + align + idx * 4
                        if off >= chunk_start + chunk_bytes:
                            continue
                        p4 = int(view[idx])
                        cands = prefix_map.get(p4)
                        if cands is None:
                            continue
                        for needle in cands:
                            prev = hit_state.get(needle)
                            if prev == -1:
                                continue
                            nlen = len(needle)
                            if off + nlen <= span_len and span[off : off + nlen] == needle:
                                hit_state[needle] = -1 if prev is not None else span_va + off
        needle_hits.update({needle: state for needle, state in hit_state.items() if state >= 0})
    else:
        short_needles.extend(long_needles)

    for needle in short_needles:
        hit: int | None = None
        for span_va, span in spans:
            offset = span.find(needle)
            if offset < 0:
                continue
            if hit is not None or span.find(needle, offset + 1) >= 0:
                hit = None
                break
            hit = span_va + offset
        if hit is not None:
            needle_hits[needle] = hit

    out: dict[int, int] = {}
    for needle, dst_va in needle_hits.items():
        if dst_va is not None:
            for src_va in by_needle[needle]:
                out[src_va] = dst_va
    return out


def _source_signatures(cfg_src: ProjectConfig, vas: list[int]) -> dict[int, dict[str, Any]]:
    """Structural signatures for the source target's BinSync function VAs.

    Each VA takes its catalog ``canonical_size``; sizeless VAs fall back to
    the disassembly-derived extent.  VAs with no size or no readable bytes are
    skipped (they simply cannot participate in the match).
    """
    entries = registry(cfg_src)
    sizes: dict[int, int] = {}
    for va in vas:
        entry = entries.get(va)
        size = (try_parse_int(entry.get("canonical_size") or 0) or 0) if entry is not None else 0
        if size > 0:
            sizes[va] = size
    sizeless = [va for va in vas if va not in sizes]
    if sizeless:
        derived, _refused = disasm_sizes(cfg_src, sizeless)
        sizes.update(derived)
    codes = target_bytes_by_va(cfg_src, sizes)
    return signatures_for(cfg_src, codes)


def _dest_annotation(
    cfg: ProjectConfig,
    va: int,
    filepath: str,
    *,
    roots: tuple[Path, ...] | None = None,
    cache: dict[str, dict[int, Any]] | None = None,
) -> Any:
    """The local :class:`~rebrew.metadata.bindings.SourceBinding` for *(va, filepath)*."""
    if not filepath:
        return None
    from rebrew.metadata.bindings import read_source_bindings

    source = contained_path(roots if roots is not None else source_roots(cfg), filepath)
    if source is None:
        log.warning("ignoring annotation file outside the source roots: %r", filepath)
        return None
    cache_key = str(source) if cache is not None else ""
    if cache is not None and cache_key in cache:
        return cache[cache_key].get(va)
    try:
        annotations = read_source_bindings(
            source,
            target_name=cfg.target_name,
            base_dir=cfg.reversed_dir,
            metadata_dir=cfg.metadata_dir,
            project_root=getattr(cfg, "root", None),
        )
    except OSError:
        log.warning("cannot parse local annotation file %s", filepath, exc_info=True)
        return None
    if cache is not None:
        by_va: dict[int, Any] = {}
        for ann in annotations:
            by_va.setdefault(ann.va, ann)
        cache[cache_key] = by_va
        return by_va.get(va)
    for ann in annotations:
        if ann.va == va:
            return ann
    return None


def _section_for_va(info: Any, va: int) -> str:
    """Name of the binary section containing *va* (empty when none).

    File-content span (``max`` of virtual/raw), not the mapped extent:
    a global whose bytes sit in the raw tail past a short virtual size
    still belongs to this section, and its bytes are read from file.
    """
    for name, section in info.sections.items():
        extent = max(section.size or 0, section.raw_size or 0)
        if section.va <= va < section.va + extent:
            return str(name)
    return ""


def _apply_global_entry(
    cfg: ProjectConfig, dst_va: int, bs_name: str, entry: dict[str, Any], section: str, module: str
) -> None:
    """Write a matched BinSync global's fields to the destination metadata.

    The name is always written; ``type``/``size``/``section`` follow when the
    source record carries them.  ``section`` uses the destination's own
    section name (the span the content was matched in).  A row with another
    name is renamed through the project rename engine first, as ``binsync
    import`` does, so the sources follow; a refused rename raises.
    """
    from rebrew.binsync.importer import rename_global
    from rebrew.metadata.data import get_data_entry, set_data_fields_batch

    local_name = str(get_data_entry(cfg.metadata_dir, dst_va, module).get("name") or "").strip()
    if local_name and local_name != bs_name:
        reason = rename_global(cfg, module, dst_va, local_name, bs_name)
        if reason is not None:
            raise ValueError(reason)
    fields: dict[str, Any] = {"name": bs_name, "section": section}
    if entry.get("type"):
        fields["type"] = str(entry["type"]).strip()
    # A negative size is sizeless: ``or 0`` keeps it and ``if parsed_size``
    # would store the negative extent in data metadata.
    parsed_size = try_parse_int(entry.get("size") or 0)
    if parsed_size is not None and parsed_size > 0:
        fields["size"] = parsed_size
    set_data_fields_batch(
        cfg.metadata_dir,
        [{"module": module, "va": dst_va, "fields": fields, "updated_by": "binsync-import"}],
    )


def _apply_global_or_skip(
    cfg: ProjectConfig, dst_va: int, bs_name: str, entry: dict[str, Any], section: str, module: str
) -> bool:
    """Write one matched global. False when the write raised (caller counts a skip)."""
    try:
        _apply_global_entry(cfg, dst_va, bs_name, entry, section, module)
    except Exception:
        log.warning("global overlay failed for VA %s", va_hex(dst_va), exc_info=True)
        return False
    return True


# ---------------------------------------------------------------------------
# Overlay core
# ---------------------------------------------------------------------------


def overlay_state(
    cfg: ProjectConfig,
    cfg_src: ProjectConfig,
    state_dir: Path,
    funcs_by_va: dict[int, dict[str, Any]],
    globals_by_va: dict[int, dict[str, Any]],
    *,
    fields: set[str],
    module: str | None,
    min_score: float,
    min_gap: float,
    accept_binsync: bool,
    accept_local: bool,
    dry_run: bool,
    comments_by_va: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Match and overlay the source target's BinSync data onto *cfg*.

    *globals_by_va* carries the source state's ``global_vars.toml`` records,
    used only when ``"global"`` is in *fields*.  Returns the report dict
    (documented ``--json`` keys plus a ``rows`` list for the non-JSON table).
    Writes happen only when *dry_run* is False.

    *comments_by_va* is an optional preloaded ``comments.toml`` map; when
    omitted and ``"comments"`` is in *fields*, the file is read once here.
    """
    from rebrew.metadata.document import nfc_module
    from rebrew.metadata.functions import load_metadata, set_fields, set_fields_batch

    # One store snapshot for the loop (get_entry re-hashes the whole store per
    # call); writes are deferred to set_fields_batch, so it stays current.
    function_entries = load_metadata(cfg.metadata_dir, deepcopy=False)

    wanted_module = preset_module_key(module) if module else None
    module_selected = module_predicate(wanted_module)

    src_sigs = _source_signatures(cfg_src, sorted(funcs_by_va))
    dest_sigs = signatures_for(cfg, unmatched_dest_bytes(cfg))
    matches = cross_match(dest_sigs, src_sigs, min_score=min_score, min_gap=min_gap)

    statuses = annotations_by_va(cfg)
    applied_names = 0
    applied_prototypes = 0
    applied_notes = 0
    applied_locals = 0
    applied_comments = 0
    applied_ghidra = 0
    skipped = 0
    touched: set[int] = set()
    conflicts: list[dict[str, str]] = []
    proposed: list[dict[str, str]] = []
    rows: list[dict[str, Any]] = []
    # Batch plain metadata fields to avoid rewriting the store for each edit.
    deferred: list[dict[str, Any]] = []
    deferred_effects: list[tuple[dict[str, Any], int, str, int]] = []

    def _apply_effect(effect: tuple[dict[str, Any], int, str, int]) -> None:
        """Record one successfully written deferred field in the report."""
        nonlocal applied_notes, applied_locals, applied_comments, applied_ghidra
        row, va, field, count = effect
        touched.add(va)
        row["fields"] = f"{row['fields']},{field}" if row["fields"] else field
        if field == "note":
            applied_notes += count
        elif field == "locals":
            applied_locals += count
        elif field == "comments":
            applied_comments += count
        elif field == "ghidra":
            applied_ghidra += count

    # Per-instruction comments (provenance comments are skipped here: note and
    # ghidra travel through the function entry instead).
    src_comments_by_func: dict[int, dict[int, dict[str, Any]]] = {}
    if "comments" in fields:
        if comments_by_va is None:
            comments_by_va = load_binsync_comments(state_dir)
    else:
        comments_by_va = {}
    for addr, comment in comments_by_va.items():
        text = str(comment.get("comment") or "")
        if text.startswith("[rebrew:"):
            continue
        owner = comment.get("func_addr")
        # bool is an int subclass; True must not group comments under VA 1.
        if isinstance(owner, int) and not isinstance(owner, bool):
            src_comments_by_func.setdefault(owner, {})[addr] = {"comment": text, "func_addr": owner}

    roots = source_roots(cfg)
    bindings_cache: dict[str, dict[int, Any]] = {}
    for dst_va in sorted(matches):
        src_va, score = matches[dst_va]
        remote = funcs_by_va.get(src_va, {})
        _status, filepath = statuses.get(dst_va, ("", ""))
        local = _dest_annotation(cfg, dst_va, filepath, roots=roots, cache=bindings_cache)
        if local is None:
            skipped += 1
            rows.append(
                {
                    "dst_va": va_hex(dst_va),
                    "src_va": va_hex(src_va),
                    "score": score,
                    "fields": "",
                }
            )
            continue
        local_module = getattr(local, "module", "") or ""
        if not module_selected(local_module):
            skipped += 1
            continue
        # Validate ``file`` so BinSync state or a hand-edited TOML cannot
        # name a write target outside the source roots.
        file_path = contained_path(roots, filepath)
        if file_path is None:
            skipped += 1
            log.warning("refusing file outside the source roots: %r", filepath)
            continue
        applied: list[str] = []
        row: dict[str, Any] = {
            "dst_va": va_hex(dst_va),
            "src_va": va_hex(src_va),
            "score": score,
            "fields": "",
        }

        if "name" in fields:
            bs_name = remote.get("name", "")
            local_name = getattr(local, "symbol", "") or getattr(local, "name", "") or ""
            # Strips all decoration (``hook@@12``, ``@keeps@4``), not just ``_``,
            # so they match the C name and can rename a generic local.
            bs_stripped = strip_cdecl_prefix(bs_name)
            if bs_name and is_meaningful(bs_name) and not same_function_name(bs_name, local_name):
                local_meaningful = is_meaningful(local_name)
                if local_meaningful:
                    conflicts.append(_conflict(dst_va, src_va, "name", local_name, bs_name))
                if not local_meaningful or accept_binsync:
                    if dry_run:
                        action = (
                            "would rename (accept-binsync)" if local_meaningful else "would rename"
                        )
                        proposed.append(
                            _proposal(dst_va, src_va, "name", local_name, bs_name, action)
                        )
                        applied_names += 1
                        applied.append("name")
                    else:
                        try:
                            if apply_binsync_func_name(cfg, local, bs_stripped, filepath):
                                bindings_cache.clear()
                                applied_names += 1
                                touched.add(dst_va)
                                applied.append("name")
                            else:
                                skipped += 1
                        except Exception:
                            log.warning(
                                "name overlay failed for VA %s", va_hex(dst_va), exc_info=True
                            )
                            skipped += 1
                elif accept_local:
                    if not dry_run:
                        deferred.append(
                            {
                                "module": local_module,
                                "va": dst_va,
                                "fields": {"ghidra": bs_name},
                                "updated_by": "binsync-import",
                            }
                        )
                        deferred_effects.append((row, dst_va, "ghidra", 1))
                    proposed.append(
                        _proposal(
                            dst_va, src_va, "name", local_name, bs_name, "keep local (accept-local)"
                        )
                    )

        if "prototype" in fields:
            bs_proto = (remote.get("prototype") or "").strip()
            if bs_proto and not is_safe_prototype(bs_proto):
                # Received prototypes are spliced into the .c as a line; a
                # newline would land as compiled top-level code.
                log.warning("ignoring unsafe BinSync prototype: %r", bs_proto)
                bs_proto = ""
            raw_local = getattr(local, "prototype", "") or ""
            local_proto = strip_body(raw_local) if raw_local else ""
            if bs_proto and normalize_prototype(bs_proto) != normalize_prototype(local_proto):
                if local_proto:
                    conflicts.append(_conflict(dst_va, src_va, "prototype", local_proto, bs_proto))
                if not local_proto or accept_binsync:
                    if dry_run:
                        proposed.append(
                            _proposal(
                                dst_va, src_va, "prototype", local_proto, bs_proto, "would update"
                            )
                        )
                        applied_prototypes += 1
                        applied.append("prototype")
                    else:
                        try:
                            # Failure skips only this field.
                            if not apply_binsync_prototype(cfg, local, bs_proto, str(file_path)):
                                skipped += 1
                            else:
                                bindings_cache.pop(str(file_path), None)
                                applied_prototypes += 1
                                touched.add(dst_va)
                                applied.append("prototype")
                        except Exception:
                            log.warning(
                                "prototype overlay failed for VA %s",
                                va_hex(dst_va),
                                exc_info=True,
                            )
                            skipped += 1
                elif accept_local:
                    proposed.append(
                        _proposal(
                            dst_va,
                            src_va,
                            "prototype",
                            local_proto,
                            bs_proto,
                            "keep local (accept-local)",
                        )
                    )

        if "note" in fields:
            bs_note = (remote.get("note") or "").strip()
            if bs_note:
                local_note = str(
                    function_entries.get((nfc_module(local_module), dst_va), {}).get("note") or ""
                )
                if local_note.strip() != bs_note:
                    if dry_run:
                        proposed.append(
                            _proposal(dst_va, src_va, "note", local_note, bs_note, "would update")
                        )
                        applied_notes += 1
                        applied.append("note")
                    else:
                        deferred.append(
                            {
                                "module": local_module,
                                "va": dst_va,
                                "fields": {"note": bs_note},
                                "updated_by": "binsync-import",
                            }
                        )
                        deferred_effects.append((row, dst_va, "note", 1))

        # LOCALS: frame offsets are address-independent, so a matched pair
        # keeps the source's stack variables unchanged.
        normalized = (
            normalize_stack_vars(remote.get("stack_vars")) if "stack_vars" in fields else {}
        )
        if normalized:
            if dry_run:
                applied_locals += 1
                applied.append("locals")
            else:
                deferred.append(
                    {
                        "module": local_module,
                        "va": dst_va,
                        "fields": {"locals": normalized},
                        "updated_by": "binsync-import",
                    }
                )
                deferred_effects.append((row, dst_va, "locals", 1))

        # COMMENTS: shift each comment addr by (dst_va - src_va), only for
        # addrs inside the source function's range.
        source_comments = src_comments_by_func.get(src_va)
        if source_comments:
            src_size = try_parse_int(remote.get("size") or 0) or 0
            shifted: dict[str, dict[str, Any]] = {}
            for addr, info in source_comments.items():
                if src_size <= 0 or not (src_va <= addr < src_va + src_size):
                    continue
                new_addr = addr + (dst_va - src_va)
                shifted[f"0x{new_addr:08x}"] = {"comment": info["comment"], "func_addr": dst_va}
            if shifted:
                if dry_run:
                    applied_comments += len(shifted)
                    applied.append("comments")
                else:
                    deferred.append(
                        {
                            "module": local_module,
                            "va": dst_va,
                            "fields": {"comments": shifted},
                            "updated_by": "binsync-import",
                        }
                    )
                    deferred_effects.append((row, dst_va, "comments", len(shifted)))
        row["fields"] = ",".join(applied)
        rows.append(row)

    if deferred:
        try:
            set_fields_batch(cfg.metadata_dir, deferred)
        except Exception:
            # One malformed value must not lose the others: retry per update
            # and report exactly the failures.
            log.warning("batched overlay write failed; writing each field", exc_info=True)
            for update, effect in zip(deferred, deferred_effects, strict=True):
                try:
                    set_fields(
                        cfg.metadata_dir,
                        int(update["va"]),
                        update["fields"],
                        str(update["module"]),
                        updated_by="binsync-import",
                    )
                except Exception:
                    log.warning(
                        "overlay field write failed for VA %s",
                        va_hex(int(update["va"])),
                        exc_info=True,
                    )
                    skipped += 1
                    continue
                _apply_effect(effect)
        else:
            for effect in deferred_effects:
                _apply_effect(effect)

    applied_globals = 0
    if "global" in fields and globals_by_va:
        from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
        from rebrew.metadata.data import load_data_metadata

        try:
            src_info = load_binary(cfg_src.target_binary)
            dst_info = load_binary(cfg.target_binary)
        except OSError, ValueError:
            log.warning("global overlay: cannot load binaries", exc_info=True)
        else:
            # Search each source blob only in the same-named destination section.
            by_section: dict[str, dict[int, bytes]] = {}
            for src_va, entry in sorted(globals_by_va.items()):
                size = try_parse_int(entry.get("size") or 0) or 0
                if size <= 0:
                    skipped += 1
                    continue
                section = _section_for_va(src_info, src_va)
                if not section or section not in dst_info.sections:
                    skipped += 1
                    continue
                raw = extract_bytes_at_va(src_info, src_va, size, trim_padding=False)
                if not raw:
                    skipped += 1
                    continue
                by_section.setdefault(section, {})[src_va] = raw

            mapping: dict[int, tuple[int, str]] = {}
            for section, group in by_section.items():
                dest_section = dst_info.sections[section]
                span = dst_info.data[
                    dest_section.file_offset : dest_section.file_offset + dest_section.raw_size
                ]
                matched = match_globals_by_content(group, [(dest_section.va, span)])
                for src_va, dst_va in matched.items():
                    mapping[src_va] = (dst_va, section)
            skipped += sum(len(group) for group in by_section.values()) - len(mapping)

            mod = wanted_module or target_module(cfg)
            mod_key = nfc_module(mod) if mod else ""
            # One snapshot for the loop (get_data_entry re-hashes the whole store
            # per call). Matched VAs are unique (match_globals_by_content maps
            # only once-occurring blobs), so no read sees an earlier write.
            data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
            deferred_globals: list[tuple[int, dict[str, Any]]] = []
            for src_va, (dst_va, section) in sorted(mapping.items()):
                entry = globals_by_va.get(src_va, {})
                bs_name = (entry.get("name") or "").strip()
                if not bs_name or not is_meaningful(bs_name):
                    skipped += 1
                    continue
                local_name = str(data_entries.get((mod_key, dst_va), {}).get("name") or "").strip()
                if fold_ident(local_name) == fold_ident(bs_name):
                    continue
                if is_meaningful(local_name):
                    conflicts.append(_conflict(dst_va, src_va, "name", local_name, bs_name))
                    if accept_binsync:
                        action_label = "would rename (accept-binsync)"
                    else:
                        if accept_local:
                            proposed.append(
                                _proposal(
                                    dst_va,
                                    src_va,
                                    "global",
                                    local_name,
                                    bs_name,
                                    "keep local (accept-local)",
                                )
                            )
                        continue
                else:
                    action_label = "would update"
                if dry_run:
                    proposed.append(
                        _proposal(dst_va, src_va, "global", local_name, bs_name, action_label)
                    )
                    applied_globals += 1
                else:
                    if local_name and local_name != bs_name:
                        from rebrew.binsync.importer import rename_global

                        try:
                            reason = rename_global(cfg, mod, dst_va, local_name, bs_name)
                        except Exception:
                            log.warning(
                                "global overlay rename failed for VA %s",
                                va_hex(dst_va),
                                exc_info=True,
                            )
                            skipped += 1
                            continue
                        if reason is not None:
                            log.warning(
                                "global overlay rename refused for VA %s: %s",
                                va_hex(dst_va),
                                reason,
                            )
                            skipped += 1
                            continue
                    gfields: dict[str, Any] = {"name": bs_name, "section": section}
                    if entry.get("type"):
                        gfields["type"] = str(entry["type"]).strip()
                    parsed_size = try_parse_int(entry.get("size") or 0)
                    if parsed_size is not None and parsed_size > 0:
                        gfields["size"] = parsed_size
                    deferred_globals.append(
                        (
                            dst_va,
                            {
                                "module": mod,
                                "va": dst_va,
                                "fields": gfields,
                                "updated_by": "binsync-import",
                            },
                        )
                    )
            if deferred_globals:
                from rebrew.metadata.data import set_data_fields_batch

                try:
                    set_data_fields_batch(
                        cfg.metadata_dir, [update for _va, update in deferred_globals]
                    )
                except Exception:
                    log.warning(
                        "batched global overlay write failed; writing each global", exc_info=True
                    )
                    for dst_va, update in deferred_globals:
                        try:
                            set_data_fields_batch(cfg.metadata_dir, [update])
                        except Exception:
                            log.warning(
                                "global overlay failed for VA %s", va_hex(dst_va), exc_info=True
                            )
                            skipped += 1
                            continue
                        applied_globals += 1
                        touched.add(dst_va)
                else:
                    for dst_va, _update in deferred_globals:
                        applied_globals += 1
                        touched.add(dst_va)

    # One tree walk + type-block parse for structs/enums/typedefs.
    type_files = type_names = None
    if "types" in fields:
        type_files, type_names = type_definition_scan(cfg)
    applied_structs, applied_enums, applied_typedefs = (
        import_type_definitions(
            cfg,
            defs,
            dry_run=dry_run,
            proposed=proposed,
            files=type_files,
            local_names=type_names,
        )
        if "types" in fields and (defs := loader(state_dir))
        else 0
        for loader in (load_binsync_structs, load_binsync_enums, load_binsync_typedefs)
    )

    return {
        "state_dir": str(state_dir),
        "from_target": cfg_src.target_name,
        "target": cfg.target_name,
        "dry_run": dry_run,
        "matches": len(matches),
        "applied_names": applied_names,
        "applied_prototypes": applied_prototypes,
        "applied_notes": applied_notes,
        "applied_globals": applied_globals,
        "applied_structs": applied_structs,
        "applied_enums": applied_enums,
        "applied_typedefs": applied_typedefs,
        "applied_locals": applied_locals,
        "applied_comments": applied_comments,
        "applied_ghidra": applied_ghidra,
        "skipped": skipped,
        "touched_vas": [va_hex(va) for va in sorted(touched)],
        "conflicts": conflicts,
        "proposed": proposed,
        "rows": rows,
    }


def _print_result(result: dict[str, Any], *, resolved: bool) -> None:
    """Render the Rich table plus the one-line summary."""
    table = TerminalTable(
        title=f"binsync-overlay {result['from_target']} -> {result['target']}", header_style="bold"
    )
    for col in ("Dest VA", "Src VA", "Score", "Fields"):
        table.add_column(col)
    for row in result.get("rows") or []:
        table.add_row(
            row["dst_va"],
            row["src_va"],
            f"{floor_places(row['score'], 1):.1f}" if row.get("score") is not None else "-",
            row.get("fields") or "-",
        )
    console.print(table)

    for conflict in result["conflicts"]:
        console.print(
            f"[yellow]CONFLICT[/yellow] {conflict['va']} {conflict['field']}: "
            f"local={conflict['local']!r} vs remote={conflict['remote']!r}"
        )
    verb = "Would apply" if result["dry_run"] else "Applied"
    console.print(
        f"[green]{verb}[/green] {result['applied_names']} name(s), "
        f"{result['applied_prototypes']} prototype(s), {result['applied_notes']} note(s), "
        f"{result['applied_globals']} global(s), {result['applied_structs']} struct(s), "
        f"{result['applied_enums']} enum(s), {result['applied_typedefs']} typedef(s), "
        f"{result['applied_locals']} locals, {result['applied_comments']} comment(s), "
        f"{result['applied_ghidra']} ghidra provenance "
        f"from [cyan]{result['from_target']}[/cyan]"
    )
    if result["conflicts"] and not resolved:
        console.print(
            f"[yellow]{len(result['conflicts'])} conflict(s)[/yellow], re-run with "
            "[cyan]--accept-binsync[/cyan] or [cyan]--accept-local[/cyan] to resolve"
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Overlay a related target's BinSync names onto this target.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync overlay ../v1/state --dry-run  # Preview\n\n"
        "  rebrew binsync overlay ../v1/state --accept-binsync\n\n"
        "  rebrew binsync overlay ./state --fields name,prototype\n\n"
        "  rebrew binsync overlay ./state --fields global\n\n"
        "[dim]Structurally matches the source target's BinSync functions against this target's unmatched functions (same code, different VAs) and overlays names, prototypes, and notes.  --fields global adds content-matched globals. Source defaults to the manifest's target.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    state_dir: Path = typer.Argument(..., help="BinSync state directory of the related target"),
    from_target: str | None = typer.Option(
        None, "--from", help="Source target name (defaults to the state manifest's target)"
    ),
    accept_binsync: bool = typer.Option(
        False, "--accept-binsync", help="Accept BinSync values for all conflicts"
    ),
    accept_local: bool = typer.Option(
        False, "--accept-local", help="Keep local values for all conflicts (records provenance)"
    ),
    min_score: float = typer.Option(
        95.0, "--min-score", help="Minimum structural similarity (0-100) to overlay"
    ),
    min_gap: float = typer.Option(
        5.0, "--min-gap", help="Best match must beat the runner-up by at least this"
    ),
    fields: str = typer.Option(
        "name,prototype,note,stack_vars,comments,types",
        "--fields",
        help="Comma-separated fields to overlay (name, prototype, note, stack_vars, comments, types, global)",
    ),
    module: str | None = typer.Option(
        None, "--module", help="Only overlay metadata in this module (e.g. SERVER)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Overlay a related target's BinSync data onto structurally-matched functions.

    Unresolved conflicts exit 1; other eligible fields can still be applied.
    Use --dry-run to preview before writing.
    """
    try:
        require_declib()
    except DeclibUnavailable as exc:
        error_exit(str(exc), json_mode=json_output)
    if accept_binsync and accept_local:
        error_exit(
            "--accept-binsync and --accept-local are mutually exclusive", json_mode=json_output
        )

    state_dir = resolve_state_dir(state_dir, json_mode=json_output)
    from rebrew.cross_import.matching import score_gate_usable

    if not score_gate_usable(min_score, min_gap):
        error_exit("--min-score and --min-gap must be finite numbers", json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)

    src_name = from_target or (load_manifest(state_dir).get("target") or "")
    if not src_name:
        error_exit(
            "cannot determine the source target: pass --from or record 'target' in "
            f"{state_dir / 'manifest.toml'}",
            json_mode=json_output,
        )
    if src_name == cfg.target_name:
        error_exit("--from must name a different target", json_mode=json_output)
    cfg_src = require_config(target=src_name, json_mode=json_output)

    selected_fields = _parse_fields(fields, json_mode=json_output)

    # One comments.toml read for provenance fold and optional comment overlay.
    comments_by_va = load_binsync_comments(state_dir)
    funcs_by_va, globals_by_va = load_binsync_state(state_dir, comments=comments_by_va)
    if not funcs_by_va and not globals_by_va:
        error_exit(f"No BinSync data found in {state_dir}", json_mode=json_output)

    result = overlay_state(
        cfg,
        cfg_src,
        state_dir,
        funcs_by_va,
        globals_by_va,
        fields=selected_fields,
        module=module,
        min_score=min_score,
        min_gap=min_gap,
        accept_binsync=accept_binsync,
        accept_local=accept_local,
        dry_run=dry_run,
        comments_by_va=comments_by_va if "comments" in selected_fields else None,
    )

    resolved_conflicts = accept_binsync or accept_local
    unresolved = bool(result["conflicts"]) and not resolved_conflicts
    if json_output:
        json_print({key: result[key] for key in _JSON_KEYS})
        if unresolved:
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    _print_result(result, resolved=resolved_conflicts)
    if unresolved:
        raise typer.Exit(code=EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_standalone(main)


if __name__ == "__main__":
    main_entry()
