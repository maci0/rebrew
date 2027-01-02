"""Byte-compare built data sections against the reference.

Compare per-symbol bytes of a built binary's ``.data`` / ``.rdata`` sections
against the reference, attributed per metadata symbol. When a link map is
available, placement is also checked: matching bytes at the reference VA are
``EXACT``, a symbol linked elsewhere is ``DISPLACED``, and a symbol absent
from the map remains byte-``VERIFIED`` with placement unchecked.

Pure logic here (dicts in, report out) so it is unit-testable without a
link; the binary-reading thin layer lives in ``verify --data``.
"""

lazy import hashlib
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.data.layout import data_symbol_size
lazy from rebrew.metadata.data import (
    DATA_STATUS_DISPLACED,
    DATA_STATUS_EXACT,
    DATA_STATUS_VERIFIED,
    data_definition_hash,
    load_data_file,
    module_visible_in_scope,
    target_scope,
)
lazy from rebrew.metadata.data import iter_data_symbols as iter_data_symbols
lazy from rebrew.metadata.data import load_data_document as load_data_document


def verify_data_bytes(
    *,
    metadata_path: Path,
    expected: dict[int, bytes],
    actual: dict[int, bytes],
    sizes: dict[int, int],
    sections: tuple[str, ...] = (".data", ".rdata"),
    cfg: Any | None = None,
    built_symbols: dict[str, int] | None = None,
    span_placements: dict[tuple[str, int], int] | None = None,
    image_identical: bool = False,
) -> dict[str, Any]:
    """Compare named data symbols and report their byte and placement verdicts.

    Read symbol identities from metadata_path. expected and actual map VAs to
    reference and built bytes, and sizes gives available extents and a fallback
    for unsized symbols. sections limits comparison and cfg scopes the target.
    Results preserve each (module, VA), including aliases at their own sizes.

    Coverage counts compared symbols against all named symbols in scope. A
    missing or incomplete reference span stays UNCHECKED. An absent or incomplete
    built span is missing. Different bytes report the first differing offset.
    Zero-fill spans inside the image supply zero bytes.

    Placement uses built_symbols from the link map and checked private COFF
    symbols. When the map places another symbol elsewhere, different or missing
    bytes at the reference VA say nothing about a symbol the map does not name:
    it stays UNCHECKED, counts as not comparable and carries a reason. Aliases inherit a bounded offset from placed backing storage.
    Inventory spans may use checked section-relative coordinates. A matching
    symbol placed at its reference VA is EXACT. A symbol placed elsewhere is
    DISPLACED regardless of its bytes. VERIFIED means matching bytes with
    placement unchecked. An identical raw link supplies placement evidence
    when the link map does not name a matching symbol.
    """

    scope = target_scope(cfg)
    arch = getattr(cfg, "arch", "x86_32")
    data_rows = load_data_file(metadata_path, deepcopy=False)
    matched = 0
    mismatched: list[dict[str, Any]] = []
    missing: list[tuple[tuple[str, int], str]] = []
    compared = 0
    results: list[dict[str, Any]] = []
    row_meta: list[tuple[str, int, dict[str, Any]]] = []
    # Placement indexing shares the read-only metadata walk.
    need_placement = built_symbols is not None or image_identical
    placement_symbols: dict[str, int] | None = (built_symbols or {}) if need_placement else None
    resolved: dict[tuple[str, int], tuple[int, str]] = {}
    by_name: dict[tuple[str, str], list[tuple[str, int, dict[str, Any]]]] = {}
    selected_sections = _expanded_sections(sections)
    expected_get = expected.get
    actual_get = actual.get
    sizes_get = sizes.get
    sha256 = hashlib.sha256
    for (module, va), fields in data_rows.items():
        if not module_visible_in_scope(module, scope):
            continue
        if placement_symbols is not None:
            place_name = str(fields.get("name") or "")
            by_name.setdefault((module, place_name), []).append((module, va, fields))
            direct = _built_va(place_name, fields, placement_symbols)
            if direct is not None:
                resolved[module, va] = (direct, "link-symbol")
        raw_name = fields.get("name")
        if not raw_name:
            continue
        name = raw_name if type(raw_name) is str else str(raw_name)
        size = data_symbol_size(fields, arch=arch)
        if "size" not in fields and "type" not in fields:
            size = sizes_get(va, 0)
        row: dict[str, Any] = {
            "module": module,
            "va": f"0x{va:x}",
            "name": name,
            "size": size,
            "status": "UNCHECKED",
        }
        definition_hash = data_definition_hash(module, va, fields, arch=arch)
        row["definition_hash"] = definition_hash
        exp = expected_get(va)
        got = actual_get(va)
        exp_mv = memoryview(exp)[:size] if exp is not None else None
        got_mv = memoryview(got)[:size] if got is not None else None
        byte_buffers = type(exp) is bytes and type(got) is bytes
        equal_bytes = (
            byte_buffers
            and exp_mv is not None
            and got_mv is not None
            and len(exp_mv) == len(got_mv)
            and got.startswith(exp_mv)
        )
        reference_digest = b"missing" if exp_mv is None else sha256(exp_mv).digest()
        digest = sha256(definition_hash.encode())
        digest.update(b"reference")
        digest.update(reference_digest)
        digest.update(b"built")
        if equal_bytes:
            digest.update(reference_digest)
        else:
            digest.update(b"missing" if got_mv is None else sha256(got_mv).digest())
        row["input_hash"] = digest.hexdigest()
        results.append(row)
        row_meta.append((name, va, fields))
        if (fields.get("section") or "") not in selected_sections:
            continue
        if size <= 0 or va not in sizes or exp is None or len(exp) < size:
            continue
        compared += 1
        if got is None or len(got) < size:
            row["status"] = "DRIFT"
            missing.append(((module, va), name))
            continue
        assert exp_mv is not None and got_mv is not None
        if equal_bytes or (not byte_buffers and exp_mv == got_mv):
            row["status"] = "VERIFIED"
            matched += 1
            continue
        lo, hi = 0, size
        while hi - lo > 64:
            mid = (lo + hi) // 2
            prefix = exp_mv[lo:mid]
            same_prefix = got.startswith(prefix, lo) if byte_buffers else prefix == got_mv[lo:mid]
            if same_prefix:
                lo = mid
            else:
                hi = mid
        first_diff = hi
        for i in range(lo, hi):
            if exp_mv[i] != got_mv[i]:
                first_diff = i
                break
        row["status"] = "DRIFT"
        row["first_diff"] = first_diff
        mismatched.append(dict(row))
    exact = 0
    displaced: list[dict[str, Any]] = []
    unplaced = 0
    unknown: set[tuple[str, int]] = set()
    if need_placement:
        from collections import deque

        # Reuse the arch read at function entry; cfg cannot change mid-call.
        arch_name = arch
        alias_children: dict[tuple[str, int], list[tuple[tuple[str, int], int]]] = {}
        for row, (_, va, fields) in zip(results, row_meta, strict=True):
            key = row["module"], va
            if key in resolved or fields.get("storage_kind") != "alias":
                continue
            backings = by_name.get((key[0], str(fields.get("backing") or "")), [])
            if len(backings) != 1:
                continue
            _, base, parent = backings[0]
            parent_size = data_symbol_size(parent, arch=arch_name)
            if va - base >= 0 and row["size"] > 0 and va + row["size"] <= base + parent_size:
                alias_children.setdefault((key[0], base), []).append((key, va - base))
        queue = deque(resolved.keys())
        while queue:
            parent_key = queue.popleft()
            children = alias_children.get(parent_key)
            if not children:
                continue
            parent_placed_va = resolved[parent_key][0]
            for child_key, delta in children:
                if child_key not in resolved:
                    resolved[child_key] = (parent_placed_va + delta, "backing-offset")
                    queue.append(child_key)
        unplaced_drift: list[tuple[tuple[str, int], dict[str, Any]]] = []
        for row, (_, va, fields) in zip(results, row_meta, strict=True):
            if (fields.get("section") or "") not in selected_sections:
                continue
            key = row["module"], va
            placement = resolved.get(key)
            if (
                placement is None
                and fields.get("storage_kind") == "span"
                and span_placements is not None
                and key in span_placements
            ):
                placement = (span_placements[key], "section-relative-span")
            if placement is None and image_identical:
                placement = (va, "identical-image")
            if placement is None:
                unplaced += 1
                if row["status"] == "DRIFT":
                    unplaced_drift.append((key, row))
                continue
            built_va, method = placement
            row["built_va"] = f"0x{built_va:x}"
            row["placement_method"] = method
            row["input_hash"] = sha256(
                f"{row['input_hash']}:{method}:{built_va}".encode()
            ).hexdigest()
            if built_va != va:
                row["delta"] = built_va - va
                row["status"] = DATA_STATUS_DISPLACED
                displaced.append(dict(row))
            elif row["status"] == DATA_STATUS_VERIFIED:
                row["status"] = DATA_STATUS_EXACT
                exact += 1
        if displaced:
            for key, row in unplaced_drift:
                row["status"] = "UNCHECKED"
                row["reason"] = "not in the link map of an image with displaced data"
                row.pop("first_diff", None)
                unknown.add(key)
            compared -= len(unknown)
            mismatched = [r for r in mismatched if (r["module"], int(r["va"], 16)) not in unknown]
    total = len(results)
    return {
        "matched": matched,
        "mismatched": mismatched,
        "missing": [name for key, name in missing if key not in unknown],
        "total": total,
        "compared": compared,
        "not_comparable": total - compared,
        # Floored in integers like every stored percent: a float share
        # can round up to 1.0 (full coverage) below the true ratio.
        "coverage": (compared * 1_000_000 // total) / 1_000_000 if total else 0.0,
        "exact": exact,
        "displaced": displaced,
        "unplaced": unplaced,
        "results": results,
    }


def _built_va(name: str, fields: dict[str, Any], built_symbols: dict[str, int]) -> int | None:
    """The built VA of a data row: its recorded native symbol, else the cdecl name."""
    link_symbol = fields.get("link_symbol")
    if link_symbol:
        return built_symbols.get(str(link_symbol))
    return built_symbols.get(f"_{name}", built_symbols.get(name))


def link_map_symbols(
    text: str | None = None,
    *,
    image: Path | None = None,
    rows: Sequence[Any] | None = None,
) -> dict[str, int]:
    """Unambiguous data symbol names and VAs from an MSVC or TLINK32 link map.

    Functions are left out: a data row never names code. Import slots are
    included for placement, independently of static archive storage ownership.
    *rows* reuses an already-parsed map (same parse, ``include_imports=True``
    rows) so a caller that also needs the rows parses once, not twice.
    """
    if rows is None:
        if text is None:
            raise ValueError("link_map_symbols needs map text or parsed rows")
        from rebrew.data.ownership import parse_link_map

        rows = parse_link_map(text, include_imports=True, image=image)
    # None marks a name seen at two distinct VAs (ambiguous); avoids allocating
    # a set[int] per link-map symbol.
    values: dict[str, int | None] = {}
    values_get = values.get
    for sym in rows:
        if not sym.is_function:
            sname = sym.name
            sva = sym.va
            prev = values_get(sname, -1)
            if prev == -1:
                values[sname] = sva
            elif prev is not None and prev != sva:
                values[sname] = None
    return {name: va for name, va in values.items() if va is not None}


# PE images from MSVC keep BSS as the .data tail and the IAT inside .rdata.
# Metadata still labels those rows .bss and .idata.
_SECTION_ALIAS = {".bss": ".data", ".idata": ".rdata"}


def _canonical_section(name: str) -> str:
    return _SECTION_ALIAS.get(name, name)


def _expanded_sections(sections: tuple[str, ...]) -> frozenset[str]:
    """Return *sections* plus any aliased metadata section names that map into them."""
    expanded = set(sections)
    for alias, target in _SECTION_ALIAS.items():
        if target in expanded:
            expanded.add(alias)
    return frozenset(expanded)


def section_symbol_bytes(
    *,
    metadata_path: Path,
    binary_path: Path,
    sections: tuple[str, ...] = (".data", ".rdata"),
    cfg: Any | None = None,
    zero_fill: set[int] | None = None,
) -> tuple[dict[int, bytes], dict[int, int]]:
    """Read per-symbol bytes for metadata symbols from *binary_path* sections.

    Returns ``(by_va, sizes)``: for each named metadata symbol in *sections*
    with a known size, the raw bytes at its VA sliced from the binary's
    section data.  A ``.bss`` row is read from ``.data`` and a ``.idata`` row
    from ``.rdata`` when the image has no section of the declared name.  A
    span that lies in the zero-fill tail and inside the virtual size is
    returned as zeros, and its VA is added to *zero_fill* when that set is
    given.  A zero-fill span past the virtual size is skipped.  A file-backed
    span past the virtual size raises.  With *cfg*, another target's module
    is skipped: its VAs are not in this binary, and writing them back as
    UNCHECKED would erase that target's verdict.
    """
    from rebrew.formats.binary_loader import load_binary

    scope = target_scope(cfg)
    data_rows = load_data_file(metadata_path, deepcopy=False)
    info = load_binary(binary_path)
    # Hoist verbatim: both reads are invariant over the symbol loop.
    size_arch = getattr(info, "arch", "") or getattr(cfg, "arch", "x86_32")
    selected_sections = _expanded_sections(sections)
    sections_get = info.sections.get
    info_data = info.data
    is_bytes_data = type(info_data) is bytes
    by_va: dict[int, bytes] = {}
    sizes: dict[int, int] = {}
    zero_by_size: dict[int, bytes] = {}
    # Replaced alias extents may outlive their result entries in this cache.
    zero_cache_budget = 1 << 20
    sizes_get = sizes.get
    for (module, va), val in data_rows.items():
        declared = str(val.get("section") or "")
        if declared not in selected_sections:
            continue
        if not val.get("name"):
            continue
        if not module_visible_in_scope(module, scope):
            continue
        size = data_symbol_size(val, arch=size_arch)
        if size <= sizes_get(va, 0):
            continue
        sec = sections_get(declared)
        if sec is None:
            sec = sections_get(_canonical_section(declared))
        if sec is None:
            continue
        offset = va - sec.va
        extent = sec.size or sec.raw_size
        if offset < 0 or offset >= extent:
            continue
        if offset + size > extent:
            # A zero-fill span past this image is not a bad SIZE. The
            # reference virtual size can be longer than the built image.
            if offset >= sec.raw_size:
                continue
            raise ValueError(
                f"symbol {val.get('name')} at 0x{va:x} (size {size}) overruns "
                f"section {sec.name} extent 0x{sec.va:x}+0x{extent:x}; fix the "
                "SIZE in rebrew-data.toml"
            )
        if offset >= sec.raw_size:
            if zero_fill is not None:
                zero_fill.add(va)
            zeros = zero_by_size.get(size)
            if zeros is None:
                zeros = b"\x00" * size
                if size <= zero_cache_budget:
                    zero_by_size[size] = zeros
                    zero_cache_budget -= size
            by_va[va] = zeros
            sizes[va] = size
            continue
        if offset + size > sec.raw_size:
            file_n = sec.raw_size - offset
            start = sec.file_offset + offset
            head = info_data[start : start + file_n]
            by_va[va] = (head if is_bytes_data else bytes(head)) + b"\x00" * (size - file_n)
            sizes[va] = size
            continue
        start = sec.file_offset + offset
        chunk = info_data[start : start + size]
        by_va[va] = chunk if is_bytes_data else bytes(chunk)
        sizes[va] = size
    return by_va, sizes
