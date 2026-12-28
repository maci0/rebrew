"""Whole-binary parity primitives for the CI gate.

A project can be 100% EXACT on functions
and still ship a non-identical PE.  Pure comparison logic (dicts/bytes in,
report out) plus a thin binary-reading layer that snapshots one binary's
gate-relevant facts.  The ``verify --whole-binary`` wiring lives in
``rebrew.verify.cli``.
"""

from __future__ import annotations

lazy import io
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.config.constants import SHA256_HEX_RE
lazy from rebrew.utils import try_parse_int

#: Bytes each section VA, size and the image base occupy in the layout
#: fingerprint.  Changing it changes every recorded fingerprint.
_FINGERPRINT_FIELD_BYTES = 8


def _fingerprint_field(value: int) -> bytes:
    """*value* in :data:`_FINGERPRINT_FIELD_BYTES`, wrapped modulo its width.

    A forged PE32+ ImageBase plus a section RVA can pass 2**64, which
    ``int.to_bytes`` refuses with ``OverflowError``.  The PE header bytes that
    hold both fields are hashed too, so wrapping loses no distinction between
    images.  Non-integral / non-finite values refuse via ``try_parse_int``:
    ``1.5 % 2**64`` raised ``AttributeError`` (no ``to_bytes``) mid-hash.
    """
    parsed = try_parse_int(value)
    if parsed is None:
        raise ValueError(f"layout fingerprint field is not integral: {value!r}")
    width = 8 * _FINGERPRINT_FIELD_BYTES
    return (parsed % (1 << width)).to_bytes(_FINGERPRINT_FIELD_BYTES, "little")


def pe_relocation_snapshot(data: bytes) -> tuple[list[str], dict[str, int]]:
    """Read PE fixups and separate their block bytes from reserved section space."""
    from rebrew.formats.binary_loader import lief

    pe = lief.PE.parse(io.BytesIO(data))
    if pe is None:
        raise ValueError("cannot parse PE base relocations")
    entries = sorted(
        f"0x{block.virtual_address + entry.position:08x}:{int(entry.type)}"
        for block in pe.relocations
        for entry in block.entries
        if int(entry.type) != 0
    )
    directory = pe.data_directory(lief.PE.DataDirectory.TYPES.BASE_RELOCATION_TABLE)
    block_bytes = sum(block.block_size for block in pe.relocations)
    # A PE without a base relocation directory yields no DataDirectory at all.
    section = directory.section if directory is not None and directory.has_section else None
    section_bytes = section.virtual_size if section is not None else 0
    return entries, {
        "block_bytes": block_bytes,
        "directory_bytes": directory.size if directory is not None else 0,
        "section_bytes": section_bytes,
        "reserved_bytes": max(0, section_bytes - block_bytes),
    }


def compare_sections(expected: dict[str, int], actual: dict[str, int]) -> dict[str, Any]:
    """Compare ``{section: size}`` maps; report per-section drifts."""
    diffs: list[dict[str, Any]] = []
    for name in sorted(set(expected) | set(actual)):
        exp = expected.get(name)
        got = actual.get(name)
        if exp != got:
            diffs.append({"section": name, "expected": exp, "actual": got})
    return {"match": not diffs, "diffs": diffs}


def compare_name_sets(expected: list[str], actual: list[str]) -> dict[str, Any]:
    """Compare export/import name lists (order-insensitive)."""
    exp_set, got_set = set(expected), set(actual)
    missing = sorted(exp_set - got_set)
    added = sorted(got_set - exp_set)
    return {"match": not missing and not added, "missing": missing, "added": added}


#: Above this size, scan in chunks instead of running a full ``==`` pass
#: followed by a second full prefix binary search on late mismatches.
_COMPARE_CHUNK = 512 * 1024


def compare_bytes(expected: bytes, actual: bytes) -> dict[str, Any]:
    """Compare raw bytes and report the first differing offset or length drift."""
    n, m = len(expected), len(actual)
    limit = min(m, n)
    if limit <= _COMPARE_CHUNK:
        if expected == actual:
            return {"match": True, "first_diff": None}
        # The first difference lies in [lo, hi]. Only unequal lengths admit
        # an offset just past the shorter image. Each test halves the candidates
        # without copying the prefix or comparing bytes below lo again.
        lo = 0
        hi = n - 1 if n == m else limit
        if not hi:
            return {"match": False, "first_diff": 0}
        view = memoryview(expected)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if actual.startswith(view[lo:mid], lo):
                lo = mid
            else:
                hi = mid - 1
        return {"match": False, "first_diff": lo}
    if expected is actual:
        return {"match": True, "first_diff": None}
    view = memoryview(expected)
    startswith = actual.startswith
    chunk = _COMPARE_CHUNK
    for pos in range(0, limit, chunk):
        end = min(pos + chunk, limit)
        if not startswith(view[pos:end], pos):
            lo = pos
            hi = end - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if startswith(view[lo:mid], lo):
                    lo = mid
                else:
                    hi = mid - 1
            return {"match": False, "first_diff": lo}
    if n != m:
        return {"match": False, "first_diff": limit}
    return {"match": True, "first_diff": None}


def snapshot_binary(binary_path: Path) -> dict[str, Any]:
    """Snapshot gate-relevant facts of one binary: sections, exports, imports, resources.

    Returns ``sections`` (``{name: virtual size}``), ``exports`` (sorted
    names), ``imports`` (sorted ``dll!name``), ``file`` (all raw bytes), ``rsrc`` (raw ``.rsrc`` bytes
    or None), ``relocations`` (PE RVA/type keys excluding ABSOLUTE padding),
    and ``headers`` (image base).
    Never raises: an unreadable binary or a failed import/export parse sets
    ``error`` (None on success), which :func:`compare_snapshots` reports as
    drift so two unparseable binaries cannot pass the gate.
    """
    from rebrew.formats.binary_loader import load_binary

    empty: dict[str, Any] = {
        "sections": {},
        "exports": [],
        "imports": [],
        "rsrc": None,
        "headers": {},
        "error": None,
        "file": b"",
        "relocations": [],
        "relocation_layout": {},
    }
    try:
        info = load_binary(binary_path)
    except (OSError, ValueError) as exc:
        return {**empty, "error": f"cannot load {binary_path}: {exc}"}
    error: str | None = None
    sections = {name: sec.size for name, sec in info.sections.items()}
    rsrc: bytes | None = None
    sec = info.sections.get(".rsrc")
    if sec is not None:
        # A section claiming more bytes than the file holds is a corrupt header;
        # slicing would silently yield a short resource rather than fail.
        end = sec.file_offset + sec.raw_size
        if sec.file_offset >= 0 and end <= len(info.data):
            rsrc = bytes(info.data[sec.file_offset : end])
        else:
            rsrc = None
    try:
        from rebrew.formats.binary_loader import parse_exports
        from rebrew.formats.import_table import parse_imports

        exports = parse_exports(binary_path)
        imports = sorted(
            {f"{r.get('dll', '')}!{r.get('name', '')}" for r in parse_imports(binary_path)}
        )
        relocations, relocation_layout = (
            pe_relocation_snapshot(bytes(info.data)) if info.format == "pe" else ([], {})
        )
    except Exception as exc:
        exports, imports = [], []
        relocations = []
        relocation_layout = {}
        error = f"import/export/relocation parse failed for {binary_path}: {exc}"
    return {
        "sections": sections,
        "exports": exports,
        "imports": imports,
        "rsrc": rsrc,
        "headers": {"image_base": info.image_base},
        "error": error,
        "file": bytes(info.data),
        "relocations": relocations,
        "relocation_layout": relocation_layout,
    }


def compare_snapshots(expected: dict[str, Any], actual: dict[str, Any]) -> dict[str, Any]:
    """Compare two :func:`snapshot_binary` results; report per-area verdicts."""
    sections = compare_sections(expected["sections"], actual["sections"])
    exports = compare_name_sets(expected["exports"], actual["exports"])
    imports = compare_name_sets(expected["imports"], actual["imports"])
    relocations = compare_name_sets(expected["relocations"], actual["relocations"])
    relocations["expected_layout"] = expected["relocation_layout"]
    relocations["actual_layout"] = actual["relocation_layout"]
    if expected["rsrc"] is None and actual["rsrc"] is None:
        rsrc: dict[str, Any] = {"match": True, "first_diff": None}
    elif expected["rsrc"] is None or actual["rsrc"] is None:
        rsrc = {"match": False, "first_diff": None}
    else:
        rsrc = compare_bytes(expected["rsrc"], actual["rsrc"])
    headers_match = expected["headers"] == actual["headers"]
    file = compare_bytes(expected["file"], actual["file"])
    match = sections["match"] and exports["match"] and imports["match"] and rsrc["match"]
    errors = [e for e in (expected.get("error"), actual.get("error")) if e]
    match = bool(match and headers_match and file["match"] and relocations["match"] and not errors)
    return {
        "match": match,
        "errors": errors,
        "file": file,
        "sections": sections,
        "exports": exports,
        "imports": imports,
        "relocations": relocations,
        "rsrc": rsrc,
        "headers": {
            "match": headers_match,
            "expected": expected["headers"],
            "actual": actual["headers"],
        },
    }


def layout_fingerprint(binary_path: Path) -> str:
    """Hash the layout-relevant bytes of *binary_path* (headers + section table).

    Covers the PE headers through the section table plus each section's
    VA/size/raw-size triple — the facts the committed ``layout/<target>/``
    scaffolding must match.  Section *contents* are excluded (content drift
    is the function/data verifiers' job).  Raises :class:`ValueError` when
    the binary cannot be loaded or its PE layout cannot be read, naming
    *binary_path*: an empty sentinel would read as "freshness unknown" to
    callers and silently pass a gate scaffolded against another binary.
    """
    import hashlib

    try:
        from rebrew.formats.binary_loader import load_binary

        info = load_binary(binary_path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot load {binary_path}: {exc}") from exc
    h = hashlib.sha256()
    if info.format == "pe":
        from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE, pe_layout

        layout = pe_layout(info.data)
        if layout is None or len(layout.sections) != layout.number_of_sections:
            raise ValueError(f"cannot read PE layout of {binary_path}")
        header_end = layout.section_table_offset + layout.number_of_sections * SECTION_ENTRY_SIZE
        h.update(info.data[:header_end])
    # The names as the file stores them: a package keeps its digest when rebrew reads long names.
    stored = {(sec.raw_name or name): sec for name, sec in info.sections.items()}
    for name in sorted(stored):
        sec = stored[name]
        h.update(name.encode("utf-8", "replace"))
        h.update(_fingerprint_field(sec.va))
        h.update(_fingerprint_field(sec.size))
        h.update(_fingerprint_field(sec.raw_size))
    h.update(_fingerprint_field(info.image_base))
    return h.hexdigest()


def check_layout_freshness(pkg_dir: Path, binary_path: Path) -> dict[str, Any]:
    """Compare the stored layout fingerprint against the reference binary.

    The fingerprint lives in ``<pkg_dir>/layout.fingerprint`` (written by
    ``rebrew build layout``); absence means the package predates fingerprints
    and freshness is unknown (not a failure).  A mismatch means the reference
    binary changed since the scaffolding was generated — the layout package
    must be regenerated.  A fingerprint that exists but cannot be read is a
    failure: it would otherwise pass a package built against another binary.
    """
    fingerprint_file = pkg_dir / "layout.fingerprint"
    try:
        expected = fingerprint_file.read_text(encoding="utf-8").strip()
        if SHA256_HEX_RE.fullmatch(expected) is None:
            raise ValueError("expected one lowercase SHA-256 digest")
    except FileNotFoundError:
        return {"match": True, "status": "unknown", "expected": None, "actual": None}
    except (OSError, ValueError) as exc:
        # Unreadable is not absent: "unknown" would pass the freshness gate
        # for a package scaffolded against another reference binary.
        return {
            "match": False,
            "status": "unreadable",
            "expected": None,
            "actual": None,
            "error": f"cannot read {fingerprint_file}: {exc}",
        }
    try:
        actual = layout_fingerprint(binary_path)
    except ValueError as exc:
        # Stored fingerprint but unfingerprintable binary: freshness is
        # unproven, refused like the unreadable-file arm above.
        return {
            "match": False,
            "status": "unreadable",
            "expected": expected,
            "actual": None,
            "error": str(exc),
        }
    match = expected == actual
    return {
        "match": match,
        "status": "fresh" if match else "stale",
        "expected": expected,
        "actual": actual,
    }
