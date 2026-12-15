"""layout_meta.py — text-only layout metadata for byte-identical post-linking.

Header, import, data and relocation facts ``rebrew build postlink`` uses to
normalize a linked image, under ``layout/<target>/``:

``rebrew-layout.toml``
    TOML: image base, sections (VA/virtual size/raw size/raw pointer/
    characteristics), exports, imports (with reference IAT-slot VAs), link
    options, export-directory stamp pair.

``header.hex``
    Reference header block: DOS stub, PE headers, section table.

``iat.hex``
    Reference IAT bytes (slot VAs are in the TOML).

``prefix.hex``
    Reference bytes between IAT and import directory; the fixer compares them
    to detect drift before copying import bookkeeping.

``bookkeeping.hex``
    Reference import bookkeeping bytes, import directory to export directory.

``data.hex``
    Raw reference ``.data``, used to restore the reference order.

``reloc.hex``
    Reference ``.reloc`` *content* (relocation blocks, not the zero padding
    to raw size).

``operands.txt``
    Sparse ``.text``-relative offset → reference 32-bit value wherever the
    reference holds an image-relative address (``.rdata``/``.data`` pointer).
    The fixer rewrites a built operand only where it differs.

``calls.txt``
    Sparse ``.text``-relative offset → (rel32, 2-byte prefix, 2-byte suffix,
    opcode) for every reference E8/E9 relative call/jump. The fixer rewrites
    only where the built differs and the instruction context matches.

All files are plain text (``#`` comment lines allowed in hex dumps).
``extract_layout`` derives the package from a binary; ``write_package`` /
``load_package`` serialize it. ``rebrew build layout`` emits it and
``rebrew build postlink --layout <dir>`` consumes it, so the original DLL is
never needed at build time.
"""

from __future__ import annotations

import dataclasses
lazy import struct
lazy from collections.abc import Callable
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.formats.pe_headers import pe_header, sections_at
lazy from rebrew.utils import atomic_write_text, last_change_ns, load_tomllib

#: Cap on export AddressOfFunctions / AddressOfNames entries.  A forged
#: NumberOfNames/NumberOfFunctions of ``0xFFFFFFFF`` would otherwise hang in
#: ``range()`` or raise ``struct.error`` past EOF.
_MAX_EXPORT_ENTRIES = 65536

#: Widths of the PE fields the post-link fixers write layout values back into:
#: section geometry, RVAs, stamps and operands are dwords; call-context bytes
#: and import ordinals are words.
_U32_MAX = 0xFFFFFFFF
_U16_MAX = 0xFFFF

#: Bound for the geometry readers (``read_layout_geometry``,
#: ``read_layout_header``): the package ``splat_config`` writes for a PE32+ or
#: ELF image can record an image base wider than a dword.
_U64_MAX = (1 << 64) - 1

#: Integer geometry keys of one ``rebrew-layout.toml`` section row.
_SECTION_KEYS = ("va", "vs", "raw", "ptr", "chars")


# ---------------------------------------------------------------------------
# Field validation for the hand-editable package text
# ---------------------------------------------------------------------------


def _field(table: dict[str, Any], key: str, where: str) -> Any:
    """``table[key]``, or ``ValueError`` naming the missing key."""
    if key not in table:
        raise ValueError(f"layout package {where} has no {key!r}")
    return table[key]


def _table(value: Any, where: str) -> dict[str, Any]:
    """*value* as a TOML table, or ``ValueError``."""
    if not isinstance(value, dict):
        raise ValueError(f"layout package {where} must be a table")
    return value


def _array(value: Any, where: str) -> list[Any]:
    """*value* as a TOML array, or ``ValueError``."""
    if not isinstance(value, list):
        raise ValueError(f"layout package {where} must be an array")
    return value


def _string(value: Any, where: str) -> str:
    """*value* as a string, or ``ValueError``."""
    if not isinstance(value, str):
        raise ValueError(f"layout package {where} must be a string")
    return str(value)


def _uint(value: Any, where: str, limit: int = _U32_MAX) -> int:
    """*value* as an integer in ``[0, limit]``, or ``ValueError``.

    TOML booleans are Python ``bool``, an ``int`` subclass, so they are
    refused explicitly.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
        raise ValueError(f"layout package {where} must be an integer in [0, {limit:#x}]")
    return int(value)


def _section_rows(value: Any, where: str) -> list[dict[str, Any]]:
    """*value* as the ``sections`` array of tables at *where*."""
    rows = _array(value, f"{where}.sections")
    return [_table(row, f"{where}.sections[{n}]") for n, row in enumerate(rows)]


@dataclasses.dataclass(slots=True)
class SectionMeta:
    """One PE section header, in the field names the export format uses."""

    name: str
    va: int
    vs: int
    raw: int
    raw_ptr: int
    chars: int

    def as_dict(self) -> dict[str, Any]:
        """Section row as a plain dict (name, VA, sizes, raw pointer, characteristics)."""
        return {
            "name": self.name,
            "va": self.va,
            "vs": self.vs,
            "raw": self.raw,
            "ptr": self.raw_ptr,
            "chars": self.chars,
        }


@dataclasses.dataclass(slots=True)
class ImportMeta:
    """One import slot: by name, or by ordinal when *name* is ``None``."""

    dll: str
    name: str | None  # None = ordinal-only
    ordinal: int | None
    iat_va: int  # reference IAT slot address

    def as_dict(self) -> dict[str, Any]:
        """Import row as a plain dict; ordinal-only imports omit ``name``."""
        out: dict[str, Any] = {"dll": self.dll, "iat": self.iat_va}
        if self.name is not None:
            out["name"] = self.name
        if self.ordinal is not None:
            out["ordinal"] = self.ordinal
        return out


@dataclasses.dataclass(slots=True)
class LayoutMetadata:
    """Complete reference layout for the post-link fixers, text-serializable."""

    target: str
    image_base: int
    link_options: list[str]
    sections: list[SectionMeta]
    exports: list[dict[str, Any]]
    imports: list[ImportMeta]
    header: bytes
    iat: bytes
    prefix: bytes
    bookkeeping: bytes
    data: bytes
    reloc: bytes
    operands: dict[int, int]  # .text-relative offset → reference value
    calls: dict[
        int, tuple[int, int, int, int | None]
    ]  # .text-relative off → (rel32, prefix2, suffix2, opcode); None for old packages
    exp_rva: int  # export directory RVA (end of the import bookkeeping)
    export_stamp: tuple[int, int]  # (Characteristics, TimeDateStamp)

    # -- convenience accessors -------------------------------------------

    def section(self, name: str) -> SectionMeta:
        """The section named *name*, or ``KeyError`` when absent."""
        for s in self.sections:
            if s.name == name:
                return s
        raise KeyError(name)

    def as_dict(self) -> dict[str, Any]:
        """Structured metadata as a plain dict (the ``rebrew-layout.toml`` content)."""
        return {
            "target": self.target,
            "image_base": self.image_base,
            "link_options": self.link_options,
            "sections": [s.as_dict() for s in self.sections],
            "exports": self.exports,
            "imports": [i.as_dict() for i in self.imports],
            "export_stamp": list(self.export_stamp),
            "exp_rva": self.exp_rva,
        }


def read_layout_geometry(root: Path, target: str) -> tuple[int, int, int]:
    """``(data_base, raw_end, section_end)`` from ``layout/<target>/rebrew-layout.toml``.

    The single reader for layout geometry — the package is the source of
    truth, not a TOML block in rebrew-project.toml.  A malformed package is a
    ``ValueError``, like a missing one.
    """
    txt = Path(root) / "layout" / target / "rebrew-layout.toml"
    try:
        raw = load_tomllib(txt)
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"no layout package at {txt} (run rebrew build layout first): {exc}"
        ) from exc
    lay = _table(raw.get("layout", {}), f"{txt} [layout]")
    base = _uint(lay.get("image_base", 0), f"{txt} layout.image_base", _U64_MAX)
    for n, s in enumerate(_section_rows(lay.get("sections", []), f"{txt} layout")):
        if s.get("name") == ".data":
            where = f"{txt} layout.sections[{n}]"
            va, raw_sz, vs = (
                _uint(_field(s, k, where), f"{where}.{k}", _U64_MAX) for k in ("va", "raw", "vs")
            )
            return base + va, base + va + raw_sz, base + va + vs
    raise ValueError(f"no .data section in {txt} (run rebrew build layout first)")


def read_layout_header(root: Path, target: str, bin_path: Path) -> dict[str, Any] | None:
    """Read header facts from ``layout/<target>/rebrew-layout.toml``.

    Return ``{"image_base", "text_va", "text_size", "text_raw_offset",
    "sections": [(name, va, vs, raw, ptr), ...]}`` with absolute section VAs.
    Return ``None`` for an unreadable binary, unreadable or malformed metadata,
    or metadata older than the binary's ``last_change_ns``. Callers can then
    fall back to reading the binary.
    """
    txt = Path(root) / "layout" / target / "rebrew-layout.toml"
    try:
        if last_change_ns(bin_path.stat()) > txt.stat().st_mtime_ns:
            return None  # binary rebuilt after rebrew build layout — parse it instead
        where = f"{txt} layout"
        lay = _table(
            _field(load_tomllib(txt), "layout", str(txt)),
            where,
        )
        base = _uint(lay.get("image_base", 0), f"{where}.image_base", _U64_MAX)
        sections: list[tuple[str, int, int, int, int]] = []
        text_va = text_size = text_raw = 0
        for n, s in enumerate(_section_rows(lay.get("sections", []), where)):
            row = f"{where}.sections[{n}]"
            name = str(s.get("name") or "")
            va = base + _uint(s.get("va", 0), f"{row}.va", _U64_MAX)
            rec = (
                name,
                va,
                _uint(s.get("vs", 0), f"{row}.vs", _U64_MAX),
                _uint(s.get("raw", 0), f"{row}.raw", _U64_MAX),
                _uint(s.get("ptr", 0), f"{row}.ptr", _U64_MAX),
            )
            sections.append(rec)
            if name == ".text":
                text_va, text_size, text_raw = rec[1], rec[2], rec[4]
    except OSError, ValueError:
        return None
    if not sections:
        return None
    return {
        "image_base": base,
        "text_va": text_va,
        "text_size": text_size,
        "text_raw_offset": text_raw,
        "sections": sections,
    }


# ---------------------------------------------------------------------------
# Extraction from a binary
# ---------------------------------------------------------------------------


def extract_layout(data: bytes, target: str = "") -> LayoutMetadata:
    """Derive the full text-only layout metadata from a reference PE32 binary via LIEF."""
    import io

    from rebrew.formats.binary_loader import lief

    e, nsec, optsz, _opt, image_base = pe_header(data)
    header_size = e + 4 + 20 + optsz + nsec * 40
    if header_size > len(data):
        raise ValueError("PE section table extends past EOF")
    parser_cfg = lief.PE.ParserConfig()
    parser_cfg.parse_exports = True
    parser_cfg.parse_imports = True
    parser_cfg.parse_reloc = True
    parser_cfg.parse_rsrc = False
    parser_cfg.parse_signature = False
    parser_cfg.parse_exceptions = False
    parser_cfg.parse_arm64x_binary = False
    binary = lief.PE.parse(io.BytesIO(data), parser_cfg)
    if binary is None:
        raise ValueError("not a PE32 binary")

    from rebrew.formats.pe_image import walk_import_slots

    # Section names/geometry come from the section table's own bytes
    # (byte-preserving latin1, NUL-trimmed), as parse_pe does; LIEF hands
    # names back decoded as UTF-8, which changes non-ASCII bytes.
    table = sections_at(data, _opt + optsz, nsec)
    if len(table) != len(binary.sections):
        raise ValueError("PE section table disagrees with its parse")
    sections: list[SectionMeta] = [
        SectionMeta(
            raw.name,
            raw.virtual_address,
            raw.virtual_size,
            raw.size_of_raw_data,
            raw.pointer_to_raw_data,
            raw.characteristics,
        )
        for raw in table
    ]

    def off(rva: int) -> int | None:
        for s in sections:
            if s.va <= rva < s.va + max(s.vs, s.raw):
                return s.raw_ptr + (rva - s.va)
        return None

    def _dir(kind: lief.PE.DataDirectory.TYPES) -> tuple[int, int]:
        d = binary.data_directory(kind)
        return (int(d.rva), int(d.size)) if d is not None else (0, 0)

    iat_rva, iat_size = _dir(lief.PE.DataDirectory.TYPES.IAT)
    imp_rva, _ = _dir(lief.PE.DataDirectory.TYPES.IMPORT_TABLE)
    exp_rva, _exp_sz = _dir(lief.PE.DataDirectory.TYPES.EXPORT_TABLE)

    def region(rva: int, size: int) -> bytes:
        o = off(rva)
        if o is None or o + size > len(data):
            raise ValueError(f"region rva=0x{rva:x} size={size:#x} out of range")
        return data[o : o + size]

    header = data[:header_size]
    iat = region(iat_rva, iat_size) if iat_rva else b""
    prefix = (
        region(iat_rva + iat_size, imp_rva - (iat_rva + iat_size))
        if iat_rva and imp_rva > iat_rva + iat_size
        else b""
    )
    bookkeeping = region(imp_rva, exp_rva - imp_rva) if imp_rva and exp_rva > imp_rva else b""

    def find_sec_opt(name: str) -> SectionMeta | None:
        return next((s for s in sections if s.name == name), None)

    def find_sec(name: str) -> SectionMeta:
        if (s := find_sec_opt(name)) is None:
            raise ValueError(f"missing section {name!r} (layout needs .text/.data/.rdata)")
        return s

    data_sec = find_sec(".data")
    reloc_sec = find_sec_opt(".reloc")
    rdata_sec = find_sec(".rdata")
    text_sec = find_sec(".text")

    data_bytes = data[data_sec.raw_ptr : data_sec.raw_ptr + data_sec.raw]

    if reloc_sec is None:
        reloc_bytes = b""
    else:
        reloc_end = reloc_sec.raw_ptr + reloc_sec.raw
        if reloc_end > len(data):
            raise ValueError(
                f".reloc raw data ends at {reloc_end:#x}, past the end of the "
                f"{len(data):#x}-byte file"
            )
        rblob = data[reloc_sec.raw_ptr : reloc_end]
        reloc_blocks = list(binary.relocations)
        if reloc_blocks:
            content_end = min(sum(int(b.block_size) for b in reloc_blocks), len(rblob))
        else:
            # Fallback when .reloc section exists without DataDirectory[5] populated.
            content_end = 0
            while content_end + 8 <= len(rblob):
                _page, blksz = struct.unpack_from("<II", rblob, content_end)
                if blksz == 0 or blksz > len(rblob) - content_end:
                    break
                content_end += blksz
        reloc_bytes = rblob[:content_end]

    # sparse .text rewrite maps (offsets relative to .text raw start)
    tb = data[text_sec.raw_ptr : text_sec.raw_ptr + text_sec.raw]
    lo_r = rdata_sec.va
    hi_r = rdata_sec.va + rdata_sec.vs
    lo_d = data_sec.va
    hi_d = data_sec.va + data_sec.vs

    operands: dict[int, int] = {}
    calls: dict[int, tuple[int, int, int, int | None]] = {}
    tb_len = len(tb)
    if tb_len >= 4096:
        import numpy as np

        mv = memoryview(tb)
        lo_r_va = lo_r + image_base
        hi_r_va = hi_r + image_base
        lo_d_va = lo_d + image_base
        hi_d_va = hi_d + image_base
        op_hits: list[tuple[int, int]] = []
        for align in range(4):
            n_words = (tb_len - align) // 4
            if n_words <= 0:
                continue
            view = np.frombuffer(mv, dtype="<u4", count=n_words, offset=align)
            mask = ((view >= lo_r_va) & (view < hi_r_va)) | ((view >= lo_d_va) & (view < hi_d_va))
            idxs = np.flatnonzero(mask)
            if idxs.size:
                op_hits.extend(zip((idxs * 4 + align).tolist(), view[idxs].tolist(), strict=True))
        op_hits.sort()
        operands = dict(op_hits)

        if tb_len > 8:
            u8 = np.frombuffer(mv, dtype=np.uint8)
            call_sites = np.flatnonzero((u8[2:-6] == 0xE8) | (u8[2:-6] == 0xE9)) + 3
            if call_sites.size:
                rel32_arr = (
                    u8[call_sites].astype(np.uint32)
                    | (u8[call_sites + 1].astype(np.uint32) << 8)
                    | (u8[call_sites + 2].astype(np.uint32) << 16)
                    | (u8[call_sites + 3].astype(np.uint32) << 24)
                )
                pre_arr = (u8[call_sites - 3].astype(np.uint16) << 8) | u8[call_sites - 2]
                suf_arr = (u8[call_sites + 4].astype(np.uint16) << 8) | u8[call_sites + 5]
                opc_arr = u8[call_sites - 1]
                calls = dict(
                    zip(
                        call_sites.tolist(),
                        zip(
                            rel32_arr.tolist(),
                            pre_arr.tolist(),
                            suf_arr.tolist(),
                            opc_arr.tolist(),
                            strict=True,
                        ),
                        strict=True,
                    )
                )
    else:
        for i in range(tb_len - 3):
            v = struct.unpack_from("<I", tb, i)[0]
            rva = v - image_base
            if (lo_r <= rva < hi_r) or (lo_d <= rva < hi_d):
                operands[i] = v

        for i in range(3, tb_len - 5):
            if tb[i - 1] in (0xE8, 0xE9):
                rel32 = struct.unpack_from("<I", tb, i)[0]
                pre = int.from_bytes(tb[i - 3 : i - 1], "big")
                suf = int.from_bytes(tb[i + 4 : i + 6], "big")
                calls[i] = (rel32, pre, suf, tb[i - 1])

    exp = binary.get_export()
    # Both are DWORDs; mask a signed binding's high-bit view to unsigned
    # so the package reader's [0, _U32_MAX] validation accepts the stamp.
    export_stamp = (
        (int(exp.export_flags) & 0xFFFFFFFF, int(exp.timestamp) & 0xFFFFFFFF)
        if exp is not None
        else (0, 0)
    )

    imports = [
        ImportMeta(dll, name, ordinal, int(entry.iat_address))
        for dll, name, ordinal, entry in walk_import_slots(binary)
        if name is not None or ordinal is not None
    ]

    exports: list[dict[str, Any]] = []
    if exp is not None:
        for exp_entry in list(exp.entries):
            if len(exports) >= _MAX_EXPORT_ENTRIES:
                break
            if exp_entry.is_forwarded or not exp_entry.address:
                continue
            exports.append(
                {
                    "name": exp_entry.name or None,
                    "ordinal": int(exp_entry.ordinal),
                    "va": image_base + int(exp_entry.address),
                }
            )

    # Sibling ``gen_layout`` derives these from ``parse_pe`` (pe_image.py);
    # ``extract_layout`` already holds the parsed binary, so build the same
    # pe dict here instead of discarding the field the package round-trips.
    from rebrew.formats.pe_image import derive_link_options

    _hdr = binary.header
    opt_header = binary.optional_header
    _link_pe = {
        "image_base": image_base,
        # DWORD: mask a signed binding's high-bit stamp, like layout_map.
        "time_date_stamp": int(_hdr.time_date_stamps) & 0xFFFFFFFF,
        "machine": int(getattr(_hdr.machine, "value", _hdr.machine)),
        "characteristics": int(_hdr.characteristics),
        "section_alignment": int(opt_header.section_alignment),
        "file_alignment": int(opt_header.file_alignment),
        "subsystem": int(getattr(opt_header.subsystem, "value", opt_header.subsystem)),
        "dll_characteristics": int(opt_header.dll_characteristics),
        "stack_reserve": int(opt_header.sizeof_stack_reserve),
        "stack_commit": int(opt_header.sizeof_stack_commit),
        "heap_reserve": int(opt_header.sizeof_heap_reserve),
        "heap_commit": int(opt_header.sizeof_heap_commit),
    }
    link_options_derived, _link_toml = derive_link_options(_link_pe)

    return LayoutMetadata(
        target=target,
        image_base=image_base,
        link_options=link_options_derived,
        sections=sections,
        exports=exports,
        imports=imports,
        header=header,
        iat=iat,
        prefix=prefix,
        bookkeeping=bookkeeping,
        data=data_bytes,
        reloc=reloc_bytes,
        operands=operands,
        calls=calls,
        exp_rva=exp_rva,
        export_stamp=export_stamp,
    )


# ---------------------------------------------------------------------------
# Text package serialization
# ---------------------------------------------------------------------------


def _from_hex(text: str) -> bytes:
    if "#" not in text:
        return bytes.fromhex(text)
    # Generated .hex files only carry leading '#' comment lines; bytes.fromhex
    # already ignores ASCII whitespace in C, so skip the header without splitting.
    pos = 0
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        end = n if nl == -1 else nl
        if text[pos:end].lstrip().startswith("#"):
            pos = end + 1 if nl != -1 else n
        else:
            break
    rest = text[pos:]
    if "#" not in rest:
        return bytes.fromhex(rest)
    compact = "".join(
        line.strip() for line in rest.splitlines() if not line.lstrip().startswith("#")
    )
    return bytes.fromhex(compact)


def _sparse_lines(entries: list[tuple[int, ...]]) -> str:
    return "\n".join(" ".join(f"0x{x:x}" for x in e) for e in entries) + ("\n" if entries else "")


def _parse_sparse(text: str) -> list[tuple[int, ...]]:
    from rebrew.utils import parse_int_literal

    out: list[tuple[int, ...]] = []
    out_append = out.append
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] == "#":
            continue
        out_append(
            tuple(
                int(tok, 16) if tok.startswith("0x") and "_" not in tok else parse_int_literal(tok)
                for tok in line.split()
            )
        )
    return out


def write_package(
    meta: LayoutMetadata, out_dir: Path, fmt_toml: Callable[[LayoutMetadata], str]
) -> list[Path]:
    """Write the text-only layout package into *out_dir*.

    *fmt_toml* is a callable(meta) -> str that renders the
    ``rebrew-layout.toml`` (the caller owns the exact TOML rendering — the
    package's core file is never silently skipped).  Returns the written
    paths.
    """

    call_lines: list[str] = []
    call_lines_append = call_lines.append
    for off, (rel32, pre, suf, opcode) in sorted(meta.calls.items()):
        if opcode is None or opcode not in (0xE8, 0xE9):
            raise ValueError(
                "layout call opcode is unknown; re-extract the reference before writing"
            )
        call_lines_append(f"0x{off:x} 0x{rel32:x} 0x{pre:x} 0x{suf:x} 0x{opcode:x}")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    blobs = {
        "header.hex": meta.header,
        "iat.hex": meta.iat,
        "prefix.hex": meta.prefix,
        "bookkeeping.hex": meta.bookkeeping,
        "data.hex": meta.data,
        "reloc.hex": meta.reloc,
    }
    for name, blob in blobs.items():
        p = out_dir / name
        head = f"# {meta.target} - {name}: {len(blob)} bytes\n# generated by rebrew build layout; do not hand-edit\n"
        atomic_write_text(p, head + blob.hex("\n", -32) + "\n", encoding="utf-8")
        written.append(p)

    op_lines = [f"0x{o:x} 0x{v:x}" for o, v in sorted(meta.operands.items())]
    p = out_dir / "operands.txt"
    atomic_write_text(
        p,
        f"# {meta.target} - .text data-operand map: '.text-relative-offset value'\n"
        "# generated by rebrew build layout; do not hand-edit\n"
        + ("\n".join(op_lines) + "\n" if op_lines else ""),
        encoding="utf-8",
    )
    written.append(p)

    p = out_dir / "calls.txt"
    atomic_write_text(
        p,
        f"# {meta.target} - .text E8/E9 map: '.text-relative-offset rel32 prefix2 suffix2 opcode'\n"
        "# generated by rebrew build layout; do not hand-edit\n"
        + ("\n".join(call_lines) + "\n" if call_lines else ""),
        encoding="utf-8",
    )
    written.append(p)

    p = out_dir / "rebrew-layout.toml"
    atomic_write_text(p, fmt_toml(meta), encoding="utf-8")
    written.append(p)
    return written


def load_package(pkg_dir: Path) -> LayoutMetadata:
    """Load a text-only layout package written by :func:`write_package`.

    The package is generated plain text, but the loader validates it as
    untrusted input: a missing key, a wrong type, a value outside the PE field
    the fixers write it into, a sparse-map row of the wrong length, a header
    block that is not a whole PE32 header, or a section list whose length
    differs from that header's section count raises ``ValueError``.  A missing
    sparse-map file is an ``OSError``.
    """
    from rebrew.utils import parse_int_literal

    pkg = Path(pkg_dir)
    toml_path = pkg / "rebrew-layout.toml"
    if not toml_path.exists():
        raise ValueError(
            f"layout package {pkg} is missing rebrew-layout.toml — expected the text "
            "package from 'rebrew build layout' (layout/<target>/), not a binary"
        )

    def blob(name: str) -> bytes:
        p = pkg / name
        if not p.exists():
            raise ValueError(f"layout package missing {name} (run 'rebrew build layout')")
        return _from_hex(p.read_text(encoding="utf-8"))

    structured = load_tomllib(toml_path)
    lay = _table(_field(structured, "layout", "rebrew-layout.toml"), "layout")

    sections: list[SectionMeta] = []
    for n, s in enumerate(_section_rows(_field(lay, "sections", "layout"), "layout")):
        where = f"layout.sections[{n}]"
        geometry = {k: _uint(_field(s, k, where), f"{where}.{k}") for k in _SECTION_KEYS}
        sections.append(
            SectionMeta(
                name=_string(_field(s, "name", where), f"{where}.name"),
                va=geometry["va"],
                vs=geometry["vs"],
                raw=geometry["raw"],
                raw_ptr=geometry["ptr"],
                chars=geometry["chars"],
            )
        )

    imports: list[ImportMeta] = []
    for n, entry in enumerate(_array(_field(lay, "imports", "layout"), "layout.imports")):
        where = f"layout.imports[{n}]"
        imp = _table(entry, where)
        name = imp.get("name")
        ordinal = imp.get("ordinal")
        imports.append(
            ImportMeta(
                dll=_string(_field(imp, "dll", where), f"{where}.dll"),
                name=None if name is None else _string(name, f"{where}.name"),
                ordinal=None if ordinal is None else _uint(ordinal, f"{where}.ordinal", _U16_MAX),
                iat_va=_uint(_field(imp, "iat", where), f"{where}.iat"),
            )
        )

    u32_max = _U32_MAX
    u16_max = _U16_MAX
    ops: dict[int, int] = {}
    for line in (pkg / "operands.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line[0] == "#":
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError("layout operand row must have offset and value")
        t0, t1 = parts
        v0 = int(t0, 16) if t0.startswith("0x") and "_" not in t0 else parse_int_literal(t0)
        v1 = int(t1, 16) if t1.startswith("0x") and "_" not in t1 else parse_int_literal(t1)
        if not 0 <= v0 <= u32_max:
            _uint(v0, "operand offset")
        if not 0 <= v1 <= u32_max:
            _uint(v1, "operand value")
        ops[v0] = v1

    calls: dict[int, tuple[int, int, int, int | None]] = {}
    for line in (pkg / "calls.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line[0] == "#":
            continue
        parts = line.split()
        n_parts = len(parts)
        if n_parts == 4:
            t0, t1, t2, t3 = parts
            opcode: int | None = None
        elif n_parts == 5:
            t0, t1, t2, t3, t4 = parts
            opcode = int(t4, 16) if t4.startswith("0x") and "_" not in t4 else parse_int_literal(t4)
            if opcode not in (0xE8, 0xE9):
                raise ValueError("layout call opcode must be E8 or E9")
        else:
            raise ValueError(
                "layout call row must have offset, rel32, prefix, suffix and optional opcode"
            )
        v0 = int(t0, 16) if t0.startswith("0x") and "_" not in t0 else parse_int_literal(t0)
        v1 = int(t1, 16) if t1.startswith("0x") and "_" not in t1 else parse_int_literal(t1)
        v2 = int(t2, 16) if t2.startswith("0x") and "_" not in t2 else parse_int_literal(t2)
        v3 = int(t3, 16) if t3.startswith("0x") and "_" not in t3 else parse_int_literal(t3)
        if not 0 <= v0 <= u32_max:
            _uint(v0, "call offset")
        if not 0 <= v1 <= u32_max:
            _uint(v1, "call rel32")
        if not 0 <= v2 <= u16_max:
            _uint(v2, "call prefix", u16_max)
        if not 0 <= v3 <= u16_max:
            _uint(v3, "call suffix", u16_max)
        calls[v0] = (v1, v2, v3, opcode)

    stamp = _array(_field(lay, "export_stamp", "layout"), "layout.export_stamp")
    if len(stamp) != 2:
        raise ValueError("layout package layout.export_stamp must hold two integers")
    link_options = _array(_field(lay, "link_options", "layout"), "layout.link_options")
    header = blob("header.hex")
    try:
        _e, nsec, _optsz, _opt, _base = pe_header(header)
    except ValueError as exc:
        raise ValueError(f"layout package header.hex is not a PE32 header block: {exc}") from exc
    if nsec != len(sections):
        raise ValueError(
            f"layout package header.hex declares {nsec} sections but "
            f"rebrew-layout.toml lists {len(sections)}"
        )
    return LayoutMetadata(
        target=_string(_field(lay, "target", "layout"), "layout.target"),
        image_base=_uint(_field(lay, "image_base", "layout"), "layout.image_base"),
        link_options=[_string(o, "layout.link_options entry") for o in link_options],
        sections=sections,
        exports=[
            dict(_table(e, "layout.exports entry"))
            for e in _array(_field(lay, "exports", "layout"), "layout.exports")
        ],
        imports=imports,
        header=header,
        iat=blob("iat.hex"),
        prefix=blob("prefix.hex"),
        bookkeeping=blob("bookkeeping.hex"),
        data=blob("data.hex"),
        reloc=blob("reloc.hex"),
        operands=ops,
        calls=calls,
        exp_rva=_uint(lay.get("exp_rva", 0), "layout.exp_rva"),
        export_stamp=(
            _uint(stamp[0], "layout.export_stamp[0]"),
            _uint(stamp[1], "layout.export_stamp[1]"),
        ),
    )
