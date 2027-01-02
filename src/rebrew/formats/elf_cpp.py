"""C++ / Qt 4 / DWARF metadata extraction for unstripped ELF binaries.

Extracts structural metadata from unstripped (or partially DWARF-annotated) ELF
executables and shared objects using LIEF (symbols, demangling) and pyelftools
(DWARF):

- ``STT_FILE`` translation-unit grouping with ARM/AArch64 ``$t``/``$a``/``$x``
  mapping-symbol ``.text`` anchor attribution and DWARF ``low_pc`` attribution
  for global/weak symbols, plus Rebrew format-3 ``.cpp`` skeleton scaffolding.
- Itanium C++ ABI RTTI (``_ZTI*`` single, multiple, and virtual inheritance
  with base offsets), vtables (``_ZTV*`` slot tables), demangled ``.symtab``
  method inventories, and C++ ``.h`` class header scaffolding.
- Qt 4 ``QMetaObject`` (``*16staticMetaObjectE``) decoding (superclass,
  revision, signals, slots, properties, enums, and classinfo).
- DWARF ``.debug_info`` compile-unit, struct layout (with exact byte offsets),
  and subprogram range extraction, plus C header emission.

Pure format library: no imports of CLI commands, compile paths, or metadata
stores (see ``src/rebrew/formats/AGENTS.md``).
"""

from __future__ import annotations

import bisect
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
lazy from collections.abc import Callable
lazy from functools import lru_cache, partial
lazy from itertools import batched
lazy from pathlib import Path

lazy from elftools.dwarf.die import DIE
lazy from elftools.dwarf.dwarf_expr import DWARFExprParser
lazy from elftools.elf.elffile import ELFFile

lazy from rebrew.formats.binary_loader import lief

# ---------------------------------------------------------------------------
# LIEF-backed ELF memory & symbol index
# ---------------------------------------------------------------------------


def _sym_name(raw: str | bytes | None) -> str:
    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw


class ELFImage:
    """Fast VA-to-bytes reader and symbol/relocation index over a LIEF ELF binary."""

    def __init__(self, path: Path) -> None:
        self.path = path
        parsed = lief.ELF.parse(str(path))
        if parsed is None:
            msg = f"not a valid ELF binary: {path}"
            raise ValueError(msg)
        self.elf: lief.ELF.Binary = parsed
        self.little_endian = self.elf.header.identity_data == lief.ELF.Header.ELF_DATA.LSB
        self.is_64 = self.elf.header.identity_class == lief.ELF.Header.CLASS.ELF64
        self.ptr_size = 8 if self.is_64 else 4
        endian = "<" if self.little_endian else ">"
        self.ptr_fmt = endian + ("Q" if self.is_64 else "I")
        self.u32_fmt = endian + "I"
        self.i32_fmt = endian + "i"
        self._ptr_struct = struct.Struct(self.ptr_fmt)
        self._u32_struct = struct.Struct(self.u32_fmt)
        self._i32_struct = struct.Struct(self.i32_fmt)
        self.is_arm = self.elf.header.machine_type == lief.ELF.ARCH.ARM

        # Cache PT_LOAD segments for O(1) VA -> bytes reads
        self._segments: list[tuple[int, int, bytes]] = []
        for seg in self.elf.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD:
                content = bytes(seg.content)
                if content:
                    self._segments.append((int(seg.virtual_address), len(content), content))

        # Index .symtab and .dynsym by VA and name
        self.syms_by_va: dict[int, list[str]] = defaultdict(list)
        self.syms_by_name: dict[str, tuple[int, int, str]] = {}
        self._demangled: dict[str, str] = {}
        self._index_symbols()

        # Index dynamic relocations (handles R_ARM_COPY / R_ARM_GLOB_DAT / ABS32)
        self.relocs_by_va: dict[int, str] = {}
        for rel in self.elf.dynamic_relocations:
            rva = int(rel.address)
            sym = rel.symbol
            rname = _sym_name(sym.name) if sym is not None else ""
            if rva and rname:
                self.relocs_by_va[rva] = rname

    def _index_symbols(self) -> None:
        for is_dyn, syms in ((False, self.elf.symtab_symbols), (True, self.elf.dynamic_symbols)):
            for sym in syms:
                name = _sym_name(sym.name)
                if not name:
                    continue
                if name.startswith("_Z") and name not in self._demangled:
                    self._demangled[name] = sym.demangled_name or name
                va = int(sym.value)
                if va == 0:
                    continue
                if self.is_arm and sym.type == lief.ELF.Symbol.TYPE.FUNC:
                    va &= ~1
                    if va == 0:
                        continue
                existing = self.syms_by_name.get(name) if is_dyn else None
                if existing is not None and existing[0] == va:
                    continue
                names = self.syms_by_va[va]
                if name not in names:
                    names.append(name)
                if existing is None:
                    self.syms_by_name[name] = (va, int(sym.size), sym.type.name)

    def demangle(self, name: str) -> str:
        """Return LIEF's demangling of symbol *name*, or *name* when it is not a mangled symbol."""
        return self._demangled.get(name, name)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        """Read *size* bytes starting at virtual address *va*, or None if unmapped."""
        if size <= 0:
            return b""
        for base, seg_len, data in self._segments:
            if base <= va and va + size <= base + seg_len:
                off = va - base
                return data[off : off + size]
        return None

    def _read_scalar(self, va: int, size: int, st: struct.Struct) -> int | None:
        for base, seg_len, data in self._segments:
            if base <= va and va + size <= base + seg_len:
                return st.unpack_from(data, va - base)[0]
        return None

    def read_ptr(self, va: int) -> int | None:
        """Read a pointer-sized unsigned integer at virtual address *va*."""
        return self._read_scalar(va, self.ptr_size, self._ptr_struct)

    def read_u32(self, va: int) -> int | None:
        """Read an unsigned 32-bit integer at virtual address *va*."""
        return self._read_scalar(va, 4, self._u32_struct)

    def _read_u32_row(self, va: int, count: int) -> tuple[int, ...]:
        end = va + count * 4
        for base, seg_len, data in self._segments:
            segment_end = base + seg_len
            if va < segment_end and base < end:
                if base <= va and end <= segment_end:
                    return struct.unpack_from(
                        f"{self._u32_struct.format[0]}{count}I", data, va - base
                    )
                # A partial overlap can provide earlier words before a later
                # segment covers the rest. Preserve the individual lookup order.
                break
        return tuple(self.read_u32(va + i * 4) or 0 for i in range(count))

    def read_i32(self, va: int) -> int | None:
        """Read a signed 32-bit integer at virtual address *va*."""
        return self._read_scalar(va, 4, self._i32_struct)

    def read_cstring(self, va: int, max_len: int = 512) -> str | None:
        """Read a NUL-terminated UTF-8 string at virtual address *va*."""
        for base, seg_len, data in self._segments:
            if base <= va < base + seg_len:
                off = va - base
                end = off + max_len
                terminator = data.find(b"\x00", off, end)
                if terminator != -1:
                    end = terminator
                return data[off:end].decode("utf-8", errors="replace")
        return None

    def resolve_ptr_symbol(self, slot_va: int) -> tuple[int, str | None]:
        """Resolve a pointer at *slot_va* via dynamic relocs, then target value."""
        rname = self.relocs_by_va.get(slot_va)
        if rname is not None:
            tva = self.read_ptr(slot_va) or 0
            return tva, rname
        tva = self.read_ptr(slot_va)
        if tva is None or tva == 0:
            return 0, None
        lookup_va = (tva & ~1) if self.is_arm else tva
        names = self.syms_by_va.get(lookup_va)
        if names:
            return lookup_va, names[0]
        return lookup_va, self.relocs_by_va.get(lookup_va)


# ---------------------------------------------------------------------------
# 1. STT_FILE Translation Unit Grouping & Skeleton Scaffolder
# ---------------------------------------------------------------------------


@dataclass
class TUFunction:
    """Single function attributed to an ELF translation unit."""

    va: int
    size: int
    symbol: str
    demangled: str = ""
    bind: str = ""
    status: str = "UNMATCHED"


@dataclass
class TranslationUnit:
    """Group of functions belonging to one originating source file."""

    file: str
    functions: list[TUFunction] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        """Total byte size across all functions in this TU."""
        return sum(f.size for f in self.functions)

    @property
    def matched_count(self) -> int:
        """Count of EXACT or RELOC matched functions in this TU."""
        return sum(1 for f in self.functions if f.status in ("EXACT", "RELOC"))

    @property
    def matched_bytes(self) -> int:
        """Total matched bytes across EXACT or RELOC functions in this TU."""
        return sum(f.size for f in self.functions if f.status in ("EXACT", "RELOC"))


def extract_tus(
    img: ELFImage,
    rebrew_statuses: dict[int, str] | None = None,
    file_filter: str | None = None,
    demangle: bool = True,
    dwarf_func_tu_map: dict[int, str] | None = None,
) -> list[TranslationUnit]:
    """Group non-zero ``STT_FUNC`` symbols by owning translation unit.

    In GNU ``ld`` ELF ``.symtab``, ``STB_LOCAL`` symbols appear first grouped
    under their ``STT_FILE`` markers, followed by a blank ``STT_FILE ""`` and
    all ``STB_GLOBAL``/``STB_WEAK`` symbols.  On ARM/AArch64 binaries, each
    object's ``STT_FILE`` block also carries ``$t``/``$a``/``$x`` mapping
    symbols at the start of every ``.text`` contribution, allowing exact VA-span
    attribution of global/weak functions back to their originating source file.
    When *dwarf_func_tu_map* (``low_pc -> cu_file``) is supplied, it provides
    exact attribution on any architecture.
    """
    rebrew_statuses = rebrew_statuses or {}
    dwarf_tu_map = dwarf_func_tu_map or {}

    text_sec = img.elf.get_section(".text")
    text_lo = int(text_sec.virtual_address) if text_sec is not None else 0
    text_hi = text_lo + int(text_sec.size) if text_sec is not None else 0

    mapping_anchors: dict[int, str] = {}
    local_funcs: list[tuple[str, int, int, str, str]] = []
    global_funcs: list[tuple[int, int, str, str]] = []

    current_file = ""
    file_type = lief.ELF.Symbol.TYPE.FILE
    function_type = lief.ELF.Symbol.TYPE.FUNC
    for sym in img.elf.symtab_symbols:
        sname = _sym_name(sym.name)
        symbol_type = sym.type
        if symbol_type == file_type:
            current_file = sname
            continue
        va = int(sym.value)
        if img.is_arm and va != 0:
            va &= ~1

        in_text = bool(current_file) and text_lo <= va < text_hi
        if in_text and (sname in ("$t", "$a", "$x") or sname.startswith(("$t.", "$a.", "$x."))):
            mapping_anchors.setdefault(va, current_file)

        if symbol_type != function_type or va == 0:
            continue
        sz = int(sym.size)
        if sz == 0:
            continue
        bind = sym.binding.name
        if current_file:
            if in_text and mapping_anchors:
                mapping_anchors.setdefault(va, current_file)
            local_funcs.append((current_file, va, sz, sname, bind))
        else:
            global_funcs.append((va, sz, sname, bind))

    sorted_anchor_vas = sorted(mapping_anchors)
    tus_map: dict[str, TranslationUnit] = {}
    seen_va: set[tuple[str, int]] = set()
    rx = re.compile(file_filter, re.IGNORECASE) if file_filter else None

    def _add_fn(tu_name: str, va: int, sz: int, sym_name: str, bind: str) -> None:
        if rx and not rx.search(tu_name):
            return
        if (tu_name, va) in seen_va:
            return
        seen_va.add((tu_name, va))
        st = rebrew_statuses.get(va, "UNMATCHED")
        tu = tus_map.get(tu_name)
        if tu is None:
            tu = tus_map[tu_name] = TranslationUnit(file=tu_name)
        tu.functions.append(TUFunction(va=va, size=sz, symbol=sym_name, bind=bind, status=st))

    for tu_name, va, sz, sym_name, bind in local_funcs:
        _add_fn(tu_name, va, sz, sym_name, bind)

    for va, sz, sym_name, bind in global_funcs:
        tu_name = dwarf_tu_map.get(va)
        if tu_name is None and sorted_anchor_vas and text_lo <= va < text_hi:
            idx = bisect.bisect_right(sorted_anchor_vas, va) - 1
            if idx >= 0:
                tu_name = mapping_anchors[sorted_anchor_vas[idx]]
        if not tu_name:
            tu_name = "<global/weak>"
        _add_fn(tu_name, va, sz, sym_name, bind)

    tus = list(tus_map.values())
    if demangle:
        for tu in tus:
            for fn in tu.functions:
                fn.demangled = img.demangle(fn.symbol)
            tu.functions.sort(key=lambda x: x.va)
    else:
        for tu in tus:
            tu.functions.sort(key=lambda x: x.va)
    return tus


def emit_tu_skeletons(tus: list[TranslationUnit], out_dir: Path, module: str = "") -> int:
    """Write per-TU Rebrew format-3 ``.cpp`` skeleton files for unmatched functions."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    prefix = f"{module} " if module else ""
    for tu in tus:
        unmatched = [f for f in tu.functions if f.status not in ("EXACT", "RELOC")]
        if not unmatched:
            continue
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(tu.file).name)
        if not safe.endswith((".c", ".cpp", ".cc")):
            safe += ".cpp"
        out_path = out_dir / safe
        lines = [
            f"/* Auto-scaffolded TU skeleton from STT_FILE '{tu.file}'",
            (
                f" * Total: {len(tu.functions)} funcs ({tu.total_bytes:,} B), "
                f"unmatched: {len(unmatched)} funcs */"
            ),
            "",
        ]
        for fn in unmatched:
            lines.append(f"// ADDRESS: {prefix}0x{fn.va:08x}")
            lines.append(f"// SYMBOL: {fn.symbol}")
            lines.append(f"// DEMANGLED: {fn.demangled}  ({fn.size} B)")
            lines.append("")
        out_path.write_text("\n".join(lines), encoding="utf-8")
        written += 1
    return written


# ---------------------------------------------------------------------------
# 2. Itanium C++ ABI RTTI (_ZTI*), Vtables (_ZTV*), and Class Header Scaffolder
# ---------------------------------------------------------------------------


@dataclass
class BaseClassInfo:
    """Single base-class entry recovered from Itanium ABI RTTI."""

    name: str
    offset: int
    is_virtual: bool = False
    is_public: bool = True


@dataclass
class VtableSlot:
    """Single virtual method slot in an Itanium ABI vtable."""

    index: int
    slot_va: int
    target_va: int
    symbol: str
    demangled: str = ""


@dataclass
class CppClassInfo:
    """Recovered C++ class metadata from RTTI, vtable, and ``.symtab``."""

    name: str
    rtti_va: int = 0
    rtti_kind: str = ""
    bases: list[BaseClassInfo] = field(default_factory=list)
    vtable_va: int = 0
    vtable_size: int = 0
    vtable_slots: list[VtableSlot] = field(default_factory=list)
    methods: list[tuple[int, int, str, str]] = field(default_factory=list)


def _rtti_type_name(img: ELFImage, zti_va: int, zti_sym: str | None) -> str:
    if zti_sym and zti_sym.startswith("_ZTI"):
        dm = img.demangle(zti_sym)
        return dm.removeprefix("typeinfo for ").strip()
    if zti_va != 0:
        zts_ptr = img.read_ptr(zti_va + img.ptr_size)
        if zts_ptr:
            zts = img.read_cstring(zts_ptr)
            if zts:
                zts_sym = f"_ZTS{zts}"
                dm = img.demangle(zts_sym)
                return dm.removeprefix("typeinfo name for ").strip() if dm != zts_sym else zts
    return zti_sym or f"0x{zti_va:08x}"


def extract_classes(img: ELFImage, class_filter: str | None = None) -> list[CppClassInfo]:
    """Extract Itanium C++ ABI RTTI inheritance, vtables, and class methods."""
    rx = re.compile(class_filter, re.IGNORECASE) if class_filter else None

    zti_syms = [
        (n, va, sz)
        for n, (va, sz, _) in img.syms_by_name.items()
        if n.startswith("_ZTI") and va != 0
    ]
    ztv_syms = [
        (n, va, sz)
        for n, (va, sz, _) in img.syms_by_name.items()
        if n.startswith("_ZTV") and va != 0
    ]

    classes: dict[str, CppClassInfo] = {}

    # 1. Parse _ZTI* (__class_type_info / __si_class_type_info / __vmi_class_type_info)
    for sym, va, sz in zti_syms:
        cname = img.demangle(sym).removeprefix("typeinfo for ").strip()
        if rx and not rx.search(cname):
            continue
        info = classes.setdefault(cname, CppClassInfo(name=cname))
        info.rtti_va = va

        ti_vptr_va, ti_vptr_sym = img.resolve_ptr_symbol(va)
        if ti_vptr_sym is None and ti_vptr_va:
            for back in (2 * img.ptr_size, 0):
                names = img.syms_by_va.get(ti_vptr_va - back)
                if names:
                    ti_vptr_sym = names[0]
                    break
        ti_vptr_str = ti_vptr_sym or ""
        if "__si_class_type_info" in ti_vptr_str or sz == 3 * img.ptr_size:
            info.rtti_kind = "single_inheritance"
            base_va, base_sym = img.resolve_ptr_symbol(va + 2 * img.ptr_size)
            if base_va or base_sym:
                bname = _rtti_type_name(img, base_va, base_sym)
                info.bases.append(BaseClassInfo(name=bname, offset=0))
        elif "__vmi_class_type_info" in ti_vptr_str or sz > 3 * img.ptr_size:
            info.rtti_kind = "multiple_inheritance"
            base_count_off = va + 2 * img.ptr_size + 4
            base_count = img.read_u32(base_count_off) or 0
            if 0 < base_count <= 32:
                cursor = va + 2 * img.ptr_size + 8
                for _ in range(base_count):
                    b_va, b_sym = img.resolve_ptr_symbol(cursor)
                    off_flags = img.read_i32(cursor + img.ptr_size) or 0
                    is_virt = bool(off_flags & 0x1)
                    is_pub = bool(off_flags & 0x2)
                    offset = off_flags >> 8
                    bname = _rtti_type_name(img, b_va, b_sym)
                    info.bases.append(
                        BaseClassInfo(
                            name=bname, offset=offset, is_virtual=is_virt, is_public=is_pub
                        )
                    )
                    cursor += 2 * img.ptr_size
        else:
            info.rtti_kind = "leaf_or_root"

    # 2. Parse _ZTV* ([0]=offset_to_top, [1]=rtti_ptr, [2..]=virtual slots)
    for sym, va, sz in ztv_syms:
        cname = img.demangle(sym).removeprefix("vtable for ").strip()
        if rx and not rx.search(cname):
            continue
        info = classes.setdefault(cname, CppClassInfo(name=cname))
        info.vtable_va = va
        info.vtable_size = sz
        n_words = sz // img.ptr_size
        for idx in range(2, n_words):
            slot_va = va + idx * img.ptr_size
            t_va, t_sym = img.resolve_ptr_symbol(slot_va)
            if t_sym and t_sym.startswith("_ZTI"):
                break
            if t_sym is None and (img.read_i32(slot_va) or 0) < 0:
                break
            if t_va == 0 and t_sym is None:
                continue
            label = t_sym or f"sub_{t_va:08x}"
            info.vtable_slots.append(
                VtableSlot(
                    index=idx - 2,
                    slot_va=slot_va,
                    target_va=t_va,
                    symbol=label,
                    demangled=img.demangle(label),
                )
            )

    # 3. Attach member functions from .symtab for matched classes
    if classes:
        function_type = lief.ELF.Symbol.TYPE.FUNC
        va_mask = ~1 if img.is_arm else ~0
        for sym in img.elf.symtab_symbols:
            sym_name = _sym_name(sym.name)
            if not sym_name.startswith("_Z") or sym.type != function_type:
                continue
            sz = int(sym.size)
            if sz <= 0:
                continue
            dm = img.demangle(sym_name)
            paren = dm.find("(")
            head = dm[:paren] if paren != -1 else dm
            if " " in head:
                head = head.rsplit(" ", 1)[-1]
            if "::" not in head:
                continue
            owner = head.rsplit("::", 1)[0]
            info = classes.get(owner)
            if info is not None:
                va = int(sym.value) & va_mask
                info.methods.append((va, sz, sym_name, dm))
        for info in classes.values():
            info.methods.sort(key=lambda x: x[0])

    return sorted(classes.values(), key=lambda c: c.name)


# ---------------------------------------------------------------------------
# 3. Qt 4 QMetaObject (staticMetaObject) Parser
# ---------------------------------------------------------------------------


@dataclass
class QtMethodMeta:
    """Single signal, slot, or invokable method in a Qt 4 ``QMetaObject``."""

    kind: str
    signature: str
    parameters: str
    return_type: str
    tag: str
    flags: int


@dataclass
class QtPropertyMeta:
    """Single ``Q_PROPERTY`` entry in a Qt 4 ``QMetaObject``."""

    name: str
    type_name: str
    flags: int


@dataclass
class QtEnumMeta:
    """Single ``Q_ENUMS`` / ``Q_FLAGS`` entry in a Qt 4 ``QMetaObject``."""

    name: str
    flags: int
    values: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class QtMetaObjectInfo:
    """Decoded Qt 4 ``QMetaObject`` structure (revisions 1..6)."""

    symbol: str
    va: int
    class_name: str
    super_class: str
    revision: int
    classinfo: list[tuple[str, str]] = field(default_factory=list)
    methods: list[QtMethodMeta] = field(default_factory=list)
    properties: list[QtPropertyMeta] = field(default_factory=list)
    enums: list[QtEnumMeta] = field(default_factory=list)


def _qt4_str(img: ELFImage, stringdata_va: int, offset: int) -> str:
    return img.read_cstring(stringdata_va + offset) or ""


def extract_qt4_metaobjects(
    img: ELFImage, class_filter: str | None = None
) -> list[QtMetaObjectInfo]:
    """Parse Qt 4 ``QMetaObject`` structs (``*16staticMetaObjectE``)."""
    rx = re.compile(class_filter, re.IGNORECASE) if class_filter else None
    meta_syms = [
        (n, va, sz)
        for n, (va, sz, _) in img.syms_by_name.items()
        if n.endswith("16staticMetaObjectE") and va != 0
    ]
    results: list[QtMetaObjectInfo] = []

    for sym, va, _ in sorted(meta_syms, key=lambda x: x[0]):
        super_va, super_sym = img.resolve_ptr_symbol(va)
        stringdata_va = img.read_ptr(va + img.ptr_size) or 0
        data_va = img.read_ptr(va + 2 * img.ptr_size) or 0
        if stringdata_va == 0 or data_va == 0:
            continue

        rev = img.read_u32(data_va)
        if rev is None or not (1 <= rev <= 6):
            continue
        classname_idx = img.read_u32(data_va + 4) or 0
        class_name = _qt4_str(img, stringdata_va, classname_idx)
        if not class_name:
            class_name = img.demangle(sym).removesuffix("::staticMetaObject")
        if rx and not rx.search(class_name):
            continue

        super_name = ""
        if super_sym:
            super_name = img.demangle(super_sym).removesuffix("::staticMetaObject")
        elif super_va:
            super_name = f"0x{super_va:08x}"

        ci_count, ci_off, m_count, m_off, p_count, p_off, e_count, e_off = img._read_u32_row(
            data_va + 8, 8
        )

        # Methods share parameter, return type, and tag offsets in this table.
        read_string = partial(_qt4_str, img, stringdata_va)
        if m_count + p_count > 4:
            read_string = lru_cache(maxsize=256)(read_string)

        info = QtMetaObjectInfo(
            symbol=sym,
            va=va,
            class_name=class_name,
            super_class=super_name,
            revision=rev,
        )

        if 0 < ci_count <= 256 and ci_off > 0:
            words = iter(img._read_u32_row(data_va + ci_off * 4, ci_count * 2))
            for k_idx, v_idx in zip(words, words, strict=True):
                info.classinfo.append(
                    (_qt4_str(img, stringdata_va, k_idx), _qt4_str(img, stringdata_va, v_idx))
                )

        if 0 < m_count <= 2048 and m_off > 0:
            method_words = img._read_u32_row(data_va + m_off * 4, m_count * 5)
            for sig_i, prm_i, ret_i, tag_i, flg in batched(method_words, 5, strict=True):
                mtype = flg & 0x0C
                kind = "signal" if mtype == 0x04 else ("slot" if mtype == 0x08 else "method")
                info.methods.append(
                    QtMethodMeta(
                        kind=kind,
                        signature=_qt4_str(img, stringdata_va, sig_i),
                        parameters=read_string(prm_i),
                        return_type=read_string(ret_i),
                        tag=read_string(tag_i),
                        flags=flg,
                    )
                )

        if 0 < p_count <= 512 and p_off > 0:
            property_words = img._read_u32_row(data_va + p_off * 4, p_count * 3)
            for nm_i, tp_i, flg in batched(property_words, 3, strict=True):
                info.properties.append(
                    QtPropertyMeta(
                        name=_qt4_str(img, stringdata_va, nm_i),
                        type_name=read_string(tp_i),
                        flags=flg,
                    )
                )

        if e_count <= 256 and e_off > 0:
            for i in range(e_count):
                base = data_va + (e_off + 4 * i) * 4
                nm_i, flg, cnt, d_off = img._read_u32_row(base, 4)
                vals: list[tuple[str, int]] = []
                if 0 < cnt <= 512 and d_off > 0:
                    words = iter(img._read_u32_row(data_va + d_off * 4, cnt * 2))
                    for ek_i, ev in zip(words, words, strict=True):
                        if ev >= 1 << 31:
                            ev -= 1 << 32
                        vals.append((_qt4_str(img, stringdata_va, ek_i), ev))
                info.enums.append(
                    QtEnumMeta(name=_qt4_str(img, stringdata_va, nm_i), flags=flg, values=vals)
                )

        results.append(info)

    results.sort(key=lambda m: m.class_name)
    return results


def emit_class_headers(
    classes: list[CppClassInfo],
    out_dir: Path,
    qt_metas: dict[str, QtMetaObjectInfo] | None = None,
) -> int:
    """Scaffold C++ ``.h`` class headers with RTTI, Qt 4 meta, vtables, and methods."""
    out_dir.mkdir(parents=True, exist_ok=True)
    qt_metas = qt_metas or {}
    written = 0
    for cls in classes:
        safe = re.sub(r"[^A-Za-z0-9_]+", "_", cls.name).strip("_")
        if not safe:
            continue
        guard = f"ELF_CPP_CLASS_{safe.upper()}_H"
        base_clause = ""
        if cls.bases:
            parts = []
            for b in cls.bases:
                vis = "public" if b.is_public else "private"
                virt = "virtual " if b.is_virtual else ""
                parts.append(f"{virt}{vis} {b.name} /* +0x{b.offset:x} */")
            base_clause = " : " + ", ".join(parts)

        lines = [
            f"#ifndef {guard}",
            f"#define {guard}",
            "",
            f"// Auto-scaffolded from ELF RTTI (_ZTI @ 0x{cls.rtti_va:08x}) & vtable (_ZTV @ 0x{cls.vtable_va:08x})",
            f"class {cls.name}{base_clause} {{",
        ]
        qm = qt_metas.get(cls.name)
        if qm is not None:
            lines.append(
                f"    // Q_OBJECT (Qt4 QMetaObject rev={qm.revision} @ 0x{qm.va:08x}, super={qm.super_class or '<root>'})"
            )
            for prop in qm.properties:
                lines.append(
                    f"    // Q_PROPERTY({prop.type_name} {prop.name})  /* flags=0x{prop.flags:x} */"
                )
            for en in qm.enums:
                vals = ", ".join(f"{k} = {v}" for k, v in en.values)
                lines.append(f"    // enum {en.name} {{ {vals} }};")
        lines.append("public:")
        if qm is not None:
            sigs = [m for m in qm.methods if m.kind == "signal"]
            slots = [m for m in qm.methods if m.kind == "slot"]
            if sigs:
                lines.append("    // --- Qt4 signals (staticMetaObject) ---")
                for s in sigs:
                    lines.append(f"    //   signal: {s.signature}")
                lines.append("")
            if slots:
                lines.append("    // --- Qt4 slots (staticMetaObject) ---")
                for s in slots:
                    lines.append(f"    //   slot:   {s.signature}")
                lines.append("")
        if cls.vtable_slots:
            lines.append("    // --- Virtual table slots ---")
            for sl in cls.vtable_slots:
                lines.append(f"    // slot[{sl.index:2d}] @ 0x{sl.target_va:08x}: {sl.demangled}")
            lines.append("")
        if cls.methods:
            lines.append("    // --- Discovered methods (.symtab) ---")
            for va, sz, sym, dm in cls.methods:
                lines.append(f"    // 0x{va:08x} ({sz} B) {sym}")
                lines.append(f"    //   {dm};")
        lines.extend(["};", "", f"#endif // {guard}", ""])
        (out_dir / f"{safe}.h").write_text("\n".join(lines), encoding="utf-8")
        written += 1
    return written


# ---------------------------------------------------------------------------
# 4. DWARF .debug_info Extractor
# ---------------------------------------------------------------------------


@dataclass
class DwarfField:
    """Single struct/union member recovered from DWARF ``DW_TAG_member``."""

    name: str
    offset: int | None
    type_str: str


@dataclass
class DwarfStruct:
    """Struct layout recovered from DWARF ``DW_TAG_structure_type``."""

    name: str
    byte_size: int
    fields: list[DwarfField] = field(default_factory=list)


@dataclass
class DwarfFunction:
    """Subprogram address range recovered from DWARF ``DW_TAG_subprogram``."""

    name: str
    low_pc: int
    high_pc: int
    cu_file: str


@dataclass
class DwarfInfo:
    """Aggregated DWARF metadata for an ELF binary."""

    has_dwarf: bool
    cus: list[str] = field(default_factory=list)
    structs: list[DwarfStruct] = field(default_factory=list)
    functions: list[DwarfFunction] = field(default_factory=list)


_DWARF_TYPE_DEPTH_LIMIT = 8


def _die_name(die: DIE) -> str:
    attr = die.attributes.get("DW_AT_name")
    if attr is None:
        return ""
    value = attr.value
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def _die_ref(die: DIE, key: str) -> DIE | None:
    return die.get_DIE_from_attribute(key) if key in die.attributes else None


def _die_type_name(die: DIE | None, depth: int = 0) -> str:
    if die is None or depth > _DWARF_TYPE_DEPTH_LIMIT:
        return "void"
    tag = die.tag
    name = _die_name(die)
    if tag == "DW_TAG_base_type":
        return name or "int"
    if tag == "DW_TAG_structure_type":
        return f"struct {name}" if name else "struct <anon>"
    if tag == "DW_TAG_union_type":
        return f"union {name}" if name else "union <anon>"
    if tag == "DW_TAG_enumeration_type":
        return f"enum {name}" if name else "int"
    if tag == "DW_TAG_subroutine_type":
        return "void (*)(...)"
    if tag == "DW_TAG_typedef" and name:
        return name
    inner = _die_type_name(_die_ref(die, "DW_AT_type"), depth + 1)
    if tag == "DW_TAG_typedef":
        return inner
    if tag == "DW_TAG_pointer_type":
        return f"{inner} *"
    if tag == "DW_TAG_const_type":
        return f"const {inner}"
    if tag == "DW_TAG_volatile_type":
        return f"volatile {inner}"
    if tag == "DW_TAG_array_type":
        return f"{inner}[]"
    return name or "void"


def _member_offset(die: DIE, expression_parser: Callable[[], DWARFExprParser]) -> int | None:
    """Byte offset from ``DW_AT_data_member_location``, or None when absent or not constant."""
    attr = die.attributes.get("DW_AT_data_member_location")
    if attr is None:
        return None
    if isinstance(attr.value, int):
        return attr.value
    ops = expression_parser().parse_expr(attr.value)
    if len(ops) == 1 and ops[0].op_name == "DW_OP_plus_uconst":
        return int(ops[0].args[0])
    return None


def _member_type_name(die: DIE, type_names: dict[tuple[str, int], str]) -> str:
    attr = die.attributes.get("DW_AT_type")
    if attr is None:
        return "void"
    if not isinstance(attr.raw_value, int):
        return _die_type_name(die.get_DIE_from_attribute("DW_AT_type"))
    key = (attr.form, attr.raw_value)
    name = type_names.get(key)
    if name is None:
        name = _die_type_name(die.get_DIE_from_attribute("DW_AT_type"))
        type_names[key] = name
    return name


def _struct_from_die(
    die: DIE,
    expression_parser: Callable[[], DWARFExprParser],
    type_names: dict[tuple[str, int], str],
) -> DwarfStruct:
    st = DwarfStruct(name=_die_name(die), byte_size=die.attributes["DW_AT_byte_size"].value)
    for child in die.iter_children():
        # Static data members carry DW_AT_external / DW_AT_declaration and no storage here.
        if child.tag != "DW_TAG_member" or {"DW_AT_external", "DW_AT_declaration"} & set(
            child.attributes
        ):
            continue
        st.fields.append(
            DwarfField(
                name=_die_name(child) or "<anon>",
                offset=_member_offset(child, expression_parser),
                type_str=_member_type_name(child, type_names),
            )
        )
    return st


def _function_from_die(die: DIE, cu_file: str, *, is_arm: bool) -> DwarfFunction | None:
    low = die.attributes["DW_AT_low_pc"].value
    if is_arm:
        low &= ~1
    if low == 0:
        return None
    name = _die_name(die)
    for ref_key in ("DW_AT_specification", "DW_AT_abstract_origin"):
        if name:
            break
        ref = _die_ref(die, ref_key)
        if ref is not None:
            name = _die_name(ref)
    high = 0
    high_attr = die.attributes.get("DW_AT_high_pc")
    if high_attr is not None:
        # DWARF 4+ encodes high_pc as a length unless the form is an address.
        high = high_attr.value if high_attr.form == "DW_FORM_addr" else low + high_attr.value
    return DwarfFunction(name=name or f"sub_{low:08x}", low_pc=low, high_pc=high, cu_file=cu_file)


def extract_dwarf(binary_path: Path, *, is_arm: bool = False) -> DwarfInfo:
    """Extract DWARF CUs, structs, and functions from ``.debug_info`` with pyelftools.

    Raises ``elftools.common.exceptions.ELFError`` or ``DWARFError`` on malformed input.
    """
    cus: list[str] = []
    structs_by_name: dict[str, DwarfStruct] = {}
    functions: list[DwarfFunction] = []
    with binary_path.open("rb") as fh:
        elf = ELFFile(fh)
        if not elf.has_dwarf_info():
            return DwarfInfo(has_dwarf=False)
        for cu in elf.get_dwarf_info().iter_CUs():
            cu_file = _die_name(cu.get_top_DIE()) or "<cu>"
            cus.append(cu_file)
            expression_parser = lru_cache(maxsize=1)(partial(DWARFExprParser, cu.structs))
            # Relative type references are scoped to this compilation unit.
            type_names: dict[tuple[str, int], str] = {}
            for die in cu.iter_DIEs():
                attrs = die.attributes
                if (
                    die.tag == "DW_TAG_structure_type"
                    and "DW_AT_name" in attrs
                    and "DW_AT_byte_size" in attrs
                    and _die_name(die) not in structs_by_name
                ):
                    if die.cu is cu:
                        st = _struct_from_die(die, expression_parser, type_names)
                    else:
                        # Imported supplementary DIEs use their own formats and offsets.
                        imported_parser = lru_cache(maxsize=1)(
                            partial(DWARFExprParser, die.cu.structs)
                        )
                        st = _struct_from_die(die, imported_parser, {})
                    structs_by_name[st.name] = st
                elif die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in attrs:
                    fn = _function_from_die(die, cu_file, is_arm=is_arm)
                    if fn is not None:
                        functions.append(fn)

    return DwarfInfo(
        has_dwarf=bool(cus),
        cus=cus,
        structs=sorted(structs_by_name.values(), key=lambda s: s.name),
        functions=sorted(functions, key=lambda f: f.low_pc),
    )


_DWARF_SMALL_OFFSET_LABELS = tuple(f"0x{offset:02x}" for offset in range(128))


def emit_dwarf_header(dw: DwarfInfo, out_path: Path) -> int:
    """Write a C header containing all extracted DWARF struct layouts."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "/* Auto-extracted DWARF struct definitions */",
        "#ifndef ELF_DWARF_TYPES_H",
        "#define ELF_DWARF_TYPES_H",
        "#include <stdint.h>",
        "",
    ]
    offsets = _DWARF_SMALL_OFFSET_LABELS
    small_offset_limit = len(offsets)
    for st in dw.structs:
        lines.append(f"/* sizeof(struct {st.name}) == {st.byte_size} (0x{st.byte_size:x}) */")
        lines.append(f"struct {st.name} {{")
        for fld in st.fields:
            value = fld.offset
            if value is None:
                offset = "?"
            elif 0 <= value < small_offset_limit:
                offset = offsets[value]
            else:
                offset = f"0x{value:02x}"
            lines.append(f"    /* +{offset} */ {fld.type_str} {fld.name};")
        lines.append("};")
        lines.append("")
    lines.append("#endif /* ELF_DWARF_TYPES_H */")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(dw.structs)
