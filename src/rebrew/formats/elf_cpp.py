"""C++ / Qt 4 / DWARF metadata extraction for unstripped ELF binaries.

Extracts structural metadata from unstripped (or partially DWARF-annotated) ELF
executables and shared objects using LIEF, ``c++filt``, and ``readelf``:

- ``STT_FILE`` translation-unit grouping with ARM/AArch64 ``$t``/``$a``/``$x``
  mapping-symbol ``.text`` anchor attribution and DWARF ``low_pc`` attribution
  for global/weak symbols, plus Rebrew format-3 ``.cpp`` skeleton scaffolding.
- Itanium C++ ABI RTTI (``_ZTI*`` single, multiple, and virtual inheritance
  with base offsets), vtables (``_ZTV*`` slot tables), demangled ``.symtab``
  method inventories, and C++ ``.h`` class header scaffolding.
- Qt 4 ``QMetaObject`` (``*16staticMetaObjectE``) decoding (superclass,
  revision, signals, slots, properties, enums, and classinfo).
- DWARF ``.debug_info`` compile-unit, struct layout (with exact byte offsets),
  and subprogram range extraction via ``readelf --debug-dump=info``, plus C
  header emission.

Pure format library: no imports of CLI commands, compile paths, or metadata
stores (see ``src/rebrew/formats/AGENTS.md``).
"""

from __future__ import annotations

import bisect
import re
import shutil
import struct
import subprocess
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import lief

ProcessRunner = Callable[..., subprocess.CompletedProcess[str]]

# ---------------------------------------------------------------------------
# Demangling helper
# ---------------------------------------------------------------------------

_DEMANGLER_CACHE: str | None = None


def _find_demangler() -> str | None:
    global _DEMANGLER_CACHE
    if _DEMANGLER_CACHE is not None:
        return _DEMANGLER_CACHE or None
    for cand in ("c++filt", "arm-none-eabi-c++filt", "llvm-cxxfilt"):
        found = shutil.which(cand)
        if found:
            _DEMANGLER_CACHE = found
            return found
    _DEMANGLER_CACHE = ""
    return None


def demangle_batch(names: list[str]) -> dict[str, str]:
    """Batch-demangle Itanium C++ symbol names via ``c++filt``."""
    unique = [n for n in dict.fromkeys(names) if n]
    if not unique:
        return {}
    demangler = _find_demangler()
    if demangler is None:
        return {n: n for n in unique}
    result: dict[str, str] = {}
    chunk_size = 4000
    for i in range(0, len(unique), chunk_size):
        chunk = unique[i : i + chunk_size]
        proc = subprocess.run(
            [demangler],
            input="\n".join(chunk) + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            result.update({n: n for n in chunk})
            continue
        lines = proc.stdout.splitlines()
        result.update(dict(zip(chunk, lines, strict=False)))
        result.update({src: src for src in chunk[len(lines) :]})
    return result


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
                va = int(sym.value)
                sz = int(sym.size)
                st_type = sym.type.name
                if self.is_arm and sym.type == lief.ELF.Symbol.TYPE.FUNC and va != 0:
                    va &= ~1
                if va != 0:
                    if name not in self.syms_by_va[va]:
                        self.syms_by_va[va].append(name)
                    if not is_dyn or name not in self.syms_by_name:
                        self.syms_by_name[name] = (va, sz, st_type)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        """Read *size* bytes starting at virtual address *va*, or None if unmapped."""
        if size <= 0:
            return b""
        for base, seg_len, data in self._segments:
            if base <= va and va + size <= base + seg_len:
                off = va - base
                return data[off : off + size]
        return None

    def read_ptr(self, va: int) -> int | None:
        """Read a pointer-sized unsigned integer at virtual address *va*."""
        raw = self.read_bytes(va, self.ptr_size)
        if raw is None:
            return None
        return int(struct.unpack(self.ptr_fmt, raw)[0])

    def read_u32(self, va: int) -> int | None:
        """Read an unsigned 32-bit integer at virtual address *va*."""
        raw = self.read_bytes(va, 4)
        if raw is None:
            return None
        return int(struct.unpack(self.u32_fmt, raw)[0])

    def read_i32(self, va: int) -> int | None:
        """Read a signed 32-bit integer at virtual address *va*."""
        raw = self.read_bytes(va, 4)
        if raw is None:
            return None
        return int(struct.unpack(self.i32_fmt, raw)[0])

    def read_cstring(self, va: int, max_len: int = 512) -> str | None:
        """Read a NUL-terminated UTF-8 string at virtual address *va*."""
        for base, seg_len, data in self._segments:
            if base <= va < base + seg_len:
                off = va - base
                end = data.find(b"\x00", off, min(seg_len, off + max_len))
                if end == -1:
                    end = min(seg_len, off + max_len)
                return data[off:end].decode("utf-8", errors="replace")
        return None

    def resolve_ptr_symbol(self, slot_va: int) -> tuple[int, str | None]:
        """Resolve a pointer at *slot_va* via dynamic relocs, then target value."""
        if slot_va in self.relocs_by_va:
            rname = self.relocs_by_va[slot_va]
            tva = self.read_ptr(slot_va) or 0
            return tva, rname
        tva = self.read_ptr(slot_va)
        if tva is None or tva == 0:
            return 0, None
        lookup_va = (tva & ~1) if self.is_arm else tva
        names = self.syms_by_va.get(lookup_va)
        if names:
            return lookup_va, names[0]
        if lookup_va in self.relocs_by_va:
            return lookup_va, self.relocs_by_va[lookup_va]
        return lookup_va, None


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
    for sym in img.elf.symtab_symbols:
        sname = _sym_name(sym.name)
        if sym.type == lief.ELF.Symbol.TYPE.FILE:
            current_file = sname
            continue
        va = int(sym.value)
        sz = int(sym.size)
        bind = sym.binding.name
        if img.is_arm and va != 0:
            va &= ~1

        if current_file:
            if text_lo <= va < text_hi and (
                sname in ("$t", "$a", "$x") or sname.startswith(("$t.", "$a.", "$x."))
            ):
                mapping_anchors.setdefault(va, current_file)
            if sym.type == lief.ELF.Symbol.TYPE.FUNC and va != 0 and sz != 0:
                if text_lo <= va < text_hi and mapping_anchors:
                    mapping_anchors.setdefault(va, current_file)
                local_funcs.append((current_file, va, sz, sname, bind))
        elif sym.type == lief.ELF.Symbol.TYPE.FUNC and va != 0 and sz != 0:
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
        tu = tus_map.setdefault(tu_name, TranslationUnit(file=tu_name))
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
        all_names = [fn.symbol for tu in tus for fn in tu.functions]
        dm = demangle_batch(all_names)
        for tu in tus:
            for fn in tu.functions:
                fn.demangled = dm.get(fn.symbol, fn.symbol)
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
        dm = demangle_batch([zti_sym]).get(zti_sym, zti_sym)
        return dm.removeprefix("typeinfo for ").strip()
    if zti_va != 0:
        zts_ptr = img.read_ptr(zti_va + img.ptr_size)
        if zts_ptr:
            zts = img.read_cstring(zts_ptr)
            if zts:
                dm = demangle_batch([f"_ZTS{zts}"]).get(f"_ZTS{zts}", zts)
                return dm.removeprefix("typeinfo name for ").strip()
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

    dm_map = demangle_batch([n for n, _, _ in zti_syms] + [n for n, _, _ in ztv_syms])
    classes: dict[str, CppClassInfo] = {}

    # 1. Parse _ZTI* (__class_type_info / __si_class_type_info / __vmi_class_type_info)
    for sym, va, sz in zti_syms:
        cname = dm_map.get(sym, sym).removeprefix("typeinfo for ").strip()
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
    slot_syms_to_demangle: list[str] = []
    for sym, va, sz in ztv_syms:
        cname = dm_map.get(sym, sym).removeprefix("vtable for ").strip()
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
            raw_word = img.read_i32(slot_va)
            if raw_word is not None and raw_word < 0 and t_sym is None:
                break
            if t_va == 0 and t_sym is None:
                continue
            label = t_sym or f"sub_{t_va:08x}"
            slot_syms_to_demangle.append(label)
            info.vtable_slots.append(
                VtableSlot(index=idx - 2, slot_va=slot_va, target_va=t_va, symbol=label)
            )

    slot_dm = demangle_batch(slot_syms_to_demangle)
    for info in classes.values():
        for sl in info.vtable_slots:
            sl.demangled = slot_dm.get(sl.symbol, sl.symbol)

    # 3. Attach member functions from .symtab for matched classes
    if classes:
        cand_funcs: list[tuple[int, int, str]] = []
        for sym in img.elf.symtab_symbols:
            sname = _sym_name(sym.name)
            if sym.type == lief.ELF.Symbol.TYPE.FUNC and sym.size > 0 and sname.startswith("_Z"):
                va = int(sym.value) & (~1 if img.is_arm else ~0)
                cand_funcs.append((va, int(sym.size), sname))
        func_dm = demangle_batch([n for _, _, n in cand_funcs])
        for va, sz, sym_name in cand_funcs:
            dm = func_dm.get(sym_name, sym_name)
            paren = dm.find("(")
            head = dm[:paren] if paren != -1 else dm
            if " " in head:
                head = head.rsplit(" ", 1)[-1]
            if "::" not in head:
                continue
            owner = head.rsplit("::", 1)[0]
            if owner in classes:
                classes[owner].methods.append((va, sz, sym_name, dm))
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
    dm_map = demangle_batch([n for n, _, _ in meta_syms])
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
            class_name = dm_map.get(sym, sym).removesuffix("::staticMetaObject")
        if rx and not rx.search(class_name):
            continue

        super_name = ""
        if super_sym:
            sdm = demangle_batch([super_sym]).get(super_sym, super_sym)
            super_name = sdm.removesuffix("::staticMetaObject")
        elif super_va:
            super_name = f"0x{super_va:08x}"

        ci_count = img.read_u32(data_va + 8) or 0
        ci_off = img.read_u32(data_va + 12) or 0
        m_count = img.read_u32(data_va + 16) or 0
        m_off = img.read_u32(data_va + 20) or 0
        p_count = img.read_u32(data_va + 24) or 0
        p_off = img.read_u32(data_va + 28) or 0
        e_count = img.read_u32(data_va + 32) or 0
        e_off = img.read_u32(data_va + 36) or 0

        info = QtMetaObjectInfo(
            symbol=sym,
            va=va,
            class_name=class_name,
            super_class=super_name,
            revision=rev,
        )

        if ci_count <= 256 and ci_off > 0:
            for i in range(ci_count):
                k_idx = img.read_u32(data_va + (ci_off + 2 * i) * 4) or 0
                v_idx = img.read_u32(data_va + (ci_off + 2 * i + 1) * 4) or 0
                info.classinfo.append(
                    (_qt4_str(img, stringdata_va, k_idx), _qt4_str(img, stringdata_va, v_idx))
                )

        if m_count <= 2048 and m_off > 0:
            for i in range(m_count):
                base = data_va + (m_off + 5 * i) * 4
                sig_i = img.read_u32(base) or 0
                prm_i = img.read_u32(base + 4) or 0
                ret_i = img.read_u32(base + 8) or 0
                tag_i = img.read_u32(base + 12) or 0
                flg = img.read_u32(base + 16) or 0
                mtype = flg & 0x0C
                kind = "signal" if mtype == 0x04 else ("slot" if mtype == 0x08 else "method")
                info.methods.append(
                    QtMethodMeta(
                        kind=kind,
                        signature=_qt4_str(img, stringdata_va, sig_i),
                        parameters=_qt4_str(img, stringdata_va, prm_i),
                        return_type=_qt4_str(img, stringdata_va, ret_i),
                        tag=_qt4_str(img, stringdata_va, tag_i),
                        flags=flg,
                    )
                )

        if p_count <= 512 and p_off > 0:
            for i in range(p_count):
                base = data_va + (p_off + 3 * i) * 4
                nm_i = img.read_u32(base) or 0
                tp_i = img.read_u32(base + 4) or 0
                flg = img.read_u32(base + 8) or 0
                info.properties.append(
                    QtPropertyMeta(
                        name=_qt4_str(img, stringdata_va, nm_i),
                        type_name=_qt4_str(img, stringdata_va, tp_i),
                        flags=flg,
                    )
                )

        if e_count <= 256 and e_off > 0:
            for i in range(e_count):
                base = data_va + (e_off + 4 * i) * 4
                nm_i = img.read_u32(base) or 0
                flg = img.read_u32(base + 4) or 0
                cnt = img.read_u32(base + 8) or 0
                d_off = img.read_u32(base + 12) or 0
                vals: list[tuple[str, int]] = []
                if cnt <= 512 and d_off > 0:
                    for j in range(cnt):
                        eb = data_va + (d_off + 2 * j) * 4
                        ek_i = img.read_u32(eb) or 0
                        ev = img.read_i32(eb + 4) or 0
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
        guard = f"REBREW_SCAFFOLD_{safe.upper()}_H"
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
# 4. DWARF .debug_info Extractor (via readelf --debug-dump=info)
# ---------------------------------------------------------------------------


@dataclass
class DwarfField:
    """Single struct/union member recovered from DWARF ``DW_TAG_member``."""

    name: str
    offset: int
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


_DIE_HDR_RX = re.compile(
    r"^\s*<([0-9a-fA-F]+)><([0-9a-fA-F]+)>:\s+Abbrev Number:\s+\d+\s+\((\w+)\)"
)
_ATTR_RX = re.compile(r"^\s*<[0-9a-fA-F]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")
_PAREN_PREFIX_RX = re.compile(r"^(?:\([^)]*\)\s*:?\s*)+")
_REF_VAL_RX = re.compile(r"<0x([0-9a-fA-F]+)>")
_HEX_OR_DEC_RX = re.compile(r"(0x[0-9a-fA-F]+|\d+)")


def _strip_readelf_prefix(raw: str) -> str:
    return _PAREN_PREFIX_RX.sub("", raw.strip()).strip()


def _parse_int_val(raw: str) -> int | None:
    cleaned = _strip_readelf_prefix(raw)
    m = _HEX_OR_DEC_RX.search(cleaned)
    if not m:
        return None
    tok = m.group(1)
    return int(tok, 16) if tok.startswith("0x") else int(tok, 10)


def _parse_str_val(raw: str) -> str:
    return _strip_readelf_prefix(raw)


def _resolve_readelf_type(
    ref_off: int | None,
    dies_by_off: dict[int, tuple[str, dict[str, str]]],
    depth: int = 0,
) -> str:
    if ref_off is None or depth > 8:
        return "void"
    entry = dies_by_off.get(ref_off)
    if entry is None:
        return "void"
    tag, attrs = entry
    name = _parse_str_val(attrs["DW_AT_name"]) if "DW_AT_name" in attrs else ""
    next_ref: int | None = None
    if "DW_AT_type" in attrs:
        rm = _REF_VAL_RX.search(attrs["DW_AT_type"])
        if rm:
            next_ref = int(rm.group(1), 16)

    if tag == "DW_TAG_base_type":
        return name or "int"
    if tag == "DW_TAG_typedef":
        return name or _resolve_readelf_type(next_ref, dies_by_off, depth + 1)
    if tag == "DW_TAG_pointer_type":
        return f"{_resolve_readelf_type(next_ref, dies_by_off, depth + 1)} *"
    if tag == "DW_TAG_const_type":
        return f"const {_resolve_readelf_type(next_ref, dies_by_off, depth + 1)}"
    if tag == "DW_TAG_volatile_type":
        return f"volatile {_resolve_readelf_type(next_ref, dies_by_off, depth + 1)}"
    if tag == "DW_TAG_structure_type":
        return f"struct {name}" if name else "struct <anon>"
    if tag == "DW_TAG_union_type":
        return f"union {name}" if name else "union <anon>"
    if tag == "DW_TAG_enumeration_type":
        return f"enum {name}" if name else "int"
    if tag == "DW_TAG_array_type":
        return f"{_resolve_readelf_type(next_ref, dies_by_off, depth + 1)}[]"
    if tag == "DW_TAG_subroutine_type":
        return "void (*)(...)"
    return name or "void"


def extract_dwarf(
    binary_path: Path,
    *,
    is_arm: bool = False,
    runner: ProcessRunner | None = None,
) -> DwarfInfo:
    """Extract DWARF CUs, structs, and functions via ``readelf --debug-dump=info``."""
    readelf = shutil.which("readelf") or shutil.which("arm-none-eabi-readelf")
    if readelf is None:
        return DwarfInfo(has_dwarf=False)

    run = runner or subprocess.run
    proc = run(
        [readelf, "-W", "--debug-dump=info", str(binary_path)],
        timeout=60,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or "DW_TAG_compile_unit" not in proc.stdout:
        return DwarfInfo(has_dwarf=False)

    # Parse flat list of (depth, offset, tag, attrs)
    dies: list[tuple[int, int, str, dict[str, str]]] = []
    dies_by_off: dict[int, tuple[str, dict[str, str]]] = {}
    cur_attrs: dict[str, str] | None = None

    for line in proc.stdout.splitlines():
        hm = _DIE_HDR_RX.match(line)
        if hm:
            depth = int(hm.group(1), 16)
            off = int(hm.group(2), 16)
            tag = hm.group(3)
            cur_attrs = {}
            dies.append((depth, off, tag, cur_attrs))
            dies_by_off[off] = (tag, cur_attrs)
            continue
        if cur_attrs is not None:
            am = _ATTR_RX.match(line)
            if am:
                cur_attrs[am.group(1)] = am.group(2).strip()

    cus: list[str] = []
    structs_by_name: dict[str, DwarfStruct] = {}
    functions: list[DwarfFunction] = []
    cur_cu = ""
    cur_struct: DwarfStruct | None = None
    cur_struct_depth = -1

    for depth, _off, tag, attrs in dies:
        if depth <= cur_struct_depth:
            cur_struct = None
            cur_struct_depth = -1

        if tag == "DW_TAG_compile_unit":
            cur_cu = _parse_str_val(attrs["DW_AT_name"]) if "DW_AT_name" in attrs else "<cu>"
            cus.append(cur_cu)
            continue

        if tag == "DW_TAG_structure_type" and "DW_AT_name" in attrs and "DW_AT_byte_size" in attrs:
            sname = _parse_str_val(attrs["DW_AT_name"])
            bsize = _parse_int_val(attrs["DW_AT_byte_size"]) or 0
            st = DwarfStruct(name=sname, byte_size=bsize)
            cur_struct = st
            cur_struct_depth = depth
            if sname not in structs_by_name:
                structs_by_name[sname] = st
            continue

        if tag == "DW_TAG_member" and cur_struct is not None and depth == cur_struct_depth + 1:
            mname = _parse_str_val(attrs["DW_AT_name"]) if "DW_AT_name" in attrs else "<anon>"
            moff = 0
            if "DW_AT_data_member_location" in attrs:
                moff = _parse_int_val(attrs["DW_AT_data_member_location"]) or 0
            tref: int | None = None
            if "DW_AT_type" in attrs:
                rm = _REF_VAL_RX.search(attrs["DW_AT_type"])
                if rm:
                    tref = int(rm.group(1), 16)
            tstr = _resolve_readelf_type(tref, dies_by_off)
            if cur_struct is structs_by_name.get(cur_struct.name):
                cur_struct.fields.append(DwarfField(name=mname, offset=moff, type_str=tstr))
            continue

        if tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in attrs:
            fname = _parse_str_val(attrs["DW_AT_name"]) if "DW_AT_name" in attrs else ""
            if not fname:
                for ref_key in ("DW_AT_specification", "DW_AT_abstract_origin"):
                    if ref_key in attrs:
                        rm = _REF_VAL_RX.search(attrs[ref_key])
                        if rm:
                            ref_entry = dies_by_off.get(int(rm.group(1), 16))
                            if ref_entry and "DW_AT_name" in ref_entry[1]:
                                fname = _parse_str_val(ref_entry[1]["DW_AT_name"])
                                break
            low = _parse_int_val(attrs["DW_AT_low_pc"]) or 0
            if is_arm and low != 0:
                low &= ~1
            high = 0
            if "DW_AT_high_pc" in attrs:
                hv_raw = attrs["DW_AT_high_pc"]
                hv = _parse_int_val(hv_raw) or 0
                high = hv if hv > low else (low + hv)
            if low != 0:
                functions.append(
                    DwarfFunction(
                        name=fname or f"sub_{low:08x}",
                        low_pc=low,
                        high_pc=high,
                        cu_file=cur_cu,
                    )
                )

    return DwarfInfo(
        has_dwarf=bool(cus),
        cus=cus,
        structs=sorted(structs_by_name.values(), key=lambda s: s.name),
        functions=sorted(functions, key=lambda f: f.low_pc),
    )


def emit_dwarf_header(dw: DwarfInfo, out_path: Path) -> int:
    """Write a C header containing all extracted DWARF struct layouts."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "/* Auto-extracted DWARF struct definitions */",
        "#ifndef REBREW_DWARF_TYPES_H",
        "#define REBREW_DWARF_TYPES_H",
        "#include <stdint.h>",
        "",
    ]
    for st in dw.structs:
        lines.append(f"/* sizeof(struct {st.name}) == {st.byte_size} (0x{st.byte_size:x}) */")
        lines.append(f"struct {st.name} {{")
        for fld in st.fields:
            lines.append(f"    /* +0x{fld.offset:02x} */ {fld.type_str} {fld.name};")
        lines.append("};")
        lines.append("")
    lines.append("#endif /* REBREW_DWARF_TYPES_H */")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(dw.structs)
