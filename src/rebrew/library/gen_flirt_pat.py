"""Generate FLIRT .pat files from COFF .lib and ELF .a archives.

Read archive members and emit patterns for eligible functions. COFF includes
static functions. ELF signatures use public functions. Relocation bytes are
masked as '..'.

MSVC COFF objects (``.lib``) are parsed via LIEF's COFF module; console-era
IDO/MWCC archives (ELF ``.a``) via LIEF's ELF module — ELF objects carry
exact function sizes in the symbol table, so no next-symbol heuristic is
needed.  MIPS relocations mask the whole 4-byte instruction word (the fixup
target field shares the word with the opcode).
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass
from typing import NamedTuple
lazy import bisect
lazy import struct
lazy import threading
lazy from collections.abc import Generator, Iterator
lazy from pathlib import Path
lazy from typing import Any

import typer

lazy from rebrew.cli import console, error_exit, json_print
lazy from rebrew.formats.archives import parse_archive as parse_archive
lazy from rebrew.formats.binary_loader import lief
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    file_lock,
    fold_ident,
    try_parse_int,
)

logger = logging.getLogger(__name__)


#: Per-destination publish locks for :func:`generate_pat` (write vs
#: empty-unlink), created once per distinct ``out_path``.
@dataclass(slots=True)
class _PatPublishLock:
    lock: threading.Lock
    count: int = 0


_PAT_PUBLISH_LOCKS: dict[Path, _PatPublishLock] = {}
_PAT_PUBLISH_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _pat_publish_lock(out_path: Path) -> Generator[None]:
    """Hold the per-destination publish lock for one output path.

    Refcounted: the entry is discarded when the last holder releases, so
    a long-lived process publishing to many destinations does not pin
    one lock per destination forever.
    """
    with _PAT_PUBLISH_LOCKS_GUARD:
        entry = _PAT_PUBLISH_LOCKS.get(out_path)
        if entry is None:
            entry = _PatPublishLock(threading.Lock())
            _PAT_PUBLISH_LOCKS[out_path] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock:
            yield
    finally:
        with _PAT_PUBLISH_LOCKS_GUARD:
            entry.count -= 1
            if entry.count == 0:
                del _PAT_PUBLISH_LOCKS[out_path]


app = typer.Typer(
    help="Generate FLIRT .pat files from COFF .lib and ELF .a archives.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew library signatures source/VC98/Lib/LIBCMT.LIB\n\n"
        "  rebrew library signatures LIBCMT.LIB --output flirt_sigs/libcmt.pat\n\n"
        "  rebrew library signatures libultra.a --output flirt_sigs/libultra.pat\n\n"
        "[dim]Reads COFF .obj or ELF .o members from an ar archive, extracts eligible functions with relocations, and emits FLIRT .pat-format signatures.[/dim]"
    ),
)

#: LIEF's name of the i386 32-bit absolute relocation type.
_I386_DIR32 = "I386_DIR32"


class ObjectFunction(NamedTuple):
    """One function of an object file (:func:`parse_coff_obj`, :func:`parse_elf_obj`)."""

    name: str
    code: bytes
    #: Byte positions in *code* covered by relocations (the full fixup width).
    relocations: set[int]
    #: i386 DIR32 fields that name a symbol of the function's own section (a
    #: jump table's ``$L`` label, a label of the function): field offset in
    #: *code* -> that symbol's offset from the function start.  The field holds
    #: the addend; an unlinked object leaves the address unset, which
    #: :func:`rebrew.binary.cfg_ged.apply_self_relocations` fills in.  Empty for ELF.
    self_relocations: dict[int, int]
    #: Named symbols inside the function that start no function of their own
    #: (offset in *code* -> name): the internal labels of a hand-written
    #: assembly routine, its jump tables.  Empty for ELF.
    labels: dict[int, str]


#: Version of the rule :func:`parse_coff_obj` draws function boundaries by.  1
#: (rebrew 6.56.0 and before): every named symbol of a code section started a
#: function, so assembly labels were functions.  2: :func:`parse_coff_obj`'s
#: docstring.  Rows stored under another version describe other functions.
FUNCTION_BOUNDARIES = 2

#: Instructions after which execution does not continue at the next byte.
_X86_NO_FALLTHROUGH = frozenset(
    {"ret", "retf", "iret", "iretd", "iretq", "jmp", "ljmp", "ud2", "hlt", "int3"}
)


def _i386_function_starts(
    section_idx: int,
    content: bytes,
    candidates: list[tuple[int, bool]],
    relocated: set[int],
    refs: dict[int, tuple[int, int]],
    entries: dict[tuple[int, int], int],
) -> set[int]:
    """Offsets of *candidates* (``(offset, external)``) that start functions.

    *content* is the code of section *section_idx*; *relocated* is every
    byte of it a relocation fixes up; *refs*
    maps each of its DIR32 fields that names a defined symbol to that
    symbol's ``(section index, offset)``; *entries* maps each DIR32 field of
    the object (``(section index, offset)``) that addresses this section to
    the offset it resolves to (the symbol plus the signed addend).  See
    :func:`parse_coff_obj`.
    """
    import capstone

    from rebrew.formats.binary_loader import capstone_handle, parse_branch_immediate

    md_lite = capstone_handle(capstone.CS_ARCH_X86, capstone.CS_MODE_32, detail=False)
    mv = memoryview(content)
    content_len = len(content)
    reached: set[int] = set()
    called: set[int] = set()
    tables_read: set[tuple[int, int]] = set()
    reached_add = reached.add
    called_add = called.add
    no_fallthrough = _X86_NO_FALLTHROUGH
    disasm_lite = md_lite.disasm_lite
    min_ref = min(refs) if refs else 0
    max_ref = max(refs) if refs else -1

    def table(section: int, at: int) -> list[int]:
        """The case offsets of the jump table at *at*: a run of entry fields."""
        cases = []
        while (section, at) in entries and (section, at) not in tables_read:
            tables_read.add((section, at))
            cases.append(entries[section, at])
            at += 4
        return cases

    def descend(start: int) -> None:
        work = [start]
        work_append = work.append
        work_extend = work.extend
        while work:
            at = work.pop()
            chunk = 256
            while 0 <= at < content_len and at not in reached:
                win_end = min(content_len, at + chunk)
                advanced = at
                stopped = False
                for addr, insn_size, mnem, op_str in disasm_lite(mv[at:win_end], at):
                    if addr in reached:
                        stopped = True
                        break
                    reached_add(addr)
                    end = addr + insn_size
                    advanced = end
                    base_mnem = mnem.rsplit(" ", 1)[-1] if " " in mnem else mnem
                    if base_mnem in ("call", "lcall"):
                        if (not relocated or relocated.isdisjoint(range(addr, end))) and (
                            target := parse_branch_immediate(op_str)
                        ) is not None:
                            called_add(target)
                    else:
                        if (
                            (
                                base_mnem[0] == "j"
                                or base_mnem.startswith("loop")
                                or base_mnem == "ljmp"
                            )
                            and (not relocated or relocated.isdisjoint(range(addr, end)))
                            and (target := parse_branch_immediate(op_str)) is not None
                        ):
                            work_append(target)
                        if refs and addr <= max_ref and end > min_ref:
                            for field in range(addr, end):
                                if field in refs and (cases := table(*refs[field])):
                                    work_extend(cases)
                                    if refs[field][0] == section_idx:
                                        reached_add(refs[field][1])
                    if mnem in no_fallthrough:
                        stopped = True
                        break
                if stopped or advanced == at or win_end >= content_len:
                    break
                at = advanced
                if chunk < 4096:
                    chunk *= 4

    starts: set[int] = set()
    for offset, external in sorted(candidates):
        if offset in starts:
            continue
        if external or offset in called or offset not in reached:
            starts.add(offset)
            descend(offset)
    return starts


def _needs_i386_starts(section_syms: list[tuple[Any, str]], external_class: Any) -> bool:
    """True when a code section has a STATIC candidate past its first offset.

    The smallest offset is always a start (nothing precedes it to reach it) and
    every offset with an EXTERNAL symbol is always a start, so sections without
    a later STATIC-only candidate never need disassembly.
    """
    if len(section_syms) <= 1:
        return False
    min_offset = min(sym.value for sym, _ in section_syms)
    external_offsets = {sym.value for sym, _ in section_syms if sym.storage_class == external_class}
    return any(
        sym.value > min_offset and sym.value not in external_offsets for sym, _ in section_syms
    )


def parse_coff_obj(
    obj_data: bytes, *, loaded: tuple[Any, list[Any], list[str]] | None = None
) -> Iterator[ObjectFunction]:
    """Parse a COFF .obj and yield its functions (:class:`ObjectFunction`).

    Uses LIEF for parsing. ``obj_data`` is raw bytes of a COFF .obj file;
    pass *loaded* (the result of :func:`load_coff`) to avoid re-parsing the
    same object when the caller already loaded it.

    A function runs from its symbol to the next function's symbol in the same
    section.  The candidates are the EXTERNAL and STATIC named symbols of a code
    section; on i386 and AMD64 a candidate starts a function when it is
    EXTERNAL, when code of the section calls it, or when no function before it
    reaches it.  Reaching follows each start's code by fall-through and by
    direct ``jmp``/``jcc`` the assembler resolved in place (a branch through a
    relocation goes to another function), and through jump tables: a
    non-call instruction whose DIR32 field names a run of DIR32 fields of the
    same section dispatches through every entry of the run.  An address taken
    by ``push``/``mov`` is not reached.  The symbol type does not count: MSVC's
    hand-written ``memcpy.obj`` marks ``LeadUp1``, ``TrailUp0`` and the other
    internal labels of ``_memcpy`` as functions, and each was its own
    function, cutting ``_memcpy`` to 100 bytes.  A candidate that does not
    start a function stays in :attr:`ObjectFunction.labels` of the function
    holding it.  Known misses: a STATIC function that only follows a
    no-return call (``call _exit``) with nothing between is reached by
    fall-through and becomes a label, unless the section calls it (no such
    case among the 97 objects of the VC98 and MFC libraries this rule
    changes); data in a code section (EXCHSDK.LIB's
    ``rtfpars.obj`` keeps its ``$S`` strings in a ``.text``) is decoded as
    code. If one string decodes into the next, the latter becomes an internal
    label. Other architectures treat each candidate as a function. COMDAT
    sections are scanned separately, like other sections.
    """

    if loaded is None:
        loaded = load_coff(obj_data)
    if loaded is None:
        return
    coff, symbols, names = loaded

    # EXTERNAL alone is not enough: MSVC marks CRT helpers such as _initterm
    # and _parse_cmdline STATIC, so they are absent from the archive symbol
    # index. They are still linked into the target and still need signatures,
    # and code that looks only at EXTERNAL reports them as "not in the library".
    external_class = lief.COFF.Symbol.STORAGE_CLASS.EXTERNAL
    _FUNC_CLASSES = (external_class, lief.COFF.Symbol.STORAGE_CLASS.STATIC)
    # Named symbols of each code section, by section index (names can repeat).
    # STATIC is also the class of section symbols (".text"), which alias the
    # first function; "$" labels are the compiler's own.
    candidates: dict[int, list[tuple[Any, str]]] = {}
    for sym, sym_name in zip(symbols, names, strict=True):
        if (
            sym.storage_class in _FUNC_CLASSES
            and sym.section is not None
            and sym.section.characteristics & 0x20  # IMAGE_SCN_CNT_CODE
            and not sym_name.startswith((".", "$"))
        ):
            candidates.setdefault(sym.section_idx, []).append((sym, sym_name))

    if not candidates:
        return

    i386 = coff.header.machine == lief.PE.Header.MACHINE_TYPES.I386
    needs_starts = (
        {
            sec_idx
            for sec_idx, sec_syms in candidates.items()
            if _needs_i386_starts(sec_syms, external_class)
        }
        if i386
        else set()
    )

    # Each section's relocations, read from LIEF once and sorted by address (stably, so
    # relocations at one address keep the file's order): (address, fixup width, DIR32,
    # target symbol).  Each function then takes its own by bisection instead of walking
    # the whole section, so cutting a section is linear in its relocations and symbols.
    section_relocations: dict[int, list[tuple[int, int, bool, Any]]] = {}
    reloc_type_cache: dict[Any, tuple[int | None, bool]] = {}

    def relocations_of(section_idx: int, section: Any) -> list[tuple[int, int, bool, Any]]:
        known = section_relocations.get(section_idx)
        if known is None:
            rows: list[tuple[int, int, bool, Any]] = []
            for reloc in section.relocations:
                rtype = reloc.type
                cached_rt = reloc_type_cache.get(rtype)
                if cached_rt is None:
                    type_name = str(rtype).rsplit(".", 1)[-1]
                    cached_rt = (_fixup_width(type_name), type_name == _I386_DIR32)
                    reloc_type_cache[rtype] = cached_rt
                width, is_dir32 = cached_rt
                if width is None:
                    width = _sized_fixup_width(reloc)
                rows.append((reloc.address, width, is_dir32, reloc.symbol))
            rows.sort(key=lambda row: row[0])
            section_relocations[section_idx] = rows
            known = rows
        return known

    # Every DIR32 field naming a defined symbol, by the field's section (field offset ->
    # (symbol's section, symbol's offset)) and by the symbol's section ((field section,
    # field offset) -> the offset the field resolves to).  Only built when at least one
    # code section actually needs i386 disassembly for function-start classification.
    dir32_fields: dict[int, dict[int, tuple[int, int]]] = {}
    dir32_entries: dict[int, dict[tuple[int, int], int]] = {}
    section_contents: dict[int, bytes] = {}
    if needs_starts:
        for section_idx, section in enumerate(coff.sections, 1):
            content = bytes(section.content)
            section_contents[section_idx] = content
            for address, _width, is_dir32, target in relocations_of(section_idx, section):
                if (
                    is_dir32
                    and target is not None
                    and target.section_idx > 0
                    and address + 4 <= len(content)
                ):
                    field = content[address : address + 4]
                    addend = int.from_bytes(field, "little", signed=True)
                    dir32_fields.setdefault(section_idx, {})[address] = (
                        target.section_idx,
                        target.value,
                    )
                    dir32_entries.setdefault(target.section_idx, {})[section_idx, address] = (
                        target.value + addend
                    )
    for section_idx, section_syms in candidates.items():
        section = section_syms[0][0].section
        content = section_contents.get(section_idx)
        if content is None:
            content = bytes(section.content)
        relocations = relocations_of(section_idx, section)
        if section_idx not in needs_starts:
            starts = {sym.value for sym, _ in section_syms}
        else:
            relocated: set[int] = set()
            for address, width, _is_dir32, _target in relocations:
                if width == 4:
                    relocated.update((address, address + 1, address + 2, address + 3))
                elif width:
                    relocated.update(range(address, address + width))
            starts = _i386_function_starts(
                section_idx,
                content,
                [(sym.value, sym.storage_class == external_class) for sym, _ in section_syms],
                relocated,
                dir32_fields.get(section_idx, {}),
                dir32_entries.get(section_idx, {}),
            )
        ordered = sorted(starts)
        content_len = len(content)
        ends = dict(zip(ordered, [*ordered[1:], content_len], strict=True))
        # Only classified sections can contain labels between function starts.
        by_value = (
            sorted(((sym.value, name) for sym, name in section_syms), key=lambda row: row[0])
            if section_idx in needs_starts
            else []
        )
        values = [value for value, _ in by_value]
        addresses = [row[0] for row in relocations]
        for sym, sym_name in section_syms:
            func_start = sym.value
            func_end = ends.get(func_start)
            # No size floor: an inline COMDAT can be 3 bytes (mov eax, ecx; ret).
            # Callers apply their own minimum (FLIRT patterns, MIN_BYTES).
            if func_end is None or func_end > content_len or func_end <= func_start:
                continue
            labels = {}
            if by_value:
                inside = by_value[
                    bisect.bisect_right(values, func_start) : bisect.bisect_left(values, func_end)
                ]
                labels = {value - func_start: name for value, name in inside}
            # Relocation byte offsets, expanded to the full fixup width.
            reloc_offsets: set[int] = set()
            self_relocations: dict[int, int] = {}
            first = bisect.bisect_left(addresses, func_start)
            for address, width, is_dir32, target in relocations[
                first : bisect.bisect_left(addresses, func_end, first)
            ]:
                func_rel = address - func_start
                if width == 4:
                    reloc_offsets.update((func_rel, func_rel + 1, func_rel + 2, func_rel + 3))
                elif width:
                    reloc_offsets.update(range(func_rel, func_rel + width))
                if is_dir32 and target is not None and target.section_idx == section_idx:
                    self_relocations[func_rel] = target.value - func_start
            yield ObjectFunction(
                sym_name, content[func_start:func_end], reloc_offsets, self_relocations, labels
            )


def parse_coff_aliases(
    obj_data: bytes, *, loaded: tuple[Any, list[Any], list[str]] | None = None
) -> Iterator[tuple[str, str]]:
    """Yield weak SEARCH_ALIAS names and their targets, including MSVC tcmap objects."""

    if loaded is None:
        loaded = load_coff(obj_data)
    if loaded is None:
        return
    _, symbols, names = loaded
    weak_external = lief.COFF.Symbol.STORAGE_CLASS.WEAK_EXTERNAL
    weak_syms = [
        (sym, name)
        for sym, name in zip(symbols, names, strict=True)
        if sym.storage_class == weak_external
    ]
    if not weak_syms:
        return
    # Weak auxiliary records use raw symbol indices, which count other AUX records.
    by_index: dict[int, str] = {}
    index = 0
    for sym, name in zip(symbols, names, strict=True):
        by_index[index] = name
        index += 1 + len(sym.auxiliary_symbols)
    search_alias = lief.COFF.AuxiliaryWeakExternal.CHARACTERISTICS.SEARCH_ALIAS
    for sym, name in weak_syms:
        for aux in sym.auxiliary_symbols:
            if (
                isinstance(aux, lief.COFF.AuxiliaryWeakExternal)
                and aux.characteristics == search_alias
                and name
                and (target := by_index.get(aux.sym_idx))
            ):
                yield name, target


#: No relocation fixes up more than 8 bytes (the widest is a 64-bit address).
_MAX_RELOC_SPAN = 8


def _reloc_span(size_bits: int) -> int:
    """Bytes masked around an ELF relocation, from LIEF's bit-size.

    LIEF reports a garbage bit-size for some targets — observed on ppc64le
    ``libm`` objects, where the value made ``range(width)`` run for hours
    instead of microseconds.  A bogus size must not turn that loop unbounded.
    Non-integral floats and non-integers are rejected (callers that still
    hold a LIEF field use :func:`try_parse_int` first): ``int(12.9)`` would
    invent a 1-byte mask for a 32-bit field.
    """
    bits = try_parse_int(size_bits)
    if bits is None:
        return 1
    span = max(bits // 8, 1)
    return min(span, _MAX_RELOC_SPAN)


def parse_elf_obj(obj_data: bytes, *, include_local: bool = False) -> Iterator[ObjectFunction]:
    """Parse an ELF .o member (console .a archives) into :class:`ObjectFunction` rows.

    Only external (GLOBAL/WEAK) functions by default, the ones a FLIRT
    signature names; *include_local* adds file-static (LOCAL) functions, which
    are linked into a target all the same (``parse_coff_obj`` takes COFF's
    STATIC class for the same reason).

    ELF objects carry exact function sizes in the symbol table (unlike
    COFF), so each external FUNC symbol's bytes are
    ``section.content[value:value+size]`` — no next-symbol heuristic.  Fixup
    widths come from LIEF's per-type size (reliable for ELF, unlike MSVC6
    COFF).  MIPS relocations mask the whole containing 4-byte instruction
    word: the fixup target field shares the word with the opcode, and the
    object's reloc slots differ from the linked binary's.
    """
    import io

    if len(obj_data) < 20:
        return
    # shortcut: LIEF has no MOS fixup widths, add them before admitting MOS signatures.
    if int.from_bytes(obj_data[18:20], "little" if obj_data[5] == 1 else "big") == 6502:
        return

    elf = lief.ELF.parse(io.BytesIO(obj_data))

    if elf is None:
        return
    if elf.header.machine_type == lief.ELF.ARCH.M68K and any(
        (bits := try_parse_int(getattr(reloc, "size", None))) is None or not 0 < bits <= 512
        for reloc in elf.relocations
    ):
        return  # LIEF does not publish M68K relocation widths yet.

    is_mips = elf.header.machine_type in (lief.ELF.ARCH.MIPS, lief.ELF.ARCH.MIPS_X)
    is_arm = elf.header.machine_type == lief.ELF.ARCH.ARM
    bindings = {lief.ELF.Symbol.BINDING.GLOBAL, lief.ELF.Symbol.BINDING.WEAK}
    if include_local:
        bindings.add(lief.ELF.Symbol.BINDING.LOCAL)

    from bisect import bisect_left

    def _sec_key(sec: Any) -> Any:
        name = getattr(sec, "name", None)
        if name is not None:
            offset = try_parse_int(getattr(sec, "offset", 0))
            size = try_parse_int(getattr(sec, "size", 0))
            if offset is not None and size is not None:
                return (str(name), offset, size)
        return id(sec)

    section_bytes: dict[Any, bytes] = {}
    relocs_raw: dict[Any, list[tuple[int, int]]] = {}
    for reloc in elf.relocations:
        if not reloc.has_section:
            continue
        rsec = reloc.section
        if rsec is None:
            continue
        sec_key = _sec_key(rsec)
        width = 0 if is_mips else _elf_fixup_width(reloc)
        addr = try_parse_int(getattr(reloc, "address", None))
        if addr is None:
            continue
        relocs_raw.setdefault(sec_key, []).append((addr, width))
    relocs_by_sec: dict[Any, tuple[list[int], list[int]]] = {}
    for sec_key, pairs in relocs_raw.items():
        pairs.sort(key=lambda pair: pair[0])
        relocs_by_sec[sec_key] = ([a for a, _ in pairs], [w for _, w in pairs])

    func_type = lief.ELF.Symbol.TYPE.FUNC
    for sym in elf.symbols:
        if sym.type != func_type:
            continue
        if sym.binding not in bindings:
            continue
        section = sym.section
        if section is None or sym.size <= 0:
            continue
        if not (section.flags & 0x4):  # SHF_EXECINSTR
            continue

        sec_key = _sec_key(section)
        content = section_bytes.get(sec_key)
        if content is None:
            content = bytes(section.content)
            section_bytes[sec_key] = content
        raw_val = sym.value
        func_start = raw_val if type(raw_val) is int else try_parse_int(raw_val)
        if func_start is None:
            continue
        if is_arm:
            # An ARM ELF marks a Thumb function by setting bit 0 of st_value.
            # Clear the marker before slicing so the function starts at the
            # correct byte (devkitARM newlib printf has st_value 0x1).
            func_start &= ~1
        func_end = func_start + sym.size
        if func_start >= func_end or func_end > len(content):
            continue
        code = content[func_start:func_end]
        code_len = len(code)
        if code_len < 4:
            continue

        # Only relocations whose owning section is this function's section:
        # in ET_REL, reloc addresses are section-relative, so a raw .rela.text
        # offset could collide with an .eh_frame address.
        reloc_offsets: set[int] = set()
        sec_relocs = relocs_by_sec.get(sec_key)
        if sec_relocs is not None:
            addrs, widths = sec_relocs
            idx = bisect_left(addrs, func_start)
            n_addrs = len(addrs)
            while idx < n_addrs:
                rva = addrs[idx]
                if rva >= func_end:
                    break
                func_rel = rva - func_start
                if is_mips:
                    # Mask the whole 4-byte instruction word containing the fixup.
                    word_start = func_rel - (func_rel % 4)
                    for k in range(word_start, min(word_start + 4, code_len)):
                        reloc_offsets.add(k)
                else:
                    # 4 bytes is the instruction word on every target reached here,
                    # and is the right fallback when the width is unknown.
                    width = widths[idx]
                    for k in range(width):
                        if func_rel + k < code_len:
                            reloc_offsets.add(func_rel + k)
                idx += 1

        yield ObjectFunction(str(sym.name), code, reloc_offsets, {}, {})


def _fixup_width(type_name: str) -> int | None:
    """Patched bytes of a COFF relocation type; ``None`` when the table lacks it."""
    return 0 if type_name.endswith("_ABSOLUTE") else _COFF_FIXUP_WIDTHS.get(type_name)


def _sized_fixup_width(reloc: Any) -> int:
    """Fallback width from LIEF's reported bit size, at least one byte."""
    bits = try_parse_int(getattr(reloc, "size", 0))
    return max(bits // 8, 1) if bits is not None and bits > 0 else 1


@dataclass(frozen=True, slots=True)
class CodeSection:
    """One code section of a COFF object, by its 1-based section-table number."""

    number: int
    name: str
    code: bytes
    relocations: frozenset[int]
    alignment: int


def coff_code_sections(
    obj_data: bytes, *, loaded: tuple[Any, list[Any], list[str]] | None = None
) -> Iterator[CodeSection]:
    """Yield every code section of a COFF object with its relocated byte offsets.

    Covers sections with no public symbol, such as MSVC's ``.text$x`` C++
    exception-unwind funclets. ``alignment`` comes from the IMAGE_SCN_ALIGN
    bits (1 when unset).
    """
    if loaded is None:
        loaded = load_coff(obj_data)
    if loaded is None:
        return
    coff = loaded[0]
    for number, section in enumerate(coff.sections, 1):
        if not section.characteristics & 0x20:  # IMAGE_SCN_CNT_CODE
            continue
        masked: set[int] = set()
        for reloc in section.relocations:
            width = _fixup_width(str(reloc.type).rsplit(".", 1)[-1])
            if width is None:
                width = _sized_fixup_width(reloc)
            masked.update(range(reloc.address, reloc.address + width))
        align_bits = (section.characteristics >> 20) & 0xF
        yield CodeSection(
            number,
            str(section.name),
            bytes(section.content),
            frozenset(masked),
            1 << (align_bits - 1) if align_bits else 1,
        )


# x86 COFF fixup widths by relocation type (bytes); LIEF reports size 0.
# Field widths follow https://learn.microsoft.com/en-us/windows/win32/debug/pe-format.
_COFF_FIXUP_WIDTHS: dict[str, int] = {
    "I386_DIR16": 2,
    "I386_REL16": 2,
    "I386_SEG12": 2,
    "I386_DIR32": 4,
    "I386_DIR32NB": 4,
    "I386_REL32": 4,
    "I386_SECREL": 4,
    "I386_SECTION": 2,  # 16-bit section index
    "I386_SECREL7": 1,  # Seven-bit section-relative offset.
    "AMD64_ADDR64": 8,
    "AMD64_ADDR32": 4,
    "AMD64_ADDR32NB": 4,
    "AMD64_REL32": 4,
    "AMD64_REL32_1": 4,
    "AMD64_REL32_2": 4,
    "AMD64_REL32_3": 4,
    "AMD64_REL32_4": 4,
    "AMD64_REL32_5": 4,
    "AMD64_SECTION": 2,
    "AMD64_SECREL": 4,
    "AMD64_SECREL7": 1,
}

#: Use relocation types for RISC-V because LIEF reports no usable width.
#: Standard instruction fields occupy four bytes. Compressed forms use two.
_RISCV_FIXUP_WIDTHS: dict[str, int] = {
    "RISCV_32": 4,
    "RISCV_64": 8,
    "RISCV_BRANCH": 4,
    "RISCV_JAL": 4,
    "RISCV_CALL": 8,
    "RISCV_CALL_PLT": 8,
    "RISCV_GOT_HI20": 4,
    "RISCV_TLS_GOT_HI20": 4,
    "RISCV_TLS_GD_HI20": 4,
    "RISCV_PCREL_HI20": 4,
    "RISCV_PCREL_LO12_I": 4,
    "RISCV_PCREL_LO12_S": 4,
    "RISCV_HI20": 4,
    "RISCV_LO12_I": 4,
    "RISCV_LO12_S": 4,
    "RISCV_GPREL_I": 4,
    "RISCV_GPREL_S": 4,
    "RISCV_ADD8": 4,
    "RISCV_ADD16": 4,
    "RISCV_ADD32": 4,
    "RISCV_ADD64": 4,
    "RISCV_SUB8": 4,
    "RISCV_SUB16": 4,
    "RISCV_SUB32": 4,
    "RISCV_SUB64": 4,
    "RISCV_SET6": 4,
    "RISCV_SET8": 4,
    "RISCV_SET16": 4,
    "RISCV_SET32": 4,
    "RISCV_RVC_BRANCH": 2,
    "RISCV_RVC_JUMP": 2,
    "RISCV_RVC_LUI": 2,
}


def _elf_fixup_width(reloc: Any) -> int:
    """Fixup width in bytes for an ELF relocation.

    LIEF's ``size`` field is authoritative when it is sane, which it is on the
    architectures that were validated (x86-64, AArch64, ARM, MIPS).  Where LIEF
    reports no usable size — every RISC-V relocation, and every AVR one — the
    width comes from the relocation *type*, and failing that from the target's
    4-byte instruction word.

    ``None`` / ``NaN`` / ``inf`` used to raise out of ``int()`` and abort the
    archive; a non-integral float (``12.9``) truncated to a 1-byte mask for a
    32-bit field.  Only a real positive bit-width uses the size path.
    """
    raw_size = getattr(reloc, "size", 0)
    size_bits = raw_size if type(raw_size) is int else try_parse_int(raw_size)
    if size_bits is not None and 0 < size_bits <= 8 * 64:
        return _reloc_span(size_bits)
    name = str(getattr(reloc, "type", "")).rsplit(".", 1)[-1]
    width = _RISCV_FIXUP_WIDTHS.get(name)
    if width is not None:
        return width
    return 4


def _build_crc16_table() -> tuple[int, ...]:
    """Build the 256-entry lookup table for IDA's FLIRT CRC16 variant."""
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
        table.append(crc & 0xFFFF)
    return tuple(table)


_CRC16_TABLE: tuple[int, ...] = _build_crc16_table()
_HEX_UPPER: tuple[str, ...] = tuple(f"{b:02X}" for b in range(256))


def _crc16_flirt(buf: bytes) -> int:
    """IDA's FLIRT CRC16 — the exact variant sigmake emits and python-flirt
    verifies (ported from flair/crc16.cpp as in lancelot's flirt crate):
    reflected poly 0x8408, init 0xFFFF, final bitwise invert, byte-swapped.

    Table-driven: one lookup per byte instead of the 8-iteration bit loop.
    """
    if not buf:
        return 0
    table = _CRC16_TABLE
    crc = 0xFFFF
    for b in buf:
        crc = (crc >> 8) ^ table[(crc ^ b) & 0xFF]
    crc = (~crc) & 0xFFFF
    return ((crc & 0xFF) << 8) | (crc >> 8)


def bytes_to_pat_line(
    name: str,
    code_bytes: bytes,
    reloc_offsets: set[int],
    max_lead: int = 32,
    labels: dict[int, str] | None = None,
) -> str:
    """Convert function name + bytes into a FLIRT .pat format line.

    Relocation bytes are masked with '..' in the leading portion; the CRC
    window covers the tail up to the first tail relocation (sigmake rule).
    Each of *labels* (:attr:`ObjectFunction.labels`) follows the name as a
    local name at its offset, ``:0064@ LeadUpVec``.
    """
    total_size = len(code_bytes)
    lead_len = min(total_size, max_lead)
    crc_start = lead_len
    crc_end = total_size
    if reloc_offsets:
        has_lead_reloc = False
        for r in reloc_offsets:
            if 0 <= r < lead_len:
                has_lead_reloc = True
            elif crc_start <= r < crc_end:
                crc_end = r
        if has_lead_reloc:
            hex_upper = _HEX_UPPER
            lead = "".join(
                ".." if i in reloc_offsets else hex_upper[code_bytes[i]] for i in range(lead_len)
            )
        else:
            lead = code_bytes[:lead_len].hex().upper()
    else:
        lead = code_bytes[:lead_len].hex().upper()

    # CRC16 of non-reloc bytes after the leading portion.  Uses IDA's exact
    # CRC variant; see _crc16_flirt.
    #
    # The window stops BEFORE the first relocation in the tail (sigmake
    # behavior): a reloc byte holds a linker-filled address in the binary, so
    # including it in the CRC would guarantee a mismatch: the matcher CRCs
    # the real bytes, and the object's reloc slot is zeroed.  Truncating the
    # window makes functions with tail relocs (e.g. MSVC6 isalpha,
    # which references __pctype at offset 0x20) matchable at all.
    crc_len = crc_end - crc_start
    if crc_len > 255:
        crc_len = 255
    elif crc_len < 0:
        crc_len = 0

    crc = _crc16_flirt(code_bytes[crc_start : crc_start + crc_len]) if crc_len else 0

    if labels:
        local = "".join(f" :{at:04X}@ {label}" for at, label in sorted(labels.items()))
        return f"{lead} {crc_len:02X} {crc:04X} {total_size:04X} :0000 {name}{local}"
    return f"{lead} {crc_len:02X} {crc:04X} {total_size:04X} :0000 {name}"


# IDA's guidance: a .pat signature without CRC protection needs at least 16
# non-wildcard lead bytes to be discriminative.  Below that, the sig matches
# any function sharing the same generic prolog (mass false positives).
_MIN_LITERAL_LEAD_BYTES = 16


def is_weak_signature(line: str) -> bool:
    """True when a generated .pat line is too weak to be useful.

    A line is weak when its lead has fewer than 16 literal bytes AND the CRC
    window is empty or nearly so (< 8 bytes) — nothing meaningfully protects
    the tail.  Observed in practice: one such libc sig matched 30 unrelated
    offsets in a real DLL.
    """
    parts = line.split(None, 6)
    if len(parts) < 6:
        return False
    lead = parts[0]
    lead_len = len(lead)
    if lead_len >= _MIN_LITERAL_LEAD_BYTES * 2:
        if "." not in lead:
            return False
        if (lead_len >> 1) - lead.count(".") >= _MIN_LITERAL_LEAD_BYTES:
            return False
    literal = sum(1 for i in range(0, lead_len, 2) if lead[i : i + 2] != "..")
    if literal >= _MIN_LITERAL_LEAD_BYTES:
        return False
    return int(parts[1], 16) < 8


def generate_pat(lib_file: Path, out_path: Path) -> dict[str, int | bool]:
    """Generate a FLIRT .pat file from one COFF .lib or ELF .a archive.

    Members are dispatched by their magic: ELF objects (``\\x7fELF``) go
    through :func:`parse_elf_obj` (IDO/MWCC console archives), everything
    else through :func:`parse_coff_obj` (MSVC .lib).

    Returns ``{"signatures": n, "skipped_members": n, "skipped_weak": n,
    "written": bool, "boundaries": FUNCTION_BOUNDARIES}``; a producer that
    stores the patterns records ``boundaries`` and rebuilds a file made under
    another value. A library with no signable code (an import library,
    or one whose members were all skipped) does not leave a ``---``-only
    ``.pat`` behind: ``rebrew doctor`` treats that file as a problem, and
    writing it again does not create signatures. An existing file at
    *out_path* is removed in that case.

    Shared by ``rebrew library signatures`` and ``rebrew library identify
    --build-sigs`` (batch over a toolchain Lib dir).
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    pat_lines: list[str] = []
    # Dedupe on the generated *line*, not on the symbol name: an archive that
    # ships several members defining the same symbol (picolibc's
    # `nano-malloc.c.o` next to its full allocator, newlib's C and assembly
    # `memcpy`, several console SDK libraries) contributes one pattern per
    # implementation, and the linker may pick any of them. For example,
    # picolibc archives can contain both full and compact malloc bodies.
    seen: set[str] = set()

    skipped = 0
    weak_skipped = 0
    _flirt_members = parse_archive(str(lib_file))
    try:
        for member_name, obj_data in _flirt_members:
            if obj_data.startswith(b"\x7fELF"):
                obj_iter = parse_elf_obj(obj_data)
            else:
                obj_iter = parse_coff_obj(obj_data)
            try:
                for function in obj_iter:
                    sym_name, code, relocs = function.name, function.code, function.relocations
                    if not sym_name.strip():
                        # A .pat line's trailing field is the symbol name; a
                        # nameless line is malformed and poisons the whole file
                        # for signature parsers (symptom: "corrupt .pat").
                        skipped += 1
                        continue
                    if len(code) >= 4:
                        line = bytes_to_pat_line(sym_name, code, relocs, labels=function.labels)
                        if line in seen:
                            continue
                        seen.add(line)
                        if is_weak_signature(line):
                            # Generic-prolog-only sigs would false-positive across
                            # the whole binary: drop them rather than emit noise.
                            weak_skipped += 1
                            continue
                        pat_lines.append(line)
            except OSError, KeyError, ValueError, struct.error:
                # The member contributed nothing and the .pat is written without
                # it, so name it: a signature that silently went missing reads as
                # a library that exports nothing.
                skipped += 1
                logger.warning("skipped unparsable archive member %s", member_name, exc_info=True)
    finally:
        _close = getattr(_flirt_members, "close", None)
        if _close is not None:
            _close()

    # Publish and empty-unlink are one unit per destination: without the
    # lock an empty run could unlink a peer's fresh patterns (or a writing
    # run could resurrect the file an empty peer just removed). Thread lock
    # pairs with a per-destination file_lock for cross-process runs.
    with _pat_publish_lock(out_path), file_lock(out_path.with_suffix(out_path.suffix + ".lock")):
        if pat_lines:
            atomic_write_text(out_path, "\n".join(pat_lines) + "\n---\n", encoding="utf-8")
        elif out_path.exists():
            out_path.unlink()
    return {
        "signatures": len(pat_lines),
        "skipped_members": skipped,
        "skipped_weak": weak_skipped,
        "written": bool(pat_lines),
        "boundaries": FUNCTION_BOUNDARIES,
    }


@app.callback(invoke_without_command=True)
def main(
    lib_path: str = typer.Argument(..., help="COFF .lib or ELF .a archive"),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Output .pat file path", metavar="<path>"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Generate FLIRT .pat files from COFF .lib and ELF .a archives."""
    lib_file = Path(lib_path)
    if not lib_file.exists():
        error_exit(f"{lib_file} not found", json_mode=json_output)

    lib_name = fold_ident(lib_file.stem)
    out_path = Path(output) if output else Path(f"flirt_sigs/{lib_name}.pat")

    stats = generate_pat(lib_file, out_path)
    skipped = stats["skipped_members"]
    weak_skipped = stats["skipped_weak"]
    if json_output:
        json_print(
            {
                "output": str(out_path),
                "signatures": stats["signatures"],
                "written": stats["written"],
                "boundaries": stats["boundaries"],
                "source": str(lib_file),
                "skipped_members": skipped,
                "skipped_weak": weak_skipped,
            }
        )
        return

    if stats["signatures"] == 0:
        msg = f"{lib_file}: 0 signatures, no pattern file written"
    else:
        msg = f"Wrote {out_path}: {counted(stats['signatures'], 'signature')} from {lib_file}"
    if skipped:
        msg += f", {counted(skipped, 'corrupt member')} skipped"
    if weak_skipped:
        msg += f", {counted(weak_skipped, 'weak signature')} skipped"
    console.print(msg)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
