"""Shared helper: hand-rolled COFF/PE and ELF binary builders for tests.

These builders give tests minimal COFF and PE fixtures with controlled byte
layouts for relocation parsing, FLIRT pattern generation, and catalog tests.

Imports from a tests/ file work because pytest inserts the test directory
into ``sys.path``.
"""

from __future__ import annotations

import struct
lazy from collections.abc import Callable, Sequence
lazy from pathlib import Path

_TEXT_CHARS = 0x60000020  # CODE | EXECUTE | READ | CNT_CODE

_DEBUG_TYPE_CODEVIEW = 2  # IMAGE_DEBUG_TYPE_CODEVIEW
_DEBUG_DIR_SIZE = 28  # sizeof(IMAGE_DEBUG_DIRECTORY)

_EXTERNAL = 2  # IMAGE_SYM_CLASS_EXTERNAL
_STATIC = 3  # IMAGE_SYM_CLASS_STATIC


def make_pe_stub(path: Path, machine: int = 0x14C) -> Path:
    """Write a header-only PE (*machine*) that LIEF recognises; returns *path*.

    Enough for format and machine detection (MZ + PE signature + COFF and
    optional headers), with no sections: use :func:`make_pe` when the test
    needs a real image.
    """
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 128)  # e_lfanew
    buf[128:132] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 132, machine)
    struct.pack_into("<H", buf, 148, 96)  # SizeOfOptionalHeader
    struct.pack_into("<H", buf, 152, 0x10B)  # PE32
    path.write_bytes(bytes(buf))
    return path


def make_pe(
    code: bytes,
    *,
    image_base: int = 0x400000,
    text_va: int = 0x1000,
    imports: list[tuple[str, list[str]]] | None = None,
    pe32_plus: bool = False,
    section_name: str = ".text",
    codeview: bytes | None = None,
) -> bytes:
    """Build a minimal PE with one real ``.text`` section containing *code*.

    Layout: DOS header + "PE\0\0" + COFF header + optional header +
    one section table entry + raw section data at 0x200. Rebrew's binary loader
    returns a ``BinaryInfo`` with ``.text`` at ``image_base + text_va`` whose
    raw file offset is 0x200.

    With *imports* (a list of ``(dll_name, [api_name, ...])``), an import
    directory is appended after *code* inside the same section and wired into
    optional-header data directory 1, so ``lief.PE.parse`` recovers the
    import table (IAT slot RVAs via ``ImportEntry.iat_address``).

    With *pe32_plus*, the image is a 64-bit one: AMD64 COFF machine, magic
    0x20B, an 8-byte ImageBase at optional-header offset 24, 8-byte
    stack/heap sizes, and 8-byte INT/IAT thunk entries.

    *section_name* renames that code section (``CODE`` for the Borland and
    Watcom spelling), keeping the CODE|EXECUTE|READ characteristics.

    With *codeview* (a raw CodeView record such as ``RSDS`` + GUID + age +
    name), one ``IMAGE_DEBUG_DIRECTORY`` entry of type CODEVIEW and the
    record are appended to the section and wired into data directory 6.
    """
    sec_align, file_align, sizeof_headers = 0x1000, 0x200, 0x200
    thunk_size = 8 if pe32_plus else 4
    opt_size = 0xF0 if pe32_plus else 0xE0
    machine = 0x8664 if pe32_plus else 0x14C
    dir_offset = 0x78 if pe32_plus else 0x68

    import_blob, import_dir_rva, import_dir_size = _build_import_directory(
        text_va, len(code), imports, thunk_size
    )
    section_data = code + import_blob
    debug_dir_rva = 0
    if codeview is not None:
        debug_dir_rva = text_va + len(section_data)
        record_offset = len(section_data) + _DEBUG_DIR_SIZE
        section_data += struct.pack(
            "<IIHHIIII",
            0,  # Characteristics
            0,  # TimeDateStamp
            0,
            0,  # Major/MinorVersion
            _DEBUG_TYPE_CODEVIEW,
            len(codeview),
            text_va + record_offset,  # AddressOfRawData
            sizeof_headers + record_offset,  # PointerToRawData
        )
        section_data += codeview
    raw_size = ((len(section_data) + file_align - 1) // file_align) * file_align
    raw = section_data + b"\x00" * (raw_size - len(section_data))
    size_of_image = ((text_va + len(section_data) + sec_align - 1) // sec_align) * sec_align

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size, 0x0122 if pe32_plus else 0x0102)

    opt = bytearray(struct.pack("<H", 0x20B if pe32_plus else 0x10B))
    opt += struct.pack("<BB", 8, 0)  # linker versions
    opt += struct.pack("<I", len(code))  # SizeOfCode
    opt += struct.pack("<I", 0)  # SizeOfInitializedData
    opt += struct.pack("<I", 0)  # SizeOfUninitializedData
    opt += struct.pack("<I", text_va)  # AddressOfEntryPoint
    opt += struct.pack("<I", text_va)  # BaseOfCode
    # PE32 has BaseOfData (4) then ImageBase (4); PE32+ has no BaseOfData
    # and an 8-byte ImageBase in its place.
    opt += struct.pack("<Q", image_base) if pe32_plus else struct.pack("<II", 0, image_base)
    opt += struct.pack("<I", sec_align)  # SectionAlignment
    opt += struct.pack("<I", file_align)  # FileAlignment
    opt += struct.pack("<HH", 6, 0)  # OS version
    opt += struct.pack("<HH", 0, 0)  # Image version
    opt += struct.pack("<HH", 6, 0)  # Subsystem version
    opt += struct.pack("<I", 0)  # Win32VersionValue
    opt += struct.pack("<I", size_of_image)  # SizeOfImage
    opt += struct.pack("<I", sizeof_headers)  # SizeOfHeaders
    opt += struct.pack("<I", 0)  # CheckSum
    opt += struct.pack("<H", 3)  # Subsystem (console)
    opt += struct.pack("<H", 0)  # DllCharacteristics
    if pe32_plus:
        opt += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    else:
        opt += struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<I", 0)  # LoaderFlags
    opt += struct.pack("<I", 16)  # NumberOfRvaAndSizes
    opt += b"\x00" * (16 * 8)  # data directories
    if imports:
        # Data directory 1 holds the import table RVA and size.
        struct.pack_into("<II", opt, dir_offset, import_dir_rva, import_dir_size)
    if codeview is not None:
        # Data directory 6 = debug directory, five entries after the import one.
        struct.pack_into("<II", opt, dir_offset + 5 * 8, debug_dir_rva, _DEBUG_DIR_SIZE)
    assert len(opt) == opt_size

    sec = struct.pack(
        "<8sIIIIIIHHI",
        section_name.encode("ascii")[:8].ljust(8, b"\x00"),
        len(section_data),  # VirtualSize
        text_va,  # VirtualAddress
        raw_size,  # SizeOfRawData
        sizeof_headers,  # PointerToRawData
        0,
        0,
        0,
        0,
        _TEXT_CHARS,
    )
    assert len(sec) == 40

    hdrs = dos + b"PE\x00\x00" + coff + opt + sec
    assert len(hdrs) <= sizeof_headers
    hdrs += b"\x00" * (sizeof_headers - len(hdrs))
    return bytes(hdrs + raw)


def _build_import_directory(
    text_va: int,
    code_len: int,
    imports: list[tuple[str, list[str]]] | None,
    thunk_size: int = 4,
) -> tuple[bytes, int, int]:
    """Build the import directory blob; returns (blob, dir_rva, dir_size).

    The blob starts at RVA ``text_va + code_len``. It holds
    import descriptors (20B each + terminator), then per library:
    INT array, IAT array, hint/name entries, DLL name string.
    *thunk_size* is the INT/IAT entry width (8 for PE32+, else 4).
    """
    if not imports:
        return b"", 0, 0

    entry_fmt = "<Q" if thunk_size == 8 else "<I"
    base = text_va + code_len
    blob = bytearray()
    # Descriptor area first: one 20-byte descriptor per library + terminator.
    desc_start = 0
    desc_entries: list[tuple[int, int, int]] = []  # (int_rva, name_rva, iat_rva)
    blob += b"\x00" * (20 * len(imports) + 20)
    for dll_name, apis in imports:
        int_rva = base + len(blob)
        blob += b"\x00" * (thunk_size * (len(apis) + 1))
        iat_rva = base + len(blob)
        blob += b"\x00" * (thunk_size * (len(apis) + 1))
        hint_rvas: list[int] = []
        for api in apis:
            hint_rva = base + len(blob)
            hint_rvas.append(hint_rva)
            entry = struct.pack("<H", 0) + api.encode("ascii") + b"\x00"
            if len(entry) % 2:
                entry += b"\x00"
            blob += entry
        name_rva = base + len(blob)
        blob += dll_name.encode("ascii") + b"\x00"
        # INT and IAT arrays hold the same hint/name RVAs.
        for i, rva in enumerate(hint_rvas):
            struct.pack_into(entry_fmt, blob, int_rva - base + thunk_size * i, rva)
            struct.pack_into(entry_fmt, blob, iat_rva - base + thunk_size * i, rva)
        desc_entries.append((int_rva, name_rva, iat_rva))

    for i, (int_rva, name_rva, iat_rva) in enumerate(desc_entries):
        off = desc_start + 20 * i
        struct.pack_into("<IIIII", blob, off, int_rva, 0, 0, name_rva, iat_rva)

    return bytes(blob), base, 20 * len(imports) + 20


def make_coff_obj(
    code: bytes,
    *,
    relocs: list[tuple[int, int, str]] | None = None,
    section_chars: int = _TEXT_CHARS,
    func_symbol: str = "_myfunc",
    func_value: int = 0,
    section_symbols: list[tuple[str, int]] | None = None,
    extra_funcs: list[tuple[str, int]] | None = None,
    label_relocs: list[tuple[int, int, int]] | None = None,
    machine: int = 0x014C,
) -> bytes:
    """Build a minimal valid COFF .obj blob in memory.

    Args:
        code: Raw bytes of the section data.
        relocs: ``(offset_in_section, reloc_type, target_symbol)`` triples.
            Each target symbol is added as an undefined external.
        section_chars: Section characteristics (default: code section).
        func_symbol: Name of the section-defined external function (symbol 0).
        func_value: Byte offset of the function within the section.
        section_symbols: ``(name, value)`` pairs of STATIC section symbols
            (e.g. MSVC ``$SG``/``??_C@`` string constants in ``.rdata``),
            added after the reloc targets.
        extra_funcs: ``(name, value)`` pairs of additional EXTERNAL function
            symbols in the same section, appended after the reloc targets
            (so reloc symbol indices stay 1:1 with the reloc list).  These
            delimit ``func_end`` for the primary function and are yielded by
            ``gen_flirt_pat.parse_coff_obj``.
        label_relocs: ``(offset_in_section, reloc_type, label_value)`` triples:
            each adds a STATIC ``$L<n>`` label at *label_value* in the section
            (an MSVC jump-table label) as the relocation's target, after
            every other symbol.
        machine: The file header's machine (default IMAGE_FILE_MACHINE_I386;
            0x01F2 is POWERPCBE, whose section data is big-endian code).

    The returned blob has one section; symbol 0 is *func_symbol* (EXTERNAL,
    section 1, value *func_value*); each reloc target is an additional
    EXTERNAL undefined symbol (string-table name when longer than 8 chars).
    """
    relocs = relocs or []
    section_symbols = section_symbols or []
    extra_funcs = extra_funcs or []
    label_relocs = label_relocs or []

    # Pad code to 4-byte alignment.
    pad_len = (4 - len(code) % 4) % 4
    padded_code = code + b"\x00" * pad_len

    # Offsets.
    off_file_hdr = 0
    off_sec_hdr = off_file_hdr + 20
    off_sec_data = off_sec_hdr + 40
    num_relocs = len(relocs) + len(label_relocs)
    off_relocs = off_sec_data + len(padded_code)
    reloc_bytes = num_relocs * 10
    off_symtab = off_relocs + reloc_bytes

    # String table: names longer than 8 chars.
    long_names = [name for _, _, name in relocs if len(name.encode("ascii")) > 8]
    long_names += [n for n, _ in section_symbols if len(n.encode("ascii")) > 8]
    long_names += [n for n, _ in extra_funcs if len(n.encode("ascii")) > 8]
    strtab_strings = b"".join(n.encode("ascii") + b"\x00" for n in long_names)
    strtab_size = 4 + len(strtab_strings)
    strtab = struct.pack("<I", strtab_size) + strtab_strings
    strtab_offsets = {}
    cursor = 4
    for name in long_names:
        strtab_offsets[name] = cursor
        cursor += len(name.encode("ascii")) + 1

    # --- File header ---
    num_syms = 1 + num_relocs + len(section_symbols) + len(extra_funcs)
    first_label = 1 + len(relocs) + len(section_symbols) + len(extra_funcs)
    file_hdr = struct.pack(
        "<HHIIIHH",
        machine,
        1,  # NumberOfSections
        0,  # TimeDateStamp
        off_symtab,  # PointerToSymbolTable
        num_syms,  # NumberOfSymbols
        0,  # SizeOfOptionalHeader
        0,  # Characteristics
    )
    assert len(file_hdr) == 20

    # --- Section header ---
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0,  # VirtualSize
        0,  # VirtualAddress
        len(padded_code),  # SizeOfRawData
        off_sec_data,  # PointerToRawData
        off_relocs,  # PointerToRelocations
        0,  # PointerToLinenumbers
        num_relocs,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        section_chars,
    )
    assert len(sec_hdr) == 40

    # --- Relocation records ---
    # Join once: bytes ``+=`` per record copied the whole prefix each time.
    reloc_parts = [
        # Symbol index: 0 is the function; reloc i targets symbol i + 1.
        struct.pack("<IIH", offset, i + 1, rtype)
        for i, (offset, rtype, _name) in enumerate(relocs)
    ]
    reloc_parts += [
        struct.pack("<IIH", offset, first_label + i, rtype)
        for i, (offset, rtype, _value) in enumerate(label_relocs)
    ]
    reloc_bytes_out = b"".join(reloc_parts)
    assert len(reloc_bytes_out) == reloc_bytes

    # --- Symbol table ---
    def _symbol(name: str, value: int, section: int, symtype: int, storage: int) -> bytes:
        raw = name.encode("ascii")
        if len(raw) <= 8:
            name_field = raw + b"\x00" * (8 - len(raw))
            return struct.pack("<8sIhHBB", name_field, value, section, symtype, storage, 0)
        return struct.pack("<IIIhHBB", 0, strtab_offsets[name], value, section, symtype, storage, 0)

    symtab = b"".join(
        [
            _symbol(func_symbol, func_value, 1, 0x20, _EXTERNAL),
            *(_symbol(name, 0, 0, 0, _EXTERNAL) for _, _, name in relocs),
            *(_symbol(name, value, 1, 0x20, _EXTERNAL) for name, value in extra_funcs),
            *(_symbol(name, value, 1, 0x20, _STATIC) for name, value in section_symbols),
            *(
                _symbol(f"$L{i}", value, 1, 0, _STATIC)
                for i, (_offset, _rtype, value) in enumerate(label_relocs)
            ),
        ]
    )

    return file_hdr + sec_hdr + padded_code + reloc_bytes_out + symtab + strtab


def make_ppc_obj(path: Path, words: list[int], relocs: list[tuple[int, int, str]]) -> Path:
    """Write a big-endian EM_PPC relocatable object whose global ``f`` is *words*.

    *relocs* are ``(r_offset, R_PPC type, symbol)`` RELA entries against ``.text``,
    each naming an undefined global.
    """
    text = b"".join(word.to_bytes(4, "big") for word in words)
    names = list(dict.fromkeys(symbol for _offset, _type, symbol in relocs))
    # Build the string table while recording offsets, instead of re-scanning
    # it with strtab.index() per name and names.index() per relocation.
    strtab = bytearray(b"\x00f\x00")
    name_at: dict[str, int] = {}
    for name in names:
        name_at[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    symbol_index = {name: i + 3 for i, name in enumerate(names)}
    symtab = bytes(16) + struct.pack(">IIIBBH", 0, 0, 0, 3, 0, 1)  # .text section symbol
    symtab += struct.pack(">IIIBBH", 1, 0, len(text), 0x12, 0, 1)  # global function f
    symtab += b"".join(struct.pack(">IIIBBH", name_at[name], 0, 0, 0x10, 0, 0) for name in names)
    rela = b"".join(
        struct.pack(">IIi", offset, (symbol_index[symbol] << 8) | rtype, 0)
        for offset, rtype, symbol in relocs
    )
    shstrtab = b"\x00.text\x00.rela.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    body = [text, rela, symtab, strtab, shstrtab]
    offsets = [52]
    for blob in body[:-1]:
        offsets.append(offsets[-1] + len(blob))
    shoff = offsets[-1] + len(shstrtab)
    headers = [
        bytes(40),
        struct.pack(">10I", 1, 1, 6, 0, offsets[0], len(text), 0, 0, 4, 0),
        struct.pack(">10I", 7, 4, 0x40, 0, offsets[1], len(rela), 3, 1, 4, 12),
        struct.pack(">10I", 18, 2, 0, 0, offsets[2], len(symtab), 4, 2, 4, 16),
        struct.pack(">10I", 26, 3, 0, 0, offsets[3], len(strtab), 0, 0, 1, 0),
        struct.pack(">10I", 34, 3, 0, 0, offsets[4], len(shstrtab), 0, 0, 1, 0),
    ]
    ident = b"\x7fELF\x01\x02\x01" + bytes(9)
    elf_header = ident + struct.pack(">HHIIIIIHHHHHH", 1, 20, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 6, 5)
    path.write_bytes(elf_header + b"".join(body) + b"".join(headers))
    return path


def make_macho_ppc_obj(
    path: Path, words: list[int], relocs: list[tuple[int, int, str | int | None, int]]
) -> Path:
    """Write a big-endian CPU_TYPE_POWERPC Mach-O object whose global ``_f`` is *words*.

    *relocs* are ``(r_address, r_type, target, r_length)`` entries of ``__text``, in
    order: a ``str`` target is an undefined external symbol, an ``int`` makes a
    scattered entry with that ``r_value``, ``None`` a local entry against no
    symbol (``R_ABS``, as a ``PPC_RELOC_PAIR`` carries).
    """
    text = b"".join(word.to_bytes(4, "big") for word in words)
    names = list(
        dict.fromkeys(target for *_rest, target, _length in relocs if isinstance(target, str))
    )
    strtab = bytearray(b"\x00_f\x00")
    name_at: dict[str, int] = {}
    for name in names:
        name_at[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    symbol_index = {name: i + 1 for i, name in enumerate(names)}
    symtab = struct.pack(">IBBhI", 1, 0x0F, 1, 0, 0)  # _f: N_SECT | N_EXT in section 1
    symtab += b"".join(struct.pack(">IBBhI", name_at[name], 0x01, 0, 0, 0) for name in names)
    # Join once: bytes ``+=`` per relocation copied the whole prefix each time.
    entry_parts: list[bytes] = []
    for address, rtype, target, length in relocs:
        if isinstance(target, int):
            first = 0x80000000 | length << 28 | rtype << 24 | address
            entry_parts.append(struct.pack(">II", first, target))
        else:
            symbolnum, extern = (symbol_index[target], 1) if target is not None else (0, 0)
            entry_parts.append(
                struct.pack(
                    ">iI", address, symbolnum << 8 | length << 5 | extern << 4 | rtype
                )
            )
    entries = b"".join(entry_parts)
    commands_size = 56 + 68 + 24
    text_off = 28 + commands_size
    reloc_off = text_off + len(text)
    sym_off = reloc_off + len(entries)
    str_off = sym_off + len(symtab)
    segment = struct.pack(
        ">II16sIIIIIIII", 1, 56 + 68, b"", 0, len(text), text_off, len(text), 7, 7, 1, 0
    )
    section = struct.pack(
        ">16s16sIIIIIIIII",
        b"__text",
        b"__TEXT",
        0,
        len(text),
        text_off,
        2,
        reloc_off,
        len(relocs),
        0x80000400,  # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        0,
        0,
    )
    symtab_cmd = struct.pack(">IIIIII", 2, 24, sym_off, 1 + len(names), str_off, len(strtab))
    header = struct.pack(">IIIIIII", 0xFEEDFACE, 18, 0, 1, 2, commands_size, 0)
    path.write_bytes(header + segment + section + symtab_cmd + text + entries + symtab + strtab)
    return path


def make_lib_archive(members: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal COFF ``.lib`` archive from member name/bytes pairs."""
    # Collect parts and join once: bytes ``+=`` in the loop copied the whole
    # archive per member (quadratic in member count/size).
    parts: list[bytes] = [b"!<arch>\n"]
    for name, data in members:
        name_field = (name + "/").encode("ascii")[:15].ljust(16, b" ")
        parts.append(name_field)
        parts.append(b"0".ljust(12, b" "))  # timestamp
        parts.append(b"0".ljust(6, b" "))  # owner
        parts.append(b"0".ljust(6, b" "))  # group
        parts.append(b"100644".ljust(8, b" "))  # mode
        parts.append(f"{len(data):<10}".encode("ascii"))  # size
        parts.append(b"`\n")
        parts.append(data)
        if len(data) % 2:
            parts.append(b"\n")
    return b"".join(parts)


def _elf_hash(name: str) -> int:
    """The SysV ELF hash of *name*, the value Elf32_Vernaux.vna_hash carries."""
    value = 0
    for byte in name.encode("ascii"):
        value = (value << 4) + byte
        high = value & 0xF0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value & 0xFFFFFFFF


def make_elf(
    code: bytes,
    *,
    image_base: int = 0x8048000,
    text_va: int = 0x8049000,
    text_offset: int = 0x1000,
    machine: int = 3,
    endian: str = "<",
    needed_libraries: Sequence[str] = (),
    imported_symbols: Sequence[tuple[str, str, str]] = (),
) -> bytes:
    """Build a minimal ELF32 (ET_EXEC) with one real ``.text`` section.

    Layout: ELF header + one PT_LOAD program header + raw code at
    *text_offset* + ``.shstrtab`` + a 3-entry section header table. Rebrew's
    binary loader returns a ``BinaryInfo`` with ``.text`` at *text_va* and
    ``image_base`` is the PT_LOAD virtual address. For the plain fixture,
    *machine* defaults to EM_386 (3) and *endian* to little-endian (``"<"``).
    Pass ``machine=8, endian=">"`` for big-endian MIPS32 in the plain fixture.

    *needed_libraries* and *imported_symbols* (``(symbol, library, version)``
    triples) select the dynamic fixture, which uses little-endian EM_386
    regardless of *machine* and *endian*. Its dynamic tables include ``.dynstr``,
    ``.dynsym``, ``.gnu.version``, ``.gnu.version_r`` with one requirement per
    library, a ``.got.plt`` with one relocation per symbol, ``.dynamic`` with
    the DT_NEEDED/DT_SYMTAB/DT_VERNEED tags and a PT_DYNAMIC segment.  Passing
    neither leaves the output byte-identical to the plain fixture.
    """
    code = bytes(code)
    if not imported_symbols and not needed_libraries:
        return _make_plain_elf(
            code,
            image_base=image_base,
            text_va=text_va,
            text_offset=text_offset,
            machine=machine,
            endian=endian,
        )
    return _make_dynamic_elf(
        code,
        image_base=image_base,
        text_va=text_va,
        text_offset=text_offset,
        needed_libraries=tuple(needed_libraries),
        imported_symbols=tuple(imported_symbols),
    )


def _make_plain_elf(
    code: bytes,
    *,
    image_base: int,
    text_va: int,
    text_offset: int,
    machine: int = 3,
    endian: str = "<",
) -> bytes:
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    shstr_off = text_offset + len(code)
    # Pad section data to 4-byte alignment.
    shstr_off = (shstr_off + 3) & ~3
    shoff = shstr_off + len(shstrtab)
    shoff = (shoff + 3) & ~3
    filesz = shoff + 3 * 40

    ei_data = 2 if endian == ">" else 1
    e_ident = b"\x7fELF" + bytes((1, ei_data, 1)) + b"\x00" * 9
    hdr = struct.pack(
        f"{endian}16sHHIIIIIHHHHHH",
        e_ident,
        2,  # e_type: ET_EXEC
        machine,
        1,  # e_version
        text_va,  # e_entry
        52,  # e_phoff
        shoff,  # e_shoff
        0,  # e_flags
        52,  # e_ehsize
        32,  # e_phentsize
        1,  # e_phnum
        40,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx
    )
    phdr = struct.pack(
        f"{endian}IIIIIIII",
        1,  # p_type: PT_LOAD
        0,  # p_offset
        image_base,  # p_vaddr
        image_base,  # p_paddr
        filesz,  # p_filesz
        filesz,  # p_memsz
        7,  # p_flags: R|W|X
        0x1000,  # p_align
    )

    def _shdr(name: int, sh_type: int, flags: int, addr: int, offset: int, size: int) -> bytes:
        return struct.pack(
            f"{endian}IIIIIIIIII",
            name,
            sh_type,
            flags,
            addr,
            offset,
            size,
            0,
            0,
            16 if size else 0,
            0,
        )

    shdrs = b"".join(
        [
            b"\x00" * 40,  # null section
            _shdr(1, 1, 0x6, text_va, text_offset, len(code)),  # .text PROGBITS|ALLOC|EXEC
            _shdr(7, 3, 0x0, 0, shstr_off, len(shstrtab)),  # .shstrtab STRTAB
        ]
    )

    out = bytearray(hdr + phdr)
    out += b"\x00" * (text_offset - len(out))
    out += code
    out += b"\x00" * (shstr_off - len(out))
    out += shstrtab
    out += b"\x00" * (shoff - len(out))
    out += shdrs
    return bytes(out)


def _make_dynamic_elf(
    code: bytes,
    *,
    image_base: int,
    text_va: int,
    text_offset: int,
    needed_libraries: tuple[str, ...],
    imported_symbols: tuple[tuple[str, str, str], ...],
) -> bytes:
    """Build the dynamic variant of :func:`make_elf` (see its docstring)."""
    # .dynstr: the leading null, then library names, version names and symbol
    # names, each interned once.
    dynstr = bytearray(b"\x00")
    library_offsets: dict[str, int] = {}
    for library in needed_libraries:
        if library not in library_offsets:
            library_offsets[library] = len(dynstr)
            dynstr += library.encode("ascii") + b"\x00"
    # Version index 1 is the unversioned global base every image has, so the
    # requirement indices the version table refers to start at 2.
    version_offsets: dict[tuple[str, str], int] = {}
    version_indices: dict[tuple[str, str], int] = {}
    for _symbol, library, version in imported_symbols:
        if library and library not in library_offsets:
            library_offsets[library] = len(dynstr)
            dynstr += library.encode("ascii") + b"\x00"
        key = (library, version)
        if version and key not in version_indices and key not in version_offsets:
            version_offsets[key] = len(dynstr)
            dynstr += version.encode("ascii") + b"\x00"
    symbol_offsets: list[int] = []
    for symbol, _library, _version in imported_symbols:
        symbol_offsets.append(len(dynstr))
        dynstr += symbol.encode("ascii") + b"\x00"

    # Version indices in first-appearance order, grouped by the library whose
    # .gnu.version_r requirement declares them.
    library_versions: dict[str, list[tuple[str, str]]] = {}
    for _symbol, library, version in imported_symbols:
        if not version:
            continue
        key = (library, version)
        if key in version_indices:
            continue
        version_indices[key] = 2 + len(version_indices)
        library_versions.setdefault(library, []).append(key)

    symbol_count = len(imported_symbols)
    dynsym = bytearray(b"\x00" * 16)
    for (symbol, _library, _version), offset in zip(imported_symbols, symbol_offsets, strict=True):
        del symbol
        dynsym += struct.pack("<IIIBBH", offset, 0, 0, 0x12, 0, 0)  # GLOBAL FUNC, SHN_UNDEF

    versym = bytearray(struct.pack("<H", 0))
    for _symbol, library, version in imported_symbols:
        index = version_indices.get((library, version), 1) if version else 1
        versym += struct.pack("<H", index)

    # One Verneed per library, its Vernaux list holding that library's
    # versions; vn_aux and vn_next are byte offsets from this Verneed
    # structure, vna_next from the Vernaux itself.
    verneed = bytearray()
    requirement_entries = list(library_versions.items())
    for position, (library, versions) in enumerate(requirement_entries):
        next_offset = 0 if position + 1 == len(requirement_entries) else 16 + 16 * len(versions)
        verneed += struct.pack(
            "<HHIII", 1, len(versions), library_offsets[library], 16, next_offset
        )
        for index, (_library, version) in enumerate(versions):
            last = index + 1 == len(versions)
            verneed += struct.pack(
                "<IHHII",
                _elf_hash(version),
                0,
                version_indices[(library, version)],
                version_offsets[(library, version)],
                0 if last else 16,
            )

    # Section layout: .text, .got.plt, then the dynamic tables.
    def _align(value: int) -> int:
        return (value + 3) & ~3

    got_offset = _align(text_offset + len(code))
    got_size = max(4 * symbol_count, 4)
    dynstr_offset = _align(got_offset + got_size)
    dynsym_offset = _align(dynstr_offset + len(dynstr))
    versym_offset = _align(dynsym_offset + len(dynsym))
    verneed_offset = _align(versym_offset + len(versym))
    rel_offset = _align(verneed_offset + len(verneed))

    # One GOT slot per symbol, and the relocation that resolves it there.
    rel = bytearray()
    for index in range(len(imported_symbols)):
        rel += struct.pack("<II", image_base + got_offset + 4 * index, (index + 1) << 8 | 7)

    def _va(offset: int) -> int:
        return image_base + offset

    dynamic_entries: list[tuple[int, int]] = [
        *((1, library_offsets[library]) for library in needed_libraries),  # DT_NEEDED
        (5, _va(dynstr_offset)),  # DT_STRTAB
        (6, _va(dynsym_offset)),  # DT_SYMTAB
        (10, len(dynstr)),  # DT_STRSZ
        (11, 16),  # DT_SYMENT
    ]
    if verneed:
        dynamic_entries += [
            (0x6FFFFFF0, _va(versym_offset)),  # DT_VERSYM
            (0x6FFFFFFE, _va(verneed_offset)),  # DT_VERNEED
            (0x6FFFFFFF, len(requirement_entries)),  # DT_VERNEEDNUM
        ]
    if rel:
        dynamic_entries += [
            (23, _va(rel_offset)),  # DT_JMPREL
            (2, len(rel)),  # DT_PLTRELSZ
            (20, 17),  # DT_PLTREL: DT_REL
        ]
    dynamic_entries.append((0, 0))  # DT_NULL
    dynamic = b"".join(struct.pack("<iI", tag, value) for tag, value in dynamic_entries)

    dynamic_offset = _align(rel_offset + len(rel))
    names = (
        b"\x00.text\x00.got.plt\x00.dynstr\x00.dynsym\x00.gnu.version\x00"
        b".gnu.version_r\x00.rel.plt\x00.dynamic\x00.shstrtab\x00"
    )
    shstrtab_offset = _align(dynamic_offset + len(dynamic))
    section_header_offset = _align(shstrtab_offset + len(names))
    filesz = section_header_offset + 10 * 40

    name_offsets: dict[str, int] = {}
    for name in (
        ".text",
        ".got.plt",
        ".dynstr",
        ".dynsym",
        ".gnu.version",
        ".gnu.version_r",
        ".rel.plt",
        ".dynamic",
        ".shstrtab",
    ):
        name_offsets[name] = names.index(name.encode("ascii") + b"\x00")

    e_ident = b"\x7fELF" + b"\x01\x01\x01" + b"\x00" * 9
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,  # e_type: ET_EXEC
        3,  # e_machine: EM_386
        1,  # e_version
        text_va,  # e_entry
        52,  # e_phoff
        section_header_offset,  # e_shoff
        0,  # e_flags
        52,  # e_ehsize
        32,  # e_phentsize
        2,  # e_phnum: PT_LOAD + PT_DYNAMIC
        40,  # e_shentsize
        10,  # e_shnum
        9,  # e_shstrndx
    )
    load = struct.pack("<IIIIIIII", 1, 0, image_base, image_base, filesz, filesz, 7, 0x1000)
    dynamic_phdr = struct.pack(
        "<IIIIIIII",
        2,  # p_type: PT_DYNAMIC
        dynamic_offset,
        _va(dynamic_offset),
        _va(dynamic_offset),
        len(dynamic),
        len(dynamic),
        6,  # R|W
        4,
    )

    def _shdr(
        name: int,
        sh_type: int,
        flags: int,
        address: int,
        offset: int,
        size: int,
        *,
        link: int = 0,
        info: int = 0,
        alignment: int = 1,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIIIIIIIII",
            name,
            sh_type,
            flags,
            address,
            offset,
            size,
            link,
            info,
            alignment,
            entsize,
        )

    section_headers = b"".join(
        [
            b"\x00" * 40,  # null section
            _shdr(name_offsets[".text"], 1, 0x6, text_va, text_offset, len(code), alignment=16),
            _shdr(
                name_offsets[".got.plt"], 1, 0x3, _va(got_offset), got_offset, got_size, alignment=4
            ),
            _shdr(
                name_offsets[".dynstr"],
                3,
                0x2,
                _va(dynstr_offset),
                dynstr_offset,
                len(dynstr),
                alignment=1,
            ),
            _shdr(
                name_offsets[".dynsym"],
                11,
                0x2,
                _va(dynsym_offset),
                dynsym_offset,
                len(dynsym),
                link=3,
                info=1,
                alignment=4,
                entsize=16,
            ),
            _shdr(
                name_offsets[".gnu.version"],
                0x6FFFFFFF,
                0x2,
                _va(versym_offset),
                versym_offset,
                len(versym),
                link=4,
                alignment=2,
                entsize=2,
            ),
            _shdr(
                name_offsets[".gnu.version_r"],
                0x6FFFFFFE,
                0x2,
                _va(verneed_offset),
                verneed_offset,
                len(verneed),
                link=3,
                info=len(requirement_entries),
                alignment=4,
            ),
            _shdr(
                name_offsets[".rel.plt"],
                9,
                0x2,
                _va(rel_offset),
                rel_offset,
                len(rel),
                link=4,
                info=1,
                alignment=4,
                entsize=8,
            ),
            _shdr(
                name_offsets[".dynamic"],
                6,
                0x3,
                _va(dynamic_offset),
                dynamic_offset,
                len(dynamic),
                link=3,
                alignment=4,
                entsize=8,
            ),
            _shdr(name_offsets[".shstrtab"], 3, 0x0, 0, shstrtab_offset, len(names), alignment=1),
        ]
    )

    out = bytearray(header + load + dynamic_phdr)
    out += b"\x00" * (text_offset - len(out))
    out += code
    out += b"\x00" * (got_offset - len(out))
    out += b"\x00" * got_size
    out += b"\x00" * (dynstr_offset - len(out))
    out += dynstr
    out += b"\x00" * (dynsym_offset - len(out))
    out += dynsym
    out += b"\x00" * (versym_offset - len(out))
    out += versym
    out += b"\x00" * (verneed_offset - len(out))
    out += verneed
    out += b"\x00" * (rel_offset - len(out))
    out += rel
    out += b"\x00" * (dynamic_offset - len(out))
    out += dynamic
    out += b"\x00" * (shstrtab_offset - len(out))
    out += names
    out += b"\x00" * (section_header_offset - len(out))
    out += section_headers
    return bytes(out)


def append_pe_section(pe: bytes, name: str, data: bytes) -> bytes:
    """Append a section (*name*, *data*) to a minimal PE built by :func:`make_pe`.

    Used by tests that need a second section (e.g. a ``.rsrc`` resource
    section for ``rebrew binary resource``).  Appends one section header, bumps
    NumberOfSections, and places the raw data at the next file-aligned
    offset.  Returns the patched PE bytes.
    """
    lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    n_sections = struct.unpack_from("<H", pe, lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", pe, lfanew + 20)[0]
    size_of_headers = struct.unpack_from("<I", pe, lfanew + 24 + 0x3C)[0]
    file_align = struct.unpack_from("<I", pe, lfanew + 24 + 0x24)[0]
    sec_align = struct.unpack_from("<I", pe, lfanew + 24 + 0x20)[0]
    size_of_image = struct.unpack_from("<I", pe, lfanew + 24 + 0x38)[0]

    out = bytearray(pe)
    # Section headers start right after the optional header.
    sec_table = lfanew + 24 + opt_size
    new_header_off = sec_table + n_sections * 40
    raw_off = (len(out) + file_align - 1) // file_align * file_align
    out += b"\x00" * (raw_off - len(out))

    # Raw data at raw_off; VA at the next section-aligned boundary.
    va = ((size_of_image + sec_align - 1) // sec_align) * sec_align
    out += data
    raw_size = ((len(data) + file_align - 1) // file_align) * file_align

    name_field = name.encode("ascii")[:8].ljust(8, b"\x00")
    hdr = struct.pack(
        "<8sIIIIIIHHI",
        name_field,
        len(data),  # VirtualSize
        va,  # VirtualAddress
        raw_size,  # SizeOfRawData
        raw_off,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x40000040,  # INITIALIZED_DATA | READ
    )
    # Header table must fit inside the headers region.
    assert new_header_off + 40 <= size_of_headers, "section table overflow"
    out[new_header_off : new_header_off + 40] = hdr
    struct.pack_into("<H", out, lfanew + 6, n_sections + 1)
    image_size = ((va + len(data) + sec_align - 1) // sec_align) * sec_align
    struct.pack_into("<I", out, lfanew + 24 + 0x38, image_size)
    return bytes(out)


# ---------------------------------------------------------------------------
# Cross-reference probe PE
# ---------------------------------------------------------------------------

PROBE_TEXT_VA = 0x401000
PROBE_IMAGE_BASE = 0x400000


def _build_probe_code() -> tuple[bytes, dict[str, int]]:
    """Assemble the probe code; return ``(code_bytes, symbols)``.

    Layout (VAs are relative to ``PROBE_TEXT_VA``), each reference target
    patched after the layout is known:
      0x000  e8 rel32      call <lea insn>     (direct call)
      0x005  68 imm32      push <hello>        ("Hello World")
      0x00a  b8 imm32      mov eax, <game>     ("Game Boys")
      0x00f  ff 15 imm32   call [iat_slot]     (IAT call, fixed by caller)
      0x015  8d 05 imm32   lea eax, [<wide>]   ("Wide" utf16)
      0x01b  8b 05 imm32   mov eax, [<wide>]   (data read)
      0x021  83 25 imm32 00 and [<hello>], 0   (generic mem)
      0x028  c3            ret
      <blob> "Hello World\\0" "Game Boys\\0" "\\0" "W\\0i\\0d\\0e\\0\\0\\0"
    """
    refs: dict[str, int] = {}

    def emit(raw: bytes, name: str | None = None) -> None:
        if name is not None:
            refs[name] = PROBE_TEXT_VA + len(pre)
        pre.extend(raw)

    pre = bytearray()
    emit(b"\xe8" + b"\x00\x00\x00\x00", "call")  # rel patched below
    emit(b"\x68" + b"\x00\x00\x00\x00", "push")
    emit(b"\xb8" + b"\x00\x00\x00\x00", "mov")
    emit(b"\xff\x15" + b"\x00\x00\x00\x00", "iat_call")
    emit(b"\x8d\x05" + b"\x00\x00\x00\x00", "lea")
    emit(b"\x8b\x05" + b"\x00\x00\x00\x00", "mov_mem")
    emit(b"\x83\x25" + b"\x00\x00\x00\x00" + b"\x00", "and_mem")
    emit(b"\xc3")

    blob_start = PROBE_TEXT_VA + len(pre)
    # Blob layout is parity-controlled so the UTF-16 run lands on an even raw
    # offset (visible to the even-aligned UTF-16 scan) while the last ASCII
    # byte sits on an odd offset (no merge into the UTF-16 run):
    #   "Hello World\0" (12B) + "Game Boys\0" (10B) + "\0" (1B) + UTF-16 (10B)
    hello = blob_start
    game = blob_start + 12
    wide = blob_start + 23
    blob = b"Hello World\x00" + b"Game Boys\x00" + b"\x00" + b"W\x00i\x00d\x00e\x00\x00\x00"

    def patch(at: int, value: int, imm_off: int = 1) -> None:
        # Mask so a signed rel32 (e.g. a backward call) packs; bare ``<I``
        # raises on negatives and would leave the imm as zeros.
        pre[at + imm_off : at + imm_off + 4] = struct.pack("<I", value & 0xFFFFFFFF)

    # 1-byte opcodes: imm starts at +1.  Two-byte opcodes (opcode+modrm):
    # imm starts at +2.
    patch(refs["call"] - PROBE_TEXT_VA, refs["lea"] - (refs["call"] + 5), imm_off=1)
    patch(refs["push"] - PROBE_TEXT_VA, hello, imm_off=1)
    patch(refs["mov"] - PROBE_TEXT_VA, game, imm_off=1)
    patch(refs["lea"] - PROBE_TEXT_VA, wide, imm_off=2)
    patch(refs["mov_mem"] - PROBE_TEXT_VA, wide, imm_off=2)
    patch(refs["and_mem"] - PROBE_TEXT_VA, hello, imm_off=2)

    syms = {**refs, "hello": hello, "game": game, "wide": wide}
    return bytes(pre) + blob, syms


def _resolve_probe_iat_slot(pe_bytes: bytes) -> int:
    """Find the IAT slot VA for ``HeapCreate`` in a built probe PE."""
    import lief

    pe = lief.PE.parse(bytes(pe_bytes))
    if pe is None:
        raise AssertionError("probe PE failed to parse")
    for imp in pe.imports:
        for entry in imp.entries:
            if entry.name == "HeapCreate":
                return PROBE_IMAGE_BASE + entry.iat_address
    raise AssertionError("HeapCreate import not found")


def make_xref_probe(tmp_path: Path) -> tuple[Path, dict[str, int]]:
    """Build the cross-reference probe PE on disk; return ``(path, symbols)``.

    The IAT slot VA is only known after a probe build, so the PE is built
    twice: once to learn the slot, once with the ``call [iat_slot]`` operand
    patched to it.
    """
    code, syms = _build_probe_code()
    proto = make_pe(code, imports=[("KERNEL32.dll", ["HeapCreate"])])
    slot = _resolve_probe_iat_slot(proto)
    code2 = bytearray(code)
    code2[0x0F + 2 : 0x0F + 6] = struct.pack("<I", slot)
    final = make_pe(bytes(code2), imports=[("KERNEL32.dll", ["HeapCreate"])])
    path = tmp_path / "probe.exe"
    path.write_bytes(final)
    return path, {**syms, "iat_slot": slot}


#: Imports of :func:`make_import_call_pe`, in slot order.
IMPORT_CALL_NAMES = ("lstrlenW", "LocalAlloc")


def _iat_slots(pe_bytes: bytes, names: Sequence[str]) -> list[int]:
    """IAT slot VAs of *names* in a built PE, in that order."""
    import lief

    pe = lief.PE.parse(bytes(pe_bytes))
    if pe is None:
        raise AssertionError("PE failed to parse")
    base = int(pe.optional_header.imagebase)
    slots = {entry.name: base + entry.iat_address for imp in pe.imports for entry in imp.entries}
    return [slots[name] for name in names]


def le32(value: int) -> str:
    """*value* as the hex text of a little-endian 32-bit operand.

    Accepts signed immediates (``le32(-5)`` → ``fbffffff``). Bare
    ``to_bytes`` raised ``OverflowError`` on negatives, so a relative
    displacement could not be assembled through this helper.
    """
    return (value & 0xFFFFFFFF).to_bytes(4, "little").hex()


def make_import_call_pe(
    tmp_path: Path,
    assemble: Callable[[int, int], str],
    name: str = "calls.exe",
    names: tuple[str, str] = IMPORT_CALL_NAMES,
) -> tuple[Path, int, int]:
    """A PE whose ``.text`` at ``PROBE_TEXT_VA`` is ``assemble(slot_a, slot_b)`` hex.

    ``slot_a`` and ``slot_b`` are the IAT slot VAs of the two imports *names*.
    They are known only once the code length is, so *assemble* runs twice
    and must give the same length for any slot values.
    """
    imports = [("KERNEL32.dll", list(names))]
    draft = bytes.fromhex(assemble(0, 0))
    slot_a, slot_b = _iat_slots(make_pe(draft, imports=imports), names)
    code = bytes.fromhex(assemble(slot_a, slot_b))
    assert len(code) == len(draft), "assemble must not change the code length"
    final = make_pe(code, imports=imports)
    assert _iat_slots(final, names) == [slot_a, slot_b]
    path = tmp_path / name
    path.write_bytes(final)
    return path, slot_a, slot_b


def make_ne(
    *,
    segments: list[tuple[bytes, int] | tuple[bytes, int, bytes]] | None = None,
    exports: list[tuple[str, int]] | None = None,
    modules: list[str] | None = None,
    autodata: int = 0,
) -> bytes:
    """Assemble a minimal NE file.

    *segments*: list of (content, flags) or (content, flags, relocations); each
    becomes a segment aligned to the 16-byte logical sector.  A relocation
    block (``count`` word + 8-byte records) follows the content outside the
    declared length, where the NE format keeps it.  *exports*: (name, ordinal) resident-name
    entries.  *modules*: imported module names (module reference table +
    imported names table).
    """
    sector_shift = 4  # 16-byte sectors
    sector = 1 << sector_shift

    segs = segments or []
    seg_table = bytearray()
    seg_blobs: list[bytes] = []
    for content, flags, *trailer in segs:
        # pad content (and its relocation block) to sector alignment
        blob = content + (trailer[0] if trailer else b"")
        padded = blob + b"\x00" * ((-len(blob)) % sector)
        seg_blobs.append(padded)
        encoded_length = 0 if len(content) == 0x10000 else len(content)
        seg_table += struct.pack("<HHHH", 0, encoded_length, flags, encoded_length)

    # Resident names (exports) and import tables are assembled first so their
    # sizes are known; offsets are then laid out sequentially.
    resnames = bytearray()
    for name, ordinal in exports or []:
        resnames += bytes([len(name)]) + name.encode("ascii")
        resnames += struct.pack("<H", ordinal)

    impnames_payload = bytearray()
    # Record each Pascal name's offset as built; a later .index() scan per
    # module is O(n^2) in payload size and aliases duplicate names.
    modtab = bytearray()
    for m in modules or []:
        modtab += struct.pack("<H", len(impnames_payload))
        impnames_payload += bytes([len(m)]) + m.encode("ascii")

    # Layout: header | segment table | resource (0) | entry (0) | resident
    # names | module ref table | imported names table | segment data.
    ne_off = 0x100
    header_size = 0x40
    segtab_off = header_size
    restab_off = segtab_off + len(seg_table)
    entry_off = restab_off  # empty entry table
    resnames_off = entry_off
    modtab_off = resnames_off + len(resnames)
    impnames_off = modtab_off + len(modtab)
    # Segment data must start on a sector boundary (offsets are in sectors
    # relative to the file start), so pad the pre-data prefix.
    prefix = ne_off + impnames_off + len(impnames_payload)
    data_start = (prefix + sector - 1) // sector * sector

    # Segment table sector offsets are relative to the START OF THE FILE;
    # the first segment sits at data_start.
    off = data_start // sector
    for i in range(len(segs)):
        struct.pack_into("<H", seg_table, i * 8, off)
        off += len(seg_blobs[i]) // sector

    # NE header
    ne = bytearray(0x40)
    ne[0:2] = b"NE"
    ne[2] = 3  # linker version
    ne[3] = 2
    struct.pack_into("<H", ne, 0x04, entry_off)
    struct.pack_into("<H", ne, 0x06, 0)  # entry table length
    struct.pack_into("<H", ne, 0x0E, autodata)
    struct.pack_into("<H", ne, 0x1C, len(segs))
    struct.pack_into("<H", ne, 0x1E, len(modules or []))
    struct.pack_into("<H", ne, 0x22, segtab_off)
    struct.pack_into("<H", ne, 0x24, restab_off)
    struct.pack_into("<H", ne, 0x26, resnames_off)
    struct.pack_into("<H", ne, 0x28, modtab_off)
    struct.pack_into("<H", ne, 0x2A, impnames_off)
    struct.pack_into("<H", ne, 0x32, sector_shift)

    # MZ stub
    mz = bytearray(0x100)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, ne_off)

    out = bytes(mz) + bytes(ne) + bytes(seg_table) + bytes(resnames) + bytes(modtab)
    out += bytes(impnames_payload)
    out += b"\x00" * (data_start - len(out))  # pad to the sector-aligned data start
    for blob in seg_blobs:
        out += blob
    return out


def make_mz(
    image: bytes, relocations: Sequence[tuple[int, int]], *, cs: int = 0, ip: int = 0, ss: int = 0
) -> bytes:
    """Assemble a plain DOS MZ executable around *image*, the load module.

    *relocations* are ``(segment, offset)`` table entries naming the words of
    *image* that hold a segment frame.  The header is at least four
    paragraphs, the table inside it.
    """
    header_paragraphs = max(4, (0x1C + 4 * len(relocations) + 15) // 16)
    # MZ page fields are 16-bit: pages >65535 (size > ~32 MiB) cannot be
    # represented; fail loudly instead of struct.error mid-pack or wrapping.
    if header_paragraphs > 0xFFFF or len(relocations) > 0xFFFF:
        raise ValueError("make_mz: header/relocation count exceeds 16-bit MZ field")
    header = bytearray(header_paragraphs * 16)
    size = len(header) + len(image)
    if (size + 511) // 512 > 0xFFFF:
        raise ValueError("make_mz: image too large for 16-bit MZ page count")
    struct.pack_into(
        "<2sHHHHHHHHHHHH",
        header,
        0,
        b"MZ",
        size % 512,
        (size + 511) // 512,
        len(relocations),
        header_paragraphs,
        0,
        0xFFFF,
        ss,
        0x100,
        0,
        ip,
        cs,
        0x1C,
    )
    for i, (segment, offset) in enumerate(relocations):
        struct.pack_into("<HH", header, 0x1C + 4 * i, offset, segment)
    return bytes(header) + image


#: A 16-bit library function without a ``push bp`` prologue: 33 bytes ending in
#: ``ret``, so a copy of it in a data segment does not look like code to the
#: NE segment probe.
DOS_LIB_FUNC = bytes.fromhex("b83412bb7856b9bc7abaf0de03c32bc133c28bd88bcb8bd040434142484b494ac3")
#: Where :func:`make_linked_dos_program` puts it: not on a 16-byte stride.
DOS_LIB_FUNC_OFFSET = 0x23
#: Bytes of its two code segments, ahead of the data segment.
DOS_CODE_BYTES = 0x300


def make_linked_dos_program(sig_dir: Path) -> Path:
    """Write ``PROG.EXE`` beside *sig_dir* and its library function's pattern into ``sig_dir/lib.pat``.

    The MZ load module: a code segment holding the function, a second code
    segment it calls far, a data segment holding a copy of the function on
    the 16-byte stride (0x380), named by ``mov ax, seg``, and a stack.
    """
    from rebrew.library.gen_flirt_pat import bytes_to_pat_line

    first = bytearray(b"\x90" * 0x100)
    first[0:9] = b"\x9a\x00\x00\x10\x00\xb8\x30\x00\xcb"  # call far 0010:0000; mov ax, 0030; retf
    first[DOS_LIB_FUNC_OFFSET : DOS_LIB_FUNC_OFFSET + len(DOS_LIB_FUNC)] = DOS_LIB_FUNC
    second = b"\xcb" + b"\x90" * 0x1FF
    data = bytearray(0x100)
    data[0x80 : 0x80 + len(DOS_LIB_FUNC)] = DOS_LIB_FUNC
    image = bytes(first) + second + bytes(data) + bytes(0x40)
    binary = sig_dir.parent / "PROG.EXE"
    binary.write_bytes(make_mz(image, [(0, 3), (0, 6)], ss=0x40))
    sig_dir.mkdir(parents=True, exist_ok=True)
    pattern = bytes_to_pat_line("_libfunc", DOS_LIB_FUNC, set())
    (sig_dir / "lib.pat").write_text(f"{pattern}\n---\n", encoding="utf-8")
    return binary
