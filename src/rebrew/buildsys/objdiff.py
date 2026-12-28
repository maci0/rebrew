"""Generate an objdiff project for GUI byte-diffing.

objdiff (https://github.com/encounter/objdiff) is the decomp-scene's diffing
GUI: it shows per-function byte diffs between a *target* object (from the
original binary) and a *base* object (compiled from current source), with
instruction-level rendering. Rebrew can supply COFF or ELF objects, including
x86 and x86_64 output from MSVC, MinGW (e.g. ``mingw-16.2.0``) and GCC.

This module provides two entry points:

- ``rebrew export objdiff --output objdiff.json`` synthesizes one COFF or
  ELF target object per eligible source file, using the source bindings
  for names and reference byte ranges. A file with no extractable
  function bytes contributes no unit.
- ``rebrew build objdiff-driver <target> <base-object>`` — the ``custom_make``
  shim objdiff invokes to rebuild a base object: maps the object path back
  to its source file and compiles it with the project's per-file toolchain
  and flags (the same resolution ``rebrew test``/``verify`` use).

Target objects carry no relocations (the reference binary gives raw bytes);
objdiff compares these raw bytes with the compiled base object's bytes.
"""

from __future__ import annotations

from pathlib import Path
lazy import contextlib
lazy import json
lazy import struct
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import console, error_exit, json_print, require_config
lazy from rebrew.config import target_module
lazy from rebrew.metadata.bindings import iter_source_bindings
lazy from rebrew.source.discovery import contained_path, iter_sources, source_exts, source_roots
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    counted,
    error_text,
    safe_shlex_split,
    try_parse_int,
    untrusted_ident,
)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew export objdiff  # Write objdiff.json and copy the target objects\n\n"
    "  # Custom paths\n"
    "  rebrew export objdiff --output objdiff.json --target-dir build/objdiff\n\n"
    "  # Write the project and target objects; print a JSON summary\n"
    "  rebrew export objdiff --output output/objdiff.json --json\n"
)

app = typer.Typer(
    help="Generate an objdiff project (target objects + objdiff.json) for GUI diffing.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

# COFF constants (little-endian).
_IMAGE_FILE_MACHINE_I386 = 0x014C
_COFF_MACHINE_BY_ARCH: dict[str, int] = {
    "x86_32": 0x014C,
    "x86_64": 0x8664,
    "arm32": 0x01C0,
    "arm32-thumb": 0x01C4,
    "thumb": 0x01C4,
    "mips32": 0x0166,
    "ppc32": 0x01F0,
}
_ELF_MACHINE_BY_ARCH: dict[str, int] = {
    "x86_32": 3,
    "x86_64": 62,
    "arm32": 40,
    "arm32-thumb": 40,
    "thumb": 40,
    "arm64": 183,
    "mips32": 8,
    "mips64": 8,
    "ppc32": 20,
    "ppc64": 21,
    "sh2": 42,
    "xtensa": 94,
}
_IMAGE_SCN_CNT_CODE = 0x00000020
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SYM_CLASS_EXTERNAL = 2
_SECTION_CHARS = _IMAGE_SCN_CNT_CODE | _IMAGE_SCN_MEM_EXECUTE | _IMAGE_SCN_MEM_READ

#: Largest ``.text`` body either writer can name: COFF stores the section
#: size in a u32, so a bigger placement would wrap/truncate there and, in the
#: packer, attempt a multi-gigabyte zero pad before any pack could refuse it.
_MAX_PLACED_SECTION_BYTES = 0xFFFFFFFF


def _pack_placed_functions(
    functions: list[tuple[str, int, bytes]],
) -> tuple[bytes, list[tuple[str, int, int]]]:
    """Lay out ``(symbol, offset, bytes)`` into one contiguous ``.text`` body."""
    # bytearray: ``bytes +=`` recopies the whole body per function (O(n^2)
    # on a .text section with one blob per function).
    body = bytearray()
    symbols: list[tuple[str, int, int]] = []
    for name, offset, blob in functions:
        # ``type(offset) is int`` excludes bool (``True`` silently placed at
        # 1) and float (``1.5`` died mid-pack on the pad multiply); a negative
        # offset only read as "overlap" against a body that had already grown.
        if type(offset) is not int:
            raise ValueError(
                f"placement offset for {name!r} must be an int, got {type(offset).__name__}"
            )
        if offset < 0:
            raise ValueError(f"negative placement offset {offset} for {name!r}")
        if offset + len(blob) > _MAX_PLACED_SECTION_BYTES:
            raise ValueError(
                f"placement for {name!r} at offset {offset} ({len(blob):,} bytes) exceeds the {_MAX_PLACED_SECTION_BYTES}-byte section limit"
            )
        pad = offset - len(body)
        if pad > 0:
            body += b"\x00" * pad
        elif pad < 0:
            raise ValueError(
                f"overlapping placement for {name!r} at offset {offset} "
                f"(section already {len(body):,} bytes)"
            )
        body += blob
        symbols.append((name, offset, len(blob)))
    return bytes(body), symbols


def write_elf_object(
    path: Path,
    functions: list[tuple[str, int, bytes]],
    *,
    arch: str = "x86_32",
    pointer_size: int = 4,
    endian: str = "little",
) -> None:
    """Write a minimal relocatable ELF (``ET_REL``) object with one ``.text`` section.

    Respects *arch* (``e_machine``), *pointer_size* (4 -> ELF32, 8 -> ELF64),
    and *endian* (``"little"`` or ``"big"``). Emits ``.text``, ``.symtab``,
    ``.strtab``, and ``.shstrtab`` with one global ``STT_FUNC`` symbol per entry.
    """
    is_64 = pointer_size == 8
    if not is_64:
        # Reject before packing copies a near-u32 body just to refuse it:
        # ELF32 must fit .text plus symtab/strtab/shstrtab and section
        # headers under the u32 offset limit. Overhead bound: header 52 +
        # symtab (16 + 16/symbol) + strtab (names + slop) + shstrtab 32 +
        # 5 * 40-byte section headers, each align-padded by at most 3.
        body_end = 0
        strtab_len = 1
        for _name, _off, _blob in functions:
            if type(_off) is int and _off >= 0:
                body_end = max(body_end, _off + len(_blob))
            with contextlib.suppress(UnicodeEncodeError, AttributeError):
                strtab_len += len(_name.encode("utf-8")) + 1
        overhead = 52 + 16 + 16 * len(functions) + strtab_len + 32 + 5 * 40 + 16
        if body_end + overhead > _MAX_PLACED_SECTION_BYTES:
            raise ValueError(
                f"ELF32 object with a {body_end}-byte .text body exceeds the "
                f"{_MAX_PLACED_SECTION_BYTES}-byte ELF32 offset limit"
            )
    body, symbols = _pack_placed_functions(functions)
    endian_prefix = ">" if endian == "big" else "<"
    machine = _ELF_MACHINE_BY_ARCH.get(arch.lower(), 3)

    strtab = bytearray(b"\x00")
    sym_name_offsets: list[int] = []
    for name, _offset, _size in symbols:
        try:
            raw = name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"symbol name {name!r} is not valid Unicode") from exc
        sym_name_offsets.append(len(strtab))
        strtab.extend(raw + b"\x00")

    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    shname_text = 1
    shname_symtab = shstrtab.index(b".symtab\x00")
    shname_strtab = shstrtab.index(b".strtab\x00")
    shname_shstrtab = shstrtab.index(b".shstrtab\x00")

    sym_entry_size = 24 if is_64 else 16
    symtab = bytearray(sym_entry_size)  # STN_UNDEF
    for name_off, (_name, offset, size) in zip(sym_name_offsets, symbols, strict=True):
        if is_64:
            symtab.extend(struct.pack(f"{endian_prefix}IBBHQQ", name_off, 0x12, 0, 1, offset, size))
        else:
            symtab.extend(struct.pack(f"{endian_prefix}IIIBBH", name_off, offset, size, 0x12, 0, 1))

    ehdr_size = 64 if is_64 else 52
    shdr_size = 64 if is_64 else 40
    align = 8 if is_64 else 4

    def _align(val: int) -> int:
        return (val + align - 1) & ~(align - 1)

    text_off = ehdr_size
    symtab_off = _align(text_off + len(body))
    strtab_off = symtab_off + len(symtab)
    shstrtab_off = strtab_off + len(strtab)
    shoff = _align(shstrtab_off + len(shstrtab))
    # ELF32 stores these offsets/sizes in u32 fields, while
    # _pack_placed_functions bounds only the .text body: a body just under
    # the u32 cap pushes symtab_off/shoff past it and struct.pack then
    # dies with a bare error instead of this ValueError. The body bytes
    # are already in memory, so refusing here allocates nothing more.
    if not is_64 and (
        symtab_off > _MAX_PLACED_SECTION_BYTES
        or strtab_off > _MAX_PLACED_SECTION_BYTES
        or shstrtab_off > _MAX_PLACED_SECTION_BYTES
        or shoff > _MAX_PLACED_SECTION_BYTES
    ):
        raise ValueError(
            f"ELF32 object with a {len(body)}-byte .text body exceeds the "
            f"{_MAX_PLACED_SECTION_BYTES}-byte ELF32 offset limit"
        )

    ei_class = 2 if is_64 else 1
    ei_data = 2 if endian == "big" else 1
    e_ident = b"\x7fELF" + bytes((ei_class, ei_data, 1, 0)) + b"\x00" * 8
    ehdr_fmt = f"{endian_prefix}16sHHIQQQIHHHHHH" if is_64 else f"{endian_prefix}16sHHIIIIIHHHHHH"
    ehdr = struct.pack(
        ehdr_fmt,
        e_ident,
        1,  # e_type: ET_REL
        machine,
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        shoff,
        0,  # e_flags
        ehdr_size,
        0,  # e_phentsize
        0,  # e_phnum
        shdr_size,
        5,  # e_shnum
        4,  # e_shstrndx
    )

    def _shdr(
        name: int,
        sh_type: int,
        flags: int,
        offset: int,
        size: int,
        *,
        link: int = 0,
        info: int = 0,
        addralign: int = 1,
        entsize: int = 0,
    ) -> bytes:
        fmt = f"{endian_prefix}IIQQQQIIQQ" if is_64 else f"{endian_prefix}IIIIIIIIII"
        return struct.pack(
            fmt, name, sh_type, flags, 0, offset, size, link, info, addralign, entsize
        )

    shdrs = b"".join(
        [
            b"\x00" * shdr_size,
            _shdr(shname_text, 1, 0x6, text_off, len(body), addralign=align),
            _shdr(
                shname_symtab,
                2,
                0,
                symtab_off,
                len(symtab),
                link=3,
                info=1,
                addralign=align,
                entsize=sym_entry_size,
            ),
            _shdr(shname_strtab, 3, 0, strtab_off, len(strtab), addralign=1),
            _shdr(shname_shstrtab, 3, 0, shstrtab_off, len(shstrtab), addralign=1),
        ]
    )

    out = bytearray(ehdr)
    out.extend(body)
    out.extend(b"\x00" * (symtab_off - len(out)))
    out.extend(symtab)
    out.extend(strtab)
    out.extend(shstrtab)
    out.extend(b"\x00" * (shoff - len(out)))
    out.extend(shdrs)
    atomic_write_bytes(path, bytes(out))


def write_coff_object(
    path: Path,
    functions: list[tuple[str, int, bytes]],
    *,
    machine: int = _IMAGE_FILE_MACHINE_I386,
) -> None:
    """Write a minimal COFF object with one ``.text`` section.

    *functions* is ``(symbol_name, offset_in_section, bytes)`` — the caller
    places each function at its file-relative offset (usually
    ``va - min_va``) so symbol offsets mirror the original addresses.
    Relocations are omitted (target objects are raw-byte references).

    *machine* defaults to i386. Target synthesis passes the configured
    architecture's machine constant, for example ``0x01C0`` for ARM.
    """
    body, placed = _pack_placed_functions(functions)
    symbols = [(name, offset) for name, offset, _size in placed]

    raw_offset = 20 + 40  # file header + one section header
    sec_name = b".text"
    sec_hdr = sec_name.ljust(8, b"\x00") + struct.pack(
        "<IIIIIIHHI", len(body), 0, len(body), raw_offset, 0, 0, 0, 0, _SECTION_CHARS
    )

    sym_entries: list[bytes] = []
    long_names: list[bytes] = []
    strtab_offset = 4

    def _name_field(name: str) -> bytes:
        nonlocal strtab_offset
        # ``errors="replace"`` would write U+FFFD over a character that is not
        # Unicode, renaming the symbol so the object no longer names the function.
        try:
            raw = name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"symbol name {name!r} is not valid Unicode") from exc
        if len(raw) <= 8:
            return raw.ljust(8, b"\x00")
        entry = raw + b"\x00"
        offset = strtab_offset
        long_names.append(entry)
        strtab_offset += len(entry)
        return struct.pack("<II", 0, offset)

    for name, offset in symbols:
        # COFF symbol: Name[8] Value(4) Section(2) Type(2) Class(1) Aux(1).
        # The 18-byte width determines the string-table offset.
        sym_entries.append(
            _name_field(name) + struct.pack("<IHHBB", offset, 1, 0x20, _IMAGE_SYM_CLASS_EXTERNAL, 0)
        )
    string_table = struct.pack("<I", strtab_offset) + b"".join(long_names)

    sym_offset = raw_offset + len(body)
    n_syms = len(sym_entries)
    file_hdr = struct.pack(
        "<HHIIIHH",
        machine,
        1,  # NumberOfSections
        0,  # TimeDateStamp
        sym_offset,
        n_syms,
        0,  # SizeOfOptionalHeader
        0,  # Characteristics (relocatable object)
    )
    atomic_write_bytes(path, file_hdr + sec_hdr + body + b"".join(sym_entries) + string_table)


def _synthesize_target_objects(cfg: Any, out_dir: Path) -> list[dict[str, Any]]:
    """Write target objects for sources with extractable function bytes.

    Returns the unit descriptors (name, target_path, base_path).
    """
    sources = list(iter_sources(cfg.reversed_dir, cfg))
    target_module_name = target_module(cfg)
    units: list[dict[str, Any]] = []
    out_dir.mkdir(parents=True, exist_ok=True)

    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    bin_info = None
    bin_load_error: Exception | None = None
    try:
        bin_info = load_binary(cfg.target_binary)
    except Exception as exc:
        bin_load_error = exc

    for path, annos in iter_source_bindings(
        sources,
        target=target_module_name,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        inventory_only=True,
    ):
        fns: list[tuple[str, int, bytes]] = []
        for a in annos:
            if a.is_data:
                continue
            va = try_parse_int(a.va)
            if va is None:
                continue
            size = try_parse_int(a.size or 0) or 0
            if size <= 0:
                continue
            try:
                if bin_info is None:
                    raise bin_load_error or RuntimeError("target binary unavailable")
                raw = extract_bytes_at_va(bin_info, va, size, trim_padding=False) or b""
            except Exception as exc:
                console.print(
                    f"[yellow]warning:[/yellow] skipping 0x{va:08x} "
                    f"({untrusted_ident(a.symbol or a.name or 'unnamed')}): failed to extract bytes "
                    f"({untrusted_ident(exc.__class__.__name__)}: {error_text(untrusted_ident(exc))})"
                )
                continue
            if not raw:
                console.print(
                    f"[yellow]warning:[/yellow] skipping 0x{va:08x} "
                    f"({untrusted_ident(a.symbol or a.name or 'unnamed')}): empty extract "
                    f"(VA/size outside the binary?)"
                )
                continue
            fns.append((a.symbol or a.name or f"func_{va:08x}", va, raw))
        if not fns:
            continue
        # write_coff_object writes functions in list order and rejects a
        # decreasing offset as an overlap; annotations come in source order,
        # which need not be VA order, so sort by VA first.
        fns.sort(key=lambda t: t[1])
        base_va = fns[0][1]
        # Place functions at their (va - base_va) offsets so the object's
        # address space mirrors the binary layout.
        placed = [(name, va - base_va, raw) for name, va, raw in fns]
        file_rel = path.relative_to(cfg.reversed_dir).as_posix()
        target_path = out_dir / f"{file_rel}.o"
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_fmt = (getattr(cfg, "format", "") or getattr(cfg, "binary_format", "") or "").lower()
        arch = str(getattr(cfg, "arch", "") or "x86_32")
        if target_fmt == "elf":
            parsed_ptr = try_parse_int(getattr(cfg, "pointer_size", 0) or 0)
            pointer_size = parsed_ptr if parsed_ptr in (4, 8) else (8 if arch.endswith("64") else 4)
            endian = str(getattr(cfg, "endian", "") or "")
            if not endian:
                binary_path = getattr(cfg, "target_binary", None)
                if binary_path is not None and Path(binary_path).is_file():
                    from rebrew.formats.binary_loader import sniff_image_endian

                    endian = sniff_image_endian(Path(binary_path))
                if not endian:
                    from rebrew.config import arch_byte_order

                    endian = arch_byte_order(arch)
            write_elf_object(
                target_path,
                placed,
                arch=arch,
                pointer_size=pointer_size,
                endian=endian,
            )
        else:
            machine = _COFF_MACHINE_BY_ARCH.get(arch.lower(), _IMAGE_FILE_MACHINE_I386)
            write_coff_object(target_path, placed, machine=machine)
        base_path = Path("build/objdiff/current") / f"{file_rel}.o"
        units.append(
            {
                "name": file_rel,
                "target_path": target_path.as_posix(),
                "base_path": base_path.as_posix(),
            }
        )
    return units


def _build_one_object(cfg: Any, base_object: Path, *, json_mode: bool = False) -> None:
    """Compile the source file behind *base_object* and write the object.

    The object path is ``build/objdiff/current/<filepath>.o``; the source is
    ``<reversed_dir>/<filepath>``.  Compiles with the same per-file
    toolchain/flag resolution as ``rebrew test``/``verify``.
    """
    rel = base_object.as_posix()
    target_module_name = "build/objdiff/current/"
    idx = rel.find(target_module_name)
    if idx >= 0:
        # Strip the base dir whether the path arrived relative
        # ("build/objdiff/current/funcs/a.c.o") or absolute: objdiff
        # passes the configured base_path verbatim, which may be either.
        rel = rel[idx + len(target_module_name) :]
    if not rel.endswith(".o"):
        error_exit(
            f"rebrew build objdiff-driver: unexpected object path {base_object}",
            json_mode=json_mode,
        )
    source_rel = rel[: -len(".o")]
    source = contained_path(source_roots(cfg), source_rel)
    if source is None:
        error_exit(
            f"rebrew build objdiff-driver: source path escapes the project: {source_rel}",
            json_mode=json_mode,
        )
    if not source.exists():
        error_exit(
            f"rebrew build objdiff-driver: no source file for {source_rel} ({source})",
            json_mode=json_mode,
        )

    # Resolve the annotation's toolchain and flags just as test and verify do.
    from rebrew.compiler.compile import compile_to_obj
    from rebrew.compiler.overrides import resolve_compile_overrides
    from rebrew.metadata.bindings import read_source_bindings

    annos = read_source_bindings(
        source,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    ann = annos[0] if annos else None
    toolchain, cflags = resolve_compile_overrides(
        cfg,
        source.parent,
        getattr(ann, "toolchain", "") if ann else "",
        getattr(ann, "cflags", "") if ann else "",
        getattr(ann, "module", "") if ann else "",
    )
    obj_path, err = compile_to_obj(
        cfg,
        source,
        safe_shlex_split(cflags),
        base_object.parent,
        obj_name=base_object.name,
        toolchain=toolchain,
        use_cache=False,
    )
    if obj_path is None:
        error_exit(f"rebrew build objdiff-driver: compile failed: {err}", json_mode=json_mode)
    if json_mode:
        json_print({"output": str(base_object)})
    else:
        console.print(f"Built {base_object}")


def _watch_patterns(cfg: Any) -> list[str]:
    """objdiff watch globs for the project's source tree.

    Derive watch patterns from ``cfg.reversed_dir`` so edits trigger rebuilds
    even when the project uses a source root outside ``src/``.
    """
    from rebrew.utils import rel_display_path

    root = getattr(cfg, "root", None)
    prefix = ""
    if root:
        rel = rel_display_path(cfg.reversed_dir, root)
        if rel not in (".", ""):
            prefix = f"{rel}/"
    return [f"{prefix}**/*{ext}" for ext in source_exts(cfg)] + [f"{prefix}**/*.h"]


@app.callback(invoke_without_command=True)
def main(
    output: Path = typer.Option(
        Path("objdiff.json"), "--output", "-o", help="Output objdiff config path"
    ),
    target_dir: Path = typer.Option(
        Path("build/objdiff/target"),
        "--target-dir",
        help="Where synthesized target objects are written",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Generate an objdiff project: target objects + objdiff.json."""
    cfg = require_config(target=target, json_mode=json_output)
    units = _synthesize_target_objects(cfg, target_dir)
    if not units:
        error_exit("no annotated functions found, nothing to diff", json_mode=json_output)

    doc: dict[str, Any] = {
        "min_version": "2.0.0",
        "custom_make": "rebrew",
        "custom_args": ["build", "objdiff-driver", cfg.target_name],
        "build_base": True,
        "units": units,
        "watch_patterns": _watch_patterns(cfg),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(output, json.dumps(doc, indent=2), encoding="utf-8")

    if json_output:
        json_print({"output": str(output), "units": len(units)})
        return
    console.print(f"Wrote objdiff project: {output}")
    console.print(
        f"  [dim]{counted(len(units), 'unit')}, {counted(len(units), 'target object')} in {target_dir}[/dim]"
    )
    console.print(
        "[dim]Open objdiff.json in the objdiff GUI; it rebuilds base objects "
        "via 'rebrew build objdiff-driver' on demand.[/dim]"
    )


def build_main(
    target_name: str = typer.Argument(..., help="Project target to compile"),
    base_object: Path = typer.Argument(..., help="Base object path supplied by objdiff"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Rebuild an objdiff base object using its source's toolchain and flags."""
    cfg = require_config(target=target_name, json_mode=json_output)
    _build_one_object(cfg, base_object, json_mode=json_output)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
