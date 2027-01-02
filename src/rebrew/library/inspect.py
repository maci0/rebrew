"""List what each member of a COFF archive defines, references, and allocates.

Reproducing a link order needs facts LINK only implies.  A member is pulled
in by the first unresolved symbol it defines, and ``/OPT:REF`` later drops its
unreferenced COMDAT code, so a member can be loaded only for its data: its
``.data``/``.bss`` still occupy the image and its undefined symbols still pull
further members (``__imp_*`` references pull import-library members).  This
command answers, per member: section names, sizes, alignment and COMDAT flag;
external definitions with their section; absolute symbols with their value;
COMMON (communal) data with its size;
weak aliases; and undefined references.  ``--refs`` and ``--defines`` invert
that table for one symbol.

Short import members (the 20-byte ``0000 FFFF`` header of an import library)
carry no sections; LINK synthesizes the thunk and IAT slot from the DLL name
and imported name they hold, which are printed instead.

OMF libraries list module names, supported code symbols, and import definitions.

Usage:

    rebrew library inspect LIBCMT.LIB --member mbctype.obj
    rebrew library inspect LIBCMT.LIB --refs __imp__GetCPInfo@8
    rebrew library inspect KERNEL32 --defines __imp__GetCPInfo@8 --json
"""

from __future__ import annotations

import struct
lazy from contextlib import suppress
lazy from functools import partial
lazy from pathlib import Path, PureWindowsPath
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
)
lazy from rebrew.formats.archives import parse_archive, stock_lib_cache
lazy from rebrew.formats.binary_loader import decode_binary_name, lief
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.formats.omf16 import Omf16Error, is_omf16, omf_imports, omf_symbols
lazy from rebrew.library.gen_flirt_pat import parse_coff_aliases
lazy from rebrew.utils import container_runtime, counted, fold_ident, try_parse_int

# IMAGE_FILE_HEADER is 20 bytes; a short import header starts with Sig1=0, Sig2=0xFFFF.
_IMPORT_SIGNATURE = b"\x00\x00\xff\xff"
_IMPORT_HEADER = struct.Struct("<HHHHIIHH")
# IMPORT_OBJECT_HEADER Type field: bits 0-1 import type, bits 2-4 name type.
_IMPORT_TYPES = ("code", "data", "const")
_NAME_ORDINAL, _NAME_NAME, _NAME_NOPREFIX = range(3)
# Section characteristics (PE/COFF spec).
_SCN_CNT_UNINITIALIZED_DATA = 0x80
_SCN_LNK_COMDAT = 0x1000
_SCN_ALIGN_SHIFT = 20
_SCN_ALIGN_MASK = 0xF
_SYM_ABSOLUTE = -1

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Sections, definitions, references\n"
    "  rebrew library inspect LIBCMT.LIB --member mbctype.obj\n\n"
    "  # Members referencing a symbol\n"
    "  rebrew library inspect LIBCMT.LIB --refs __imp__GetCPInfo@8\n\n"
    "  # Configured archive by name\n"
    "  rebrew library inspect KERNEL32 --defines __imp__GetCPInfo@8 --json\n\n"
    "  rebrew library inspect LIBCMT.LIB --offset 20 --limit 10 --json\n\n"
    "[dim]LIBRARY is a path, or a targets.<name>.external_libs key or spec from rebrew-project.toml; a bare spec resolves to the stock archive cached under .scratch/ (extracted from the toolchain image when missing or invalid).[/dim]"
)

app = typer.Typer(
    help=(
        "List the members of a library archive with their sections, symbols and imports.\n\n"
        "Reads OMF and COFF archives. Sections show size, alignment and COMDAT; symbols are "
        "defined, COMMON or undefined."
    ),
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _import_name(symbol: str, name_type: int) -> str | None:
    """The name LINK writes to the import table for a short import member."""
    if name_type == _NAME_ORDINAL:
        return None
    if name_type == _NAME_NAME:
        return symbol
    # NOPREFIX drops one leading ?, @ or _; UNDECORATE also cuts at the first @.
    stripped = symbol[1:] if symbol[:1] in ("?", "@", "_") else symbol
    if name_type == _NAME_NOPREFIX:
        return stripped
    return stripped.split("@", 1)[0]


def inspect_import(member: str, body: bytes) -> dict[str, Any]:
    """Describe a short import member: DLL, symbol, imported name or ordinal."""
    if len(body) < _IMPORT_HEADER.size:
        raise ValueError(f"{member}: truncated import header")
    _, _, _, _, _, size, ordinal_hint, flags = _IMPORT_HEADER.unpack_from(body)
    strings = body[_IMPORT_HEADER.size : _IMPORT_HEADER.size + size].split(b"\0")
    if len(strings) < 2:
        raise ValueError(f"{member}: import member lacks symbol and DLL names")
    symbol = decode_binary_name(strings[0])
    dll = decode_binary_name(strings[1])
    import_type = flags & 0x3
    name_type = (flags >> 2) & 0x7
    kind = _IMPORT_TYPES[import_type] if import_type < len(_IMPORT_TYPES) else str(import_type)
    defines = [f"__imp_{symbol}"] + ([symbol] if kind == "code" else [])
    return {
        "member": member,
        "kind": "import",
        "dll": dll,
        "symbol": symbol,
        "type": kind,
        "import_name": _import_name(symbol, name_type),
        "ordinal": ordinal_hint if name_type == _NAME_ORDINAL else None,
        "hint": ordinal_hint if name_type != _NAME_ORDINAL else None,
        "defines": defines,
    }


def _section_row(index: int, section: Any) -> dict[str, Any]:
    chars = try_parse_int(section.characteristics) or 0
    align_bits = (chars >> _SCN_ALIGN_SHIFT) & _SCN_ALIGN_MASK
    size = try_parse_int(section.sizeof_raw_data)
    return {
        "index": index,
        "name": str(section.name),
        "size": size if size is not None and size >= 0 else 0,
        "align": 1 << (align_bits - 1) if align_bits else None,
        "comdat": bool(chars & _SCN_LNK_COMDAT),
        "uninitialized": bool(chars & _SCN_CNT_UNINITIALIZED_DATA),
        "characteristics": f"0x{chars:08x}",
    }


def inspect_coff(member: str, body: bytes) -> dict[str, Any]:
    """Describe a COFF object member: sections and external symbols."""
    loaded = load_coff(body)
    if loaded is None:
        return {"member": member, "kind": "unparsed"}
    coff, symbols, names = loaded
    sections = [_section_row(i, s) for i, s in enumerate(coff.sections, start=1)]
    defined: list[dict[str, Any]] = []
    common: list[dict[str, Any]] = []
    undefined: list[str] = []
    seen_undefined: set[str] = set()
    external = lief.COFF.Symbol.STORAGE_CLASS.EXTERNAL
    for sym, name in zip(symbols, names, strict=True):
        if sym.storage_class != external:
            continue
        index = try_parse_int(sym.section_idx)
        if index is None:
            continue
        if index > 0:
            section = sections[index - 1]["name"] if index <= len(sections) else None
            defined.append({"name": name, "section": section, "section_index": index})
        elif index == _SYM_ABSOLUTE:
            absolute = try_parse_int(sym.value)
            row: dict[str, Any] = {
                "name": name,
                "section": None,
                "section_index": index,
            }
            if absolute is not None:
                row["value"] = absolute
            defined.append(row)
        elif index < 0:
            defined.append({"name": name, "section": None, "section_index": index})
        elif sym.value:
            common_size = try_parse_int(sym.value)
            if common_size is not None and common_size > 0:
                common.append({"name": name, "size": common_size})
        elif name not in seen_undefined:
            seen_undefined.add(name)
            undefined.append(name)
    aliases = [{"name": a, "target": t} for a, t in parse_coff_aliases(body, loaded=loaded)]
    return {
        "member": member,
        "kind": "coff",
        "sections": sections,
        "defined": defined,
        "common": common,
        "aliases": aliases,
        "undefined": undefined,
    }


def inspect_archive(
    path: Path, *, wanted: set[str] | None = None, imports_only: bool = False
) -> list[dict[str, Any]]:
    """One row per archive member, in archive order.

    When *wanted* is non-empty, only matching members are parsed.  When
    *imports_only* is True, COFF object members are skipped without invoking
    LIEF.
    """
    rows = []
    member_filter = partial(_member_selected, wanted=wanted) if wanted else None
    members = parse_archive(
        str(path),
        allow_omf=True,
        member_filter=member_filter,
        member_prefixes=(_IMPORT_SIGNATURE, b"\x80", b"\x82") if imports_only else (),
    )
    try:
        for member, body in members:
            if body[:4] == _IMPORT_SIGNATURE:
                rows.append(inspect_import(member, body))
            elif body[:1] in {b"\x80", b"\x82"}:
                imports = [
                    {"symbol": symbol, "dll": dll, "import_name": name, "ordinal": ordinal}
                    for symbol, dll, name, ordinal in omf_imports(body)
                ]
                if imports_only and not imports:
                    continue
                names: list[str] = []
                if not imports_only and is_omf16(body):
                    with suppress(Omf16Error):
                        names = omf_symbols(member, data=body)
                rows.append(
                    {"member": member, "kind": "omf", "code_symbols": names, "imports": imports}
                )
            elif not imports_only:
                rows.append(inspect_coff(member, body))
    finally:
        close = getattr(members, "close", None)
        if close is not None:
            close()
    return rows


def definitions_of(row: dict[str, Any], symbol: str) -> list[str]:
    """How *row* defines *symbol*: section, absolute value, common, alias or import."""
    if row["kind"] == "import":
        return ["import"] if symbol in row["defines"] else []
    if row["kind"] == "omf":
        found = ["code"] if symbol in row["code_symbols"] else []
        if any(entry["symbol"] == symbol for entry in row["imports"]):
            found.append("import")
        return found
    if row["kind"] != "coff":
        return []
    found = [
        f"absolute:{d['value']:#x}"
        if d["section_index"] == _SYM_ABSOLUTE
        else f"section:{d['section']}"
        for d in row["defined"]
        if d["name"] == symbol
    ]
    found += ["common" for c in row["common"] if c["name"] == symbol]
    found += ["alias" for a in row["aliases"] if a["name"] == symbol]
    return found


def _member_selected(member: str, wanted: set[str]) -> bool:
    if not wanted:
        return True
    if fold_ident(member) in wanted:
        return True
    if member.endswith(("/", "\\")):
        return fold_ident(PureWindowsPath(member).name) in wanted
    sep = max(member.rfind("\\"), member.rfind("/"))
    return sep >= 0 and fold_ident(member[sep + 1 :]) in wanted


def resolve_archive(library: str, target: str | None, *, json_mode: bool) -> Path:
    """A path as given, else the configured ``external_libs`` archive named *library*.

    A key (``LIBCMT``) or spec (``LIBCMT.lib``) selects the entry.  A spec with
    a directory is absolute or relative to the project root. A bare spec uses
    the stock archive under ``.scratch/``. A missing or invalid cache entry is
    extracted from the toolchain image.
    """
    from rebrew.compiler.toolchain import ToolchainError
    from rebrew.library.match import ensure_stock_lib, stock_lib_current

    given = Path(library)
    if given.is_file():
        return given
    cfg = require_config(target=target, json_mode=json_mode)
    wanted = fold_ident(library)
    specs = [
        spec.strip()
        for key, spec in (getattr(cfg, "external_libs", None) or {}).items()
        if (spec or "").strip()
        and wanted
        in {fold_ident(key), fold_ident(spec.strip()), fold_ident(PureWindowsPath(spec).stem)}
    ]
    if not specs:
        error_exit(
            f"{library} is neither a file nor a targets.<name>.external_libs entry",
            json_mode=json_mode,
        )
    spec = specs[0]
    if "/" in spec or "\\" in spec:
        path = Path(spec.replace("\\", "/"))
        path = path if path.is_absolute() else cfg.root / path
        if not path.is_file():
            error_exit(f"configured archive {path} does not exist", json_mode=json_mode)
        return path
    for name in (spec, spec.upper()):
        cached = stock_lib_cache(cfg.root, name, cfg.compiler_profile)
        if stock_lib_current(cached, profile=cfg.compiler_profile, name=name):
            return cached
    cached = stock_lib_cache(cfg.root, spec, cfg.compiler_profile)
    try:
        if not ensure_stock_lib(cached, profile=cfg.compiler_profile, name=spec):
            error_exit(
                f"{spec} is not cached intact and {container_runtime()} "
                "is not available to extract it",
                json_mode=json_mode,
            )
    except ToolchainError as exc:
        error_exit(str(exc), json_mode=json_mode, code=EXIT_ERROR)
    return cached


def _say(text: str) -> None:
    """Print archive-derived text literally: no markup, highlighting, or hard wraps."""
    console.print(text, markup=False, highlight=False, soft_wrap=True)


def _print_member(row: dict[str, Any]) -> None:
    if row["kind"] == "import":
        target = row["import_name"] or f"ordinal {row['ordinal']}"
        _say(f"{row['member']}  import {row['symbol']} -> {row['dll']}!{target} ({row['type']})")
        return
    _say(row["member"])
    if row["kind"] == "omf":
        if row["code_symbols"]:
            _say("  OMF code symbols: " + ", ".join(row["code_symbols"]))
        for entry in row["imports"]:
            target = entry["import_name"] or f"ordinal {entry['ordinal']}"
            _say(f"  import {entry['symbol']} -> {entry['dll']}!{target}")
        return
    if row["kind"] != "coff":
        _say("  not a COFF object")
        return
    for s in row["sections"]:
        flags = " ".join(
            f for f, on in (("comdat", s["comdat"]), ("uninit", s["uninitialized"])) if on
        )
        align = s["align"] if s["align"] is not None else "-"
        _say(f"  #{s['index']:<3} {s['name']:<10} size 0x{s['size']:x} align {align} {flags}")
    for label, items in (
        (
            "defined",
            [
                f"{d['name']} (absolute {d['value']:#x})"
                if d["section_index"] == _SYM_ABSOLUTE
                else f"{d['name']} ({d['section']}#{d['section_index']})"
                for d in row["defined"]
            ],
        ),
        ("common", [f"{c['name']} (0x{c['size']:x})" for c in row["common"]]),
        ("aliases", [f"{a['name']} -> {a['target']}" for a in row["aliases"]]),
        ("undefined", row["undefined"]),
    ):
        if items:
            _say(f"  {label}: " + ", ".join(items))


@app.callback(invoke_without_command=True)
def main(
    library: str = typer.Argument(
        ..., help="Archive path, or an external_libs key/spec from rebrew-project.toml"
    ),
    member: list[str] | None = typer.Option(
        None, "--member", "-m", help="Only this member (full archive name or basename, repeatable)"
    ),
    refs: str | None = typer.Option(
        None,
        "--refs",
        help="List the members with an undefined reference to SYMBOL; excludes --defines",
    ),
    defines: str | None = typer.Option(
        None,
        "--defines",
        help="List the members that define SYMBOL (section, absolute, COMMON, alias, import); excludes --refs",
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum members to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many members before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """List what each archive member defines, references, and allocates."""
    if refs is not None and defines is not None:
        error_exit("--refs and --defines are separate queries; pass one", json_mode=json_output)
    selected = select_output_fields(
        fields,
        (
            "member",
            "kind",
            "dll",
            "symbol",
            "type",
            "import_name",
            "ordinal",
            "hint",
            "defines",
            "sections",
            "defined",
            "common",
            "aliases",
            "undefined",
            "how",
        ),
        json_mode=json_output,
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    path = resolve_archive(library, target, json_mode=json_output)
    wanted = {fold_ident(m) for m in member or []}
    try:
        rows = inspect_archive(path, wanted=wanted)
    except (OSError, ValueError, struct.error) as exc:
        error_exit(f"cannot read {path}: {exc}", json_mode=json_output)
    if wanted and not rows:
        error_exit(
            f"no member of {path} matches {', '.join(sorted(wanted))}", json_mode=json_output
        )

    def _page(items: list[Any]) -> tuple[list[Any], int, bool]:
        total = len(items)
        paged = items[offset_val:]
        if limit_val is not None:
            paged = paged[:limit_val]
        return paged, total, page_truncated(total, offset_val, len(paged))

    def _emit(
        items: list[Any],
        *,
        extra: dict[str, Any],
        members: Any,
        render: Any,
        summary: tuple[str, str] | None,
    ) -> None:
        paged, total, truncated = _page(items)
        if json_output:
            json_print(
                {
                    "archive": str(path),
                    **extra,
                    "members": members(paged),
                    "count": total,
                    "offset": offset_val,
                    "limit": limit_val,
                    "truncated": truncated,
                }
            )
            return
        print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
        for item in paged:
            render(item)
        if summary is not None:
            _say(f"{counted(total, summary[0])} {summary[1]}")

    def _ref_members(paged: list[Any]) -> Any:
        return (
            [{"member": hit} for hit in paged]
            if selected and ("member" in selected or "symbol" in selected)
            else paged
        )

    def _row_members(paged: list[Any]) -> Any:
        return (
            [{key: row[key] for key in selected if key in row} for row in paged]
            if selected
            else paged
        )

    if refs is not None:
        hits = [r["member"] for r in rows if r["kind"] == "coff" and refs in r["undefined"]]
        _emit(
            hits,
            extra={"refs": refs},
            members=_ref_members,
            render=_say,
            summary=("member", f"reference {refs}"),
        )
        return

    if defines is not None:
        found = [
            {"member": r["member"], "how": how} for r in rows for how in definitions_of(r, defines)
        ]
        _emit(
            found,
            extra={"defines": defines},
            members=_row_members,
            render=lambda hit: _say(f"{hit['member']}  {hit['how']}"),
            summary=("definition", f"of {defines}"),
        )
        return

    _emit(rows, extra={}, members=_row_members, render=_print_member, summary=None)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
