"""Manage type identities, check struct layouts and apply types to signatures."""

lazy import logging
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXPECTED_DIGEST_HELP,
    SOURCE_HELP,
    AllTargetsOption,
    TargetOption,
)
lazy from rebrew.cli import (
    EXIT_MISMATCH,
    console,
    error_exit,
    json_print,
    print_report,
    require_config,
)
lazy from rebrew.utils import counted, detect_source_encoding, read_source_text, untrusted_ident

app = typer.Typer(
    help="Manage types, audit contracts, reconcile headers, and check layouts.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew types check --json\n\n"
        "  rebrew types check --compile\n\n"
        "  rebrew types bind obj t.h T --size 4 --native-size 4 --evidence alloc\n\n"
        "  rebrew types apply src/f.c --param 2 --type MAT4 --dry-run\n\n"
        "[dim]check compares layouts with evidence. contracts audits declaration and definition contracts; reconcile previews one reviewed canonical header signature across every target. bind records a checked type identity; apply edits a parameter. Verify affected functions after source edits.[/dim]\n\n"
    ),
)


def collect_evidence(files: list[Path]) -> dict[str, dict[int, int]]:
    """Map struct name → ``{offset: majority width}`` from decompiler evidence.

    Reads ``*.dec.c`` / decompiler-output files via
    ``struct_recover.parse_decomp_for_structs``; named-type evidence only
    (anonymous temporaries cannot validate a declaration).

    Bytes decode with :func:`rebrew.utils.detect_source_encoding`, the
    same detection every other source reader uses: decompiler output in
    CP1252 (``Caf\\xe9 *p;``) read as UTF-8 with replacement turned the
    type name into ``Caf\\ufffd`` and silently lost its evidence.  Names
    fold to NFC as they merge, so one type spelled NFC in one file and
    NFD in another (a decomposing volume) is one evidence entry, not
    two split votes.
    """
    import unicodedata

    from rebrew.c_syntax.struct_recover import majority_width, parse_decomp_for_structs

    merged: dict[str, dict[int, dict[int, int]]] = {}
    for path in files:
        try:
            raw = path.read_bytes()
            text = raw.decode(detect_source_encoding(raw), errors="replace")
        except OSError as exc:
            # Unreadable evidence reads as "no struct evidence found".
            logging.getLogger(__name__).warning("skipping unreadable %s: %s", path, exc)
            continue
        try:
            result = parse_decomp_for_structs(text)
        except Exception as exc:
            logging.getLogger(__name__).debug("struct parse failed: %s", exc)
            continue
        for name, ent in result.named.items():
            folded = name if name.isascii() else unicodedata.normalize("NFC", name)
            slots = merged.setdefault(folded, {})
            for offset, widths in ent.offsets.items():
                slot = slots.setdefault(offset, {})
                for width, count in widths.items():
                    slot[width] = slot.get(width, 0) + count
    return {
        name: {off: majority_width(widths) for off, widths in slots.items()}
        for name, slots in merged.items()
    }


_TYPE_STRUCT_CACHE_VERSION = 1
_TYPE_STRUCT_CACHE_NAME = "type-structs.json"


def _load_type_struct_cache(cache_path: Path) -> dict[str, Any]:
    """Load the persistent ``type-structs.json`` cache, or return an empty map."""
    import msgspec

    try:
        raw = cache_path.read_bytes()
    except OSError:
        return {}
    try:
        payload = msgspec.json.decode(raw)
    except TypeError, ValueError:
        return {}
    if type(payload) is not dict or payload.get("version") != _TYPE_STRUCT_CACHE_VERSION:
        return {}
    files = payload.get("files")
    return files if type(files) is dict else {}


def _save_type_struct_cache(cache_path: Path, files: dict[str, Any]) -> None:
    """Atomically persist ``type-structs.json``; ignore read-only directory errors."""
    import msgspec

    from rebrew.utils import atomic_write_bytes

    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": _TYPE_STRUCT_CACHE_VERSION, "files": files}
        atomic_write_bytes(cache_path, msgspec.json.encode(payload))
    except OSError as exc:
        logging.getLogger(__name__).debug(
            "could not write type-structs cache %s: %s", cache_path, exc
        )


def _decode_cached_structs(raw_structs: Any, struct_cls: Any) -> dict[str, Any] | None:
    """Rebuild ``{name: StructDef}`` from one cached file entry, or None if invalid."""
    if type(raw_structs) is not dict:
        return None
    out: dict[str, Any] = {}
    for name, entry in raw_structs.items():
        if type(name) is not str or type(entry) is not list or len(entry) != 4:
            return None
        size, complete, alignment, raw_fields = entry
        if (
            type(size) is not int
            or type(complete) is not bool
            or type(alignment) is not int
            or type(raw_fields) is not list
        ):
            return None
        fields: list[tuple[str, str, int]] = []
        for f in raw_fields:
            if type(f) is not list or len(f) != 3:
                return None
            fn, ft, fo = f
            if type(fn) is not str or type(ft) is not str or type(fo) is not int:
                return None
            fields.append((fn, ft, fo))
        out[name] = struct_cls(
            name=name, fields=fields, size=size, complete=complete, alignment=alignment
        )
    return out


def _encode_cached_structs(parsed: dict[str, Any]) -> dict[str, Any]:
    """Serialize ``{name: StructDef}`` to compact JSON-friendly lists."""
    return {
        name: [
            s.size,
            s.complete,
            s.alignment,
            [[fn, ft, fo] for fn, ft, fo in s.fields],
        ]
        for name, s in parsed.items()
    }


@app.command(
    "check",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew types check --json\n\n"
        "Reports layout conflicts and stale type bindings. --compile repeats managed sizeof/offsetof checks."
    ),
)
def check(
    compile_layouts: bool = typer.Option(
        False, "--compile", help="Recompile managed sizeof/offsetof assertions"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Check declared structs against decompiler offset evidence."""
    import os
    import unicodedata

    cfg = require_config(target=target, json_mode=json_output)
    from rebrew.c_syntax.type_metadata import check_types
    from rebrew.c_syntax.types import StructDef, check_struct, parse_structs
    from rebrew.source.discovery import iter_sources, scan_files
    from rebrew.utils import is_racy_stat

    _utf16_32_boms = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")
    # One scandir feeds both the declared-struct walk and the .dec.c filter.
    tree = scan_files(cfg.reversed_dir)
    cache_path = cfg.metadata_dir / ".rebrew" / _TYPE_STRUCT_CACHE_NAME
    cached_files = _load_type_struct_cache(cache_path)
    next_cached_files: dict[str, Any] = {}
    cache_dirty = False
    is_posix = os.name == "posix"
    declared: dict[str, Any] = {}
    for src in iter_sources(cfg.reversed_dir, cfg, scanned=tree):
        raw_path = os.fspath(src)
        stamp: list[int] | None = None
        can_cache = False
        try:
            lst = os.lstat(raw_path)
            if (lst.st_mode & 0o170000) != 0o120000 and is_posix:
                stamp = [lst.st_mtime_ns, lst.st_size, lst.st_ino, lst.st_ctime_ns]
                can_cache = not is_racy_stat(lst.st_mtime_ns)
        except OSError as exc:
            logging.getLogger(__name__).warning("skipping unreadable source %s: %s", src, exc)
            continue
        if can_cache and stamp is not None:
            hit = cached_files.get(raw_path)
            if type(hit) is dict and hit.get("stamp") == stamp:
                decoded = _decode_cached_structs(hit.get("structs"), StructDef)
                if decoded is not None:
                    next_cached_files[raw_path] = hit
                    for name, struct in decoded.items():
                        declared.setdefault(name, struct)
                    continue
        try:
            raw = src.read_bytes()
        except OSError as exc:
            logging.getLogger(__name__).warning("skipping unreadable source %s: %s", src, exc)
            continue
        if (b"struct" not in raw or b"{" not in raw) and not raw.startswith(_utf16_32_boms):
            parsed_structs: dict[str, Any] = {}
        else:
            text = raw.decode(detect_source_encoding(raw), errors="replace")
            parsed_structs = parse_structs(text)
        for name, struct in parsed_structs.items():
            declared.setdefault(name, struct)
        if can_cache and stamp is not None:
            try:
                lst_after = os.lstat(raw_path)
                if (
                    (lst_after.st_mode & 0o170000) != 0o120000
                    and [
                        lst_after.st_mtime_ns,
                        lst_after.st_size,
                        lst_after.st_ino,
                        lst_after.st_ctime_ns,
                    ]
                    == stamp
                    and not is_racy_stat(lst_after.st_mtime_ns)
                ):
                    next_cached_files[raw_path] = {
                        "stamp": stamp,
                        "structs": _encode_cached_structs(parsed_structs),
                    }
                    cache_dirty = True
            except OSError:
                pass
    if cache_dirty or (cached_files and len(next_cached_files) != len(cached_files)):
        _save_type_struct_cache(cache_path, next_cached_files)
    # Fold suffix case/NFD (discovery contract) so X.DEC.C is not missed on
    # case-sensitive filesystems; skip symlinks to match files_with_ext.
    dec_files = [p for p in tree if p.name.casefold().endswith(".dec.c") and not p.is_symlink()]
    evidence = collect_evidence(dec_files)
    findings: list[dict[str, Any]] = []
    if evidence:
        for name, struct in sorted(declared.items()):
            # Evidence keys are NFC (collect_evidence); a declaration read from
            # an NFD source must still find its evidence.
            ev = evidence.get(name) or evidence.get(
                name if name.isascii() else unicodedata.normalize("NFC", name)
            )
            if not ev:
                continue
            for finding in check_struct(struct, ev, known_structs=declared):
                findings.append({"struct": name, **finding})
    if json_output:
        bindings = check_types(cfg, compile_layouts=compile_layouts)
        json_print({"structs": len(declared), "findings": findings, "type_findings": bindings})
        if bindings:
            raise typer.Exit(code=EXIT_MISMATCH)
        return
    console.print(f"{counted(len(declared), 'struct')}, {counted(len(findings), 'finding')}")
    for f in findings:
        console.print(
            f"  [yellow]{f['struct']}[/yellow] +{f['offset']:#x}: "
            f"evidenced width {f['evidenced_width']} ({f['issue']}"
            + (f" on {f['field']}" if f.get("field") else "")
            + ")"
        )
    bindings = check_types(cfg, compile_layouts=compile_layouts)
    for binding_finding in bindings:
        console.print(
            f"  [yellow]{binding_finding['id']}:{binding_finding['module']}[/yellow] {binding_finding['issue']}"
        )
    if bindings:
        raise typer.Exit(code=EXIT_MISMATCH)


@app.command(
    "bind",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew types bind obj t.h T --size 4 --native-size 4 --evidence alloc\n\n"
        "Identity has no VA. Instance addresses belong to function/data records. Rebind the same ID after reviewing stale evidence."
    ),
)
def bind(
    identity: str = typer.Argument(..., help="Stable type ID, independent of the C name"),
    file: Path = typer.Argument(..., help="Owning C source or header"),
    symbol: str = typer.Argument(..., help="C typedef or struct tag"),
    size: str = typer.Option(..., "--size", help="C sizeof in bytes (decimal or hex)"),
    native_size: str = typer.Option(..., "--native-size", help="Evidenced native extent in bytes"),
    evidence: str = typer.Option(
        ..., "--evidence", help="Native allocation/stride and instance evidence"
    ),
    extent: str = typer.Option(
        "allocation", "--extent", help="Native extent kind: allocation or stride"
    ),
    fields: list[str] = typer.Option(
        [], "--field", help="Compiler-check member=offset (repeatable; no bitfields)"
    ),
    cflags: str | None = typer.Option(
        None, "--cflags", help="Compile flags; defaults to target flags"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Bind a type to a target layout after sizeof/offsetof compiler checks."""
    from rebrew.c_syntax.type_metadata import bind_type

    cfg = require_config(target=target, json_mode=json_output)
    from rebrew.utils import parse_int_literal

    try:
        offsets: dict[str, int] = {}
        for field in fields:
            name, offset = field.split("=", 1)
            if name in offsets:
                raise ValueError(f"duplicate member offset {name!r}")
            offsets[name] = parse_int_literal(offset)
        report = bind_type(
            cfg,
            identity,
            file,
            symbol,
            parse_int_literal(size),
            parse_int_literal(native_size),
            extent,
            evidence,
            offsets,
            cflags=cflags,
            dry_run=dry_run,
        )
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        console.print(
            f"{'Dry run: would bind' if dry_run else 'Bound'} {identity}:{report['module']} → {report['file']}:{symbol}"
        )


@app.command(
    "migrate-context",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew types migrate-context --dry-run\n\n"
        "Rewrites context digests stored with absolute paths (earlier releases) to the checkout-independent form, only for rows whose source, headers and binary still match. Run it once per target in the checkout that recorded the evidence."
    ),
)
def migrate_context(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Rewrite legacy type context digests to the checkout-independent form."""
    from rebrew.c_syntax.type_metadata import migrate_context_hashes

    cfg = require_config(target=target, json_mode=json_output)
    try:
        migrated = migrate_context_hashes(cfg, dry_run=dry_run)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print({"migrated": migrated, "dry_run": dry_run})
    else:
        console.print(
            f"{'Dry run: would migrate' if dry_run else 'Migrated'} {counted(len(migrated), 'type row')}"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


@app.command(
    "apply",
    epilog=(
        "[bold]Examples:[/bold]\n\n  rebrew types apply 0x401000 --param 0 --type int --dry-run"
    ),
)
def apply_type(
    target_ident: str = typer.Argument(..., metavar="source", help=SOURCE_HELP),
    param: int = typer.Option(..., "--param", help="0-based parameter index", min=0),
    type_name: str = typer.Option(..., "--type", help="New parameter type spelling"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Rewrite one parameter's type in project C source (recovered types reach the compiler)."""
    from rebrew.c_syntax.types import rewrite_param_type
    from rebrew.cli import resolve_source_arg

    cfg = require_config(target=target, json_mode=json_output)
    resolved = resolve_source_arg(cfg, target_ident)
    source_path = Path(str(resolved))
    if not source_path.is_file():
        error_exit(f"Cannot resolve {target_ident!r} to a source file", json_mode=json_output)
    try:
        text, encoding = read_source_text(source_path)
    except OSError as exc:
        error_exit(f"Cannot read {source_path}: {exc}", json_mode=json_output)
    from rebrew.c_syntax.parser import iter_function_name_and_proto
    from rebrew.utils import atomic_write_text

    names = [name for name, _proto in iter_function_name_and_proto(text)]
    if not names:
        error_exit(f"No function definition in {source_path.name}", json_mode=json_output)
    func_name = _named_function(cfg, source_path, target_ident, names)
    if not func_name:
        error_exit(
            f"Cannot tell which function of {source_path.name} {target_ident!r} names "
            f"({', '.join(names)}); pass the function's name or VA",
            json_mode=json_output,
        )
    rewritten = rewrite_param_type(text, func_name, param, type_name)
    if rewritten is None:
        error_exit(
            f"Cannot rewrite param {param} of {func_name}; function or index not found",
            json_mode=json_output,
        )
    # Re-applying the same type is a converged no-op, not an error.
    changed = rewritten != text
    if changed and not dry_run:
        atomic_write_text(source_path, rewritten, encoding=encoding)
    if json_output:
        json_print(
            {
                "file": str(source_path),
                "function": func_name,
                "param": param,
                "type": type_name,
                "changed": changed,
                "dry_run": dry_run,
            }
        )
        return
    where = (
        f"parameter {param} of {untrusted_ident(func_name)} in {untrusted_ident(source_path.name)}"
    )
    if not changed:
        console.print(f"{where} is {untrusted_ident(type_name)} already")
    else:
        verb = "Dry run: would change" if dry_run else "Changed"
        console.print(f"{verb} {where} to {untrusted_ident(type_name)}")


def _contract_report(report: dict[str, Any]) -> dict[str, Any]:
    """*report* for a person: the inputs are counted, ``--json`` lists and hashes them."""
    counts = {
        key: f"{len(report[key]):,} (--json lists them)"
        for key in ("source_units", "input_hashes")
        if report.get(key)
    }
    return {key: value for key, value in report.items() if key not in counts} | counts


def _named_function(cfg: Any, source_path: Path, target_ident: str, names: list[str]) -> str:
    """The function of *names* that *target_ident* names, or ``""`` when it names none.

    A C name or a decorated symbol (``_foo@8``) names its function, a VA the
    function bound at it, and a file path its only function.
    """
    from rebrew.config import target_module
    from rebrew.metadata.bindings import read_source_bindings
    from rebrew.source.c_rename import c_name_from_symbol

    for candidate in (target_ident, c_name_from_symbol(target_ident)):
        if candidate in names:
            return candidate
    if target_ident.strip().lower().startswith("0x"):
        try:
            va = int(target_ident, 16)
        except ValueError:
            return ""
        bound = [
            binding.name
            for binding in read_source_bindings(
                source_path,
                target_module(cfg),
                metadata_dir=cfg.metadata_dir,
                project_root=cfg.root,
            )
            if binding.va == va and binding.name in names
        ]
        return bound[0] if len(bound) == 1 else ""
    return names[0] if len(names) == 1 else ""


@app.command(
    "contracts",
    epilog="[bold]Examples:[/bold]\n\n  rebrew types contracts --name queue --all-targets --json",
)
def contracts_cmd(
    name: str | None = typer.Option(
        None, "--name", help="Audit one C name; defaults to every declaration"
    ),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Resolve SDK headers from the admitted compiler images"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
) -> None:
    """Audit C declaration contracts separately from native byte matches."""
    from rebrew.cli import all_targets_run
    from rebrew.source.contracts import audit_contracts

    if all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=lambda selected: contracts_cmd(
            name=name,
            json_output=json_output,
            target=selected,
            all_targets=False,
            image_headers=image_headers,
        ),
    ):
        return
    cfg = require_config(target=target, json_mode=json_output)
    try:
        report = audit_contracts(cfg, name=name, use_image_headers=image_headers)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    # The default report repeats every header declaration per including unit.
    print_report(
        report if json_output else _contract_report(report), json_output=json_output, plain=True
    )
    if report["unknown"] or any(f["severity"] == "error" for f in report["findings"]):
        raise typer.Exit(code=EXIT_MISMATCH)


@app.command(
    "reconcile",
    epilog="[bold]Examples:[/bold]\n\n  rebrew types reconcile queue api.h --prototype 'int queue(void)' --dry-run",
)
def reconcile_cmd(
    name: str = typer.Argument(..., help="C function name to reconcile across every target"),
    header: Path = typer.Argument(..., help="Existing canonical subsystem header"),
    prototype: str = typer.Option(..., "--prototype", help="Complete reviewed C prototype"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Resolve SDK headers from the admitted compiler images"
    ),
    verify: bool = typer.Option(
        False, "--verify", help="Require unchanged native measurements when applying"
    ),
    link_check: Path | None = typer.Option(
        None,
        "--link-check",
        help="Run an existing project linked-image check during verified apply",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Reconcile one reviewed signature and enumerate all caller verification contexts."""
    from rebrew.config import load_config
    from rebrew.source.contracts import reconcile_contract
    from rebrew.source.rename_ops import RenameError
    from rebrew.workspace.config import read_config, targets_table

    cfg = require_config(json_mode=json_output)
    try:
        configs = [
            load_config(target=target_name, root=cfg.root)
            for target_name in targets_table(read_config(cfg.root))
        ]
        report = reconcile_contract(
            configs or [cfg],
            name,
            header,
            prototype,
            dry_run=dry_run,
            expected_digest=expected_digest,
            use_image_headers=image_headers,
            verify=verify,
            link_check=link_check,
        )
    except (OSError, ValueError, RenameError) as exc:
        error_exit(str(exc), json_mode=json_output)
    print_report(report if json_output else _contract_report(report), json_output=json_output)


if __name__ == "__main__":
    main_entry()
