"""Inventory native source-path strings and their direct instruction references."""

import re
lazy import hashlib
lazy from collections.abc import Container
lazy from functools import partial
lazy from operator import itemgetter
lazy from typing import Any

import typer

from rebrew.cli import (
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
lazy from rebrew.binary.analysis import (
    data_references,
    instruction_text,
    iter_instructions,
    iter_strings,
    reachable_code,
    scan_references,
)
lazy from rebrew.catalog import cached_function_by_va
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.fact_cache import FactCache, image_key
lazy from rebrew.formats.binary_loader import (
    extract_bytes_at_va,
    function_extent_from_bytes,
    load_binary,
)
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.utils import counted, try_parse_int
lazy from rebrew.workspace.status import MATCHED_STATUSES

app = typer.Typer(
    help="Inventory native source-path strings and bounded direct references.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source units --json\n\n"
        "  rebrew source units --target client.exe\n\n"
        "  rebrew source units --offset 20 --limit 10 --json\n\n"
        "Direct references are evidence; conflicting paths do not establish a source owner."
    ),
)

#: A path whose last separator is followed by a file name with a source extension.  The run
#: before that separator is one class, not repeated segments: segments that may contain a
#: separator split ``a/a/a/...`` every way, and a long such string hung the match.
_SOURCE_PATH = re.compile(
    r"(?<![^\r\n\x00<>\"|?*])[^\r\n\x00<>\"|?*]+[/\\][^/\\\r\n\x00<>\"|?*]+\.(?:c|cc|cpp|cxx|pas|asm|s)",
    re.IGNORECASE,
)


def _window_references(
    info: BinaryInfo, raw: bytes, va: int, current: bool, strings: Container[int]
) -> dict[str, Any]:
    """References of one bounded window to *strings*, or the reason it is refused."""
    extent = function_extent_from_bytes(info, raw, va, with_kind=True)
    if not isinstance(extent, tuple):
        return {"refused": "no native terminator"}
    scan_size, kind = extent
    if current and info.arch in {"x86_32", "x86_64"}:
        try:
            decoded, refs = reachable_code(info, va, len(raw))
        except ValueError as exc:
            return {"refused": str(exc)}
        scan_size = len(raw)
    elif strings:
        decoded, refs = [], data_references(info, va, scan_size)
    else:
        return {"references": []}
    references = [ref for ref in refs if ref.to_va in strings]
    if references and not decoded:
        decoded = iter_instructions(info, va, scan_size)
    instructions = {i.va: instruction_text(i) for i in decoded} if references else {}
    return {
        "kind": kind,
        "scan_size": scan_size,
        "references": [
            [ref.from_va, ref.to_va, ref.kind, instructions.get(ref.from_va)] for ref in references
        ],
    }


def source_unit_evidence(info: BinaryInfo, functions: list[dict[str, Any]]) -> dict[str, Any]:
    """Find direct path operands in independently bounded instruction windows.

    A current reference-byte receipt can establish a complete body size. The
    conservative native walker bounds the decoded window either way, so a
    discovery range merging later bodies never lends their paths to its start.
    A jump-ended window is explicitly a prefix, not a complete function extent.
    """
    fullmatch = _SOURCE_PATH.fullmatch
    strings = {
        s.va: s
        for s in iter_strings(info, section_names=list(info.sections))
        if "." in s.text and ("/" in s.text or "\\" in s.text) and fullmatch(s.text)
    }
    paths: dict[int, dict[str, Any]] = {
        va: {"path": s.text, "string_va": va, "section": s.section, "references": []}
        for va, s in strings.items()
    }

    # collect_source_units merges the metadata row over the inventory row,
    # so `size`/`va` here can be a hand-edited TOML value: 12.9/True/inf
    # must read as unknown (refused below), not truncate to 12/1 or crash
    # the whole report with OverflowError/ValueError on "12.9".
    def _va_of(fn: dict[str, Any]) -> int:
        raw_va = fn.get("va")
        if type(raw_va) is int:
            return raw_va
        parsed = try_parse_int(raw_va)
        return parsed if parsed is not None else -1

    ordered = sorted(((_va_of(fn), fn) for fn in functions), key=itemgetter(0))
    n_ordered = len(ordered)
    refused: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    has_strings = bool(strings)
    refused_append = refused.append
    extract_fn = extract_bytes_at_va
    matched_statuses = MATCHED_STATUSES
    sha256_fn = hashlib.sha256
    int_type = int
    str_type = str
    # A window's references depend on the image and its layout alone.
    image = sha256_fn(image_key(info)).hexdigest()
    decoders = (reachable_code, function_extent_from_bytes)
    modules = (function.__code__.co_filename for function in decoders)
    facts = FactCache(info.path, "unit-references", __file__, *modules)
    for index, (va, function) in enumerate(ordered):
        if va < 0:
            refused_append({"function_va": va, "reason": "no bounded extent"})
            continue
        raw_size = function.get("size")
        if not raw_size:
            size = 0
        else:
            parsed_size = raw_size if type(raw_size) is int_type else try_parse_int(raw_size)
            if parsed_size is None or parsed_size < 0:
                refused_append({"function_va": va, "reason": "no bounded extent"})
                continue
            size = parsed_size
        if index + 1 < n_ordered:
            next_va = ordered[index + 1][0]
            size = min(size, next_va - va) if size > 0 else next_va - va
        if size <= 0:
            refused_append({"function_va": va, "reason": "no bounded extent"})
            continue
        try:
            raw = extract_fn(info, va, size, trim_padding=False)
        except ValueError:
            refused_append({"function_va": va, "reason": "no bounded extent"})
            continue
        if not raw:
            refused_append({"function_va": va, "reason": "no mapped bytes"})
            continue
        raw_status = function.get("status")
        current = False
        if raw_status in matched_statuses:
            receipt = function.get("verification")
            if receipt:
                ref_sz = receipt.get("reference_size")
                if ref_sz and (
                    (type(ref_sz) is int_type and ref_sz == len(raw))
                    or (type(ref_sz) is str_type and ref_sz == str(len(raw)))
                    or (
                        type(ref_sz) is not int_type
                        and type(ref_sz) is not str_type
                        and str(ref_sz) == str(len(raw))
                    )
                ):
                    current = receipt.get("reference_hash") == sha256_fn(raw).hexdigest()
        window = facts.get(
            f"{image}:{va:x}:{len(raw):x}:{current:d}".encode(),
            partial(_window_references, info, raw, va, current, strings),
        )
        if "refused" in window:
            refused_append({"function_va": va, "reason": window["refused"]})
            continue
        references = window["references"]
        if not references:
            continue
        scan_size, kind = window["scan_size"], window["kind"]
        body_size = len(raw) if current else scan_size if kind == "ret" else None
        found_paths: set[str] = set()
        for ref in references:
            from_va, to_va, operand_kind, instruction = ref
            found_paths.add(strings[to_va].text)
            paths[to_va]["references"].append(
                {
                    "function_va": va,
                    "function_size": body_size,
                    "extent_kind": "verified-reference" if current else kind,
                    "scan_size": scan_size,
                    "instruction_va": from_va,
                    "instruction": instruction,
                    "operand_kind": operand_kind,
                    "source": function.get("file") or None,
                    "bindings": function.get("bindings") or [],
                }
            )
        if len(found_paths) > 1:
            conflicts.append({"function_va": va, "paths": sorted(found_paths)})
    facts.save()
    if has_strings:
        attributed = {
            (ref["instruction_va"], path["string_va"])
            for path in paths.values()
            for ref in path["references"]
        }
        unattributed = [
            {
                "instruction_va": ref.from_va,
                "string_va": ref.to_va,
                "path": strings[ref.to_va].text,
                "operand_kind": ref.kind,
                "scope": "section-linear",
                "function_va": None,
            }
            for ref in scan_references(info)
            if ref.to_va in strings and (ref.from_va, ref.to_va) not in attributed
        ]
    else:
        unattributed = []
    return {
        "paths": list(paths.values()),
        "conflicts": conflicts,
        "refused": refused,
        "unattributed_references": unattributed,
    }


def collect_source_units(cfg: ProjectConfig) -> dict[str, Any]:
    """Join native path evidence with the selected target's managed bindings."""
    info = load_binary(cfg.target_binary)
    rows = load_metadata(cfg.metadata_dir, deepcopy=False, omit_history=True)
    module = target_module(cfg)
    bindings: dict[tuple[str, str], list[dict[str, Any]]] = {}
    bindings_get = bindings.get
    target_rows: list[tuple[int, dict[str, Any]]] = []
    target_append = target_rows.append
    str_type = str
    for (target_module_name, va), row in rows.items():
        row_file = row.get("file")
        row_name = row.get("name")
        if row_file and row_name:
            key = (
                row_file if type(row_file) is str_type else str(row_file),
                row_name if type(row_name) is str_type else str(row_name),
            )
            bucket = bindings_get(key)
            entry = {"module": target_module_name, "va": va}
            if bucket is None:
                bindings[key] = [entry]
            else:
                bucket.append(entry)
        if target_module_name == module:
            target_append((va, row))
    # cached_function_by_va already keeps typed integer VAs; copying from the
    # indexed map avoids re-parsing every inventory row's VA on each report.
    functions: dict[int, dict[str, Any]] = {
        va: dict(f) for va, f in cached_function_by_va(cfg).items()
    }
    for va, row in target_rows:
        function: dict[str, Any] | None = functions.get(va)
        if function is None:
            function = {"va": va}
            functions[va] = function
        function.update(row)
        rf = row.get("file")
        rn = row.get("name")
        key = (
            rf if type(rf) is str_type else str(rf),
            rn if type(rn) is str_type else str(rn),
        )
        function["bindings"] = bindings_get(key) or []
    result = source_unit_evidence(info, list(functions.values()))
    return {"target": cfg.target_name, "binary": str(cfg.target_binary), **result}


@app.callback(invoke_without_command=True)
def main(
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum paths to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many paths before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Report native source-unit evidence without moving or merging sources."""
    selected = select_output_fields(
        fields, ("path", "string_va", "section", "references"), json_mode=json_output
    )
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    try:
        result = collect_source_units(cfg)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        error_exit(str(exc), json_mode=json_output)
    paths = result["paths"]
    total = len(paths)
    paged = paths[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        json_print(
            {
                **result,
                "paths": (
                    [{key: row[key] for key in selected} for row in paged] if selected else paged
                ),
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
        return
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    for path in paged:
        console.print(f"{path['path']}  string 0x{path['string_va']:08x}", markup=False)
        for ref in path["references"]:
            console.print(
                f"  function 0x{ref['function_va']:08x}, "
                f"instruction 0x{ref['instruction_va']:08x}: "
                f"{ref['instruction']}",
                markup=False,
            )
    console.print(
        f"{counted(len(result['paths']), 'source path')} found, "
        f"{counted(len(result['conflicts']), 'conflict')}, "
        f"{counted(len(result['refused']), 'function')} of unknown extent, "
        f"{counted(len(result['unattributed_references']), 'reference')} outside a known function"
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
