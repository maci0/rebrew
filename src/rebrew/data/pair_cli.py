"""``rebrew data pair`` command: name one function's data operands alike across two targets.

The pairing and planning logic lives in :mod:`rebrew.data.pair`; this module
owns only the Typer surface (config loading, metadata writes, console/JSON
output) so the library module stays free of CLI presentation.
"""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.data.pair import pair_data_operands, plan_pairs


def _data_predicate(info: Any) -> Any:
    from bisect import bisect_right

    # Sorted once: each operand VA used to walk every data section linearly.
    spans = sorted(
        (
            (int(s.va), int(s.va) + int(s.size))
            for s in info.sections.values()
            if not s.is_code_section and int(s.size) > 0
        ),
        key=lambda item: item[0],
    )
    starts = [lo for lo, _hi in spans]

    def pred(
        va: int, *, _starts: list[int] = starts, _spans: list[tuple[int, int]] = spans
    ) -> bool:
        if not _spans:
            return False
        idx = bisect_right(_starts, va) - 1
        while idx >= 0:
            lo, hi = _spans[idx]
            if lo <= va < hi:
                return True
            if idx == 0 or _spans[idx - 1][1] <= va:
                break
            idx -= 1
        return False

    return pred


def _section_name(info: Any) -> Any:
    from bisect import bisect_right

    spans = sorted(
        (
            (int(s.va), int(s.va) + int(s.size), str(s.name))
            for s in info.sections.values()
            if not s.is_code_section and int(s.size) > 0
        ),
        key=lambda item: item[0],
    )
    starts = [lo for lo, _hi, _name in spans]

    def name(
        va: int,
        *,
        _starts: list[int] = starts,
        _spans: list[tuple[int, int, str]] = spans,
    ) -> str | None:
        if not _spans:
            return None
        idx = bisect_right(_starts, va) - 1
        while idx >= 0:
            lo, hi, sec_name = _spans[idx]
            if lo <= va < hi:
                return sec_name
            if idx == 0 or _spans[idx - 1][1] <= va:
                break
            idx -= 1
        return None

    return name


def _module_rows(meta: Any, module: str) -> dict[int, dict[str, Any]]:
    from rebrew.metadata.data import load_data_metadata

    return {
        va: dict(r)
        for (m, va), r in load_data_metadata(meta, deepcopy=False).items()
        if m == module
    }


def pair(
    va_a: str = typer.Argument(..., help="Function VA in --from"),
    va_b: str = typer.Argument(..., help="Function VA in the selected --target"),
    from_target: str = typer.Option(
        ..., "--from", help="Target whose rows and addresses the shared source spells"
    ),
    size: int | None = typer.Option(
        None, "--size", help="Body size in bytes (default: the --from function row)"
    ),
    rewrite: Path | None = typer.Option(
        None, "--rewrite", help="Shared C source: replace raw --from address casts with the names"
    ),
    name_unnamed: bool = typer.Option(
        False,
        "--name-unnamed",
        help="Create a g_<--from address> row in both targets for pairs named on neither "
        "side, sized from the instructions' access width",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Pair two targets' copies of one function and give their data operands one name."""
    from rebrew.config import target_module
    from rebrew.formats.binary_loader import capstone_config_for, extract_bytes_at_va, load_binary
    from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction
    from rebrew.metadata.data import DATA_METADATA_FILENAME, record_data_rows
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import parse_int_literal, try_parse_int

    cfg_b = require_config(target=target, json_mode=json_output)
    cfg_a = require_config(target=from_target, json_mode=json_output)
    a_va, b_va = parse_int_literal(va_a), parse_int_literal(va_b)
    mod_a, mod_b = target_module(cfg_a), target_module(cfg_b)
    if size is None:
        # try_parse_int: bare int() truncates a hand-edited float size
        # (12.9 -> 12) onto a shorter extract, and invents size 1 from bool.
        size = (
            try_parse_int(
                load_metadata(cfg_a.metadata_dir, deepcopy=False, slim=True)
                .get((mod_a, a_va), {})
                .get("size")
                or 0
            )
            or 0
        )
    if size <= 0:
        error_exit(f"no size for {mod_a}.0x{a_va:08x}; pass --size", json_mode=json_output)
    info_a, info_b = load_binary(cfg_a.target_binary), load_binary(cfg_b.target_binary)
    code_a = extract_bytes_at_va(info_a, a_va, size, trim_padding=False)
    code_b = extract_bytes_at_va(info_b, b_va, size, trim_padding=False)
    if not code_a or not code_b or len(code_a) != size or len(code_b) != size:
        error_exit("cannot read both bodies at the given addresses", json_mode=json_output)
    try:
        pairs, call_pairs = pair_data_operands(
            code_a,
            a_va,
            code_b,
            b_va,
            _data_predicate(info_a),
            _data_predicate(info_b),
            *capstone_config_for(info_a),
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    directory_a = cfg_a.metadata_dir.resolve()
    directory_b = cfg_b.metadata_dir.resolve()
    watched = [directory / DATA_METADATA_FILENAME for directory in {directory_a, directory_b}]
    source = rewrite.absolute() if rewrite is not None else None
    sources = [source] if source is not None else []
    expected = (
        coordinated_inputs(cfg_a.root, sources, watched=watched)
        if not dry_run and (source is not None or directory_a != directory_b)
        else None
    )
    plan = plan_pairs(
        pairs,
        _module_rows(directory_a, mod_a),
        _module_rows(directory_b, mod_b),
        _section_name(info_b),
        _section_name(info_a),
        name_unnamed=name_unnamed,
    )
    writes: dict[Path, dict[tuple[str, int], dict[str, Any]]] = {}
    destinations = {
        "create-a": (directory_a, mod_a, "a_row"),
        "create-b": (directory_b, mod_b, "b_row"),
    }
    for p in plan:
        if p["action"] == "create-both":
            sides = [
                (directory_a, mod_a, "a_row", p["section_a"]),
                (directory_b, mod_b, "b_row", p["section_b"]),
            ]
        elif p["action"] in destinations:
            directory, module, key = destinations[p["action"]]
            sides = [(directory, module, key, p.get("section"))]
        else:
            continue
        for directory, module, key, section in sides:
            va = int(p[key], 16)
            fill = {"size": p.get("size"), "type": p.get("type"), "section": section}
            writes.setdefault(directory, {})[(module, va)] = {
                "module": module,
                "va": va,
                "identity": {"kind": p["kind"], "name": p["name"]},
                "fill": {k: v for k, v in fill.items() if v},
            }
    created = sum(len(rows) for rows in writes.values())
    calls = []
    if call_pairs:
        functions_a = load_metadata(cfg_a.metadata_dir, deepcopy=False, slim=True)
        functions_b = load_metadata(cfg_b.metadata_dir, deepcopy=False, slim=True)
        calls = [
            {
                "offset": p.offset,
                "a": f"0x{p.a:08x}",
                "b": f"0x{p.b:08x}",
                "name_a": functions_a.get((mod_a, p.a), {}).get("name"),
                "name_b": functions_b.get((mod_b, p.b), {}).get("name"),
            }
            for p in call_pairs
        ]
    rewrites: list[dict[str, Any]] = []
    content: bytes | None = None
    if source is not None:
        rewrites, content = _plan_rewrite(source, plan)
    if not dry_run:
        if expected is not None and (content is not None or len(writes) > 1):
            if not all(path.is_relative_to(cfg_a.root.resolve()) for path in watched):
                raise ValueError(
                    "coordinated data pairing requires both metadata stores in the project"
                )
            with coordinated_transaction(
                cfg_a.root,
                sources,
                stage=sources if content is not None else [],
                watched=watched,
                expected_inputs=expected,
                allow_unconfigured=True,
            ) as staged:
                for directory, rows in writes.items():
                    record_data_rows(directory, list(rows.values()))
                if source is not None and content is not None:
                    staged.publish(source, content)
        else:
            for directory, rows in writes.items():
                record_data_rows(directory, list(rows.values()))
    report = {
        "from": mod_a,
        "target": mod_b,
        "dry_run": dry_run,
        "pairs": plan,
        "calls": calls,
        "created": created,
        "rewrites": rewrites,
    }
    if json_output:
        json_print(report)
        return
    verb = "Would create" if dry_run else "Created"
    console.print(f"{len(plan)} data operand pair(s); {verb} {created} row(s).")
    for p in plan:
        console.print(
            f"  {p['action']:9} {p['a']} <-> {p['b']} {p.get('name') or p.get('name_a') or ''}"
        )
    for call in calls:
        console.print(
            f"  call pair +0x{call['offset']:x} {call['a']} <-> {call['b']} "
            f"{call['name_a'] or '?'} <-> {call['name_b'] or '?'}"
        )


def _plan_rewrite(
    path: Path, plan: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], bytes | None]:
    """Prepare the address-cast rewrite without publishing it."""
    from rebrew.c_syntax.cast_rewrite import declare_externs, rewrite_casts
    from rebrew.c_syntax.parser import pointer_cast_literals
    from rebrew.utils import is_safe_c_ident, read_source_text

    # Row starts only: an interior operand needs ``(char *) &name + off`` and is left for review.
    names = {
        int(p["a"], 16): p["name"]
        for p in plan
        if p["action"] in ("agree", "create-a", "create-b", "create-both")
        and p.get("name")
        and is_safe_c_ident(p["name"])
        and p["a"] == p["a_row"]
    }
    text, encoding = read_source_text(path)
    targets: dict[str, dict[int, str]] = {}
    for lit in pointer_cast_literals(text):
        if lit.value in names:
            targets.setdefault(lit.function, {})[lit.value] = "&" + names[lit.value]
    new_text, rows = rewrite_casts(text, targets, set())
    used = sorted({names[v] for fn in targets.values() for v in fn})
    new_text, declared = declare_externs(new_text, used)
    content = new_text.encode(encoding) if new_text != text else None
    return [*rows, *({"declared": d} for d in declared)], content
