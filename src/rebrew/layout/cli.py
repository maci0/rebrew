"""Commands that predict, check and rebuild the native layout of a link (``rebrew layout``)."""

from __future__ import annotations

import tempfile
from dataclasses import asdict, replace
from pathlib import Path
lazy from collections.abc import Mapping, Sequence
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    JOBS_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    run_cli,
)
lazy from rebrew.compiler.overrides import batch_override_scope
lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.layout.apply import Applier, Outcome
lazy from rebrew.layout.compare import KINDS, Comparison, Finding, LayoutComparison
lazy from rebrew.layout.evidence import CLASSES, Evidence, NativeImage
lazy from rebrew.layout.link import SECTIONS, LinkModel
lazy from rebrew.layout.native import NativeUnits, Owners
lazy from rebrew.layout.objects import ObjectTables
lazy from rebrew.layout.project import (
    LinkInputs,
    Native,
    compile_source,
    display_path,
    link_inputs,
    listed_objects,
    load_native,
    load_objects,
)
lazy from rebrew.layout.solve import EDITS, Plan, TargetUnits, read_table, read_units
lazy from rebrew.layout.steps import step
lazy from rebrew.layout.unit import check_unit
lazy from rebrew.utils import counted

app = typer.Typer(
    help="Predict where the linker places code and data, and list what differs from the target.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew layout predict --json\n\n"
        "  rebrew layout check src/game/player.c\n\n"
        "  rebrew layout solve --units units.tsv --json\n\n"
        "  rebrew layout apply Units/bio/bio.c --units units.tsv --dry-run\n\n"
        "The commands read objects and never link. They need x86 COFF objects of MSVC and the "
        "function rows of the target."
    ),
)

_UNITS_HELP = (
    "Tab-separated list with the columns unit, target, first and last; covers all its targets "
    "(default: units derived from the selected target)"
)
_PINS_HELP = "Tab-separated list with the columns name and unit that settles tied variables"
_OBJECTS_HELP = "TARGET=FILE object list of one target; repeatable"
_FAILURES = (OSError, ValueError, KeyError, RuntimeError)


def _find_inputs(cfg: ProjectConfig, objects: Path | None) -> LinkInputs:
    if objects is not None:
        return listed_objects(objects)
    if cfg.raw_link is None:
        raise ValueError(f"target {cfg.target_name} has no raw_link; pass --objects FILE")
    return link_inputs(Path(cfg.raw_link))


def _link_model(tables: ObjectTables, inputs: LinkInputs) -> LinkModel:
    return LinkModel(
        tables,
        opt_ref=inputs.opt_ref,
        opt_icf=inputs.opt_icf,
        roots=inputs.roots,
        order=inputs.order,
    )


def _load_evidence(
    cfg: ProjectConfig, tables: ObjectTables, inputs: LinkInputs
) -> tuple[Native, Evidence]:
    """Read the target and look up the native address of everything the link keeps."""
    with step("target"):
        native = load_native(cfg)
    with step("model"):
        model = _link_model(tables, inputs)
    with step("evidence"):
        return native, Evidence(model, native.image, native.functions, native.variables)


def _validate_model(cfg: ProjectConfig, tables: ObjectTables, inputs: LinkInputs) -> dict[str, Any]:
    """Compare the model with the linked image the objects belong to."""
    from rebrew.data.ownership import cached_parse_link_map

    if cfg.raw_link is None:
        raise ValueError(f"target {cfg.target_name} has no raw_link to validate")
    image = Path(cfg.raw_link)
    built = NativeImage(load_binary(image))
    symbols = cached_parse_link_map(image.with_suffix(".map"), image=image)[0]
    model = _link_model(tables, inputs)
    placed = {symbol.name: symbol.va for symbol in symbols}
    starts: dict[str, int] = {}
    for output in SECTIONS:
        # The first contribution with a public symbol gives the start of the section.
        if not len(model.contributions(output)):
            continue
        addresses, _common = model.place({output: 0})
        for symbol in (tables.sym_sec >= 0).nonzero()[0].tolist():
            home = int(tables.sym_sec[symbol])
            if addresses[home] >= 0 and (va := placed.get(tables.symbol_name(symbol))) is not None:
                starts[output] = va - int(addresses[home]) - int(tables.sym_value[symbol])
                break
        else:
            raise ValueError(f"the link map gives no address for {output}")
    first_common = next(
        (placed[name] for name in (tables.names[i] for i in model.common) if name in placed), None
    )
    address, common = model.place(starts, common_start=first_common)
    used, expected, found = model.relocated(address, common, built.memory, built.base)
    wrong = expected != found
    return {
        "fields": len(used),
        "wrong": int(wrong.sum()),
        "first_wrong": tables.symbol_name(int(tables.rel_sym[used[wrong][0]]))
        if wrong.any()
        else None,
    }


def _print_findings(findings: Sequence[Finding]) -> None:
    for finding in findings:
        address = f"0x{finding.native:08x}" if finding.native >= 0 else "no address"
        names = ", ".join(finding.names)
        more = f" and {finding.count - len(finding.names)} more" * (
            finding.count > len(finding.names)
        )
        console.print(
            f"{finding.section} {address} {finding.kind}: {names}{more} of {finding.object}",
            markup=False,
        )
        console.print(f"    {finding.detail}", markup=False)


def _print_sections(comparison: Comparison) -> None:
    for row in comparison.sections:
        first = f", first at {row['first']}" if row["first"] else ""
        console.print(
            f"{row['section']}: {counted(row['findings'], 'finding')}{first}; {row['in_order']} of "
            f"{row['items']} items in native order, {row['moved']} elsewhere, "
            f"{row['without_address']} without an address",
            markup=False,
        )


@app.command(
    "predict",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew layout predict --json\n\n"
        "  rebrew layout predict --objects objects.rsp --kind hole\n\n"
        "  rebrew layout predict --validate"
    ),
)
def predict_cmd(
    objects: Path | None = typer.Option(
        None,
        "--objects",
        help="Object list in link order, one per line or a response file (default: the CMake link of raw_link)",
    ),
    validate: bool = typer.Option(
        False, "--validate", help="Compare the model with the linked raw_link image instead"
    ),
    section: str | None = typer.Option(
        None, "--section", help="Only findings of .text, .rdata, .data, .bss or COMMON"
    ),
    kind: str | None = typer.Option(None, "--kind", help="Only findings of this kind"),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum findings to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many findings before listing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """List every place where the link of the present objects leaves the native layout."""
    if section is not None and section not in CLASSES:
        error_exit(f"--section must be one of {', '.join(CLASSES)}", json_mode=json_output)
    if kind is not None and kind not in KINDS:
        error_exit(f"--kind must be one of {', '.join(KINDS)}", json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    try:
        with step("objects"):
            inputs = _find_inputs(cfg, objects)
            tables = load_objects(inputs.objects, cfg.root)
        if validate:
            with step("validate"):
                result = _validate_model(cfg, tables, inputs)
            _report_validation(cfg, result, json_output=json_output)
            return
        native, evidence = _load_evidence(cfg, tables, inputs)
        with step("compare"):
            comparison = LayoutComparison(evidence, native_opt_ref=native.opt_ref).run()
    except _FAILURES as exc:
        error_exit(str(exc), json_mode=json_output)
    chosen = [
        finding
        for finding in comparison.findings
        if section in (None, finding.section) and kind in (None, finding.kind)
    ]
    shown = chosen[offset_val:]
    shown = shown if limit_val is None else shown[:limit_val]
    truncated = page_truncated(len(chosen), offset_val, len(shown))
    if json_output:
        json_print(
            {
                "target": cfg.target_name,
                "objects": len(inputs.objects),
                "native": {
                    "opt_ref": native.opt_ref,
                    "bss_start": f"0x{evidence.regions.bss_start:08x}",
                    "common_start": f"0x{evidence.regions.common_start:08x}",
                },
                "sections": comparison.sections,
                "by_kind": dict(sorted(comparison.by_kind.items())),
                "items": [finding.to_dict() for finding in shown],
                "total": len(chosen),
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
    else:
        print_truncated_if(truncated, len(shown), len(chosen), offset_val, limit_val)
        _print_findings(shown)
        _print_sections(comparison)
        console.print(
            f"{counted(len(comparison.findings), 'finding')} in {counted(len(inputs.objects), 'object')}"
        )
    if comparison.findings:
        raise typer.Exit(code=EXIT_MISMATCH)


def _report_validation(cfg: ProjectConfig, result: dict[str, Any], *, json_output: bool) -> None:
    if json_output:
        json_print({"target": cfg.target_name, **result})
    else:
        console.print(
            f"{counted(result['fields'], 'relocated field')} compared, {result['wrong']} wrong"
        )
        if result["first_wrong"]:
            console.print(f"first wrong field reaches {result['first_wrong']}", markup=False)
    if result["wrong"]:
        raise typer.Exit(code=EXIT_MISMATCH)


def _check_one(cfg: ProjectConfig, native: Native, path: Path, folder: Path) -> dict[str, Any]:
    """Compare one source or object with its native block."""
    built = path if path.suffix.lower() in {".obj", ".o"} else compile_source(cfg, path, folder)
    tables = load_objects([built], cfg.root)
    name = tables.paths[0] = display_path(path.resolve(), cfg.root)
    evidence = Evidence(LinkModel(tables), native.image, native.functions, native.variables)
    comparison, elsewhere = check_unit(evidence, native_opt_ref=native.opt_ref)
    return {
        "file": name,
        "equal": not comparison.findings,
        "sections": comparison.sections,
        **elsewhere,
        "findings": comparison.findings,
    }


@app.command(
    "check",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew layout check src/game/player.c\n\n"
        "  rebrew layout check build/player.obj --json"
    ),
)
def check_cmd(
    files: list[Path] = typer.Argument(..., help="C sources or their objects"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Compare single objects with the blocks they have in the native image."""
    cfg = require_config(target=target, json_mode=json_output)
    try:
        with step("target"):
            native = load_native(cfg)
        with tempfile.TemporaryDirectory(prefix="rebrew-layout-") as folder:
            units = [_check_one(cfg, native, path, Path(folder)) for path in files]
    except _FAILURES as exc:
        error_exit(str(exc), json_mode=json_output)
    different = sum(not unit["equal"] for unit in units)
    if json_output:
        items = [
            {**unit, "findings": [finding.to_dict() for finding in unit["findings"]]}
            for unit in units
        ]
        json_print({"target": cfg.target_name, "items": items, "total": len(items)})
    else:
        for unit in units:
            _print_findings(unit["findings"])
            found = f"{counted(len(unit['findings']), 'finding')}" if unit["findings"] else "equal"
            console.print(f"{unit['file']}: {found}", markup=False)
    if different:
        raise typer.Exit(code=EXIT_MISMATCH)


def _read_plan_inputs(
    cfg: ProjectConfig, units: Path | None, pins: Path | None, objects: Sequence[str] | None
) -> tuple[dict[str, TargetUnits], dict[str, Native]]:
    """Read the files a plan starts from, then every target."""
    lists: dict[str, Path] = {}
    for value in objects or ():
        name, mark, path = value.partition("=")
        if not mark or not name or not path:
            raise ValueError(f"--objects needs TARGET=FILE, not {value}")
        lists[name] = Path(path)
    listed = read_units(units.read_text(encoding="utf-8")) if units else {}
    rows = read_table(pins.read_text(encoding="utf-8"), ("name", "unit")) if pins else []
    return _solve_targets(cfg, lists, listed, {row["name"]: row["unit"] for row in rows})


def _solve_targets(
    cfg: ProjectConfig,
    objects: Mapping[str, Path],
    listed: Mapping[str, list[tuple[str, int, int]]],
    pins: Mapping[str, str],
) -> tuple[dict[str, TargetUnits], dict[str, Native]]:
    """Load every target of the unit list, or the selected target when there is none."""
    configs = {cfg.target_name: cfg}
    if listed:
        known = {name: load_config(root=cfg.root, target=name) for name in cfg.all_targets}
        known |= {target_module(entry): entry for entry in known.values()}
        if unknown := [name for name in listed if name not in known]:
            raise ValueError(f"the unit list names no target or module of this project: {unknown}")
        configs = {name: known[name] for name in listed}
    if unknown := sorted(set(objects) - {entry.target_name for entry in configs.values()}):
        raise ValueError(f"--objects names a target that is not solved: {', '.join(unknown)}")
    result: dict[str, TargetUnits] = {}
    natives: dict[str, Native] = {}
    for name, entry in configs.items():
        with step(f"{entry.target_name} objects"):
            inputs = _find_inputs(entry, objects.get(entry.target_name))
            tables = load_objects(inputs.objects, entry.root)
        # A function the present link drops still belongs to a unit.
        native, evidence = _load_evidence(
            entry, tables, replace(inputs, opt_ref=False, opt_icf=False)
        )
        with step("units"):
            units = NativeUnits(evidence, opt_ref=native.opt_ref)
            ranges, problems = (
                units.listed_units(listed[name]) if listed else (units.derived_units(), [])
            )
            owners = Owners(units, ranges, pins)
        result[entry.target_name] = TargetUnits(units, ranges, owners, problems)
        natives[entry.target_name] = native
    return result, natives


def _print_plan(plan: Mapping[str, Any], shown: Sequence[Mapping[str, Any]]) -> None:
    for edit in shown:
        rest = ", ".join(
            f"{key} {value}"
            for key, value in edit.items()
            if key not in {"edit", "unit", "name", "certainty"}
        )
        console.print(
            f"{edit['unit']}: {edit['edit']} {edit['name']} ({edit['certainty']}): {rest}",
            markup=False,
        )
    for row in plan["targets"]:
        for problem in row["problems"]:
            console.print(f"{row['target']}: {problem}", markup=False)
        for start in row["contradicted_starts"]:
            console.print(
                f"{row['target']}: an object starts behind {start['after']}, at the latest at "
                f"{start['up_to']}, but no unit does",
                markup=False,
            )
    for row in plan["without_common_unit"]:
        places = "; ".join(f"{name}: {', '.join(units)}" for name, units in row["units"].items())
        console.print(
            f"{row['name']}: no unit suits all targets, {row['unit']} taken ({places})",
            markup=False,
        )
    for kind, count in plan["counts"].items():
        parts = ", ".join(f"{number} {certainty}" for certainty, number in count.items())
        console.print(f"{kind}: {parts}", markup=False)


@app.command(
    "solve",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew layout solve --json\n\n"
        "  rebrew layout solve --units units.tsv --unit src/game/player.c\n\n"
        "  rebrew layout solve --units units.tsv --edit move --limit 20"
    ),
)
def solve_cmd(
    units: Path | None = typer.Option(None, "--units", help=_UNITS_HELP),
    pins: Path | None = typer.Option(None, "--pins", help=_PINS_HELP),
    objects: list[str] | None = typer.Option(None, "--objects", help=_OBJECTS_HELP),
    unit: str | None = typer.Option(None, "--unit", help="Only this unit"),
    edit: str | None = typer.Option(None, "--edit", help="Only edits of this kind"),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum edits to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many edits before listing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Plan the source edits that lead to the native layout, without a compile or a link."""
    if edit is not None and edit not in EDITS:
        error_exit(f"--edit must be one of {', '.join(EDITS)}", json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    try:
        targets, _natives = _read_plan_inputs(cfg, units, pins, objects)
        with step("plan"):
            plan = Plan(targets).to_dict()
    except _FAILURES as exc:
        error_exit(str(exc), json_mode=json_output)
    if unit is not None:
        plan["units"] = [row for row in plan["units"] if row["unit"] == unit]
        if not plan["units"]:
            error_exit(f"the plan has no unit {unit}", json_mode=json_output)
    chosen = [
        row for row in plan["items"] if unit in (None, row["unit"]) and edit in (None, row["edit"])
    ]
    shown = chosen[offset_val:]
    shown = shown if limit_val is None else shown[:limit_val]
    truncated = page_truncated(len(chosen), offset_val, len(shown))
    if json_output:
        json_print(
            {
                **plan,
                "items": shown,
                "total": len(chosen),
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
    else:
        print_truncated_if(truncated, len(shown), len(chosen), offset_val, limit_val)
        _print_plan(plan, shown)
    if chosen:
        raise typer.Exit(code=EXIT_MISMATCH)


@app.command(
    "apply",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew layout apply Units/bio/bio.c --units units.tsv --dry-run\n\n"
        "  rebrew layout apply --all-units --units units.tsv --json\n\n"
        "A unit in which a function that matched would not match any more is left out, and the "
        "exit code is 1. The output names the build lists that still list a removed file."
    ),
)
def apply_cmd(
    units: list[str] | None = typer.Argument(None, metavar="unit", help="Units of the plan"),
    all_units: bool = typer.Option(False, "--all-units", help="Every unit with a source file"),
    table: Path | None = typer.Option(None, "--units", help=_UNITS_HELP),
    pins: Path | None = typer.Option(None, "--pins", help=_PINS_HELP),
    objects: list[str] | None = typer.Option(None, "--objects", help=_OBJECTS_HELP),
    allow_lost: bool = typer.Option(
        False, "--allow-lost", help="Write the change although functions lose their match"
    ),
    jobs: int = typer.Option(0, "--jobs", "-j", min=0, show_default=False, help=JOBS_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Merge the files of units, move their variables there and compare every function."""
    cfg = require_config(target=target, json_mode=json_output)
    if bool(units) == all_units:
        error_exit("name the units or pass --all-units", json_mode=json_output)
    try:
        targets, natives = _read_plan_inputs(cfg, table, pins, objects)
        with step("plan"):
            plan = Plan(targets)
        configs = {name: load_config(root=cfg.root, target=name) for name in cfg.all_targets}
        applier = Applier(plan, configs, natives)
        chosen = list(dict.fromkeys(units or applier.units()))
        workers = jobs or cfg.default_jobs
        with (
            tempfile.TemporaryDirectory(prefix="rebrew-layout-") as folder,
            batch_override_scope(),
            batch_image_admission(),
            warm_session_scope(workers=workers),
            include_cache_scope(),
        ):
            result = applier.run(chosen, Path(folder), workers, allow_lost=allow_lost)
        write = not dry_run and any(outcome.applied for outcome in result)
        with step("write"):
            counts = applier.write() if write else {}
    except _FAILURES as exc:
        error_exit(str(exc), json_mode=json_output)
    payload = {
        "written": write,
        "units": [_outcome(outcome) for outcome in result],
        "files": {
            path: "removed" if text is None else "changed"
            for path, text in applier.reader.texts.items()
        },
        **counts,
        "replaced": {target: dict(files) for target, files in sorted(applier.replaced.items())},
        "unlinked": applier.unlinked(),
        "mentions": applier.mentions(),
    }
    if json_output:
        json_print(payload)
    else:
        _print_outcomes(payload)
    if any(row["error"] or row["lost"] or not row["applied"] for row in payload["units"]):
        raise typer.Exit(code=EXIT_MISMATCH)


def _outcome(outcome: Outcome) -> dict[str, Any]:
    change = outcome.change
    return {
        "unit": outcome.unit,
        "file": change.path,
        "applied": outcome.applied,
        "error": outcome.error,
        "functions": [name for name, _file, _places in change.moved],
        "variables": [{"name": name, "from": file} for name, file in change.variables],
        "notes": [asdict(note) for note in change.notes],
        "without_body": [
            {"name": function.name, "file": function.path, "targets": sorted(function.targets)}
            for function in change.bodies
        ],
        "compared": outcome.compared,
        "equal": outcome.equal,
        "gained": outcome.gained,
        "lost": outcome.lost,
        "failed": outcome.failed,
        "symbols": outcome.symbols,
        "layout": outcome.layout,
    }


def _print_outcomes(payload: Mapping[str, Any]) -> None:
    for unit in payload["units"]:
        for note in unit["notes"]:
            console.print(f"{note['kind']} {note['name']}: {note['text']}", markup=False)
        for row in unit["without_body"]:
            names = ", ".join(row["targets"])
            console.print(f"no body for {names}: {row['name']} of {row['file']}", markup=False)
        for row in unit["failed"]:
            console.print(f"{row['target']}: {row['file']}: {row['error']}", markup=False)
        for row in unit["lost"]:
            console.print(f"{row['target']} {row['va']} {row['name']}: match lost", markup=False)
        for row in unit["symbols"]:
            files = ", ".join(row["files"])
            console.print(f"{row['target']}: {row['problem']} {row['name']}: {files}", markup=False)
        for row in unit["layout"]:
            console.print(
                f"{row['target']}: {counted(row['findings'], 'layout finding')}", markup=False
            )
        state = unit["error"] or (
            f"{counted(len(unit['functions']), 'function')} and {counted(len(unit['variables']), 'variable')} moved, "
            f"{unit['equal']} of {counted(unit['compared'], 'compared function')} matched"
        )
        out = "" if unit["applied"] else "; left out"
        console.print(f"{unit['unit']}: {state}{out}", markup=False)
    for target, files in payload["replaced"].items():
        for path, number in files.items():
            text = f"{target}: {path} defines {counted(number, 'name')} the units have now; generate it again"
            console.print(text, markup=False)
    for target in payload["unlinked"]:
        console.print(f"{target}: no build, so missing names stay unseen", markup=False)
    for path in payload["mentions"]:
        console.print(f"{path} still names a removed file", markup=False)
    count = sum(unit["applied"] for unit in payload["units"])
    state = "written" if payload["written"] else "nothing written"
    console.print(f"{count} of {counted(len(payload['units']), 'unit')}; {state}", markup=False)


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_cli(app)


if __name__ == "__main__":
    main_entry()
