"""diagnose.py (`rebrew diagnose config`): explain the compile-config resolution.

For each function in a source file, prints the declared-dependency chain
that determined its toolchain + CFLAGS:

    per-function metadata (rebrew-functions.toml / annotations)
      → nearest rebrew-libraries.toml (walk-up, presets applied)
      → per-module cflags_presets (CFLAGS only)
      → project defaults ([compiler] profile + cflags fallbacks)

and validates the declarations along the chain: an unknown toolchain name,
a library preset contradicted by the resolved toolchain, or a per-function
toolchain whose family disagrees with the enclosing library's.  The chain is
acyclic by construction (a function resolves toward the project root; no
declaration references another). Incompatible declarations produce warnings.

This mirrors :func:`rebrew.compiler.overrides.resolve_compile_overrides` step for step via
its ``resolve_overrides_steps`` core, so the trace can never drift from
what verify/test/match/prove actually compile with.
"""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    console,
    error_exit,
    error_text,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    require_source_arg,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.bindings import read_source_bindings
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import TerminalTable

app = typer.Typer(
    help="Explain why a function compiles with its toolchain+flags (resolution trace).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Trace toolchain, flags, and library overrides\n"
        "  rebrew diagnose config src/f.c\n\n"
        "  rebrew diagnose config src/f.c --json\n\n"
        "  # Trace a specific target's resolution\n"
        "  rebrew diagnose config src/f.c -t mygame\n\n"
        "  # Page a directory of sources\n"
        "  rebrew diagnose config src/ --offset 20 --limit 10 --json\n\n"
        "[dim]The trace names every step in order: per-function TOOLCHAIN/CFLAGS, the nearest rebrew-libraries.toml, the matching per-module cflags_presets, then project defaults and fallbacks.[/dim]"
    ),
)


def _warnings_for(
    steps: list[dict[str, Any]],
    effective_toolchain: str | None,
    *,
    presets: dict[str, Any] | None = None,
) -> list[str]:
    """Validate the declarations in a resolution chain.

    Returns human-readable warnings; an empty list means the declarations
    are consistent.  Unknown toolchain names, a library preset contradicted
    by the resolved toolchain, and a per-function toolchain whose family
    disagrees with the enclosing library's are each reported.

    *presets* lets a multi-function walk load the registry once instead of
    once per function.
    """
    warnings: list[str] = []
    from rebrew.compiler.toolchain import TOOLCHAINS, unknown_toolchain
    from rebrew.metadata.functions import all_library_presets

    func_step = next((s for s in steps if s["source"] == "function"), None)
    lib_step = next((s for s in steps if s["source"] == "library" and s.get("path")), None)

    func_tc = (func_step or {}).get("toolchain") or ""
    lib_tc = (lib_step or {}).get("toolchain") or ""
    for label, name in (("function metadata", func_tc), ("library", lib_tc)):
        if name and name not in TOOLCHAINS:
            warnings.append(f"{label} declares an {unknown_toolchain(name)}")

    if lib_step and lib_step.get("presets"):
        preset_table = presets if presets is not None else all_library_presets()
        resolved = effective_toolchain or ""
        for preset_raw in lib_step["presets"]:
            preset = str(preset_raw)
            expected = preset_table.get(preset, {}).get("toolchain", "")
            if expected and resolved and resolved != expected:
                warnings.append(
                    f"library preset {preset!r} expects toolchain {expected!r} but the "
                    f"resolved toolchain is {resolved!r}; the preset's flags may not be "
                    f"valid for it (conflicting declarations)"
                )

    if func_tc and lib_tc:
        fspec = TOOLCHAINS.get(func_tc)
        lspec = TOOLCHAINS.get(lib_tc)
        if fspec is not None and lspec is not None and fspec.family != lspec.family:
            warnings.append(
                f"function pinned to {func_tc!r} (family {fspec.family}) inside a "
                f"library declaring {lib_tc!r} (family {lspec.family}); possible drift"
            )
    return warnings


def diagnose_source(
    cfg: ProjectConfig,
    source: Path,
    *,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    preset_table: dict[str, dict[str, str]] | None = None,
    override_cache: dict[tuple[Path, str, str, str], tuple[str | None, str, list[dict[str, Any]]]]
    | None = None,
) -> dict[str, Any]:
    """The full resolution trace + validation for one source file.

    Walks every function annotation in *source* (metadata merged), resolves
    each through the shared fallback chain, and validates the declarations.
    A file with no annotations still reports the project-default chain.

    A batch caller diagnosing a whole page passes one read-only snapshot of
    both stores (*function_entries* / *data_entries*, ``deepcopy=False``),
    the preset table, and an *override_cache* keyed by
    ``(source_dir, module, toolchain, cflags)`` so the walk fingerprints each
    store and walks ``rebrew-libraries.toml`` per directory once instead of
    once per source; omitted arguments are read here as before."""
    from rebrew.buildsys.check import target_file_pin
    from rebrew.compiler.overrides import resolve_overrides_steps
    from rebrew.metadata.functions import all_library_presets

    annos = read_source_bindings(
        source,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        function_entries=function_entries,
        data_entries=data_entries,
    )
    # The CMake per-file pin, as `rebrew test` reads it (`verify/test.py`
    # `_cmake_pin_for`): it fills in what the metadata leaves unset.
    pin_toolchain, pin_cflags = target_file_pin(source, cfg)
    # One registry load for every function in this source (not once per VA);
    # a batch caller shares one table across the page.
    if preset_table is None:
        preset_table = all_library_presets()

    # Same (source.parent, module, toolchain, cflags) share one parent-walk
    # result; a multi-function TU or multi-file directory otherwise re-walks
    # rebrew-libraries.toml per annotation.
    cache = override_cache if override_cache is not None else {}
    source_dir = source.parent

    def resolved(va: int | None, module: str, fn_toolchain: str, fn_cflags: str) -> dict[str, Any]:
        key = (source_dir, module, fn_toolchain, fn_cflags)
        cached = cache.get(key)
        if cached is None:
            cached = resolve_overrides_steps(
                cfg, source_dir, fn_toolchain or None, fn_cflags or None, module
            )
            cache[key] = cached
        toolchain, cflags, base_steps = cached
        steps = list(base_steps)
        if pin_toolchain or pin_cflags:
            steps = [
                *steps,
                {"source": "cmake", "toolchain": pin_toolchain or "", "cflags": pin_cflags},
            ]
            if pin_cflags and not fn_cflags:
                cflags = pin_cflags
            if pin_toolchain and not toolchain:
                toolchain = pin_toolchain
        return {
            "va": va,
            "module": module,
            "steps": steps,
            "effective": {
                "toolchain": toolchain or getattr(cfg, "compiler_profile", ""),
                "cflags": cflags,
            },
            "warnings": _warnings_for(steps, toolchain, presets=preset_table),
        }

    functions = [
        resolved(
            getattr(anno, "va", None),
            getattr(anno, "module", ""),
            getattr(anno, "toolchain", "") or "",
            getattr(anno, "cflags", "") or "",
        )
        for anno in annos
    ] or [resolved(None, "", "", "")]
    return {"source": str(source), "functions": functions}


def _print_trace(entry: dict[str, Any]) -> None:
    """Human-readable rendering of one source file's resolution trace."""
    console.print(f"[bold]{untrusted_ident(entry['source'])}[/bold]")
    for fn in entry["functions"]:
        title = None
        if fn["va"] is not None:
            title = f"0x{fn['va']:08x}  {untrusted_ident(fn['module'])}".rstrip()
        table = TerminalTable(title=title)
        table.add_column("Set in")
        table.add_column("Toolchain")
        table.add_column("Flags", overflow="fold")
        for step in fn["steps"]:
            table.add_row(*_trace_row(step, fn["effective"]["cflags"]))
            if presets := step.get("presets") or step.get("module_preset"):
                table.add_row("  module preset", "-", untrusted_ident(_flags_text(presets)))
        eff = fn["effective"]
        table.add_row(
            "In effect", untrusted_ident(eff["toolchain"]), untrusted_ident(eff["cflags"])
        )
        console.print(table)
        for warn in fn["warnings"]:
            console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(warn))}")


def _trace_row(step: dict[str, Any], effective_flags: str) -> tuple[str, str, str]:
    """One place that can set the toolchain or the flags, ``-`` where it sets none."""
    toolchain, flags = step.get("toolchain") or "", step.get("cflags") or ""
    match step["source"]:
        case "function":
            place = "rebrew-functions.toml"
        case "library":
            place = str(step.get("path") or "rebrew-libraries.toml")
        case "cmake":
            place = "CMake, for this file"
        case _:
            place = "rebrew-project.toml"
            toolchain = step["profile"] or ""
            given = flags or step["cflags_explicit"] or step["module_preset"]
            if not given and effective_flags == "/O2 /Gd":
                flags = "/O2 /Gd (default)"
    return untrusted_ident(place), untrusted_ident(toolchain or "-"), untrusted_ident(flags or "-")


def _flags_text(presets: object) -> str:
    """Module presets as ``GAME: /O2``, or the flags of the one that applies."""
    if isinstance(presets, dict):
        return ", ".join(f"{module}: {flags}" for module, flags in presets.items())
    return str(presets)


@app.callback(invoke_without_command=True)
def main(
    source_arg: str = typer.Argument(
        ..., metavar="source", help="Source file, directory, symbol name, or hex VA (0x…)"
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum sources to diagnose (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many sources before diagnosing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Print the toolchain+flags resolution chain for one or more functions."""
    selected = select_output_fields(fields, ("source", "functions"), json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    p = Path(source_arg)
    if p.is_dir():
        sources = sorted(iter_sources(p, cfg))
        if not sources:
            error_exit(f"no source files found under {p}", json_mode=json_output)
    else:
        resolved = require_source_arg(cfg, source_arg, json_mode=json_output)
        sources = [resolved]
    total = len(sources)
    paged = sources[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    # Diagnose only the page: a directory walk can name thousands of sources,
    # and each one re-reads bindings and library overrides. One read-only
    # snapshot of both stores, the preset table, and a directory override cache
    # serve the whole page so each store/directory is resolved once.
    if paged:
        from rebrew.metadata.data import load_data_metadata
        from rebrew.metadata.functions import all_library_presets, load_metadata

        function_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
        preset_table = all_library_presets()
        override_cache: dict[
            tuple[Path, str, str, str], tuple[str | None, str, list[dict[str, Any]]]
        ] = {}
        results = [
            diagnose_source(
                cfg,
                src,
                function_entries=function_entries,
                data_entries=data_entries,
                preset_table=preset_table,
                override_cache=override_cache,
            )
            for src in paged
        ]
    else:
        results = []
    if json_output:
        json_print(
            {
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "sources": (
                    [{key: row[key] for key in selected} for row in results]
                    if selected
                    else results
                ),
            }
        )
        return
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    for entry in results:
        _print_trace(entry)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
