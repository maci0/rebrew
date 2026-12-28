"""stack_cmp.py — the ``rebrew diagnose stack`` command.

Compiles the seed source and hands the target and compiled bytes to
:mod:`rebrew.compare.stack_analysis`, which derives and diffs the frames.  This module
owns the CLI surface: argument parsing, the Rich output, and the exit code.
The frame analysis itself lives in the library so ``near_analysis`` can reach
it without importing a command.

Usage:

    rebrew diagnose stack src/game/my_func.c
    rebrew diagnose stack 0x10009310
    rebrew diagnose stack src/game/my_func.c --json
"""

from __future__ import annotations

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    EXIT_ERROR,
    EXIT_MISMATCH,
    SOURCE_HELP,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.compare.stack_analysis import (
    analyze_frame,
    compare_frames,
    frame_base,
    stack_word_size,
)
lazy from rebrew.formats.binary_loader import capstone_mode_for_arch
lazy from rebrew.utils import byte_size, untrusted_ident


def run_stack_cmp(seed_c: str, json_output: bool, target: str | None = None) -> None:
    """Compile *seed_c* and compare its stack frame against the target."""
    cfg = require_config(target=target, json_mode=json_output)
    arch = getattr(cfg, "arch", "")
    if arch not in {"x86_16", "x86_32", "x86_64"}:
        error_exit(
            f"Stack frame comparison supports x86_16, x86_32 and x86_64; "
            f"target architecture is {arch!r}",
            json_mode=json_output,
            code=EXIT_ERROR,
        )

    from rebrew.matching.sweep import resolve_arg_params

    params = resolve_arg_params(cfg, seed_c, json_output=json_output)

    from rebrew.matcher import compiler as compile_seam

    posix_style = bool(getattr(params.cfg, "posix_style", False))
    res = compile_seam.build_candidate_obj_only(
        params.seed_src,
        params.cl,
        params.inc,
        params.cflags,
        params.symbol,
        env=params.msvc_env,
        cache=params.cc,
        extra_include_dirs=[str(params.seed_c.parent.resolve())],
        posix_style=posix_style,
        profile=getattr(params.cfg, "compiler_profile", ""),
        cfg=params.cfg,
    )
    if not (res.ok and res.obj_bytes):
        error_exit(f"Build failed: {res.error_msg}", json_mode=json_output, code=EXIT_ERROR)

    obj_bytes = res.obj_bytes
    cs_mode = capstone_mode_for_arch(getattr(params.cfg, "arch", ""))
    target_frame = analyze_frame(params.target_bytes, params.va_int, cs_mode)
    compiled_frame = analyze_frame(obj_bytes, params.va_int, cs_mode)
    word = stack_word_size(cs_mode)
    comparison = compare_frames(target_frame, compiled_frame, posix_style=posix_style, word=word)

    payload = {
        "va": f"0x{params.va_int:08x}",
        "symbol": params.symbol or "",
        "frame_match": comparison["frame_match"],
        "target": target_frame,
        "compiled": compiled_frame,
        "diffs": comparison["diffs"],
        "hints": comparison["hints"],
        "slots": comparison["slots"],
    }

    if json_output:
        json_print(payload)
    else:
        console.print(
            f"[bold]Stack frame 0x{params.va_int:08x}[/bold] ({untrusted_ident(params.symbol or '?')})"
        )
        for label, frame in (("target:  ", target_frame), ("compiled:", compiled_frame)):
            size = frame["frame_size"]
            in_hex = f" (0x{size:x})" if size > 9 else ""
            console.print(
                f"  {label} {byte_size(size)}{in_hex}, "
                f"{frame_base(frame, posix_style=posix_style, word=word)}, "
                f"ret {frame['ret_popping']}"
            )
        if comparison["diffs"]:
            console.print("  [red]The frames differ:[/red]")
            for d in comparison["diffs"]:
                console.print(f"    {d}", markup=False)
            for h in comparison["hints"]:
                console.print(f"[bold]hint:[/bold] {untrusted_ident(h)}")
        else:
            console.print("  The frames match.")

    if not comparison["frame_match"]:
        raise typer.Exit(code=EXIT_MISMATCH)


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew diagnose stack src/game/my_func.c  # Compare frame vs target\n\n"
    "  rebrew diagnose stack 0x10009310  # Resolve VA to its source\n\n"
    "  rebrew diagnose stack src/game/my_func.c --json\n\n"
    "[dim]Derives x86 16/32/64-bit frames from disassembly on both sides (no PDB needed; works for MSVC 6.0 classic PDBs llvm-pdbutil cannot read). A frame delta suggests experiments with /Oy, /O1 vs /O2, /Gs and calling convention.[/dim]\n\n"
    "Exit codes: 0 frames match; 1 frame mismatch; 2 usage, config or build error; 130 interrupted; 141 output pipe closed."
)

app = typer.Typer(
    help="Compare the stack frame of a compiled function against the target binary.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    seed_c: str = typer.Argument(..., metavar="source", help=SOURCE_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Compile a seed source and compare its stack frame against the target function."""
    run_stack_cmp(seed_c, json_output, target)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
