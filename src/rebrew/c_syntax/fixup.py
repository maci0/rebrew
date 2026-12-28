"""fixup.py — compilability fixup for raw decompiler output (DecBench-style).

Decompiler pseudo-C (Ghidra, r2ghidra, r2dec, Kuna, angr) rarely compiles
as-is: pseudo-types (``undefined4``), illegal tokens (``GLIBC_2.2.5::stderr``),
missing prototypes and undeclared type names.  Naive recompilation would
score almost everything 0, so this module applies the DecBench fairness
principle to rebrew's byte-match loop: deterministic rewrites of decompiler
idioms to plain C (pseudo-type → int/char/short/..., qualified symbol names
stripped, placeholder casts normalized).  Missing declarations are not added.

The CLI sanitizes the source and optionally compiles the result with
``--compile-check``. A failed check writes the fixed source with a diagnostic
and exits with an error. Use ``--dry-run`` to preview without writing.

Usage:

    rebrew source fix src/ghidra_out.c            # sanitize + report what changed
    rebrew source fix src/ghidra_out.c --json     # machine-readable change list
"""

from __future__ import annotations

from dataclasses import dataclass, field
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.c_syntax.pseudo_c import sanitize_tokens
lazy from rebrew.cli import EXIT_ERROR, console, error_exit, json_print, require_config
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    error_text,
    read_source_text,
    untrusted_ident,
    untrusted_text,
)

#: First line of the ``--compile-check`` failure banner written into the
#: output. A rerun whose input is the previous output (``source_file ==
#: --output``) must not stack a second banner: the fixed source already
#: carries it, so the banner is emitted only when absent.
_COMPILE_CHECK_BANNER = "// fixup: --compile-check failed, the fixed source still does not compile."


@dataclass(slots=True)
class FixupResult:
    """Outcome of a fixup pass."""

    source: str
    changes: list[str] = field(default_factory=list)
    iterations: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Result summary as a plain dict (``changed`` mirrors ``changes`` non-empty)."""
        return {
            "changed": bool(self.changes),
            "changes": self.changes,
            "iterations": self.iterations,
        }


def fixup_source(source: str) -> FixupResult:
    """Sanitize decompiler idioms in *source* to plain C."""
    fixed, changes = sanitize_tokens(source)
    return FixupResult(source=fixed, changes=changes, iterations=1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew source fix raw.c  # Write raw.c.fixed.c, print a diff summary\n\n"
    "  rebrew source fix raw.c --dry-run  # Report the fixes without writing\n\n"
    "  # Write elsewhere and compile it\n"
    "  rebrew source fix raw.c --output cleaned.c --compile-check\n\n"
    "  rebrew source fix raw.c --json\n\n"
    "Use --compile-check to validate the result. A failed check can still write annotated output."
)


app = typer.Typer(
    help="Fix the parts of decompiler output that a C compiler rejects.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _compile_check(cfg: Any, source_text: str, src_hint: Path) -> str | None:
    """Compile *source_text* with the project's default flags.

    Return None on success, the first compiler diagnostic on rejection, or a
    fallback message when the compiler provides no diagnostic.
    """

    from rebrew.compiler.compile import compile_to_obj
    from rebrew.compiler.overrides import resolve_cflags
    from rebrew.compiler.temp_dirs import writable_temp_dir

    workdir = writable_temp_dir("rebrew_fixup_")
    try:
        tmp_src = workdir / src_hint.name
        tmp_src.write_text(source_text, encoding="utf-8", errors="surrogateescape", newline="")
        obj_path, err = compile_to_obj(
            cfg,
            tmp_src,
            resolve_cflags(cfg, "", "").split(),
            workdir,
            use_cache=False,
        )
        if obj_path is None:
            return (err or "compile failed").strip()
        return None
    finally:
        from rebrew.compiler.temp_dirs import remove_temp_dir

        try:
            remove_temp_dir(workdir)
        except OSError as exc:
            console.print(
                f"[yellow]warning:[/yellow] could not remove temp dir {workdir} "
                f"(leaving for stale sweep): {error_text(str(exc))}"
            )


@app.callback(invoke_without_command=True)
def main(
    source_file: Path = typer.Argument(
        ..., metavar="source", help="Path to the pseudo-C file to fix"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    out: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write the fixed source to this path (default: raw.c.fixed.c for raw.c)",
    ),
    compile_check: bool = typer.Option(
        False,
        "--compile-check",
        help="Compile the fixed source; on failure, banner the error into the output and exit nonzero",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Sanitize decompiler pseudo-C and optionally check compilation."""
    if not source_file.exists():
        error_exit(f"source file not found: {source_file}", json_mode=json_output)
    # Keep the detected encoding: read_source_text decodes a legacy source as
    # itself, so writing the result back as UTF-8 would turn every cp1252 /
    # Shift-JIS byte into multi-byte UTF-8 and change the source's string
    # literals, which is exactly what the byte-match loop measures.
    text, encoding = read_source_text(source_file)
    result = fixup_source(text)

    cfg: Any = None
    compile_error: str | None = None
    if compile_check:
        cfg = require_config(target=target, json_mode=json_output)
        compile_error = _compile_check(cfg, result.source, source_file)
        if compile_error and _COMPILE_CHECK_BANNER not in result.source:
            first_line = compile_error.splitlines()[0] if compile_error else "compile failed"
            # Never silently ship a fix that does not compile: banner the
            # decisive error into the output and exit nonzero. A rerun on
            # the previous output already carries the banner; stacking a
            # second one grows the file on every retry.
            result.source = (
                _COMPILE_CHECK_BANNER + "\n" + f"// first error: {first_line}\n"
            ) + result.source

    if json_output:
        payload = result.to_dict()
        payload["file"] = str(source_file)
        payload["compile_check"] = bool(compile_check)
        if compile_error:
            payload["compile_error"] = compile_error.splitlines()[0]
        if not dry_run:
            dest = out or source_file.with_suffix(source_file.suffix + ".fixed.c")
            atomic_write_text(dest, result.source, encoding=encoding, lenient=True)
            payload["wrote"] = str(dest)
        json_print(payload)
        if compile_error:
            raise typer.Exit(code=EXIT_ERROR)
        return

    console.print(
        f"{'Dry run: ' if dry_run else ''}[bold]{untrusted_ident(source_file.name)}[/bold]:"
    )
    for c in result.changes:
        console.print(f"  [dim]fix:[/dim] {untrusted_text(c.replace(' -> ', ' → '))}")
    if not result.changes:
        console.print("  [dim]nothing to fix[/dim]")

    if compile_check:
        if compile_error:
            console.print(
                f"[red bold]error:[/red bold] fixed source still does not compile: {compile_error}"
            )
        else:
            console.print("  compile check passed")

    if dry_run:
        console.print(f"\n[bold]{'Fixed source' if result.changes else 'Source'}:[/bold]")
        print(result.source)
        if compile_error:
            raise typer.Exit(code=EXIT_ERROR)
        return
    dest = out or source_file.with_suffix(source_file.suffix + ".fixed.c")
    atomic_write_text(dest, result.source, encoding=encoding, lenient=True)
    console.print(f"\nWrote {dest} ({counted(len(result.changes), 'fix')})")
    if compile_error:
        raise typer.Exit(code=EXIT_ERROR)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
