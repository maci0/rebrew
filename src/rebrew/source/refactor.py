"""Report size and style signals for the rebrew source tree.

For each ``.py`` file under ``src/`` and ``tests/`` the command counts lines,
TODO markers, loop statements, and files with no type annotations, then
prints files above the requested line threshold. These are prompts for a
human, not refactoring rules.
"""

from __future__ import annotations

from pathlib import Path
lazy import ast
lazy from typing import Any

import typer

lazy from rebrew.cli import json_print
lazy from rebrew.utils import (
    TerminalTable,
    console,
    counted,
    split_source_lines,
    untrusted_ident,
    untrusted_text,
)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew dev refactor\n\n"
    "  # Only large files, machine-readable\n"
    "  rebrew dev refactor --min-lines 400 --json\n\n"
    "  rebrew dev refactor --repository ../rebrew  # Point at a different tree\n"
)


app = typer.Typer(
    help="List long files and functions in the rebrew source tree.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _collect_python_files(root: Path) -> list[Path]:
    """Return all .py files under src/ and tests/, in a stable order.

    The stable order keeps terminal and JSON reports consistent across checkouts.
    """
    py_files: list[Path] = []
    for pattern in ("src/**/*.py", "tests/**/*.py"):
        py_files.extend(root.glob(pattern))
    return sorted(py_files)


def _has_no_annotations(text: str) -> bool:
    """True when *text* parses and carries no annotations.

    Python 3.15 defers annotations by default, so the
    ``from __future__ import annotations`` import is not required; what
    matters is whether functions, arguments or variables are annotated
    at all. Unparseable text yields False: syntax errors are not a
    typing signal, and the caller already tolerates legacy encodings.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign):
            return False
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                return False
            args = node.args
            if args.vararg is not None and args.vararg.annotation is not None:
                return False
            if args.kwarg is not None and args.kwarg.annotation is not None:
                return False
            if any(arg.annotation is not None for arg in args.posonlyargs):
                return False
            if any(arg.annotation is not None for arg in args.args):
                return False
            if any(arg.annotation is not None for arg in args.kwonlyargs):
                return False
    return True


def _analyse_file(path: Path, root: Path) -> dict[str, Any]:
    """Per-file line and loop counts for the suggestions."""
    relative = path.relative_to(root).as_posix()
    try:
        # utf-8-sig strips a BOM; replace keeps a legacy-encoded file in the
        # scan instead of aborting it on the first non-UTF-8 byte.
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        return {"file": relative, "error": f"cannot read: {exc}"}

    # ``split_source_lines`` (``\n`` only): ``str.splitlines`` also breaks
    # on U+0085/U+2028/U+2029 inside a string literal, overcounting lines.
    lines = split_source_lines(text)
    num_lines = len(lines)
    too_long = num_lines > 500
    # One pass for the three line counts; skip per-line upper() when the file
    # contains no TODO at all.
    many_todos = 0
    for_loop_count = 0
    while_loop_count = 0
    has_todo = "TODO" in text.upper()
    for line in lines:
        if has_todo and "TODO" in line.upper():
            many_todos += 1
        stripped = line.lstrip()
        if stripped.startswith("for "):
            for_loop_count += 1
        elif stripped.startswith("while "):
            while_loop_count += 1
    missing_typing = _has_no_annotations(text)

    return {
        "file": relative,
        "lines": num_lines,
        "too_long": too_long,
        "todos": many_todos,
        "missing_typing": missing_typing,
        "for_loops": for_loop_count,
        "while_loops": while_loop_count,
        "suggestions": _make_suggestions(
            too_long, many_todos, missing_typing, for_loop_count, while_loop_count
        ),
    }


def _make_suggestions(
    too_long: bool,
    todos: int,
    missing_typing: bool,
    for_loops: int,
    while_loops: int,
) -> list[str]:
    suggestions: list[str] = []
    if too_long:
        suggestions.append("Split this module into smaller files.")
    if todos:
        suggestions.append(f"Resolve {counted(todos, 'TODO comment')}.")
    if missing_typing:
        suggestions.append("Add type hints to functions and variables.")
    if for_loops > 10:
        suggestions.append(
            f"{for_loops} for loops: check whether order or shared state needs the serial form before "
            "changing one, and measure the change."
        )
    if while_loops > 5:
        suggestions.append(f"{while_loops} while loops: check that each has an exit condition.")
    if not suggestions:
        suggestions.append("No suggestions.")
    return suggestions


@app.callback(invoke_without_command=True)
def main(
    root: Path = typer.Option(
        Path(),
        "--repository",
        exists=True,
        file_okay=False,
        help="Python repository root to scan",
    ),
    min_lines: int = typer.Option(
        200,
        "--min-lines",
        min=0,
        help="Minimum file length in lines (0 reports every file)",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output results as JSON",
    ),
) -> None:
    """Scan the source tree and print refactoring recommendations."""
    root = root.resolve()

    files = _collect_python_files(root)
    results: list[dict[str, Any]] = []
    for f in files:
        info = _analyse_file(f, root)
        if "error" in info or info["lines"] >= min_lines:
            results.append(info)

    if json_output:
        json_print({"files": results})
        return

    if not files:
        console.print(f"No Python files under {untrusted_ident(root)}.")
        return
    if not results:
        console.print(f"No suggestions for {counted(len(files), 'file')}.")
        return
    table = TerminalTable()
    table.add_column("File", style="dim")
    table.add_column("Lines", justify="right")
    table.add_column("Suggestions")
    for r in results:
        table.add_row(
            untrusted_ident(r["file"]),
            str(r.get("lines", "-")),
            untrusted_text("\n".join(r["suggestions"]) if "suggestions" in r else r["error"]),
        )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
