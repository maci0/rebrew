"""Report evidenced readability findings on changed C source lines."""

from __future__ import annotations

lazy import bisect
lazy import re
lazy import subprocess
lazy from collections import Counter
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import EXIT_MISMATCH, console, error_exit, json_print, require_config
lazy from rebrew.c_syntax.parser import pointer_cast_literals
lazy from rebrew.c_syntax.symbolize import missing_relocations
lazy from rebrew.config import ProjectConfig, load_config
lazy from rebrew.source.contracts import audit_contracts

app = typer.Typer(
    help="Check changed C lines for duplicate declarations and evidenced raw addresses.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source check-readability --base HEAD --json",
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def _git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "--literal-pathspecs", "-C", str(root), *args],
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or "Git command failed")
    return result.stdout.decode(errors="surrogateescape")


def changed_lines(root: Path, base: str) -> dict[Path, set[int] | None]:
    """Map changed source files to added line numbers, or all lines for new files."""
    if Path(_git(root, "rev-parse", "--show-toplevel").strip()).resolve() != root:
        raise ValueError("readability checks require the project at its Git worktree root")
    revision = _git(root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    changed = set(
        _git(root, "diff", "--name-only", "--no-renames", "-z", revision, "--").split("\0")
    )
    untracked = set(_git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0"))
    result: dict[Path, set[int] | None] = {}
    for name in sorted(changed | untracked):
        path = root / name
        if path.suffix.lower() != ".c" or not path.is_file() or path.resolve() != path:
            continue
        if name in untracked:
            result[path] = None
            continue
        patch = _git(
            root,
            "diff",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=0",
            revision,
            "--",
            name,
        )
        lines: set[int] = set()
        for start, count in _HUNK_RE.findall(patch):
            first = int(start)
            lines.update(range(first, first + int(count or "1")))
        if lines:
            result[path] = lines
    return result


def _findings(
    configs: list[ProjectConfig],
    lines: dict[Path, set[int] | None],
    *,
    image_headers: bool,
) -> dict[str, Any]:
    reports = (
        {
            cfg.target_name: audit_contracts(
                cfg, selected_sources=set(lines), use_image_headers=image_headers
            )
            for cfg in configs
        }
        if lines
        else {}
    )
    root = configs[0].root.resolve()
    items = []
    unavailable = []
    for path, selected in lines.items():
        file = str(path)
        targets = [cfg for cfg in configs if file in reports[cfg.target_name]["source_units"]]
        if not targets:
            unavailable.append(
                {
                    "file": path.relative_to(root).as_posix(),
                    "reason": "no target selects the source",
                }
            )
            continue
        relative = path.relative_to(root).as_posix()
        duplicates = [
            {
                (row["line"], row["name"], row["header"])
                for row in reports[cfg.target_name]["header_duplicates"]
                if row["source"] == file and (selected is None or row["line"] in selected)
            }
            for cfg in targets
        ]
        for line, name, header in sorted(set.intersection(*duplicates)):
            items.append(
                {
                    "file": relative,
                    "line": line,
                    "kind": "duplicate-declaration",
                    "name": name,
                    "header": header,
                }
            )
        raw = path.read_bytes()
        sites = pointer_cast_literals(raw.decode("utf-8", errors="surrogateescape"))
        counts = Counter((site.function, site.value) for site in sites)
        # One newline-offset scan answers every site's line; recounting the
        # prefix per site was O(file x sites).
        newline_offsets = [i for i, byte in enumerate(raw) if byte == 10]
        casts = []
        for site in sites:
            line = bisect.bisect_left(newline_offsets, site.start) + 1
            if counts[site.function, site.value] == 1 and (selected is None or line in selected):
                casts.append((site, line))
        for cfg in targets:
            if any(item["context"] == file for item in reports[cfg.target_name]["unknown"]):
                unavailable.append(
                    {
                        "file": relative,
                        "target": cfg.target_name,
                        "reason": "declaration context is incomplete",
                    }
                )
        if not casts:
            continue
        evidence = []
        for cfg in targets:
            built = cfg.raw_link
            if built is None or not built.is_file() or not built.with_suffix(".map").is_file():
                unavailable.append(
                    {
                        "file": relative,
                        "target": cfg.target_name,
                        "reason": "raw link or map is missing",
                    }
                )
                continue
            try:
                report = missing_relocations(
                    cfg, path, built, built.with_suffix(".map"), unique=True
                )
            except (OSError, ValueError, NotImplementedError) as exc:
                unavailable.append(
                    {"file": relative, "target": cfg.target_name, "reason": str(exc)}
                )
                continue
            evidence.append(report.targets)
        if len(evidence) != len(targets):
            continue
        for site, line in casts:
            expressions = {mapping.get(site.function, {}).get(site.value) for mapping in evidence}
            if None not in expressions and len(expressions) == 1:
                items.append(
                    {
                        "file": relative,
                        "line": line,
                        "kind": "raw-address",
                        "value": f"0x{site.value:x}",
                        "expression": next(iter(expressions)),
                    }
                )
    return {"items": items, "total": len(items), "unavailable": unavailable}


@app.callback(invoke_without_command=True)
def main(
    base: str = typer.Option("HEAD", "--base", help="Git commit to compare with the working tree"),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Resolve SDK headers from local compiler images"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Review new declarations and raw addresses across affected targets."""
    from rebrew.workspace.config import read_config, targets_table

    project = require_config(json_mode=json_output)
    root = project.root.resolve()
    try:
        lines = changed_lines(root, base)
        configs = [
            load_config(root, target=name) for name in sorted(targets_table(read_config(root)))
        ]
        report = _findings(configs or [project], lines, image_headers=image_headers)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        for item in report["items"]:
            detail = (
                item["name"] + " in " + item["header"]
                if item["kind"] == "duplicate-declaration"
                else item["value"] + " can use " + item["expression"]
            )
            console.print(f"{item['file']}:{item['line']}: {detail}", markup=False)
        for item in report["unavailable"]:
            console.print(f"{item['file']}: {item['reason']}", markup=False)
    if report["items"]:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)
