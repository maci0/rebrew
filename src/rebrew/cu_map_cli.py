"""cu_map_cli.py – Compilation-unit map report (``rebrew source graph --cu-map``).

Presentation for :mod:`rebrew.cu_map`: loads the target config, clusters its
functions, and prints the JSON or table report. The clustering itself is
library code in ``rebrew.cu_map`` so in-tree callers never import this CLI.
"""

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
from rebrew.cu_map import cluster_target, cluster_to_dict
lazy from rebrew.catalog import cached_function_list
lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import TerminalTable, try_parse_int

app = typer.Typer(
    help="Cluster target binary functions into inferred translation units.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source graph --cu-map\n\n"
        "  rebrew source graph --cu-map --json\n\n"
        "[dim]Infers translation-unit boundaries from inter-function gaps and the call graph. Requires a target binary and a function inventory (run rebrew intake first).[/dim]\n\n"
    ),
)


def report_cu_map(cfg: ProjectConfig, *, json_output: bool) -> None:
    """Render the compilation-unit map for an already-loaded *cfg*.

    Shared by this module's ``main`` callback and ``rebrew source graph
    --cu-map`` (depgraph), so both print one report, not two. The callback
    is not a mounted ``rebrew`` command; only the depgraph route is.
    """

    bin_path = cfg.target_binary
    if not bin_path.exists():
        error_exit(f"Target binary not found: {bin_path}", json_mode=json_output)
    if not cached_function_list(cfg):
        error_exit(
            "No function inventory (needed here) — run `rebrew intake` first", json_mode=json_output
        )

    clusters, registry = cluster_target(cfg)

    clustered_vas: set[int] = set()
    for c in clusters:
        clustered_vas.update(c.functions)
    total_funcs = len(registry)
    clustered_count = len(clustered_vas)

    if json_output:
        cluster_dicts = [cluster_to_dict(c, registry) for c in clusters]
        # Unclustered
        unclustered = []
        for va, entry in sorted(registry.items()):
            if va not in clustered_vas:
                reason = "thunk" if entry.get("is_thunk") else "unknown size"
                if (try_parse_int(entry.get("canonical_size", 0)) or 0) > 0 and not entry.get(
                    "is_thunk"
                ):
                    reason = "outside .text"
                unclustered.append({"va": f"0x{va:08X}", "reason": reason})

        json_print(
            {
                "total_functions": total_funcs,
                "clustered_functions": clustered_count,
                "total_clusters": len(clusters),
                "clusters": cluster_dicts,
                "unclustered": unclustered,
            }
        )
        return

    # Rich table output
    console.print(
        f"\n[bold]Compilation Unit Map[/bold]  "
        f"({clustered_count}/{total_funcs} functions in {len(clusters)} clusters)\n"
    )

    table = TerminalTable(show_header=True, header_style="bold")
    table.add_column("Cluster", justify="right", style="dim")
    table.add_column("VA Range", style="cyan")
    table.add_column("Funcs", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("Conf", justify="right")
    table.add_column("Boundary", style="yellow")

    for cluster in clusters:
        va_start = cluster.functions[0]
        va_end_va = cluster.functions[-1]
        last_entry = registry.get(va_end_va, {})
        # try_parse_int: bare int() truncates a corrupt float size (12.9 -> 12).
        last_size = try_parse_int(last_entry.get("canonical_size", 0)) or 0
        va_end = va_end_va + last_size

        total_bytes = va_end - va_start
        boundary = ", ".join(cluster.evidence) if cluster.evidence else "—"

        table.add_row(
            str(cluster.cluster_id),
            f"{va_start:08X}–{va_end:08X}",
            str(len(cluster.functions)),
            f"{total_bytes:,}",
            f"{cluster.confidence:.2f}",
            boundary,
        )

    console.print(table)


@app.callback(invoke_without_command=True)
def main(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Cluster target binary functions into inferred translation units."""
    report_cu_map(require_config(target=target, json_mode=json_output), json_output=json_output)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
