"""rebrew cache: Manage the compile result cache."""

lazy from pathlib import Path

import typer

from rebrew.cli import RootOption
lazy from rebrew.cli import (
    CACHE_STATS_FIELDS,
    confirm_abort,
    console,
    error_exit,
    json_print,
    require_config,
    select_output_fields,
)
lazy from rebrew.compiler.cache import (
    DEFAULT_CACHE_BACKEND,
    DEFAULT_CACHE_SIZE_LIMIT_MIB,
    get_compile_cache,
    mib_or_zero,
)
lazy from rebrew.utils import BYTES_PER_MIB, try_parse_int

#: Re-exported for callers rendering the CLI default (JSON exposes
#: ``size_limit_mib``); the type checker's implicit-reexport rule requires the name in
#: ``__all__`` before a test reads it off this module.
__all__ = [
    "DEFAULT_CACHE_BACKEND",
    "DEFAULT_CACHE_SIZE_LIMIT_MIB",
    "app",
    "clear",
    "main_entry",
    "stats",
]


app = typer.Typer(
    help="Manage the compile result cache (.rebrew/compile_cache/).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cache stats\n\n"
        "  rebrew cache clear\n\n"
        "  rebrew cache clear --force\n\n"
        "[dim]Cached objects avoid compiler startup when source, flags, and compiler inputs agree. clear prompts before deletion; --force skips that prompt. The \\[cache] backend is configurable; the default store is .rebrew/compile_cache/ under the project root.[/dim]\n\n"
    ),
)


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cache stats --json\n\n"
        "Cache entries are compiler results keyed by source, flags, and compiler identity."
    )
)
def stats(
    root: Path | None = RootOption,
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    *,
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
) -> None:
    """Show compile cache statistics."""
    selected = select_output_fields(fields, tuple(CACHE_STATS_FIELDS), json_mode=json_output)

    def emit(report: dict[str, object]) -> None:
        json_print({key: report[key] for key in selected if key in report} if selected else report)

    cfg = require_config(root=root, json_mode=json_output)

    backend = getattr(cfg, "cache_backend", DEFAULT_CACHE_BACKEND)
    cache_dir = cfg.root / ".rebrew" / "compile_cache"
    size_limit = getattr(cfg, "cache_size_limit", DEFAULT_CACHE_SIZE_LIMIT_MIB * BYTES_PER_MIB)
    if backend == "diskcache" and not cache_dir.exists():
        if json_output:
            # Present-cache schema and configured budget; no lookups ran, so
            # counters are zero.
            emit(
                {
                    "exists": False,
                    "backend": backend,
                    "cache_dir": str(cache_dir),
                    "entries": 0,
                    "volume_bytes": 0,
                    "volume_mib": 0,
                    "size_limit_mib": mib_or_zero(size_limit),
                    "session_hits": 0,
                    "session_misses": 0,
                    "session_hit_rate_pct": 0.0,
                }
            )
        else:
            console.print("No compile cache found (not yet created).")
        return

    cache = get_compile_cache(cfg.root, backend, size_limit)
    try:
        # A store that failed to open (corrupt SQLite, unwritable dir) still
        # yields stats() with empty volume and session misses for every get.
        # Those numbers are not disk-cache work: say so before anyone reads
        # them as a hit-rate or as proof the cache is empty-and-healthy.
        # The same label applies when volume/count refused on an open store
        # (``figures_decide_nothing`` in ``stats()``): zeros must not decide.
        store_open = True
        is_open = getattr(cache, "is_open", None)
        if callable(is_open):
            store_open = bool(is_open())
        info = cache.stats()
        figures_decide_nothing = (not store_open) or bool(info.get("figures_decide_nothing"))
        if not store_open:
            console.print(
                "Compile cache store is disabled (open failed); "
                "entries/volume/session figures decide nothing about disk hits — "
                "delete .rebrew/compile_cache/ to reset a corrupted store"
            )
        elif figures_decide_nothing:
            console.print(
                "Compile cache volume/count read failed; "
                "entries/volume figures decide nothing about disk usage — "
                "delete .rebrew/compile_cache/ to reset a corrupted store"
            )
        if json_output:
            report: dict[str, object] = {
                "exists": True,
                "backend": backend,
                "cache_dir": str(cache_dir),
                **info,
            }
            if figures_decide_nothing:
                # Keep a boolean for JSON readers even when ``stats()`` used 1
                # (int|float protocol) or a fake backend omitted the key.
                report["figures_decide_nothing"] = True
            emit(report)
        else:
            console.print(f"Cache backend:  {backend}")
            console.print(f"Cache directory: {cache_dir}")
            if not store_open:
                console.print("Store:           disabled")
            elif figures_decide_nothing:
                console.print("Store:           figures unreliable")
            console.print(f"Entries:         {info['entries']}")
            console.print(f"Disk usage:      {info['volume_mib']} MiB")
            console.print(f"Size limit:      {info['size_limit_mib']} MiB")
            # Session counters are per-process; a shared or remote backend
            # omits them rather than count others' lookups (see CacheBackend).
            # Integral counters only: int(2.9) would truncate a corrupt
            # backend readout, and int(True) would invent a hit.
            hits = max(try_parse_int(info.get("session_hits", 0)) or 0, 0)
            misses = max(try_parse_int(info.get("session_misses", 0)) or 0, 0)
            if not store_open:
                console.print(
                    "Session:         not attributable (store disabled; figures decide nothing)"
                )
            elif hits + misses > 0:
                # Volume/count may be unreliable while gets against an open
                # handle still produced these counters; print them either way.
                console.print(
                    f"Session:         {hits} hits, {misses} misses"
                    f" ({info.get('session_hit_rate_pct', 0.0)}% hit rate)"
                )
            else:
                console.print("Session:         no lookups this session")
    finally:
        cache.close()


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cache clear --force\n\n"
        "Cache entries are compiler results keyed by source, flags, and compiler identity."
    )
)
def clear(
    force: bool = typer.Option(False, "--force", help="Skip confirmation prompt"),
    root: Path | None = RootOption,
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Delete all cached .obj files."""
    cfg = require_config(root=root, json_mode=json_output)

    backend = getattr(cfg, "cache_backend", DEFAULT_CACHE_BACKEND)
    cache_dir = cfg.root / ".rebrew" / "compile_cache"
    if backend == "diskcache" and not cache_dir.exists():
        if json_output:
            json_print(
                {
                    "cleared": 0,
                    "cache_dir": str(cache_dir),
                    "backend": backend,
                    "message": "No compile cache found",
                }
            )
        else:
            console.print("No compile cache found (nothing to clear).")
        return

    if json_output and not force:
        error_exit(
            "--json cannot prompt for confirmation; pass --force to clear the cache",
            json_mode=True,
            kind="confirmation_required",
            hint="Pass --force to skip the prompt.",
        )

    cache = get_compile_cache(
        cfg.root,
        backend,
        getattr(cfg, "cache_size_limit", DEFAULT_CACHE_SIZE_LIMIT_MIB * BYTES_PER_MIB),
    )
    try:
        count = cache.count
        if not force and not json_output:
            console.print(f"About to delete {count} cached entries from {cache_dir}")
            # Prompt on stderr: on a redirected stdout the prompt would vanish
            # while the command still blocks on stdin.
            confirm_abort(f"Delete {count} cached compile results?")
        try:
            cache.clear()
        except Exception as exc:
            error_exit(
                f"could not clear compile cache at {cache_dir}: {exc}",
                json_mode=json_output,
            )
        if json_output:
            json_print({"cleared": count, "cache_dir": str(cache_dir), "backend": backend})
        else:
            console.print(f"Cleared {count} cached entries from {cache_dir}")
    finally:
        cache.close()


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
