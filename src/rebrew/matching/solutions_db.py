"""solutions_db.py — query the GA solutions database and run history.

``rebrew match solutions`` lists the winning fingerprints and, with ``--best``,
the best-known GA outcome per function — both derived from the append-only
run log (``.rebrew/ga_runs.jsonl``).  Queries only read the log;
``--backup`` copies it and ``--restore`` replaces it.
"""

from __future__ import annotations

lazy import math
lazy import unicodedata
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    console,
    json_print,
    page_truncated,
    page_window,
    print_truncated_notice,
    require_config,
    select_output_fields,
)
lazy from rebrew.utils import TerminalTable, floor_places, untrusted_text

app = typer.Typer(
    help="Query the GA solutions database (winning fingerprints + run history).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew match solutions  # List winning solutions\n\n"
        "  rebrew match solutions --symbol malloc  # Filter by symbol\n\n"
        "  rebrew match solutions --best --json  # Best GA score per function\n\n"
        "  rebrew match solutions --offset 20 --limit 10 --json\n\n"
        "[dim]Reads .rebrew/ga_runs.jsonl (wins + run history).[/dim]"
    ),
)


def _collect_solutions(cfg: Any) -> list[dict[str, Any]]:
    """List winning solution fingerprints."""
    from rebrew.matcher import load_solutions

    out: list[dict[str, Any]] = [
        {
            "target": e.target,
            "symbol": e.symbol,
            "size": e.size,
            "cflags": e.cflags,
            "score": e.score,
            "solved_at": e.solved_at,
            "generations": e.generations,
            "source_file": e.source_file,
        }
        for e in load_solutions(cfg.root)
    ]
    return out


def _collect_best(cfg: Any) -> list[dict[str, Any]]:
    """Best-known GA outcome per function (lowest score wins, newest on ties)."""
    from rebrew.matcher import iter_ga_runs

    best: dict[tuple[str, str, str], dict[str, Any]] = {}
    best_score: dict[tuple[str, str, str], int | float | None] = {}
    isfinite = math.isfinite
    # Streamed, not windowed: the aggregate folds every record the log ever
    # held, so a long log cannot hide a function's best older run behind the
    # newest N records.  Records arrive oldest first, so a later record
    # replaces the incumbent on an equal score.
    for rec in iter_ga_runs(cfg.root):
        # Key on (target, va, symbol), not (target, va): the log holds two
        # record shapes: a run outcome with a real VA, and a solution
        # fingerprint written by ``save_solution`` with va="" (the function is
        # identified by its symbol there).  Keying on VA alone collapsed every
        # solved function of a target onto ("TARGET", ""), so the table showed
        # one arbitrary fingerprint per target and dropped the rest.
        t_val = rec.get("target", "")
        v_val = rec.get("va", "")
        s_val = rec.get("symbol", "")
        key = (
            t_val if type(t_val) is str else str(t_val),
            v_val if type(v_val) is str else str(v_val),
            s_val if type(s_val) is str else str(s_val),
        )
        score = rec.get("score")
        # The log is hand-editable JSON: only a number ranks, anything else
        # reads as an unscored run. Non-finite and deeply negative values
        # (``-1e308``, ``NaN``) would stick as "best" forever because
        # ``finite <= nan`` is false and no real GA fitness is below -100
        # (same floor :class:`~rebrew.matcher.core.GACheckpoint` uses).
        if isinstance(score, float):
            if not isfinite(score) or score < -100.0:
                score = None
        elif type(score) is int:
            if score < -100.0:
                score = None
        else:
            score = None
        if key not in best:
            entry = dict(rec)
            if "score" in entry:
                entry["score"] = score
            best[key] = entry
            best_score[key] = score
        elif score is not None:
            cur_score = best_score[key]
            if cur_score is None or score <= cur_score:
                entry = dict(rec)
                if "score" in entry:
                    entry["score"] = score
                best[key] = entry
                best_score[key] = score
    return [best[k] for k in sorted(best)]


@app.callback(invoke_without_command=True)
def main(
    symbol: str | None = typer.Option(
        None, "--symbol", help="Only list solutions whose symbol contains this substring"
    ),
    min_size: int = typer.Option(0, "--min-size", help="Minimum function size", min=0),
    max_size: int = typer.Option(0, "--max-size", help="Maximum function size (0 = no cap)", min=0),
    best: bool = typer.Option(
        False, "--best", help="Show best-known GA score per function (run history)"
    ),
    backup: Path | None = typer.Option(
        None, "--backup", help="Copy the irreplaceable GA log to this directory and verify the copy"
    ),
    restore: Path | None = typer.Option(
        None,
        "--restore",
        help="Install a backup file made with --backup as the GA log (current log preserved)",
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum rows to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many rows before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Query the GA solutions database."""
    selected = select_output_fields(
        fields,
        (
            "target",
            "symbol",
            "size",
            "cflags",
            "score",
            "solved_at",
            "va",
            "matched",
            "ts",
            "generations",
            "source_file",
        ),
        json_mode=json_output,
    )
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    if backup is not None or restore is not None:
        from rebrew.cli import error_exit as _error_exit
        from rebrew.matcher import backup_ga_runs, restore_ga_runs

        root = Path(cfg.root)
        if backup is not None and restore is not None:
            _error_exit("--backup and --restore are mutually exclusive", json_mode=json_output)
        try:
            if backup is not None:
                dest = backup_ga_runs(root, backup)
                message = f"backed up GA run log to {dest}"
            else:
                assert restore is not None
                dest = restore_ga_runs(restore, root)
                message = f"restored GA run log to {dest}"
        except (OSError, ValueError) as exc:
            _error_exit(str(exc), json_mode=json_output)
        if json_output:
            json_print({"ok": True, "file": str(dest), "action": "backup" if backup else "restore"})
        else:
            console.print(f"[green]{message}[/green]")
        return

    if best:
        rows = _collect_best(cfg)
    else:
        rows = _collect_solutions(cfg)
        if symbol:
            needle = (
                symbol if symbol.isascii() else unicodedata.normalize("NFC", symbol)
            ).casefold()
            kept = []
            for r in rows:
                s = str(r["symbol"])
                hay = s if s.isascii() else unicodedata.normalize("NFC", s)
                if needle in hay.casefold():
                    kept.append(r)
            rows = kept
        if min_size > 0:
            rows = [r for r in rows if r["size"] >= min_size]
        if max_size > 0:
            rows = [r for r in rows if r["size"] <= max_size]

    total = len(rows)
    paged = rows[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))

    if json_output:
        page = (
            [{key: row[key] for key in selected if key in row} for row in paged]
            if selected
            else paged
        )
        json_print(
            {
                "items": page,
                "total": total,
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "best": best,
                "rows": page,
            }
        )
        return

    if total == 0:
        console.print("[dim]No solutions found.[/dim]")
        return

    table = TerminalTable(
        title="Best GA outcome per function" if best else "Winning solutions", box=None
    )
    if best:
        table.add_column("Target")
        table.add_column("VA")
        table.add_column("Symbol")
        table.add_column("Matched")
        table.add_column("Score", justify="right")
        table.add_column("When")
        for r in paged:
            table.add_row(
                untrusted_text(r.get("target", "")),
                str(r.get("va", "")),
                untrusted_text(r.get("symbol", "")),
                "yes" if r.get("matched") else "no",
                f"{r.get('score', '')}" if r.get("score") is not None else "-",
                str(r.get("ts", "")),
            )
    else:
        table.add_column("Target")
        table.add_column("Symbol")
        table.add_column("Size", justify="right")
        table.add_column("CFLAGS")
        table.add_column("Score", justify="right")
        table.add_column("Solved")
        for r in paged:
            table.add_row(
                untrusted_text(r["target"] or "-"),
                untrusted_text(r["symbol"]),
                str(r["size"]),
                untrusted_text(r["cflags"]),
                # A hand-edited log score floors for display, never nearest:
                # 0.09997 must not read as the exact-threshold 0.10.
                f"{floor_places(r['score'], 2):.2f}" if r["score"] is not None else "-",
                r["solved_at"],
            )
    console.print(table)
    if truncated:
        print_truncated_notice(len(paged), total, offset_val, limit_val)
    else:
        console.print(f"[dim]{total} entr{'y' if total == 1 else 'ies'}[/dim]")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
