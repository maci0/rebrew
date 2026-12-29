"""CLI for reviewed managed-metadata storage transfers and database backup/restore."""

lazy from pathlib import Path
lazy from subprocess import TimeoutExpired

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    EXPECTED_DIGEST_HELP,
    JOBS_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    run_cli,
)
from rebrew.verify.checkpoint import VERIFY_TIMEOUT_SECONDS
lazy from rebrew.metadata_transfer import migrate_metadata
lazy from rebrew.utils import (
    agree,
    counted,
    untrusted_ident,
)

app = typer.Typer(
    help="Manage metadata storage and preview backend transfers.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata migrate sqlite --dry-run\n\n  rebrew metadata migrate sqlite\n\n  rebrew metadata migrate toml\n\n  rebrew metadata backup --dir /off-tree/backups\n\n  rebrew metadata restore --file backups/db.sqlite3",
)


@app.callback()
def main() -> None:
    """Manage metadata storage and reviewed backend transfers."""


@app.command(
    "checkpoint",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata checkpoint --base HEAD~1 --jobs 2 --json\n\n  rebrew metadata checkpoint --base HEAD~1 --timeout 14400",
)
def checkpoint_cmd(
    base: str = typer.Option("HEAD", "--base", help="Git revision holding the baseline metadata"),
    exceptions: Path | None = typer.Option(
        None, "--exceptions", help="Reviewed exceptions with one MODULE 0xVA reason per line"
    ),
    jobs: int | None = typer.Option(None, "--jobs", "-j", min=1, help=JOBS_HELP),
    timeout: int = typer.Option(
        VERIFY_TIMEOUT_SECONDS,
        "--timeout",
        min=1,
        help="Seconds the child verify may run before the checkpoint fails",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Detect stored function verdict regressions and overclaims on all targets."""
    from rebrew.verify.checkpoint import check_checkpoint

    cfg = require_config(json_mode=json_output)
    try:
        report = check_checkpoint(cfg, base, exceptions, jobs, timeout)
    except (OSError, ValueError, TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        for item in report["items"]:
            note = f" [excepted: {item['exception']}]" if item["exception"] else ""
            console.print(
                untrusted_ident(
                    f"{item['kind']} {item['module']} {item['va']} {item['name']}: "
                    f"{item['old']} → {item['new']}{note}"
                )
            )
        for item in report.get("unmeasured_items", ()):
            console.print(
                untrusted_ident(
                    f"Unmeasured {item['module']} {item['va']} {item['name']} ({item['status']})"
                )
            )
        console.print(
            f"Checkpoint: {counted(report['failed'], 'finding')}, {report['unmeasured']} unmeasured"
        )
    if report["failed"] or report["unmeasured"]:
        # Unmeasured stored rows were never compared: exiting 0 read them
        # as a pass while their overclaim check could not run (§3/§4
        # inconclusive-as-pass). _measure already refuses a child that
        # checked nothing per target; a stored row outside every target's
        # results is the remaining unmeasured shape. Fail closed.
        raise typer.Exit(EXIT_MISMATCH)


@app.command(
    "migrate",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata migrate sqlite --dry-run\n\n  rebrew metadata migrate toml --json",
)
def migrate_cmd(
    backend: str = typer.Argument(..., help="Destination backend: toml, sqlite or pgsql"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Copy all managed stores and select the backend after verification."""
    cfg = require_config(target=target, json_mode=json_output)
    try:
        report = migrate_metadata(cfg, backend, dry_run=dry_run, expected_digest=expected_digest)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        action = (
            "Dry run: would copy"
            if dry_run
            else "Copied"
            if report["changed"]
            else "Nothing to copy:"
        )
        console.print(
            f"{action} {counted(len(report['stores']), 'metadata store')} from "
            f"{report['source']} to {backend}"
        )
        if dry_run and report.get("input_digest"):
            console.print(f"Input digest: {report['input_digest']}")


@app.command(
    "split-functions",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata split-functions --dry-run --json",
)
def split_functions_cmd(
    module: list[str] = typer.Option(
        [], "--module", help="Keep this module in its own drop-in (repeatable)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Move function TOML records into drop-ins grouped by module."""
    from rebrew.metadata.storage import repartition_function_toml

    cfg = require_config(target=target, json_mode=json_output)
    try:
        report = repartition_function_toml(
            cfg.metadata_dir,
            cfg.root,
            set(module),
            dry_run=dry_run,
            expected_digest=expected_digest,
        )
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        action = "Dry run: would move" if dry_run else "Moved"
        console.print(
            f"{action} {counted(report['total'], 'function record')} into one file per module"
        )
        if dry_run:
            console.print(f"Input digest: {report['input_digest']}")


@app.command(
    "reconcile",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata reconcile --dry-run --json\n\n  rebrew metadata reconcile",
)
def reconcile_cmd(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Catch up recovered metadata replicas and report unavailable destinations."""
    from rebrew.metadata_transfer import reconcile_metadata

    cfg = require_config(target=target, json_mode=json_output)
    try:
        report = reconcile_metadata(cfg, dry_run=dry_run)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        for item in report["items"]:
            state = (
                "unavailable; queued"
                if item["pending"]
                else "previewed"
                if dry_run
                else "reconciled"
            )
            differ = (
                f", {len(item['diverged'])} {agree(len(item['diverged']), 'differs', 'differ')}: {', '.join(item['diverged'])}"
                if item["diverged"]
                else ""
            )
            console.print(
                f"{item['backend']}: {state} ({counted(item['documents'], 'document')}{differ})"
            )


@app.command(
    "backup",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata backup --dir /off-tree/backups\n\n  rebrew metadata backup --dir /off-tree/backups --keep 7 --json",
)
def backup_cmd(
    dest_dir: Path = typer.Option(
        ...,
        "--dir",
        help="Destination for a TOML or SQLite backup bundle",
    ),
    keep: int | None = typer.Option(
        None,
        "--keep",
        help="Retain only the newest N backup generations beside the canonical bundle",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Back up TOML or SQLite metadata with its project files and retained state."""
    from rebrew.metadata.sqlite import backup_metadata_database, backup_metadata_toml

    cfg = require_config(target=target, json_mode=json_output)
    if keep is not None and keep < 1:
        error_exit("--keep must be at least 1", json_mode=json_output)
    try:
        if cfg.metadata_backend == "pgsql":
            raise ValueError(
                "PostgreSQL backups require pg_dump; include the project files separately"
            )
        dest_dir = dest_dir.resolve()
        backend = getattr(cfg, "metadata_backend", "toml")
        if backend == "sqlite":
            dest = backup_metadata_database(Path(cfg.root), dest_dir)
        else:
            dest = backup_metadata_toml(Path(cfg.root), dest_dir)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    pruned: list[Path] = []
    if keep is not None:
        from rebrew.metadata.sqlite import prune_backup_generations

        published_dir = dest if backend != "sqlite" else dest.parent
        pruned = prune_backup_generations(dest_dir, backend, keep, exclude=published_dir)
    elif not json_output:
        # A scheduled backup without --keep accumulates a generation per
        # run until the destination fills; the eventual failure is
        # disk-full, not a missed-schedule signal anyone is watching.
        console.print(
            f"[yellow]warning:[/yellow] every run adds a backup to {dest_dir}. "
            "--keep N keeps the newest N."
        )
    if json_output:
        report = {"ok": True, "file": str(dest), "action": "backup"}
        if keep is not None:
            report["pruned"] = [str(path) for path in pruned]
        json_print(report)
    else:
        console.print(f"Wrote {dest}")
        if pruned:
            console.print(f"Deleted {counted(len(pruned), 'older backup')}")


@app.command(
    "verify-backup",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata verify-backup --file backups/rebrew-backup-0 --json\n\n  rebrew metadata verify-backup --file backups/rebrew-metadata.sqlite3",
)
def verify_backup_cmd(
    file: Path = typer.Option(
        ..., "--file", help="TOML backup bundle directory or SQLite backup file to verify"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Verify a backup bundle is restorable, without installing it (restore drill)."""
    # The drill needs only the bundle and must run on a fresh host or lost
    # tree without config, so --target is validated only when config exists.
    from rebrew.config import find_root
    from rebrew.errors import ConfigNotFoundError
    from rebrew.metadata.sqlite import verify_backup_bundle

    try:
        find_root()
    except ConfigNotFoundError:
        pass
    else:
        require_config(target=target, json_mode=json_output)
    try:
        report = verify_backup_bundle(file.resolve())
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print({"ok": True, **report})
    else:
        detail = (
            counted(report["documents"], "document")
            if report["backend"] == "sqlite"
            else counted(report["stores"], "store")
        )
        console.print(
            f"The {report['backend']} backup is complete: {counted(report['files'], 'file')}, {detail}"
        )


@app.command(
    "restore",
    epilog="[bold]Examples:[/bold]\n\n  rebrew metadata restore --file backups/db.sqlite3\n\n  rebrew metadata restore --file backups/toml-bundle --json",
)
def restore_cmd(
    file: Path = typer.Option(
        ..., "--file", help="TOML backup bundle directory or SQLite backup file"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Install a metadata backup; current stores preserved as .before-restore."""
    from rebrew.metadata.sqlite import restore_metadata_database, restore_metadata_toml
    from rebrew.metadata_transfer import adopt_restored_replicas

    cfg = require_config(target=target, json_mode=json_output)
    try:
        if cfg.metadata_backend == "pgsql":
            raise ValueError("PostgreSQL restores require pg_restore or psql")
        file = file.resolve()
        if file.is_dir():
            dests = restore_metadata_toml(file, Path(cfg.root))
            restored = counted(len(dests), "file")
            dest: str = str(dests[0]) if len(dests) == 1 else f"{len(dests)} stores"
            adopt_restored_replicas(cfg, "toml")
        else:
            restored = dest = str(restore_metadata_database(file, Path(cfg.root)))
            adopt_restored_replicas(cfg, "sqlite")
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print({"ok": True, "file": dest, "action": "restore"})
    else:
        console.print(f"Restored {restored}. The replaced stores are kept as .before-restore.")


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_cli(app)


if __name__ == "__main__":
    main_entry()
