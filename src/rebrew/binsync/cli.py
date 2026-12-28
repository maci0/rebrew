"""cli.py: Git-backed synchronization and raw BinSync artifact operations.

Registers ``init`` / ``diff`` / ``overlay`` as subcommands
and adds the git-automation trio (``push`` / ``pull`` wrap export / import):

* ``push`` exports the project into a state directory and commits it, with an
  optional ``--git-push`` of the root and current branches.
* ``pull`` optionally fast-forwards the state directory's git repo, then
  imports the state into the project.
* ``summary`` previews both directions from local refs and can initialize peer baselines.

The raw ``rebrew binsync export`` / ``rebrew binsync import`` commands keep
their own option sets, which differ from the ``push`` / ``pull`` wrappers
above; every other command is mounted here as a subcommand.
"""

from __future__ import annotations

import logging
import threading
lazy import contextlib
lazy import io
lazy from pathlib import Path

import typer

from rebrew.binsync import diff, export, importer, init, overlay
from rebrew.binsync.repo import ROOT_BRANCH, USER_HELP, fetch_peers, is_binsync_repo
from rebrew.cli import TargetOption
lazy from rebrew.binsync.git import GIT_NETWORK_TIMEOUT, git_failure, run_git, validate_remote
lazy from rebrew.binsync.serial import DeclibUnavailable, require_declib
lazy from rebrew.cli import (
    CREATE_MISSING_HELP,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import counted_kinds, untrusted_ident

log = logging.getLogger(__name__)

#: Serializes ``push``'s ``redirect_stderr`` sink. That context manager swaps
#: process-global ``sys.stderr``, so two concurrent pushes in one process
#: (concurrent ops dispatch) restore each other's streams and a committed
#: line can escape into another command's ``--json`` stderr. Same hazard as
#: ``rebrew.utils.warnings_filters_locked``.
_STDERR_SINK_LOCK = threading.RLock()


def _require_declib(json_mode: bool) -> None:
    """Gate a command on the ``binsync`` extra, reporting through ``error_exit``."""
    try:
        require_declib()
    except DeclibUnavailable as exc:
        error_exit(str(exc), json_mode=json_mode)


#: Counts surfaced by ``summary`` for each direction.
_PUSH_COUNTS: tuple[str, ...] = ("functions", "globals", "structs", "enums", "typedefs", "comments")
_PULL_COUNTS: tuple[str, ...] = (
    "applied_names",
    "applied_prototypes",
    "applied_globals",
    "applied_structs",
    "applied_enums",
    "applied_typedefs",
    "applied_locals",
    "applied_comments",
    "applied_notes",
    "conflicts",
    "skipped",
)


app = typer.Typer(
    help="Synchronize Git-backed state or exchange raw BinSync artifacts.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync init .binsync\n\n"
        "  rebrew binsync summary .binsync\n\n"
        "  rebrew binsync push .binsync\n\n"
        "  rebrew binsync pull .binsync\n\n"
        "  rebrew binsync diff .binsync\n\n"
        "push commits to rebrew's own branch and pull imports the branches of the others. export and import work on a plain directory without Git. rebrew sync creates functions and bookmarks in Ghidra.\n\n"
    ),
)


# Register existing callbacks directly and retain their module examples.
app.command(name="init", epilog=init.app.info.epilog)(init.main)
app.command(name="diff", epilog=diff.app.info.epilog)(diff.main)
app.command(name="overlay", epilog=overlay.app.info.epilog)(overlay.main)


def _require_state_repo(state_dir: Path, *, json_mode: bool) -> None:
    """Abort unless *state_dir* is itself a git repository.

    ``git -C <dir>`` on a non-repo directory walks up to the nearest ancestor
    repository, so an unguarded pull/push would act on the surrounding
    project instead of the state directory.
    """
    if not (state_dir / ".git").exists():
        error_exit(
            f"{state_dir} is not a git repository; run 'rebrew binsync init "
            f"{state_dir}' first, or pass --no-git",
            json_mode=json_mode,
        )


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync push .binsync --dry-run --json\n\n"
        "--git-push also pushes the branch."
    )
)
def push(
    state_dir: Path = typer.Argument(..., help="BinSync state directory to export into"),
    module: str | None = typer.Option(
        None, "--module", help="Only export this module (e.g. SERVER)"
    ),
    no_git: bool = typer.Option(False, "--no-git", help="Do not stage/commit the state directory"),
    git_push: bool = typer.Option(
        False, "--git-push", help="Push the root and current branches to the remote"
    ),
    remote: str = typer.Option("origin", "--remote", help="Git remote for --git-push"),
    user: str | None = typer.Option(None, "--user", help=USER_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Export the project into rebrew's own BinSync branch and commit it."""
    _require_declib(json_output)
    cfg: ProjectConfig = require_config(target=target, json_mode=json_output)

    # The git-commit helper prints a human "Committed ..." line to stderr; keep
    # the ``--json`` stream pure (warnings still ride in the JSON payload).
    sink = contextlib.redirect_stderr(io.StringIO()) if json_output else contextlib.nullcontext()
    try:
        with _STDERR_SINK_LOCK, sink:
            result = export.export_state(
                cfg,
                state_dir,
                dry_run=dry_run,
                module=module,
                git_commit=(not no_git and not dry_run),
                user=user,
            )
    except export.StateCommitError as exc:
        # Reported after the sink closes, or the --json error line would be swallowed.
        error_exit(str(exc), json_mode=json_output)

    if git_push and not no_git and not dry_run:
        _require_state_repo(state_dir, json_mode=json_output)
        try:
            remote = validate_remote(remote)
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
        for ref in (ROOT_BRANCH, "HEAD"):
            pushed = run_git(state_dir, "push", "--", remote, ref, timeout=GIT_NETWORK_TIMEOUT)
            if pushed.returncode != 0:
                error_exit(git_failure(f"git push {remote} {ref}", pushed), json_mode=json_output)

    export.print_export_result(result, json_output=json_output, dry_run=dry_run)


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync pull .binsync --dry-run --json\n\n"
        "A dry run reads local refs only."
    )
)
def pull(
    state_dir: Path = typer.Argument(..., help="BinSync state directory to import from"),
    no_git: bool = typer.Option(
        False, "--no-git", help="Do not pull the state directory's git repo"
    ),
    accept_binsync: bool = typer.Option(
        False, "--accept-binsync", help="Accept BinSync values for all conflicts"
    ),
    accept_local: bool = typer.Option(
        False, "--accept-local", help="Keep local values for all conflicts (records provenance)"
    ),
    module: str | None = typer.Option(
        None, "--module", help="Only import this module (e.g. SERVER)"
    ),
    create_missing: bool = typer.Option(False, "--create-missing", help=CREATE_MISSING_HELP),
    remote: str = typer.Option("origin", "--remote", help="Git remote to fetch user branches from"),
    user: str | None = typer.Option(None, "--user", help=USER_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Import the other BinSync users' branches into the project.

    In a BinSync repo every binsync/<user> branch except rebrew's own is imported (fetched from --remote first when it is configured); a plain state directory is fast-forwarded and imported from its working tree.
    """
    if accept_binsync and accept_local:
        error_exit(
            "--accept-binsync and --accept-local are mutually exclusive", json_mode=json_output
        )
    _require_declib(json_output)

    resolved = importer.resolve_state_dir(state_dir, json_mode=json_output)
    cfg: ProjectConfig = require_config(target=target, json_mode=json_output)

    if not no_git and not dry_run:
        _require_state_repo(resolved, json_mode=json_output)
        try:
            remote = validate_remote(remote)
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
        if is_binsync_repo(resolved):
            fetched = fetch_peers(resolved, remote)
            if fetched is not None and fetched.returncode != 0:
                error_exit(git_failure(f"git fetch {remote}", fetched), json_mode=json_output)
        else:
            pulled = run_git(resolved, "pull", "--ff-only", timeout=GIT_NETWORK_TIMEOUT)
            if pulled.returncode != 0:
                error_exit(
                    git_failure("git pull --ff-only", pulled)
                    + "; resolve the state directory's git state by hand, or pass --no-git",
                    json_mode=json_output,
                )

    result = importer.import_from_repo(
        cfg,
        resolved,
        user=user,
        dry_run=dry_run,
        json_output=json_output,
        module=module,
        accept_binsync=accept_binsync,
        accept_local=accept_local,
        create_missing=create_missing,
        remote=remote,
    )
    importer.print_import_result(result, json_output=json_output, dry_run=dry_run)


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync summary .binsync --json\n\n"
        "Reads local Git refs only."
    )
)
def summary(
    state_dir: Path = typer.Argument(..., help="BinSync state directory to preview"),
    module: str | None = typer.Option(None, "--module", help="Only this module (e.g. SERVER)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Preview outgoing and incoming BinSync changes."""
    _require_declib(json_output)
    resolved = importer.resolve_state_dir(state_dir, json_mode=json_output)
    cfg: ProjectConfig = require_config(target=target, json_mode=json_output)

    push_result = export.export_state(cfg, resolved, dry_run=True, module=module, git_commit=False)
    pull_result = importer.import_from_repo(
        cfg, resolved, user=None, dry_run=True, json_output=True, module=module
    )

    if json_output:
        json_print(
            {
                "state_dir": str(resolved),
                "target": cfg.target_name,
                "push": {key: push_result.get(key, 0) for key in _PUSH_COUNTS},
                "pull": {key: pull_result.get(key, 0) for key in _PULL_COUNTS},
            }
        )
        return

    console.print(f"[bold]{cfg.target_name}[/bold] and {untrusted_ident(str(resolved))}")
    for name, counts, keys in (
        ("Push", push_result, _PUSH_COUNTS),
        ("Pull", pull_result, _PULL_COUNTS[:-1]),
    ):
        kinds = counted_kinds(
            (export.result_count(counts, key), key.removeprefix("applied_").removesuffix("s"))
            for key in keys
        )
        console.print(f"[dim]{name}[/dim]  {kinds}")
    if skipped := export.result_count(pull_result, "skipped"):
        console.print(f"[dim]Pull leaves out {skipped:,}.[/dim]")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
