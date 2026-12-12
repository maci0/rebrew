"""`rebrew schema`: the clispec 0.3 document, with no project and no network."""

from __future__ import annotations

import typer

app = typer.Typer(
    help="Print the clispec 0.3 JSON document for this CLI.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew schema\n\n"
        "  rebrew schema skills list\n\n"
        "  rebrew schema test verify\n\n"
        "The document is JSON on stdout. It does not read a project, a credential, or the network.\n"
    ),
)


def _segment_schema_paths(words: list[str], names: set[str]) -> list[str]:
    """Split *words* into known command paths, longest match first.

    Returns an empty list when any token span is unmatched. A single-token
    input yields at most one path, so the unmatched early exit in :func:`main`
    matches the multi-path fallback's ``len(wanted) > 1`` gate.
    """
    wanted: list[str] = []
    index = 0
    while index < len(words):
        for end in range(len(words), index, -1):
            candidate = " ".join(words[index:end])
            if candidate in names:
                wanted.append(candidate)
                index = end
                break
        else:
            return []
    return wanted


@app.callback(invoke_without_command=True)
def main(
    command: list[str] = typer.Argument(
        None,
        help="Command path to include. Matching commands and their children are kept. Several complete paths may be given (`schema test verify`).",
    ),
) -> None:
    """Print the clispec 0.3 JSON document for this CLI."""
    from rebrew.app.main import app as root
    from rebrew.cli import error_exit, json_mode_active, json_print
    from rebrew.clispec import build_schema, command_names

    def _schema_unknown(message: str) -> None:
        """Report an unknown path in this command's format.

        ``schema`` always prints JSON on stdout, so its errors are JSON
        unless ``-o text`` was explicitly chosen, which stays text like
        every other command. Text keeps the usage lines every other text
        usage error carries; the bare ``error:`` prose named neither the
        invocation nor where help lives.
        """
        import sys

        from typer._click.globals import get_current_context

        from rebrew.cli import console

        hint = "Run rebrew schema with no path to list every command."
        choice = "auto"
        ctx = get_current_context(silent=True)
        while ctx is not None:
            param = (ctx.params or {}).get("output_format")
            if param is not None:
                choice = str(param)
                break
            ctx = ctx.parent
        if json_mode_active() or choice != "text":
            error_exit(message, json_mode=True, kind="usage", hint=hint)
        sys.stderr.write("Usage: rebrew schema [OPTIONS] [command]...\n")
        sys.stderr.write("Try 'rebrew schema --help' for help.\n")
        console.print(f"[red bold]error:[/red bold] {message}\n{hint}")
        raise typer.Exit(code=2)

    words = [word for arg in command or [] for word in arg.split()]
    joined = " ".join(words)
    document = build_schema(root, path=joined or None)
    if joined and not document["commands"]:

        def _unknown_message(candidates: set[str]) -> str:
            import difflib

            message = f"no command matches {joined!r}"
            suggestion: str | None = None
            if len(words) > 1:
                # Match the last word within the known prefix first, so
                # `test verfy` offers `test verify` (two schema paths),
                # not the flat `verify` alone.
                prefix = " ".join(words[:-1])
                pool = {name for name in candidates if name.startswith(prefix + " ")}
                last_words = {name.rsplit(" ", 1)[-1]: name for name in pool}
                match = difflib.get_close_matches(words[-1], sorted(last_words), n=1)
                if match:
                    suggestion = last_words[match[0]]
                else:
                    flat = {name for name in candidates if " " not in name}
                    match = difflib.get_close_matches(words[-1], sorted(flat), n=1)
                    if match:
                        suggestion = f"{prefix} {match[0]}"
            else:
                match = difflib.get_close_matches(joined, sorted(candidates), n=1)
                if match:
                    suggestion = match[0]
            if suggestion:
                message += f". Did you mean {suggestion!r}?"
            return message

        # A single unmatched token cannot be several paths: read names only.
        if len(words) < 2:
            candidates = command_names(root)
            _schema_unknown(_unknown_message(candidates))
        # Fall back to several complete paths given as separate words
        # (`schema test verify`): segment the words into known commands,
        # longest first, so `schema binary functions` stays one path.
        names = command_names(root)
        wanted = _segment_schema_paths(words, names)
        if len(wanted) > 1:
            document = build_schema(root, paths=wanted)
        else:
            _schema_unknown(_unknown_message(names))
    json_print(document)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
