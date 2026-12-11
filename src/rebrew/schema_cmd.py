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


if __debug__:

    def _check_single_token_segment_never_multi_path() -> None:
        # The early exit for ``len(words) < 2`` is sound only while a
        # one-token segment never returns more than one path (the fallback
        # succeeds only when ``len(wanted) > 1``).
        names = {"a", "b", "test", "verify", "skills list", "binary functions"}
        for word in ("a", "test", "verify", "nope", "skills", "binary", "list"):
            wanted = _segment_schema_paths([word], names)
            if len(wanted) > 1:
                raise AssertionError(
                    f"single-token schema segment produced multiple paths for {word!r}: {wanted!r}"
                )

    _check_single_token_segment_never_multi_path()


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
    from rebrew.clispec import build_schema

    words = [word for arg in command or [] for word in arg.split()]
    joined = " ".join(words)
    document = build_schema(root, path=joined or None)
    if joined and not document["commands"]:
        # A single unmatched token cannot be several paths: skip the full
        # rebuild that existed only to feed the multi-path segmenter.
        if len(words) < 2:
            error_exit(
                f"no command matches {joined!r}",
                json_mode=json_mode_active(),
                kind="usage",
                hint="Run rebrew schema with no path to list every command.",
            )
        # Fall back to several complete paths given as separate words
        # (`schema test verify`): segment the words into known commands,
        # longest first, so `schema binary functions` stays one path.
        names = {entry["name"] for entry in build_schema(root)["commands"]}
        wanted = _segment_schema_paths(words, names)
        if len(wanted) > 1:
            document = build_schema(root, paths=wanted)
        else:
            error_exit(
                f"no command matches {joined!r}",
                json_mode=json_mode_active(),
                kind="usage",
                hint="Run rebrew schema with no path to list every command.",
            )
    json_print(document)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
