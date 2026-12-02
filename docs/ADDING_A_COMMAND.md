# Adding a command

Checklist for adding a `rebrew <name>` command or a domain operation such as
`rebrew build <name>`. Each step names the gate that enforces it, so a red CI
run tells you which step you skipped.

## 1. Module

Put the module in its owning subpackage under `src/rebrew/`, or at the
package root for a standalone workflow. Follow the CLI conventions in
[AGENTS.md](../AGENTS.md#cli-conventions): a module docstring, the shared
`console` from `rebrew.utils`, `app = typer.Typer(..., epilog=...)` with an
`Examples:` section in the epilog, and `main_entry()` with the docstring
`"""Run the Typer CLI application."""` under an `if __name__ == "__main__"`
guard.

- A single command decorates `main()` with
  `@app.callback(invoke_without_command=True)`; `main_entry()` calls
  `run_standalone(main)` from `rebrew.cli`.
- A group (`is_group=True`) calls `run_cli(app)` from `main_entry()`. Its epilog
  is the landing page, so it lists the common invocations.

Conventions (`tests/test_cli_contract.py` and CLI review flag drift):

- `TargetOption` + `require_config()`: never build config manually.
- Param order, selection-flag helpers, exact help strings, help panels, output
  and `error_exit`: [CLI conventions](../AGENTS.md#cli-conventions).
- Group landing pages stay concise: a clear purpose, copyable examples, and
  accurate preview/write behavior. Do not advertise parent flags removed when
  an operation became a subcommand.
- A "how many rows" option (`--count`, `--limit`, `--top`) runs through
  `require_non_negative(value, "--count", json_mode=json_output)`. Without it
  a negative bound reaches the slice and returns a tail under exit 0; 0 stays
  legal because several commands spell it "no cap".
- STATUS writes only through `rebrew.metadata.functions` writers: never write
  `STATUS` in `.c` files, never hand-edit TOML.

Review the [Command Line Interface Guidelines](https://clig.dev/) for help,
diagnostics, and terminal behavior. Check the [CLI Spec](https://clispec.dev/)
contract in `rebrew schema <route>` for effects, output shape, errors and
interaction. Use actual output fields or a stdout schema. For a collection
that can grow without limit, declare and exercise paging and field selection.
Keep data on stdout and diagnostics on stderr. Commands that prompt for
confirmation must fail safely when stdin is piped and name the bypass flag.

## 2. Registration

Append a `CliComponent` (name, module, help, panel, `is_group`, optional
`attr`) in `src/rebrew/app/builtins.py`:

- a specialized operation goes in its family in `DOMAIN_COMPONENTS` (panel
  `""`), mounted as `rebrew <domain> <name>`;
- a root workflow goes in `BUILTIN_COMPONENTS` with a panel from `Panel.ALL`.

Registration makes the command available to the umbrella CLI. Set
`is_group=True` for a Typer group and `attr` for an exported callable or app
other than the module's `main`/`app`. Mounted module help supplies both the
parent listing and the command page, so keep its first sentence concise;
`CliComponent.help` is the fallback when the module has no app help, and a
callable component can supply `epilog`. Default `needs` are `cli` and
`console`; `apply()` mounts only while those services are provided. See the
[Cordis CLI recipe](CORDIS.md#add-a-cli-plugin) for ownership and the
[tutorial](CORDIS_TUTORIAL.md) for a complete lifetime. Do not add a parallel
dispatcher or a compatibility alias.

Leave `pyproject.toml` `[project.scripts]` alone ([CLI conventions](../AGENTS.md#cli-conventions)). `main_entry()` supports
direct module execution for development, not another installed executable.

Third-party commands skip this step: they register through the
`rebrew.commands` (callables) or `rebrew.multicommands` (Typer groups)
entry-point group and are discovered at startup
(`plugin.entry_point_components`). A name colliding with a built-in is
ignored with a warning: built-ins win.

## 3. Docs

- `docs/CLI.md`: a root command gets one table row and one `### rebrew <name>`
  detail section with the full invocation line and an options table. Every
  nested route (`rebrew <domain> <name>`) must appear in the reference.
- Keep the README quick start short; put the command reference in `docs/CLI.md`.
- Agent skill: name each root component in a `SKILL.md` or `references/*.md`
  under `src/rebrew/agent-skills/`, or add the carve-out to
  `_SKILL_OUT_OF_SCOPE` in `tests/test_docs_hygiene.py` with a reason.
  Then regenerate the rendered copies
  ([generated surfaces](STYLE.md#maintain-the-generated-surfaces)).
- Moving an existing route: update its CLI reference, canonical skills and
  rendered copies, generated callers, and [migration guidance](CLI_MIGRATION.md)
  together.
- `CHANGELOG.md` Unreleased: one entry (Added for commands, Fixed
  otherwise).

## 4. Tests

- `tests/test_<name>.py`: pure helpers first (no docker, no project
  fixture). Add a mount test using `app` from `rebrew.app.main` and assert
  that `CliRunner().invoke(app, [*route, "--help"])` exits 0. Use the full
  route, such as `["build", name]` for a build operation.
- `tests/test_docs_hygiene.py` checks the rest: every `BUILTIN_COMPONENTS`
  entry has a CLI.md section, a skill mention (or carve-out) and a valid
  panel, and every nested route, walked recursively, appears in the
  reference. `tests/test_cli_contract.py` checks composed help, the
  `Examples:` epilogs and the `main_entry` docstring.

## 5. Verify

```bash
uv run --frozen rebrew <route> --help  # replace with the complete route, such as build layout
make test-one T="tests/test_<name>.py tests/test_docs_hygiene.py"
make cli-contract
uv run --frozen ruff check <module-path> tests/test_<name>.py
uv run --frozen mypy <module-path>
```

Bare `uv run` (no `--frozen`) can rewrite `uv.lock`. `make test-one` is the
edit-test loop (`NO_COLOR` / the pytest ANSI plugin, one or more node ids).
