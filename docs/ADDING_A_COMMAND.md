# Adding a command

Add a root command (`rebrew <name>`) or domain operation (`rebrew build <name>`).

## 1. Module

Put the module in its owning subpackage under `src/rebrew/`, or at the
package root for a standalone workflow. Follow the CLI conventions in
[AGENTS.md](../AGENTS.md#cli-conventions): a module docstring, the shared
`console` from `rebrew.utils`, `app = typer.Typer(..., epilog=...)` with an
`Examples:` section in the epilog, and `main_entry()` with the docstring
`"""Run the Typer CLI application."""`. Define it at module scope and call it
under an `if __name__ == "__main__"` guard.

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
- Reject negative row counts before slicing. Use
  `require_non_negative(value, "--limit", json_mode=json_output)` with the
  actual flag name, or declare `min=0`. Document what zero means. Add each new
  option to `TestRowCountOptions.COUNT_OPTIONS` in `tests/test_cli_contract.py`.
- STATUS writes only through `rebrew.metadata.functions` writers: never write
  `STATUS` in `.c` files, never hand-edit TOML.

Review the [Command Line Interface Guidelines](https://clig.dev/) for help,
diagnostics, and terminal behavior. Check the [CLI Spec](https://clispec.dev/)
output with `rebrew schema <route>`. Update [`clispec.py`](../src/rebrew/clispec.py)
when a route needs a different effect classification, output fields or schema,
or an interaction contract. Declare and exercise paging and field selection
for unbounded collections.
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

- In `docs/CLI.md`, add a summary row for a root command and a detail heading
  for every new route, including nested routes. Put the route in backticks
  (for example, ``### `rebrew <name>```). Give the full invocation and a table
  headed `| Argument or option |` covering arguments and non-global long
  options. Update the opening surface, leaf, and group counts.
- Keep the README quick start short; put the command reference in `docs/CLI.md`.
- Agent skill: name each root component in a `SKILL.md` or `references/*.md`
  under `src/rebrew/agent-skills/`, or add the carve-out to
  `_SKILL_OUT_OF_SCOPE` in `tests/test_docs_hygiene.py` with a reason.
  Then regenerate the rendered copies
  ([generated surfaces](STYLE.md#maintain-the-generated-surfaces)).
- Moving an existing route: update its CLI reference, canonical skills and
  rendered copies, generated callers, and [migration guidance](CLI_MIGRATION.md)
  together.
- Add one `CHANGELOG.md` Unreleased entry under Added for new commands, Changed for moved routes, or Fixed for fixes.

## 4. Tests

- `tests/test_<name>.py`: pure helpers first (no docker, no project
  fixture). Add a mount test using `app` from `rebrew.app.main` and assert
  that `CliRunner().invoke(app, [*route, "--help"])` exits 0. Use the full
  route, such as `["build", name]` for a build operation.
- `tests/test_docs_hygiene.py` checks the rest: every `BUILTIN_COMPONENTS`
  entry has a CLI.md section, a skill mention (or carve-out) and a valid
  panel. It also checks nested routes, option tables, and surface counts.
  `tests/test_cli_contract.py` checks `Examples:`, `Exit codes:`, and the
  `main_entry` docstring, and parses help examples against the live CLI.

## 5. Verify

```bash
uv run --frozen rebrew <route> --help  # replace with the complete route, such as build layout
make test-one T="tests/test_<name>.py tests/test_docs_hygiene.py tests/test_cli_contract.py"
make cli-contract
uv run --frozen ruff check <module-path> tests/test_<name>.py
uv run --frozen mypy <module-path>
```

Keep `--frozen` in the uv commands to preserve `uv.lock`. `make test-one`
accepts one or more test paths or node IDs.
