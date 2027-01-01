# Adding a command

Add a root command (`rebrew <name>`) or domain operation (`rebrew build <name>`).

## 1. Module

Put the module in its subpackage under `src/rebrew/`, or at the package root
for a standalone workflow. Follow [CLI conventions](../../AGENTS.md#cli-conventions).
Give the module a docstring, use `console` from `rebrew.cli` (the shared
`_TargetSafeConsole` defined in `rebrew.utils`), and put `Examples:`
in `app = typer.Typer(..., epilog=...)`. Define `main_entry()` at module scope
with `"""Run the Typer CLI application."""` and call it under
`if __name__ == "__main__"`.

- A single command decorates `main()` with
  `@app.callback(invoke_without_command=True)`; `main_entry()` calls
  `run_standalone(main)` from `rebrew.cli`.
- A group (`is_group=True`) calls `run_cli(app)` from `main_entry()`. Its epilog
  is the landing page, so it lists the common invocations.

Conventions (`tests/test_cli_contract.py` and CLI review flag drift):

- `TargetOption` + `require_config()`: never build config manually.
- Param order, selection-flag helpers, exact help strings, help panels, output
  and `error_exit`: [CLI conventions](../../AGENTS.md#cli-conventions).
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
output with `rebrew schema <route>`. Update [`clispec.py`](../../src/rebrew/clispec.py)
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

Set `is_group=True` for a Typer group and `attr` for an exported callable or
app other than `main`/`app`. Keep the first sentence of mounted module help
short because it appears in both the parent listing and command page.
`CliComponent.help` covers modules without app help. Callable components
can supply `epilog`. Default `needs` are `cli` and `console`. `apply()` mounts
only while those services are provided. See the
[Cordis CLI recipe](CORDIS.md#add-a-cli-plugin) for ownership and the
[tutorial](CORDIS_TUTORIAL.md) for a complete lifetime. Do not add a parallel
dispatcher or a compatibility alias.

Leave `pyproject.toml` `[project.scripts]` alone ([CLI conventions](../../AGENTS.md#cli-conventions)). `main_entry()` supports
direct module execution for development, not another installed executable.

Third-party commands register through `rebrew.commands` (callables) or
`rebrew.multicommands` (Typer groups). At startup,
`plugin.entry_point_components` discovers them and warns before skipping
names that collide with built-ins.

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
  rendered copies, generated callers, and [migration guidance](../CLI_MIGRATION.md)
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

After `make setup` (bootstrap in [CONTRIBUTING.md](../../CONTRIBUTING.md#bootstrap-clean-clone)):

```bash
uv run --frozen --managed-python --python 3.15.3 rebrew <route> --help  # replace with the complete route, such as build layout
make test-one T="tests/test_<name>.py tests/test_docs_hygiene.py tests/test_cli_contract.py"
make cli-contract
make lint  # ruff check + ruff format --check over the tree
make format-check  # ruff format --check only (also reached by `make lint`)
uv run --frozen --managed-python --python 3.15.3 --no-default-groups --group dev ty check <module-path>  # focused; run `make types` for the full gate
```

Keep `--frozen` and the `--managed-python --python 3.15.3` pin (`.python-version`, as every Makefile gate spells it) in the uv commands to preserve `uv.lock` and the interpreter CI runs. `make test-one`
accepts one or more test paths or node IDs. Bare `uv run --frozen pytest`
syncs only the default groups (no `prove`/`similarity` extras, no sibling
preflight), so prefer `make test-one`; `make test-one` itself spells
`--no-default-groups --group dev`, so it also runs before `make setup`.
Full `make types` needs `make setup` first (sibling checkout + extras),
while the focused command above adds `--group dev` for the `ty` binary
and `--no-default-groups` so it runs without the sibling checkout on a
default-groups sync.
