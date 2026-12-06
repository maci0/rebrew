# AGENTS.md: app/

The umbrella `rebrew` CLI composition layer (ADR 014, ADR 026): the only code that knows every command.

## Modules

| Module | Role |
|--------|------|
| `main.py` | Console-script target (`[project.scripts] rebrew = "rebrew.app.main:main"`), global options |
| `builtins.py` | `DOMAIN_COMPONENTS` / `BUILTIN_COMPONENTS`: one `CliComponent` row per packaged command, by domain |
| `plugin.py` | `CliComponent`, `Context`, `activate`: the component runtime and the `rebrew.commands` / `rebrew.multicommands` entry-point groups |

Externals (the only allowed imports from other Rebrew packages): `cli`, `errors`, `registry`, `telemetry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- **Composition is a sink.** A module-scope import of a `COMPOSITION_LAYER`
  module must come from within that layer. The set includes
  `rebrew.coverage.dashboard` and is enforced by `tools/check_layering.py`.
  The composition layer mounts the `CliComponent` declarations in `builtins.py`.
- **A run of one built-in mounts only that built-in.** `main()` gives `rebrew <builtin> ...` a root with that component alone, and `builtins.py` composes a domain app on first access of `<domain>_app`. A command must not assume another component is mounted in its process; one that needs the whole command tree (`schema`) reads `rebrew.app.main.app`, which composes the umbrella on first access. `TestSingleCommandEntry` in `tests/test_main.py` checks the selection and the help it renders.
- **New commands register here, not as console scripts.** Add a `CliComponent` row to `builtins.py`; `[project.scripts]` holds only `rebrew`. The root `AGENTS.md` CLI Conventions section owns the rest of the command rules.
