# AGENTS.md: app/

The umbrella `rebrew` CLI composition layer (ADR 037, ADR 026): the only code that knows every command.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `cache_scope`, `cli`, `errors`, `help_layout`, `registry`, `telemetry`, `theme`, `utils`. Enforced in `tools/check_layering.py`.

## Contracts

- **Composition is a sink.** Only `COMPOSITION_LAYER` modules (including
  `rebrew.coverage.dashboard`) import this layer at module scope (`tools/check_layering.py`). The layer mounts the `CliComponent` declarations in `builtins.py`.
- **A one-built-in run mounts only that built-in.** `main()` roots `rebrew <builtin> ...` at that component alone; `builtins.py` composes a domain app on first access of `<domain>_app`. Commands must not assume another component is mounted; one needing the whole tree (`schema`) reads `rebrew.app.main.app`, which composes the umbrella on first access. `TestSingleCommandEntry` (`tests/test_main.py`) checks the selection and rendered help.
- **Register commands here, not as console scripts.** Add a `CliComponent` row to `builtins.py`; `[project.scripts]` holds only `rebrew`. Other command rules: root `AGENTS.md` CLI Conventions.
