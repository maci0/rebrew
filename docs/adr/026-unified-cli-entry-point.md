# ADR-026: One installed CLI for routine commands

- **Status**: Amended by [ADR-027](027-build-hooks-under-umbrella.md)
- **Date**: 2026-10

## Context

All routine tools already mounted under `rebrew` through the component graph (ADR 014), but packaging also installed 68 duplicate `rebrew-*` executables, cluttering PATH and requiring a second registration list.

## Decision

Install `rebrew` as the only user CLI. Add commands through components, not `[project.scripts]`. Remove duplicate executable names without aliases.

At acceptance, four executable hooks remained for callers outside Rebrew:

- `rebrew-cmake-cl`, `rebrew-cmake-link`, and `rebrew-cmake-lib` accept compiler, linker, and archiver arguments from generated CMake toolchains; the executable name selects the driver mode.
- `rebrew-objdiff-build` is the executable in generated objdiff `custom_make` configurations; objdiff appends its target/object arguments.

[ADR-027](027-build-hooks-under-umbrella.md) later removed those hooks: only `rebrew` is installed, and CMake/objdiff use the `rebrew build driver` / `rebrew build objdiff-driver` subcommands. The four names above are not current executables.

Module-level `main_entry()` functions may remain for `python -m` execution and focused development checks; they are not installed executables.

## Consequences

People run `rebrew <command>` and discover tools through `rebrew --help`. Reinstalling or upgrading removes the old scripts. Existing CMake and objdiff configurations kept working build hooks at acceptance; [ADR-027](027-build-hooks-under-umbrella.md) required regenerating them for the subcommand forms. The packaging test pins the one allowed entry point (`rebrew`), so adding a routine command cannot silently add another executable.
