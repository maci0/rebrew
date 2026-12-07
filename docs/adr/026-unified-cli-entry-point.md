# ADR-026: One installed CLI for routine commands

- **Status**: Amended by [ADR-027](027-build-hooks-under-umbrella.md)
- **Date**: 2026-10

## Context

All routine tools already mount under `rebrew` through the component graph
(ADR 014), but packaging also installed 68 duplicate `rebrew-*` executables.
They cluttered PATH and required a second registration list.

## Decision

Install `rebrew` as the only user CLI. Add commands through components rather
than `[project.scripts]`. Remove duplicate executable names without aliases.

At acceptance, retain four executable hooks for callers outside Rebrew:

- `rebrew-cmake-cl`, `rebrew-cmake-link`, and `rebrew-cmake-lib` accept compiler,
  linker, and archiver arguments from generated CMake toolchains. Their executable
  names select the driver mode.
- `rebrew-objdiff-build` is the executable in generated objdiff `custom_make`
  configurations; objdiff appends its target/object arguments.

[ADR-027](027-build-hooks-under-umbrella.md) later removed those hooks:
only `rebrew` is installed, and CMake/objdiff use `rebrew build driver` /
`rebrew build objdiff-driver` subcommands. The four names above are the
state at acceptance, not current executables.

Module-level `main_entry()` functions may remain for `python -m` execution
and focused development checks. They are not installed executables.

## Consequences

People use `rebrew <command>` and discover tools through `rebrew --help`.
Reinstalling or upgrading removes the old scripts from the environment.
Existing CMake and objdiff configurations retained working build hooks
at acceptance; [ADR-027](027-build-hooks-under-umbrella.md) required them to
regenerate for the subcommand forms. The packaging test pins the one
allowed entry point (`rebrew`), so adding a routine
command cannot silently add another executable.
