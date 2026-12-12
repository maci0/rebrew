---
name: rebrew-init
description: >-
  Set up a new Rebrew project with rebrew init (scaffold, first setup, start a
  project, set up rebrew, create project): choose target names and compiler
  profiles, and check or refresh scaffold drift. Trigger: "scaffold a new
  project", "new rebrew project", "start a rebrew project", "set up rebrew",
  "rebrew init", "rebrew init --check", "rebrew init --refresh-agents",
  "refresh AGENTS.md/skills", "scaffold drift", "rebrew doctor after
  init". Use rebrew-intake for one-shot
  binary onboarding, rebrew-workflow for an existing target.
license: MIT
---

# Rebrew Init

Scaffold a project with its target and compiler profile. Use `rebrew-intake`
for automatic discovery and initial triage.

## Scaffold

Run from the project root:

```bash
mkdir -p original && cp <path-to-binary> original/
rebrew init --target <name> --binary <filename> --guess-compiler --no-wizard
```

Skip the copy if the binary is already in `original/`. Without `--binary`,
`init` defaults to `program.exe`, and the wizard prompts; keep
`--binary <filename>` and `--no-wizard` for a noninteractive run, or the
scaffold can name a missing binary or block on prompts. If the binary is not
yet placed, prefer `rebrew intake` (rebrew-intake): it copies it, discovers
functions, and scaffolds in one step.

- Use a bare binary stem for an explicit target (`server.dll` → `server`);
  the name becomes a path component, so omit path separators.
- Noninteractive `init` defaults to `main`; pass `--target` for another name
  or an existing configured target key.
- The wizard suggests a lowercase ASCII stem when possible; `intake` defaults
  to the original stem (`My-Game.dll` → `My-Game`).
- The target name sets the default paths `layout/<name>/` and `src/<name>/`.

Target namespaces use `[targets.<name>].module`. Source comments can anchor
addresses; function and data kinds and state belong in metadata.

For splat YAML, `rebrew source import-splat <config>` plans names, layout, and
dedicated metadata; only `--apply` writes, and `--force` replaces conflicting metadata.

## Profile selection

`--guess-compiler` detects from the binary via DIE, PDB, PE metadata, and other
heuristics. Override with `--toolchain <profile>` when:

- The binary is a rebuild or repack whose headers lie (guess follows headers,
  not codegen).
- You know the exact toolchain (SP level matters: `msvc-6.0-sp6` vs
  `msvc-6.0` selects different compiler binaries, CRTs and headers, even where
  measured codegen is identical).
- The heuristic picks the wrong family for 16-bit DOS/NE binaries: use
  `watcom-2.0-win16` for Open Watcom 2.0 wcc, `msvc-1.52` for MSVC 1.52
  (16-bit DOSBox), `borland-3.1` for Turbo C++ 3.1. List shipped profiles
  with `rebrew toolchain list`.

```bash
rebrew init --target <name> --binary <filename> --toolchain <profile> --no-wizard
```

## Done-gate

```bash
rebrew doctor
```

Run it after scaffolding and fix required failures relevant to the task;
optional FLIRT, Ghidra, and BinSync warnings can wait. For a missing compiler
image, pull the profile or build it from the recompile-toolchains checkout.

## Scaffold drift check

`rebrew init` renders AGENTS.md, PRINCIPLES.md, and `.agents/skills/` with any
`REBREW_SKILLS_DIR` overlay. `rebrew init --check` reports scaffold drift,
exiting 1 on differences. `rebrew init --refresh-agents` renders for
`[project].default_target` and its compiler override, or a sole declared
target when no default is set. Keep local rules in AGENTS.md below
`<!-- rebrew: project rules below, kept by --refresh-agents -->`.

## Global organization

Keep game and CRT externs in separate headers (one canonical header per
subsystem, one CRT header); headers allocate no storage. Ownership rules:
`rebrew-data-analysis`. Keep an existing curated split when refreshing
scaffolds or generating headers.

## Handoff

Report the target name and profile; discovery and initial triage go to
`rebrew-intake`.
