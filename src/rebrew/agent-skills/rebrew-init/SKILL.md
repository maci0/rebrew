---
name: rebrew-init
description: >-
  Set up a new Rebrew project with rebrew init (scaffold, first setup, new
  project): choose target names and compiler profiles, and check or refresh
  scaffold drift. Trigger: "scaffold a new project", "new rebrew project",
  "rebrew init", "rebrew doctor", "rebrew init --check", "rebrew init --refresh-agents",
  "refresh AGENTS.md/skills", "scaffold drift". Use rebrew-intake for
  one-shot binary onboarding (including doctor checks aimed at a new
  binary/profile before intake), rebrew-workflow for an existing target.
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

Skip the copy when the binary already sits in `original/`. `init` defaults
to `program.exe` under `--binary` and prompts under the wizard, so keep
`--binary <filename>` and `--no-wizard` for a noninteractive run; without
them the scaffold can name a missing binary or block on prompts. Prefer
`rebrew intake` (rebrew-intake) when the binary is not yet placed: it
copies it, discovers functions, and scaffolds in one step.

- Use a bare binary stem for an explicit target (`server.dll` → `server`).
  The name becomes a path component, so omit path separators.
- Noninteractive `init` defaults to `main`. Pass `--target` to use a different
  name or select an existing configured target key.
- The wizard suggests a lowercase ASCII stem when possible. `intake` defaults
  to the original stem (`My-Game.dll` → `My-Game`).
- The target name determines the default paths `layout/<name>/` and `src/<name>/`.

Target namespaces use `[targets.<name>].module`. Source comments can anchor
addresses. Function and data kinds and state belong in metadata.

For splat YAML, `rebrew source import-splat <config>` plans names, layout, and
dedicated metadata. Only `--apply` writes. `--force` replaces conflicting metadata.

## Profile selection

`--guess-compiler` detects from the binary using DIE, PDB, PE metadata, and other
heuristics. Override with `--toolchain <profile>` when:

- The binary is a rebuild or repack whose headers lie (guess follows the
  headers, not the codegen).
- You already know the exact toolchain (matching SP-level profile matters:
  `msvc-6.0-sp6` vs `msvc-6.0` selects different compiler binaries, CRTs
  and headers, even where measured codegen is identical).
- 16-bit DOS/NE binaries where the heuristic picks the wrong family: use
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

Run it after scaffolding and address required failures relevant to the task.
Optional FLIRT, Ghidra, and BinSync warnings can be left for later. For a
missing compiler image, pull the profile or build it from the
recompile-toolchains checkout.

## Scaffold drift check

`rebrew init` renders AGENTS.md, PRINCIPLES.md, and `.agents/skills/` with any
`REBREW_SKILLS_DIR` overlay. `rebrew init --check` reports scaffold drift and
exits 1 when it finds differences. `rebrew init --refresh-agents` renders for
`[project].default_target` and its compiler override. With no default, it accepts
a sole declared target. Keep local rules in AGENTS.md below
`<!-- rebrew: project rules below, kept by --refresh-agents -->`.

## Global organization

Organize game and CRT extern declarations separately, with one canonical header
per subsystem and one CRT header. Headers do not allocate storage; definitions
belong to one source owner or linked stock library member. A section range is not
subsystem ownership. Preserve an existing curated split when refreshing scaffolds
or generating headers; use `rebrew-data-analysis` for consolidation.

## Handoff

Report the target name and profile. For discovery and initial triage, use
`rebrew-intake`.
