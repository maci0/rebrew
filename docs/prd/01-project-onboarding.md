# PRD 01: Project Onboarding

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-09)
- **Owner**: rebrew team

**Feature:** Project Onboarding
**Value:** One command stands up a Rebrew project with safe compiler, layout,
and target-binary defaults; diagnostics prove the toolchain works before the
first match attempt.

## Problem It Solves

Binary matching needs a precise toolchain (period-correct MSVC in a Docker
image, include/lib paths, FLIRT signatures, a parsed function list). New users
fail in their first hour because:

- No `rebrew-project.toml` exists; they must write one by hand.
- With multiple binaries (DLL + EXE), "target", "binary", and "module" are unclear.
- A missing compiler image, a profile contradicting the detected compiler
  family, or wrong flags surface deep inside a compile, far from the cause.
- Scripted TOML edits clobber formatting, comments, and indentation.

Fixes: `rebrew init`, `rebrew intake` (one-shot onboarding), `rebrew doctor`,
and the TOML round-tripping `rebrew cfg` read/write commands.

## Users

- **Solo reverser** starting a project for a game/utility binary.
- **AI agent** (e.g. the `rebrew-intake` skill) scripting setup, editing
  `rebrew-project.toml`, and verifying readiness.
- **CI/automation** gating matrix jobs on one `rebrew doctor --json` exit code.
- **Team lead** adding a second target (beta, demo, expansion DLL) to a project.

## Goals

- One-command bootstrap creating the layout (`original/`, `src/<target>/`,
  `bin/<target>/`), metadata TOMLs, and a valid `rebrew-project.toml`. No
  function list is scaffolded; `rebrew intake` writes `function_structure.json`.
- Profile selection: `--toolchain` (default `msvc-6.0`; list via
  `rebrew toolchain list`), or `--guess-compiler` from the target binary
  (diec → PDB → heuristics; prefers the 16-bit profile for DOS/NE).
- Doctor validates:
  - The config parses.
  - The target binary exists, loads, and has a known format/arch.
  - The configured backend can use the profile's image (Docker default; see
    [compile backends](../TOOLCHAIN.md#compile-backends) for opt-in backends
    and image-less plugin toolchains).
  - Include and lib paths exist (docker-backed profiles get them from the image).
  - The function list (`function_structure.json` / Ghidra JSON) parses. Doctor
    also warns when a source address anchor disagrees with its metadata
    record; lint W028 checks that a FUNCTION/STUB binding's address still
    starts a function in the inventory.
  - `reversed_dir`, metadata TOMLs, FLIRT signatures, and Ghidra sync setup exist.
- A scriptable `rebrew cfg` suite reading and writing TOML safely (`tomlkit`
  preserves comments and ordering), exiting cleanly on missing keys.

## Non-Goals

- Finding the binary: the user drops it into `original/<filename>`.
- Noninteractive `rebrew init` only scaffolds; build or pull the image with
  `rebrew toolchain build <name>` or `rebrew toolchain pull <name>`. The
  interactive wizard can build it on request. See [project setup](../ONBOARDING.md).
  Only a plugin/overlay toolchain registered without an `image` may exec a
  vendored host binary; the legacy `--install-wibo` host runner is ignored
  for image-backed profiles.
- Fixing problems: doctor diagnoses and exits non-zero; fix with the matching
  command (e.g. `rebrew cfg set`). `rebrew toolchain install-wibo` separately
  downloads an optional host runner without changing Docker-backed runner settings.
- No GUI; CLI only.

## Functional Requirements

### `rebrew init`

- Creates `rebrew-project.toml` in the working directory; refuses if one
  exists ("A rebrew-project.toml already exists").
- Creates `original/`, `src/<target>/`, `bin/<target>/`,
  `rebrew-functions.toml`, and `rebrew-data.toml` at the project root.
  (`rebrew intake` or `rebrew binary functions --output <inventory-path>`
  writes the inventory later.)
- Writes `AGENTS.md` from the bundled template, copies bundled
  `agent-skills/` into `.agents/skills/` (`<target>` substituted), and copies
  `PRINCIPLES.md`.
- Takes the profile from `--toolchain` (default `msvc-6.0`), accepting the
  full toolchain list: MSVC 1.0–11.0 variants (`msvc-6.0`, `msvc-7.0`,
  `msvc-6.0-sp6`, ...), Borland/Turbo C (`borland-5.5`, `borland-3.1`, `borland-2.0`),
  Open Watcom (`watcom-2.0-win32`, `watcom-2.0-win16`), `delphi-1.0`, `mingw-16.2.0`, `gcc-14.2.0`, `clang-18.1.8`
  (see `rebrew toolchain list`).
- If the binary is already in `original/`, detects format/arch (PE/ELF/
  Mach-O/NE/MZ), seeds CRT linkage + optimization flags from the toolchain
  fingerprint (MSVC profiles), and warns on 16-bit/profile and
  compiler-family mismatches.
- Docker-backed profiles (all shipped toolchains) get an empty
  `command`/`runner`; the compiler runtime runs inside the image.
- `--guess-compiler` picks the profile from the binary; the
  `--wizard/--no-wizard` TTY wizard prompts for anything not passed (off under
  `--json`); `--write-completions` writes bash/zsh/fish completions into
  `completions/`; `--link-tools-from PATH` symlinks the profile's vendored
  tree from a master toolchain directory.
- `--json` emits a structured result of what was created.
- `--refresh-agents` updates generated project guidance; `--check` with it
  reports drift, `--dry-run` previews.

### `rebrew intake`

- One-shot onboarding: init + toolchain detect + function discovery + document.
- Takes the binary path (required) and copies it to `original/<filename>`.
- Detects the toolchain via `detect_toolchain` (`--toolchain PROFILE` overrides).
- Discovers functions (rizin / native NE loader) and documents unmatched ones
  as STUB skeletons in `reversed_dir` + blockers in `rebrew-functions.toml`.
- On re-discovery, prunes stale auto-stubs whose VAs vanished (ADR-004).
- `--target` overrides the target name (default: binary stem).
- `--dry-run` previews without writing; `--json` emits structured results.

### `rebrew doctor`

- Reads `rebrew-project.toml`, walking upward from the current directory.
- For the target (`--target`, default the project default) checks: config
  validity, target binary existence + loadability + known arch/format,
  toolchain alignment (detected family vs profile), CRT linkage +
  optimization fingerprint (MSVC), image availability in the selected
  runtime (missing image warns), runner, include/lib paths, function list,
  source files, bin dir, metadata TOMLs, FLIRT signatures, Ghidra sync setup,
  and optional prove tools. Function-binding disagreements are reported
  separately from lint diagnostics such as W028.
- Exits non-zero on any failure (CI gate).
- `--json` emits every check with `status` + `message`.

### `rebrew cfg`

- `target list` enumerates `[targets.*]` with binary + arch.
- `show [KEY]` prints the parsed config, or one value for a dotted key.
- `effective` shows the selected target's settings after defaults and
  environment overrides.
- `raw [--format json|toml]` dumps the file (default `json`), redacting
  values under secret keys.
- `path` prints the absolute path of the discovered `rebrew-project.toml`.
- `target add NAME --binary FILE` adds a target stanza idempotently,
  detecting format/arch with LIEF (`--arch`/`--format` override;
  `--modules`, `--source-ext`, `--copy/--no-copy`). A missing binary is
  refused unless `--force` writes defaults.
- `target remove NAME` removes the stanza idempotently (`--force` skips the
  prompt; `src/`/`bin/` dirs stay).
- `set KEY VALUE` sets a scalar by dotted path; bare target-scoped keys
  (e.g. `binary`) route to the default target (`--dry-run` previews).
- `module add MODULE` / `module remove MODULE` manage origin module names
  (e.g. `GAME`, `MSVCRT`) for the `--target` target.
- `module set-cflags MODULE FLAGS` sets the per-module CFLAGS preset in
  `[targets.<name>.compiler.cflags_presets]` with `--target`, else global
  `[compiler.cflags_presets]`.
- `target set-compiler TARGET PROFILE` sets
  `targets.<name>.compiler.profile` and replaces `command`, `includes`, and
  `libs` from the preset. To edit only the profile field, use
  `cfg set targets.<name>.compiler.profile`.
- `detect-crt show` previews detected MSVC CRT source directories;
  `detect-crt apply` registers missing ones through the locked config writer.

## User Stories / Workflows

### Story 1: Fresh project, one binary

1. User creates an empty directory and drops `mygame.exe` into `original/`.
2. Runs `rebrew init --target mygame --binary mygame.exe --guess-compiler`
   (or accepts the wizard's profile), then `rebrew toolchain build <profile>`.
3. `rebrew-project.toml`, `AGENTS.md`, `src/mygame/`, `bin/mygame/` appear.
4. `rebrew doctor` shows green checks for compiler + binary.
5. `rebrew binary functions --output src/mygame/function_structure.json`
   writes the inventory; `rebrew binary extract list` picks a function.

### Story 2: Adding a second target

1. A project has a `main` target (game DLL); the user adds the EXE.
2. `rebrew cfg target add client --binary original/client.exe`.
3. `rebrew cfg show targets.client` confirms it, auto-detected as PE/x86_32.
4. `rebrew doctor --target client` validates the toolchain.

### Story 3: Tuning per-module CFLAGS

1. MSVCRT-origin functions need `/O1 /Gd` instead of `/O2`.
2. `rebrew cfg module set-cflags MSVCRT "/O1 /Gd" --target main`.
3. `rebrew verify` picks up the new CFLAGS; no `.c` edits.

### Story 4: CI doctor gate

1. CI runs `rebrew doctor --target main --json` on each PR.
2. Any failed check fails the job, with the JSON report attached as an artifact.
3. The author re-runs locally for the same JSON.

## CLI Surface

Current setup options: [`rebrew init`](../CLI.md#rebrew-init),
[`rebrew intake`](../CLI.md#rebrew-intake),
[`rebrew doctor`](../CLI.md#rebrew-doctor),
[`rebrew cfg`](../CLI.md#rebrew-cfg),
[`rebrew toolchain`](../CLI.md#rebrew-toolchain).

Config writes round-trip through `tomlkit`, preserving comments and formatting.

## Success Metrics

- A new user reaches a passing `rebrew doctor` in under 5 minutes from a
  fresh checkout, given a valid binary + toolchain.
- `rebrew init` on an existing project is refused; it never destroys config.
- `rebrew cfg` preserves comments and section order across a
  `raw` → external edit → `set` cycle.
- Adding a target takes one `rebrew cfg target add` call, no manual TOML edit.
- Agents using the `rebrew-intake` skill can onboard entirely via `--json` commands.

## Open Questions / Known Limitations

- `init` always seeds `AGENTS.md` from `src/rebrew/AGENTS.md.template`; no
  per-project customization at creation.
- `doctor` checks FLIRT availability (parses every `.pat`/`.sig` in
  `flirt_sigs/`); CRT source mirror discovery lives in `rebrew cfg detect-crt apply`.
- `rebrew cfg target add` infers format/arch at call time; replacing the
  binary with another arch leaves the stanza stale (fix with
  `cfg set targets.<name>.format/arch`, or `--force` for a binary not yet present).
