# PRD 08: Agent Skills

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-10)
- **Owner**: rebrew team

**Feature:** Agent-Facing Workflow Skills
**Value:** Ship opinionated, task-scoped playbooks that let an
LLM agent drive Rebrew end-to-end without re-deriving "how to use the
tool" each turn.

Skill descriptions include example phrases. Select a skill by the current
task and load only the references it needs. See [documentation style](../STYLE.md#maintain-the-generated-surfaces).

## Problem It Solves

Rebrew exposes hundreds of commands ([CLI.md](../CLI.md) gives the measured
count) and dozens of options. An agent that has
to discover the workflow on the fly:

- Burns context tokens reading help output.
- Picks suboptimal command orderings.
- Mixes up edges that humans tolerate but cause silent failures (e.g.
  forgetting `--json`, editing `rebrew-functions.toml` directly).

PRD 08 bundles six skill packs that load only when relevant (via
keyword triggers in their frontmatter) and provide focused command
recipes for each phase of a project.

## Users

- **Coding agents** acting on a Rebrew project.
- **Human users** who want a quick crib sheet for a specific phase.
- **CI bots** dispatching agents to specific tasks (e.g. nightly intake,
  near-miss sweeps).

## Goals

- One SKILL.md per major workflow phase.
- Frontmatter description tuned for keyword routing (init, intake,
  matching, data-analysis, ghidra sync, day-to-day workflow).
- Each skill explicitly states when **not** to use it, pointing at the
  sibling skill instead.
- Document machine-readable commands with `--json` where the command
  supports it.

## Non-Goals

- Skills are not tutorials for humans (use `docs/WORKFLOW.md` and
  `docs/CLI.md` for that).
- Skills do not duplicate `--help` text; they reference commands and
  call out the relevant flags.
- Skills do not encode environment-specific paths; agents must read
  `rebrew-project.toml` for paths.

## Functional Requirements

Each linked skill's `description` frontmatter is the reference for its
selection phrases.

### `rebrew-init` (bare-directory scaffolding)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-init/SKILL.md)

Scope:

- Bare directory + binary → working scaffold (`rebrew init` flag
  selection, including `--guess-compiler` and when to override it).
- Target naming and `.agents/skills/` rendering check.
- `rebrew doctor` as the done-gate; handoff to `rebrew-intake`.

Excludes: in-project intake, day-to-day reversing, matching.
(See ADR-020.)

### `rebrew-workflow` (day-to-day reversing)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-workflow/SKILL.md)

Scope:

- Picking a function via `rebrew status` and `rebrew todo`.
- Generating skeletons (`rebrew skeleton`).
- Test/diff/lint inner loop.
- Multi-target source-sharing notes.
- References to optional ADDRESS anchors and dedicated metadata.

Excludes (route to other skills): intake, deep matching, data analysis,
Ghidra sync.

### `rebrew-intake` (binary onboarding)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-intake/SKILL.md)

Scope:

- `rebrew intake <binary>`: the one-shot onboarding command (init +
  enumerate + STUB document). It runs `rebrew init` in-process when no
  `rebrew-project.toml` exists, so it also covers the bare-directory case.
  It does not run FLIRT or catalog; the skill's procedure
  continues from there. `rebrew-init` remains the path for teaching
  `rebrew init`, profile selection, and target naming.
- Multi-target file layout.
- Intake order: doctor → `rebrew library scan-signatures` →
  `rebrew cfg detect-crt show` / `apply` → `rebrew library crt-match` →
  `rebrew coverage catalog` → triage.
- Outputs and post-intake hand-off to other skills.

Excludes: day-to-day work, deep matching, individual function reversing.

### `rebrew-matching` (deep byte matching)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-matching/SKILL.md)

Scope:

- Diff analysis as the always-first step.
- Diff marker semantics (`==`, `~~`, `RR`, `**`, `XX`).
- Auto-classified blockers.
- GA engine usage (single-function and batch).
- Flag sweep tiers.
- `rebrew prove` workflow.

Excludes: picking what to match, skeleton/edit, global-data debugging.

### `rebrew-data-analysis` (globals & BSS)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-data-analysis/SKILL.md)

Scope:

- `rebrew data list --conflicts/--summary`, plus the `dispatch`, `bss`,
  `fix-bss`, `header`, and `layout` subcommands.
- Dedicated DATA/GLOBAL identities and storage relationships
  (`rebrew-data.toml`).
- Relationship with `rebrew sync pull-data`.

Excludes: function bodies, deep matching.

### `rebrew-ghidra-sync` (Ghidra ↔ rebrew)

[Packaged skill](../../src/rebrew/agent-skills/rebrew-ghidra-sync/SKILL.md)

> Field sync uses `rebrew sync push` / `rebrew sync pull --state-dir PATH`,
> with `--accept-binsync` / `--accept-local` on pull. ReVa MCP handles
> `rebrew sync create-functions`, `rebrew sync bookmarks`, and
> `rebrew sync pull-data`.
> See the [current sync CLI contract](../CLI.md#rebrew-sync).

Scope:

- Program path validation (`ghidra_program_path` in config).
- Preview / inspect commands.
- Push and pull recipes with safety guarantees.
- Default ReVa MCP endpoint (`http://localhost:8080/mcp/message`); `sync` overrides
  via `--endpoint URL`, decompiler-backed paths via `REBREW_GHIDRA_MCP_ENDPOINT`.

Excludes: source editing, picking functions, data analysis without Ghidra.

## User Stories / Workflows

### Story 1: Agent routes correctly by keyword

1. User: "onboard this binary".
2. Agent loads `rebrew-intake` (its frontmatter trigger) and follows the
   intake procedure, which includes library detection and the CRT match step.

### Story 2: Agent escalates to matching

1. User: "this function is NEAR_MATCHING with delta 6, can you finish it?"
2. Agent loads `rebrew-matching`, runs `rebrew diff`, classifies the
   blocker, then runs `rebrew match flags`.

### Story 3: Agent stays in scope

1. User in the middle of editing a function asks "what about the
   relocation on `_g_state`?"
2. The active skill is `rebrew-workflow`. It explicitly hands off to
   `rebrew-data-analysis` rather than answering inline with stale
   knowledge.

### Story 4: Multi-skill sequence

1. Empty directory → `rebrew-init` scaffolds, then hands off.
2. Fresh project → `rebrew-intake` runs.
3. After intake completes, agent transitions to `rebrew-workflow` for
   day-to-day reversing.
4. When NEAR_MATCHING piles up, `rebrew-matching` is engaged.
5. Before merging, `rebrew-ghidra-sync` pushes new labels.

## Skill File Layout

Each skill lives at
`src/rebrew/agent-skills/<name>/SKILL.md` and follows this template:

```
---
name: <skill-name>
description: <one-paragraph summary with keyword triggers>
license: MIT
---

# <Skill Title>
<orientation paragraph>

## When NOT to use this skill
- … route to sibling skill X
- … route to sibling skill Y

## <Phase 1 heading>
<command block>
<notes>

## <Phase 2 heading>
…
```

Supporting documents live alongside, e.g.
`agent-skills/rebrew-workflow/references/annotation-format.md`.

`rebrew init` renders this tree into a project's `.agents/skills/` directory
(substituting `<target>`), so agents working in the project load them from
there; `src/rebrew/agent-skills/` remains the canonical, packaged tree.

## CLI Surface

See the current command reference for [`rebrew skills`](../CLI.md#rebrew-skills).

## Success Metrics

- An agent presented with a fresh project completes intake purely from
  `rebrew-intake` instructions.
- An agent never edits `rebrew-functions.toml` by hand because every
  skill routes metadata writes through CLI commands.
- Skill files stay ≤250 lines (`tests/test_skills_sync.py`, `MAX_SKILL_LINES`).
- `tools/validate_skill_commands.py` checks recognized routes and long options
  against live `--help`. It extracts command examples from bash blocks, inline
  code spans, eligible command-table rows and Mermaid diagrams in `SKILL.md`
  and `references/*.md`. It skips placeholder routes and the universal
  `--help` and `--version` options (`_SKIP_FLAGS`). It checks `--json` and
  `--target` like any other long option. It runs in
  the suite (`tests/test_skill_commands_validate.py`) and as the
  `validate-skill-commands` pre-commit hook, which runs on
  `pre-commit run --all-files` (`make check`, and the CI pre-commit job).
  `tests/test_skills_sync.py` pins the rendered `.agents/skills/` copy to
  `src/rebrew/agent-skills/`.

## Open Questions / Known Limitations

- CLI example validation does not check frontmatter descriptions or
  selection phrases.
- `sync` commands default to `http://localhost:8080/mcp/message` (`--endpoint` wins);
  decompiler-backed paths use `REBREW_GHIDRA_MCP_ENDPOINT` when set, else that default.
- `rebrew-init` ships bare-directory scaffolding for `rebrew init`
  (ADR-020). `rebrew intake` invokes the same init app in-process when no
  project exists, so a bare directory is covered by either skill; `rebrew-init`
  is the one that teaches `rebrew init` itself.
- `rebrew skills list` / `rebrew skills show` provide built-in discovery
  (`--json` for machine-readable output).
- Skills assume the agent has shell access to run rebrew CLI; pure
  text-only agents can read the skills but cannot execute commands.
