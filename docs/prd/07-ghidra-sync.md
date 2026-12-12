# PRD 07: Ghidra Sync

- **Status**: Shipped (BinSync-primary field sync + ReVa MCP structural ops)
- **Date**: 2026-05 (updated 2026-09)
- **Owner**: rebrew team

> Field sync uses a BinSync state directory via `rebrew sync push` and
> `rebrew sync pull`. Structural operations in Ghidra use ReVa MCP or, where
> supported, the `ghidra-cli` bridge.

**Feature:** Bidirectional Ghidra ↔ Rebrew Sync (BinSync state dir + ReVa MCP structural ops)
**Value:** Local C source stays the source of truth for what is known about
the binary, while users edit names, types, comments, and structures in Ghidra
and re-converge with one command.

## Problem It Solves

Reversers split attention between Ghidra and a text editor. Without sync:

- Ghidra symbol renames never reach the C source.
- Struct/typedef definitions live in two places and drift.
- Comments in Ghidra's listing view are lost on revisit.
- Function boundaries found in Ghidra do not reach `rebrew todo`.
- Pushing rebrew's annotations back to Ghidra (to browse with proper names)
  needs manual data entry.

## Users

- **Solo reverser** switching between Ghidra and source edits.
- **AI agent** (`rebrew-ghidra-sync` skill) running pull/push during intake
  or matching.
- **Team** sharing a Ghidra project alongside rebrew source.

## Goals

- One command group (`rebrew sync`) with push, pull, and preview operations.
- Safe defaults:
  - Placeholder names (`rebrew.workspace.names.is_placeholder_name`) never
    replace meaningful local names.
  - Concurrent field edits are reported as conflicts; a shared baseline lets
    remote-only edits apply automatically.
  - Tagged notes/GHIDRA comments map to their owned metadata fields;
    ordinary instruction comments stay distinct.
- Bulk operations for labels, sizes, function creation, struct pushes,
  signature pushes, and data-label sync.
- Offline field sync: `sync push` / `sync pull` exchange the local state
  directory (`--state-dir` or configured `binsync_state_dir`) without Ghidra.
  Structural operations need their configured live backend.
- Every operation previews: `--dry-run` for writes, `summary` for outgoing
  fields. `watch` continuously exports changes and has no dry run.

## Non-Goals

- Importing Ghidra decompilation (no auto-paste of pseudocode into source;
  that is `rebrew skeleton --decomp`).
- Depending on a Ghidra version beyond what ReVa (or the optional
  `ghidra-cli` bridge) supports. Rebrew talks ReVa MCP HTTP by default, or
  the `ghidra-cli` subprocess backend when `ghidra_backend = "cli"` is set in
  `rebrew-project.toml`.
- Editing Ghidra's `.gpr` directly: field writes go through the external
  BinSync plugin; structural writes use ReVa or `ghidra-cli`.
- Version-controlling the Ghidra project; users commit `.gpr` (or rely on
  Ghidra Server) themselves.

## Functional Requirements

### Field sync (BinSync state dir)

- `sync push` exports local annotations (names, comments/notes, prototypes,
  structs, globals) to the BinSync state directory (`--state-dir PATH` or
  configured `binsync_state_dir`).
- `sync pull` imports the state directory into C sources and metadata.
- `sync summary` shows what would be pushed without writing.
- `sync watch --state-dir PATH` watches sources/headers, metadata, config,
  binary, and remote state and exports changes. It needs a terminal and has
  no JSON or dry-run mode.
- Pull conflict resolution:
  - Default: report the conflict and skip.
  - `--accept-binsync`: take remote field values, rewriting local sources
    and updating cross-references.
  - `--accept-local`: keep local field values; retain alternate function
    names as GHIDRA.
- `--create-missing`: creates STUB files for catalog-known BinSync functions
  lacking a local annotation.

### Structural operations (ReVa MCP)

- `sync create-functions`: requests a Ghidra function for every inventory VA
  with a canonical size, skipping IAT thunks; Ghidra's "already exists"
  counts as done. `sync pull --create-functions` creates the imported stubs'
  functions in Ghidra through the configured structural backend.
- `sync bookmarks`: sets status bookmarks in Ghidra via ReVa MCP.
- `sync pull-data`: pulls Ghidra data labels and generates `rebrew_globals.h`.
- `--endpoint URL` overrides the ReVa MCP default
  (`http://localhost:8080/mcp/message`) on `sync create-functions`,
  `sync bookmarks`, and `sync pull-data`; `sync pull` also takes it for the
  `--create-functions` chain.
- Transport fallback: ReVa MCP HTTP is the default. With
  `ghidra_backend = "cli"` in `rebrew-project.toml`, the `ghidra-cli` binary
  applies the same push-direction structural operations (`sync create-functions`,
  `sync bookmarks`) without contacting MCP. A transport that dies after the
  MCP probe but before any op landed also falls back to `ghidra-cli`; an MCP
  down at the probe is refused up front. Only the apply/push direction is
  bridged: `sync pull-data` is ReVa MCP-only, with no `ghidra-cli` fallback.

### Runtime and common options

- `--dry-run`: previews any push, pull, or structural operation without
  modifying files or Ghidra.
- `--json`: machine-readable JSON results.
- `-t, --target`: selects the target from `rebrew-project.toml`.

### Peer BinSync commands

`rebrew binsync` commands share this state-directory format. See
[PRD 09](09-binsync-full.md) for raw state exchange and Git-backed workflows.

## User Stories / Workflows

### Story 1: Onboarding push

1. After `rebrew coverage catalog` + initial annotations,
   `rebrew sync summary --state-dir ./state` shows the planned push.
2. `rebrew sync push --state-dir ./state` exports names/comments/prototypes/
   structs/globals to the state directory. Function creation and status
   bookmarks run separately via `rebrew sync create-functions` and
   `rebrew sync bookmarks`; each takes `--dry-run`.
3. The BinSync plugin relays fields to Ghidra; the structural backend creates
   functions and bookmarks.

### Story 2: Pulling Ghidra renames

1. After an analysis pass the user renamed 30 functions in Ghidra (state dir updated).
2. `rebrew sync pull --state-dir ./state --dry-run` lists proposed renames.
3. `rebrew sync pull --state-dir ./state --accept-binsync` rewrites local
   sources and cross-refs (conflicts resolve to BinSync); with
   `--accept-local` instead, provenance notes record BinSync names where
   local names were kept.

### Story 3: Working offline

1. With no Ghidra running, `rebrew sync pull --state-dir ./state` imports
   names, comments, prototypes, structs and globals from the state dir; no
   MCP connection is involved.
2. MCP structural commands fail with `MCP unreachable at <endpoint>` when
   the initial probe fails; re-run after recovery. Function creation and
   bookmarks also work through the configured `ghidra-cli` backend.

### Story 4: BinSync exchange with a teammate

1. For a teammate on BinSync, the lead previews with
   `rebrew binsync export ./binsync_state --dry-run`, then writes without `--dry-run`.
2. The teammate loads the state directory in their decompiler; STATUS /
   CFLAGS stay local in `rebrew-functions.toml`.

## CLI Surface

Command reference: [`rebrew sync`](../CLI.md#rebrew-sync),
[`rebrew binsync`](../CLI.md#rebrew-binsync).

## Success Metrics

- Two applied `rebrew sync push --state-dir D` runs on unchanged inputs give
  zero net diff on the second. `--dry-run` previews outgoing fields without writing.
- Generic Ghidra names never overwrite meaningful local names.
- Names pulled from BinSync state update every cross-reference in reversed
  source (no orphans after `rebrew sync pull --state-dir D --accept-binsync`).
- Offline field sync applies local state-directory changes without Ghidra;
  structural operations need their configured live backend.
- BinSync export round-trips without losing exported BinSync fields.

## Open Questions / Known Limitations

- `rebrew sync bookmarks` writes status bookmarks to Ghidra; no command
  imports bookmarks.
- `sync pull` conflict reports use one JSON schema for "Ghidra/BinSync has X,
  local has Y" entries; consumers should treat it as schema-versioned.
