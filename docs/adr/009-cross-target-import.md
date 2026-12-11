# ADR-009: Cross-target function import (`rebrew source import-related`)

- **Status**: Amended by [ADR-022](022-shared-single-file-imports.md)
  (`--shared` uses one `src/shared` file, with copy import still the default),
  [ADR-024](024-proven-is-not-matched.md) (PROVEN is eligible as a destination
  and excluded as a donor), [ADR-028](028-cli-domains-and-explicit-operations.md)
  (`cross-import` became `source import-related`), and
  [ADR-030](030-address-only-source.md) (metadata rows and optional address
  anchors replaced the inline marker blocks in both import modes).
- **Date**: 2026-08

## Context

A single rebrew project can contain multiple targets (`[targets.*]` in
`rebrew-project.toml`, each with its own binary and `reversed_dir`), but
until now nothing connected them: each target's functions were reversed in
isolation.  Two common scenarios make that wasteful:

1. **Binary versions**: v1.0 and v1.1 of the same game share most code,
   but every VA differs between builds.  Reversing v1.1 means redoing every
   function already matched in v1.0.
2. **A DLL + EXE pair**: two binaries that ship together and share code
   (a static-lib blob linked into both, or the EXE duplicating library
   functions).  The shared functions are the same code at different VAs.

The existing `rebrew similarity function` command already computes structural
signatures (mnemonic histogram, call/branch agreement, and size when known)
for one target; what was missing is the cross-target workflow: find the same
code in another target and reuse the already-matched source.

## Decision

Add a `rebrew source import-related` command (originally
`rebrew cross-import`, renamed by ADR-028). The selected target is the
**destination**. `--from TARGET` names the **source**. At acceptance, the
destination had to lack EXACT/RELOC/PROVEN status. Under ADR-024, EXACT and
RELOC qualify as donors and exclude a destination. A PROVEN destination
remains eligible. Import the best donor when the match is unambiguous:

- **Matching is structural and compile-free**: both sides are
  signature-compared from their **target-binary bytes** (the source side
  restricted to functions already matched in the source target).  No
  toolchain is needed to find the matches: this also works where the
  docker image is absent.
- **Threshold**: the best score must be ≥ `--min-score` (default **95**)
  and beat the runner-up by ≥ `--min-gap` (default 5).  The high default
  is deliberate and measured: structural signatures are prologue-heavy, so
  a genuinely different function with a shared prologue/epilogue scores in
  the high 80s–low 90s against a sibling (92.9 on the two-PE fixture),
  while identical code scores 100 (or ~99.x for reloc-only differences).
  A wrong match below threshold is reported as skipped, never forced.
- **Original copy import**: the command rewrote the source `.c` marker
  with the destination module and VA and set `SIZE` to the destination's
  canonical size. It wrote the file into the destination's `reversed_dir`,
  replacing an existing destination file, then compiled and verified it
  through `verify_entry` and `apply_status_updates`. The original decision
  kept unverified source without promotion.
- **Current copy safeguards**: a failed replacement restores the existing
  destination and reports `skipped-unverified`. An unverified new claim can
  remain as `imported-unverified`. A verified replacement backs up the old
  source.
- `--dry-run` previews; `--json` emits structured results; `--va`/`--limit`
  restrict scope.

## Consequences

- **Positive**: matched functions propagate across versions/DLL-EXE pairs
  with one command; the verify step guarantees a wrong match cannot be
  silently promoted; matching needs no toolchain, so the command works on
  any project.
- **Negative**: structural matching can still misfire on near-identical
  sibling functions; the high default threshold and the runner-up gap
  bound this, and the verify step catches what slips through, but a
  `--min-score` lower than ~90 is a documented footgun.  The import is
  one-way (source → destination); bi-directional sync and diffing across
  targets are future work.  Only functions already matched in the source
  target are eligible: deliberately, since their sources are trusted to
  reproduce.
- **Contract at acceptance**: rewriting the `.c` marker (module/VA/SIZE)
  left the per-target configuration, metadata format, and STATUS semantics
  intact. Use `--dry-run` to review a planned replacement.
