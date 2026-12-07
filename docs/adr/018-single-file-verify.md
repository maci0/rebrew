# ADR-018: Single-file verify scope and baseline

- **Status**: Accepted
- **Date**: 2026-09

> The baseline is `verify_baseline.toml` under `.rebrew/` or its target
> subdirectory. Use `--module` for the original `--origin` and
> `--skip-libraries` for `--nolib`.

## Context

Before this decision, `rebrew verify` scoped by module (`--origin`) and subdirectory (`--dir`),
but not by file, and `--compare` baselines the whole run. CI on a large
project cannot gate one file ("this PR touches `foo.c`, verify just it
against its last-known report") without verifying everything and eyeballing
the diff. The batch pipeline (`run_batch` → report → baseline → gate)
already filters by origin/dir; file scope is the same filter one level
narrower. The earlier JSON baseline was keyed for per-entry comparisons.

## Decision

- `rebrew verify <file.c> --compare` restricts the run to one source file
  (exact resolved-path match; a relative path is tried against the
  project root, then `reversed_dir`) and compares only that
  file's entries against the baseline. Entries for other files are neither
  verified nor reported: the gate answers "did *this file* regress".
- The TOML baseline stays whole-project. Scoped comparison filters to
  the selected entries in that file.
- A scope-filtered run never advances the baseline. `--skip-libraries`,
  `--dir`, `--module` and the positional FILE all narrow the run, and a
  baseline written from a narrowed report would drop every excluded
  function's row,
  so the next unscoped run reports the whole corpus as new. The baseline is
  written by an unscoped run only. A failed `--compare` gate preserves
  the baseline and skips the cache write.
- Exit codes unchanged: 0 clean, 1 regression/mismatch, 2 error.

## Consequences

- CI can gate per-file: `rebrew verify src/x/foo.c --compare` fails the PR
  only when `foo.c` regresses, regardless of unrelated tree state.
- Module and directory filters compose with file scope (the file must be under
  the dir when both given, else empty set → explicit error, not silent pass).
- An empty scope (path matches no annotations) errors instead of reporting
  "0/0 passed": a silent green gate is worse than a loud one.
