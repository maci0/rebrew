# PRD 04: Byte-Matching Engine

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-09)
- **Owner**: rebrew team

**Feature:** GA Engine, Flag Sweep & Symbolic Prover
**Value:** Converge NEAR_MATCHING C source onto a byte-exact (or provably
equivalent) match by exploring source mutations and compiler flag combinations.

## Problem It Solves

After a human writes a candidate, the last 5%–20% toward byte identity is
dominated by:

- Compiler flag permutations (`/O1` vs `/O2`, `/Gd` vs `/Gz`, `/Ob1` vs
  `/Ob2`, structure alignment, FPO, …): 50+ flags, combinatorial blow-up.
- Expression-style mutations (`a = a + 1` vs `++a`, `if/else` vs ternary,
  local ordering, loop forms) until the compiler emits the exact sequence.
- Proving semantic equivalence where bytes will never match (e.g.
  vendor-specific register allocation), so the function can be PROVEN
  without bit-perfect output.

PRD 04 ships a genetic algorithm over C source, an exhaustive (or tiered)
compiler flag sweep, and an angr-backed symbolic prover promoting
NEAR_MATCHING → PROVEN.

## Users

- **Solo reverser** finishing the long tail of `NEAR_MATCHING` functions.
- **AI agent** (`rebrew-matching` skill) attacking near-misses programmatically.
- **CI** running `rebrew match batch --dry-run --algorithm flags` to surface
  candidates without committing.

## Goals

- GA mode: `rebrew match run seed.c` mutates and rebuilds until EXACT/RELOC
  (or budget exhausted).
- Flag sweep mode: `rebrew match flags seed.c --tier targeted` tries MSVC
  flag combinations.
- Batch GA / flag sweep across all `STUB` or `NEAR_MATCHING` functions
  (`rebrew match batch`, `--near-miss`, `--improve`).
- Cross-function solution database: winning flag sets and mutations seed
  future GA runs (`--seed-file`; opt out with `--no-seeds`).
- Symbolic equivalence via angr (`rebrew prove`) for the residue where byte
  equality is impossible.

## Non-Goals

- The GA is not an LLM; mutations are deterministic AST/text transforms from
  `matcher/mutator.py`.
- The flag sweep uses registered flag presets; non-MSVC presets cover Watcom
  (optimization, codegen, packing), Borland, and GCC-style profiles.
- `rebrew prove` runs only on an admitted lane: NEAR_MATCHING or
  SIZE_MISMATCH (from metadata STATUS, or a cached verify verdict when
  metadata lags), a blocker-documented STUB, or a `GA_CEILING`-documented
  function under `--ceiling`. It does not rewrite source to make it provable.
- No GUI; CLI only.

## Functional Requirements

### `rebrew match run` (GA)

- Runs the GA from the seed source for `--generations` (default 100) with
  `--pop-size` (default 64).
- `--seed N` makes runs reproducible.
- `--cflags`, `--symbol`, `--va`, `--size`, `--cl`, `--inc`, `--link`,
  `--lib`, `--ldflags`, `--output` override or augment values derived from
  source + config.
- `--compare-obj` / `--no-compare-obj` toggles fast object comparison vs full link.
- `--seed-file PATH` injects seeds from solved functions; `--no-seeds`
  disables cross-function seeding and takes precedence.
- Writes `output/ga_runs/` (default) with the best candidate (`best.c`) and
  per-symbol resume checkpoints (`checkpoints/<symbol>.json`).
- On a win, appends the cflags solution and run/score record to
  `<project_root>/.rebrew/ga_runs.jsonl`.
- `--ignore-lint` runs despite annotation lint errors.

### `rebrew match flags`

- Skips the GA and runs a tiered MSVC flag sweep (tiers:
  `docs/FLAG_SWEEP_TIERS.md`).
- `--tier quick|targeted|normal|thorough|full` (default `targeted`).
- Detects symbol/VA/size/CFLAGS like `rebrew test`/`rebrew diff`.
- Prints the winning flag combination. Batch searches use
  `rebrew match batch --algorithm flags`; `--fix-cflags` records winners.

### `rebrew match batch` (batch)

- Runs the GA on every STUB function by default.
- `--improve` covers every NEAR_MATCHING function (no delta threshold).
- `--near-miss` covers only NEAR_MATCHING with delta ≤ `--threshold`
  (default 10 bytes).
- `--algorithm flags` sweeps all eligible NEAR_MATCHING functions, ignoring
  `--near-miss` and `--threshold`. `--fix-cflags` writes validated wins to
  `rebrew-functions.toml`.
- `--jobs JOBS` sets parallelism; `--dry-run` previews without running.

### `rebrew prove`

- Admits three lanes, rejecting all else: metadata STATUS NEAR_MATCHING or
  SIZE_MISMATCH; a STUB with `blocker` / `blocker_delta` (blocker-documented);
  or, under `--ceiling`, a `GA_CEILING`-documented function (the register- or
  encoding-only set the GA gave up on). When metadata STATUS differs, a
  cached NEAR_MATCHING/SIZE_MISMATCH verify verdict is overlaid so a lagging
  STATUS is not refused. EXACT and RELOC are byte-match verdicts and cannot
  be promoted to PROVEN.
- Extracts target bytes from the DLL and compiles the C source.
- An already-matching object can record `EXACT` or `RELOC` before proof.
- Symbolic proof requires x86-32. Rebrew loads both blobs into angr and uses
  claripy/Z3 to compare the selected return registers and explicitly watched
  memory across all modeled return paths. Integer returns compare AL, AX, EAX
  or EDX:EAX by width. Void functions skip return registers and need at least
  one watched VA. Each watched address compares four bytes. See the
  [proof contract](../CLI.md#rebrew-prove).
- `--timeout N` (default 60 s) and `--loop-bound N` (default 10) bound the search.
- `--start-offset` / `--end-offset` prove a sub-range.
- `--all` proves all NEAR_MATCHING/SIZE_MISMATCH functions; `--ceiling`
  narrows the batch to the `GA_CEILING`-documented set; `--max-delta N` skips
  only candidates that HAVE a recorded byte delta above N, so undelta'd
  candidates stay in.
- `--dry-run` leaves metadata untouched even on success.
- Success promotes STATUS → PROVEN in `rebrew-functions.toml`. Per ADR-024,
  PROVEN records semantic equivalence, is not a byte match, is excluded from
  matched counts/coverage, and is not sticky: later `rebrew test`/`verify`
  runs record their byte verdicts over it.

## User Stories / Workflows

### Story 1: Closing a 4-byte near-miss

1. `rebrew test foo.c` says NEAR_MATCHING delta=4.
2. `rebrew diff foo.c --register-aware` shows two `RR` register-encoding lines.
3. `rebrew match flags foo.c --tier targeted` cycles register allocation
   flags and reports `/O1 /Gd` yields EXACT.
4. `rebrew cfg module set-cflags GAME "/O1 /Gd" --target main` (or a
   per-function CFLAGS write) saves the win.

### Story 2: GA on a STUB

1. `rebrew todo --category improve-match` highlights `bar.c` (STUB, body
   approximated from r2dec).
2. `rebrew match run bar.c --generations 200 --pop-size 96 --seed 42` runs
   ~20 minutes; the final candidate hits RELOC.
3. `rebrew test bar.c` promotes STATUS in `rebrew-functions.toml`.

### Story 3: Batch flag sweep

1. `rebrew match batch --fix-cflags --dry-run --algorithm flags` lists 38
   NEAR_MATCHING functions.
2. Without `--dry-run`, the sweep runs with `--jobs 8` and writes
   per-function CFLAGS into `rebrew-functions.toml`.
3. `rebrew verify` then shows 22 new EXACT/RELOC promotions.

### Story 4: Proving the remainder

1. Some functions keep failing the byte test from register churn; the user
   runs `rebrew prove --all --json`.
2. angr proves most equivalent; STATUS promotes to PROVEN.
3. The failures (timeouts / loop bound exceeded) become the next manual targets.

## CLI Surface

Search selection and algorithms are separate operations. See
[the CLI reference](../CLI.md) for full option tables and
[the migration guide](../CLI_MIGRATION.md) for removed mode flags.

| Operation | Purpose | Main controls |
|---|---|---|
| `rebrew match run SOURCE` | Single-function GA | `--generations`, `--pop-size`, `--seed`, `--mutation-focus` |
| `rebrew match batch` | Select and search project functions | `--algorithm`, `--near-miss`, `--threshold`, `--max-stubs`, `--all-targets` |
| `rebrew match flags SOURCE` | Search one profile's compiler flags | `--tier`, `--jobs` |
| `rebrew match toolchains SOURCE` | Search compiler profiles, optionally their flag grids | `--toolchains`, `--exclude-toolchains`, `--flags`, `--tier` |
| `rebrew match history` | Inspect recorded runs | `--json` |
| `rebrew match solutions` | Query the GA solutions database (winning fingerprints + run history); `--backup` / `--restore` copy the GA log | `--symbol`, `--min-size`, `--max-size`, `--best`, `--backup`, `--restore` |
| `rebrew match partitions` | Deterministic TU-partition search over cu-map clusters | `--passes`, `--max-compiles`, `--audit` |
| `rebrew match climb SOURCE` | Deterministic single-statement hill-climb for one function | `--passes`, `--objective` |
| `rebrew match qualifiers SOURCE` | Sweep declaration qualifiers over one function, keeping winners | `--rounds`, `--jobs` |

Single-function searches take `--symbol`, `--va`, `--size` to select the
function and `--cl`, `--inc`, `--cflags` as compile overrides. `match run`
also takes `--link`, `--lib`, `--ldflags` for linked comparisons and
`--output/-o` for its artifact directory. GA seed controls belong to
`match run` and `match batch`; `--seed-llm` and `--seed-kuna` are `match run`
only. Batch `--algorithm` selects `ga`, `flags`, or `flags-then-ga`.
`--dry-run` previews selection; `--json` gives structured results.

```bash
rebrew match run src/main/function.c --generations 200 --pop-size 96 --seed 42
rebrew match flags src/main/function.c --tier targeted
rebrew match toolchains src/main/function.c --toolchains msvc-6.0,msvc-6.0-sp6 --flags
rebrew match batch --algorithm flags --dry-run --json
rebrew match batch --algorithm ga --near-miss --threshold 10 --dry-run --json
rebrew match history --json
rebrew prove src/main/function.c --timeout 60 --json
```

`prove` records semantic evidence within its modeled inputs and bounds; a
later byte comparison sets byte-match status independently.

## Success Metrics

- `--tier targeted` resolves >50% of small (≤10 B) deltas on a
  representative MSVC6 project.
- GA `-g 200 -p 96` reaches EXACT/RELOC on >25% of STUB functions with a
  non-trivial seed, under 30 minutes wall-clock per function on a 16-core box.
- `rebrew prove --all` records semantic evidence for eligible functions
  differing only in register allocation, within the proof model and timeout.
- `--seed-file` seeding lowers median generations-to-match for similar
  functions versus a cold GA run.

## Open Questions / Known Limitations

- The GA explores deterministic mutations; "creative" rewrites (e.g. changing
  data structures) need a human edit before re-seeding.
- Floating-point and aggregate returns are unsupported. Void functions omit
  return-register comparisons and need watched memory. Memory side-effect
  checks are opt-in per VA via `--watch-va` or metadata
  `prove_constraints.watched_vas` (four bytes per address); `--suggest-watch`
  reports observed writes to known globals. A proof can miss differing
  writes outside the selected addresses.
- angr is a heavy optional dependency (~500 MB), installed via the `prove`
  extra (`uv pip install -e ".[prove]"`).
- Flag-sweep tiers cover only MSVC, Watcom, Borland and GCC-style (posix)
  profiles (`rebrew.flag_data`; grid, axes and combinations in
  `docs/FLAG_SWEEP_TIERS.md`); other families need new flag presets.
- `--no-compare-obj` (full link) is slow; the default object-only comparison
  trades a few false negatives (link-time deduplication) for speed.
- Batch `--fix-cflags` writes CFLAGS per function, which can fragment the
  project's CFLAGS config. Consolidating (e.g. promoting a common CFLAGS to
  the module preset via `rebrew cfg module set-cflags`) is the user's job.
