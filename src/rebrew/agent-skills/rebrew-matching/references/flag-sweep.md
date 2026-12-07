# Flag sweep and batch GA: details

Use for `flag_sensitive: true` in `rebrew diff --json` or batch NEAR_MATCHING sweeps.
Start with `quick`/`targeted`. Escalate only if needed.

## Safety

Use `--tier thorough`, `--tier full`, or multi-hour `match batch` GA/sweep batches
only within an explicitly authorized time/scope. Do not request it again
when the session already provides that authorization. Preview a batch with
`rebrew match batch --dry-run` and check `rebrew match history` first.
For a single flag or toolchain sweep, `--count` estimates compiles without running them.
`thorough` and `full` product counts are huge. The engine stride-samples to a
~100k combo bound (see [flag sweep tiers](https://github.com/maci0/rebrew/blob/main/docs/FLAG_SWEEP_TIERS.md)).

For `match batch`, `--algorithm ga` is the default. `--algorithm flags` targets
NEAR_MATCHING functions; `--algorithm flags-then-ga` sweeps then runs GA.
`--threshold N` bounds the byte delta only in near-miss mode (default 10);
`--improve` targets every NEAR_MATCHING function with no delta threshold.
`--timeout-min N` is per-function (default 30). `--dry-run` lists the selection
without compiling.

## Single-function sweep

```bash
rebrew match flags src/<target>/<file>.c # targeted tier (default)
rebrew match flags src/<target>/<file>.c --tier quick # first pass
rebrew match flags src/<target>/<file>.c --tier targeted
rebrew match flags src/<target>/<file>.c --tier normal
rebrew match flags src/<target>/<file>.c --tier thorough # requires authorized long-run scope
rebrew match flags src/<target>/<file>.c --tier full # requires authorized long-run scope
```

| Tier | MSVC 6.0 combinations before sampling | When to use |
|------|-------------|-------------|
| `quick` | 192 | First pass on a new STUB |
| `targeted` | 1,152 | Default; when `quick` is close |
| `normal` | 5,376 | General-purpose |
| `thorough` | 258,048 | After `normal` still leaves a near miss. Automatically sampled, requires authorized scope |
| `full` | 6,193,152 | Last resort. Automatically sampled, requires authorized scope. No `--sample` flag |

When the profile itself is the unknown, compare profiles before any flag sweep:
`rebrew match toolchains src/<target>/<file>.c --toolchains msvc-6.0,msvc-7.0 --json`
compares object bytes under each profile. `--flags` adds a flag search inside
that comparison (`--tier` and `--jobs` require it; the default tier is `targeted`).
Axes differ per profile (MSVC `/` flags, Watcom `-os/-ot/…`, Borland `-O1/-O2`,
16-bit MSVC). Fetch pinned images with `rebrew toolchain pull <profile>`; execution uses the
configured backend. Try `/O2`
or `/O1` by hand before a blind sweep; heuristics:
`codegen-hints.md` (same directory).

## Batch matching (`match batch`)

```bash
rebrew match batch --algorithm flags # batch: all NEAR_MATCHING
rebrew match batch --algorithm flags --fix-cflags # update CFLAGS after validating winning flags
rebrew match batch --algorithm flags-then-ga # sweep, then GA with best flags
rebrew match batch --algorithm flags-then-ga --skip-recent 24 # skip recent GA runs
rebrew match batch --near-miss
rebrew match batch --improve
rebrew match batch --threshold 8
rebrew match batch --max-stubs 10
rebrew match batch --min-size 32 --max-size 512
rebrew match batch --filter "render" # source-path substring
rebrew match batch --timeout-min 5
rebrew match batch --dry-run
rebrew match history --json
rebrew match solutions --best --json                       # best GA score per function from .rebrew/ga_runs.jsonl
rebrew match partitions --dry-run                         # TU-partition search (original was amalgamated)
```

Check `rebrew match history` before long batches. `--skip-recent N` skips
functions with a GA record in the last N hours. `rebrew match batch --resume`
continues an interrupted GA from its per-function checkpoint. `--seed-solved`
is on by default (`--no-seed-solved` to disable). Prefer `rebrew match climb`
/ `rebrew match qualifiers` ([single-function searches](../SKILL.md#statement-order-and-qualifiers)) over another GA
pass when `rebrew diagnose near` reports order or qualifier residue.
