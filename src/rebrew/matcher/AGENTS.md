# AGENTS.md: matcher/

The GA builds candidates through the configured toolchain backend, scores
similarity to the target, and mutates source to improve byte matches.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `compare.coff_reloc`, `compiler.cache`, `compiler.compile`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.toolchain_spec`, `compiler.xtensa`, `config`, `errors`, `flag_data`, `flags`, `formats.binary_loader`, `formats.omf16`, `formats.xtensa`, `metadata.locking`, `metadata.sqlite`, `registry`, `utils`. Enforced in `tools/check_layering.py`.

## Data flow (GA path)

`build_candidate_obj_only` → miss in same-run memo (and, image-less compilers only, the shared compile cache; image-backed candidates compile from a fresh temp dir the key hashes, so skip the disk cache) → toolchain compile → `parse_obj_symbol_bytes` → `score_candidate` (reloc zero + numpy/capstone) → `mutate_code` → loop in `matching.ga`.

## Non-obvious types

- **Score**: lower is better; `byte_score` 0.0 = perfect; `total` is a property (`WEIGHT_*`-weighted sum of the five fields, defined beside it in `core.py`), not stored.
- **BuildResult**: check `ok` before using bytes; reported compiler failures are `ok=False`. Build helpers can still raise in argument parsing, filesystem operations, or backend calls.
- **StructuralSimilarity**: `exact` / `reloc_only` / `register_only` / `structural`; `flag_sensitive` means flags alone may fix it.
- **GACheckpoint**: JSON resume state; `args_hash` rejects stale checkpoints.

## Mutations

Packaged `mut_*` ops under `mutations/` → `ALL_MUTATIONS` in `mutator.py`. New ops: named `mut_*`, tree-sitter only (never regex), tested in `tests/test_mutator*.py`; inventory: `docs/GA_MUTATIONS.md`. Numeric constants need explicit ops (`mut_tweak_integer_literal` covers small ±deltas). Optional weights via `mutate_code(..., mutation_weights=)`. Entry-point group `rebrew.mutations`; duplicate name skipped with warning (packaged kept).

- **Keep precedence when splicing.** An operator moving a captured subexpression into a tighter position (subscript base or index, operand of `+`/`*`, before `.`/`->`/`++`) passes it through `runtime.operand_bytes`, which parenthesizes anything binding looser than a postfix operator; parenthesize a generated `*(...)` when `runtime.under_postfix(expr)`. Raw splicing turned `a[i + 1]` into `i + 1[a]` (= `i + a[1]`) and `*((char*)p + i)` into `(char*)p[i]`: valid C with a different value, invisible to validators. Test each operator on a compound operand and under a postfix parent.
- **Scope is per source, in bytes.** `rebrew.matching.ga.BinaryMatchingGA._mutate` locates the target function in each source (`rebrew.matching.ga._find_function_range`) and scopes that one `mutate_code` call; `mutate_code` shifts it past the preamble by the preamble's UTF-8 byte length. A range cached from another source, or counted in characters, drifts into sibling functions.
- **Crossover cuts only where parents align.** RapidFuzz `LCSseq` matching blocks
  over body lines prevent drops or repeats from mismatched line indexes. The child may inherit edits from either parent and must pass
  `quick_validate`; identical parents return the parent.

## Consumers

- `matching.ga` and `matching.sweep` run GA and flag searches.
- `compare.diff` and `compare.stack_cmp` compile for comparison.
- `compiler.compile`, `verify.test` and `matching.prove` import
  `rebrew.matcher.parsers` directly without loading the GA stack.

## Gotchas

- **Lazy package exports**: `rebrew.matcher` resolves public names via `__getattr__`. Importing a submodule (e.g. `parsers`) skips the GA stack; `from rebrew.matcher import mutate_code` still works.
- **Profile-parametrized sweep**: `generate_flag_combinations(tier=, profile=)` picks axes per profile (incl. `borland-2.0`). Without a flag-set entry it uses registry `flags_style` (posix → GCC axes, not MSVC `/Gd`); unregistered toolchain names keep MSVC axes. `flag_sweep` refuses a posix profile absent from the merged tier map (packaged tiers plus `rebrew.flag_sets`); keep that `ValueError` even though the generator falls back.
- **Reloc and registers**: `score_candidate` masks caller-supplied `reloc_offsets` when present, else runs the x86 pattern normalizer. Register masking is capstone ModR/M, not COFF metadata.
- **Mnemonic alignment**: `score_candidate` uses RapidFuzz LCS matching blocks; each gap costs the larger of its two unmatched lengths, and the longest equal block earns the continuity bonus. Opcode reference and repetitive-stream checks: `tests/test_perf10_matcher.py`.
- **Timeouts**: `build_candidate_obj_only` / `flag_sweep` default 60s; `build_candidate` (compile+link) 120s. Direct subprocess timeouts return `BuildResult(ok=False)`. Image-backed path: `timeout=` seeds a synthetic cfg when none is passed; a real `cfg` uses `cfg.compile_timeout`. `flag_sweep(deadline=)`, `BinaryMatchingGA.run(deadline=)`, and `prove._run_simulation` read the budget from an injected `clock=` (default `time.monotonic`), so a replayed seed bounded by virtual time reaches the same generation or combination count.
- **Wine stderr**: lazy `rebrew.compiler.compile.filter_wine_stderr()` (avoids import cycle).
- **No global state**: each run owns its memo, `Random`, and temp dirs; runs are concurrency-safe.
- **Seed and compile replay.** Randomness comes only from the `rng: random.Random`
  passed to `mutate_code` and each `mut_*` operator: no module-level
  `random.*` or OS entropy beyond the unseeded run's `rng_seed`. Compiles
  in `matching.ga`, `matching.sweep`, `compare.diff`, and `compare.stack_cmp`
  (including `--mutation-focus auto` in `matching.ga.live_mutation_weights`) go
  through the `matcher.compiler` seam (`compile_seam.build_candidate_obj_only`);
  importing the function directly captures it at import time and bypasses the replay seam.
- **Budget and timestamps.** An injected `run(clock=)` sets the generation count
  without the wall clock. `solutions.utc_now_iso()`
  (wall clock, never `SOURCE_DATE_EPOCH`) owns timestamps for
  `SolutionEntry.solved_at` and `record_ga_run`'s `ts`. Batch drivers accept `now=` so replay can reproduce
  `.rebrew/ga_runs.jsonl` (run outcomes and winning
  fingerprints). `solutions.py` and `matching.ga` own dedupe, pruning
  (`_PRUNE_MIN_BYTES`, `_LOSS_RECORD_RETENTION`), and submission-order collection.
- **Replay checks.** `tests/test_ga.py::TestSingleCompileSeam`;
  `TestGAReplay`, `TestGAVirtualClockReplay`, `TestGAReplayAcrossProcesses`, and
  `TestRunAllBatch::test_run_log_is_stamped_from_the_injected_instant` in
  `tests/test_match.py`. The cross-process test varies `PYTHONHASHSEED` to catch
  iteration order affecting RNG consumption.
- **PowerPC relocation tables.** `parsers.py` reads two tables directly
  because LIEF 1.0 misreads them: POWERPCBE COFF types (reported `UNKNOWN`)
  and PowerPC Mach-O entries (big-endian bit fields; addresses offset by
  the section's file offset).
