# AGENTS.md: matcher/

The GA builds candidates through the configured toolchain backend, scores
similarity to the target, and mutates source to improve byte matches.

## Modules

| Module | Role |
|--------|------|
| `core.py` | Types: `Score`, `BuildResult`, `GACheckpoint`, `StructuralSimilarity` |
| `compiler.py` | `build_candidate_obj_only`, `build_candidate`, `flag_sweep`, `generate_flag_combinations` |
| `scoring.py` | `score_candidate`, `diff_functions`, `structural_similarity` (pure) |
| `mutator.py` | `mutate_code` / `ALL_MUTATIONS` + GA helpers |
| `mutations/` | Operators by file (`basic`, `structural`, `advanced`, `enhancements`, `pragmas`) + `queries` / `runtime` (shared `LazyQuery` / `QUERY_*` live in `queries`) |
| `parsers.py` | Object/binary symbol extraction (LIEF) |
| `solutions.py` | Solution-transfer DB (seed GA from solved lookalikes) |
| `ast_engine.py` | tree-sitter C AST for mutations |

Flag axes (`rebrew.flags` / `rebrew.flag_data`) live at the package root so the GA sweep and `rebrew.matching` share one definition.

Externals (the only allowed imports from other Rebrew packages): `compare.coff_reloc`, `compiler.cache`, `compiler.compile`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.toolchain_spec`, `config`, `errors`, `flag_data`, `flags`, `formats.binary_loader`, `formats.omf16`, `formats.xtensa`, `metadata.sqlite`, `registry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Data flow (GA path)

`build_candidate_obj_only` → miss in same-run memo (and, for an image-less compiler only, the shared compile cache: an image-backed candidate compiles from a fresh temp dir the key hashes, so it skips the disk cache) → toolchain compile → `parse_obj_symbol_bytes` → `score_candidate` (reloc zero + register mask + numpy/capstone) → `mutate_code` → loop in `matching.ga`.

## Non-obvious types

- **Score**: lower is better; `byte_score` 0.0 = perfect; `total` is a property (the `WEIGHT_*` weighted sum of the five fields, defined beside it in `core.py`), not a stored field.
- **BuildResult**: check `ok` before using bytes; reported compiler failures use `ok=False`. Build helpers can still raise during argument parsing, filesystem operations, or backend calls.
- **StructuralSimilarity**: `exact` / `reloc_only` / `register_only` / `structural`; `flag_sensitive` means flags alone may fix it.
- **GACheckpoint**: JSON resume state; `args_hash` rejects stale checkpoints.

## Mutations

Packaged `mut_*` ops under `mutations/` → `ALL_MUTATIONS` in `mutator.py`. New ops: named `mut_*`, tree-sitter only (never regex), tested in `tests/test_mutator*.py`; inventory: `docs/GA_MUTATIONS.md`. Numeric constants need explicit ops (`mut_tweak_integer_literal` covers small ±deltas). Optional weights via `mutate_code(..., mutation_weights=)`. Entry-point group `rebrew.mutations`; duplicate name skipped with warning (packaged kept).

- **Keep precedence when splicing.** An operator that moves a captured subexpression into a tighter position (subscript base or index, operand of `+`/`*`, before `.`/`->`/`++`) takes it through `runtime.operand_bytes`, which parenthesizes anything that does not already bind as tightly as a postfix operator; wrap a generated `*(...)` in parentheses when `runtime.under_postfix(expr)`. Raw splicing turned `a[i + 1]` into `i + 1[a]` (= `i + a[1]`) and `*((char*)p + i)` into `(char*)p[i]`: valid C with a different value, so no validator catches it. Test each operator on a compound operand and under a postfix parent.
- **Scope is per source, in bytes.** `BinaryMatchingGA._mutate` locates the target function in each source (`_find_function_range`) and sets the scope around that one `mutate_code` call; `mutate_code` shifts it past the preamble by the preamble's UTF-8 byte length. A range cached from another source, or measured in characters, drifts into sibling functions.
- **Crossover cuts only where the parents align.** `difflib` matching blocks
  over body lines prevent accidental drops or repeats from mismatched line
  indexes. The child can inherit edits from either parent and must pass
  `quick_validate`. Identical parents return the parent.

## Consumers

- `matching.ga` and `matching.sweep` run GA and flag searches.
- `compare.diff` and `compare.stack_cmp` compile for comparison.
- `compiler.compile`, `verify.test` and `matching.prove` import
  `rebrew.matcher.parsers` directly without loading the GA stack.

## Gotchas

- **Lazy package exports**: `rebrew.matcher` resolves public names via `__getattr__`. Importing a submodule (e.g. `parsers`) does not load the GA stack; `from rebrew.matcher import mutate_code` still works.
- **Profile-parametrized sweep**: `generate_flag_combinations(tier=, profile=)` picks axes per profile (incl. `borland-2.0`). No flag-set entry: use registry `flags_style` (posix → GCC axes, not MSVC `/Gd`); a name that is not a registered toolchain keeps MSVC axes. `flag_sweep` refuses a posix profile absent from the merged tier map (packaged tiers plus `rebrew.flag_sets`); do not delete that `ValueError` to match the generator fallback.
- **Reloc and registers**: `score_candidate` masks caller-supplied `reloc_offsets` when present; the x86 pattern normalizer runs only when they are absent. Register masking is capstone ModR/M, not COFF metadata.
- **Mnemonic alignment**: `score_candidate` uses RapidFuzz LCS matching blocks. Each gap costs the larger of its two unmatched lengths, and the longest equal block earns the continuity bonus. The opcode reference and repetitive-stream checks live in `tests/test_perf10_matcher.py`.
- **Timeouts**: `build_candidate_obj_only` / `flag_sweep` default 60s; `build_candidate` (compile+link) defaults to 120s. Direct subprocess timeouts return `BuildResult(ok=False)`. Image-backed path: `timeout=` seeds a synthetic cfg when none is passed; a real `cfg` uses `cfg.compile_timeout`. `flag_sweep(deadline=)`, `BinaryMatchingGA.run(deadline=)`, and `prove._run_simulation` read the budget from an injected `clock=` (default `time.monotonic`), so a replayed seed can be bounded by virtual time and land on the same number of generations or combinations.
- **Wine stderr**: lazy `rebrew.compiler.compile.filter_wine_stderr()` (avoids import cycle).
- **No global state**: each run owns its in-memory memo, `Random`, and temp dirs, safe to run concurrently.
- **Seed and compile replay.** Randomness comes from the `rng: random.Random`
  passed to `mutate_code` and each `mut_*` operator. Avoid module-level
  `random.*` and OS entropy beyond the unseeded run's `rng_seed`. Route compiles
  in `matching.ga`, `matching.sweep`, `compare.diff`, and `compare.stack_cmp`
  through the `matcher.compiler` seam (`compile_seam.build_candidate_obj_only`),
  including `--mutation-focus auto` in `matching.ga.live_mutation_weights`. Importing the function directly
  captures it at import time and bypasses the replay seam.
- **Budget and timestamps.** An injected `run(clock=)` determines the number of
  generations without consulting the wall clock. `solutions.utc_now_iso()`
  owns timestamps for `SolutionEntry.solved_at` and the `ts` written by
  `record_ga_run`. Batch drivers accept `now=` so replay can produce the same
  `.rebrew/ga_runs.jsonl`, which contains both run outcomes and winning
  fingerprints. `solutions.py` and `matching.ga` own dedupe, pruning
  (`_PRUNE_MIN_BYTES`, `_LOSS_RECORD_RETENTION`), and submission-order collection.
- **Replay checks.** See `tests/test_ga.py::TestSingleCompileSeam` and
  `TestGAReplay`, `TestGAVirtualClockReplay`, `TestGAReplayAcrossProcesses`, and
  `TestRunAllBatch::test_run_log_is_stamped_from_the_injected_instant` in
  `tests/test_match.py`. The cross-process test varies `PYTHONHASHSEED` to catch
  iteration order affecting RNG consumption.
- **PowerPC relocation tables.** `parsers.py` reads two tables directly
  because LIEF 1.0 misreads them: POWERPCBE COFF types (reported as `UNKNOWN`)
  and PowerPC Mach-O entries (big-endian bit fields and addresses offset by
  the section's file offset).
