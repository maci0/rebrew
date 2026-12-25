# ADR-021: Batch container compiles

- **Status**: Accepted (amended 2026-10-11 for nested sources, recorded
  in the Decision below, and 2026-12-25 for single-file confirmation;
  no separate ADR)
- **Date**: 2026-09

## Context

Each `compile_to_obj` starts its own `docker run` (measured 2.0s for one mingw file; the compile itself takes ms). A 20-function verify pays ~40s of container startups; batching all 20 into one invocation measured 2.95s, a 13× win. Per-function compiles made sense when compiles were rare (single `rebrew test`); `rebrew verify` on real projects compiles hundreds.

## Decision

Amended 2026-10-11: nested sources use the single-file path.

Amended 2026-12-25: a batch object decides a match only. VC6 can emit other
code for a file in a batch than alone, always the same for one batch at one
path: `fild` and `fdivp` for `fidiv`, once in 2,298 objects. A function that a
batch object does not match is compiled once alone, and that object gives the
verdict. Batch objects have their own cache key, and only a compare that can
fall back to a single compile reads them.

Since 2026-11-01, batches preserve include-search flags and their order when grouping; sources with different search paths compile in separate groups. The `unshare` backend compiles individually. The include-union rule below records the original design. `dos`/`borland`/`watcom` arg styles also compile individually (see batch eligibility below); only `posix`/`msvc` batch.

- At acceptance, `precompile_batch(cfg, entries, ...)` / `compile_batch_objs(...)` grouped by (toolchain image, cflags), one `docker run` per group with N sources, collecting default-named outputs per file. Grouping ignored `/I`; each group compiled with the union of its members' include dirs. Since 2026-11-01 grouping is by (toolchain, flags with include search paths merged in flag order), so different search paths form separate groups; the union now only adds each member's own resolved include dirs to its group's flags, and a member publishes to the compile cache only when its own include set equals that union.
- Only `posix`/`msvc` arg styles batch. dos/borland/watcom profiles, the recompile backend, context-merged units, and groups of one compile individually.
- Nested sources also compile individually. The single-file path passes a basename, while batch staging passed a tree-relative name; VC6 can change register allocation on that filename alone, even with identical preprocessed tokens, and `__FILE__` changes too. Their objects must not share a cache key.
- GCC: `gcc -O2 -c a.c b.c ...` in one workdir (objects land in the workdir root); MSVC: `cl /c a.c b.c ...` (same). Per-file `/Fo`/`-o` is dropped; outputs are renamed from defaults after the run.
- Cache hits are filtered BEFORE grouping (they never enter a batch). Cache writes happen per file after collection, under a key derived from the single-file one, and only for members whose own include set equals the group union (otherwise the bytes were built with a wider search path than the key describes).
- Single-file callers keep `compile_to_obj` unchanged; no caller migration. `run_verification` calls `precompile_batch` first, and entries it did not build compile individually in `verify_entry`.
- A group failure (nonzero exit) keeps the objects the run emitted and falls back to per-file compiles for the rest to attribute the error: batch output interleaves stderr, so re-running individually identifies the failing file (rare path, correctness over speed).

## Consequences

- Batching reduced container startups in the measured example. Mixed-CFLAGS projects still need one invocation per eligible flag group (originally estimated at usually 1-3 groups).
- `rebrew test --all` is batched too (`test.emit_test_batch` → `verify.run_batch` → `run_verification`), so the speedup covers both commands. The `compile_to_obj` loop described here at acceptance is now the single-source multi-function path (`test._test_multi`).
- Batches are one-shot per group (no daemon); the recompile service remains the persistent alternative. At acceptance each group was one `docker run`; eligible backends are now those the batch path supports (see [ADR-032](032-experimental-unshare.md) for the explicit local-backend selector, under which `unshare` compiles individually).
- MSVC `/Fo` per-file naming is lost inside a batch: outputs are matched by stem (`foo.c` → `foo.obj`) in the workdir root. Sources whose stem (case-insensitive) appears more than once in a group stay out of the batch and compile individually.
