# Review follow-ups: 6.7.0

Fifty more independent hot-path reviews (051–100) covered 187 synthetic
load/cache/shape cases against v6.6.0 (`6b78453d`), each with a runnable
benchmark, raw CPU/wall samples, output checks and a separate profile. The
[6.7.0 review archive](https://github.com/maci0/rebrew/releases/download/v6.7.0/rebrew-6.7.0-reviews-051-100.tar.gz)
holds the baseline evidence. This release fixes both correctness findings and
implements all five profiled performance follow-ups.

## Correctness

- Review 067: concurrent atomic replacement could make a directory enumeration
  omit an existing coverage document. Directory metadata now guards the scan; a
  changed directory triggers a retry, and three failed attempts raise a coverage
  error (no empty bootstrap, no unbounded retry). A deterministic concurrent
  replacement test covers the race. Paired synthetic request runs saw empty
  bootstraps in 9/42 baseline and 0/42 candidate responses; this guarantees
  nothing for arbitrary concurrent writers.
- Review 089: the C AST now identifies outer typedef declarators instead of
  stopping at an inner member. Overlapping field evidence fails before output;
  unaligned fields use byte arrays; compiler offset tests cover gaps and
  alignment. Unreadable sources stop recovery so missing declarations cannot
  silently become duplicate output. The CLI guide documents the target layout
  assumptions; conflicting evidence needs reconciliation.

## Production measurements

Medians of at least five raw samples per case; correctness checks sit outside
timers and full output hashes match between baseline and candidate. Times are
process CPU milliseconds unless stated. Fixtures use warm local caches. These
are component measurements, not real-game or whole-command claims; shared-host
scheduling affects the samples.

| Review and workload | Baseline | Candidate |
|---|---:|---:|
| 054: 30 binding changes | 1,769 | 458 |
| 060: 2,000 override resolutions, 64 directories, depth 5 | 153 | 46 |
| 060: same calls/depth, 65 directories | 252 | 114 |
| 060: same calls/depth, 96 directories | 165 | 54 |
| 063: 240 catalog functions, disjoint extents | 139 | 89 |
| 063: same rows, dense overlapping extents | 1,487 | 96 |
| 063: dense branch-heavy extents | 1,584 | 1,585 |
| 075: 240 functions, 1,920 dependency edges | 254 | 78 |
| 066: 100 alternating-target fold iterations | 1.28 | 1.42 |

Binding batches reuse retirement validation only within the current locked
document, updating it after each change. Dependency graphs collect function uses
once per source, keeping file-scope references and per-build source freshness.
The catalog admission check only excludes byte strings lacking relative jump
opcodes; Capstone stays the authority. Tests compare the filter with Capstone on
jump classes, prefixes and randomized bytes. A separate disjoint branch-heavy
fixture for review 063 showed about 4% overhead; the dense branch-heavy result
is the 1,584 → 1,585 ms row above.

The project-root cache now evicts least recently used entries, bounded at 256
directories. Tests cover configuration backend edits/removal/recreation and
eviction. The discovered-root cache does not detect a new closer project
configuration within one process (eviction is not invalidation); a fresh process
finds it.

Dashboard fold caches hold weak references and at most nine entries of folded
strings. At generation eight of the 1,600-function/1,600-global refresh fixture,
tracemalloc current allocation fell from 18.78 MB to 5.30 MB (tracked
allocation, not RSS); old folded strings stay bounded until eviction. Snapshot
identity checks still prevent stale results when object IDs are reused.

## Scope and reproduction

The review archive READMEs and the
[6.7.0 performance evidence](https://github.com/maci0/rebrew/releases/download/v6.7.0/rebrew-6.7.0-performance-evidence.tar.gz)
hold review scripts, fix measurements, raw samples, hashes, profiles and
per-review omissions. Run them on private generated fixtures; some supplemental
microbenchmarks give a separate invocation in their README.

Other review profiles established no further safe, measured changes. Required
parsing, locking and freshness checks remain. Cold storage, real game corpora,
live Ghidra and compiler execution were outside these synthetic measurements.
Full release gates validate behavior and packaging separately.
