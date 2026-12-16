# Guild command and 100 billion byte benchmarks

This extends the [6.158.0 study](PERFORMANCE_SCALING.md). The largest
**contiguous** binary comparison used two 100 MB images. Three other
workloads reached 100 billion bytes by testing sparse address spaces or
reusing buffers. None created 100 billion functions, independent records
or files. No unmeasured point is projected.

## Command coverage

The [Guild ledger](PERFORMANCE_ACTIONS.tsv) has one observation per route
in the `cb83ddd62` CLI. The 237 commands and their 35 proper prefixes
(including the root) were enumerated from `rebrew schema`. The project
was [guild-rebrew at 78d1f688](https://github.com/maci0/guild-rebrew/tree/78d1f688aceec2e9f0a6aafbd6c84bb1a5ce4871),
with five targets sharing 5,192 C files and 281 headers. The default
was `Europa1400Gold_TL.exe`. No Guild sources, binaries, scan output or
private diagnostics are included.

| Outcome | Count | Interpretation |
| --- | ---: | --- |
| Action exited 0 | 89 | Includes dry runs and empty results. Successful JSON requests parsed as JSON. |
| Action exited 1 with a reported outcome | 6 | Includes a failed init check, refused rename and source review findings. |
| Action exited 2 | 125 | Includes three usage errors for missing binary, object or include inputs. |
| Process ran out of memory | 1 | Full type contracts report with a 3 GiB address space limit. |
| Leaf help | 16 | Setup, network, service, security scan or native execution paths excluded from this run. |
| Group help | 35 | Navigation only. |

A refusal measures the path to the refusal. The checkout lacked the five
original target binaries, built objects, maps, BinSync state and required
SDK headers. Neither timing a refusal nor parsing an empty result measures
the missing work. On a second disposable copy, metadata reconciliation
populated SQLite from the tracked TOML and backup succeeded. Verification
then reported all five missing binaries. No restore of that bundle followed.

The [synthetic ledger](PERFORMANCE_FIXTURES.tsv) records 55 separate runs.
52 returned 0. A positive library match returned 1, and a plain PE without
forms and a debug directory without its sibling PDB returned 2. A separate
Delphi form decoded successfully. The archive match covered 76 bytes.
The ELF fixture exercised all five C++ views. Local BinSync export wrote
one function. A clean backup restored the metadata digest after a change.

The first synthetic backup after ELF analysis exposed a distinct cache
failure. A valid compact function cache uses MessagePack behind a
`.slim.json` suffix. The backup reader assumed JSON and refused it.
The format-aware validator now checks the binary header and typed rows at
that path, retaining JSON object validation for older caches. With the
original failing inputs, backup, verification and restore all completed
and the metadata and compact cache hashes were unchanged. Tests also
exercise truncated and malformed cache contents.

### Reproduce the observations

Use the configured frozen development environment from the main study.
Each ledger is a record of arguments and measurements, never an executable
script. Review individual commands before replay. Use a disposable detached
clone of Guild at the revision above with its remote removed. Use an empty
home, no service credentials, a private temporary directory, a network
namespace without interfaces and a sibling `../out` directory. Run the
recorded arguments after `.venv/bin/python -m rebrew` with absolute Python
and source paths. Leave the actual downstream project untouched.

- Run one process at a time with hash seed 0, one BLAS/OMP thread, no
  terminal colors and stdin closed. Supply `{}` on stdin for `ops call`.
  Capture stdout and stderr separately. Measure wall time around process
  creation and wait. Use Linux `wait4` user plus system CPU, maximum RSS
  and return status. The ledgers include startup and any enabled checks.
- Use `status --json` output as `.review-status.json` before drawing progress,
  and export coverage before importing history. For the review-only inputs,
  use one rebind row for the first function in `vfs_low.c`, the rename
  arguments from the ledger as a one-line plan, and a unified diff inserting
  a comment just inside that function. The splat example uses
  `tests/fixtures/splat_config/win32_app.yaml` as `.review-splat.yaml`.
- The initial 90 s deadline was extended to 420 s for type contracts and
  reconciliation, with a 3 GiB address space cap. Both initially timed out.
  Reconciliation reported incomplete include closures on retry. Service
  previews used an unreachable loopback endpoint. Rows show the last
  invocation, including corrected inputs. The run moved from overlay storage
  to tmpfs after a host write failure. Resource contention, caches shared
  across commands and changing storage make these one-shot times unsuitable
  for speedup claims.
- Generate the synthetic inputs with
  `.venv/bin/python tests/action_projects.py /path/to/new-directory`.
  Run the recorded commands in numerical order from the directory named
  in the mode column. The first 44 used a 12 s limit. The extra ELF and
  backup checks used separate disposable copies, with a 75 s retry for
  DWARF after a 25 s timeout. Before restore, use
  `rebrew.metadata.functions.save_metadata` to change the sole function
  name on the clean copy and compare the original and restored SHA-256.

## Profiling and decisions

[Guild trial samples](PERFORMANCE_GUILD_TRIALS.json) use a fresh process
per command with warmed sidecars. Pair index zero is warmup. Nine measured
pairs alternate order and check identical output. The comparison rule
requires a shift larger than 5% and the trimmed spread on both sides,
with wall time as a cross-check. Profile separately with
`env -u PYTHONOPTIMIZE python -m cProfile --outfile=run.prof -m rebrew` followed by the same arguments.

- Five source walks in `status --all-targets --json` consumed 0.316 s of
  4.55 s profiled CPU. Reusing one list per directory yielded 2.42 vs
  2.56 s median CPU. Rejected as inconclusive.
- The extra annotations pass took 4.72 s inclusive on a profiled warm
  `data list --json`. Skipping it for terminal summaries yielded 4.40 vs
  1.89 s for `data list --summary`. Rejected. Sample spread was too high
  and the remaining globals pass tolerates unreadable files that the
  skipped pass can reject.
- A BSS iterator with a clipped frontier saved a list slice but had medians
  of 1.78 vs 1.95 s at the largest size. Rejected. The JSON contains
  the patch so that this experiment can be distinguished from shipped code.

## Binary and data scaling

[Samples and CPU profiles](PERFORMANCE_100B.json) compare `470f6e4a9`
against the working sources based on `dd840e64d`. The accepted code is in
`55ee858a4`. Both affected primitives were unchanged between the original
baseline and the previous accepted revision. All samples are CPython 3.15.2
on Linux, standard mode, one pinned worker, nine warm samples per point
with a separate first call and separate heap and CPU profile runs. The
[main study](PERFORMANCE_SCALING.md) describes the clocks, host limits,
noise rule and unavailable hardware counters. Shared-host variability was
large enough to flag a regression on an unchanged path.

| Input | CPU before → after (ms) | Delta (ms) | Ratio | Peak traced heap before → after (MB) |
| --- | ---: | ---: | ---: | ---: |
| 100 MB, first byte differs | 6.675 → 0.040 | −6.635 | 168× | 5.45 → 0.13 |
| 100 MB, last byte differs | 74.771 → 30.959 | −43.812 | 2.42× | 4.19 → 0.13 |
| 10 billion logical data bytes | 227.836 → 70.683 | −157.153 | 3.22× | 26.63 → 12.20 |
| 100 billion logical data bytes | 781.852 → 225.871 | −555.981 | inconclusive | 84.33 → 38.58 |
| 100 billion cache-hot bytes | 2966.406 → 2971.314 | +4.908 | inconclusive | <0.001 → <0.001 |

Binary drift now scans 64 KiB windows and bisects only the first unequal
window. Comparisons remain linear in the worst case and temporary storage
is bounded by the window. Time fell 99.4% for the first-byte case and
58.6% for the last-byte case at 100 MB. A single data section now clips
inside the existing union operation, avoiding an extra sort and a list of
intersections. Sorting remains O(n log n) with O(n) workspace. CPU fell
69.0% at ten billion logical bytes. Multiple sections retain their separate
clipping path.

Sparse layouts start above the 32-bit boundary. For section length n,
stride is floor(sqrt(n)) and width is half the stride rounded down, at
least one. The last size used 316,229 BSS entries or 632,458 data spans
including interior views. The equal-buffer control reused two distinct
128 KiB blocks, plus a tail. The largest point made 762,940 comparisons
per call. The 10 billion control flagged a 35% slowdown and the 10 million
control a speedup. The unchanged equality branch and large spreads make
these unsuitable for attributing a gain or loss to drift localization.

The [repeat trials](PERFORMANCE_GUILD_TRIALS.json) compare `cb83ddd62`
with the code in `68d7466c7` using the same workers on CPU 3. Over nine
warm calls, the 10 billion byte control took 319.2 vs 342.4 ms median CPU
(inconclusive). At 100 billion logical data bytes the repeat took 749.4 vs
211.8 ms (−537.6 ms, −71.7%, 3.54×). This pair cleared the noise rule.
Both data pairs reduced peak traced memory. Keep the first pair's
inconclusive timing when estimating the uncertainty.

## Type contract audits

The [contract samples and profiles](PERFORMANCE_CONTRACTS.json) expand a
shared header into independent translation units. At 100,000 declarations,
100 source files each include 1,000 prototypes. Most of the old duplicate
index held names with no corresponding declaration in the C file. The
audit now selects candidate names per complete unit, keeps all claims for
each selected name and reuses linkage groups for static symbols. It also
releases parse trees before constructing the report. The full site list
still takes linear space. Duplicate checking scans the sites and sorts
only candidate keys, taking O(n + k log k) for n sites and k such keys
apart from sorting the findings.

| Expanded declarations | Peak traced bytes before | After | Reduction |
| ---: | ---: | ---: | ---: |
| 10,000 | 11,124,139 | 6,532,844 | 41.3% |
| 100,000 | 112,134,268 | 62,415,384 | 44.3% |

At the largest size, worker peak RSS fell from 164,128 to 107,432 KiB.
The nine warm CPU samples had medians of 2,412 and 958 ms with ranges
of 1,633–4,393 and 712–1,703 ms. Timing was inconclusive. The change
was accepted for the reduction in working memory.

For the [Guild output checks](PERFORMANCE_GUILD_TRIALS.json), run
`rebrew --no-input types contracts --json --target NAME` in the same
scratch directory before and after, draining stdout into SHA-256 in
bounded chunks. The baseline was `cb83ddd62` and the candidate included
the `68d7466c7` changes. Both builds returned 1 with findings, identical
byte counts and identical digests for each target.

| Target | Address space cap | Output bytes | CPU seconds before → after | Peak RSS KiB before → after |
| --- | ---: | ---: | ---: | ---: |
| server.dll | 3 GiB | 11,387,010 | 7.28 → 8.46 | 385,844 → 384,628 |
| Europa1400Gold_TL.exe | 7 GiB | 1,912,513,288 | 161.08 → 124.44 | 7,075,352 → 7,038,232 |

These are single end-to-end checks. A complete report retains the findings
and a serialized document, so the lower peak inside the audit barely
changes overall RSS. Producing a document this large under 3 GiB remains
unverified. Streaming would need to preserve JSON fallback handling and
avoid emitting partial results on an encoding failure.

## Large JSON writes

A second pass on the same Guild report isolated an extra allocation on
stdout. After serialization succeeds, the CLI now writes large documents
to standard piped UTF-8 or ASCII streams in chunks of 262,144 characters.
The JSON encoder escapes non-ASCII characters. Splitting the ASCII text
bounds transient encoding storage without bypassing newline translation
or changing the fallback for sets, surrogate escapes or non-finite numbers.
Other encodings, custom writers and terminals keep their previous path.
Serialization itself still needs space proportional to the output.

The [write study](PERFORMANCE_JSON.json) uses the same 7 GiB limit,
target, command and digest check as the preceding Guild run. Peak RSS
fell from 7,038,232 to 5,175,140 KiB (−1,863,092 KiB, −26.5%). The
1,912,513,288 output bytes, SHA-256 and exit code were unchanged. The
timing of this single comparison includes machine load and pipe drainage.

The synthetic worker writes a list of ASCII strings up to 100 bytes each
through a real text wrapper to a counting sink. It checks the complete
encoded length including the trailing newline. At 100 million payload
bytes, peak traced memory fell from 206.00 to 116.92 MB (−43.2%). Worker
RSS fell from 232,344 to 132,336 KiB. Median CPU was 440.1 vs 443.7 ms
over nine calls, inconclusive. The apparent slowdown at 100 bytes
(55.8 vs 151.5 µs) occurred below the chunk threshold. Alternating nine
fresh pairs of workers at that size produced medians of 62.0 vs 57.0 µs
across the worker medians, also inconclusive. Accept for memory only.

The raw candidate label refers to local base `f87513911`, the same Git
tree as `1a18322da`. The output implementation is in `c0937f9aa`. Reproduce
the synthetic study on CPU 2 with the command below.

## Reproduce the scaling studies

Use a clean checkout containing the benchmark tools and the frozen
environment described in the main study. Substitute a permitted idle CPU
for 3 if necessary. The original local bases `84d75b3b0` and `21e06df49`
in the raw data have identical Git trees to `dd840e64d` and `55ee858a4`
respectively. The commands below benchmark the accepted code. The rejected
BSS experiment is recorded separately in the first JSON file.

```sh
mkdir -p build
base=$(mktemp -d)
git archive 470f6e4a9 src | tar -xC "$base"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision 470f6e4a9 --cases early late data bss hot >build/repeat.json
prev=$(mktemp -d)
git archive 55ee858a4 src | tar -xC "$prev"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$prev" \
  --revision 55ee858a4 --cases contracts >build/repeat-contracts.json
output_base=$(mktemp -d)
git archive 68d7466c7 src | tar -xC "$output_base"
taskset -c 2 .venv/bin/python tools/bench_scaling.py --base "$output_base" \
  --revision 68d7466c7 --cases json >build/repeat-json.json
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_JSON.json build/performance-json.html
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_100B.json build/performance-100b.html
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_CONTRACTS.json build/performance-contracts.html
.venv/bin/python tools/plot_actions.py docs/PERFORMANCE_ACTIONS.tsv docs/PERFORMANCE_FIXTURES.tsv \
  --output build/performance-actions.html
```

The offline charts include warm and first-call times, memory measurements,
system counters and profile comparisons. Size limits are explicit in
`tools/bench_scaling.py`. Missing decades have no measured value. The
contract runs stop at 100,000 expanded declarations and the binary runs
at 100 MB per image to bound worker memory and runtime.

## Contract report memory after the JSON write change

The [follow-up samples](PERFORMANCE_CONTRACT_MEMORY.json) use the same
Guild checkout and standard Python build. A separate instrumented audit
of the default target counted 4,183,827 declaration sites and 583,763
site references in findings. Peak RSS grew from 1,818,588 KiB after
building findings to 3,787,052 KiB after materializing the report.

| Revision | Change | Peak RSS (KiB) | Address space limit |
| --- | --- | ---: | ---: |
| `07646d930` | Previous piped JSON implementation | 5,169,824 | 6 GiB |
| `e4a53bfcf` | Reuse site dictionaries | 4,002,812 | 6 GiB |
| `6ed898328` | Retain fewer parse trees and resolve in place | 3,823,344 | 4 GiB |

All three single runs of `types contracts --json` on Europa1400Gold_TL.exe
returned 1 with the same SHA-256 over 1,912,513,288 bytes. Peak RSS fell
by 1,346,480 KiB (26.0%). Repeating the baseline and final runs under
the same 6 GiB limit reproduced the digest and memory reduction
(5,170,668 to 3,824,192 KiB). On server.dll, three alternating pairs against
the original baseline returned identical bytes. Median peak RSS changed
little, from 383,264 to 382,548 KiB. These are memory and correctness
checks. The shared host and limited repetitions do not establish a CPU
speedup. Neither the report schema nor its serialized size changed.

1. CPython shares the field names of instance dictionaries. Passing those
   dictionaries to the report after the audit saves a separate table per
   site. Findings still get independent copies. Plain declarations at
   100,000 sites went from 62.42 to 27.18 MB peak traced heap (−56.5%).
2. Only files containing `typedef` retain parse trees for resolution.
   A single value per name and translation unit records agreement.
   Conflicting or uncertain aliases stay unresolved. Resolving in place
   avoids a second list of all sites. With 100,000 expanded declarations
   using typedefs, traced peak fell from 63.50 to 27.36 MB (−56.9%)
   relative to step 1. The report still needs linear space.

The benchmark uses 100 translation units at the largest point, each
including a shared header of 1,000 prototypes. The `aliases` case
gives each prototype its own integer typedef. Both cases retain the
100,000 declaration cap. Each sample set has nine warm calls. An apparent
slowdown at 100 plain declarations in step 2 (12.7 vs 34.2 ms CPU)
did not repeat. Five fresh worker pairs, alternating which version ran
first, gave medians of 9.06 vs 9.02 ms across worker medians. The
1,000-declaration repeat was also inconclusive.

To compare both changes together, run the following from this revision.
For the recorded separate steps, first compare the `contracts` worker
at `e4a53bfcf` against `07646d930` (labeled `rows` in the chart), then
use `e4a53bfcf` as the base for both cases. The Guild commands and
digest procedure are under [Type contract audits](#type-contract-audits).

```sh
mkdir -p build
base=$(mktemp -d)
git archive 07646d930 src | tar -xC "$base"
taskset -c 2 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision 07646d930 --cases aliases contracts >build/contract-memory.json
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_CONTRACT_MEMORY.json build/contract-memory.html
```

See [binary probe and declaration grouping bounds](PERFORMANCE_BOUNDS.md)
for the follow-up proofs, operation counts and measurements.

The [sparse workload study](PERFORMANCE_SPARSE.md) extends the 100 billion
byte cases to inventory retirement and intersecting coverage ranges.

See [nested coverage, inventory merges and embedded data](PERFORMANCE_INTERVALS.md)
for the bounds on repeated lookups, history scans and overlapping claims.
