# Rebrew Architecture

Rebrew binds C to native functions, compiles with the selected profile, and
compares output with the target binary. The verifier records byte verdicts,
and comparison scores guide candidate search.

## Ecosystem

See [ecosystem integrations](ECOSYSTEM.md) for public interfaces and Resembl
integration. Open [architecture.drawio](architecture.drawio) in diagrams.net
for compile, matching, configuration, and metadata flows.

## High-level data flow

```mermaid
flowchart LR
    subgraph Sources
        C[".c source files<br/>optional ADDRESS anchors"]
        TOML["rebrew-project.toml<br/>targets, compiler, paths"]
        META["Function and data stores<br/>identities, state, provenance"]
    end

    C --> ANNOT["metadata/bindings.py<br/>read_source_bindings"]
    META --> FACADE["metadata/functions.py<br/>store, merge_into_binding"]
    TOML --> CFG["config/project.py<br/>ProjectConfig"]

    ANNOT --> MERGED["SourceBinding"]
    FACADE --> MERGED

    CFG --> TOOLCHAIN["compiler/toolchain.py<br/>profile registry and execution backends"]
    RT["Configured compiler build source<br/>REBREW_TOOLCHAINS_DIR"] --> IMG[("docker images<br/>rebrew/msvc:6.0-win32 …")]
    TOOLCHAIN --> COMPILE["compiler/compile.py<br/>compile_and_compare"]
    IMG --> COMPILE

    BIN["Target binary"] --> LOAD["formats/binary_loader.py<br/>load_binary"]
    MERGED --> COMPILE
    COMPILE --> CMP["CompareResult<br/>matched/status/delta"]
    LOAD --> CMP

    CMP --> STATUS["test / verify<br/>metadata verdict writers"]
    MERGED --> CANDIDATE["matcher/compiler.py<br/>candidate build"]
    CANDIDATE --> DIFF["compare/diff.py<br/>byte + structural scoring"]
    LOAD --> DIFF

    LOAD --> CATALOG["catalog/ (LIEF section/label data)"]
    CATALOG --> COVERAGE["coverage/project.py<br/>load_project_coverage"]
    META --> COVERAGE
    COVERAGE --> DASH["coverage/dashboard.py<br/>read-only web UI"]
    COVERAGE -.-> DB["coverage export<br/>portable coverage-&lt;target&gt;.toml"]

    LOAD --> IMPORTS["formats/import_table.py<br/>PE/ELF/NE imports, PE/ELF stubs"]
    CANDIDATE --> GA["match run<br/>candidate search"]
    GA --> SOL["matcher/solutions.py<br/>solution seeds (same target preferred) + ga_runs.jsonl"]
```

## Module map

Paths below are under `src/rebrew/`.

| Area | Start here |
| --- | --- |
| CLI | `app/main.py` mounts the commands declared in `app/builtins.py`. `app/plugin.py` handles component activation. `cli.py` holds shared options, output, and exit codes. |
| Configuration and sources | `workspace/` resolves the project root and target. `config/` builds `ProjectConfig`. `source/` discovers source files, resolves metadata paths, audits contracts, and handles merge/split/rename workflows. |
| Binary analysis | `formats/` parses binaries, objects, and archives. `binary/` handles disassembly, CFG construction, discovery, and PE/PDB/NE inspection. `c_syntax/` parses and rewrites C ASTs, casts, structs, and types. `decompiler.py` selects a decompiler. |
| Metadata | `metadata/bindings.py` joins source addresses and stored identities. `metadata/functions.py` and `metadata/data.py` own domain fields and writes. `metadata/storage.py` selects TOML, SQLite, or PostgreSQL. `metadata/replication.py` coordinates replicas. |
| Compilation | `compiler/toolchain.py` resolves profiles and images. `compiler/compile.py` compiles, extracts, and compares. `compiler/cache.py` owns object cache keys. `compiler/recompile_client.py` handles the remote backend. `toolchain_cli/` is the `rebrew toolchain` CLI; `toolchain_detect/` holds heuristic compiler/CRT detection signals. |
| Matching and diagnosis | `matcher/` implements scoring, flag sweeps, mutations, and history; `matching/` orchestrates sweeps, GA, LLM seeding, and symbolic proving (`matching/prove.py`). `compare/` handles relocation-aware diffs (`compare/coff_reloc.py`), near-match analysis, and stack comparisons. `cross_import/` matches functions across targets and imports related source (`rebrew source import-related`). |
| Library identification | `library/` handles FLIRT signatures (`library/flirt.py`), CRT matching (`library/crt_match.py`), library identification (`library/identify.py`), and vendored inspection. |
| Verification and coverage | `verify/` coordinates batch checks and `test` runs. `catalog/` builds the function registry. `coverage/project.py` supplies live views to `coverage/dashboard.py`. Portable export (`coverage/build_db.py`, the `rebrew coverage export` command) uses shared normalizers in `coverage/db.py` (no database) and writes snapshots through `coverage/toml.py`. `doctor/` implements `rebrew doctor` project-health checks. |
| Data and build system | `data/` handles global scanning, layout, ownership, pairing, and verification. `layout/` models MSVC 6 CL and LINK placement, compares objects with the native image, and plans/applies unit merges (`rebrew layout`). `buildsys/` integrates CMake, objdiff, link order, stub/layout generation, and splat. `ops/` implements the backend op worker and wire contracts. |
| Synchronization | `binsync/` owns field exchange, reconciliation, and Git-backed state. `ghidra/` provides the `sync` CLI and live structural operations. |
| Extensions | `registry.py` discovers entry-point plugins. `skills.py` resolves packaged and overlaid skills. Packaged skills live in `agent-skills/`; report Jinja templates live in `templates/report/`. |

For subpackage boundaries, see each subpackage's `AGENTS.md`. For public entry
points and exception types, see the [Python API](PYTHON_API.md).

## Which similarity tool

Choose the tool by the unit you want to compare.

| Question | Command or implementation | What it compares |
| --- | --- | --- |
| Which functions resemble this one? | `rebrew similarity function` | Mnemonic histogram, call and branch counts, and byte size for each candidate in the target (50/15/15/20 when both sizes are known; otherwise 60/20/20). |
| Where do two functions agree? | `rebrew similarity function --submatch` | Ordered runs of matching normalized instructions. Worst-case work is quadratic in the two instruction counts; a pair over 5,000 instructions on either side is refused. |
| Which functions have identical normalized instructions? | `rebrew similarity function --cluster` | Groups of functions in the target whose normalized instruction sequence is identical, largest first (skipped count reported past 4,000 candidates). |
| How similar are two binaries? | `rebrew similarity binary` | For each function in the first binary, its best structural match in the second using size-less weights (60% mnemonic-histogram cosine, 20% call agreement, 20% branch agreement, 0–100); reports the floored byte-weighted mean and the lowest-scoring matches. A function that cannot be read or disassembled refuses the comparison instead of scoring a partial side. |
| How similar are two control-flow graphs? | `binary/cfg_ged.py` (`cfg_similarity`) | Greedy block matching plus Jaccard edge similarity (0–100). |
| How similar are these compiled buffers? | `matcher/scoring.py` (`code_similarity`) | Optional Resembl structural score (0–100) over normalized assembly tokens; byte-identical buffers score 100 without importing Resembl. `score_candidate` in the same module instead scores GA candidates with byte, relocation, mnemonic, and prologue metrics, without Resembl. |
| Which libraries are candidate matches? | `library/identify.py`, `library/crt_match.py`, `library/flirt.py`, `library/match.py` | Compare functions with reference sources, signatures, or archive member bodies. |

For searches across a persistent corpus, see
[Resembl integration](ECOSYSTEM.md#resembl-assembly-similarity-search).

## The compile → compare → STATUS/BLOCKER loop

1. `read_source_bindings()` joins source declarations and optional ADDRESS
   anchors to canonical metadata.
2. `compile_and_compare()` builds the selected source, extracts the function,
   and compares it with the original bytes. It returns a `CompareResult`.
3. Byte-verdict writers (`test`, `verify`, matching intake) persist accepted
   results; `prove` records `PROVEN` through the same writer, replaced by the
   next byte verdict. Blocker commands use the ordinary metadata field writers.

See [compile backends](TOOLCHAIN.md#compile-backends) for execution and
[metadata ownership](METADATA.md#who-owns-which-fact) for the writer contract.

## Metadata routing and provenance

[`metadata/functions.py`](../src/rebrew/metadata/functions.py) owns `METADATA_FIELD_TYPES`,
`METADATA_FIELDS`, and `SYNC_FIELD_RULES`; data-field schemas, the linter, and
integration projections reuse them. Keep field shapes and native sync
permissions there; never copy catalogs into callers.

[METADATA_FORMAT.md](METADATA_FORMAT.md) defines durable identity and field
rules; [METADATA.md](METADATA.md) owns canonical/derived/cache tiers and the
separate ordinary edit stamps, imported origins, and verification evidence.
[BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md) specifies field reconciliation,
manifest freshness, deletion handling, and the per-file atomicity boundary.

Status/todo reuse one accounting frame. Coverage documents and grids are derived
views; their cell/symbol counts do not replace the disjoint byte buckets in
[status accounting](CLI.md#rebrew-status).

## Composition guarantees

The [Cordis guide](contributing/CORDIS.md) owns component lifecycle and API contracts,
the [paper mapping and limits](contributing/CORDIS.md#paper-contracts-and-limits), and
component-author recipes. Its [tutorial](contributing/CORDIS_TUTORIAL.md) demonstrates
dependency-driven activation and provider replacement with executable checks.
Registry publication has its own [snapshot contract](contributing/DEVELOPMENT.md#registry-snapshots).

## Key architectural rules

Project commands resolve settings through the project config; standalone
inspection can take an explicit artifact. Source discovery uses `iter_sources`,
batch metadata binding `iter_source_bindings`. Coverage views read live inputs
or explicitly selected snapshots. See [repository rules](../AGENTS.md)
for import direction, registry publication, and metadata writes.
