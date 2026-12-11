# Rebrew Ecosystem

Integration boundaries of Rebrew and [Resembl](https://github.com/maci0/resembl)
(both open source), for contributors and tool authors. Rebrew's own modules and
data flow: [ARCHITECTURE.md](ARCHITECTURE.md).

## Component map

```mermaid
flowchart LR
    PRJ["Project binary + C sources + metadata"] --> RB["Rebrew: compile and compare"]
    IMG["Configured compiler container"] --> RB
    RES["Resembl scoring core"] --> RB
    RB --> OUT["Comparison results + coverage documents"]
    RB <-->|"state directory"| BS["BinSync-aware tools"]
```

## Components

### rebrew: the core workbench (this repo)

Rebrew (CLI and Python library) compiles C with a configured compiler, compares
the result against a target binary, and records comparison-earned status in
managed metadata. Public outputs:

- C sources and managed `rebrew-functions.toml` / `rebrew-data.toml` metadata;
- coverage documents ([COVERAGE_DOCUMENT.md](COVERAGE_DOCUMENT.md));
- comparison results, matching history, generated signatures;
- BinSync state-directory exports.

Packaged compiler profiles run in configured container images; image-less
native plugin or overlay toolchains run on the host. Setup and image
requirements: [TOOLCHAIN.md](TOOLCHAIN.md). Availability of a build source or
image is separate from Rebrew's source license.

### resembl: assembly similarity search

Standalone CLI/library that finds structurally similar assembly snippets in a
database: normalization lexer (registers → `REG`, immediates → `IMM`), weighted
shingling, MinHash + banded LSH index, hybrid Jaccard + Levenshtein (rapidfuzz)
score, and CFG similarity in `compare`. Backends: SQLite (default),
PostgreSQL, MySQL, DuckDB.

Integration is package-level: the `similarity` dependency group selects the
`resembl` checkout and its optional `code_similarity` helper. Rebrew's `test` /
`verify` do not call that helper; they fill `CompareResult.similarity` (0–100
percent) from normalized instruction alignment, so verification stays scored
without Resembl. Verify fills `diff_lines` only for unmatched functions.
resembl has no Rebrew dependency and keeps its own database.

`resembl` owns the *persisted corpus and approximate search* case (a
cross-project snippet library, near neighbours, a query that is a fragment of a
larger function). rebrew's `instruction_clones` (`rebrew similarity function
--submatch` / `--cluster`) owns the *in-process, exact, one target* case (which
functions correspond, which are identical after normalization) and keeps no
index. Cross-project duplicate detection belongs on `resembl`. All similarity
surfaces: [ARCHITECTURE.md](ARCHITECTURE.md#which-similarity-tool).

## External interoperability

### reccmp

Rebrew reads managed metadata and optional ADDRESS anchors. Reccmp marker
blocks fail lint E024; Rebrew no longer exports the Reccmp CSV. Use
`rebrew source consolidate` for reviewed format-2 Rebrew metadata. Provenance:
[the source adaptations](RECCMP_ADAPTATIONS.md).

### BinSync

[BinSync](https://github.com/binsync/binsync) is the decompilation
community's collaboration framework: a shared state format plus IDA Pro, Binary
Ninja, and Ghidra plugins that sync names, prototypes, types, locals, and
comments between analysts and tools. rebrew bridges at the **state directory**
level, serializing artifacts with [declib](https://github.com/binsync/declib)
(BinSync's artifact layer, the `binsync` extra):

- `rebrew binsync init <state-dir>` creates `binsync/__root__` and a user
  branch; `push` / `pull` exchange Git-backed state with collaborators;
  `summary` previews both directions.
- `rebrew binsync export <outdir>` / `rebrew binsync import <state-dir>`
  exchange local state files directly; `rebrew binsync diff <state-dir>`
  reports divergence for read-only review and CI.
- `rebrew binsync overlay <state-dir>` transfers fields between related
  targets by structural match. Stack offsets stay unchanged; comment addresses
  shift with the matched function.

BinSync is the *team/tool* boundary, complementing the interactive Ghidra
structural bridge (`rebrew sync create-functions`, `bookmarks`, `pull-data`;
ReVa MCP, or ghidra-cli for the first two): any BinSync-aware tool can consume
rebrew's exports and feed renames back. Details:
[BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md).

### Interop flows

```mermaid
flowchart LR
    subgraph RBS["Rebrew project"]
        ANN["source bindings + metadata<br/>(rebrew-functions.toml,<br/>rebrew-data.toml)"]
        CAT["catalog + coverage data"]
    end

    subgraph BS["BinSync collaboration loop"]
        EXP["rebrew binsync export"]
        IMP["rebrew binsync import"]
        DIFF["rebrew binsync diff<br/>(CI gate)"]
        STATE[("BinSync state directory")]
        DEC["BinSync-aware decompilers<br/>IDA · Binary Ninja · Ghidra"]
    end

    ANN --> EXP
    EXP -->|"writes state"| STATE
    STATE -->|"plugins import"| DEC
    DEC -->|"plugins rename"| STATE
    STATE -->|"reads state"| IMP
    IMP --> ANN
    ANN --> DIFF
    CAT --> DIFF
    STATE --> DIFF
```

Compiler runtimes and external tools: [TOOLCHAIN.md](TOOLCHAIN.md).

## Public boundary contracts

| Boundary | Contract |
|---|---|
| Compiler execution | Configured container image and compiler inputs; see [TOOLCHAIN.md](TOOLCHAIN.md) |
| Coverage | Rebrew's [coverage document format](COVERAGE_DOCUMENT.md) |
| Similarity | Resembl's scoring core, independent of its database stack |
| Collaboration | BinSync state-directory artifacts |

## Further reading

- [ARCHITECTURE.md](ARCHITECTURE.md): Rebrew's internal module map and compile loop
- [architecture.drawio](architecture.drawio): public integration and Rebrew data-flow diagrams
- [TOOLCHAIN.md](TOOLCHAIN.md): compiler configuration and image requirements
- [COVERAGE_DOCUMENT.md](COVERAGE_DOCUMENT.md): coverage document format
- [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md): BinSync state-directory bridge
- [Resembl](https://github.com/maci0/resembl): assembly similarity search
