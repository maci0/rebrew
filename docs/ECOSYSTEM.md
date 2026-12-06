# Rebrew Ecosystem

Rebrew and [Resembl](https://github.com/maci0/resembl) are open source.
These integration boundaries apply to contributors and tool authors.

For Rebrew's own modules and data flow, see
[ARCHITECTURE.md](ARCHITECTURE.md).

## Component map

```mermaid
flowchart LR
    PRJ["Project binary + C sources + metadata"] --> RB["Rebrew: compile and compare"]
    IMG["Configured compiler container"] --> RB
    RES["Resembl scoring core"] --> RB
    RB --> OUT["Comparison results + coverage documents"]
    RB <-->|"state directory"| BS["BinSync-aware tools"]
    RB -->|"recompiled sources"| RC["reccmp comparison workflow"]
```

## Components

### rebrew: the core workbench (this repo)

Rebrew compiles C source with a configured compiler, compares the result
against a target binary, and records comparison-earned status in managed
metadata. It provides a CLI and Python library for this workflow.

Public outputs include:

- C sources and managed `rebrew-functions.toml` / `rebrew-data.toml` metadata;
- coverage documents described in [COVERAGE_DOCUMENT.md](COVERAGE_DOCUMENT.md);
- comparison results, matching history and generated signatures;
- BinSync state-directory exports for collaboration.

Packaged compiler profiles execute through configured container images.
Image-less native plugin or overlay toolchains execute directly on the host.
See [TOOLCHAIN.md](TOOLCHAIN.md) for setup and image requirements; availability
of a build source or image is separate from Rebrew's source license.

### resembl: assembly similarity search

Standalone CLI/library for finding structurally similar assembly snippets
in a database: normalization lexer (registers → `REG`, immediates → `IMM`),
weighted shingling, MinHash + banded LSH index, and a hybrid
Jaccard + Levenshtein (rapidfuzz) score, plus CFG similarity in `compare`.
Backends: SQLite (default), PostgreSQL, MySQL, DuckDB.

Integration with rebrew is at the package level: the `similarity` dependency
group selects the `resembl` checkout and its optional `code_similarity` helper.
Rebrew's `test` / `verify` do not call that helper; they populate
`CompareResult.similarity` through normalized instruction alignment. Missing
Resembl thus does not leave verification unscored. Verify populates
`diff_lines` only for unmatched functions. resembl has no Rebrew dependency and
keeps its own database.

Boundary with rebrew's own matchers: `resembl` owns the *persisted corpus and
approximate search* case (a snippet library built across projects, near
neighbours, a query that is a fragment of a larger function). rebrew's
`instruction_clones` (`rebrew similarity function --submatch` / `--cluster`) owns the *in-process,
exact, one target* case (where two functions correspond, which functions are
identical after normalization) and keeps no index. Cross-project duplicate
detection belongs on `resembl`; see
[ARCHITECTURE.md](ARCHITECTURE.md#which-similarity-tool) for the full list of
similarity surfaces.

## External interoperability

### reccmp

[reccmp](https://github.com/isledecomp/reccmp) is the binary recompilation
comparison framework from the LEGO Island decomp community: the de-facto
standard toolset for Windows binary-matching decomp projects. It is
an independent project. Rebrew uses dedicated
canonical metadata (functions format 3; data format 2) and optional ADDRESS-only source anchors. It does not read
reccmp marker blocks; a reccmp checkout needs its own compatible identities.

| Boundary | How rebrew interoperates |
|---|---|
| Source identities | Rebrew stores qualified `MODULE.0xVA` rows in managed metadata. Optional ADDRESS comments bind C declarations. Normal reads reject legacy marker blocks. `rebrew source consolidate` migrates reviewed format-2 Rebrew metadata. |
| Related commands | `rebrew build check-exports` = `verexp`, `rebrew diagnose stack` = `stackcmp` (adapted; frames derived from disassembly on both sides instead of a recomp PDB, so it works for MSVC 6.0 whose PDBs `llvm-pdbutil` cannot read), `rebrew lint` = `decomplint`-inspired, `rebrew verify --skip-libraries` = reccmp `--nolib` |
| Match semantics | Verify reports `effective_match` for eligible register-only differences and preserves the byte verdict and percentage. `rebrew diagnose near` reports this shape as `EFFECTIVE`. |
| Adapted modules | The four adaptations from reccmp's MIT-licensed source are pinned-sequence diffing, the jump-swap instruction-equivalence check in `near_analysis`, vtordisp detection, and float-constant detection. See [RECCMP_ADAPTATIONS.md](RECCMP_ADAPTATIONS.md). |
| Recomp build | `rebrew build round-trip` splices matched functions into a reference copy. With `--allow-naked`, `fenced_naked` reports a `count` and the `vas` of functions whose sources a separate recomp build must compile with `-DREBREW_ALLOW_NAKED=1`. |

### BinSync

[BinSync](https://github.com/binsync/binsync) is the decompilation
community's collaboration framework: a shared state format plus plugins for
IDA Pro, Binary Ninja, and Ghidra that synchronize names, prototypes, types,
locals, and comments between analysts and tools. rebrew bridges to it at the
**state directory** level, serializing artifacts with
[declib](https://github.com/binsync/declib) (BinSync's artifact layer, the
`binsync` extra):

- `rebrew binsync init <state-dir>` creates `binsync/__root__` and a user
  branch. Use `push` and `pull` to exchange Git-backed state with collaborators
  and `summary` to preview both directions.
- `rebrew binsync export <outdir>` and `rebrew binsync import <state-dir>`
  exchange local state files directly. `rebrew binsync diff <state-dir>`
  reports divergence for read-only review and CI.
- `rebrew binsync overlay <state-dir>` transfers fields between related
  targets by structural match. Stack offsets stay unchanged, and comment
  addresses shift with the matched function.

BinSync is the *team/tool* boundary, complementary to the Ghidra structural
bridge (`rebrew sync create-functions`, `bookmarks` and `pull-data`; ReVa MCP,
or ghidra-cli for the first two): anything BinSync-aware can consume rebrew's
exports and feed renames back, while the Ghidra bridge stays interactive.
Full details: [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md).

### Interop flows

```mermaid
flowchart LR
    subgraph RBS["Rebrew project"]
        ANN["source bindings + metadata<br/>(rebrew-functions.toml,<br/>rebrew-data.toml)"]
        SRC["C source trees"]
        CAT["catalog + coverage data"]
    end

    subgraph BS["BinSync collaboration loop"]
        EXP["rebrew binsync export"]
        IMP["rebrew binsync import"]
        DIFF["rebrew binsync diff<br/>(CI gate)"]
        STATE[("BinSync state directory")]
        DEC["BinSync-aware decompilers<br/>IDA · Binary Ninja · Ghidra"]
    end

    subgraph RC["reccmp interop loop"]
        CMPTOOL["reccmp tooling<br/>verexp · stackcmp · decomplint"]
        RECOMP["reccmp recomp build"]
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
    SRC --> RECOMP --> CMPTOOL
```

Compiler runtimes and external tools are documented in
[TOOLCHAIN.md](TOOLCHAIN.md).

## Public boundary contracts

| Boundary | Contract |
|---|---|
| Compiler execution | Configured container image and compiler inputs; see [TOOLCHAIN.md](TOOLCHAIN.md) |
| Coverage | Rebrew's [coverage document format](COVERAGE_DOCUMENT.md) |
| Similarity | Resembl's scoring core, independent of its database stack |
| Collaboration | BinSync state-directory artifacts |
| Comparison | Recompiled sources and comparison outputs. reccmp identities remain separate. |

## Further reading

- [ARCHITECTURE.md](ARCHITECTURE.md): Rebrew's internal module map and compile loop
- [architecture.drawio](architecture.drawio): public integration and Rebrew data-flow diagrams
- [TOOLCHAIN.md](TOOLCHAIN.md): compiler configuration and image requirements
- [COVERAGE_DOCUMENT.md](COVERAGE_DOCUMENT.md): coverage document format
- [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md): BinSync state-directory bridge
- [Resembl](https://github.com/maci0/resembl): assembly similarity search
