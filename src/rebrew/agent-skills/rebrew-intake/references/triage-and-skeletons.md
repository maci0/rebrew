# Triage, compilation units, first skeletons

Detail for intake steps 5-8. The core loop (doctor, FLIRT, coverage, initial
triage) stays in SKILL.md; load this when assessing scope or generating
first skeletons. Skeleton flags, batch exclusions, `--decomp-body`
validation, and the decompiled-body caution: `rebrew-workflow` SS2
([§2](../../rebrew-workflow/SKILL.md#2-generate-skeleton)).

## 5. Infer compilation units

```bash
rebrew source graph --cu-map --json            # cluster functions into inferred translation units
```

Gap analysis plus call-graph signals group functions likely compiled from
one source file. `--json` -> `{total_functions, clustered_functions,
total_clusters, clusters, unclustered}`. High-confidence clusters suggest
functions to merge into the same `.c` file.

## 6. Assess scope

From triage output, evaluate total functions and size distribution,
library vs game ratio (FLIRT matches), quick wins (small, leaf, known
library matches), and blockers (large functions, many dependencies).

## 7. Extract disassembly (optional)

```bash
rebrew binary extract list                     # list un-reversed candidates
rebrew binary extract batch 20                 # extract first 20 smallest
```

## 8. Generate first skeletons

Open the file named by the queue if it already exists:

```bash
rebrew todo --json                      # get recommended functions to start
rebrew skeleton --batch 10              # generate 10 skeletons (smallest first)
rebrew skeleton 0x<VA>                  # generate one skeleton by VA
rebrew skeleton 0x<VA> --decomp         # include decompilation in skeleton
rebrew skeleton 0x<VA> --decomp --decompiler ghidra  # via MCP: REBREW_GHIDRA_MCP_ENDPOINT, else localhost:8080
rebrew skeleton 0x<VA> --xrefs          # with caller context from Ghidra
```

`--batch N` picks the N smallest eligible functions (add `--skip-fragments`
to skip mid-function entries on x86-32; `--min-size 10` bounds the batch
from below and `--max-size` bounds it from above when given). `--decomp` needs a
reachable decompiler (`--decompiler`: `auto`, `r2ghidra`, `r2dec`, `ghidra`,
`kuna`, `m2c`, `angr`; `skeleton` defaults to `auto`, standalone
`rebrew decompile` to `kuna`). Select `angr` explicitly with
`rebrew[prove]` installed. For FLIRT-identified library functions, use the
CRT source path configured for the header (`rebrew library crt-match`; run
`rebrew cfg detect-crt show` for the path, do not guess a `toolchain/` tree)
or a project `zlib-1.1.3/` tree.
