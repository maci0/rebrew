# PRD 06: Data Section Analysis

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-12)
- **Owner**: rebrew team

**Feature:** Global Data Inventory & Relocation Hygiene
**Value:** Explain global references, storage ownership, dispatch tables,
and linked layout using the same target configuration as function matching.

## Problem and Users

Reversers must tell a wrong declaration from a wrong data address, complete storage
extent, or misplaced linked object. Agents need reproducible inventories and
previews that preserve identity and provenance. Project leads need
section-level summaries that neither treat extern declarations as owners nor
function matches as proof of data bytes.

## Data Model

`rebrew-data.toml` is a dedicated format-2 managed store. Qualified
`MODULE.0xVA` rows own identity (`file`, `name`, `kind`), type, extent,
section, storage relationships, and verification evidence. Write only via CLI
commands or locked metadata APIs; never hand-edit. Optional ADDRESS comments
bind exactly the next C declaration. No inline state, old blocks, or earlier
data schemas are read.

One source definition or selected linked archive member owns an allocation;
extern declarations and users are reported separately. An interior alias
names its backing allocation; a layout span or import slot is not another
game global. Uncertain ownership stays unresolved. Binary placement alone
does not decide whether data belongs to the game or runtime.

## Functional Requirements (Commands)

| Command | Behavior |
|---|---|
| `rebrew data list` | Combine source declarations, metadata, sections, and raw-link map evidence; list globals and owners. `--conflicts` filters type conflicts; `--summary` prints section counts. |
| `rebrew data resolve ADDRESS` | Report candidate allocation ranges for an address or accessed span. Use `--width` for the access size. |
| `rebrew data status` | Count data identities with meaningful, generated, or missing names. |
| `rebrew data set` | Edit type, name, size, section, file, kind, note, storage kind, backing, or native link symbol through locked writers. Values use repeatable `0xVA=VALUE` options. |
| `rebrew data move OLD_VA NEW_VA` | Re-address one row, refusing an occupied destination; drops the verdict while retaining the `verification` record. |
| `rebrew data pair` | Pair corresponding functions across targets to reconcile their data operand names. |
| `rebrew data audit-literals` | Check compiler-literal operands against a compiled object and the reference binary. |
| `rebrew data mark-literals` | Record compiler literals supported by the link map. |
| `rebrew data dispatch` | Detect plausible function-pointer runs in data sections. `--min-table-len` and `--max-pointer-stride` tune table selection. |
| `rebrew data bss` | Report BSS extents and uncovered gaps. |
| `rebrew data fix-bss` | Generate `bss_padding.c` gap arrays with ADDRESS anchors and dedicated metadata; preserve earlier generated declarations. |
| `rebrew data header` | Generate typed extern declarations from known metadata/declarations without Ghidra. `--output` chooses a path; `--force` permits replacing an existing header. |
| `rebrew data annotate` | Record discovered globals in dedicated metadata; does not insert legacy source markers. |
| `rebrew data layout audit` | Report per-object span/order violations and unresolved or duplicate storage ownership. |
| `rebrew data layout fill` | Emit byte-exact initialized padding and zero-filled BSS padding for established gaps; `--bss-only` limits this to BSS. |
| `rebrew data layout own` | Materialize placeholder globals in their owning source files. `--stub-file` selects the placeholder source. |
| `rebrew data layout fix-ownership` | Move global definitions between source files so each owns a contiguous address run. |
| `rebrew data layout converge` | Insert or adjust leading data pads from measured linked placement. `--rounds` repeats measurement of the same artifact without invoking the build. Rebuild between invocations to measure changed placement. |
| `rebrew build check-data-placement` | Compare `.data` symbol VAs of the current build against the data metadata (`--fields` selects JSON fields). `--operands` checks that matched functions reach the target's variables in the link. |
| `rebrew build check-text-placement` | Compare `.text` function VAs of the current build against metadata addresses (`--fields` selects JSON fields). |

Operations take `--json` for structured output and `--target` for target
selection; write operations take `--dry-run`. Preview ownership moves and
padding/header generation before accepting them. Flags go after the selected
subcommand; see its `-h` or the [data command reference](../CLI.md#rebrew-data).

Data inventory does not verify bytes. After source/layout changes, rebuild,
then run `rebrew verify --data --built PATH --raw-link` with an actual raw
link. Function matches establish no data verdicts. BSS is virtual zero-filled
storage, excluded from initialized-file byte accounting.

## User Stories / Workflows

### Resolve a declaration conflict

1. `rebrew diff src/foo.c --mismatches-only` locates the operand difference.
2. `rebrew data list --conflicts --json` shows canonical declarations.
3. Fix the owning subsystem header, preserving compiler-sensitive order.
4. Test affected functions, rebuild, and verify data against the raw link.

### Investigate a BSS gap

1. `rebrew data bss --json`; establish the complete extent and provenance.
2. Preview `rebrew data fix-bss --dry-run` or the matching layout operation.
3. Accept proven padding, rebuild, and compare placement. A gap alone does not
   justify inventing another allocation or replacement runtime definition.

### Generate declarations offline

1. Preview `rebrew data header --dry-run`.
2. Reconcile generated declarations with game/runtime ownership boundaries.
3. Generate the header and verify functions affected by declaration changes.

### Decode a dispatch table

1. `rebrew data dispatch --json`.
2. Check pointer width, stride, entry count, full extent, and target evidence.
3. Record a backed storage identity and reuse its canonical declaration.

## Success Criteria and Limits

Inventories are deterministic and keep owners, declarations, and users
separate. Repeated generation preserves managed identity without duplicate
definitions. Previews write nothing; errors name the invalid input. Unknown
types and ambiguous archive providers stay unresolved, never guessed.

Dispatch detection is heuristic and can miss sparse or unusual tables. Type
inference still needs evidence. Padding records layout facts, not recovered
semantics. Header generation refuses an existing file unless forced. Live
Ghidra label imports use `rebrew sync pull-data`. See
[PRD 07](07-ghidra-sync.md#structural-operations-reva-mcp).
