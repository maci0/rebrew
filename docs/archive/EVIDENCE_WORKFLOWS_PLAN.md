# Evidence and project workflow implementation plan

> Completed implementation plan. [CLI.md](../CLI.md)
> documents the shipped commands.

Scope: close the remaining evidenced Guild workflow gaps without weakening byte
comparisons, inventing storage owners, trusting library names by default, or
wholesale replacing reviewed inventories. An unchecked item is not a shipped
command.

## Delivery order

- [x] Local project dashboards derive their view directly from canonical
  metadata, binary sections and inventory through shared Rebrew accounting.
  Remove (not rename) the required snapshot-generation step and project `db`
  configuration. Cache derived views with complete input invalidation; keep
  explicit portable/offline snapshot export. Update Recoverage and active
  project callers, preserve historical progress and existing exported
  documents during migration, and keep standalone serving.
- [x] Separate complete decompiler-body validation from GA population limits;
  keep structural/identity checks and report concrete rejection reasons.
- [x] All-target data inventories and explicit source-bound target selection
  for test/verify, with per-target results, skipped reasons and failure isolation.
- [x] Atomic multi-field non-verdict data patches through the locked metadata
  owner, with complete validation, previews and input-change guards.
- [x] Reviewed source-binding retirement/rebinding and selected inventory
  extent repairs, preserving native identities, unrelated rows, existing valid
  counterpart measurements, provenance and historical evidence.
- [x] Audit compiler-literal contents through object sections, typed
  relocations and complete native spans. Allow reviewed native library
  identities only with explicit, binary-bound evidence; keep provider
  attribution separate.
- [x] Audit target-scoped declaration/definition contracts; support reviewed
  canonical-header reconciliation. Distinguish opaque pointer views from
  return, value-width and argument contradictions; enumerate affected source
  contexts.
- [x] Link-aware source-reorganization previews and validation, preserving
  compilation providers and original TU context. Report raw-link/text/data
  consequences and conflicting target orders; object matches alone do not
  prove a safe move.
- [x] Update the current ideas ledger, CLI reference, migration notes, packaged
  skills and agent templates; refresh/check all discovered decomp projects.
- [x] Run focused rejecting-control regressions per capability, then CLI/help,
  metadata, docs/skills, lint/type/layering and full-suite gates; review and
  commit the completed work.

## Acceptance boundaries

Previews never change source, inventory, metadata, verdicts or external state.
Writers validate the complete operation before publishing and reject stale
review inputs. A failed write/build/verification never becomes an earned match.
Literal agreement is distinct from placement; reviewed native identity from
linked archive ownership. Keep unknown/unsupported evidence explicit. Reuse
current AST, object/format, locked writer and report APIs.

Project migrations preserve customized rules and native sources. Generated
coverage exports may move; authoritative metadata changes only through its
owning APIs. Existing experiments and receipt files stay ignored.

## Established checks

These record the Rebrew 4.1.0 candidate, the separately frozen Guild repair
suite and the Recoverage 8.0.0 preparation.

Each capability has focused rejecting controls and a bounded adversarial
review. Source/binding/data controls: stale-input refusal, failed-write
rollback, native/source identity separation, retained history, independent
counterparts. Literal and reviewed-name controls: complete extents, partial
COFF parses, typed operands, ambiguous names, native-selected pools, full input
hashes. Contract/header controls: external SDK protection, parsed-byte races,
conditional/linkage/ABI differences, context-specific typedefs, variadic bodies.
Organization controls: target-order cycles, providers and TU settings, local
storage/helper instances, raw data drift, truncated PE tables, replacement races.

Canonical Rebrew passed 12,252 tests with 36 skips under Slipcover: 89%
coverage against the unchanged 85% floor. The frozen Guild repair suite passed
12,250 tests with 36 skips; the epoch-config fix adds two controls. Release
version, packaging and public-surface controls passed 93 tests with two skips.
All-file hooks, CLI/skill contracts, lint, mypy, dependency audit, fixture
generation, cycle/layer checks and read/write idempotency checks passed.

The Rebrew 4.1.0 candidate passed installed-wheel smoke, independent sdist/wheel
member equality, and reproducible wheel/sdist/SBOM/buildinfo and provenance
checks. Recoverage's clean task-only checkout passed 2,292 backend tests with
one optional skip, strict typing over 38 files and its complete local
build/lint/smoke gates. Its 8.0.0 preparation merges the published 7.0.1 fixes
and preserves released notes. A target-scoped file route supports configured
source/binary roots and explicit portable binary references, with encoding and
containment controls.

The final 46-project guidance refresh/check passed after the last skill
corrections; refresh left custom rules and 19,661 protected
source/config/metadata files unchanged. Two active `db_dir` settings and
obsolete comments were removed earlier; existing exports remain. Guild's 3,033
exported status events were imported idempotently through the metadata owner.
All six installed runtime origins and configured Rebrew/Recoverage dependency
paths resolve to the canonical checkouts. Guild's latest guidance-only commit
is separate from its active reversing changes.

At plan end, canonical main included the optional-root/VA-help, inline-C
provider-history and forced-merge rerun repairs. Rejecting controls cover
shared helpers outside the metadata root, malformed C/headers,
calling-convention-independent void returns, standalone command registration
and existing epoch-timestamp configs. Earlier interrupted/failed runs remain
receipts, not publication evidence.

Publication uses the exact artifacts from green CI on each release commit,
including immutable Recoverage dependency pins and an isolated task-only tree.
Unrelated branding and native reversing work stay outside these changes.

The separately recorded independent already-bound same-name caller-ownership
rename capability remains an open ideas-ledger item; these deliveries neither
weaken ambiguous operand validation nor claim it is implemented.
