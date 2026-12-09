# Global ownership and users

Use when consolidating headers, tracing globals across files, separating CRT/game data, or repairing inventory gaps.

## Owners, declarations, and users

A definition allocates storage and owns it. An `extern` declaration lets a translation unit refer to it; declaration sites and the functions using the symbol are separate facts. A DATA/GLOBAL annotation identifies an address, not an owner. Many users are normal; multiple definitions of one externally linked symbol are a defect unless a documented linker mechanism selects exactly one.

Ask per object:

1. Where are its bytes defined: one game translation unit or a stock library member?
2. Which header supplies the canonical type and address declaration?
3. Which translation units reference it, and which only redeclare it?

## Game storage, CRT storage, and views

Keep game declarations in game/subsystem headers and CRT declarations in one CRT header, all `extern`. Keep initialized game constants with their subsystem. Address ranges and `.data`/`.rdata`/`.bss` describe physical placement; they do not make game floats or VFS strings CRT data. Application allocator state is game storage even when its names resemble the CRT heap.

With the CRT fully linked, remove obsolete reconstructed CRT definitions after checking the build uses stock library storage; keep declarations and annotations for analysis. Never add tentative definitions to make extern-only inventory entries look owned, copy runtime bytes into game source, patch a `.lib`, or hide duplicates with `/FORCE:MULTIPLE`. A justified local displacement records the exact symbols/member and reference evidence.

For an interior address, record the backing allocation and offset: a 32-bit pointer field at `table + 0x54` is a four-byte view into the table. Use the target's pointer width for pointer views and record the full backing extent. Historical symbol spellings may stay for a demonstrated compiler-order constraint, but must have no independent storage and be documented as views. Data verification needs complete extents; a matching prefix proves only the prefix.

Section-span annotations describe unknown bytes or alignment, not independently owned objects; keep them separate from canonical game and CRT headers. Before emitting padding for a gap, check existing spans, complete array bounds, stock objects, and the PE zero-filled virtual tail.

## Consolidate headers

Replace redundant externs with an include of the canonical header, preserving C types, array bounds, constness, and calling conventions. On compilers such as VC6 even an unused declaration can affect codegen: stage the header change and compare known matches. Keep and document a required declaration-order exception rather than allocating a fake symbol.

Header generators and data-label imports group by section and can overwrite a curated split: preview or generate to a temporary path, then reconcile declarations with their logical owners. Update managed metadata through CLI/locked APIs. After consolidation, rerun inventory and lint, reverify affected functions, and compare the raw link/import table if definitions or link inputs changed. Distinguish an unknown source owner from a library owner established by map/archive evidence.

## Record ownership

`rebrew data list` separates source `defined_in` from `library_owners`. Library evidence defaults to the MSVC map beside configured `raw_link`; `--link-map` selects another. Library owners name the archive member and actual link symbol, with map hash and linked VA. Resolve `<common>` only from a unique definition in an already-cached configured archive member the map independently selected. An undefined zero-valued COFF reference, an unselected archive definition, or a DLL import slot is not a static library storage owner. If several selected members supply COMMON storage, leave the provider unresolved. Never match descriptive aliases to a library just because their reference VA coincides with a map VA.

Record verified relationships with `rebrew data set --storage-kind 0xVA=KIND` (`object`, `alias`, `literal`, `span`, or `import`), `--backing 0xVA=GLOBAL`, and `--link-symbol 0xVA=SYMBOL`. A backing view inherits its object's owner without becoming another definition. Native symbol mappings need reference evidence (a validated library-function relocation or exact compiler literal comparison), never matching addresses alone. Explicit archive symbols still need a unique provider in a selected archive member. PE import slots are linker-owned function pointers in data, not function bodies. Layout spans have no independent storage owner; never add definitions to fill that field. Coverage documents and dashboards share the source/header scan and keep owners, users and declaration sites separate. The coverage-document `files` field lists declaration sites and must never be promoted to ownership.
