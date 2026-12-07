# AGENTS.md: data/

Global and static data analysis, layout convergence, BSS calibration, ownership attribution, and data metadata verification.

## Modules

| Module | Role |
|--------|------|
| `cli.py` | `rebrew data` command group for inventory, metadata edits, operand inspection, and layout repairs |
| `scan.py` | Global/data section scanner and role/name cover caches |
| `layout.py` | TU `.data`/`.bss` layout auditing and padding convergence |
| `annotate.py` | Emit canonical `extern` declarations and data annotations |
| `ownership.py` | Archive-member and link-map global storage ownership attribution |
| `pair.py` | Pairs and reconciles data definitions across targets (library) |
| `pair_cli.py` | `rebrew data pair` command surface over `pair.py` |
| `placement.py` | Recover private data placement from selected COFF objects and the raw link for `rebrew verify --data` |
| `render.py` | Render data tables and summaries |
| `verify.py` | `rebrew verify --data` compares initialized data bytes against the target binary |
| `tu_check.py` | Translation-unit data consistency checks |
| `calibrate_bss.py` | `rebrew build calibrate-bss` calibrates `.bss` layout padding offsets |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.sections`, `buildsys.layout_meta`, `c_syntax.cast_rewrite`, `c_syntax.parser`, `c_syntax.types`, `catalog`, `cli`, `config`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.coff`, `formats.ne_loader`, `formats.pe_headers`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `object_evidence`, `present`, `source.discovery`, `source.rename_ops`, `status_style`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Follow the [global ownership rules](../agent-skills/rebrew-data-analysis/references/global-ownership.md) when attributing storage, consolidating headers, or recording backing allocations.
