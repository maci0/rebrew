# AGENTS.md: data/

Global and static data analysis, layout convergence, BSS calibration, ownership attribution, and data metadata verification.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.sections`, `buildsys.layout_meta`, `c_syntax.cast_rewrite`, `c_syntax.parser`, `c_syntax.types`, `catalog`, `cli`, `config`, `errors`, `fact_cache`, `formats.archives`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.import_table`, `formats.ne_loader`, `formats.pe_headers`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `object_evidence`, `present`, `source.c_rename`, `source.discovery`, `status_style`, `utils`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- Attributing storage, consolidating headers, or recording backing allocations follows the [global ownership rules](../agent-skills/rebrew-data-analysis/references/global-ownership.md).
