# AGENTS.md: data/

Global and static data analysis, layout convergence, BSS calibration, ownership attribution, and data metadata verification.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.sections`, `buildsys.layout_meta`, `c_syntax.cast_rewrite`, `c_syntax.parser`, `c_syntax.types`, `catalog`, `cli`, `config`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.coff`, `formats.ne_loader`, `formats.pe_headers`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `object_evidence`, `present`, `source.discovery`, `source.rename_ops`, `status_style`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Follow the [global ownership rules](../agent-skills/rebrew-data-analysis/references/global-ownership.md) when attributing storage, consolidating headers, or recording backing allocations.
