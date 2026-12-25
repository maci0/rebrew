# AGENTS.md: layout/

Model of where MSVC 6 CL and LINK place code and data, comparison with the native image, and the plan and merge of source units that give the native layout.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `c_syntax.conditionals`, `c_syntax.parser`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.toolchain`, `config`, `data.layout`, `data.ownership`, `errors`, `formats.binary_loader`, `formats.binary_model`, `metadata.anchors`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `source.c_rename`, `source.layout`, `source.rehoming`, `utils`. Enforced in `tools/check_layering.py`.

## Contracts

- `predict`, `check` and `solve` never link and never write project files.
- Equal inputs give equal output: no result depends on set order, the hash seed or the number of jobs.
- `objects.py` reads COFF tables with NumPy instead of LIEF: a link has thousands of objects and every symbol is needed at once.
- A new placement rule needs a compile or a native image as evidence and a case in `tests/test_layout_model.py`.
- `apply` writes sources and rows of all targets in one `coordinated_transaction`: a failure or an edit in the meantime changes nothing. Several units give the result of one command for each.
