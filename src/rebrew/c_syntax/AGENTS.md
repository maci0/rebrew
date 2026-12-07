# AGENTS.md: c_syntax/

C AST parsing, conditionals, cast rewriting, struct recovery, and type metadata.

## Modules

| Module | Role |
|--------|------|
| `cast_rewrite.py` | Rewrite raw `(T *) 0xVA` casts and declare the globals that replace them. |
| `conditionals.py` | Structural views of conditional C brace fragments that preserve original source coordinates. |
| `fixup.py` | Compilability fixup for raw decompiler output (DecBench-style). |
| `float_const.py` | Find floating-point constants referenced from code. |
| `name_decomp.py` | Apply known struct names to decompiler output. |
| `operand_rewrite.py` | Locate raw address operands in parser spans for source rewrites. |
| `parser.py` | Shared tree-sitter C parsing utilities. |
| `pseudo_c.py` | Rewrite decompiler pseudo-C into tokens a C89 compiler accepts. |
| `readability.py` | Evidence-backed findings on changed C source lines (library; CLI in `source.readability_cli`). |
| `signature_parser.py` | Extract function signatures from C source via tree-sitter. |
| `struct_parser.py` | Extract struct/typedef definitions from C source via tree-sitter. |
| `struct_recover.py` | Recover struct definitions from decompiler output. |
| `symbolize.py` / `symbolize_cli.py` | Rewrite raw data addresses in a C source to the globals the reference relocates (library / CLI). |
| `type_metadata.py` | Stable type identities with target-specific compiler and native layout evidence. |
| `types.py` | Shared parsed C type model (structs, sizes, alignment). |
| `types_cli.py` | Manage type identities, check struct layouts and apply types to signatures. |
| `vtordisp.py` | Find multiple-inheritance thunk (vtordisp) functions. |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `config`, `data.ownership`, `decompiler`, `errors`, `formats.binary_loader`, `formats.import_table`, `formats.relocations`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.storage`, `source.contracts`, `source.discovery`, `source.rename_ops`, `utils`, `verify.hash`, `workspace.config`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library modules stay free of CLI `app`/`main_entry` imports (root rule; `tools/check_layering.py`).
