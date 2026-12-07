# AGENTS.md: library/

Static library identification, FLIRT signatures/patterns, CRT matching, and vendored inspection.

## Modules

| Module | Role |
|--------|------|
| `cli.py` | Base `rebrew library` app, `rebrew-libraries.toml` overrides, and `headers`, `bind-source`, `adopt`, and `review-native`. |
| `crt_match.py` | CRT source cross-reference matcher. |
| `flirt.py` | Run FLIRT signature matching against functions in the target binary. |
| `gen_flirt_pat.py` | Generate FLIRT .pat files from COFF .lib and ELF .a archives. |
| `identify.py` | Combined library-identification pass. |
| `inspect.py` | `rebrew library inspect` lists what each member of a COFF archive defines, references, and allocates. |
| `match.py` | Implementation of `rebrew library match`. |
| `presence.py` | Find one COFF object's functions in a reference binary. |
| `vendor.py` | Reproduce vendored source trees from pinned pristine files and ordered patches. |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `c_syntax.parser`, `catalog`, `catalog.loaders`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.toolchain`, `compiler.toolchain_paths`, `config`, `data.layout`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.coff`, `formats.import_table`, `metadata.binding_history`, `metadata.bindings`, `metadata.functions`, `metadata.storage`, `naming`, `native_review`, `source.binding`, `source.discovery`, `source.rename_ops`, `toolchain_detect`, `utils`, `workspace.config`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library modules stay free of CLI `app`/`main_entry` imports (root rule; `tools/check_layering.py`).
