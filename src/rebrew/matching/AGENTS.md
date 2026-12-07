# AGENTS.md: matching/

Matching CLI orchestration, flag sweeps, GA search, LLM seeding, round-trip checks, and proving.

## Modules

| Module | Role |
|--------|------|
| `batch.py` | Batch stub and near-miss discovery and source updates. |
| `cli.py` | Command orchestration for single-function and batch matching. |
| `climb.py` | Deterministic single-statement hill-climb over one function body. |
| `ga.py` | Genetic-algorithm matching engine. |
| `llm_seed.py` | Optional language-model generation of GA seeds. |
| `probe.py` | Measure one function after editing its source. |
| `prove.py` | Symbolic equivalence prover. |
| `prove_coverage.py` | Track address coverage across symbolic execution paths. |
| `prove_simprocs.py` | Win32 SimProcedure models for the prover. |
| `prove_writes.py` | Track symbolic memory writes and global ranges for `rebrew prove --suggest-watch`. |
| `qual_sweep.py` | Sweep declaration qualifiers and types for one function. |
| `round_trip.py` | `rebrew build round-trip` splices matched function bytes into a PE or ELF reference copy. |
| `run.py` | Batch GA and flag-sweep run drivers. |
| `semantics.py` | Shared effective-match classification. |
| `solutions_db.py` | Query the GA solutions database and run history. |
| `sweep.py` | Build-parameter resolution and toolchain and flag sweeps. |

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `binary.sections`, `c_syntax.parser`, `call_progress`, `catalog`, `cli`, `compare.alignment`, `compare.coff_reloc`, `compare.near_analysis`, `compiler`, `compiler.cache`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `config`, `decompiler`, `errors`, `flag_data`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `formats.pe_headers`, `limits`, `matcher`, `matcher.core`, `matcher.mutator`, `matcher.parsers`, `matcher.scoring`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `present`, `source.c_rename`, `source.discovery`, `source.rename_ops`, `status_style`, `utils`, `verify.cache`, `verify.hash`, `workspace.config`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library modules stay free of CLI `app`/`main_entry` imports (root rule; `tools/check_layering.py`); command modules (`cli.py`, `prove.py`) own the apps.
