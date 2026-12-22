# AGENTS.md: binsync/

declib BinSync state I/O: the artifact layer a `rebrew binsync` push/pull moves through.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `c_syntax.parser`, `c_syntax.struct_parser`, `c_syntax.types`, `catalog`, `cli`, `compiler.cache`, `compiler.overrides`, `config`, `cross_import`, `data.scan`, `errors`, `fact_cache`, `formats.binary_loader`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `naming`, `source.c_rename`, `source.discovery`, `source.rename_ops`, `utils`, `verify.hash`, `workspace.names`. Enforced in `tools/check_layering.py`.

## Contracts

- **No public names.** `__init__` is a module docstring plus an empty `__all__`; import submodules by name (`rebrew.binsync.export`, …).
- **Shared state operations.** The umbrella delegates export to `export.export_state`
  and pull to `importer.import_from_repo`; summary previews both directions
  and can seed missing peer-baseline fields from values Rebrew already shared.
  Direct `export`/`import` commands expose their own options. Change state behavior in the owning module.
- **Shared state readers.** `importer.py` and `diff.py` read through `state.py`; a new reader extends `state.py`, never opens the dir another way. `export.py` and `importer.py` narrow the `dict[str, object]` from `export_state` / `import_state` through `result_count` / `result_rows` / `result_paths`, never a `cast`.
- **One user, its own branch.** `repo.resolve_user` alone supplies the user Rebrew writes as (`metadata.toml` `user` and branch `binsync/<user>` are one validated name). A real export holds `repo.repo_git_locked` across the post-checkout remote/baseline snapshot, artifact writes, and the optional git commit (checkout runs under that lock for BinSync repos); nothing writes another user's branch, merges against a stale pre-lock tree, or lets a concurrent pull/export tear the tree mid-write. Pull reads peer branches through `repo.peer_snapshot` and `importer.import_from_repo`, each against its own baseline seeded by `state.seed_peer_baseline`.
- **Renames go through `rename_ops`.** Pulled function, global and struct member renames plan and apply through `rebrew.source.rename_ops`; a refused plan is a `skipped_details` row with its reason, never a partial write.
- **State files stay writable.** `serial.write_state_text` writes 0644: BinSync's `State.dump` rewrites them.
- **Git runs only through `git.py`'s `run_git`:** an argv list from `git_argv` (no shell), neutralized repo-local program-executing settings (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `gpg.program`, `protocol.ext.allow`), and a process-group kill on timeout so an `ssh` transport cannot outlive the call. Bypass only with a stated reason. Default `timeout` (`_GIT_TIMEOUT`) suits a local probe; remote calls (`push`, `pull`, `fetch`) pass `GIT_NETWORK_TIMEOUT`.
- **One field schema, one reconciliation policy.** `SYNC_FIELD_RULES` defines
  native field direction/ownership; callers reuse `state.py`'s baseline and freshness
  helpers. Only equal fields advance, after successful writes; previews and failed applications leave reconciled fields intact. Remote removals
  require explicit resolution; push must not silently resurrect them.
- **Canonical source and provenance.** Prototype imports update the C signature
  through `rebrew.c_syntax.parser`; type edits use `rebrew.c_syntax.struct_parser`. No PROTOTYPE comments.
  Accepted function/global fields store origins through the metadata APIs;
  comparison evidence stays private. Batch related fields into one store write;
  atomicity is per file, not multi-file. User contract:
  [BINSYNC_INTEGRATION.md](../../../docs/BINSYNC_INTEGRATION.md).
