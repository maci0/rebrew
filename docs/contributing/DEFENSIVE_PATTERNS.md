# Defensive patterns

Check before editing lifecycle, subprocess, container staging, or cache keys.

## Symlinks do not survive the container mount

Absolute symlinks in a bind-mounted workdir resolve against the container
filesystem; a host-only target fails `[ -f ]` and the wrapper reports "no
readable source file". The batch tree walk skips symlinks and copies regular
files with `shutil.copyfile`. Unlink an existing overlay destination before
`write_bytes` so a symlink cannot redirect the write into the source tree.

## One bad file must not void the batch

CL compiles each TU independently; returning `({}, err)` on nonzero exit
discards healthy siblings' objects. Collect emitted objects before reporting
the error so the caller can retry missing files individually.
See [ADR 021](../adr/021-batch-compiles.md).

## Dicts keyed by path silently drop shared files

Several functions can share one `.c` file; `staged[path] = entry` keeps only
the last entry, so the rest get no objects. Map path → *list* of entries and
fan out.

## Cache keys must match on both paths

The batch keys each file on its own flags, the single-file path on its
resolved flags. Differing inputs (unioned `/I` dirs, `extra_include_dirs`)
stop the paths reusing each other's entries. Check both callers of
`_cache_key_for` when adding a key input.

## Lazy imports must not break mocks or narrowing

Use module-level `lazy import lief` when the dependency is first needed after
module load. In tests, patch the binding the caller reads. Check LIEF's
`parse` or `at` result for `None` before dereferencing.

## Silent `continue` hides whole groups

A grouping loop with bare `continue` on `< 2 members` / `spec is None` can
drop 250 files without a log line. Log each group skip at debug level with
the group key and counts.

## Test the real entry path

A module's app tested alone misses registration in `app/builtins.py` (the
`residue` module worked before the umbrella exposed it). Test the mounted
command through `rebrew <cmd>` and follow the
[registration guide](ADDING_A_COMMAND.md#2-registration).
`test_docs_hygiene.py::test_every_component_main_has_callback_decorator`
checks module wiring; [`TestMountedHelp`](../../tests/test_cli_surfaces.py)
exercises the composed CLI. See the single-executable rule in
[CLI conventions](../../AGENTS.md#cli-conventions).

## Uncommitted work poisons `git add -A` releases

A `git add -A` release commit swept 7 unrelated files (version docs, dep
floors, another feature's `db.py`) under a batch-perf message. Stage
releases by path; review `git diff --cached` before committing.
