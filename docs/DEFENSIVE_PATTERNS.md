# Defensive patterns

Read these rules before writing lifecycle, subprocess, container-staging,
or cache-key code.

## Symlinks do not survive the container mount

Absolute symlinks inside a bind-mounted workdir resolve against the
container's filesystem. When the target exists only on the host, `[ -f ]`
fails and the wrapper reports "no readable source file". The batch tree
walk skips symlinks and copies regular files with `shutil.copyfile`.
Unlink an existing overlay destination before `write_bytes` so a symlink
cannot redirect the write into the source tree.

## One bad file must not void the batch

CL compiles each TU independently, so siblings of a broken file still
emit objects, but a batch helper returning `({}, err)` on nonzero exit
throws all of them away. Collect what was emitted first, then report the
error. The caller falls back per file for the rest. See
[ADR 021](adr/021-batch-compiles.md).

## Dicts keyed by path silently drop shared files

Several functions can share one `.c` file. A `staged[path] = entry` map
keeps only the last entry per path; the rest never get objects. Map
path → *list* of entries and fan out.

## Cache keys must match on both paths

The batch keys each file on its own flags. The single-file path keys it on
its resolved flags. Differing inputs, such as unioned `/I` dirs or
`extra_include_dirs`, prevent the two paths from reusing each other's
entries for that file. Check both callers of `_cache_key_for` when adding
a key input.

## Lazy imports must not break mocks or narrowing

Use module-level `lazy import lief` when the dependency is first needed
after module load. In tests, patch the binding the caller reads.
Check the result of LIEF's `parse` or `at` for `None` before dereferencing it.

## Silent `continue` hides whole groups

A grouping loop with bare `continue` on `< 2 members` / `spec is None`
can drop 250 files without a log line. Log each group skip at debug level
with the group key and counts.

## Test the real entry path

Testing a module's app alone misses registration in `app/builtins.py`.
For example, the `residue` module worked before the umbrella exposed it.
Test the mounted command through `rebrew <cmd>` and follow the
[registration guide](ADDING_A_COMMAND.md#2-registration).
`test_docs_hygiene.py::test_every_component_main_has_callback_decorator`
checks module wiring. [`TestMountedHelp`](../tests/test_cli_surfaces.py)
exercises the composed CLI. See the single-executable rule in
[CLI conventions](../AGENTS.md#cli-conventions).

## Uncommitted work poisons `git add -A` releases

A release commit made with `git add -A` swept 7 unrelated files (version
docs, dep floors, another feature's `db.py`) under a batch-perf message.
Stage by path for releases; review `git diff --cached` before committing.
