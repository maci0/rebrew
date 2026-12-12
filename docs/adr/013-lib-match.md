# ADR-013: Byte-level library detection against linked archives

- **Status**: Amended by [ADR-028](028-cli-domains-and-explicit-operations.md);
  stock-archive currency is a SHA-256 digest sidecar, not the md5 check
  recorded below (see Decision)
- **Date**: 2026-09

> [ADR 028](028-cli-domains-and-explicit-operations.md) moved the command to
> `rebrew library match`. [ADR 030](030-address-only-source.md) moved
> inline source provenance into metadata.

## Context

Reversed sources can contain statically linked library code (CRT, zlib, runtime). The linker supplies those bytes anyway, so reversing them is wasted effort, yet the work gets committed, counted as coverage, and "improved" for weeks before anyone notices. One MSVC6 project carried all 68 of its reversed CRT functions this way.

Existing detectors do not settle it:

- **`rebrew library scan-signatures`** matches short byte signatures against prebuilt `.pat` files. Signatures from a different library build miss real matches, and short patterns cannot cover every function. On that project FLIRT found 9 of the 68 CRT functions, still 9 of 68 after regenerating from the exact `LIBCMT.LIB`.
- **`rebrew library crt-match`** compares against reference *source*, which exists only for the CRT/zlib families.
- **Name-based** checks are useless: a decompiler names library code `fcn_XXXX` like anything else.

Comparing each whole function body from the target byte for byte against the archive the project links would have caught all 68. A `.lib`/`.a` member's relocation slots are zero-filled, so "identical outside those slots" is exactly what a linked-in object looks like.

## Decision

Add `rebrew library match`, which:

- takes one or more `--lib PATH` archives (`.lib`/`.a`);
- can instead (or also) take `--stock-lib NAME`, a stock archive the project toolchain ships, extracted from the profile's image into `.scratch/` on first use. The cached copy is refused when its SHA-256 differs from the digest recorded under the current image id (at acceptance an md5 sidecar check; the digest is now SHA-256, keyed by image id, in-image `Lib` path and archive name), so a hand-edited archive (objects stripped to make a link succeed) or one extracted from a previous image under the same tag cannot quietly redefine "library code". The image tag and in-image `Lib` path both come from the toolchain registry, so a service pack that moves its tree cannot leave the check pointing at an absent directory;
- can index objects built from a source-vendored subtree: a library vendored as source (built from a `references/` tree) ships no `.LIB`, so its objects come from the build database (`build/compile_commands.json`, `--compile-commands`), not a glob, which would also pick up stale objects;
- indexes every code symbol, **including COFF storage-class-3 (static) symbols**: MSVC marks CRT helpers such as `_initterm` and `_parse_cmdline` static, so an external-only index reports them absent, the wrong answer to "should I reverse this?";
- compares each reversed function's bytes (from the target binary) against every indexed body, treating the body's recorded relocation offsets as don't-care;
- requires each candidate to be at least half fixed bytes, so a mostly-relocation body (a pointer table such as `__sys_errlist`) cannot trivially "match";
- supports `--va` for a single-function verdict before starting work. At acceptance a library body could match a prefix of the read window without a recorded SIZE, since the window could run into the next function; the current check requires a native extent from inventory or metadata and compares the complete extent. `--allow FILE` names VAs known to be library code but kept for link reasons; `--json` emits structured matches. Exit 0 = clean, 1 = a reversed function matches a library, 2 = config/library error, so it works as a pre-commit or CI gate.

Archive parsing reuses `gen_flirt_pat.parse_archive` / `parse_coff_obj`; no third parser. Archives come from explicit `--lib` or `--stock-lib`, otherwise from `targets.<name>.external_libs` (path specs as `--lib`, bare archive names as `--stock-lib`). With neither archive flag, an existing `build/compile_commands.json` supplies vendored objects by default. `--compile-commands` selects an explicit build database in either case. The command errors when the resulting archive and object set is empty.

## Consequences

- Detection no longer depends on signature coverage or reference-source availability: given the archive, a matching function is found.
- `library scan-signatures` and `library crt-match` stay useful for *naming* matches and `// SOURCE:` annotation; `library match` is the byte-level arbiter when a miss leaves the question open.
- Archive indexing costs one load per `.lib`, amortised across all VAs in a scan; single-`--va` checks pay the same one-time index.
- The toolchain image is the source of truth for a stock archive and its `Lib` path; both derive from the registry rather than a hardcoded path, the failure this replaced.
- The static-symbol requirement is load-bearing: an index built only from the archive symbol index silently misses MSVC's static CRT helpers, the exact failure this command prevents.
