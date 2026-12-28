# Verify / lint / interchange (progress tools)

## Core

```bash
rebrew doctor                                # toolchain/config health (run first on breakage)
rebrew verify --summary                      # summary table with match %
rebrew verify --json                         # every function in the selected target; cache reused unless --no-cache
rebrew verify --jobs 8 --output report.json  # parallel compile, save report
rebrew verify --compare --json               # regressions vs last baseline
rebrew verify --watch                        # re-verify on file change; terminal only, rejects JSON output
rebrew verify --no-cache --json              # recheck without saved verdicts; compiled objects may be reused
rebrew verify --json --graded                # include graded_similarity, graded, and instruction counts (recompares every function)
rebrew test --all --json --graded            # same graded fields from `rebrew test --all`
rebrew lint src/<target>/<file>.c            # lint one file (files are POSITIONAL)
rebrew lint --json                           # annotation correctness
rebrew lint --fix                            # drop W029-redundant cflags, backfill known SECTION metadata (W016)
rebrew lint --fix --dry-run
rebrew lint --summary
rebrew lint --quiet                          # errors only
rebrew orphans list                          # find orphaned rows using source and inventory evidence
rebrew orphans prune --dry-run               # preview prune while holding back earned results
rebrew verify --prune-orphans --dry-run      # preview the same prune inside a verify pass
rebrew verify --prune-orphans                # prune inside a verify pass (same guards as orphans prune)
rebrew orphans drop 0x<VA> --dry-run         # preview one VA's block (functions + data)
rebrew orphans drop 0x<VA>                   # can delete a bound row. Apply only with explicit authorization, as there is no undo.
rebrew types check                           # struct layouts vs decompiler evidence
rebrew types apply <file> --param N --type T
rebrew verify --data --built build/<target>
rebrew verify --whole-binary --built build/<target>
rebrew verify --text --built build/<target>
rebrew build check-text-placement --built build/<target>
rebrew build check-data-placement --built build/<target>
rebrew build check-data-placement --operands --built build/<target>  # matched code reading other data in the link
```

`rebrew verify` checks eligible function bindings in the selected scope, reusing cached
results; `--no-cache` bypasses saved verdicts but may reuse compiled objects.
It syncs STATUS (SKIP kept, PROVEN replaced by the byte result).
EXACT/RELOC clears BLOCKER unless the source still has `__asm`, `_asm`, or `__emit`
(kept; lint W020). Exit 1 if any function fails; `passed` counts only EXACT/RELOC.

`rebrew verify --text --built <raw-image> --raw-link` promotes RELOC
functions whose bytes match at their reference VAs; `--raw-link` acknowledges
the raw image. The configured `raw_link` is acknowledged automatically,
including as `--built`. `text.linked.kept_reloc` explains
skipped promotions. Reverify after relinking.

`rebrew lint` exits 1 on errors. Record link-only file purposes with
`rebrew source register <file> --support "<reason>"` (stored in
`rebrew-functions.toml` under `[source.files]`).

Orphan checks also report missing support files. `rebrew orphans prune` holds back `EXACT`,
`RELOC`, `PROVEN`, and `VERIFIED` data unless `--include-matched`.
Automatic pruning preserves history-bearing rows.

`verify --data` and `verify --whole-binary` inspect existing images without a
function scan, compiler runner, or function cache/baseline writes. `--functions`
combines checks; `--text` and explicit source scopes keep
function verification. JSON reports `functions_checked` separately.

`verify --data` writes data verdicts only for an acknowledged raw link.
For a PE with a layout package, `rebrew build residue <raw-image> --json`
compares whole-file equality before and after postlink; inspect `.data` in
each fixer's `section_changes` to trace reference-supplied data.

Select experimental unshare with `rebrew verify --experimental-unshare` or
`[compiler] execution_backend = "unshare"`. Ordinary invocations use a
disposable sandbox; `rebrew build warm-sessions` reuses Wine sessions
within one build. Prerequisites, backend selection, and isolation limits: [toolchain guide](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md#experimental-unshare-backend).

For a shared source, `rebrew test FILE --source-targets --json` or
`rebrew verify FILE --source-targets --json` preflights exact bindings and runs
only eligible targets, with explicit skip reasons. FILE must be an existing
current-directory-relative or absolute path, even with `verify --root`.
Malformed target inputs fail independently; a wholly unbound scope fails.
`test` gives each function of a failed compile a `COMPILE_ERROR` row under its
target's `result`, and exits 2.
Use `--all-targets` to make an absent binding an error.

## Coverage / interchange

```bash
rebrew status --all-targets --json > status.json
rebrew coverage progress-svg status.json --mode summary --output progress.svg
rebrew coverage export --output snapshots/  # optional portable snapshots for offline use
rebrew export symbols --output symbol_addrs.csv
rebrew export context --output ctx.c
rebrew coverage report --decomp-dev report.json
rebrew export decompme <file>.c --dry-run   # payload summary, no upload
rebrew export decompme <file>.c --publish   # confirm: uploads the function + context to decomp.me; prints claim URL
```

`--mode map` gives an address-ordered function map (also reads live inventory); `--mode data` gives
stored data verification. `--date` gives a saved snapshot a repeatable label.

`decompme` uploads the function body, its context, and the target object bytes
to a third-party site (default `https://decomp.me`; override with `--api` or
`REBREW_DECOMPME_API`). `--dry-run` shows the payload and uploads
nothing. Uploading needs `--publish` (non-interactive consent) or
terminal confirmation, else it refuses. Run it only with explicit
user consent for that upload.

`rebrew binary score --built build/<target> --json` reports same-offset byte
agreement with the reference, whole file and per section. `informative` counts
only positions with a non-zero reference byte, so zero padding cannot
inflate it. A high score still leaves placement to `verify --data` and section
structure to `verify --whole-binary`.
`rebrew verify --compare` diffs against the selected baseline (`.rebrew/verify_baseline.toml`
or its per-target file under `.rebrew/targets/`); a missing baseline skips the
diff and warns. A full plain run can advance the baseline. `--compare`
exits 1 on regression and preserves the baseline; a scoped run leaves the
whole-project baseline alone.

Local dashboards read canonical project metadata, inventory and binaries directly.
Run `rebrew coverage serve` inside the project; no `db_dir` setting or prerequisite
export exists. Optional portable snapshots come from
`rebrew coverage export --output snapshots/`; serve them with
`rebrew coverage serve --snapshots snapshots/`. Comparison writers append transitions to
`STATUS_HISTORY` atomically; generic field setters cannot edit it, and automatic
source cleanup preserves identities carrying it. Before retiring older
exports, preview `rebrew coverage import-history --snapshots db/ --dry-run`,
then repeat without `--dry-run`. Keep inventory JSON if configured there.
Ordinary edit stamps, external origins and verification evidence stay separate
canonical facts; deleting derived views never deletes them.

## Library origin and the build provider

`LIBRARY` records origin, not how the bytes are supplied.

- Built from source: the row's `file` is a project `.c` (including a vendored
  body outside `reversed_dir`), or `rebrew library bind-source` names one.
  Verify compiles and compares it; those verdicts stay out of the game
  progress count.
- Statically linked: a unique native symbol in a configured external archive
  appears in the raw link map; the header declaration is not compiled.
- Unresolved: a declaration with neither. A name, VA, or archive name
  alone is not a provider.

When both a source identity and a map entry exist, the source wins.
`--skip-libraries` drops every library-origin row, source-built and statically linked.
A header without a source binding is skipped as a declaration. Never count an
identified-only header's default EXACT as a source verification.

Bind a header to source with
`rebrew library bind-source 0x<VA> references/library/file.c --symbol _native`;
the writer records source and native symbol. Sources may live outside
`reversed_dir`.
