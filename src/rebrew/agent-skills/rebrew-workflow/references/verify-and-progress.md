# Verify / lint / interchange (progress tools)

## Core

```bash
rebrew doctor                           # toolchain/config health (run first on breakage)
rebrew verify --summary                 # summary table with match %
rebrew verify --json                    # every function in the selected target; cache reused unless --no-cache
rebrew verify --jobs 8 --output report.json       # parallel compile, save report
rebrew verify --compare --json          # regressions vs last baseline
rebrew verify --watch                   # re-verify on file change; terminal only, rejects JSON output
rebrew verify --no-cache --json         # recheck without saved verdicts; compiled objects may be reused
rebrew lint src/<target>/<file>.c       # lint one file (files are POSITIONAL)
rebrew lint --json                      # annotation correctness
rebrew lint --fix                       # drop W029-redundant cflags, backfill known SECTION metadata (W016)
rebrew lint --fix --dry-run
rebrew lint --summary
rebrew lint --quiet                     # errors only
rebrew orphans list # find orphaned rows using source and inventory evidence
rebrew orphans prune --dry-run # preview prune while holding back earned results
rebrew verify --prune-orphans --dry-run # preview the same prune inside a verify pass
rebrew verify --prune-orphans           # deletes orphan blocks; --dry-run / --no-promote only counts
rebrew orphans drop 0x<VA> --dry-run # preview one VA's block (functions + data)
rebrew orphans drop 0x<VA> # can delete a bound row. Apply only with explicit authorization, as there is no undo.
rebrew types check # struct layouts vs decompiler evidence
rebrew types apply <file> --param N --type T
rebrew verify --data --built build/<target>
rebrew verify --whole-binary --built build/<target>
rebrew verify --text --built build/<target>
rebrew build check-text-placement --built build/<target>
rebrew build check-data-placement --built build/<target>
```

`rebrew verify` checks eligible function bindings in the selected scope and reuses cached
results. `--no-cache` bypasses saved verification results; compiled objects
may still be reused.
It syncs STATUS (SKIP preserved, PROVEN replaced by the byte result).
EXACT/RELOC clears BLOCKER unless the source still has `__asm`, `_asm`, or `__emit`
(kept; lint W020). Exit 1 if any function fails. `passed` counts EXACT/RELOC only.

Run `rebrew verify --text --built <raw-image> --raw-link` to promote RELOC
functions whose bytes match at their reference VAs. `--raw-link` acknowledges
the raw image. The configured `raw_link` is acknowledged automatically when
used, including when passed as `--built`. `text.linked.kept_reloc` explains
skipped promotions. Reverify after relinking.

`rebrew lint` exits 1 on errors. Record link-only file purposes with
`rebrew source register <file> --support "<reason>"`; the purpose lives in
`rebrew-functions.toml` under `[source.files]`.

Orphan checks also report missing support files. Prune holds back `EXACT`,
`RELOC`, `PROVEN`, and `VERIFIED` data unless `--include-matched` is passed
to `rebrew orphans prune`. Automatic pruning preserves history-bearing rows.

`verify --data` and `verify --whole-binary` inspect existing images without a
function scan, compiler runner, or function cache/baseline writes. Add
`--functions` for combined checks; `--text` and explicit source scopes retain
function verification. JSON reports `functions_checked` separately.

`verify --data` writes data verdicts only for an acknowledged raw link.
For a PE with a layout package, use `rebrew build residue <raw-image> --json`
to compare whole-file equality before and after postlink. Inspect `.data` in
each fixer's `section_changes` to trace reference-supplied data.

Select experimental unshare with `rebrew verify --experimental-unshare` or
set `[compiler] execution_backend = "unshare"`. Ordinary invocations use a
disposable sandbox. Use `rebrew build warm-sessions` to reuse Wine sessions
during one build. See the [toolchain guide](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md#experimental-unshare-backend)
for prerequisites, backend selection, and isolation limits.

For a shared source, `rebrew test FILE --source-targets --json` or
`rebrew verify FILE --source-targets --json` preflights exact bindings and runs
only eligible targets, with explicit skip reasons. FILE must be an existing
current-directory-relative or absolute path, including with `verify --root`.
Malformed target inputs fail independently; an entirely unbound scope fails.
Use `--all-targets` when an absent binding should itself be an error.

## Coverage / interchange

```bash
rebrew status --all-targets --json > status.json
rebrew coverage progress-svg status.json --mode summary --output progress.svg
rebrew coverage export --output snapshots/                          # optional portable snapshots for offline use
rebrew export symbols --output symbol_addrs.csv
rebrew export context --output ctx.c
rebrew coverage report --decomp-dev report.json
rebrew export decompme <file>.c --dry-run     # payload summary, no upload
rebrew export decompme <file>.c --publish     # confirm: uploads the function + context to decomp.me; prints claim URL
```

Use `--mode map` for an address-ordered function map or `--mode data` for
stored data verification. Map mode also reads live inventory. Use `--date`
to give a saved snapshot a repeatable label.

`decompme` uploads the function body, its context, and the target object bytes
to a third-party site (default `https://decomp.me`, override with `--api` or
`REBREW_DECOMPME_API`). `--dry-run` first shows the payload and uploads
nothing. The upload itself needs `--publish` (non-interactive consent) or a
terminal confirmation; without either it refuses. Run it only with explicit
user consent for that upload.

`rebrew binary score --built build/<target> --json` reports same-offset byte
agreement with the reference, whole file and per section. `informative` counts
only positions where the reference byte is non-zero, so zero padding cannot
inflate it. A high score still leaves placement to `verify --data` and section
structure to `verify --whole-binary`.
`rebrew verify --compare` diffs against the selected baseline (`.rebrew/verify_baseline.toml`
or its per-target file under `.rebrew/targets/`). A missing baseline skips the
diff and warns. A full plain run can advance the baseline. A failed `--compare`
exits 1 on regression and preserves the baseline, and a scoped run leaves the
whole-project baseline alone.

Local dashboards read canonical project metadata, inventory and binaries directly.
Run `rebrew coverage serve` (or `recoverage serve` inside a Recoverage
checkout) inside the project; there is no `db_dir` setting or prerequisite
export. Optional portable snapshots are generated
with `rebrew coverage export --output snapshots/`; serve them with
`rebrew coverage serve --snapshots snapshots/` or set
`RECOVERAGE_SNAPSHOTS` for Recoverage. Comparison writers append transitions to
`STATUS_HISTORY` atomically. Generic field setters cannot edit it, and automatic
source cleanup preserves identities carrying this history. Preview and run
`rebrew coverage import-history --snapshots db/ --dry-run` before retiring older
exports, then repeat without `--dry-run`. Keep inventory JSON if configured there.
Ordinary edit stamps, external origins and verification evidence remain separate
canonical facts; deleting derived views never deletes them.

## Library origin and the build provider

`LIBRARY` records origin. It does not choose how the bytes are supplied.

- Built from source: the row's `file` is a project `.c`, including a vendored
  body outside `reversed_dir`, or `rebrew library bind-source` names one.
  Verify compiles and compares it. Those verdicts stay out of the game
  progress count.
- Statically linked: a unique native symbol in a configured external archive
  appears in the raw link map. The header declaration is not compiled.
- Unresolved: a declaration with neither. A name, a VA, or an archive name
  alone is not a provider.

When a source identity and a map entry both exist, the source wins.
`--skip-libraries` drops every library-origin row, source-built and statically linked.
A header with no source binding is skipped as a declaration. Never count an
identified-only header's default EXACT as a source verification.

Bind a header to source with
`rebrew library bind-source 0x<VA> references/library/file.c --symbol _native`.
The writer records the source and native symbol. Sources may live outside
`reversed_dir`.
