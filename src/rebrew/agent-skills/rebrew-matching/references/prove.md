# Prove (symbolic equivalence): details

Use for structural diffs blocking EXACT/RELOC. Single-function mode accepts
NEAR_MATCHING/SIZE_MISMATCH or a STUB with nonempty BLOCKER or nonzero
BLOCKER_DELTA. Classify first, then prove.

```bash
rebrew diagnose near src/<target>/<file>.c --json    # classify: register/equivalent/reloc/structural
rebrew diagnose near src/<target>/<file>.c --fix-blocker
rebrew diagnose near --all --fix-blocker --json
rebrew diagnose near src/<target>/<file>.c --explain-defs --json
rebrew prove src/<target>/<file>.c --json
rebrew prove src/<target>/<file>.c --dry-run --json
rebrew prove src/<target>/<file>.c --timeout 120 --json
rebrew prove src/<target>/<file>.c --loop-bound 50
rebrew prove my_func --start-offset 0 --end-offset 48   # prove a slice
rebrew prove --all --json                                 # batch proof
rebrew prove my_func --check-edx --json
rebrew prove my_func --suggest-watch --json
rebrew prove my_func --watch-va 0x10123456 --json
```

A `REGISTER (N% of delta)` diagnosis suggests trying proof on the selected
function. If a loop yields "no terminal states", retry with
`--loop-bound 50 --timeout 120`. Batch mode (`rebrew prove --all`) excludes
`--start-offset` and `--end-offset`. `--ceiling` and `--max-delta` require
`--all` and exclude each other. `rebrew prove src/<target>/<file>.c --watch`
rejects `--json`. Selection rules are in `rebrew-workflow`.

`rebrew diagnose near --json` → `categories` + `verdict`. Invalid relocs surface as `structural`.
`--fix-blocker` writes each verdict as BLOCKER (including suggested GA mutations).

Rebrew runs both x86 functions with shared symbolic inputs placed by the C
calling convention. Z3 compares selected returns and watched memory across
modeled return paths. Timeouts, loop cutoffs, unresolved exits, execution
errors and unsupported signatures prevent promotion. An unmodeled import
returns a fresh value on each call and side; inspect the import if that value
affects the result.

Integer returns compare AL, AX, EAX or EDX:EAX according to width.
`long long` / `__int64` / `int64_t` / `uint64_t` use EDX:EAX.
`--check-edx` forces EDX; return types derived from the C signature auto-enable it.
Void functions skip return-register comparison and require at least one watched
address through `--watch-va` or `prove_constraints.watched_vas`.

Requirements: an eligible function and the `[prove]` extra (angr). `--all` selects
only stored NEAR_MATCHING/SIZE_MISMATCH candidates with known sizes. A current
verify-cache NEAR_MATCHING/SIZE_MISMATCH also satisfies the single-function gate.
If `rebrew prove` fails to import angr, the extra must be installed in the environment running
Rebrew. Install it when dependency setup is authorized; otherwise report this
requirement and continue work that does not need proving:
`uv tool install --reinstall 'rebrew[prove]'`
From a checkout, install the extra into that same tool environment:
`uv tool install --reinstall --editable '<path-to-rebrew>[prove]'`.

Use `--suggest-watch` to inspect observed global writes and unresolved
destinations without changing status. Choose the globals relevant to the
function, then pass their addresses to `--watch-va`. Bare addresses are
hexadecimal; `0x` is optional. Keep fewer than ten watches. Persist them in
`prove_constraints.watched_vas`. Proofs cover only the modeled inputs, calls
and observations.

Unseeded memory and registers start at zero. A proof covers those initial values and the supplied argument constraints.
