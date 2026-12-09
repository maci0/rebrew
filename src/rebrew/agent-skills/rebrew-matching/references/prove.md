# Prove (symbolic equivalence): details

Classify the structural diffs blocking EXACT/RELOC before proving. The proof
engine requires x86-32 and the `[prove]` extra (angr). Single-function mode
accepts NEAR_MATCHING/SIZE_MISMATCH from metadata or a current verify cache,
or a STUB with nonempty BLOCKER or nonzero BLOCKER_DELTA. `--all` selects
stored NEAR_MATCHING/SIZE_MISMATCH candidates with known sizes.

```bash
rebrew diagnose near src/<target>/<file>.c --json    # classify: register/equivalent/reloc/structural
rebrew diagnose near src/<target>/<file>.c --fix-blocker
rebrew diagnose near --all --fix-blocker --json
rebrew diagnose near src/<target>/<file>.c --explain-defs --json
rebrew prove src/<target>/<file>.c --json
rebrew prove src/<target>/<file>.c --dry-run --json
rebrew prove src/<target>/<file>.c --timeout 120 --json
rebrew prove src/<target>/<file>.c --loop-bound 50
rebrew prove my_func --start-offset 0 --end-offset 48   # report slice agreement without promoting STATUS
rebrew prove --all --json                                 # batch proof
rebrew prove my_func --check-edx --json
rebrew prove my_func --suggest-watch --json
rebrew prove my_func --watch-va 0x10123456 --json
```

Try proof after `REGISTER (N% of delta)`. For a loop with "no terminal states",
retry with `--loop-bound 50 --timeout 120`. `rebrew prove --all` excludes
`--start-offset` and `--end-offset`. `--ceiling` and `--max-delta` require
`--all` and exclude each other. `rebrew prove src/<target>/<file>.c --watch`
rejects `--json`. Single-function mode resolves the file/symbol against
metadata. Routine byte-match selection is `rebrew-workflow` (`rebrew todo`).

`rebrew diagnose near --json` → `categories` + `verdict`. Invalid relocs surface as `structural`.
`--fix-blocker` writes each verdict as BLOCKER (including suggested GA mutations).

Rebrew runs both x86 functions on shared symbolic inputs placed by the C
calling convention; Z3 compares selected returns and watched memory across
modeled return paths. Timeouts, loop cutoffs, unresolved exits, execution
errors and unsupported signatures block promotion. An unmodeled import returns
a fresh value per call and side; inspect the import if that value affects the
result. A reloc call to a stdcall `_Name@N` symbol returns one value shared by
the two functions' paired calls when their N bytes of stack arguments are
equal and so is the memory each function stored that the callee could read:
every store outside the stack, plus the live frame when an argument may point
into it (an input pointer counts) or memory outside the stack was stored to.
Two calls passing the same buffer address with different contents get
different values, as does a call after a store with unboundable targets. Any
other reloc call returns a fresh value per call, like an import.

Integer returns compare AL, AX, EAX or EDX:EAX according to width.
`long long` / `__int64` / `int64_t` / `uint64_t` use EDX:EAX.
`--check-edx` forces EDX; return types derived from the C signature auto-enable it.
Void functions skip return-register comparison and require at least one watched
address through `--watch-va` or `prove_constraints.watched_vas`.

If `rebrew prove` fails to import angr, install the extra in the environment
running Rebrew when dependency setup is authorized; otherwise report the
requirement and continue work that needs no proving. Reinstall from Rebrew's
original source, copying the pin the error prints (a bare `rebrew[prove]`
resolves the latest release, not your build). Downloaded wheel:
`rebrew[prove] @ /path/to/rebrew-<version>-py3-none-any.whl`. Use an editable
checkout only with explicit tooling-development opt-in:
`uv tool install --reinstall --editable '<path-to-rebrew>[prove]'`.

`--suggest-watch` shows observed global writes and unresolved destinations
without changing status. Pass the function's relevant globals to `--watch-va`
(bare addresses are hexadecimal; `0x` optional), fewer than ten, and persist
them in `prove_constraints.watched_vas`. Proofs cover the modeled inputs,
calls and observations, including supplied argument constraints; unseeded
memory and registers start at zero.
