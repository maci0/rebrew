# Getting started

Start with one function. Rebrew compiles C with the selected profile and
compares it against the original bytes. `test` and `verify` record STATUS in
metadata. Update `rebrew-functions.toml` and `rebrew-data.toml` through the CLI.
Never write STATUS in C. See [metadata ownership](METADATA.md).

## Prerequisites

Install Rebrew and check the Rust and container runtime requirements in the
[README](../README.md#quick-start). Installing `rizin` adds function analysis
for PE, ELF and Mach-O binaries. Windows NE and DOS MZ binaries use Rebrew's
16-bit discovery passes. The optional `diec` tool helps
identify the compiler. See [compiler detection](TOOLCHAIN.md#toolchain-detection-doctor-alignment-check).

## Walkthrough

### 1. Create a project directory

```bash
mkdir game-decomp
cd game-decomp
```

### 2. Onboard it

```bash
rebrew intake /path/to/game.exe
```

`intake` selects a compiler profile, copies the binary into `original/`,
builds a function inventory, and generates stubs for unmatched functions it can
document. The summary counts discovered and documented functions.
If you know the compiler, pass `--toolchain <profile>`. See
[onboarding](ONBOARDING.md) for manual setup and discovery errors.

### 3. Check the project's health

```bash
rebrew doctor
```

Check the compiler profile and image before attempting a match. For example,
if `intake` selected `msvc-8.0`, try:

```bash
rebrew toolchain pull msvc-8.0
```

If a prebuilt image is unavailable, use `rebrew toolchain build msvc-8.0` with
the [toolchain source checkout and required media](TOOLCHAIN.md). Re-run
`rebrew doctor` after fixing the reported issues.

### 4. Review project status

```bash
rebrew status
rebrew todo
```

`status` reports file agreement, accounted executable bytes, and stored data
verdicts with separate denominators. `todo` ranks actions by priority tier,
affected bytes, then `roi_score`. Address setup items first. For your first
match, pick a small function whose disassembly you understand. See [status and queue accounting](CLI.md#rebrew-status).

### 5. Check library attribution

Preview which functions Rebrew identifies as library code before writing C.

```bash
rebrew library identify --dry-run
```

Run again without `--dry-run` to record the reviewed results. To inspect
signature matches separately, place compatible signatures in `flirt_sigs/`
or configure a shared checkout, then run `rebrew library scan-signatures`.
See the [FLIRT guide](FLIRT_SIGNATURES.md). When you have
the stock archive, use `rebrew library match --lib <archive> --va <VA>` to
compare the function against it. See the [library commands](CLI.md#rebrew-library).

### 6. Match a function

Open the source path from `rebrew todo`. For a function without source, run
`rebrew skeleton` with its virtual address (VA) and open the reported path. Replace the stub
with C based on the disassembly. Substitute your function's address and path.

```bash
rebrew skeleton 0x00401000  # if source is missing
rebrew binary asm show 0x00401000
```

After editing the C, test the match.

```bash
rebrew test src/game/fcn_00401000.c
```

| Result | What to do |
| --- | --- |
| `EXACT` or `RELOC` | Move to the next function. Both count as matched. |
| `NEAR_MATCHING` | Use `rebrew diff <file>` and `rebrew diagnose near <file>` to find byte and instruction differences. |
| `STUB` or `SIZE_MISMATCH` | Recheck the control flow and compare the compiled and original lengths. |
| `COMPILE_ERROR` or `NOT_RUN` | Read the diagnostics. Use `rebrew doctor` to check the configured compiler and runtime. |
| `EXTRACT_ERROR` | Use the diagnostic to check the VA, size, and bound symbol. |

Edit and test again. If the remaining difference looks like a compiler option,
try `rebrew match flags <file>`. To search for source variants, use
`rebrew match run <file>`. See [the full workflow](WORKFLOW.md) and
[match types](MATCH_TYPES.md).

### 7. Verify the target

```bash
rebrew verify
```

`verify` checks eligible source bindings and separately reports the function count from the discovery inventory. `--no-cache` bypasses saved verdicts while allowing compiled-object
reuse. `--compare` checks for regressions against the saved baseline. See [CI examples](CI.md#project--workspace-ci).
