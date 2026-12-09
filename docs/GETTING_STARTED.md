# Getting started

Rebrew compiles C with the selected profile and compares it with the original
bytes, one function at a time. `test`/`verify` record STATUS in metadata;
the CLI owns `rebrew-functions.toml`/`rebrew-data.toml` — never write STATUS
in C. See [metadata ownership](METADATA.md).

## Prerequisites

Install Rebrew per the [README](../README.md#quick-start) (Rust and container
runtime requirements there). `rizin` adds function analysis for PE/ELF/Mach-O;
NE/MZ use Rebrew's 16-bit passes. Optional `diec` identifies the compiler.
See [compiler detection](TOOLCHAIN.md#toolchain-detection-doctor-alignment-check).

### Windows

On Windows AMD64, use CPython 3.15 or later. Install from a release wheel as
shown in the README, or use a pinned source install in PowerShell.

```powershell
uv tool install --python 3.15 git+https://github.com/maci0/rebrew.git@v6.120.0
rebrew --version
```

Run analysis commands such as `rebrew binary functions` and project commands such
as `rebrew status` directly. A local compiler overlay can launch a compatible
Windows executable from its declared `host_path`. Use WSL2 for the packaged
Linux-container compiler profiles or configure a remote Recompile service.
Supervised ops require a Linux worker. See [compile backends](TOOLCHAIN.md#compile-backends).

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
builds a function inventory, generates stubs for unmatched functions it can
document, and summarizes discovered/documented counts. Pass
`--toolchain <profile>` if you know the compiler. See
[onboarding](ONBOARDING.md) for manual setup and discovery errors.

### 3. Check the project's health

```bash
rebrew doctor
```

Check the compiler profile and image before matching. If `intake` selected
`msvc-8.0`, try `rebrew toolchain pull msvc-8.0`. If no prebuilt image exists,
use `rebrew toolchain build msvc-8.0` with the
[toolchain source checkout and required media](TOOLCHAIN.md). Then re-run
`rebrew doctor`.

### 4. Review project status

```bash
rebrew status
rebrew todo
```

`status` reports file agreement, accounted executable bytes, and stored data
verdicts (separate denominators). `todo` ranks by tier, affected bytes, then
`roi_score`; address setup first, then work the queue in order.
See [status and queue accounting](CLI.md#rebrew-status).

### 5. Check library attribution

Preview library attribution before writing C.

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

Open the source path from `rebrew todo`. If absent, run `rebrew skeleton` with
the function's virtual address (VA) and open the reported path. Use the
disassembly to replace the stub with C. Substitute your function's address
and path.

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
