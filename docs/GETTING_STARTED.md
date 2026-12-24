# Getting started

Rebrew compiles C with the selected profile and compares it with the original
bytes, one function at a time. `test`/`verify` record STATUS in metadata; the
CLI owns `rebrew-functions.toml`/`rebrew-data.toml`; never write STATUS in C.
See [metadata ownership](METADATA.md).

## Prerequisites

Install per the [README](../README.md#quick-start) (Rust and container runtime
requirements there). `rizin` adds PE/ELF/Mach-O function analysis; NE/MZ use
Rebrew's 16-bit passes. Optional `diec` identifies the compiler; see
[compiler detection](TOOLCHAIN.md#toolchain-detection-doctor-alignment-check).

### Windows

Windows AMD64 needs CPython 3.15+. Install a release wheel (README) or a
pinned source install in PowerShell:

```powershell
uv tool install --python 3.15 git+https://github.com/maci0/rebrew.git@v6.185.0
rebrew --version
```

Analysis (`rebrew binary functions`) and project commands (`rebrew status`)
run directly. A local compiler overlay can launch a compatible Windows
executable from its declared `host_path`. Packaged Linux-container profiles
need WSL2 or a remote Recompile service; supervised ops need a Linux worker.
See [compile backends](TOOLCHAIN.md#compile-backends).

### Optional tool setup

Install the tools for the commands you plan to use, then run `rebrew doctor`
from your project directory.

| Tool | Setup |
| --- | --- |
| angr and Claripy | Reinstall Rebrew with the [`prove` extra](../README.md#optional-features). It installs both for `rebrew prove`. FLIRT signature scanning uses Rebrew's core `python-flirt` dependency and works in the same environment. |
| Rizin or radare2 | Install [Rizin](https://rizin.re/install/) or [radare2](https://www.radare.org/) and put its executable on PATH. With Rizin, run `rz-pm install rz-ghidra jsdec`. With radare2, follow the [r2ghidra](https://github.com/radareorg/r2ghidra) and [r2dec](https://github.com/wargio/r2dec-js) plugin instructions. Rebrew calls these backends `r2ghidra` and `r2dec` on both hosts. |
| Kuna | Download the CLI for your platform from [Kuna releases](https://github.com/Noelo-Lab/kuna/releases). Extract it and put `kuna` on PATH. See [`KUNA_SPECS`](CONFIG.md#environment-variables) for older builds that need an external SLEIGH spec directory. |
| Ghidra and ReVa | Follow the [Ghidra installation guide](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md). Install the [ReVa extension](https://github.com/cyberkaida/reverse-engineering-assistant) compatible with your Ghidra version, enable its MCP server, and set `REBREW_GHIDRA_MCP_ENDPOINT` to that endpoint. |
| BinSync | Install Rebrew's `binsync` extra and the [BinSync plugin](https://github.com/binsync/binsync) in your decompiler. Point both at the same state directory using the [BinSync setup guide](BINSYNC_INTEGRATION.md). |
| m2c | From a Rebrew source checkout, run `uv sync --locked --group m2c`. For another environment, use the Git revision pinned in the [`m2c` dependency group](../pyproject.toml). Rebrew uses it for supported MIPS, PowerPC, ARM32, and SH2 targets. |
| objconv | Rebrew reads supported OMF objects directly, including Borland 5.0 fixtures. For objects that need conversion, [build objconv](../CONTRIBUTING.md#bootstrap-clean-clone) from [gitGNU/objconv](https://github.com/gitGNU/objconv), then put it on PATH or at `tools/objconv/objconv` in the Rebrew source checkout. See [OMF notes](OMF_NOTES.md) for known stock-build limitations. |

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

`intake` selects a compiler profile, copies the binary into `original/`, builds
a function inventory, generates stubs for documentable unmatched functions, and
summarizes discovered/documented counts. Pass `--toolchain <profile>` if you
know the compiler. Manual setup and discovery errors:
[onboarding](ONBOARDING.md).

New projects get a `.gitignore` for local binaries, build output, tools, and
Rebrew state. An existing `.gitignore` is preserved.

### 3. Check the project's health

```bash
rebrew doctor
```

Check the compiler profile and image before matching. If `intake` selected
`msvc-8.0`, try `rebrew toolchain pull msvc-8.0`; without a prebuilt image, use
`rebrew toolchain build msvc-8.0` with the
[toolchain source checkout and required media](TOOLCHAIN.md). Re-run
`rebrew doctor`.

### 4. Review project status

```bash
rebrew status
rebrew todo
```

`status` reports file agreement, accounted executable bytes, and stored data
verdicts (separate denominators). `todo` ranks by tier, affected bytes, then
`roi_score`; fix setup first, then work the queue in order. See
[status and queue accounting](CLI.md#rebrew-status).

### 5. Check library attribution

Preview library attribution before writing C:

```bash
rebrew library identify --dry-run
```

Re-run without `--dry-run` to record reviewed results. To inspect signature
matches separately, put compatible signatures in `flirt_sigs/` or configure a
shared checkout, then run `rebrew library scan-signatures` (see the
[FLIRT guide](FLIRT_SIGNATURES.md)). With the stock archive,
`rebrew library match --lib <archive> --va <VA>` compares the function against
it. See the [library commands](CLI.md#rebrew-library).

### 6. Match a function

Open the source path from `rebrew todo`; if absent, run `rebrew skeleton` with
the function's virtual address (VA) and open the reported path. Replace the
stub with C using the disassembly (substitute your address and path):

```bash
rebrew skeleton 0x00401000  # if source is missing
rebrew binary asm show 0x00401000
```

After editing, test the match:

```bash
rebrew test src/game/fcn_00401000.c
```

| Result | What to do |
| --- | --- |
| `EXACT` or `RELOC` | Move to the next function. Both count as matched. |
| `NEAR_MATCHING` | Use `rebrew diff <file>` and `rebrew diagnose near <file>` to find byte and instruction differences. |
| `STUB` | Write the function body. |
| `SIZE_MISMATCH` | Recheck the control flow and compare the compiled and original lengths. |
| `COMPILE_ERROR` or `NOT_RUN` | Read the diagnostics. Use `rebrew doctor` to check the configured compiler and runtime. |
| `EXTRACT_ERROR`, `MISSING_SIZE`, `MISSING_FILE`, `INVALID_VA`, or `INTERNAL_ERROR` | Use the diagnostic to check the VA, size, and bound symbol. |

Edit and retest. If the remaining difference looks like a compiler option, try
`rebrew match flags <file>`; to search source variants, `rebrew match run
<file>`. See [the full workflow](WORKFLOW.md) and [match types](MATCH_TYPES.md).

### 7. Verify the target

```bash
rebrew verify
```

`verify` checks eligible source bindings and separately reports the discovery
inventory's function count. `--no-cache` bypasses saved verdicts but allows
compiled-object reuse. `--compare` checks for regressions against the saved
baseline. See [CI examples](CI.md#project--workspace-ci).
