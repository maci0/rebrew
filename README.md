<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/maci0/rebrew/main/assets/illustrated-logo-dark.png">
    <img src="https://raw.githubusercontent.com/maci0/rebrew/main/assets/illustrated-logo-light.png" alt="Rebrew, a Doberman brewing espresso into a 0x cup" width="695" decoding="async" fetchpriority="high" />
  </picture>
</p>

# Rebrew

Rebrew compiles decompiled C with the target's compiler and compares each function with the original binary.

Use `rebrew` for function discovery, byte diffs, flag sweeps, genetic search,
library identification, progress, data layout checks, Ghidra, BinSync and
symbol exports. See the
[documentation index](https://github.com/maci0/rebrew/blob/main/docs/README.md).

[Watch the 10-second cartoon](https://github.com/maci0/rebrew/tree/main/promo#cartoon) · [Video with sound](https://github.com/maci0/rebrew/blob/main/promo/espresso-cartoon.mp4) · [Brand assets](https://github.com/maci0/rebrew/tree/main/assets)

## AD5M firmware

<p>
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/maci0/rebrew/main/assets/ad5m-narrow-dark.png">
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/maci0/rebrew/main/assets/ad5m-narrow-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/maci0/rebrew/main/assets/ad5m-dark.png">
    <img src="https://raw.githubusercontent.com/maci0/rebrew/main/assets/ad5m-light.png" width="1246" alt="FlashForge Adventurer 5M touchscreen application: 18,706 of 18,989 functions matched, 1 cell per function in address order. EXACT 4,130, RELOC 14,576 with addresses not compared, not matched 283. Independent project, not affiliated with FlashForge.">
  </picture>
</p>

[ad5m-decomp](https://github.com/maci0/ad5m-decomp) rebuilds the stock firmware of
the FlashForge Adventurer 5M 3D printer from source. In its touchscreen application
98.51% of the functions match, 81.21% of the code by size. `RELOC` does not compare
addresses. Seven firmware images match byte for byte. No rebuilt image has been
booted on a printer.

## Quick start

Install [uv](https://github.com/astral-sh/uv/releases/tag/0.14.0) (exactly
`0.14.0`; the floating latest installer drifts from the CI pin and fails
`warn-uv-version`) and use Python 3.15+. The standard local setup uses Linux
x86_64 with Docker. To use Podman, set `REBREW_CONTAINER_RUNTIME=podman` in
the environment that runs Rebrew. See
[toolchain support](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md).
Hosts without a [prebuilt `python-flirt`](#python-flirt-builds) also need Rust.

Download a wheel from [GitHub Releases](https://github.com/maci0/rebrew/releases)
and install it from its download directory.

```bash
uv tool install ./rebrew-*.whl
```

In PowerShell or `cmd` (which do not expand the glob), name the downloaded
wheel exactly, for example `uv tool install .\rebrew-X.Y.Z-py3-none-any.whl`.
See the [Windows setup guide](https://github.com/maci0/rebrew/blob/main/docs/GETTING_STARTED.md#windows).

Or install from source at a pinned release tag (an unpinned `git+` URL
tracks the moving default branch):

```bash
uv tool install git+https://github.com/maci0/rebrew.git@v6.196.0
```

Onboard and check the binary in an empty project directory.

```bash
rebrew intake /path/to/game.exe
rebrew doctor
rebrew todo
```

Prepare any compiler image `rebrew doctor` flags as missing, then rerun it before matching. Follow the
[first-binary walkthrough](https://github.com/maci0/rebrew/blob/main/docs/GETTING_STARTED.md)
or use the [manual setup guide](https://github.com/maci0/rebrew/blob/main/docs/ONBOARDING.md).

### Optional features

Add the `prove` extra for symbolic proving by reinstalling from the same
source (full path for a downloaded wheel).

```bash
uv tool install --reinstall "rebrew[prove] @ /path/to/rebrew-X.Y.Z-py3-none-any.whl"
```

Reinstall from Git with its URL.

```bash
uv tool install --reinstall 'rebrew[prove] @ git+https://github.com/maci0/rebrew.git@v6.196.0'
```

Use `rebrew[binsync]` for BinSync, or `rebrew[prove,binsync]` for both. See
[BinSync setup](https://github.com/maci0/rebrew/blob/main/docs/BINSYNC_INTEGRATION.md).

Install `rebrew[pgsql]` and system `libpq` for the
[PostgreSQL metadata backend](https://github.com/maci0/rebrew/blob/main/docs/METADATA.md#postgresql).

### python-flirt builds

Rebrew does not use the `python-flirt` of PyPI. It pins
[its own build of 0.10.2](https://github.com/maci0/lancelot/releases/tag/python-flirt-v0.10.2-relumea.1)
by SHA-256.

| Host | What installs |
| --- | --- |
| CPython 3.15 on Linux x86_64 or aarch64 with glibc 2.28+, macOS ARM64, Windows AMD64 | The prebuilt wheel |
| Any other host | The pinned source archive, which needs Rust (`cargo`, `rustc`) |

Markers cannot express the libc, so Linux hosts with musl or a glibc before 2.28
select the manylinux wheel, then reject it. Override it there with the source
archive (`python_flirt-0.10.2+relumea.1.tar.gz`, SHA-256 in `pyproject.toml`):
`tool.uv.override-dependencies` in a project, `--overrides` or `UV_OVERRIDE` with
`uv tool install`. The same override forces any other artifact.

## Development

Follow the [contributor bootstrap](https://github.com/maci0/rebrew/blob/main/CONTRIBUTING.md#bootstrap-clean-clone)
for host tools and the sibling `resembl` checkout (tag `v9.0.0`). `make help` lists contributor targets.

## License

MIT ([license](https://github.com/maci0/rebrew/blob/main/LICENSE)). Dependency
grants and required notices are in
[NOTICE](https://github.com/maci0/rebrew/blob/main/NOTICE).
