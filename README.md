<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/maci0/rebrew/main/assets/illustrated-logo-dark.png">
    <img src="https://raw.githubusercontent.com/maci0/rebrew/main/assets/illustrated-logo-light.png" alt="Rebrew, a Doberman brewing espresso into a 0x cup" width="695" height="160" decoding="async" fetchpriority="high" />
  </picture>
</p>

# `0x` Rebrew

Rebrew matches decompiled game functions by compiling C with the target's compiler and comparing each function against the original binary.

Use `rebrew` for function discovery, byte diffs, flag sweeps, genetic search,
library identification, progress, data layout checks, Ghidra, BinSync and
symbol exports. See the
[documentation index](https://github.com/maci0/rebrew/blob/main/docs/README.md).

[Watch the 10-second cartoon](https://github.com/maci0/rebrew/tree/main/promo#cartoon) · [Video with sound](https://github.com/maci0/rebrew/blob/main/promo/espresso-cartoon.mp4) · [Brand assets](https://github.com/maci0/rebrew/tree/main/assets)

## Quick Start

Install [uv](https://github.com/astral-sh/uv/releases/tag/0.13.17) (exactly
`0.13.17`; the floating latest installer drifts from the CI pin and fails
`warn-uv-version`) and use Python 3.15+. The standard local setup uses Linux
x86_64 with Docker. To use Podman, set `REBREW_CONTAINER_RUNTIME=podman` in
the environment that runs Rebrew. See
[toolchain support](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md).

`python-flirt` has no PyPI release; Rebrew pins the
[binding release](https://github.com/maci0/lancelot/releases/tag/python-flirt-v0.10.2-relumea.1)
by sha256. Qualified CPython 3.15 hosts (Linux x86_64/aarch64 with glibc 2.28+,
macOS ARM64, Windows AMD64) install the prebuilt wheel; other hosts build
the pinned sdist (needs Rust: `cargo`, `rustc`). Markers cannot express the
libc, so Linux musl and glibc <2.28 hosts select the manylinux wheel, then
reject it. Override with the pinned sdist
(`python_flirt-0.10.2+relumea.1.tar.gz`, sha256 in `pyproject.toml`) via
`tool.uv.override-dependencies`, or `--overrides` / `UV_OVERRIDE` with
`uv tool install`. Use the same override to force any other artifact.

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
uv tool install git+https://github.com/maci0/rebrew.git@v6.170.0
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
uv tool install --reinstall 'rebrew[prove] @ git+https://github.com/maci0/rebrew.git@v6.170.0'
```

Use `rebrew[binsync]` for BinSync, or `rebrew[prove,binsync]` for both. See
[BinSync setup](https://github.com/maci0/rebrew/blob/main/docs/BINSYNC_INTEGRATION.md).

Install `rebrew[pgsql]` and system `libpq` for the
[PostgreSQL metadata backend](https://github.com/maci0/rebrew/blob/main/docs/METADATA.md#postgresql).

## Development

Follow the [contributor bootstrap](https://github.com/maci0/rebrew/blob/main/CONTRIBUTING.md#bootstrap-clean-clone)
for host tools and the sibling `resembl` checkout (tag `v8.0.1`). `make help` lists contributor targets.

## License

MIT ([license](https://github.com/maci0/rebrew/blob/main/LICENSE)). Dependency
grants and required notices are in
[NOTICE](https://github.com/maci0/rebrew/blob/main/NOTICE).
