<p align="center">
  <img src="https://raw.githubusercontent.com/maci0/rebrew/main/docs/mascot.png" alt="Rebrew mascot" width="256" height="256" />
</p>

# `0x` Rebrew

Rebrew matches decompiled game functions by compiling C with the target's compiler and comparing each function against the original binary.

Use `rebrew` for function discovery, byte diffs, flag sweeps, genetic search,
library identification, progress, data layout checks, Ghidra, BinSync and
symbol exports. See the
[documentation index](https://github.com/maci0/rebrew/blob/main/docs/README.md).

## Quick Start

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and use
Python 3.15+. The standard local setup uses Linux x86_64 with Docker. To use
Podman, set `REBREW_CONTAINER_RUNTIME=podman` in the environment that runs Rebrew. See
[toolchain support](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md).

`python-flirt` has no PyPI release, so Rebrew pins the
[binding release](https://github.com/maci0/lancelot/releases/tag/python-flirt-v0.10.2-relumea.1)
by sha256: qualified CPython 3.15 hosts (Linux x86_64/aarch64 with glibc 2.28+,
macOS ARM64, Windows AMD64) install its prebuilt wheel for their platform, and
every other host builds the pinned sdist from source, which needs Rust
(`cargo` and `rustc`). Environment markers cannot express the libc, so Linux
musl hosts and glibc older than 2.28 also select the manylinux wheel and then
reject it as incompatible — override with the pinned sdist (same binding
release, `python_flirt-0.10.2+relumea.1.tar.gz` with its sha256 from
`pyproject.toml`) via `tool.uv.override-dependencies` in a uv project, or
`--overrides` / `UV_OVERRIDE` with `uv tool install`. To force any other
artifact, use the same override.

Download a wheel from [GitHub Releases](https://github.com/maci0/rebrew/releases).
Install it from its download directory.

```bash
uv tool install ./rebrew-*.whl
```

In PowerShell or `cmd` (which do not expand the glob), name the downloaded
wheel exactly, e.g. `uv tool install .\rebrew-X.Y.Z-py3-none-any.whl`.

Or install from source at a pinned release tag (an unpinned `git+` URL
tracks the moving default branch):

```bash
uv tool install git+https://github.com/maci0/rebrew.git@v6.116.0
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

Add the `prove` extra for symbolic proving. Reinstall from the same source and use
the full path for a downloaded wheel.

```bash
uv tool install --reinstall "rebrew[prove] @ /path/to/rebrew-X.Y.Z-py3-none-any.whl"
```

Reinstall from Git with its URL.

```bash
uv tool install --reinstall 'rebrew[prove] @ git+https://github.com/maci0/rebrew.git@v6.116.0'
```

Use `rebrew[binsync]` for BinSync, or `rebrew[prove,binsync]` for both. See
[BinSync setup](https://github.com/maci0/rebrew/blob/main/docs/BINSYNC_INTEGRATION.md).

Install `rebrew[pgsql]` and system `libpq` for the
[PostgreSQL metadata backend](https://github.com/maci0/rebrew/blob/main/docs/METADATA.md#postgresql).

## Development

Follow the [contributor bootstrap](https://github.com/maci0/rebrew/blob/main/CONTRIBUTING.md#bootstrap-clean-clone)
for host tools and the sibling `resembl` checkout (tag `v6.0.0`). `make help` lists contributor targets.

## License

MIT. Dependency grants and required notices are recorded alongside the
[license](https://github.com/maci0/rebrew/blob/main/LICENSE) in
[NOTICE](https://github.com/maci0/rebrew/blob/main/NOTICE).
