<p align="center">
  <img src="https://raw.githubusercontent.com/maci0/rebrew/main/docs/mascot.png" alt="Rebrew mascot" width="256" />
</p>

# Rebrew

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

Rebrew defaults to building `python-flirt` from source, which needs Rust
(`cargo` and `rustc`). On qualified CPython 3.15 hosts (Linux glibc, macOS ARM64,
Windows AMD64), a fixed-platform uv project can verify and pin a native wheel in
`tool.uv.override-dependencies`. See the
[binding release](https://github.com/maci0/lancelot/releases/tag/python-flirt-v0.10.2-relumea.1).

Download a wheel from [GitHub Releases](https://github.com/maci0/rebrew/releases), then install it from that directory.

```bash
uv tool install ./rebrew-*.whl
```

Or install from source:

```bash
uv tool install git+https://github.com/maci0/rebrew.git
```

Onboard and check the binary in an empty project directory.

```bash
rebrew intake /path/to/game.exe
rebrew doctor
rebrew todo
```

If `rebrew doctor` reports a missing compiler image, prepare it and rerun the check before matching. Follow the
[first-binary walkthrough](https://github.com/maci0/rebrew/blob/main/docs/GETTING_STARTED.md)
or use the [manual setup guide](https://github.com/maci0/rebrew/blob/main/docs/ONBOARDING.md).

### Optional features

Add the `prove` extra for symbolic proving. Reinstall from the same source and use
the full path for a downloaded wheel.

```bash
uv tool install --reinstall "rebrew[prove] @ /path/to/rebrew-X.Y.Z-py3-none-any.whl"
```

To reinstall from Git, run the same command with the Git URL.

```bash
uv tool install --reinstall 'rebrew[prove] @ git+https://github.com/maci0/rebrew.git'
```

Use `rebrew[binsync]` for BinSync, or `rebrew[prove,binsync]` for both. On a
platform without a JPype wheel for Python 3.15, BinSync's JPype dependency builds
from source and needs a JDK, Apache Ant, and C build tools. See [BinSync setup](https://github.com/maci0/rebrew/blob/main/docs/BINSYNC_INTEGRATION.md).

Install `rebrew[pgsql]` and system `libpq` for the
[PostgreSQL metadata backend](https://github.com/maci0/rebrew/blob/main/docs/METADATA.md#postgresql).

## Development

Follow the [contributor bootstrap](https://github.com/maci0/rebrew/blob/main/CONTRIBUTING.md#bootstrap-clean-clone)
for host tools and the sibling `resembl` checkout (tag `v5.4.2`). `make help` lists contributor targets.

## License

MIT. Dependency grants and required notices are recorded alongside the
[license](https://github.com/maci0/rebrew/blob/main/LICENSE) in
[NOTICE](https://github.com/maci0/rebrew/blob/main/NOTICE).
