#!/usr/bin/env bash
# Install the pinned Rust toolchain for a CI job, retrying transient
# rustup download failures.
#
# `uv sync` builds python-flirt from its sdist with maturin, which shells
# out to cargo/rustc. Without this helper CI took whatever rustup the
# runner image happened to carry, so the toolchain that built the sdist
# drifted with the image and `rust-toolchain.toml` (and the Makefile's
# RUST_VERSION) were advice, not pins. Same posture as
# tools/ci_install_biome.sh (retry a flaky mirror, verify against a pin)
# and tools/ci_apt_install.sh (name the capability, record the version):
# install the pin, make it the default, then refuse unless `rustc`
# reports the pin.
#
# Usage: bash tools/ci_install_rust.sh
# Prints the `rustc --version` line. Exits 1 when rustup is missing, the
# install exhausts retries, or the installed rustc is not the pin.
set -euo pipefail

RUST_VERSION="1.99.1"

# Pin the rustup selection for this script's own commands: an ambient
# RUSTUP_TOOLCHAIN outranks `rustup default`, so without this the install
# and the final `rustc --version` check could both resolve a different
# channel than the pin (and a rust-toolchain.toml override could make
# rustup silently fetch a third toolchain via auto-install).  Exporting
# both also keeps the caller's later sync on the pin.
export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
export RUSTUP_AUTO_INSTALL=0

# Drop ambient cargo/rustc knobs that $HOME/.cargo/config.toml or the
# calling shell could otherwise inject into the toolchain install and
# the pin check below (same family tools/ci_uv_sync.sh drops before
# `uv sync` builds python-flirt): RUSTFLAGS/RUSTC_WRAPPER would change
# the rustc the pin verdict names. Pin empty, not merely unset, so a
# ~/.cargo/config.toml [build] entry cannot back in through the
# CARGO_HOME fallback (ci_uv_sync.sh posture; tests/test_ci_pins.py
# holds the helper to it).
export RUSTFLAGS=
export RUSTC_WRAPPER=
export RUSTC_WORKSPACE_WRAPPER=
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL RUSTC RUSTDOC CARGO_HOME

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

# Preflight rustup like apt-get in tools/ci_apt_install.sh. Retrying a
# missing installer wastes backoff and misreports a mirror failure.
if ! command -v rustup >/dev/null 2>&1; then
  echo "ERROR: rustup not on PATH, so Rust ${RUST_VERSION} cannot be installed" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  echo "Install rustup (https://www.rust-lang.org/tools/install), then re-run." >&2
  exit 1
fi

# rustup itself floats with the runner image, so its version is the last
# unpinned link in this install: a runner-image bump can resolve the pin
# differently. Record it like the buildinfo `rustup=` line does, and warn
# (never refuse) when it differs from the Makefile's RUSTUP_VERSION, so a
# newer rustup that still installs the pin does not block the build --
# the verdict line at the end names it again beside the pin so a bump
# reads in every log. The pin number lives in the Makefile beside
# RUST_VERSION; this helper reads the installed version only.
rustup_out="$(rustup --version 2>/dev/null | head -n 1 || true)"
rustup_ver="${rustup_out#rustup }"
rustup_ver="${rustup_ver%% *}"
case "${rustup_ver}" in
  1.29.3) ;;
  "") ;;
  *) echo "WARNING: rustup ${rustup_ver} differs from pin RUSTUP_VERSION=1.29.3 (Makefile RUSTUP_VERSION); toolchain install usually still works; upgrade when you can." >&2 ;;
esac

attempt=0
while [[ ${attempt} -lt ${MAX_ATTEMPTS} ]]; do
  attempt=$((attempt + 1))
  if rustup toolchain install "${RUST_VERSION}" --profile minimal --no-self-update \
      && rustup default "${RUST_VERSION}"; then
    break
  fi
  if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
    echo "Rust ${RUST_VERSION} install failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done

# A toolchain install that leaves a different rustc on PATH (an override
# pinning another channel, a stale shim dir earlier in PATH) must fail
# here, not inside maturin minutes later.  RUSTUP_TOOLCHAIN and
# RUSTUP_AUTO_INSTALL are exported above, so the check resolves exactly
# the pin this script installed, with no silent third-toolchain fetch.
rustc_out="$(rustc --version 2>&1)" || {
  echo "rustc on PATH does not run ('${rustc_out}')" >&2
  exit 1
}
rustc_ver="${rustc_out#rustc }"
rustc_ver="${rustc_ver%% *}"
if [[ "${rustc_ver}" != "${RUST_VERSION}" ]]; then
  echo "rustc ${rustc_ver} differs from pin RUST_VERSION=${RUST_VERSION}" >&2
  echo "A stale PATH entry shadows the install;" >&2
  echo "remove it, or update RUST_VERSION in tools/ci_install_rust.sh, the Makefile" >&2
  echo "and rust-toolchain.toml together." >&2
  exit 1
fi
# Maturin shells out to cargo, not just rustc: a minimal-profile install
# that somehow left cargo on a different channel (or absent) would fail
# minutes into `uv sync` instead of here.  Verify cargo reports the pin
# too, with the same exported selection.
cargo_out="$(cargo --version 2>&1)" || {
  echo "cargo on PATH does not run ('${cargo_out}')" >&2
  echo "Rust ${RUST_VERSION} (minimal profile) must provide cargo for the python-flirt sdist build." >&2
  exit 1
}
cargo_ver="${cargo_out#cargo }"
cargo_ver="${cargo_ver%% *}"
if [[ "${cargo_ver}" != "${RUST_VERSION}" ]]; then
  echo "cargo ${cargo_ver} differs from pin RUST_VERSION=${RUST_VERSION}" >&2
  echo "A stale PATH entry shadows the install; remove it, or update the pin in" >&2
  echo "tools/ci_install_rust.sh, the Makefile and rust-toolchain.toml together." >&2
  exit 1
fi
# Maturin also drives a C compiler for the sdist build/link step: a
# missing or shadowed `cc` fails minutes into `uv sync` instead of here.
# Probe it like rustc/cargo (CI installs build-essential before this
# helper; locally `make setup` warns via warn-unshare-build).
cc_out="$(cc --version 2>&1 | head -n 1)" || true
if [[ -z "${cc_out}" ]]; then
  echo "ERROR: cc not runnable, so the python-flirt sdist build cannot link" >&2
  echo "Install build-essential (gcc) and re-run; CI pins it in tools/ci_apt_install.sh." >&2
  exit 1
fi
# rustup install is a no-op when the pin is already present, so one
# fixed line cannot tell a warm reuse from a fresh download; name which.
# The probe runs after the install loop, so presence alone cannot tell
# them apart -- a first attempt that just downloaded leaves the toolchain
# present too. Key the line on whether the first attempt ran at all:
# a retry means attempt 1 failed, so the pin was not reused.
# The rustup binary itself floats with the runner image (only the
# toolchain channel is pinned above); name its version in the verdict
# line so a runner-image bump is visible in the log next to the pin.
rustup_out="$(rustup --version 2>/dev/null | head -n 1 || true)"
host_triple="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
toolchains="$(rustup toolchain list 2>/dev/null || true)"
if [[ "${attempt}" -eq 1 ]] && grep -q "^${RUST_VERSION}-${host_triple}" <<<"${toolchains}"; then
  echo "REUSED-rust: rustc ${rustc_out} (pin already installed by a prior step; ${rustup_out})"
else
  echo "installed: rustc ${rustc_out} (${rustup_out})"
fi
