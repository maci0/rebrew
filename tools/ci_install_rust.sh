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

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

# Preflight rustup like apt-get in tools/ci_apt_install.sh. Retrying a
# missing installer wastes backoff and misreports a mirror failure.
if ! command -v rustup >/dev/null 2>&1; then
  echo "ERROR: rustup not on PATH, so Rust ${RUST_VERSION} cannot be installed" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  exit 1
fi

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
# here, not inside maturin minutes later. `RUSTUP_AUTO_INSTALL=0` keeps
# rustup from silently fetching a third toolchain named by an override.
rustc_out="$(RUSTUP_AUTO_INSTALL=0 rustc --version 2>&1)" || {
  echo "rustc on PATH does not run ('${rustc_out}')" >&2
  exit 1
}
rustc_ver="${rustc_out#rustc }"
rustc_ver="${rustc_ver%% *}"
if [[ "${rustc_ver}" != "${RUST_VERSION}" ]]; then
  echo "rustc ${rustc_ver} differs from pin RUST_VERSION=${RUST_VERSION}" >&2
  echo "A rust-toolchain.toml override or a stale PATH entry shadows the install;" >&2
  echo "remove it, or update RUST_VERSION in tools/ci_install_rust.sh, the Makefile" >&2
  echo "and rust-toolchain.toml together." >&2
  exit 1
fi
echo "installed: rustc ${rustc_out}"
