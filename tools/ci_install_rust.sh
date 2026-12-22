#!/usr/bin/env bash
# Install the pinned Rust toolchain for a CI job, retrying transient
# rustup download failures.
#
# `uv sync` builds python-flirt from its sdist with maturin, which shells
# out to cargo/rustc. Without this helper the toolchain drifted with the
# runner image, making `rust-toolchain.toml` and the Makefile's
# RUST_VERSION advice, not pins. Like tools/ci_install_biome.sh (retry,
# verify against a pin) and tools/ci_apt_install.sh (name the capability,
# record the version): install the pin, make it the default, then refuse
# unless `rustc` reports the pin.
#
# Usage: bash tools/ci_install_rust.sh
# Prints the `rustc --version` line. Exits 1 when rustup is missing, the
# install exhausts retries, or the installed rustc is not the pin.
set -euo pipefail
shopt -s inherit_errexit

RUST_VERSION="1.100.1"
# Keep in step with Makefile RUSTUP_VERSION; tests/test_ci_pins.py pins both.
# rustup itself floats with the runner image — this pin only names the
# expected binary so drift warns instead of reading as the same install.
RUSTUP_VERSION=1.29.4

# Pin rustup selection for this script: an ambient RUSTUP_TOOLCHAIN
# outranks `rustup default`, so the install
# and `rustc --version` check could resolve another channel (and a
# rust-toolchain.toml override could auto-install a third toolchain).
# Exporting both also keeps the caller's later sync on the pin.
export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
export RUSTUP_AUTO_INSTALL=0

# Drop ambient cargo/rustc knobs that $HOME/.cargo/config.toml or the
# calling shell could otherwise inject into the toolchain install and
# the pin check below (same family tools/ci_uv_sync.sh drops before
# `uv sync` builds python-flirt): RUSTFLAGS/RUSTC_WRAPPER would change
# the rustc the pin verdict names. Pin the one constant path remap
# (not empty, not merely unset) so a ~/.cargo/config.toml [build]
# entry cannot back in through the CARGO_HOME fallback and the
# exported value stays hermetic for the caller's later sync — same
# posture as Makefile / ci_uv_sync.sh / toolchain-sync (tests hold it).
REBREW_ROOT="$(pwd)"
export RUSTFLAGS="--remap-path-prefix=${REBREW_ROOT}=."
export BUILD_PATH_PREFIX_MAP="${REBREW_ROOT}=."
export RUSTC_WRAPPER=
export RUSTC_WORKSPACE_WRAPPER=
export RUSTDOCFLAGS=
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME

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

# Serialize concurrent installers sharing RUSTUP_HOME (make -j / parallel CI
# cache restores): without this, two helpers race `rustup toolchain install`
# into the same toolchain dir and `rustup default` writes the same
# settings.toml, leaving a peer a half-installed toolchain. The lock
# lives in RUSTUP_HOME and is held until this process exits, so the install
# loop, the default write, and the pin verdict below are one critical
# section; a peer that waited re-checks nothing it must redo (install of a
# present pin is a no-op). flock is optional: stock macOS and Git Bash lack
# it, so fall back to the atomic directory lock tools/ci_clone_resembl.sh
# uses.
rustup_home="${RUSTUP_HOME:-${HOME}/.rustup}"
if ! mkdir -p -- "${rustup_home}" 2>/dev/null || [[ ! -w "${rustup_home}" ]]; then
  echo "ERROR: RUSTUP_HOME ${rustup_home} is not writable, so rustup cannot install there" >&2
  echo "Point RUSTUP_HOME at a writable directory (e.g. export RUSTUP_HOME=\"\${HOME}/.rustup\" and re-run, or unset it to use the default), or make ${rustup_home} writable." >&2
  echo "Note: 'make setup' builds python-flirt with RUSTUP_HOME unset, so the toolchain must also be reachable under the default ~/.rustup (see CONTRIBUTING.md)." >&2
  exit 1
fi
_lock_file="${rustup_home}/.install.lock"
_lock_dir=""
release_rust_lock() {
  if [[ -n "${_lock_dir}" ]]; then
    rmdir -- "${_lock_dir}"
  fi
}
if command -v flock >/dev/null 2>&1; then
  # -w can lie (mode bits writable but the filesystem refuses creates,
  # e.g. a system rustup home in a container image layer), so probe the
  # lock file itself instead of dying on the exec redirect below.
  if ! { exec 9>"${_lock_file}"; } 2>/dev/null; then
    echo "ERROR: cannot create ${_lock_file}, so rustup cannot install under RUSTUP_HOME ${rustup_home}" >&2
    echo "Point RUSTUP_HOME at a writable directory (e.g. export RUSTUP_HOME=\"\${HOME}/.rustup\" and re-run, or unset it to use the default), or make ${rustup_home} writable." >&2
    echo "Note: 'make setup' builds python-flirt with RUSTUP_HOME unset, so the toolchain must also be reachable under the default ~/.rustup (see CONTRIBUTING.md)." >&2
    exit 1
  fi
  flock 9
else
  # Stock macOS and Git Bash lack flock. Wait for the atomic directory lock.
  for ((waited = 0; waited < 120; waited++)); do
    if mkdir -- "${_lock_file}.d" 2>/dev/null; then
      _lock_dir="${_lock_file}.d"
      break
    fi
    sleep 1
  done
  if [[ -z "${_lock_dir}" ]]; then
    echo "ERROR: cannot acquire rust install lock ${_lock_file}.d" >&2
    exit 1
  fi
  trap release_rust_lock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi

# rustup floats with the runner image, the last unpinned link: a bump can
# resolve the pin differently. Record it like the buildinfo `rustup=` line
# and, when it differs from the Makefile's RUSTUP_VERSION, warn locally
# but refuse in CI (GITHUB_ACTIONS=true), where the pin is the recorded
# build environment: a drifted rustup must not silently label its install
# with the pin. The final verdict line names it beside the pin either way.
# The pin lives in the Makefile beside RUST_VERSION; this helper only
# reads the installed version.
rustup_out="$(rustup --version 2>/dev/null | head -n 1 || true)"
rustup_ver="${rustup_out#rustup }"
rustup_ver="${rustup_ver%% *}"
case "${rustup_ver}" in
  "${RUSTUP_VERSION}") ;;
  "") ;;
  *)
    if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
      echo "ERROR: rustup ${rustup_ver} differs from pin RUSTUP_VERSION=${RUSTUP_VERSION} (Makefile RUSTUP_VERSION); CI records the pin, so a drifted rustup must not read as the pinned install." >&2
      exit 1
    fi
    echo "WARNING: rustup ${rustup_ver} differs from pin RUSTUP_VERSION=${RUSTUP_VERSION} (Makefile RUSTUP_VERSION); toolchain install usually still works; upgrade when you can." >&2
    ;;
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
# rustup install is a no-op when the pin is present, so name warm reuse
# versus fresh download. Presence after the loop cannot tell them apart,
# so key on whether attempt 1 succeeded: a retry means the pin was not
# reused. The verdict line also names the floating rustup version so a
# runner-image bump shows beside the pin.
rustup_out="$(rustup --version 2>/dev/null | head -n 1 || true)"
host_triple="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
toolchains="$(rustup toolchain list 2>/dev/null || true)"
if [[ "${attempt}" -eq 1 ]] && grep -q "^${RUST_VERSION}-${host_triple}" <<<"${toolchains}"; then
  echo "REUSED-rust: rustc ${rustc_out} (pin already installed by a prior step; ${rustup_out})"
else
  # Same INSTALLED-* token as bun/biome: bare "installed:" left a cold
  # download reading as an unnamed success beside the REUSED-rust line.
  echo "INSTALLED-rust: rustc ${rustc_out} (${rustup_out})"
fi
