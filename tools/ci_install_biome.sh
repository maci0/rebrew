#!/usr/bin/env bash
# Install the Biome CLI for a CI job, retrying transient release-download
# failures.
#
# The pre-commit biome hook exits 0 when the binary is absent, so without
# this helper the dashboard-JS gate never runs in CI: a job goes green
# having never checked the dashboard .mjs files or linted the HTML
# surfaces (tests/html_validate.py). Retry a flaky mirror and verify the
# fetched artifact against a pin.
#
# Download the standalone binary from the pinned release. Verify its SHA-256
# and reported version before installing the staged copy.
#
# Usage: bin_dir="$(bash tools/ci_install_biome.sh [dest])"
# Prints the directory holding the `biome` binary for the caller to put
# on PATH. Exits 1 when the download or either pin check fails, naming
# what was expected.
set -euo pipefail
shopt -s inherit_errexit

BIOME_VERSION="2.6.11"
BIOME_SHA256="c94c3ec02725db5bbeef2904990238f0321e8ba7c6a9f98b94f294719b0d3173"
BIOME_URL="https://github.com/biomejs/biome/releases/download/%40biomejs/biome%40${BIOME_VERSION}/biome-linux-x64"

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

dest="${1:-${REBREW_BIOME_DIR:-${HOME}/.cache/rebrew/biome}}"
bin_dir="${dest}"

# Refuse a dest the rm -rf below could turn against the caller: empty, root,
# $HOME, or a basename other than this tool. Operator-chosen arg or
# REBREW_BIOME_DIR, but a typo ("REBREW_BIOME_DIR=$HOME") must not wipe a home tree.
if [[ -z "${dest}" || "${dest}" == "/" || "${dest}" == "${HOME}" ]] \
  || [[ "$(basename -- "${dest}")" != "biome" ]]; then
  echo "refusing dest that is not a biome install dir: '${dest}'" >&2
  echo "pass a path ending in /biome (default: \$HOME/.cache/rebrew/biome)" >&2
  exit 1
fi

# The pin is the linux-x64 asset only: downloading it on macOS, Windows
# (Git Bash), or Linux aarch64 installs a binary that cannot exec, and the
# version check below then misreports a pin mismatch. Refuse other hosts
# upfront, before the already-installed fast path can exec a cached binary.
host_os="$(uname -s 2>/dev/null || echo unknown)"
host_arch="$(uname -m 2>/dev/null || echo unknown)"
if [[ "${host_os}" != "Linux" || ( "${host_arch}" != "x86_64" && "${host_arch}" != "amd64" ) ]]; then
  echo "ERROR: this helper installs the pinned biome-linux-x64 binary only" >&2
  echo "host is ${host_os}/${host_arch}; supported hosts are Linux x86_64" >&2
  echo "(CI pins ubuntu-24.04). Install the biome binary for ${host_os}/${host_arch} yourself" >&2
  echo "and put its directory on PATH; the dashboard-JS gate skips without it." >&2
  exit 1
fi

# checksum tool reads as an empty digest and the caller exits on the mismatch
# below instead of installing unchecked (command substitution disables
# errexit for the callee; SC2311).
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    echo ""
  fi
}

# Preflight curl like apt-get in tools/ci_apt_install.sh and git in
# tools/ci_clone_resembl.sh. A missing tool would exhaust retries and mimic a
# mirror failure. flock is optional: stock macOS and Git Bash lack it, so
# fall back to the atomic directory lock tools/ci_clone_resembl.sh uses.
if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl not on PATH, so biome cannot be installed" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  exit 1
fi

# Serialize concurrent installers sharing dest (make -j / parallel CI cache
# restores): without this, one helper's ``rm -rf dest`` races another's
# publish and leaves a missing or half-installed tree for a peer that already
# returned the path. Re-check the warm pin under the lock so a peer that
# finished while we waited is reused instead of wiped.
mkdir -p -- "$(dirname -- "${dest}")"
_lock_file="$(dirname -- "${dest}")/.biome.install.lock"
_lock_dir=""
release_biome_lock() {
  if [[ -n "${_lock_dir}" ]]; then
    rmdir -- "${_lock_dir}"
  fi
}
if command -v flock >/dev/null 2>&1; then
  exec 9>"${_lock_file}"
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
    echo "ERROR: cannot acquire biome install lock ${_lock_file}.d" >&2
    exit 1
  fi
  trap release_biome_lock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi

# Already installed and matching both pins: skip download. Version alone
# is no pin: a restored cache, hand-placed or tampered binary can print
# it with different bytes, and the gate would run unchecked code under the pinned name.
if [[ -x "${bin_dir}/biome" ]]; then
  have="$("${bin_dir}/biome" --version 2>/dev/null | sed 's/.*Version: //' || true)"
  have_sha="$(sha256_of "${bin_dir}/biome")"
  if [[ "${have}" == "${BIOME_VERSION}" && "${have_sha}" == "${BIOME_SHA256}" ]]; then
    echo "REUSED-biome: ${BIOME_VERSION} at ${dest} matches version+sha256 pins; download skipped" >&2
    echo "${bin_dir}"
    exit 0
  fi
  if [[ "${have}" == "${BIOME_VERSION}" ]]; then
    echo "replacing biome ${have} at ${dest} (sha256 ${have_sha:-unavailable}, pin: ${BIOME_SHA256})" >&2
  else
    echo "replacing biome ${have:-unknown} at ${dest} (pin: ${BIOME_VERSION})" >&2
  fi
  rm -rf -- "${dest}"
fi

# A version- or digest-mismatched install was removed above. Stage its replacement
# beside dest and move it into place only after both checks pass.
# mktemp -d, not a predictable "<dest>.incoming.$$": the PID is guessable, so
# another local user could pre-plant a symlink there and the mv below would
# write the verified binary outside dest (and cleanup would not undo it).
staging="$(mktemp -d "$(dirname -- "${dest}")/.biome.incoming.XXXXXX")"
archive="${staging}.download.bin"
# Set around the dest publish below: a kill between ``rm -rf dest`` and
# ``mv staging dest`` must not also wipe staging, or neither the previous
# install nor the verified binary survives.
_publish_displaced=0
cleanup() {
  if [[ "${_publish_displaced}" -eq 1 && -e "${staging}" ]]; then
    mv -- "${staging}" "${dest}" 2>/dev/null || true
  fi
  rm -f -- "${archive}"
  rm -rf -- "${staging}"
  release_biome_lock
}
trap cleanup EXIT

attempt=0
while [[ ${attempt} -lt ${MAX_ATTEMPTS} ]]; do
  attempt=$((attempt + 1))
  # --speed-time/--speed-limit: a stalled mirror must fail the attempt
  # (then retry) instead of hanging until the job timeout. ~92 MB over a
  # healthy link is far above 10 KiB/s; 30 s of near-stall is a dead fetch.
  if env -u CURL_HOME -u XDG_CONFIG_HOME curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -sSfL --retry 2 \
    --speed-time 30 --speed-limit 10240 -o "${archive}" "${BIOME_URL}"; then
    got="$(sha256_of "${archive}")"
    if [[ "${got}" != "${BIOME_SHA256}" ]]; then
      # A truncated or corrupted download reads exactly like a
      # republished asset here. Retry it like a failed fetch; only a
      # digest mismatch on the last attempt names the pin, so a flaky
      # mirror cannot fail the job with a republish diagnosis.
      rm -f -- "${archive}"
      if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
        echo "biome binary sha256 ${got}, expected ${BIOME_SHA256}" >&2
        echo "Upstream republished the ${BIOME_VERSION} release asset; update BIOME_VERSION" >&2
        echo "and BIOME_SHA256 in tools/ci_install_biome.sh together." >&2
        exit 1
      fi
      echo "biome download sha256 mismatch (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
      sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
      continue
    fi
    mv -- "${archive}" "${staging}/biome"
    chmod +x "${staging}/biome"
    have="$("${staging}/biome" --version 2>/dev/null | sed 's/.*Version: //' || true)"
    if [[ "${have}" != "${BIOME_VERSION}" ]]; then
      echo "biome reports '${have:-unknown}', expected ${BIOME_VERSION}" >&2
      echo "The binary digest matched but the tool is not the pinned one;" >&2
      echo "re-check BIOME_VERSION before trusting this gate." >&2
      exit 1
    fi
    _publish_displaced=1
    rm -rf -- "${dest}"
    mv -- "${staging}" "${dest}"
    _publish_displaced=0
    # Name the cold install like REUSED-biome: CACHE-MISS alone left a fresh
    # download reading as an unnamed success in the step log.
    echo "INSTALLED-biome: ${BIOME_VERSION} at ${dest} (version+sha256 verified)" >&2
    echo "${bin_dir}"
    exit 0
  fi
  if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
    echo "biome download (${BIOME_URL}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
