#!/usr/bin/env bash
# Install the Bun runtime for a CI job, retrying transient release-download
# failures.
#
# tests/dashboard_*.mjs run through `bun` (node fallback in
# test_dashboard.py), and test_dashboard.py skips them when neither is
# present, so a job without it would report green having never exercised
# the dashboard JS. Same posture as tools/ci_install_biome.sh (retry a
# flaky mirror, verify a fetched artifact against a pin): oven-sh/setup-bun
# downloaded the pinned version with no integrity check, so a republished
# or tampered release asset would run unchecked under the pinned version.
#
# Download the pinned release zip, verify its SHA-256 (Bun publishes
# SHASUMS256.txt next to the assets; BUN_SHA256 is that entry for
# bun-linux-x64.zip), extract the `bun` binary, and verify its reported
# version before installing the staged copy. The extracted-binary digest
# (BUN_BINARY_SHA256) gates only the already-installed fast path: a
# mismatch there re-downloads and re-verifies the zip, never installs
# unchecked bytes.
#
# Usage: bin_dir="$(bash tools/ci_install_bun.sh [dest])"
# Prints the directory holding the `bun` binary for the caller to put
# on PATH. Exits 1 when the download or either pin check fails, naming
# what was expected.
set -euo pipefail
shopt -s inherit_errexit

BUN_VERSION="1.4.5"
BUN_SHA256="94559b3b528995a49452f9f2404cec74f2efd7d06e0a000a8cd214b02c3666eb"
BUN_BINARY_SHA256="f05d28a3862f4b84395c7fa32480b835dd47482e80b7e7a49a115227f0c06083"
BUN_URL="https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-x64.zip"

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

dest="${1:-${REBREW_BUN_DIR:-${HOME}/.cache/rebrew/bun}}"
bin_dir="${dest}"

# Refuse a dest the rm -rf below could turn against the caller: empty, root,
# $HOME, or a basename other than this tool. Operator-chosen arg or
# REBREW_BUN_DIR, but a typo ("REBREW_BUN_DIR=$HOME") must not wipe a home tree.
if [[ -z "${dest}" || "${dest}" == "/" || "${dest}" == "${HOME}" ]] \
  || [[ "$(basename -- "${dest}")" != "bun" ]]; then
  echo "refusing dest that is not a bun install dir: '${dest}'" >&2
  echo "pass a path ending in /bun (default: \$HOME/.cache/rebrew/bun)" >&2
  exit 1
fi

# The pins are the linux-x64 asset only: downloading it on macOS, Windows
# (Git Bash), or Linux aarch64 installs a binary that cannot exec, and the
# version check below then misreports a pin mismatch. Refuse other hosts
# upfront, before the already-installed fast path can exec a cached binary.
host_os="$(uname -s 2>/dev/null || echo unknown)"
host_arch="$(uname -m 2>/dev/null || echo unknown)"
if [[ "${host_os}" != "Linux" || ( "${host_arch}" != "x86_64" && "${host_arch}" != "amd64" ) ]]; then
  echo "ERROR: this helper installs the pinned bun-linux-x64 binary only" >&2
  echo "host is ${host_os}/${host_arch}; supported hosts are Linux x86_64" >&2
  echo "(CI pins ubuntu-24.04). Install the bun binary for ${host_os}/${host_arch} yourself" >&2
  echo "and put its directory on PATH; the dashboard-JS tests skip without it." >&2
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

# Preflight curl and python3 like apt-get in tools/ci_apt_install.sh
# and git in tools/ci_clone_resembl.sh. A missing tool would exhaust retries
# and mimic a mirror failure. python3 extracts the one
# verified member without a zip CLI dependency (and without trusting member
# paths). flock is optional: stock macOS and Git Bash lack it, so fall back
# to the atomic directory lock tools/ci_clone_resembl.sh uses.
if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl not on PATH, so bun cannot be installed" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not on PATH, so the bun archive cannot be unpacked" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  exit 1
fi

# Serialize concurrent installers sharing dest (make -j / parallel CI cache
# restores): without this, one helper's ``rm -rf dest`` races another's
# publish and leaves a missing or half-installed tree for a peer that already
# returned the path. Re-check the warm pin under the lock so a peer that
# finished while we waited is reused instead of wiped.
mkdir -p -- "$(dirname -- "${dest}")"
_lock_file="$(dirname -- "${dest}")/.bun.install.lock"
_lock_dir=""
release_bun_lock() {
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
    echo "ERROR: cannot acquire bun install lock ${_lock_file}.d" >&2
    exit 1
  fi
  trap release_bun_lock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi

# Already installed and matching both pins: skip download. Version alone
# is no pin: a restored cache, hand-placed or tampered binary can print
# it with different bytes, and the tests would run unchecked code under the pinned name.
if [[ -x "${bin_dir}/bun" ]]; then
  have="$("${bin_dir}/bun" --version 2>/dev/null || true)"
  have_sha="$(sha256_of "${bin_dir}/bun")"
  if [[ "${have}" == "${BUN_VERSION}" && "${have_sha}" == "${BUN_BINARY_SHA256}" ]]; then
    echo "REUSED-bun: ${BUN_VERSION} at ${dest} matches version+sha256 pins; download skipped" >&2
    echo "${bin_dir}"
    exit 0
  fi
  if [[ "${have}" == "${BUN_VERSION}" ]]; then
    echo "replacing bun ${have} at ${dest} (sha256 ${have_sha:-unavailable}, pin: ${BUN_BINARY_SHA256})" >&2
  else
    echo "replacing bun ${have:-unknown} at ${dest} (pin: ${BUN_VERSION})" >&2
  fi
  rm -rf -- "${dest}"
fi

# A version- or digest-mismatched install was removed above. Stage its replacement
# beside dest and move it into place only after both checks pass.
# mktemp -d, not a predictable "<dest>.incoming.$$": the PID is guessable, so
# another local user could pre-plant a symlink there and the mv below would
# write the verified binary outside dest (and cleanup would not undo it).
staging="$(mktemp -d "$(dirname -- "${dest}")/.bun.incoming.XXXXXX")"
archive="${staging}.download.zip"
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
  release_bun_lock
}
trap cleanup EXIT

attempt=0
while [[ ${attempt} -lt ${MAX_ATTEMPTS} ]]; do
  attempt=$((attempt + 1))
  # --speed-time/--speed-limit: a stalled mirror must fail the attempt
  # (then retry) instead of hanging until the job timeout. ~49 MB over a
  # healthy link is far above 10 KiB/s; 30 s of near-stall is a dead fetch.
  if env -u CURL_HOME -u XDG_CONFIG_HOME curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -sSfL --retry 2 \
    --speed-time 30 --speed-limit 10240 -o "${archive}" "${BUN_URL}"; then
    got="$(sha256_of "${archive}")"
    if [[ "${got}" != "${BUN_SHA256}" ]]; then
      # A truncated or corrupted download reads exactly like a
      # republished asset here. Retry it like a failed fetch; only a
      # digest mismatch on the last attempt names the pin, so a flaky
      # mirror cannot fail the job with a republish diagnosis.
      rm -f -- "${archive}"
      if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
        echo "bun archive sha256 ${got}, expected ${BUN_SHA256}" >&2
        echo "Upstream republished the ${BUN_VERSION} release asset; update BUN_VERSION," >&2
        echo "BUN_SHA256, and BUN_BINARY_SHA256 in tools/ci_install_bun.sh together" >&2
        echo "(BUN_SHA256 is the bun-linux-x64.zip entry in the release SHASUMS256.txt;" >&2
        echo "BUN_BINARY_SHA256 is the digest of the extracted bun binary)." >&2
        exit 1
      fi
      echo "bun download sha256 mismatch (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
      sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
      continue
    fi
    # Extract only the member named bun (…/bun-linux-x64/bun) by reading its
    # bytes: member paths in the archive never reach the filesystem, so a
    # crafted entry cannot write outside the staging dir. Scrub the import
    # path like every Makefile artifact recipe: an ambient PYTHONPATH from
    # the calling shell (a checkout's own tree carries a zipfile.py-shaped
    # module under some other name only by accident, but a planted one
    # needs no accident) would shadow stdlib zipfile and run attacker code
    # with the installer's privileges before any digest is re-checked.
    if ! env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP \
      PYTHONNOUSERSITE=1 PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE= \
      python3 - "${archive}" "${staging}/bun" <<'PYEOF'
import sys
import zipfile

archive, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(archive) as zf:
    members = [n for n in zf.namelist() if n == "bun" or n.endswith("/bun")]
    if len(members) != 1:
        raise SystemExit(f"expected exactly one bun member, found: {members}")
    data = zf.read(members[0])
with open(dest, "wb") as fh:
    fh.write(data)
PYEOF
    then
      echo "bun archive did not yield exactly one bun binary" >&2
      exit 1
    fi
    chmod +x "${staging}/bun"
    have="$("${staging}/bun" --version 2>/dev/null || true)"
    if [[ "${have}" != "${BUN_VERSION}" ]]; then
      echo "bun reports '${have:-unknown}', expected ${BUN_VERSION}" >&2
      echo "The archive digest matched but the tool is not the pinned one;" >&2
      echo "re-check BUN_VERSION before trusting this gate." >&2
      exit 1
    fi
    _publish_displaced=1
    rm -rf -- "${dest}"
    mv -- "${staging}" "${dest}"
    _publish_displaced=0
    # Name the cold install like REUSED-bun: CACHE-MISS alone left a fresh
    # download reading as an unnamed success in the step log.
    echo "INSTALLED-bun: ${BUN_VERSION} at ${dest} (version+sha256 verified)" >&2
    echo "${bin_dir}"
    exit 0
  fi
  if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
    echo "bun download (${BUN_URL}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
