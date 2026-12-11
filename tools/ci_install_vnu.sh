#!/usr/bin/env bash
# Install the W3C Nu HTML validator for CI, retrying transient download failures.
# Report and dashboard HTML tests skip validation when `vnu` is absent.
# The installer checks the npm tarball's SHA-256 before extraction and checks
# the installed launcher's reported version. The launcher requires Java on PATH.
#
# Usage: bin_dir="$(bash tools/ci_install_vnu.sh [dest])"
# Prints the directory containing the `vnu` launcher.
set -euo pipefail
shopt -s inherit_errexit

VNU_VERSION="26.10.12"
VNU_SHA256="3925f07364f5e5a111cef54a7baefa575b22d05c70f8ced048f0616d4579b7ab"
VNU_URL="https://registry.npmjs.org/vnu-jar/-/vnu-jar-${VNU_VERSION}.tgz"
VNU_JAR_MEMBER="package/build/dist/vnu.jar"

# Digest of the extracted jar alone (member of the pinned tarball), pinned
# beside VNU_SHA256 like bun BUN_BINARY_SHA256: the fast path below
# recomputes it from the cached tree, so an in-tree record written by this
# same helper could only ever self-match a swapped jar.
VNU_JAR_SHA256="fce588daa21269fc0ab1090da7e28a4455ca785fd460ca9c754f1351c129f138"

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

dest="${1:-${REBREW_VNU_DIR:-${HOME}/.cache/rebrew/vnu}}"
bin_dir="${dest}/vnu-runtime-image/bin"

# Refuse a dest the rm -rf below could turn against the caller: empty, root,
# $HOME, or a basename other than this tool. Operator-chosen arg or
# REBREW_VNU_DIR, but a typo ("REBREW_VNU_DIR=$HOME") must not wipe a home tree.
if [[ -z "${dest}" || "${dest}" == "/" || "${dest}" == "${HOME}" ]] \
  || [[ "$(basename -- "${dest}")" != "vnu" ]]; then
  echo "refusing dest that is not a vnu install dir: '${dest}'" >&2
  echo "pass a path ending in /vnu (default: \$HOME/.cache/rebrew/vnu)" >&2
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

# Preflight curl, tar, java, and flock like apt-get in tools/ci_apt_install.sh
# and git in tools/ci_clone_resembl.sh. A missing tool would exhaust retries
# and mimic a mirror failure; without flock, parallel installers sharing dest
# race ``rm -rf dest`` against each other's publish.
for tool in curl tar java flock; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: ${tool} not on PATH, so vnu cannot be installed" >&2
    echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04); java comes from the JDK the test job installs." >&2
    exit 1
  fi
done

# Serialize concurrent installers sharing dest (make -j / parallel CI cache
# restores): without this, one helper's ``rm -rf dest`` races another's
# publish and leaves a missing or half-installed tree for a peer that already
# returned the path. Re-check the warm pin under the lock so a peer that
# finished while we waited is reused instead of wiped.
mkdir -p -- "$(dirname -- "${dest}")"
exec 9>"$(dirname -- "${dest}")/.vnu.install.lock"
flock 9

# Already installed and matching both pins: nothing to download. The
# launcher is a generated script that only execs the jar beside it, so
# its own digest proves nothing; verify the jar it runs. A cached tree
# whose launcher prints the right version while the jar differs would
# otherwise validate HTML with unchecked bytes.
if [[ -x "${bin_dir}/vnu" ]]; then
  have="$("${bin_dir}/vnu" --version 2>/dev/null || true)"
  # The jar is recomputed here and compared with the in-repo pin above,
  # never with a digest recorded inside the tree being trusted: such a
  # record self-matches a swapped jar under a correct launcher. A tree
  # restored from an entry saved before the jar pin existed (or a
  # hand-placed tree) is re-downloaded rather than trusted on version alone.
  jar="${dest}/vnu-runtime-image/vnu.jar"
  jar_sha=""
  if [[ -f "${jar}" ]]; then
    jar_sha="$(sha256_of "${jar}")"
  fi
  if [[ "${have}" == "${VNU_VERSION}"* && -n "${jar_sha}" && "${jar_sha}" == "${VNU_JAR_SHA256}" ]]; then
    echo "REUSED-vnu: ${VNU_VERSION} at ${dest} matches version+jar sha256 pins; download skipped" >&2
    echo "${bin_dir}"
    exit 0
  fi
  echo "replacing vnu ${have:-unknown} at ${dest} (pin: ${VNU_VERSION})" >&2
  rm -rf -- "${dest}"
fi

# Extract into a sibling directory, move it into place, then check the version.
# mktemp -d, not a predictable "<dest>.incoming.$$": the PID is guessable, so
# another local user could pre-plant a symlink there and the tar extraction
# below would write the jar outside dest (and cleanup would not undo it).
staging="$(mktemp -d -- "$(dirname -- "${dest}")/.vnu.incoming.XXXXXX")"
archive="${staging}.download.tgz"
# Set around the dest publish below: a kill between ``rm -rf dest`` and
# ``mv staging dest`` must not also wipe staging, or neither the previous
# install nor the verified tree survives.
_publish_displaced=0
cleanup() {
  if [[ "${_publish_displaced}" -eq 1 && -e "${staging}" ]]; then
    mv -- "${staging}" "${dest}" 2>/dev/null || true
  fi
  rm -f -- "${archive}"
  rm -rf -- "${staging}"
}
trap cleanup EXIT

attempt=0
while [[ ${attempt} -lt ${MAX_ATTEMPTS} ]]; do
  attempt=$((attempt + 1))
  # --speed-time/--speed-limit: a stalled mirror must fail the attempt
  # (then retry) instead of hanging until the job timeout. The ~66 MB
  # tarball over a healthy link is far above 10 KiB/s; 30 s of near-stall
  # is a dead fetch.
  if env -u CURL_HOME -u XDG_CONFIG_HOME curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -sSfL --retry 2 \
    --speed-time 30 --speed-limit 10240 -o "${archive}" "${VNU_URL}"; then
    got="$(sha256_of "${archive}")"
    if [[ "${got}" != "${VNU_SHA256}" ]]; then
      # A truncated or corrupted download reads exactly like a changed
      # tarball here. Retry it like a failed fetch; only a digest
      # mismatch on the last attempt names the pin, so a flaky mirror
      # cannot fail the job with a republish diagnosis.
      rm -f -- "${archive}"
      if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
        echo "vnu archive sha256 ${got}, expected ${VNU_SHA256}" >&2
        echo "The registry tarball for ${VNU_VERSION} changed; update VNU_VERSION" >&2
        echo "and VNU_SHA256 in tools/ci_install_vnu.sh together." >&2
        exit 1
      fi
      echo "vnu download sha256 mismatch (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
      sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
      continue
    fi
    mkdir -p -- "${staging}/vnu-runtime-image/bin"
    env -u TAR_OPTIONS tar --no-same-owner --no-same-permissions -xzf "${archive}" -C "${staging}/vnu-runtime-image" --strip-components=3 "${VNU_JAR_MEMBER}"
    # The extracted jar must match the in-repo pin before publish: the
    # version string alone does not prove the jar beside the launcher
    # is the jar the verified tarball shipped.
    jar_sha="$(sha256_of "${staging}/vnu-runtime-image/vnu.jar")"
    if [[ "${jar_sha}" != "${VNU_JAR_SHA256}" ]]; then
      echo "vnu jar sha256 ${jar_sha}, expected ${VNU_JAR_SHA256}" >&2
      echo "Update VNU_JAR_SHA256 beside VNU_VERSION/VNU_SHA256 in" >&2
      echo "tools/ci_install_vnu.sh for the extracted vnu.jar member." >&2
      exit 1
    fi
    cat > "${staging}/vnu-runtime-image/bin/vnu" <<'LAUNCHER'
#!/usr/bin/env bash
exec java -jar "$(dirname -- "${BASH_SOURCE[0]}")/../vnu.jar" "$@"
LAUNCHER
    chmod +x "${staging}/vnu-runtime-image/bin/vnu"
    rm -f -- "${archive}"
    _publish_displaced=1
    rm -rf -- "${dest}"
    mv -- "${staging}" "${dest}"
    _publish_displaced=0
    have="$("${bin_dir}/vnu" --version 2>/dev/null || true)"
    if [[ "${have}" != "${VNU_VERSION}"* ]]; then
      echo "vnu reports '${have:-unknown}', expected ${VNU_VERSION}" >&2
      echo "The archive and jar digests matched but the validator is not the pinned one;" >&2
      echo "re-check VNU_VERSION before trusting this gate." >&2
      exit 1
    fi
    # Name the cold install like REUSED-vnu: CACHE-MISS alone left a fresh
    # download reading as an unnamed success in the step log.
    echo "INSTALLED-vnu: ${VNU_VERSION} at ${dest} (version+jar sha256 verified)" >&2
    echo "${bin_dir}"
    exit 0
  fi
  if [[ ${attempt} -eq ${MAX_ATTEMPTS} ]]; then
    echo "vnu download (${VNU_URL}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
