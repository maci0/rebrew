"""Helpers for locating and downloading wibo runner binaries.

Wibo is a lightweight Win32 PE loader.  Every shipped toolchain is container-only
(ADR 008) and runs wine inside its image, so wibo is not a compile path for
them: ``init --install-wibo`` drops the flag for an image-backed profile, and
``toolchain install-wibo`` downloads it but leaves the docker-backed config
untouched.  What survives is the legacy host-runner case — a toolchain
registered without an ``image`` whose ``compiler.command`` names a wibo binary.
This module finds such a binary (``find_wibo``) or downloads the pinned
release asset from GitHub (``download_wibo``).
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
lazy import hashlib
lazy import json
lazy import platform
lazy import shutil
lazy import sys
lazy from collections.abc import Callable
lazy from urllib.parse import urljoin, urlparse

lazy from rebrew.errors import RebrewError
lazy from rebrew.utils import atomic_write_bytes, fold_host, read_capped_body, sha256_file


class WiboError(RebrewError, RuntimeError):
    """Wibo lookup/download failure (unsupported host, bad release payload, bad download)."""


_WIBO_VERSION = "1.2.0"
_WIBO_API_URL = f"https://api.github.com/repos/decompals/wibo/releases/tags/{_WIBO_VERSION}"
#: Asset digests for ``_WIBO_VERSION``, checked by ``download_wibo`` against the
#: fetched bytes. The metadata ``digest`` alone would let a republished asset
#: vouch for itself; these pins stop that. Bump with the version.
_WIBO_SHA256: dict[str, str] = {
    "wibo-i686": "2575d3b0a2f408b2c2b0850db56f1af5d005a138394a6774eba77b6708ecc304",
    "wibo-x86_64": "13f86a2d618f0dbe67179d349625345eabf9b46450295cb4c904e49f6aff85af",
}
_WIBO_DEFAULT_PATH = Path("tools/wibo")

#: Hosts GitHub release assets may resolve to, so a compromised or MITM'd
#: release JSON cannot point ``httpx`` anywhere (SSRF, internal-metadata pivot).
_WIBO_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "github-releases.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
#: The metadata GET stays on the API host. The tag URL answers 302 to the
#: release URL on the same host; an off-host hop would substitute the digest.
_WIBO_METADATA_HOSTS = frozenset({"api.github.com"})


def _wibo_asset_name() -> str:
    """Return the correct wibo asset name for the current platform.

    Host support matches the project claim (Linux x86 only): there is no
    macOS/Windows download path, and Linux aarch64 has no upstream asset.
    """
    machine = platform.machine().lower()
    if sys.platform.startswith("linux"):
        if machine in {"x86_64", "amd64"}:
            return "wibo-x86_64"
        if machine in {"i686", "i386"}:
            return "wibo-i686"

    raise WiboError(
        "Unsupported platform for wibo: need Linux x86_64 or i686 "
        f"(platform={sys.platform!r}, machine={platform.machine()!r})"
    )


_NETWORK_TIMEOUT_S = 30  # Fail fast rather than hang indefinitely in CI/automation

#: Streaming cap on a wibo asset body: oversized assets are refused before
#: buffering and hashing. A wibo binary is a few MiB.
_MAX_WIBO_DOWNLOAD_BYTES = 64 * 1024**2

#: Streaming cap on the release metadata JSON, before parsing (a few KiB typical).
_MAX_WIBO_METADATA_BYTES = 1024**2


def _trusted_wibo_download_url(url: str) -> str:
    """Return *url* when it is an https GitHub release asset URL; else raise.

    Matches the same-origin discipline used by :mod:`rebrew.compiler.recompile_client`:
    release metadata can name any ``browser_download_url``, so the client must
    refuse off-GitHub hosts before fetching bytes (or following redirects).
    """
    parsed = urlparse(url.strip())
    host = fold_host(parsed.hostname or "")
    if parsed.scheme != "https" or host not in _WIBO_DOWNLOAD_HOSTS or not parsed.path:
        raise WiboError(
            f"wibo release asset download URL is not a trusted GitHub https host: {url!r}"
        )
    return url


#: Redirect hops followed before a wibo GET gives up.
_MAX_WIBO_REDIRECTS = 10
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _get_with_trusted_redirects(
    url: str, trust: Callable[[str], str], max_bytes: int, label: str, verb: str
) -> tuple[bytes | None, str]:
    """GET *url*, following redirects only while *trust* accepts each hop.

    Returns the body (``None`` past *max_bytes*) and the URL that answered.
    Each hop is a stream closed before the next GET, so a multi-redirect
    download does not pin one connection (and its pool slot) per hop until GC,
    and the body is read with a running cap, so an oversized response is
    refused before it is all in memory.
    """
    import httpx  # Defer to save ~46 ms on non-wibo startup.

    current = trust(url)
    for _ in range(_MAX_WIBO_REDIRECTS):
        try:
            with httpx.stream(
                "GET", current, timeout=_NETWORK_TIMEOUT_S, follow_redirects=False, trust_env=False
            ) as resp:
                if resp.status_code in _REDIRECT_STATUSES:
                    location = resp.headers.get("location")
                    if not location:
                        raise WiboError(f"{label} redirect missing Location from {current!r}")
                    current = trust(urljoin(current, location))
                    continue
                resp.raise_for_status()
                return read_capped_body(resp, max_bytes), current
        except httpx.HTTPError as exc:
            raise WiboError(f"Failed to {verb} {label} from {current!r}: {exc}") from exc
    raise WiboError(f"{label} exceeded redirect limit from {url!r}")


def _download_with_trusted_redirects(url: str, asset_name: str) -> bytes:
    """The body of *url*, following redirects only while each hop stays on the allow-list."""
    body, _ = _get_with_trusted_redirects(
        url,
        _trusted_wibo_download_url,
        _MAX_WIBO_DOWNLOAD_BYTES,
        f"wibo asset {asset_name}",
        "download",
    )
    if body is None:
        raise WiboError(f"wibo asset exceeds {_MAX_WIBO_DOWNLOAD_BYTES:,} bytes: {asset_name}")
    return body


def _trusted_wibo_metadata_url(url: str) -> str:
    """Return *url* when it is https on ``api.github.com``; else raise."""
    parsed = urlparse(url.strip())
    host = fold_host(parsed.hostname or "")
    if parsed.scheme != "https" or host not in _WIBO_METADATA_HOSTS or not parsed.path:
        raise WiboError(f"wibo release metadata URL is not https://api.github.com: {url!r}")
    return url.strip()


def _read_release_metadata() -> dict[str, Any]:
    """Fetch and parse the pinned release metadata from GitHub.

    Redirects are followed only while each hop stays on ``api.github.com``.
    The tag URL is a same-host 302; an off-host ``Location`` would
    substitute the JSON that supplies the asset digest.
    """
    body, current = _get_with_trusted_redirects(
        _WIBO_API_URL,
        _trusted_wibo_metadata_url,
        _MAX_WIBO_METADATA_BYTES,
        "wibo release metadata",
        "fetch",
    )
    if body is None:
        raise WiboError(f"wibo release metadata exceeds {_MAX_WIBO_METADATA_BYTES:,} bytes")
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise WiboError(f"Invalid JSON in wibo release metadata from {current!r}: {exc}") from exc
    if not isinstance(data, dict):
        raise WiboError("Invalid wibo release metadata response")
    return data


def _dest_matches_pin(dest: Path, asset_name: str) -> bool:
    """Whether *dest* already holds the pinned bytes for *asset_name*."""
    pinned = _WIBO_SHA256.get(asset_name)
    if pinned is None:
        return False
    try:
        # Stream the digest: a whole-file ``read_bytes`` would pin the asset
        # in memory only to answer a yes/no pin check on rerun.
        return sha256_file(dest) == pinned.lower()
    except OSError:
        return False


#: Serializes :func:`download_wibo` so concurrent installers (parallel
#: ``init --install-wibo`` / ``toolchain install-wibo``) share one fetch
#: instead of each racing a pin-miss into a duplicate download.
_DOWNLOAD_LOCK = threading.Lock()


def download_wibo(dest: Path) -> str:
    """Download the pinned wibo release binary to *dest* and return its tag.

    A rerun (``rebrew init --install-wibo`` after a crash before the TOML
    guard lands, or a retried ``install-wibo``) whose *dest* already holds
    the pinned bytes returns the pinned tag without re-fetching: the pin is
    the idempotency key, so the second execution changes nothing.

    Raises WiboError if the asset is not found, download fails,
    or SHA-256 verification fails against the in-tree ``_WIBO_SHA256`` pin.
    """
    asset_name = _wibo_asset_name()
    if _dest_matches_pin(dest, asset_name):
        return _WIBO_VERSION
    with _DOWNLOAD_LOCK:
        # A peer may have published the pin while we waited for the lock.
        if _dest_matches_pin(dest, asset_name):
            return _WIBO_VERSION
        return _download_wibo_locked(dest, asset_name)


def _download_wibo_locked(dest: Path, asset_name: str) -> str:
    """Fetch and publish *asset_name* to *dest*; caller holds :data:`_DOWNLOAD_LOCK`."""
    release = _read_release_metadata()
    tag_name = str(release.get("tag_name", ""))
    if tag_name != _WIBO_VERSION:
        raise WiboError(
            f"wibo release tag {tag_name!r} does not match the pinned {_WIBO_VERSION!r}"
        )
    assets_raw = release.get("assets", [])
    if not isinstance(assets_raw, list):
        raise WiboError("Invalid wibo release metadata: assets is not a list")

    selected_asset: dict[str, Any] | None = None
    for asset in assets_raw:
        if isinstance(asset, dict) and asset.get("name") == asset_name:
            selected_asset = asset
            break

    if selected_asset is None:
        raise WiboError(f"wibo release asset not found: {asset_name}")

    download_url = selected_asset.get("browser_download_url")
    digest = selected_asset.get("digest")
    if not isinstance(download_url, str) or not download_url:
        raise WiboError(f"wibo release asset missing download URL: {asset_name}")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise WiboError(f"wibo release asset missing SHA256 digest: {asset_name}")
    expected_sha256 = digest.removeprefix("sha256:")
    if len(expected_sha256) != 64 or any(
        c not in "0123456789abcdefABCDEF" for c in expected_sha256
    ):
        raise WiboError(f"wibo release asset has malformed SHA256 digest: {asset_name}")
    expected_sha256 = expected_sha256.lower()
    # The metadata digest only corroborates; fetched bytes must match the
    # in-tree pin, so a republished asset or rewritten digest cannot substitute.
    pinned_sha256 = _WIBO_SHA256.get(asset_name)
    if pinned_sha256 is None:
        raise WiboError(f"no in-tree SHA256 pin for wibo asset: {asset_name}")
    if expected_sha256 != pinned_sha256:
        raise WiboError(
            f"wibo release digest does not match the in-tree pin for {asset_name}: "
            f"metadata {expected_sha256}, pin {_WIBO_VERSION} {pinned_sha256}"
        )
    expected_sha256 = pinned_sha256
    # Validate before the GET: a poisoned browser_download_url never leaves
    # the process (SSRF against link-local/intranet listeners).
    download_url = _trusted_wibo_download_url(download_url)

    body = _download_with_trusted_redirects(download_url, asset_name)

    actual_sha256 = hashlib.sha256(body).hexdigest()
    if actual_sha256 != expected_sha256:
        raise WiboError(
            f"SHA256 mismatch for downloaded wibo: expected {expected_sha256}, got {actual_sha256}"
        )

    atomic_write_bytes(dest, body, mode=0o500)
    return tag_name


def find_wibo(project_root: Path | None = None) -> Path | None:
    """Find wibo from PATH first, then from project-local tools/wibo."""
    found_in_path = shutil.which("wibo")
    if found_in_path:
        return Path(found_in_path)

    if project_root is None:
        return None

    local_wibo = project_root / _WIBO_DEFAULT_PATH
    if local_wibo.exists() and local_wibo.is_file():
        return local_wibo
    return None
