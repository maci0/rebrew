"""vendor.py — Pinned toolchain download verification, archive extraction, and vendoring helpers."""

from __future__ import annotations

import logging
from typing import Any
lazy import re
lazy import shutil
lazy import time
lazy from collections.abc import Callable
lazy from dataclasses import replace
lazy from pathlib import Path

lazy import tenacity

lazy from rebrew.cli import error_exit
lazy from rebrew.compiler.toolchain import ToolchainError
lazy from rebrew.utils import fold_host, remove_tree, tail_text

logger = logging.getLogger(__name__)

__all__ = [
    "DOWNLOAD_REDIRECT_LIMIT",
    "EXTRACT_TIMEOUT_S",
    "HTTP_ATTEMPTS",
    "HTTP_RETRY_BACKOFF_S",
    "MAX_PINNED_DOWNLOAD_BYTES",
    "TOOLCHAIN_DOWNLOAD_HOST_SUFFIXES",
    "TRACKED_META_PATTERNS",
    "abort_incomplete_vendor",
    "download_pinned_url",
    "extract_7z",
    "flatten_wrapper_dir",
    "probe_vendored",
    "safe_extract_tar",
    "trusted_toolchain_download_host",
    "trusted_toolchain_download_url",
    "validate_7z_listing",
    "vendor_tree_complete",
]

#: Cap on each archive-extraction subprocess in `rebrew toolchain vendor`
#: (matches the curl download timeout).  Without it a stuck filesystem or
#: an unzip prompting for an encrypted-archive password hangs forever.
EXTRACT_TIMEOUT_S = 1800

#: Redirect hops a pinned download may follow before giving up.  Bounded
#: because every hop re-validates the host, and an unbounded chain would
#: otherwise loop.
DOWNLOAD_REDIRECT_LIMIT = 10

#: Transport attempts for one GitHub request, and the base delay (seconds) of
#: the exponential backoff between them (``base * 2**attempt``).  Shared by the
#: pinned-media download (budget: per redirect target) and the upstream commit
#: lookup: both are single requests whose one transient failure is a mirror
#: blip, not a source that moved.
HTTP_ATTEMPTS = 3
HTTP_RETRY_BACKOFF_S = 0.5

#: Cap on a pinned download's body.  The sha256 pin is checked only after the
#: body lands, so without a running cap a compromised mirror could stream
#: without bound and fill the disk before the pin ever runs (DoS).  Toolchain
#: media is a few hundred MiB at most; 2 GiB leaves generous headroom.
MAX_PINNED_DOWNLOAD_BYTES = 2 * 1024**3

#: Tracked repo metadata kept when a vendored host tree is cleared or
#: refreshed.  Docker build inputs, wrapper scripts, the pinned media and the
#: per-toolchain docs are repo content, never vendored payload.
TRACKED_META_PATTERNS = (
    "Dockerfile",
    "pak_extract.py",
    "wrapper-common.sh",
    ".dockerignore",
    "*.sh",
    "*.tar.xz",
    "*.md",
)

#: Host suffixes pinned toolchain media may resolve to (and redirect through).
#: A compromised CDN Location must not pivot ``httpx`` at link-local /
#: intranet listeners (same SSRF class as :mod:`rebrew.wibo`).
#: Every suffix here is the publisher host of a ``toolchains.json`` source
#: URL (``tests/test_toolchain.py`` fails when a manifest host drops off
#: this list, so a new source publisher cannot land un-downloadable);
#: ``archive.org`` covers the ``ia801234.us.archive.org`` spelling a
#: source may carry.  The sha256 pin still gates the bytes, so admitting
#: a publisher host widens the redirect surface, never the trust in the
#: payload.
TOOLCHAIN_DOWNLOAD_HOST_SUFFIXES = frozenset(
    {
        "github.com",
        "githubusercontent.com",
        "gnu.org",
        "archive.org",
        "bootlin.com",
        "devkitpro.org",
        "launchpadcontent.net",
        "llvm.org",
        "sourceforge.net",
        "tho-otto.de",
        "winworldpc.com",
    }
)


_TOOLCHAIN_DOWNLOAD_HOST_DOT_SUFFIXES: tuple[str, ...] = tuple(
    "." + suffix for suffix in TOOLCHAIN_DOWNLOAD_HOST_SUFFIXES
)


def _is_trusted_folded_host(host: str) -> bool:
    return host in TOOLCHAIN_DOWNLOAD_HOST_SUFFIXES or host.endswith(
        _TOOLCHAIN_DOWNLOAD_HOST_DOT_SUFFIXES
    )


def trusted_toolchain_download_host(hostname: str | None) -> bool:
    """True when *hostname* is exactly an allow-listed suffix or a subdomain."""
    if not hostname:
        return False
    return _is_trusted_folded_host(fold_host(hostname))


def trusted_toolchain_download_url(url: str) -> str:
    """Return *url* when it is https on an allow-listed download host; else raise.

    Mirrors ``rebrew.wibo._trusted_wibo_download_url``: pinned SOURCES URLs
    and their CDN redirects stay on known publishers; off-list hosts are refused
    before bytes are fetched.
    """
    from urllib.parse import urlparse

    stripped = url.strip()
    parsed = urlparse(stripped)
    hostname = parsed.hostname
    if (
        parsed.scheme != "https"
        or not hostname
        or not _is_trusted_folded_host(fold_host(hostname))
        or not parsed.path
    ):
        raise ToolchainError(
            f"toolchain download URL is not a trusted https host: {url!r}", kind="validation"
        )
    return stripped


def safe_extract_tar(archive: Path, dest: Path, *, strip_components: int = 0) -> None:
    """Extract *archive* into *dest* with PEP 706 ``filter='data'`` containment.

    Replaces ``tar xf`` so a compromised pin cannot write ``../`` or absolute
    members outside *dest* (zip-slip).  *strip_components* mirrors
    ``tar --strip-components``.  A hard link to or over a directory is refused:
    tarfile would give that directory the link's file mode and lock its contents.
    """
    import tarfile

    dest.mkdir(parents=True, exist_ok=True)
    dest_root = dest.resolve()

    def contained(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo:
        kept = tarfile.data_filter(member, path)
        if kept.islnk() and any((dest_root / n).is_dir() for n in (kept.name, kept.linkname)):
            raise ToolchainError(
                f"refusing tar hard link to or over a directory: {member.name!r}",
                kind="validation",
            )
        return kept

    try:
        with tarfile.open(archive) as tf:
            if strip_components <= 0:
                tf.extractall(dest, filter=contained)  # ruff: ignore[tarfile-unsafe-members] -- wraps data_filter
                return
            for member in tf.getmembers():
                # ``filter='data'`` below already refuses absolute members, but
                # ``lstrip('/')`` here would silently re-root ``/abs`` under
                # *dest* instead of refusing the archive.  Refuse outright.
                if member.name.startswith(("/", "\\")) or (
                    len(member.name) > 1 and member.name[1] == ":"
                ):
                    raise ToolchainError(
                        f"refusing absolute tar member: {member.name!r}", kind="validation"
                    )
                name = member.name
                parts = Path(name).parts
                if ".." in parts:
                    raise ToolchainError(
                        f"refusing unsafe tar member: {member.name!r}", kind="validation"
                    )
                if len(parts) <= strip_components:
                    continue
                stripped = str(Path(*parts[strip_components:]))
                if member.islnk():
                    link = Path(member.linkname)
                    if (
                        link.is_absolute()
                        or ".." in link.parts
                        or len(link.parts) <= strip_components
                    ):
                        raise ToolchainError(
                            f"refusing unsafe tar hard link: {member.linkname!r}",
                            kind="validation",
                        )
                    member.linkname = str(Path(*link.parts[strip_components:]))
                member.name = stripped
                target = (dest_root / stripped).resolve()
                if not target.is_relative_to(dest_root):
                    raise ToolchainError(
                        f"refusing path escape in tar member: {name!r}", kind="validation"
                    )
                tf.extract(member, dest, filter=contained)
    except (tarfile.TarError, EOFError, KeyError, ValueError) as exc:
        raise ToolchainError(f"refusing unreadable tar archive {archive.name}: {exc}") from exc
    except RecursionError as exc:
        # tarfile retries a link it cannot create by extracting the member it
        # resolves to; a symlink resolving to itself (target "") never ends.
        raise ToolchainError(
            f"refusing tar archive {archive.name}: a link member resolves to itself",
            kind="validation",
        ) from exc


def validate_7z_listing(text: str, dest_root: Path, archive: Path | None = None) -> None:
    """Refuse any 7z entry that could escape *dest_root* or plant a link.

    ``7z x`` honors ``../``, absolute, backslash, and symlink entries, so the
    listing is checked before extraction, not after. Entries are plain files
    or directories only; links are refused outright (toolchain trees carry
    none the build needs). ``Path`` is checked raw, not resolved, so a
    ``..`` segment is seen as written.

    The listing is an ambiguous format: 7z prints member names verbatim, so
    a name containing a newline continues on its own listing line, and a
    second ``Attributes`` line for one ``Path`` (or a bare continuation line
    while a member is open) would desynchronize this check from the member
    7z actually extracts. Both shapes refuse the whole listing.
    """
    archive_str = str(archive) if archive is not None else None
    control_char_search = re.compile(r"[\x00-\x1f\x7f]").search
    # When *dest_root* is already resolved and empty (or absent), no member can
    # traverse a pre-existing symlink, so resolving it is guaranteed to stay
    # under *dest_root*. A non-empty root keeps the per-entry resolve: name
    # matching is case- and normalization-sensitive on some filesystems.
    existing_top: frozenset[str] | None
    if dest_root.resolve() == dest_root:
        try:
            existing_top = frozenset() if next(dest_root.iterdir(), None) is None else None
        except FileNotFoundError:
            existing_top = frozenset()
        except OSError:
            existing_top = None
    else:
        existing_top = None

    path: str | None = None
    attrs: str | None = None

    def _flush(current_path: str | None, current_attrs: str | None) -> None:
        if current_path is None:
            return
        # `7z l` opens with the archive's own path (often absolute); skip it.
        if archive_str is not None and current_path == archive_str:
            return
        if "\x00" in current_path:
            raise ToolchainError(f"refusing unsafe 7z member: {current_path!r}", kind="validation")
        name = current_path if "\\" not in current_path else current_path.replace("\\", "/")
        if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
            raise ToolchainError(
                f"refusing absolute 7z member: {current_path!r}", kind="validation"
            )
        parts = [part for part in name.split("/") if part not in ("", ".")]
        if ".." in parts:
            raise ToolchainError(f"refusing unsafe 7z member: {current_path!r}", kind="validation")
        if (
            parts
            and existing_top is None
            and not (dest_root / Path(*parts)).resolve().is_relative_to(dest_root)
        ):
            raise ToolchainError(f"refusing 7z member escape: {current_path!r}", kind="validation")
        # 7z attributes: D=directory, l=symbolic link; a symlink entry would
        # let later file entries (even contained names) write through it.
        if current_attrs is not None and "l" in current_attrs:
            raise ToolchainError(f"refusing 7z symlink member: {current_path!r}", kind="validation")

    for line in text.splitlines():
        if line.startswith("Path = "):
            _flush(path, attrs)
            path, attrs = line.removeprefix("Path = "), None
            if control_char_search(path) is not None:
                raise ToolchainError(
                    f"refusing 7z member with control character: {path!r}", kind="validation"
                )
        elif line.startswith("Attributes = "):
            if path is not None and attrs is not None:
                raise ToolchainError(
                    f"refusing ambiguous 7z listing: second Attributes line for member {path!r}",
                    kind="validation",
                )
            attrs = line.removeprefix("Attributes = ")
        elif not line.strip():
            _flush(path, attrs)
            path, attrs = None, None
        elif path is not None and " = " not in line:
            # A bare line inside an open member block: a member name with an
            # embedded newline (7z prints names verbatim) -- the check above
            # would validate a different name than 7z extracts.
            raise ToolchainError(
                f"refusing ambiguous 7z listing line for member {path!r}: {line!r}",
                kind="validation",
            )
    _flush(path, attrs)


def extract_7z(archive: Path, dest: Path, *, timeout: float = 600) -> None:
    """Extract *archive* into *dest* after validating its listing.

    Mirrors :func:`safe_extract_tar` for the ``7z`` tool: validate every
    entry first, then extract with links stored as plain files
    (``-snl-``) so nothing can redirect a later write outside *dest*.
    The caller runs this on a sha256-pinned download; a compromised pin
    must not gain writes outside *dest*.
    """
    import subprocess

    from rebrew.utils import argv_operand, run_process_group

    dest.mkdir(parents=True, exist_ok=True)
    dest_root = dest.resolve()
    try:
        listed = run_process_group(
            ["7z", "l", "-slt", "--", argv_operand(archive)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolchainError(
            f"7z listing timed out: {exc}", kind="invocation", retryable=True
        ) from exc
    except OSError as exc:
        raise ToolchainError(
            f"7z not available to list {archive.name}: {exc}", kind="missing"
        ) from exc
    if listed.returncode != 0:
        detail = tail_text((listed.stderr or listed.stdout or "").strip(), 500)
        raise ToolchainError(f"7z could not list {archive.name}: {detail}", kind="invocation")
    validate_7z_listing(listed.stdout or "", dest_root, archive)
    try:
        done = run_process_group(
            ["7z", "x", "-y", "-snl-", f"-o{dest}", "--", argv_operand(archive)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolchainError(
            f"7z extraction timed out: {exc}", kind="invocation", retryable=True
        ) from exc
    except OSError as exc:
        raise ToolchainError(
            f"7z not available to extract {archive.name}: {exc}", kind="missing"
        ) from exc
    if done.returncode != 0:
        detail = tail_text((done.stderr or done.stdout or "").strip(), 500)
        raise ToolchainError(f"7z could not extract {archive.name}: {detail}", kind="invocation")


def download_pinned_url(
    url: str,
    dest: Path,
    *,
    timeout: float = 1800,
    sleep: Callable[[float], None] | None = None,
) -> None:
    """Download *url* to *dest*, following redirects only while hosts stay trusted.

    Replaces ``curl -sL`` so a poisoned ``Location`` cannot SSRF the workstation
    (metadata endpoints, intranet) before the sha256 pin check runs.

    A transport failure is retried (a multi-hundred-MB media fetch over a
    flaky link is the common case, and the caller's sha256 check makes a
    re-fetch safe).  Bytes land in a sibling ``.part`` file and replace
    *dest* only after the body completes, so a crash mid-stream never leaves
    a short archive that reads as a complete download, and a failed retry
    does not truncate a prior good *dest*.  The retry budget is per redirect
    target: following a redirect does not spend an attempt, so a multi-hop
    chain still gets the full budget on the hop that actually transfers bytes.
    """
    import uuid
    from urllib.parse import urljoin

    import httpx

    nap = sleep if sleep is not None else time.sleep
    current = trusted_toolchain_download_url(url)

    def _fetch_hop(hop_url: str) -> str | None:
        staging = dest.parent / f".{dest.name}.{uuid.uuid4().hex}.part"
        try:
            with httpx.stream(
                "GET", hop_url, timeout=timeout, follow_redirects=False, trust_env=False
            ) as resp:
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        raise ToolchainError(
                            f"toolchain download redirect missing Location from {hop_url!r}",
                            kind="validation",
                        )
                    return trusted_toolchain_download_url(urljoin(hop_url, location))
                resp.raise_for_status()
                received = 0
                dest.parent.mkdir(parents=True, exist_ok=True)
                with staging.open("wb") as fh:
                    for chunk in resp.iter_bytes():
                        received += len(chunk)
                        if received > MAX_PINNED_DOWNLOAD_BYTES:
                            raise ToolchainError(
                                f"toolchain download exceeds {MAX_PINNED_DOWNLOAD_BYTES:,} bytes from {hop_url!r}",
                                kind="validation",
                            )
                        fh.write(chunk)
                staging.replace(dest)
                return None
        except BaseException:
            staging.unlink(missing_ok=True)
            raise

    for _hop in range(DOWNLOAD_REDIRECT_LIMIT):
        retrying = tenacity.Retrying(
            stop=tenacity.stop_after_attempt(HTTP_ATTEMPTS),
            retry=tenacity.retry_if_exception_type((httpx.HTTPError, OSError)),
            wait=tenacity.wait_exponential(multiplier=HTTP_RETRY_BACKOFF_S, exp_base=2),
            sleep=nap,
            reraise=True,
        )
        try:
            next_url = retrying(_fetch_hop, current)
        except (httpx.HTTPError, OSError) as exc:
            # A disk-full / permission failure on the staging write must surface
            # as a ToolchainError with the cause, not escape as an unhandled
            # OSError.  Staging is already unlinked in ``_fetch_hop``.
            raise ToolchainError(
                f"toolchain download failed from {current!r}: {exc}", kind="invocation"
            ) from exc
        if next_url is None:
            return
        # A redirect consumed this hop without transferring bytes; the next hop
        # starts a fresh transport budget.  A chain longer than the limit still
        # terminates.
        current = next_url
    raise ToolchainError(
        f"toolchain download exceeded redirect limit from {url!r}", kind="validation"
    )


def flatten_wrapper_dir(payload: Path, extract_dir: Path) -> None:
    """Move *payload*'s children into *extract_dir*, unwrapping a single
    top-level directory first (``TC/``, ``mingw32/``) so the host tree has
    the same flat shape as every other toolchain."""
    # Sorted by name: iterdir() follows readdir order, so the move order (and
    # which unsafe child a hostile archive names first) must not depend on
    # the filesystem that staged the payload.
    children = sorted(payload.iterdir(), key=lambda p: p.name)
    contents = [p for p in children if p.is_dir() and not p.is_symlink()]
    if len(contents) == 1 and not any(p.is_file() or p.is_symlink() for p in children):
        payload = contents[0]
        children = sorted(payload.iterdir(), key=lambda p: p.name)
    extract_root = extract_dir.resolve()
    for child in children:
        # Symlink / ``..`` members would let a hostile archive escape *extract_dir*
        # (zip-slip class) after the sha256 pin check of a compromised pin.
        if child.is_symlink() or child.name in {".", ".."}:
            raise ToolchainError(
                f"refusing unsafe path in toolchain archive: {child.name!r}", kind="validation"
            )
        dest = (extract_dir / child.name).resolve()
        if not dest.is_relative_to(extract_root):
            raise ToolchainError(
                f"refusing path escape in toolchain archive: {child.name!r}", kind="validation"
            )
        # shutil.move: *payload* is staged in the system temp dir, often tmpfs,
        # so a bare rename into the on-disk tree fails with EXDEV.
        shutil.move(child, extract_dir / child.name)


def probe_vendored(spec: Any, host: Path) -> Path | None:
    """Locate the toolchain's binary under *host*, or ``None`` if absent.

    Falls back to the pre-``source/`` flat layout, so a tree vendored before
    the canonical nesting still resolves.
    """
    from rebrew.compiler.toolchain import vendored_binary

    probe = vendored_binary(replace(spec, host_path=host))
    if probe is None:
        probe = vendored_binary(replace(spec, host_path=host / "source"))
    return probe


def vendor_tree_complete(host: Path, name: str) -> bool:
    """True when *host* already holds a usable vendored compiler for *name*.

    Used so a failed prior ``vendor`` (empty or partial ``source/``) can be
    retried instead of refusing to clobber forever.
    """
    from rebrew.compiler.toolchain import get_toolchain

    return probe_vendored(get_toolchain(name), host) is not None


def abort_incomplete_vendor(extract_dir: Path, msg: str, *, json_mode: bool) -> None:
    """Remove a partial extract tree, then exit — so the next vendor can retry."""
    if extract_dir.exists():
        # remove_tree clears read-only tar members Windows refuses to unlink;
        # a stranded partial tree would make the next vendor refuse to clobber.
        try:
            remove_tree(extract_dir)
        except OSError as exc:
            logger.warning(
                "could not remove incomplete vendor tree %s (%s); next vendor run may refuse to clobber it",
                extract_dir,
                exc,
            )
    error_exit(msg, json_mode=json_mode)
