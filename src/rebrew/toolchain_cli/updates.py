"""updates.py — Upstream pin drift and GitHub commit-SHA helpers for toolchains."""

from __future__ import annotations

import threading
lazy import re

lazy import httpx
lazy import tenacity

lazy from rebrew.compiler.toolchain import ToolchainError
lazy from rebrew.toolchain_cli.vendor import HTTP_ATTEMPTS, HTTP_RETRY_BACKOFF_S
lazy from rebrew.utils import RETRYABLE_HTTP_STATUS, read_capped_body

__all__ = [
    "CODELOAD_RE",
    "COMMIT_SHA_PATTERN",
    "GITHUB_SHA_MEDIA_TYPE",
    "MAX_LIVE_SHA_BYTES",
    "MOVING_RELEASE",
    "MOVING_RELEASE_URL_MARKERS",
    "SHA_REPLY_EXCERPT_CHARS",
    "STATUS_COMMIT_SNAPSHOT",
    "STATUS_CURRENT",
    "STATUS_STATIC_ASSET",
    "codeload_pattern",
    "codeload_ref",
    "github_auth_headers",
    "is_moving_release_url",
    "live_commit_sha",
    "names_pinned_commit",
]

#: ``check-updates`` row values. The ``static`` spellings mark a source
#: that cannot drift: an immutable release asset, or a snapshot whose profile
#: name carries the pinned commit. The nightly gate in
#: ``.github/workflows/toolchain-sync.yml`` allowlists these exact strings, so
#: ``tests/test_ci_pins.py`` fails when the two sides drift apart.
STATUS_CURRENT = "current"
STATUS_STATIC_ASSET = "static (immutable release asset)"
STATUS_COMMIT_SNAPSHOT = "static (snapshot named by its commit)"

#: Cap on the ``live_commit_sha`` GitHub API reply, applied while it streams
#: in.  The reply is the 40-byte sha alone (``GITHUB_SHA_MEDIA_TYPE``); 1 MiB
#: is generous (same bound as wibo release metadata).
MAX_LIVE_SHA_BYTES = 1024**2

#: GitHub media type for the commit endpoint that answers with the sha alone.
#: The default JSON lists the commit's files with their patches: 1,184,601
#: bytes for archaic-msvc/msvc710_sp1, past ``MAX_LIVE_SHA_BYTES``.
GITHUB_SHA_MEDIA_TYPE = "application/vnd.github.sha"

#: A commit sha as the pins in `SOURCES` record it.
COMMIT_SHA_PATTERN = r"[0-9a-f]{40}"
_COMMIT_SHA_RE: re.Pattern[str] | None = None
_COMMIT_SHA_RE_LOCK = threading.Lock()

#: Characters of a reply that is not a sha quoted in the error.
SHA_REPLY_EXCERPT_CHARS = 80

#: A GitHub codeload tarball: owner, repository, and the branch (``refs/heads/<b>``)
#: or the commit (40 hex, recompile-toolchains 1.18.0's form) it names.
CODELOAD_RE = (
    r"https://codeload\.github\.com/([^/]+)/([^/]+)/tar\.gz/"
    r"(?:refs/heads/([A-Za-z0-9._-]+)|refs/tags/([A-Za-z0-9._-]+)|([0-9a-f]{40}))"
)
_CODELOAD_PATTERN: re.Pattern[str] | None = None
_CODELOAD_PATTERN_LOCK = threading.Lock()

MOVING_RELEASE = "Last-CI-build"

#: URL fragments naming a ref upstream can republish in place: a moving
#: release tag (``Last-CI-build``, GitHub ``/latest/``, a release under a
#: branch name), or a codeload tag ref (``refs/tags/…`` — tags are mutable
#: where a 40-hex commit pin is not). A sha256 pin on one of these still
#: verifies bytes at download time, but the upstream can move to different
#: bytes under the same URL, so ``check-updates`` must re-download and
#: re-hash instead of reporting the source static. The branch-named
#: releases present in the vendored manifest (``download/main/``,
#: ``download/master/``) are the same shape.
MOVING_RELEASE_URL_MARKERS = (
    MOVING_RELEASE,
    "/releases/download/latest/",
    "/releases/download/main/",
    "/releases/download/master/",
    "/releases/download/release/",
    "/releases/download/cp/",
    "/releases/download/initial/",
    "/releases/download/n64/",
    "/tar.gz/refs/tags/",
)


def is_moving_release_url(url: str) -> bool:
    """True when *url* names a ref upstream can republish under the same URL.

    Besides the markers above, any GitHub release tag carrying no digit
    (``stable``, ``nightly``, ``beta`` …) names no immutable version, so
    upstream can republish the asset in place: a versionless tag is
    moving however it is spelled. Versioned tags (``0.17``, ``fe8j-v1``,
    ``2026-11-10``) stay static, as the test above pins. A ``-latest``
    asset name (``ps2dev-ubuntu-latest.tar.gz``) under a versioned tag is
    moving too: the release can be re-cut in place, and the file name
    promises no version a re-hash could be checked against. The same
    holds for a ``-snapshot`` asset name (``ow-snapshot.tar.xz`` under a
    dated ``-Build`` tag): the name itself promises a rolling snapshot,
    not the version the tag spells, so only a re-hash can tell whether
    upstream rebuilt it in place.
    """
    if any(marker in url for marker in MOVING_RELEASE_URL_MARKERS):
        return True
    asset = url.rsplit("/", 1)[-1]
    if "-latest" in asset or "-snapshot" in asset:
        return True
    parts = url.split("/releases/download/", 1)
    if len(parts) == 2:
        tag = parts[1].split("/", 1)[0]
        return bool(tag) and not any(char.isdigit() for char in tag)
    return False


def names_pinned_commit(name: str, commit: str) -> bool:
    """True when a ``-`` part of profile *name* abbreviates the pinned *commit*.

    ``ack-6.2-7afa32a-linux386`` is upstream at ``7afa32a...``. Seven
    characters is git's shortest default abbreviation.
    """
    return any(len(part) >= 7 and commit.startswith(part) for part in name.split("-"))


def codeload_pattern() -> re.Pattern[str]:
    """Compiled codeload pattern (module import lazily loads ``re``)."""
    with _CODELOAD_PATTERN_LOCK:
        global _CODELOAD_PATTERN
        if _CODELOAD_PATTERN is None:
            _CODELOAD_PATTERN = re.compile(CODELOAD_RE)
        return _CODELOAD_PATTERN


def _commit_sha_re() -> re.Pattern[str]:
    """Compiled commit-sha pattern (module import lazily loads ``re``)."""
    with _COMMIT_SHA_RE_LOCK:
        global _COMMIT_SHA_RE
        if _COMMIT_SHA_RE is None:
            _COMMIT_SHA_RE = re.compile(COMMIT_SHA_PATTERN)
        return _COMMIT_SHA_RE


def codeload_ref(m: re.Match[str]) -> str:
    """The ref whose head a codeload pin is compared with: its branch or tag,
    or ``HEAD`` (the default branch) for a pin that names a commit."""
    return m.group(3) or m.group(4) or "HEAD"


def github_auth_headers() -> dict[str, str]:
    """GitHub API headers (auth when GH_TOKEN/GITHUB_TOKEN is set).

    The token is stripped, so a value read from a file
    (``GH_TOKEN=$(cat token)``) does not carry its trailing newline into
    the header and earn a silent 401. A value still holding a control or
    space character after stripping is refused here rather than sent:
    ``rebrew cfg effective`` reports the same defect under ``env_errors``.
    """
    import os

    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    base = {"User-Agent": "rebrew-toolchain"}
    if token:
        if not token.isascii() or any(not 33 <= ord(c) <= 126 for c in token):
            raise ToolchainError(
                "GH_TOKEN/GITHUB_TOKEN is not a printable ASCII header value",
                kind="validation",
            )
        base["Authorization"] = f"Bearer {token}"
    return base


def live_commit_sha(
    owner: str,
    repo: str,
    branch: str,
    *,
    client: httpx.Client | None = None,
) -> str:
    """Head commit SHA of the requested GitHub ref, without downloading the archive.

    A transport failure or a retryable status is retried on the module's
    shared backoff: check-updates loops this once per source, and one 502
    from the API otherwise turns the nightly drift gate red without the pin
    having moved. A non-retryable status (404, 403) is raised on the first
    attempt, so a wrong repository still reports itself.
    """
    # Quote each segment (the branch keeps its slashes: GitHub takes the
    # remainder as the ref): a ``..``/``?``/``#`` in a manifest-sourced
    # owner/repo/branch must not escape this path and carry GH_TOKEN to
    # another api.github.com endpoint. ``quote`` leaves ``.`` unescaped,
    # so the dot segments that traversal needs are refused outright.
    from urllib.parse import quote

    import httpx

    for label, value in (("owner", owner), ("repo", repo), ("branch", branch)):
        if (
            not value
            or any(part in ("", ".", "..") for part in value.split("/"))
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)
        ):
            raise ToolchainError(
                f"GitHub API {label} is not a safe path segment: {value!r}", kind="validation"
            )
    url = (
        f"https://api.github.com/repos/{quote(owner, safe='')}/"
        f"{quote(repo, safe='')}/commits/{quote(branch, safe='/')}"
    )

    def _is_retryable(exc: BaseException) -> bool:
        # A non-retryable status (404, 403) is an answer, not a blip: tenacity
        # re-raises it on the first attempt so a wrong repo reports itself.
        # ToolchainError (oversized / non-sha reply) is a refused answer too:
        # retrying only re-reads the same capped body.
        if isinstance(exc, httpx.HTTPStatusError):
            return exc.response.status_code in RETRYABLE_HTTP_STATUS
        return isinstance(exc, httpx.HTTPError)

    def _fetch() -> str:
        # No automatic redirects: an off-host Location would still receive the
        # optional GH_TOKEN Authorization header before httpx's strip runs.
        # The stream closes on every exit path: check-updates loops this once
        # per source, and an unclosed response pins the connection until GC.
        headers = {**github_auth_headers(), "Accept": GITHUB_SHA_MEDIA_TYPE}
        stream_ctx = (
            client.stream(
                "GET",
                url,
                headers=headers,
                timeout=20,
                follow_redirects=False,
            )
            if client is not None
            else httpx.stream(
                "GET",
                url,
                headers=headers,
                timeout=20,
                follow_redirects=False,
                trust_env=False,
            )
        )
        with stream_ctx as resp:
            resp.raise_for_status()
            raw = read_capped_body(resp, MAX_LIVE_SHA_BYTES)
        if raw is None:
            raise ToolchainError(
                f"GitHub API reply for {owner}/{repo}@{branch} exceeds {MAX_LIVE_SHA_BYTES:,} bytes",
                kind="validation",
            )
        sha = raw.decode("ascii", errors="replace").strip()
        if not _commit_sha_re().fullmatch(sha):
            raise ToolchainError(
                f"GitHub API reply for {owner}/{repo}@{branch} is not a commit sha: "
                f"{sha[:SHA_REPLY_EXCERPT_CHARS]!r}",
                kind="validation",
            )
        return sha

    retrying = tenacity.Retrying(
        stop=tenacity.stop_after_attempt(HTTP_ATTEMPTS),
        retry=tenacity.retry_if_exception(_is_retryable),
        wait=tenacity.wait_exponential(multiplier=HTTP_RETRY_BACKOFF_S, exp_base=2),
        reraise=True,
    )
    return retrying(_fetch)
