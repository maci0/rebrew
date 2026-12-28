"""Filestore, URL download, workspace confinement, and retained snapshot staging."""

from __future__ import annotations

import contextlib
import logging
import threading
lazy import dataclasses
lazy import hashlib
lazy import ipaddress
lazy import os
lazy import stat
lazy import tempfile
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any
lazy from urllib.parse import urlsplit, urlunsplit

lazy import httpx

lazy from rebrew import telemetry
lazy from rebrew.coverage.input_contract import CoverageInputError
lazy from rebrew.errors import RebrewError, WorkerAddressCommentPatternError
lazy from rebrew.metadata.sqlite import DATABASE_FILENAME
lazy from rebrew.ops.core import (
    APPLY_METADATA_FILE,
    COVERAGE_INPUT_UNVERIFIED,
    DNS_SLOTS,
    DNS_TIMEOUT_SECONDS,
    DOWNLOAD_CHUNK_BYTES,
    DOWNLOAD_TIMEOUT_SECONDS,
    ENGINE_STATE_DIRS,
    MAX_READSET_FILE_BYTES,
    SHA256_RE,
    OpsError,
    WorkerConfig,
    apply_project_cflags,
    bounded,
    check_cancelled,
    check_manifest_size,
    invalid_project_config,
    invalid_request,
    ops_binding,
    step,
)
lazy from rebrew.ops.requests import (
    RetainedFile,
)
lazy from rebrew.utils import (
    declared_length_over_limit,
    path_is_relative_to,
    redact_log_personal_data,
    resolved_path,
    sha256_file,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Binary and project references
# ---------------------------------------------------------------------------


def sha256_hex(text: str) -> str:
    """Return *text* if it is 64 lowercase hex digits, else refuse the request."""
    if SHA256_RE.match(text) is None:
        raise invalid_request("sha256 must be 64 lowercase hex digits")
    return text


def address_va(va: int) -> int:
    """Return *va* if a non-negative int, else refuse the request."""
    # Bool is an int subclass: ``True`` used to pass the ``< 0`` gate and
    # resolve as VA 1. Non-ints (a float that skipped schema checks) must
    # not silently truncate via later ``int(va)`` callers.
    if isinstance(va, bool) or not isinstance(va, int) or va < 0:
        raise invalid_request(f"va must be a non-negative integer, got {va!r}")
    return va


def config_pointer_width(cfg: Any, default: int = 4) -> int:
    """Positive pointer width from *cfg*, or *default* when missing/corrupt.

    ``int(getattr(cfg, "pointer_size", 4) or 4)`` truncated ``4.9`` to 4 and
    turned ``True`` into width 1, so named-decomp offset walks used the wrong
    stride. Only an integral positive width is admitted.
    """
    from rebrew.utils import try_parse_int

    parsed = try_parse_int(getattr(cfg, "pointer_size", default))
    return parsed if parsed is not None and parsed > 0 else default


def stored_file(config: WorkerConfig, key: str, sha256: str) -> Path:
    """The filestore file at *key*, checked to lie under the root and hash to *sha256*.

    Keys follow the backend filestore's rule: relative, clean, ``/``-separated.
    """
    root = config.require_filestore()
    wanted = sha256_hex(sha256)
    parts = key.split("/")
    if not key or "\\" in key or "\0" in key or any(p in ("", ".", "..") for p in parts):
        raise invalid_request("file key must be a clean relative filestore key")
    # A well-formed key the filestore cannot serve is this worker's storage (a
    # missing mount, a corrupt or substituted object), not the request: 500.
    try:
        path = root.joinpath(*parts).resolve(strict=True)
    except FileNotFoundError:
        raise OpsError("no stored file for the key") from None
    if not path_is_relative_to(path, root) or not path.is_file():
        raise OpsError("the key does not name a stored file")
    if sha256_file(path) != wanted:
        raise OpsError("the stored file does not match its sha256")
    return path


_IPV6_NETS: (
    tuple[
        tuple[ipaddress.IPv6Network, ipaddress.IPv6Network],
        ipaddress.IPv6Network,
        ipaddress.IPv6Network,
    ]
    | None
) = None
#: Guards the lazy fill above: ``ThreadingHTTPServer`` handlers call
#: :func:`_embedded_ipv4_is_global` concurrently, and an unlocked
#: check-then-store of the module global races under free-threaded builds.
_IPV6_NETS_LOCK = threading.Lock()


def _ipv6_nets() -> tuple[
    tuple[ipaddress.IPv6Network, ipaddress.IPv6Network],
    ipaddress.IPv6Network,
    ipaddress.IPv6Network,
]:
    """Lazily construct IPv6 embedding networks so ``lazy import ipaddress`` stays deferred."""
    global _IPV6_NETS
    # Every load takes the lock (same barrier rule as ``docker_backed_profiles``):
    # an unlocked warm-path read can observe the tuple reference before its
    # elements are visible under free-threading.
    with _IPV6_NETS_LOCK:
        if _IPV6_NETS is None:
            _IPV6_NETS = (
                # NAT64 well-known prefix and deprecated IPv4-compatible ::a.b.c.d
                (ipaddress.IPv6Network("64:ff9b::/96"), ipaddress.IPv6Network("::/96")),
                ipaddress.IPv6Network("2002::/16"),  # 6to4
                ipaddress.IPv6Network("2001::/32"),  # Teredo
            )
        return _IPV6_NETS


def _embedded_ipv4_is_global(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether the IPv4 address an IPv6 address carries, if any, is public.

    ``is_global`` counts NAT64 and IPv4-compatible addresses as global whatever
    they embed, and a NAT64 gateway forwards ``64:ff9b::a00:1`` to ``10.0.0.1``.
    6to4 and Teredo carry a peer/endpoint IPv4 the same way: a 6to4 relay
    forwards to the embedded endpoint, and a Teredo peer is that peer.
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return True
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_global
    embedding_nets, sixtofour_net, teredo_net = _ipv6_nets()
    if ip in sixtofour_net:
        embedded = ip.sixtofour
        return embedded is not None and _is_public_unicast(embedded)
    if ip in teredo_net:
        peer = ip.teredo
        return peer is not None and _is_public_unicast(peer[1])
    if any(ip in net for net in embedding_nets):
        return _is_public_unicast(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return True


def _is_public_unicast(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """A globally routable unicast address: not multicast or unspecified.

    ``is_global`` alone counts multicast (``ff02::1``) as global, so a
    download pin must also refuse non-unicast forms. Reserved is not refused
    here: the NAT64 well-known prefix (``64:ff9b::/96``) reports reserved
    yet its embedded-IPv4 check above decides whether the gateway forwards
    somewhere public.
    """
    return ip.is_global and not ip.is_multicast and not ip.is_unspecified


def check_download_host(hostname: str) -> str:
    """Resolve *hostname* and return a public address to fetch from.

    A bearer holder must not turn the worker into an SSRF probe of the
    loopback/private network: an IP literal is checked directly, and a DNS
    name is resolved and every address refused when it is not globally
    routable.  A resolution failure (timeout, resolver error, no answer) is
    refused rather than attempted, as an engine error (500): retryable, as a
    failed connection is; only a non-public address is a bad request (400).

    The returned address is pinned by :func:`download_file` so the fetch cannot
    re-resolve to a different (private) address between check and connect
    (DNS-rebinding TOCTOU): the check's answer is the fetch's destination.
    """
    import socket as _socket

    # getaddrinfo blocks with no timeout: a hung resolver would pin this
    # request thread (and its worker slot) for the kernel timeout. A timed-out
    # resolver cannot be cancelled, so retain at most DNS_RESOLUTION_LIMIT of
    # them and refuse further URL lookups until one finishes.
    slots = ops_binding("DNS_SLOTS", DNS_SLOTS)
    if not slots.acquire(blocking=False):
        logger.warning(
            "url host %s resolution refused: resolver slot cap reached (hung lookups retained)",
            hostname,
        )
        raise OpsError("url host cannot be resolved")
    _result: list[Any] = []
    _error: list[BaseException] = []

    _resolve_entered = threading.Event()

    def _resolve() -> None:
        _resolve_entered.set()
        try:
            _result.append(_socket.getaddrinfo(hostname, 443, type=_socket.SOCK_STREAM))
        except BaseException as exc:  # propagated below; resolve runs on a thread
            _error.append(exc)
        finally:
            slots.release()

    try:
        _thread = threading.Thread(target=_resolve, daemon=True)
        _thread.start()
    except BaseException:
        # ``_resolve`` releases in ``finally`` when it runs; release here
        # only when it never entered, or the slot releases twice and the
        # ``BoundedSemaphore`` cap inflates.
        if not _resolve_entered.is_set():
            slots.release()
        raise
    timeout_s = ops_binding("DNS_TIMEOUT_SECONDS", DNS_TIMEOUT_SECONDS)
    _thread.join(timeout_s)
    if _thread.is_alive():
        # The wire detail stays generic (hostname is caller input); the
        # operator log names the host, the budget and the resolver cap.
        logger.warning(
            "url host %s resolution timed out after %s s; refusing the download",
            hostname,
            timeout_s,
        )
        raise OpsError("url host cannot be resolved")
    if _error:
        if isinstance(_error[0], OSError):
            logger.warning("url host %s resolution failed: %s", hostname, _error[0])
            raise OpsError("url host cannot be resolved") from _error[0]
        raise _error[0]
    infos = _result[0]
    if not infos:
        logger.warning("url host %s resolved to no addresses", hostname)
        raise OpsError("url host cannot be resolved")
    pinned = ""
    for info in infos:
        address = info[4][0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            logger.warning("url host %s resolved to a non-IP address %r", hostname, address)
            raise OpsError("url host cannot be resolved") from None
        if not _is_public_unicast(ip) or not _embedded_ipv4_is_global(ip):
            raise invalid_request("url host must be a public address")
        if not pinned:
            pinned = address
    return pinned


def download_file(config: WorkerConfig, url: str, wanted: str, into: Path) -> None:
    """Write the body of a GET of the presigned HTTPS *url* to *into*.

    Redirects are not followed.  A body over ``max_download_bytes`` or one not
    hashing to *wanted* is refused.  Details never carry the URL: its query
    string is a credential.
    """

    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise invalid_request("url must be an https URL")
    from rebrew.config import ALLOW_PRIVATE_DOWNLOAD_ENV, parse_env_bool

    fetch_url = url
    fetch_headers: dict[str, str] = {}
    fetch_extensions: dict[str, Any] = {}
    if not parse_env_bool(
        ALLOW_PRIVATE_DOWNLOAD_ENV,
        os.environ.get(ALLOW_PRIVATE_DOWNLOAD_ENV, ""),
        default=False,
    ):
        hostname = parts.hostname
        pinned = check_download_host(hostname)
        # Pin the validated address: fetch the IP literal, keep the original
        # Host header and TLS SNI so the certificate still verifies against
        # the DNS name.  Without this the HTTP client would re-resolve the
        # name and could land on a private address the check never saw.
        if pinned != hostname:
            authority = f"[{pinned}]" if ":" in pinned else pinned
            if parts.port is not None:
                authority = f"{authority}:{parts.port}"
            fetch_url = urlunsplit(
                (parts.scheme, authority, parts.path, parts.query, parts.fragment)
            )
            fetch_headers["Host"] = parts.netloc
            fetch_extensions["sni_hostname"] = hostname
    limit = config.max_download_bytes
    digest = hashlib.sha256()
    received = 0
    # trust_env=False blocks ambient proxy redirection (a proxy could
    # resolve the name itself and bypass check_download_host), but it also
    # makes httpx ignore SSL_CERT_FILE/SSL_CERT_DIR, so an operator-pinned
    # CA bundle would silently fall back to certifi. Re-apply the operator
    # CA explicitly when present so private-CA downloads keep working.
    import ssl as _ssl

    _cafile = os.environ.get("SSL_CERT_FILE")
    _capath = os.environ.get("SSL_CERT_DIR")
    _verify: Any = True
    if _cafile:
        _verify = _ssl.create_default_context(cafile=_cafile)
    elif _capath:
        _verify = _ssl.create_default_context(capath=_capath)
    refusal: OpsError | None = None
    try:
        # One client span per download, so a slow, denied, or truncated
        # presigned-URL fetch is attributable (the op span ends at the worker
        # boundary). Sends the span's traceparent like the recompile POST;
        # the URL is never an attribute (its query is a credential). An
        # OpsError refusal is re-raised after the span closes so a caller
        # refusal (expired URL, caller gone) does not fail it; only an
        # upstream 5xx does. Transport failures fail the span and land in
        # the except below.
        with telemetry.span("ops.url_download", kind=telemetry.KIND_CLIENT) as opened:
            opened.set("http.request.method", "GET")
            opened.set("http.route", "/download")
            try:
                with (
                    httpx.Client(
                        timeout=DOWNLOAD_TIMEOUT_SECONDS,
                        follow_redirects=False,
                        trust_env=False,
                        verify=_verify,
                    ) as _http,
                    _http.stream(
                        "GET",
                        fetch_url,
                        headers={"traceparent": opened.traceparent, **fetch_headers},
                        extensions=fetch_extensions or None,
                    ) as response,
                    into.open("wb") as out,
                ):
                    opened.set("http.response.status_code", response.status_code)
                    if response.status_code != 200:
                        # Redirects are never followed (follow_redirects=False) and
                        # their Location is never resolved. The backend presigns the
                        # url, so any 3xx, like an upstream 5xx, is a server failure
                        # the caller cannot fix by changing the request.
                        if 300 <= response.status_code < 400 or response.status_code >= 500:
                            raise OpsError(f"url answered HTTP {response.status_code}")
                        raise invalid_request(f"url answered HTTP {response.status_code}")
                    declared = response.headers.get("Content-Length", "")
                    if declared_length_over_limit(declared, limit):
                        raise invalid_request(f"url names more than {limit:,} bytes")
                    for chunk in response.iter_bytes(DOWNLOAD_CHUNK_BYTES):
                        check_cancelled()
                        received += len(chunk)
                        if received > limit:
                            raise invalid_request(f"url names more than {limit:,} bytes")
                        digest.update(chunk)
                        out.write(chunk)
            except OpsError as exc:
                refusal = exc
                code = opened.attributes.get("http.response.status_code")
                if exc.status >= 500:
                    opened.fail(f"status {code}" if code is not None else "download failed")
    except (httpx.HTTPError, OSError) as exc:
        # A disk-full / permission failure on the write must surface as a
        # refusal with the cause, not escape as an unhandled OSError that
        # the caller reports as an internal error.  The partial file is
        # left for binary_file's finally to unlink.
        # The transport error names the presigned URL (its query and any
        # home path in it); redact before it crosses to the HTTP caller.
        raise OpsError(f"url download failed: {redact_log_personal_data(str(exc))}") from exc
    if refusal is not None:
        raise refusal
    if digest.hexdigest() != wanted:
        raise invalid_request("the downloaded file does not match its sha256")


@contextlib.contextmanager
def binary_file(
    config: WorkerConfig, key: str, url: str, sha256: str, key_field: str
) -> Generator[Path]:
    """The binary a request names by filestore *key* or by presigned *url*.

    Exactly one of the two is set.  A download lives under
    ``<workspace>/.scratch`` until the block ends.
    """
    if bool(key) == bool(url):
        raise invalid_request(f"exactly one of {key_field} and url must be set")
    check_cancelled()
    if key:
        with step("reading a stored file"):
            path = stored_file(config, key, sha256)
        yield path
        return
    wanted = sha256_hex(sha256)
    scratch = config.scratch_dir()
    scratch.mkdir(exist_ok=True)
    handle, name = tempfile.mkstemp(prefix="download-", dir=scratch)
    os.close(handle)
    path = Path(name)
    try:
        with step("downloading a stored file"):
            download_file(config, url, wanted, path)
        yield path
    finally:
        path.unlink(missing_ok=True)


@contextlib.contextmanager
def scratch_tempdir(config: WorkerConfig, prefix: str) -> Generator[Path]:
    """A throwaway directory under the worker scratch dir, removed on exit."""
    scratch = config.scratch_dir()
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=prefix, dir=scratch) as temp:
        yield Path(temp)


def confined_dir(config: WorkerConfig, text: str, what: str) -> Path:
    """The absolute directory *text*, resolved; inside the workspace when one is set."""
    path = Path(text)
    if not path.is_absolute():
        raise invalid_request(f"{what} must be an absolute path")
    resolved = path.resolve()
    if config.workspace is not None and not resolved.is_relative_to(config.workspace):
        raise invalid_request(f"{what} must be inside the worker workspace")
    return resolved


def project_root(config: WorkerConfig, project_dir: str) -> Path:
    """The rebrew project at *project_dir* (see :func:`confined_dir`)."""
    root = confined_dir(config, project_dir, "project_dir")
    if not (root / "rebrew-project.toml").is_file():
        raise invalid_request("project_dir is not a rebrew project (no rebrew-project.toml)")
    return root


def target_config(root: Path, sha256: str, *, rebrew_target: str = "") -> Any:
    """The project config of the target whose binary hashes to *sha256*.

    The target, named or chosen by digest, must have a binary inside *root*.
    With neither field, load the project's default target.
    """
    from rebrew.workspace import read_config, target_binary, targets_table
    from rebrew.workspace.config import WorkspaceConfigError

    if not sha256 and not rebrew_target:
        return project_config(root)
    wanted = sha256_hex(sha256)
    try:
        table = read_config(root)
    except WorkspaceConfigError as exc:
        raise invalid_project_config(root, exc) from None
    for name, entry in targets_table(table).items():
        if rebrew_target and name != rebrew_target:
            continue
        binary = target_binary(root, entry)
        if binary is not None and not resolved_path(binary).is_relative_to(root):
            if rebrew_target:
                break
            continue  # a binary outside the project is never the hash-selected one
        if binary is not None and binary.is_file() and sha256_file(binary) == wanted:
            return project_config(root, name)
    if rebrew_target:
        raise invalid_request(
            "the named target of project_dir does not have a binary with that sha256"
        )
    raise invalid_request("no target of project_dir has a binary with that sha256")


def inside_dir(base: Path, relative: str, what: str, scope: str = "the worker workspace") -> Path:
    """*relative* resolved under *base*; an absolute path or an escape is refused."""
    if not relative or Path(relative).is_absolute():
        raise invalid_request(f"{what} must be a relative path")
    path = resolved_path(base / relative)
    if path == base or not path_is_relative_to(path, base):
        raise invalid_request(f"{what} must stay inside {scope}")
    return path


def project_file(root: Path, relative: str, what: str) -> Path:
    """The existing file *relative* names inside the project at *root*."""
    path = inside_dir(root, relative, what, "project_dir")
    if not path.is_file():
        raise invalid_request(f"{what} is not a file of the project")
    return path


def target_options(root: Path, sha256: str) -> list[str]:
    """``--target`` for the target whose binary hashes to *sha256*; none for the default."""
    if not sha256:
        return []
    return [f"--target={target_config(root, sha256).target_name}"]


# ---------------------------------------------------------------------------
# Retained snapshot staging
# ---------------------------------------------------------------------------


def _read_stored_file_bytes(
    config: WorkerConfig, key: str, sha256: str, expected_size: int
) -> bytes:
    """Resolve and read a filestore file in one pass, preserving ``stored_file``'s error contract."""
    root = config.require_filestore()
    wanted = sha256_hex(sha256)
    parts = key.split("/")
    if not key or "\\" in key or "\0" in key or any(p in ("", ".", "..") for p in parts):
        raise invalid_request("file key must be a clean relative filestore key")
    try:
        path = root.joinpath(*parts).resolve(strict=True)
    except FileNotFoundError:
        raise OpsError("no stored file for the key") from None
    if not path_is_relative_to(path, root) or not path.is_file():
        raise OpsError("the key does not name a stored file")
    hasher = hashlib.sha256()
    with path.open("rb") as inp:
        data = inp.read(expected_size + 1)
        hasher.update(data)
        if len(data) > expected_size:
            while chunk := inp.read(65536):
                hasher.update(chunk)
    if hasher.hexdigest() != wanted:
        raise OpsError("the stored file does not match its sha256")
    if len(data) != expected_size:
        raise invalid_request("source does not match retained manifest")
    return data


def _copy_and_sha256(src: Path, dst: Path) -> str:
    """Copy *src* to *dst* while computing its SHA-256 hex digest in one pass."""
    hasher = hashlib.sha256()
    with src.open("rb") as inp, dst.open("wb") as out:
        while chunk := inp.read(65536):
            hasher.update(chunk)
            out.write(chunk)
    return hasher.hexdigest()


def stage_retained_files(config: WorkerConfig, root: Path, files: Any, *, exclusive: bool) -> None:
    """Write a retained manifest into *root*, checking sizes and digests."""
    max_file_bytes = ops_binding("MAX_READSET_FILE_BYTES", MAX_READSET_FILE_BYTES)
    # A path that is a file and a directory of another cannot both be staged;
    # the mkdir or the write would fail as an engine error.
    paths = {entry.path for entry in files}
    for path in sorted(paths):
        idx = path.find("/")
        while idx != -1:
            parent = path[:idx]
            if parent in paths:
                raise invalid_request(
                    f"retained source manifest names a file and a path below it: {parent}, {path}"
                )
            idx = path.find("/", idx + 1)
    created_dirs: set[Path] = set()
    for entry in files:
        if (
            entry.size < 0
            or entry.size > max_file_bytes
            or SHA256_RE.fullmatch(entry.digest) is None
        ):
            raise invalid_request("invalid retained source manifest entry")
        if ENGINE_STATE_DIRS.intersection(entry.path.split("/")):
            raise invalid_request("retained source manifest names engine state")
        dest = inside_dir(root, entry.path, "source file", "snapshot")
        parent_dir = dest.parent
        if parent_dir not in created_dirs:
            parent_dir.mkdir(parents=True, exist_ok=True)
            created_dirs.add(parent_dir)
        if entry.key and not entry.url:
            check_cancelled()
            with step("reading a stored file"):
                data = _read_stored_file_bytes(config, entry.key, entry.digest, entry.size)
        else:
            with (
                binary_file(config, entry.key, entry.url, entry.digest, "key") as src,
                src.open("rb") as inp,
            ):
                data = inp.read(entry.size + 1)
            if len(data) != entry.size or hashlib.sha256(data).hexdigest() != entry.digest:
                raise invalid_request("source does not match retained manifest")
        if exclusive:
            with dest.open("xb") as out:
                out.write(data)
        else:
            # Atomic publish: an in-place write_bytes leaves a torn file for
            # a concurrent reader (or a crash) between truncate and close.
            handle, name = tempfile.mkstemp(prefix=".stage-", dir=parent_dir)
            try:
                # os.fdopen owns *handle* only once it succeeds; close it
                # on a construction failure or it leaks (the except below
                # unlinks the name but not the fd).
                try:
                    out = os.fdopen(handle, "wb")
                except BaseException:
                    os.close(handle)
                    raise
                with out:
                    out.write(data)
                Path(name).replace(dest)
            except BaseException:
                Path(name).unlink(missing_ok=True)
                raise


def stage_retained_binary(
    config: WorkerConfig, root: Path, target: Any, sha256: str, key: str, url: str
) -> Path:
    """Copy the target binary into *root*, refusing a snapshot conflict."""
    from rebrew.workspace import target_binary

    destination = inside_dir(root, target["binary"], "target binary", "snapshot")
    with binary_file(config, key, url, sha256, "binary_key") as binary:
        # One digest of an already-staged destination serves both the
        # conflict check and the final publish check below; re-hashing the
        # same (multi-megabyte) binary again was a second full read.
        destination_sha256: str | None = None
        if destination.exists():
            if (
                not destination.is_file()
                or (destination_sha256 := sha256_file(destination)) != sha256
            ):
                raise invalid_request("retained target binary conflicts with snapshot")
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            # Publish atomically with no clobber: a concurrent staging of the
            # same root must not tear the copy or overwrite after the exists
            # check.  Hard-link the temp copy in; the loser rechecks the
            # winner's bytes and refuses on conflict instead of clobbering.
            handle, name = tempfile.mkstemp(prefix=".binary-", dir=destination.parent)
            os.close(handle)
            staged = Path(name)
            try:
                copied_sha256 = _copy_and_sha256(binary, staged)
                try:
                    os.link(staged, destination)
                    destination_sha256 = copied_sha256
                except FileExistsError:
                    if not destination.is_file() or sha256_file(destination) != sha256:
                        raise invalid_request(
                            "retained target binary conflicts with snapshot"
                        ) from None
                except OSError:
                    # No hardlinks (cross-device temp, restricted FS): fall
                    # back to rename; the exists check above already ran and
                    # the post-copy hash below refuses a clobbered winner.
                    Path(staged).replace(destination)
            finally:
                staged.unlink(missing_ok=True)
        resolved = target_binary(root, target)
        if (
            resolved is None
            or resolved_path(resolved) != destination
            or (destination_sha256 if destination_sha256 is not None else sha256_file(destination))
            != sha256
        ):
            raise invalid_request("snapshot target binary does not match")
    return destination


def stage_retained_snapshot(
    config: WorkerConfig,
    root: Path,
    files: Any,
    target_name: str,
    sha256: str,
    binary_key: str,
    binary_url: str,
    *,
    exclusive: bool,
) -> Path:
    """Stage files and binary; return the destination."""
    from rebrew.config import check_project_address_comment_patterns
    from rebrew.workspace import read_config, targets_table

    stage_retained_files(config, root, files, exclusive=exclusive)
    raw = read_config(root)
    try:
        check_project_address_comment_patterns(raw)
    except WorkerAddressCommentPatternError as exc:
        raise invalid_request(str(exc)) from None
    target = targets_table(raw).get(target_name)
    if not isinstance(target, dict) or not isinstance(target.get("binary"), str):
        raise invalid_request("retained project has no selected target binary")
    return stage_retained_binary(config, root, target, sha256, binary_key, binary_url)


def retained_metadata_backend(root: Path) -> str:
    """The one local metadata backend a staged retained root reads, its SQLite store checked."""
    from rebrew.metadata.sqlite import metadata_database_documents
    from rebrew.metadata.storage import backend_routes
    from rebrew.workspace import read_config

    try:
        reads, writes = backend_routes(read_config(root).get("metadata", {}))
    except ValueError as exc:
        raise invalid_request(str(exc)) from exc
    if reads not in {("toml",), ("sqlite",)} or writes != reads:
        raise invalid_request("retained target requires one local metadata backend")
    if reads == ("sqlite",):
        try:
            documents = metadata_database_documents(root / DATABASE_FILENAME)
        except (ValueError, OSError, RebrewError) as exc:
            raise invalid_request(str(exc)) from exc
        if APPLY_METADATA_FILE not in documents:
            raise invalid_request("retained target requires SQLite function metadata")
    return reads[0]


def confined_snapshot_config(cfg: Any, root: Path) -> None:
    """Refuse project-config paths that could read or write outside a retained snapshot."""
    from rebrew.coverage.input_contract import confined_snapshot_config as check

    try:
        check(cfg, root)
    except CoverageInputError as exc:
        raise invalid_request(str(exc)) from exc


def project_config(root: Path, target: str | None = None) -> Any:
    """The project config at *root*; one rebrew refuses is the caller's to fix: 400 invalid-project-config.

    A custom address-comment pattern is the worker's own refusal, which dispatch answers
    400 invalid-request for every op, so it passes through.
    """
    from rebrew.config import load_config
    from rebrew.errors import ConfigError

    try:
        return load_config(root, target=target)
    except WorkerAddressCommentPatternError:
        raise
    except ConfigError as exc:
        raise invalid_project_config(root, exc) from None


@contextlib.contextmanager
def retained_target_snapshot(
    config: WorkerConfig,
    files: list[RetainedFile],
    target_name: str,
    sha256: str,
    binary_key: str,
    binary_url: str,
    project_cflags: str = "",
) -> Generator[Path]:
    """Stage a retained snapshot (manifest *files* and the target binary) and yield its root.

    The root is a fresh directory under ``<workspace>/.scratch``, removed when
    the block ends; the live project is never read.  Staging refuses a manifest
    over the readset bounds, a repeated or non-portable path, bytes that do not
    match, a ``rebrew-project.toml`` rebrew cannot load, config paths that leave
    the snapshot (``confined_snapshot_config``), metadata that is not one local
    backend, and a snapshot without its inventory and function metadata.  A
    block that ends without an exception is refused when it changed the binary
    or a staged file.  Every refusal is :class:`OpsError`.  *project_cflags*,
    when set, become the project cflags of the private copy
    (``apply_project_cflags``).
    """
    from rebrew.config import inventory_path_for, worker_address_comments
    from rebrew.utils import portable_path_parts

    if not target_name or not files:
        raise invalid_request("invalid retained source manifest")
    check_manifest_size(files)
    staged = {f.path for f in files}
    if len(staged) != len(files) or any(not portable_path_parts(f.path) for f in files):
        raise invalid_request("duplicate retained source path")
    with worker_address_comments(), scratch_tempdir(config, "retained-target-") as temp:
        root = temp.resolve()
        with step("staging the retained snapshot"):
            destination = ops_binding("stage_retained_snapshot", stage_retained_snapshot)(
                config, root, files, target_name, sha256, binary_key, binary_url, exclusive=False
            )

            backend = retained_metadata_backend(root)
            rewritten = apply_project_cflags(root, target_name, project_cflags)
            cfg = project_config(root, target_name)
            confined_snapshot_config(cfg, root)
            registry, ignored = (
                root / DATABASE_FILENAME,
                cfg.metadata_dir / "rebrew-functions.toml",
            )
            if backend == "toml":
                registry, ignored = ignored, registry
            required = (inventory_path_for(cfg.reversed_dir, cfg), registry)
            if any(
                not path.is_file() or path.relative_to(root).as_posix() not in staged
                for path in required
            ):
                raise invalid_request(
                    "retained target requires its inventory and function metadata"
                )
            # The other backend's registry would be staged and never read.
            if ignored.relative_to(root).as_posix() in staged:
                raise invalid_request(
                    f"retained target carries {ignored.name}, which its {backend} metadata ignores"
                )
        yield root
        with step("checking the retained snapshot after the run"):
            if sha256_file(destination) != sha256:
                raise invalid_request("snapshot target binary changed during operation")
            for entry in files:
                path = inside_dir(root, entry.path, "source file", "project_dir")
                try:
                    st = path.stat()
                except OSError:
                    raise invalid_request("source file is not a file of the project") from None
                if not stat.S_ISREG(st.st_mode):
                    raise invalid_request("source file is not a file of the project")
                size, digest = (
                    rewritten
                    if rewritten and entry.path == "rebrew-project.toml"
                    else (entry.size, entry.digest)
                )
                if st.st_size != size or sha256_file(path) != digest:
                    raise invalid_request("snapshot source changed during operation")


def checked_coverage_input(root: Path, req: Any) -> Any:
    """Validate the retained readset before and after each trusted calculation."""
    from rebrew.coverage.input_contract import validate_coverage_execution
    from rebrew.workspace.status import TrustedCoverage, TrustedVerification

    records = [dataclasses.asdict(record) for record in req.verification_records]
    try:
        validate_coverage_execution(
            root,
            req.rebrew_target,
            req.sha256,
            dataclasses.asdict(req.coverage_input),
            req.coverage_input_digest,
            records,
        )
        return TrustedCoverage(
            tuple(
                TrustedVerification(r.source, r.va, r.size, r.status, r.match_count)
                for r in req.verification_records
            )
        )
    except (CoverageInputError, ValueError) as exc:
        raise OpsError(bounded(str(exc)), code=COVERAGE_INPUT_UNVERIFIED, status=409) from None
