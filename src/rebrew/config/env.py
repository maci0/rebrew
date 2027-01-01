"""Environment variable validation, URL safety checks, and LLM budget parsing."""

from __future__ import annotations

import logging
lazy import ipaddress
lazy import json
lazy import os
lazy import re
lazy import time
lazy from collections.abc import Callable, Mapping
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any
lazy from urllib.parse import urlparse

lazy from rebrew.config.constants import (
    ALLOW_PRIVATE_DOWNLOAD_ENV,
    DECOMPME_API_ENV,
    DEFAULT_LLM_MAX_REQUESTS,
    DEFAULT_LLM_MAX_TOKENS,
    DEFAULT_LLM_TIMEOUT,
    ENV_DISPLAY_RE,
    GHIDRA_MCP_ENDPOINT_ENV,
    HOSTNAME_RE,
    KEY_CONTROL_RE,
    KUNA_SPECS_ENV,
    LLM_PROJECT_ENDPOINT_TRUST_ENV,
    MAX_LLM_MAX_REQUESTS,
    MAX_LLM_MAX_TOKENS,
    MAX_LLM_TIMEOUT,
    MAX_OPS_CONCURRENCY,
    MAX_OPS_DOWNLOAD_BYTES,
    MIN_LLM_TIMEOUT,
    OTLP_ALLOW_HTTP_ENV,
    OTLP_ENDPOINT_ENV,
    REBREW_FLIRT_SIGS_DIR_ENV,
    REBREW_PROJECTS_ROOT_ENV,
    REBREW_SKILLS_DIR_ENV,
    RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV,
    SHA256_HEX_RE,
    STRICT_REPLIES_ENV,
    TOOLCHAIN_OVERLAY_ENV,
    XVFB_DISPLAY_ENV,
    config_warn,
)
lazy from rebrew.errors import (
    ConfigError,
)
lazy from rebrew.utils import (
    fold_host,
    parse_decimal_int,
    parse_finite_float,
    strip_bidi_format,
)


def validate_http_url(value: str, field_name: str) -> str:
    """Strip and validate an HTTP(S) URL, or return ``""`` for blank input.

    Require a host and reject embedded whitespace, control characters,
    credentials (``http://user:pass@host/``), and invalid ports. Invalid URLs
    raise ``ConfigError``.
    """
    text = value.strip()
    if not text:
        return ""
    message = f"{field_name} must be an http or https URL with a host and a valid port"
    try:
        parsed = urlparse(text)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in text)
            or (parsed.port is not None and not 1 <= parsed.port <= 65535)
        ):
            raise ConfigError(message)
    except ValueError:
        raise ConfigError(message) from None
    return text


_MODEL_ID_RE: re.Pattern[str] | None = None
_ALLOWED_HOST_RE: re.Pattern[str] | None = None
_UNPINNED_MODELS = frozenset({"latest", "auto", "default"})
_LOOPBACK_EXACT = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _get_model_id_re() -> re.Pattern[str]:
    global _MODEL_ID_RE
    if _MODEL_ID_RE is None:
        _MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
    return _MODEL_ID_RE


def _get_allowed_host_re() -> re.Pattern[str]:
    global _ALLOWED_HOST_RE
    if _ALLOWED_HOST_RE is None:
        _ALLOWED_HOST_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?")
    return _ALLOWED_HOST_RE


def is_loopback_host(host: str) -> bool:
    """True when *host* names this machine: ``localhost`` or a loopback IP.

    ``urlparse().hostname`` already lowercases, but a bare host string from a
    DSN or env value may not: every spelling is folded through
    :func:`rebrew.utils.fold_host` (casefold, IDNA, trailing dot stripped)
    before the check, so ``LOCALHOST`` and ``localhost.`` (the same host
    under DNS) are loopback while ``localhost.evil.com`` and any
    ``*.localhost`` subdomain are not -- subdomains are refused fail-closed
    because RFC 6761 loopback resolution for them is resolver-dependent.
    This is the one classification every key-transport and plain-http gate
    shares, so the gates cannot drift apart on spelling.
    """
    text = host.strip()
    if text in _LOOPBACK_EXACT:
        return True
    # Only an ASCII spelling qualifies: ``fold_host`` strips bidi/control
    # characters, which would fold a confusable such as ``local<U+202E>host``
    # to ``localhost`` and admit it as loopback while the resolver sees a
    # different name. Any non-ASCII byte refuses the name outright.
    if not text.isascii() or any(ord(char) < 33 or ord(char) == 127 for char in text):
        return False
    # A bracketed IPv6 literal (``[::1]``) and a bare one (``::1``) both name
    # the address directly; ``fold_host`` would IDNA-mangle the bare form's
    # colons, so the IP parse runs on the stripped text first.
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        pass
    return fold_host(text) == "localhost"


def is_key_safe_endpoint(endpoint: str) -> bool:
    """Check bearer-key transport for an already validated HTTP(S) endpoint.

    Allow HTTPS and HTTP to ``localhost`` or a loopback IP. Reject credentials
    and authorities that fail to parse, such as ``http://[::1``. Validate URL
    syntax separately with :func:`validate_http_url`.
    """
    try:
        parsed = urlparse(endpoint)
        if parsed.username is not None or parsed.password is not None:
            return False
    except ValueError:
        return False
    if parsed.scheme == "https":
        return True
    return is_loopback_host(parsed.hostname or "")


def insecure_endpoint_message(*, from_project: bool) -> str:
    """The one message for an endpoint that may not carry a bearer key.

    ``REBREW_LLM_ALLOW_PROJECT_ENDPOINT`` decides *which host* a project
    ``[llm].endpoint`` may send the env key to, not whether the transport is
    safe, and the two rules are checked apart: an operator who sets the opt-in
    for a plain-http endpoint still fails this check.  Naming the knob in the
    case it does not help is what told them nothing, so the project-endpoint
    case says so explicitly.
    """
    message = (
        "LLM endpoint must use https when an API key is set "
        "(plain http is allowed only for loopback hosts)"
    )
    if from_project:
        message += (
            f"; {LLM_PROJECT_ENDPOINT_TRUST_ENV} picks the host, not the transport, "
            "so it does not lift this: use an https or loopback endpoint"
        )
    return message


def validate_llm_model(model: str) -> str:
    """Validate a configured LLM model id, rejecting unpinned aliases and invalid chars."""
    if model.lower() in _UNPINNED_MODELS:
        raise ConfigError(f"LLM model {model!r} is an unpinned alias; set a dated model id")
    if not _get_model_id_re().fullmatch(model):
        raise ConfigError(f"LLM model {model!r} has invalid characters or length")
    return model


#: Accepted spellings of a boolean config value (lowercased, stripped).
ENV_TRUE = frozenset({"1", "true", "yes", "on"})
ENV_FALSE = frozenset({"0", "false", "no", "off"})


def parse_bool(label: str, raw: Any, *, default: bool) -> bool:
    """Parse a boolean value or raise ``ConfigError``.

    Accept ``1/true/yes/on`` or ``0/false/no/off`` after trimming and ignoring
    case. Empty or unset input keeps *default*. For example, ``skip = "off"``
    and ``REBREW_WINE_HEADLESS=off`` both resolve to false.
    """
    # casefold, not lower: comparison against a fixed ASCII vocabulary,
    # and lower() misses spellings casefold folds (``ſalse`` -> ``false``).
    value = str(raw).strip().casefold()
    if not value:
        return default
    if value in ENV_TRUE:
        return True
    if value in ENV_FALSE:
        return False
    raise ConfigError(f"{label}={raw!r} is not a boolean (use 1/true/yes/on or 0/false/no/off)")


def parse_env_bool(name: str, raw: str, *, default: bool) -> bool:
    """Parse an environment boolean using :func:`parse_bool`.

    For example, ``REBREW_X=false`` disables the option and ``REBREW_X=flase``
    raises ``ConfigError``.
    """
    return parse_bool(name, raw, default=default)


def project_endpoint_allowed(endpoint: str) -> bool:
    """True when a project-supplied endpoint may receive an operator env key.

    Loopback needs no opt-in: the destination is on this machine (``localhost``
    or a loopback IP), not an off-host collector. Everything else needs
    :data:`RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV`, parsed strictly so negated
    spellings stay off and a typo raises instead of granting. Fails closed on
    an unparseable authority.
    """
    try:
        host = urlparse(endpoint).hostname or ""
    except ValueError:
        return False
    if is_loopback_host(host):
        return True
    return parse_env_bool(
        RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV,
        os.environ.get(RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV, ""),
        default=False,
    )


def insecure_recompile_endpoint_message(*, from_project: bool) -> str:
    """The one message for a recompile endpoint that may not carry the bearer key."""
    message = (
        "authenticated recompile service requires HTTPS "
        "(plain http is allowed only for loopback hosts or the in-cluster service host)"
    )
    if from_project:
        message += (
            f"; {RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV} picks the host, not the "
            "transport, so it does not lift this: use an https or loopback endpoint"
        )
    return message


#: ``REBREW_LOG_LEVEL`` spellings, and the level each selects.
ENV_LOG_LEVELS: Mapping[str, int] = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
}

#: The level a rebrew run logs at when neither ``-v``/``-q`` nor
#: ``REBREW_LOG_LEVEL`` says otherwise.
DEFAULT_LOG_LEVEL = logging.WARNING


def parse_env_log_level(raw: str, *, default: int) -> int:
    """Parse ``REBREW_LOG_LEVEL`` into a logging level, or raise ``ConfigError``.

    The base level for a run that passes no ``-v``/``-q``; an explicit flag
    outranks it.  A container or CI job wraps several rebrew commands, so
    verbosity has to be settable once in the environment rather than edited
    into every command.  An unknown name raises instead of falling back, or a
    typo would silently leave the run at the default.
    """
    value = raw.strip().casefold()
    if not value:
        return default
    if value not in ENV_LOG_LEVELS:
        raise ConfigError(f"REBREW_LOG_LEVEL={raw!r} is not a level ({', '.join(ENV_LOG_LEVELS)})")
    return ENV_LOG_LEVELS[value]


def expand_env_path(raw: str) -> Path | None:
    """Trim and expand a directory-valued environment setting.

    Return ``None`` for empty or unset input. Expand ``~`` in literal values
    such as ``KUNA_SPECS='~/kuna/specs'`` and ``REBREW_SKILLS_DIR='~/skills'``.
    Shared by :func:`env_dir_path` and the ``KUNA_SPECS`` check in
    :mod:`rebrew.decompiler`.
    """
    value = raw.strip()
    if not value:
        return None
    return Path(value).expanduser()


def env_dir_path(name: str, raw: str) -> Path | None:
    """Return the expanded directory path, or ``None`` for empty or unset input.

    Use :func:`expand_env_path` before checking that the path names a directory.
    An invalid path raises ``ConfigError`` with the path that was checked.
    """
    path = expand_env_path(raw)
    if path is None:
        return None
    if not path.is_dir():
        # Name the probed path (a ``~`` export reads literally here).
        raise ConfigError(f"{name}={raw.strip()!r} is not a directory (resolved to {path})")
    return path


def check_env_dir(name: str, raw: str) -> None:
    """Raise unless a directory-valued env knob names a directory.

    Validation half of :func:`env_dir_path`, for the callers that only need
    the check (``rebrew cfg effective``).  Raises the same error for the same
    inputs, on the same ``~``-expanded basis.
    """
    env_dir_path(name, raw)


def warn_env_dir(name: str, raw: str) -> None:
    """Report a directory-valued env knob that names no directory, and continue.

    Same check and message as :func:`check_env_dir`, for the consumers that
    must stay non-fatal: an optional backend is documented to degrade to
    "unavailable" rather than abort the run, so a mistyped path there warns
    and falls back to discovery instead of raising out of a GA worker.
    """
    try:
        check_env_dir(name, raw)
    except ConfigError as exc:
        config_warn(str(exc))


def check_env_absolute_path(raw: str, *, name: str) -> None:
    """Raise when the knob *name* holds a relative path after ``~`` expansion.

    Blank is valid. Nothing on disk is checked: a file the consumer creates
    later and an executable a job spawns later both pass. A relative value
    would resolve against whatever cwd the reader runs in, so it is refused
    here, where ``rebrew cfg effective`` reports it, instead of at first use.
    """
    value = raw.strip()
    if not value:
        return
    if not Path(value).expanduser().is_absolute():
        raise ConfigError(f"{name}={value!r} must be an absolute path")


def _check_env_existing_path(raw: str, *, name: str, is_dir: bool, message: str) -> None:
    """Raise when present *raw* is not an existing absolute file (or directory)."""
    value = raw.strip()
    if not value:
        return
    path = Path(value).expanduser()
    if not path.is_absolute() or not (path.is_dir() if is_dir else path.is_file()):
        raise ConfigError(f"{name}={value!r} {message}")


def check_env_display(raw: str) -> None:
    """Raise unless ``REBREW_XVFB_DISPLAY`` is a local ``:N`` / ``:N.S`` display.

    The headless resolver only ever matches a value against the local
    ``/tmp/.X11-unix`` socket and the ``:N`` keys its ``/proc`` scan collects,
    so a hostname display (``host:0``), a missing colon, or an empty-number
    spelling can never be adopted.  Unset stays valid: the resolver then
    picks a free display itself.
    """
    value = raw.strip()
    if value and not ENV_DISPLAY_RE.fullmatch(value):
        raise ConfigError(
            f"{XVFB_DISPLAY_ENV}={value!r} is not a local X display (use :N, e.g. :99)"
        )


def check_env_insecure_cluster_host(raw: str) -> None:
    """Raise when ``REBREW_RECOMPILE_INSECURE_CLUSTER_HOST`` is not an in-cluster host."""
    value = raw.strip()
    if not value:
        return
    if (
        len(value) > 253
        or not HOSTNAME_RE.fullmatch(value)
        or ".." in value
        or not value.endswith((".svc", ".svc.cluster.local"))
    ):
        raise ConfigError(
            f"REBREW_RECOMPILE_INSECURE_CLUSTER_HOST={value!r} must be one in-cluster "
            "service host ending in .svc or .svc.cluster.local"
        )


def _check_printable_ascii_header(value: str, name: str) -> None:
    if value and (not value.isascii() or any(not 33 <= ord(c) <= 126 for c in value)):
        raise ConfigError(f"{name} is not a printable ASCII header value")


def _check_no_control_or_bidi(value: str, name: str) -> None:
    if value and (KEY_CONTROL_RE.search(value) or strip_bidi_format(value) != value):
        raise ConfigError(f"{name} contains a control or bidi-format character")


def check_env_recompile_api_key(raw: str) -> None:
    """Raise when ``REBREW_RECOMPILE_API_KEY`` is not a printable ASCII header value."""
    _check_printable_ascii_header(raw, "REBREW_RECOMPILE_API_KEY")


def check_env_github_token(raw: str, *, name: str) -> None:
    """Validate a ``GH_TOKEN``/``GITHUB_TOKEN`` header value.

    ``github_auth_headers`` strips surrounding whitespace, so a token read
    from a file (``GH_TOKEN=$(cat token)``) arrives clean; anything left
    with a control or space character cannot be a bearer token and would
    either be refused by GitHub as a silent 401 or, worse, split the
    ``Authorization`` header. Blank is valid: the request goes anonymous.
    """
    _check_printable_ascii_header(raw.strip(), name)


def check_env_llm_api_key(raw: str) -> None:
    """Validate the trimmed ``REBREW_LLM_API_KEY`` for control and bidi-format characters.

    ``rebrew cfg effective`` reports any such character remaining after
    whitespace is stripped, including an embedded CR or LF. A blank value
    is valid. An explicitly empty override clears the TOML key.
    """
    _check_no_control_or_bidi(raw.strip(), "REBREW_LLM_API_KEY")


def check_env_ops_token(raw: str, *, name: str = "REBREW_OPS_TOKEN") -> None:
    """Validate the trimmed ops/job bearer token.

    A nonempty token must contain at least 32 UTF-8 bytes, at least eight
    distinct characters (``ops serve`` refuses a repeated low-variety value
    such as ``"x" * 32``), and no control or bidi-format characters.  This is
    the single owner of the rule: ``rebrew cfg effective`` reports through
    here, so a token serve would refuse is named at config time.
    """
    stripped = raw.strip()
    # surrogateescape: a token read from an env value carrying a raw
    # non-UTF-8 byte arrives as a lone surrogate; strict utf-8 here
    # raised UnicodeEncodeError past the ConfigError this validator
    # (and env_knob_errors, which collects only ValueError) relies on.
    # The byte count is over the bytes the value actually carries.
    if stripped and len(stripped.encode("utf-8", errors="surrogateescape")) < 32:
        raise ConfigError(f"{name} must contain at least 32 bytes")
    if stripped and len(set(stripped)) < 8:
        raise ConfigError(
            f"{name} must not be a repeated low-variety value; "
            "use a random token (e.g. openssl rand -hex 32)"
        )
    _check_no_control_or_bidi(stripped, name)


def check_env_job_token(raw: str) -> None:
    """Validate ``REBREW_JOB_TOKEN`` with the rules in :func:`check_env_ops_token`."""
    check_env_ops_token(raw, name="REBREW_JOB_TOKEN")


def check_env_jobs_addr(raw: str) -> None:
    """Raise when ``REBREW_JOBS_ADDR`` is not a loopback ``host:port``.

    The Relumea jobs owner's ``isLoopbackAddr`` check refuses any non-loopback bind with a fatal log;
    without this check a typo such as ``0.0.0.0:8089`` or ``bad-addr``
    is invisible to ``rebrew cfg effective`` until the owner dies.
    Unset stays valid: the owner then binds ``127.0.0.1:8089``.
    """
    value = raw.strip()
    if not value:
        return
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isascii() or not port.isdecimal():
        raise ConfigError(f"REBREW_JOBS_ADDR={value!r} must be a loopback host:port")
    # Bound digits before int(): a port string past
    # sys.get_int_max_str_digits() raised ValueError instead of the
    # ConfigError other bad ports get (env_knob_errors collects ValueError,
    # so the leak surfaced as a bare digit-limit crash, not a knob error).
    if len(port.lstrip("0")) > 5 or not 1 <= int(port) <= 65535:
        raise ConfigError(f"REBREW_JOBS_ADDR={value!r} must be a loopback host:port")
    host = host.strip("[]")
    if not is_loopback_host(host):
        raise ConfigError(f"REBREW_JOBS_ADDR={value!r} must be a loopback host:port")


def _parse_env_int(value: str) -> int:
    """Parse a decimal env integer, rejecting ``int()``'s lax spellings.

    Bare ``int()`` also accepts embedded underscores and non-ASCII
    decimal digits (``"1_0"``, ``"١٢"``), spellings no writer of these
    knobs meant and the Go-mediated consumers refuse.  These knobs are
    decimal seconds/counts, so a ``0x`` prefix is rejected too (unlike
    :func:`rebrew.utils.parse_int_literal`, which reads addresses).
    Raises ``ValueError`` on malformed input, like ``int()``.
    """
    return parse_decimal_int(value)


def check_env_managed_compile_limit(raw: str) -> None:
    """Raise when ``REBREW_MANAGED_COMPILE_LIMIT`` is outside 1..1000.

    The Go mediator (``compile_mediator.go`` ``NewCompileMediator``)
    accepts only ``1 <= max <= 1000``; a value such as ``0``, ``-5``
    or ``1001`` would only fail when the managed path is configured.
    Unset stays valid: the limit is required only with
    ``REBREW_MANAGED_RECOMPILE_URL``.
    """
    value = raw.strip()
    if not value:
        return
    try:
        parsed = _parse_env_int(value)
    except ValueError as exc:
        raise ConfigError(f"REBREW_MANAGED_COMPILE_LIMIT={value!r} is not an int") from exc
    if not 1 <= parsed <= 1000:
        raise ConfigError(f"REBREW_MANAGED_COMPILE_LIMIT={value!r} must be in 1..1000")


def check_env_managed_recompile_url(raw: str) -> None:
    """Raise when ``REBREW_MANAGED_RECOMPILE_URL`` is not a valid upstream.

    The Go mediator pins the upstream to ``https`` (or ``http`` to a
    loopback host) with no path, query, fragment or credentials
    (``compile_mediator.go`` ``NewCompileMediator``); the Python-side
    ``validate_http_url`` alone would accept an ``http`` URL to a public
    host or one with a path, which the owner then refuses.  Unset stays
    valid: the managed path is then disabled.
    """
    value = raw.strip()
    if not value:
        return
    validate_http_url(value, "REBREW_MANAGED_RECOMPILE_URL")
    parsed = urlparse(value)
    host = parsed.hostname or ""
    # Mirror the Go gate: https, or http to 127.0.0.1 / ::1 only (the
    # mediator rejects ``localhost``).
    loopback_http = parsed.scheme == "http" and host in ("127.0.0.1", "::1")
    if parsed.scheme != "https" and not loopback_http:
        raise ConfigError(
            f"REBREW_MANAGED_RECOMPILE_URL={value!r} must be https, "
            "or http to a loopback host (127.0.0.1 or ::1)"
        )
    if parsed.path or parsed.query or parsed.fragment:
        raise ConfigError(
            f"REBREW_MANAGED_RECOMPILE_URL={value!r} must have no path, query or fragment"
        )


def check_env_managed_compilers(raw: str) -> None:
    """Reject empty entries in a nonblank ``REBREW_MANAGED_COMPILERS`` list.

    The list is comma-separated. A trailing comma or a whitespace-only entry
    raises ``ConfigError``. This check accepts blank input. The managed compile
    owner requires the list when ``REBREW_MANAGED_RECOMPILE_URL`` is set.
    """
    value = raw.strip()
    if not value:
        return
    if any(not entry.strip() for entry in value.split(",")):
        raise ConfigError(f"REBREW_MANAGED_COMPILERS={value!r} must list at least one compiler")


def check_env_job_docker_image(raw: str) -> None:
    """Raise when ``REBREW_JOB_DOCKER_IMAGE`` is not a sha256-pinned id."""
    value = raw.strip()
    if not value:
        return
    if not value.startswith("sha256:") or not SHA256_HEX_RE.fullmatch(value[7:]):
        raise ConfigError(
            f"REBREW_JOB_DOCKER_IMAGE={value!r} must be a sha256: image id "
            "(sha256: followed by 64 lowercase hex digits)"
        )


def check_env_rebrew_executable(raw: str) -> None:
    """Raise when ``REBREW_EXECUTABLE`` is not an existing absolute file.

    Mirrors the generated CMake toolchain's own fatal check
    (``buildsys/cmake_tc.py``): a relative or missing value would resolve
    against the build dir or fall back to ``PATH``, running a different
    rebrew than the operator named. Blank is valid: CMake's ``find_program``
    takes over.
    """
    _check_env_existing_path(
        raw,
        name="REBREW_EXECUTABLE",
        is_dir=False,
        message="must name an existing absolute executable path",
    )


def check_env_cache_home(raw: str, *, name: str) -> None:
    """Raise when a cache-home knob (``XDG_CACHE_HOME``/``LOCALAPPDATA``) is relative.

    ``utils.xdg_cache_home`` silently ignores a relative value and falls
    back to ``~/.cache``, so a mistyped export lands scratch in the home
    directory the operator meant to leave alone. Blank is valid: the next
    source in the chain wins.
    """
    value = raw.strip()
    if not value:
        return
    if not Path(value).expanduser().is_absolute():
        raise ConfigError(f"{name}={value!r} must be an absolute path")


def check_env_display_name(raw: str) -> None:
    """Raise when ``DISPLAY`` is present but not a local ``:N`` display.

    Same shape as :func:`check_env_display`: the headless resolver only
    ever matches a local display, so ``host:0`` can never be adopted.
    Blank is valid (the resolver picks one itself).
    """
    value = raw.strip()
    if value and not ENV_DISPLAY_RE.fullmatch(value):
        raise ConfigError(f"DISPLAY={value!r} is not a local X display (use :N, e.g. :99)")


def check_env_toolchains_dir(raw: str) -> None:
    """Raise when ``REBREW_TOOLCHAINS_DIR`` names no directory.

    A relative override resolves Dockerfiles against the cwd, so it is
    refused here and in ``compiler.toolchain_paths.toolchains_repo``
    alike. Blank is valid: the sibling checkout wins.
    """
    value = raw.strip()
    if not value:
        return
    expanded = Path(value).expanduser()
    if not expanded.is_absolute():
        raise ConfigError(
            f"REBREW_TOOLCHAINS_DIR={value!r} must be an absolute path (resolved to {expanded})"
        )
    if not expanded.is_dir():
        raise ConfigError(
            f"REBREW_TOOLCHAINS_DIR={value!r} is not a directory (resolved to {expanded})"
        )


def check_env_positive_int(raw: str, *, name: str, maximum: int | None = None) -> None:
    """Raise when the named env value is present but not a positive integer.

    *maximum* bounds the count the same way the sibling TOML parsers clamp
    (``MAX_PROJECT_JOBS``): a digit string past the ceiling feeds a
    semaphore, thread pool, or ``float()`` downstream, where it overflows or
    exhausts instead of naming the typo here.
    """
    value = raw.strip()
    if not value:
        return
    try:
        parsed = _parse_env_int(value)
    except ValueError as exc:
        raise ConfigError(f"{name}={value!r} is not an int") from exc
    if parsed < 1:
        raise ConfigError(f"{name}={value!r} must be >= 1")
    if maximum is not None and parsed > maximum:
        raise ConfigError(f"{name}={value!r} must be <= {maximum}")


def check_env_unix_time(raw: str, *, name: str) -> None:
    """Raise when the named env value is present but not a finite Unix time."""
    value = raw.strip()
    if not value:
        return
    try:
        # parse_finite_float refuses ``float()`` spellings no writer emits
        # (underscores, non-ASCII digits) and non-finite results, like the
        # int knobs beside this one.
        parsed = parse_finite_float(value)
    except ValueError as exc:
        raise ConfigError(f"{name}={value!r} must be a finite Unix time") from exc
    # Negative values (or pre-1970 times) are malformed: writers clamp the
    # remaining budget at 0, which is the expired spelling.
    if parsed < 0:
        raise ConfigError(f"{name}={value!r} must not be negative")
    # Past one year is a typo that would silently disable the child deadline
    # (added to ``time.monotonic()``). Caps: ``REBREW_CALL_DEADLINE`` (absolute
    # Unix time) now+1yr; ``REBREW_CALL_REMAINING`` (duration) 1yr.
    if name == "REBREW_CALL_REMAINING":
        if parsed > 31_536_000:
            raise ConfigError(f"{name}={value!r} must be <= 31536000")
    elif name == "REBREW_CALL_DEADLINE" and parsed > time.time() + 31_536_000:
        raise ConfigError(f"{name}={value!r} must be within one year of now")


def check_env_progress_fd(raw: str, *, name: str = "REBREW_PROGRESS_FD") -> None:
    """Raise when the named fd knob does not name an open file descriptor.

    Mirrors ``ProgressReporter.from_environment``: the value must parse as
    an integer and name a descriptor open in this process.  Without this
    ``cfg effective`` listed the variable with no error beside it while a
    verify child aborted on startup.
    """
    value = raw.strip()
    if not value:
        return
    try:
        fd = _parse_env_int(value)
        os.fstat(fd)
    except ValueError, OverflowError, OSError:
        raise ConfigError(f"{name} must name an open file descriptor, got {value!r}") from None


def check_env_job_compile_socket(raw: str) -> None:
    """Raise when ``REBREW_JOB_COMPILE_SOCKET`` names anything but the owner socket."""
    value = raw.strip()
    if not value:
        return
    if value != "/run/rebrew-job/owner.sock":
        raise ConfigError(f"REBREW_JOB_COMPILE_SOCKET={value!r} must be /run/rebrew-job/owner.sock")


def check_env_unix_socket_path(raw: str, *, name: str) -> None:
    """Raise when the named env value is present but not an absolute socket path.

    The unshare warm-session consumer connects to this path as a Unix socket
    (``REBREW_UNSHARE_SESSIONS`` in ``compiler.unshare``). A relative one
    never connects, and the consumer silently runs a fresh sandbox instead of
    the warm one the operator named, so it must be reported, not passed.
    """
    value = raw.strip()
    if not value:
        return
    if not Path(value).expanduser().is_absolute() or "\x00" in value or "\n" in value:
        raise ConfigError(f"{name}={value!r} must be an absolute socket path")


def check_env_remote_compiles_ledger(raw: str) -> None:
    """Raise when ``REBREW_REMOTE_COMPILES`` does not name an absolute ledger path.

    ``compiler.compile.current_remote_compiles`` appends to this file on every
    remote compile of a child command (opened without ``O_CREAT``); a relative
    value resolves against the child's cwd and fails on the first compile.
    """
    check_env_absolute_path(raw, name="REBREW_REMOTE_COMPILES")


def check_env_recompile_attribution(raw: str) -> None:
    """Raise when ``REBREW_RECOMPILE_ATTRIBUTION`` is not a valid attribution.

    ``compiler.compile.current_remote_compiles`` parses this JSON on every
    remote compile of a child command and raises ``ConfigError`` there; the
    knob check reports the same defect from ``rebrew cfg effective`` before
    the compile, matching the sibling internal knobs. The shape is the one
    ``Attribution.__post_init__`` enforces: exactly ``org``/``project``/
    ``user``/``job``, each 1..128 printable ASCII characters.
    """
    value = raw.strip()
    if not value:
        return
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise ConfigError(f"REBREW_RECOMPILE_ATTRIBUTION is not an attribution: {exc}") from None
    if not isinstance(parsed, dict) or set(parsed) != {"org", "project", "user", "job"}:
        raise ConfigError(
            "REBREW_RECOMPILE_ATTRIBUTION must name exactly org, project, user and job"
        )
    for member in ("org", "project", "user", "job"):
        member_value = parsed[member]
        if (
            not isinstance(member_value, str)
            or not 1 <= len(member_value) <= 128
            or any(not " " <= char <= "~" for char in member_value)
        ):
            raise ConfigError(
                f"REBREW_RECOMPILE_ATTRIBUTION {member} must be 1 to 128 printable ASCII characters"
            )


def check_env_ops_allowed_hosts(raw: str) -> None:
    """Raise when ``REBREW_OPS_ALLOWED_HOSTS`` holds a non-DNS host or port."""
    allowed_host_re = _get_allowed_host_re()
    for item in raw.split(","):
        item = item.strip()
        if item and not allowed_host_re.fullmatch(fold_host(item)):
            raise ConfigError(
                "REBREW_OPS_ALLOWED_HOSTS must contain exact DNS names and optional ports"
            )


def check_env_ops_positive_int(raw: str, name: str) -> None:
    """Raise when the named env value is not a positive integer within its cap.

    The caps mirror the consumers: ``REBREW_OPS_MAX_DOWNLOAD`` is a disk-fill
    budget (``MAX_OPS_DOWNLOAD_BYTES``); concurrency and max-jobs become a
    semaphore count / jobs clamp (``MAX_OPS_CONCURRENCY``).
    """
    if name == "REBREW_OPS_MAX_DOWNLOAD":
        check_env_positive_int(raw, name=name, maximum=MAX_OPS_DOWNLOAD_BYTES)
    elif name in ("REBREW_OPS_CONCURRENCY", "REBREW_OPS_MAX_JOBS"):
        check_env_positive_int(raw, name=name, maximum=MAX_OPS_CONCURRENCY)
    else:
        check_env_positive_int(raw, name=name)


def check_env_ops_existing_dir(raw: str, name: str) -> None:
    """Raise when the named env value is not an absolute existing directory."""
    value = raw.strip()
    if not value:
        return
    path = Path(value).expanduser()
    if not path.is_absolute() or not path.is_dir():
        raise ConfigError(f"{name}={value!r} must be an absolute path to an existing directory")


_TRACEPARENT_RE: re.Pattern[str] | None = None


def check_env_traceparent(raw: str) -> None:
    """Raise when ``TRACEPARENT`` is present but not a valid version-00 header.

    ``telemetry.span`` silently discards a malformed inbound traceparent
    and starts a fresh trace, so a truncated or non-hex value loses the
    caller's trace context with no signal.  Blank stays valid: it is the
    documented "no parent" spelling the ops tests use.  Mirrors
    ``telemetry.valid_traceparent`` (non-zero trace and span ids).
    """
    global _TRACEPARENT_RE
    value = raw.strip()
    if not value:
        return
    if _TRACEPARENT_RE is None:
        _TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
    match = _TRACEPARENT_RE.fullmatch(value)
    if match is None or match[1] == "0" * 32 or match[2] == "0" * 16:
        raise ConfigError("TRACEPARENT is not a valid version-00 traceparent header")


def check_env_ssl_cert_file(raw: str) -> None:
    """Raise when ``SSL_CERT_FILE`` is present but not an existing file.

    ``ops.staging.download_file`` hands this to
    ``ssl.create_default_context(cafile=...)`` only when the ops worker
    runs; a mistyped path otherwise fails the first presigned download
    with an ``ssl.SSLError`` naming neither knob.  Blank is valid:
    ``create_default_context`` then uses the system store.
    """
    _check_env_existing_path(
        raw,
        name="SSL_CERT_FILE",
        is_dir=False,
        message="must be an absolute path to an existing file",
    )


def check_env_ssl_cert_dir(raw: str) -> None:
    """Raise when ``SSL_CERT_DIR`` is present but not an existing directory.

    Sibling of :func:`check_env_ssl_cert_file` for the ``capath=`` half of
    ``ops.staging.download_file``.
    """
    _check_env_existing_path(
        raw,
        name="SSL_CERT_DIR",
        is_dir=True,
        message="must be an absolute path to an existing directory",
    )


def check_env_columns(raw: str) -> None:
    """Raise when ``COLUMNS`` is set to a width Rich cannot render.

    ``rebrew.utils._console_width_from_env`` and the CLI sanitizers drop an
    unusable ``COLUMNS`` silently; reporting it here (via ``env_knob_errors``
    and ``rebrew cfg effective``) names the typo instead of a mysteriously
    narrow or ignored terminal. Blank is valid: Rich auto-detects.
    """
    if not raw.strip():
        return
    significant = raw.lstrip("0") if raw.isascii() else raw
    if not (
        raw.isascii()
        and raw.isdigit()
        and len(significant) <= 5
        and 0 < int(significant or "0") <= 10000
    ):
        raise ConfigError(f"COLUMNS={raw!r} is not a terminal width (1..10000)")


_FORCE_COLOR_VALID = frozenset({"0", "1", "2", "3", "true", "false", "yes", "no", "on", "off"})


def check_env_force_color(raw: str) -> None:
    """Raise when ``FORCE_COLOR`` uses a spelling nothing honors as on/off.

    ``cli.honor_force_color_off`` un-forces only ``0``/``false``/``no``/``off``;
    any other non-empty spelling (``flase``, ``2``) is read by Rich/Typer as
    force-on, so a typo meant to disable color silently enables it. Blank is
    valid. Values inside the accepted set (``true``/``yes``/``on``, a bare
    level ``1``..``3``) pass; ``FORCE_COLOR=0`` also passes as the honored
    off-spelling.
    """
    value = raw.strip().casefold()
    if not value or value in _FORCE_COLOR_VALID:
        return
    raise ConfigError(
        f"FORCE_COLOR={raw!r} is not a recognized color setting "
        "(use 0/1/2/3, true/false, yes/no, or on/off)"
    )


def check_env_no_color(raw: str) -> None:
    """Raise when ``NO_COLOR`` is set to an explicit off spelling.

    ``rebrew`` (and Rich) treat *presence* of ``NO_COLOR`` as disabling
    color, so ``NO_COLOR=0``/``false``/``no``/``off`` silently disables
    color the operator meant to keep on. Report that collision here so
    ``rebrew cfg effective`` names it, matching ``FORCE_COLOR=0`` handling.
    Blank is valid: the no-color.org convention treats presence as on.
    """
    value = raw.strip().casefold()
    if value in ENV_FALSE:
        raise ConfigError(
            f"NO_COLOR={raw!r} disables color by presence alone; "
            "unset NO_COLOR to keep color (use FORCE_COLOR=0 to force it off)"
        )


def check_env_binsync_python(raw: str) -> None:
    """Raise when ``REBREW_BINSYNC_PYTHON`` names no interpreter file.

    The BinSync acceptance test runs its peer under this interpreter and
    skips when it cannot import ``binsync``; a mistyped export otherwise
    reads as an unexplained skip. Blank is valid: the test skips by design.
    """
    _check_env_existing_path(
        raw,
        name="REBREW_BINSYNC_PYTHON",
        is_dir=False,
        message="must be an absolute path to an existing file",
    )


def check_env_xvfb_auth(raw: str) -> None:
    """Raise when ``REBREW_XVFB_AUTH`` is present but not an absolute path.

    The headless resolver reads this from a spawned Xvfb's ``/proc``
    environment to find its ``-auth`` file; an operator-exported relative
    value can never name that file, so it is reported here rather than
    silently orphaning the server it was meant to identify.  Blank is
    valid: no auth file is recorded.
    """
    check_env_absolute_path(raw, name="REBREW_XVFB_AUTH")


def check_env_xauthority(raw: str) -> None:
    """Raise when ``XAUTHORITY`` is present but not an absolute path after ``~`` expansion.

    The headless resolver adopts an operator's ``XAUTHORITY`` cookie file
    (``compiler.headless._local_cookie``); a relative value names a file in
    whatever directory the process happens to sit in, so it silently fails
    the readable-cookie probe and rebrew starts a second Xvfb instead of
    reusing the operator's. Blank is valid: no local cookie is offered.
    Mirrors ``XDG_CACHE_HOME``/``REBREW_XVFB_AUTH`` handling.
    """
    value = raw.strip()
    if not value:
        return
    if not Path(value).expanduser().is_absolute():
        raise ConfigError(f"XAUTHORITY={value!r} must be an absolute path")


def check_env_wineprefix(raw: str) -> None:
    """Raise when ``REBREW_WINEPREFIX`` is set to a relative path.

    A relative prefix would resolve against CMake's per-target build dir and
    reach ``docker -v`` as a named volume instead of a bind mount, so the
    value is only ever usable as an absolute path.
    """
    check_env_absolute_path(raw, name="REBREW_WINEPREFIX")


PE_RUNNERS = ("wine", "wibo", "zine")


def pe_runner_name(value: str) -> str:
    """Normalized runner basename of *value*: both separators, lowercased, no ``.exe``.

    ``wine.exe``, ``WINE.EXE``, ``tools/wibo`` and a backslash-spelled
    ``tools\\wibo`` all name the runner ``wine``/``wibo`` — a Windows-spelled
    executable or a vendored tree must not silently stop being recognized as
    a PE loader just because the host separator differs or the ``.exe``
    suffix is present. ``Path(...).name`` only recognizes the host
    separator. Empty when *value* names no runner.
    """
    name = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return name if name in PE_RUNNERS else ""


def _check_pe_runner(raw: str) -> None:
    value = raw.strip()
    # A separator makes it a path, and this knob names a loader choice, never
    # a host executable: refuse it rather than extracting its basename.
    if value and ("/" in value or "\\" in value or pe_runner_name(value) not in PE_RUNNERS):
        raise ConfigError("REBREW_RUNNER must be wine, wibo, or zine")


def pe_runner_override() -> str:
    """Return the selected PE loader, or empty to keep the compiler's default.

    Spellings :func:`pe_runner_name` already recognizes elsewhere (``WINE``,
    ``wine.exe``) normalize to the bare runner name here too: the value is
    forwarded as in-image env and cache identity, so it must be the canonical
    name, not the operator's spelling of it. A path (``tools/wine``) is still
    refused — this knob names a loader choice, never a host executable."""
    runner = os.environ.get("REBREW_RUNNER", "").strip()
    _check_pe_runner(runner)
    return pe_runner_name(runner) if runner else ""


def source_date_epoch() -> str | None:
    """Validated UTC build epoch, or None when the caller leaves real time enabled.

    Returns the canonical spelling (leading-zero padding stripped): the
    validator accepts ``printf %013d`` padding of any length, but consumers
    call ``int()`` on the result, which rejects strings past
    ``sys.get_int_max_str_digits()`` counting the padding.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is not None:
        check_env_source_date_epoch(raw)
        raw = raw.lstrip("0") or "0"
    return raw


def check_env_source_date_epoch(raw: str) -> None:
    """Require nonnegative decimal seconds representable as a UTC datetime."""
    # Bound significant digits (``printf %013d`` padding stays valid) so int()
    # stays cheap on an adversarial megabyte of digits.
    significant = raw.lstrip("0") if raw.isascii() else raw
    if (
        not raw.isascii()
        or not raw.isdecimal()
        or len(significant) > 12
        or int(significant or "0") > 253402300799
    ):
        raise ConfigError("SOURCE_DATE_EPOCH must be decimal seconds in 0..253402300799")


def check_env_toolchain_pin(raw: str) -> None:
    """Raise when ``REBREW_TOOLCHAIN`` names a profile no toolchain registers.

    The cmake bridge reads the pin as a toolchain name, so a typo otherwise
    survives every config load and surfaces as a bridge failure from inside a
    CMake build, where the env var is the least obvious of the three sources
    the name can come from (the ``/REBREW_TOOLCHAIN:`` compile flag and
    ``[compiler] profile`` both still resolve).  Unset or blank leaves the
    bridge on the project profile.
    """
    value = raw.strip()
    if not value:
        return
    from rebrew.compiler.toolchain import registry_snapshot, unknown_toolchain

    registry, _origins = registry_snapshot()
    if value not in registry:
        raise ConfigError(f"REBREW_TOOLCHAIN: {unknown_toolchain(value, registry)}")


#: ``REBREW_*`` knobs read only at point of use (``load_config`` never sees
#: them; a typo surfaces as a spawn failure in a compile). Each parser takes the
#: raw value, returns ``None``, and raises when unusable. Data so ``rebrew cfg
#: effective`` reports them with the same validity rules.
_ENV_KNOB_PARSERS_CACHE: tuple[tuple[str, Callable[[str], Any]], ...] | None = None
_ENV_KNOB_PARSER_MAP_CACHE: dict[str, tuple[Callable[[str], Any], ...]] | None = None


def env_knob_parsers() -> tuple[tuple[str, Callable[[str], Any]], ...]:
    """(name, parser) pairs for the lazily-read env knobs.

    Import the compiler and runtime helpers only when building the parser list.
    """
    global _ENV_KNOB_PARSERS_CACHE
    if _ENV_KNOB_PARSERS_CACHE is not None:
        return _ENV_KNOB_PARSERS_CACHE
    from rebrew.compiler.toolchain_paths import TOOLCHAINS_DIR_ENV
    from rebrew.utils import container_oci_runtime, container_runtime

    def _bool_parser(name: str, *, default: bool) -> Callable[[str], None]:
        def _parse(raw: str) -> None:
            parse_env_bool(name, raw, default=default)

        return _parse

    def _url_parser(name: str) -> Callable[[str], None]:
        def _parse(raw: str) -> None:
            validate_http_url(raw, name)

        return _parse

    def _llm_model(raw: str) -> None:
        if raw.strip():
            validate_llm_model(raw.strip())

    parsers: tuple[tuple[str, Callable[[str], Any]], ...] = (
        (ALLOW_PRIVATE_DOWNLOAD_ENV, _bool_parser(ALLOW_PRIVATE_DOWNLOAD_ENV, default=False)),
        (GHIDRA_MCP_ENDPOINT_ENV, _url_parser(GHIDRA_MCP_ENDPOINT_ENV)),
        (STRICT_REPLIES_ENV, _bool_parser(STRICT_REPLIES_ENV, default=False)),
        (
            "REBREW_WORKER_ADDRESS_COMMENTS",
            _bool_parser("REBREW_WORKER_ADDRESS_COMMENTS", default=False),
        ),
        (
            "REBREW_WORKER_MAX_JOBS",
            partial(
                check_env_positive_int,
                name="REBREW_WORKER_MAX_JOBS",
                maximum=MAX_OPS_CONCURRENCY,
            ),
        ),
        ("REBREW_PROGRESS_FD", check_env_progress_fd),
        ("REBREW_CALL_DEADLINE", partial(check_env_unix_time, name="REBREW_CALL_DEADLINE")),
        ("REBREW_CALL_REMAINING", partial(check_env_unix_time, name="REBREW_CALL_REMAINING")),
        (
            "RELUMEA_DISPATCH_PROGRESS_FD",
            partial(check_env_progress_fd, name="RELUMEA_DISPATCH_PROGRESS_FD"),
        ),
        ("REBREW_JOB_COMPILE_SOCKET", check_env_job_compile_socket),
        (
            "REBREW_UNSHARE_SESSIONS",
            partial(check_env_unix_socket_path, name="REBREW_UNSHARE_SESSIONS"),
        ),
        (
            "REBREW_ACTION_SOCKET",
            partial(check_env_unix_socket_path, name="REBREW_ACTION_SOCKET"),
        ),
        ("REBREW_REMOTE_COMPILES", check_env_remote_compiles_ledger),
        ("REBREW_RECOMPILE_ATTRIBUTION", check_env_recompile_attribution),
        (
            "REBREW_SKIPPED_RECORDS_FILE",
            partial(check_env_absolute_path, name="REBREW_SKIPPED_RECORDS_FILE"),
        ),
        (OTLP_ENDPOINT_ENV, _url_parser(OTLP_ENDPOINT_ENV)),
        (OTLP_ALLOW_HTTP_ENV, _bool_parser(OTLP_ALLOW_HTTP_ENV, default=False)),
        ("REBREW_CONTAINER_RUNTIME", container_runtime),
        ("REBREW_OCI_RUNTIME", container_oci_runtime),
        (DECOMPME_API_ENV, _url_parser(DECOMPME_API_ENV)),
        (REBREW_FLIRT_SIGS_DIR_ENV, partial(check_env_dir, REBREW_FLIRT_SIGS_DIR_ENV)),
        (
            KUNA_SPECS_ENV,
            partial(check_env_absolute_path, name=KUNA_SPECS_ENV),
        ),
        (KUNA_SPECS_ENV, partial(check_env_dir, KUNA_SPECS_ENV)),
        (
            LLM_PROJECT_ENDPOINT_TRUST_ENV,
            _bool_parser(LLM_PROJECT_ENDPOINT_TRUST_ENV, default=False),
        ),
        (
            RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV,
            _bool_parser(RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV, default=False),
        ),
        ("REBREW_LOG_LEVEL", lambda raw: parse_env_log_level(raw, default=DEFAULT_LOG_LEVEL)),
        (REBREW_PROJECTS_ROOT_ENV, partial(check_env_dir, REBREW_PROJECTS_ROOT_ENV)),
        (REBREW_SKILLS_DIR_ENV, partial(check_env_dir, REBREW_SKILLS_DIR_ENV)),
        (TOOLCHAIN_OVERLAY_ENV, partial(check_env_dir, TOOLCHAIN_OVERLAY_ENV)),
        (TOOLCHAINS_DIR_ENV, check_env_toolchains_dir),
        ("XDG_CACHE_HOME", partial(check_env_cache_home, name="XDG_CACHE_HOME")),
        ("LOCALAPPDATA", partial(check_env_cache_home, name="LOCALAPPDATA")),
        ("DISPLAY", check_env_display_name),
        ("REBREW_WINEPREFIX", check_env_wineprefix),
        ("REBREW_RUNNER", _check_pe_runner),
        ("SOURCE_DATE_EPOCH", check_env_source_date_epoch),
        ("REBREW_TOOLCHAIN", check_env_toolchain_pin),
        ("REBREW_WINE_HEADLESS", _bool_parser("REBREW_WINE_HEADLESS", default=True)),
        (XVFB_DISPLAY_ENV, check_env_display),
        ("REBREW_RECOMPILE_URL", _url_parser("REBREW_RECOMPILE_URL")),
        ("REBREW_LLM_ENDPOINT", _url_parser("REBREW_LLM_ENDPOINT")),
        ("REBREW_LLM_MODEL", _llm_model),
        ("REBREW_LLM_MAX_REQUESTS", llm_max_requests),
        ("REBREW_LLM_MAX_TOKENS", llm_max_tokens),
        ("REBREW_LLM_TIMEOUT", llm_timeout),
        ("REBREW_RECOMPILE_API_KEY", check_env_recompile_api_key),
        ("REBREW_LLM_API_KEY", check_env_llm_api_key),
        ("REBREW_RECOMPILE_INSECURE_CLUSTER_HOST", check_env_insecure_cluster_host),
        ("REBREW_OPS_TOKEN", check_env_ops_token),
        ("REBREW_OPS_ALLOWED_HOSTS", check_env_ops_allowed_hosts),
        (
            "REBREW_OPS_MAX_DOWNLOAD",
            partial(check_env_ops_positive_int, name="REBREW_OPS_MAX_DOWNLOAD"),
        ),
        (
            "REBREW_OPS_CONCURRENCY",
            partial(check_env_ops_positive_int, name="REBREW_OPS_CONCURRENCY"),
        ),
        (
            "REBREW_OPS_MAX_JOBS",
            partial(check_env_ops_positive_int, name="REBREW_OPS_MAX_JOBS"),
        ),
        (
            "REBREW_OPS_FILESTORE",
            partial(check_env_ops_existing_dir, name="REBREW_OPS_FILESTORE"),
        ),
        (
            "REBREW_OPS_WORKSPACE",
            partial(check_env_ops_existing_dir, name="REBREW_OPS_WORKSPACE"),
        ),
        ("REBREW_JOB_TOKEN", check_env_job_token),
        ("REBREW_JOBS_ADDR", check_env_jobs_addr),
        ("REBREW_MANAGED_COMPILE_LIMIT", check_env_managed_compile_limit),
        ("REBREW_MANAGED_RECOMPILE_URL", check_env_managed_recompile_url),
        ("REBREW_MANAGED_COMPILERS", check_env_managed_compilers),
        ("REBREW_WORKSPACE", partial(check_env_ops_existing_dir, name="REBREW_WORKSPACE")),
        ("REBREW_JOB_DIR", partial(check_env_ops_existing_dir, name="REBREW_JOB_DIR")),
        ("REBREW_BINARY", partial(check_env_absolute_path, name="REBREW_BINARY")),
        (
            "REBREW_DOCKER_BINARY",
            partial(check_env_absolute_path, name="REBREW_DOCKER_BINARY"),
        ),
        ("REBREW_JOB_DOCKER_IMAGE", check_env_job_docker_image),
        ("REBREW_EXECUTABLE", check_env_rebrew_executable),
        ("GH_TOKEN", partial(check_env_github_token, name="GH_TOKEN")),
        ("GITHUB_TOKEN", partial(check_env_github_token, name="GITHUB_TOKEN")),
        ("TRACEPARENT", check_env_traceparent),
        ("SSL_CERT_FILE", check_env_ssl_cert_file),
        ("SSL_CERT_DIR", check_env_ssl_cert_dir),
        ("REBREW_BINSYNC_PYTHON", check_env_binsync_python),
        ("REBREW_XVFB_AUTH", check_env_xvfb_auth),
        ("XAUTHORITY", check_env_xauthority),
        ("COLUMNS", check_env_columns),
        ("FORCE_COLOR", check_env_force_color),
        ("NO_COLOR", check_env_no_color),
    )
    _ENV_KNOB_PARSERS_CACHE = parsers
    return parsers


def _env_knob_parser_map() -> dict[str, tuple[Callable[[str], Any], ...]]:
    global _ENV_KNOB_PARSER_MAP_CACHE
    if _ENV_KNOB_PARSER_MAP_CACHE is not None:
        return _ENV_KNOB_PARSER_MAP_CACHE
    grouped: dict[str, list[Callable[[str], Any]]] = {}
    for name, parser in env_knob_parsers():
        grouped.setdefault(name, []).append(parser)
    result = {name: tuple(funcs) for name, funcs in grouped.items()}
    _ENV_KNOB_PARSER_MAP_CACHE = result
    return result


def env_knob_errors(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Map each invalid configured environment setting to its error message.

    Use the same parsers as the consumers. Collect their ``ValueError``
    messages so callers can report all invalid settings alongside the
    resolved configuration.
    """
    env = os.environ if environ is None else environ
    parser_map = _env_knob_parser_map()
    errors: dict[str, str] = {}
    if len(env) < len(parser_map):
        for name, raw in env.items():
            funcs = parser_map.get(name)
            if funcs is None:
                continue
            for parser in funcs:
                try:
                    parser(raw)
                except ValueError as exc:  # ConfigError is a ValueError
                    errors[name] = str(exc)
    else:
        for name, funcs in parser_map.items():
            if name not in env:
                continue
            raw = env[name]
            for parser in funcs:
                try:
                    parser(raw)
                except ValueError as exc:  # ConfigError is a ValueError
                    errors[name] = str(exc)
    # Cross-knob rule: with REBREW_MANAGED_RECOMPILE_URL set, the Go managed
    # compile owner refuses to start without REBREW_MANAGED_COMPILE_LIMIT and a
    # non-blank REBREW_MANAGED_COMPILERS.
    if env.get("REBREW_MANAGED_RECOMPILE_URL", "").strip():
        for dependent in ("REBREW_MANAGED_COMPILE_LIMIT", "REBREW_MANAGED_COMPILERS"):
            if not env.get(dependent, "").strip():
                errors[dependent] = f"{dependent} is required with REBREW_MANAGED_RECOMPILE_URL"
    return errors


def llm_budget_value(llm_raw: dict[str, Any], key: str, env_name: str) -> str:
    """Raw text for one ``[llm]`` budget knob, the env variable winning.

    A set env variable is the whole value, empty included, so one run can
    spend nothing (``0``) without editing the project file. Otherwise the
    ``[llm]`` field is used when it is set; leaving both unset hands the
    parser its empty string, which is the documented default.

    Unlike the warn-and-default helpers around it, a wrong type raises: this
    is a billable ceiling, so a value that never reaches the parser is a
    configuration error rather than a budget quietly set elsewhere. An
    integral float (``timeout = 90.0``) is the one non-int spelling accepted,
    matching every other integer key in the loader.
    """
    if env_name in os.environ:
        return os.environ[env_name]
    value = llm_raw.get(key)
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ConfigError(f"[llm].{key} must be an integer, got {type(value).__name__}")
    if isinstance(value, float) and not value.is_integer():
        raise ConfigError(f"[llm].{key} must be an integer, got {value!r}")
    if isinstance(value, float) and abs(value) > 2**53:
        # Past 2**53 a float cannot name every integer: ``int(1e20)`` is
        # exact only by luck, and ``12345678901234567890.0`` converts to
        # ...567168, so the downstream clamp warning would name a budget
        # nobody wrote. These knobs top out at 1e8, so a float that large
        # is a magnitude typo (cents for units), not a ceiling to clamp.
        raise ConfigError(f"[llm].{key} must be an integer, got {value!r}")
    return str(int(value)) if isinstance(value, float) else str(value)


def _parse_llm_ceiling(
    raw: str,
    *,
    env_name: str,
    default: int,
    maximum: int,
    minimum: int = 0,
    below_minimum: str | None = None,
) -> int:
    value = raw.strip()
    if not value:
        return default
    try:
        parsed = _parse_env_int(value)
    except ValueError as exc:
        raise ConfigError(f"{env_name}={value!r} is not an int") from exc
    if parsed < minimum:
        if below_minimum is not None:
            raise ConfigError(below_minimum.format(value=value, minimum=minimum))
        raise ConfigError(f"{env_name}={value!r} must be >= {minimum}")
    if parsed > maximum:
        config_warn(f"{env_name}={value!r} exceeds {maximum}; clamping to {maximum}")
        return maximum
    return parsed


def llm_max_requests(raw: str) -> int:
    """Parse the ``REBREW_LLM_MAX_REQUESTS`` ceiling, the process LLM call budget.

    Empty / unset keeps :data:`DEFAULT_LLM_MAX_REQUESTS`; ``0`` is an
    intentional kill switch.  A non-integer or negative value raises
    ``ConfigError`` so a typo cannot silently restore the default and bill a
    paid endpoint.  Above :data:`MAX_LLM_MAX_REQUESTS` the value clamps with a
    warning.  Single source for ``load_config`` (fail fast at startup) and
    ``rebrew.matching.llm_seed`` (per-call ceiling).
    """
    return _parse_llm_ceiling(
        raw,
        env_name="REBREW_LLM_MAX_REQUESTS",
        default=DEFAULT_LLM_MAX_REQUESTS,
        maximum=MAX_LLM_MAX_REQUESTS,
    )


def llm_max_tokens(raw: str) -> int:
    """Parse the ``REBREW_LLM_MAX_TOKENS`` ceiling, the process LLM token budget.

    Empty or unset keeps :data:`DEFAULT_LLM_MAX_TOKENS`. Zero removes the token
    ceiling. A zero request budget disables requests.
    A non-integer or negative value raises ``ConfigError`` so a typo cannot
    silently restore the default and bill a paid endpoint.  Above
    :data:`MAX_LLM_MAX_TOKENS` the value clamps with a warning.  Single source
    for ``load_config`` (fail fast at startup) and ``rebrew.matching.llm_seed`` (the
    per-call check).
    """
    return _parse_llm_ceiling(
        raw,
        env_name="REBREW_LLM_MAX_TOKENS",
        default=DEFAULT_LLM_MAX_TOKENS,
        maximum=MAX_LLM_MAX_TOKENS,
    )


def llm_timeout(raw: str) -> int:
    """Parse the ``REBREW_LLM_TIMEOUT`` per-request HTTP timeout in seconds.

    Empty or unset input uses :data:`DEFAULT_LLM_TIMEOUT`. A non-integer value
    or one below :data:`MIN_LLM_TIMEOUT` raises ``ConfigError``. Values above
    :data:`MAX_LLM_TIMEOUT` clamp with a warning.
    """
    return _parse_llm_ceiling(
        raw,
        env_name="REBREW_LLM_TIMEOUT",
        default=DEFAULT_LLM_TIMEOUT,
        maximum=MAX_LLM_TIMEOUT,
        minimum=MIN_LLM_TIMEOUT,
        below_minimum=(
            "REBREW_LLM_TIMEOUT={value!r} is below {minimum} s; "
            "one LLM request cannot complete in less"
        ),
    )
