"""decompme: upload rebrew functions to decomp.me as collaborative scratches.

decomp.me (https://decomp.me) is the decomp-scene collaboration platform: a
"scratch" holds a function's assembly/object, a C seed, a context file, and a
compiler+flags, compiled server-side and diffed against the original.  Anyone
with the claim URL can fork and improve the C, the rebrew equivalent of
sharing a function for a second pair of eyes or a cloud permuter run.

This command builds the scratch from rebrew's own data:

- ``target_obj``: the target function's bytes synthesized into a COFF object
  (the same writer the objdiff bridge uses; decomp.me assembles objects
  directly, which is the objdiff-proven path);
- ``source_code``: the function's C from the annotated source file;
- ``context``: the universal context file (``rebrew export context``) unless
  ``--context``/``--no-context`` says otherwise;
- ``compiler``/``platform``/``compiler_flags``: mapped from the project's
  toolchain and flags (decomp.me ships MSVC 4–8 for ``win32``/``msdos``;
  rebrew's exact compiler family; override with ``--compiler``/``--platform``
  for anything else, e.g. console targets).

Anonymous create (like objdiff's integration): the response carries a
``claim_token``; the printed URL claims the scratch.

decomp.me has no idempotency key, so a re-run with an unchanged payload
would leave a second identical scratch behind.  The created slug is kept in
``.rebrew/decompme-uploads.json`` keyed by a digest of the payload, and a
repeat prints the same claim URL; ``--reupload`` opts out.

Usage:
    rebrew export decompme src/game/func.c                # upload the first function
    rebrew export decompme src/game/func.c --va 0x401000 # upload a specific VA
    rebrew export decompme src/game/func.c --reupload     # force a second scratch
    rebrew export decompme src/game/func.c --dry-run     # preview the payload
"""

from __future__ import annotations

import contextlib
import logging
import re
from typing import Any, Literal, Protocol, get_args, runtime_checkable
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import time
lazy from collections.abc import Callable, Generator, Mapping
lazy from pathlib import Path

import typer
lazy import msgspec
lazy import tenacity
lazy from rich.text import Text

from rebrew.cli import (
    CFLAGS_HELP,
    DECOMPME_CONTEXT_CHANGED_KIND,
    SIZE_HELP,
    SOURCE_HELP,
    TargetOption,
    confirm_abort,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
    require_source_arg,
    select_annotation,
)
from rebrew.errors import RebrewError
lazy from rebrew import telemetry
lazy from rebrew.config import (
    DECOMPME_API_ENV,
    validate_http_url,
)
lazy from rebrew.metadata.locking import file_transaction
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.utils import (
    atomic_write_text,
    byte_size,
    close_response,
    decode_http_body,
    filename_component,
    never_sent,
    read_capped_body,
    read_source_text,
    redact_log_personal_data,
    retry_backoff_delay,
    retry_log_detail,
    split_source_lines,
    truncate_text,
    try_parse_int,
    untrusted_text,
)

log = logging.getLogger(__name__)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Upload the function's scratch\n"
    "  rebrew export decompme src/game_dll/my_func.c\n\n"
    "  # Print the upload plan, send nothing\n"
    "  rebrew export decompme f.c --dry-run\n\n"
    "  # Override VA and size\n"
    "  rebrew export decompme f.c --va 0x10009310 --size 42\n\n"
    "  rebrew export decompme f.c --no-context  # Omit the C context block\n"
)

app = typer.Typer(
    help="Upload a function to decomp.me.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

_DEFAULT_API = "https://decomp.me"


def resolve_api(flag_value: str | None) -> str:
    """Resolve the API URL: explicit option, environment, then decomp.me."""
    from_env = os.environ.get(DECOMPME_API_ENV, "").strip()
    if flag_value is not None:
        candidate, label = flag_value.strip(), "--api"
    else:
        candidate = from_env or _DEFAULT_API
        label = DECOMPME_API_ENV if from_env else "--api"
    api = validate_http_url(candidate, label)
    if not api:
        raise ValueError(f"{label} must be an http or https URL with a host")
    return api


#: Server-issued ``slug`` / ``claim_token`` shapes.  Both are spliced into the
#: claim URL and printed through Rich, so anything else is refused.  The slug is
#: a path segment, so no ``.``; the token is the query value decomp.me signs with
#: itsdangerous' URLSafeSerializer (base64url payload, ``.``, base64url signature).
_SCRATCH_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_CLAIM_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]{1,512}")
_REPLY_ID_RES = {"slug": _SCRATCH_ID_RE, "claim_token": _CLAIM_TOKEN_RE}

#: rebrew profile → decomp.me compiler id (closest match).  decomp.me's
#: registry mirrors the MSVC line; anything else (mingw-16.2.0, console
#: compilers) must be passed explicitly with ``--compiler``.
_COMPILER_MAP: dict[str, str] = {
    "msvc4": "msvc4.0",
    "msvc-4.0": "msvc4.0",
    "msvc-4.1": "msvc4.1",
    "msvc-4.2": "msvc4.2",
    "msvc-5.0": "msvc5.0",
    "msvc-6.0": "msvc6.0",
    "msvc-6.0-sp1": "msvc6.0",
    "msvc-6.0-sp2": "msvc6.0",
    "msvc-6.0-sp3": "msvc6.0",
    "msvc-6.0-sp4": "msvc6.0",
    "msvc-6.0-sp5": "msvc6.0",
    "msvc-6.0-sp6": "msvc6.0",
    "msvc-7.0": "msvc7.0",
    "msvc-7.0-rtm": "msvc7.0",
    "msvc-7.0-sp1": "msvc7.0",
    "msvc-7.1": "msvc7.1",
    "msvc-7.1-sp1": "msvc7.1",
    "msvc-8.0": "msvc8.0",
    "msvc-8.0-sp1": "msvc8.0",
    "msvc-9.0": "msvc9.0",
    "msvc-9.0-sp1": "msvc9.0",
    "msvc-10.0": "msvc10.0",
    "msvc-10.0-sp1": "msvc10.0",
    "msvc-11.0": "msvc11.0",
}

#: Binary format → decomp.me platform.  PE x86_32 → win32; DOS (MZ/NE 16-bit)
#: → msdos.  ELF targets have no x86 platform on decomp.me; require an
#: explicit ``--platform``.
_FORMAT_TO_PLATFORM: dict[str, str] = {
    "pe": "win32",
    "mz": "msdos",
    "ne": "msdos",
}


def map_compiler(toolchain: str | None) -> str | None:
    """Best decomp.me compiler id for a rebrew *toolchain*, or None."""
    if not toolchain:
        return None
    return _COMPILER_MAP.get(toolchain)


def map_platform(binary_format: str | None) -> str | None:
    """decomp.me platform for a rebrew binary *format*, or None."""
    return _FORMAT_TO_PLATFORM.get((binary_format or "").lower())


def extract_function_text(text: str, name: str) -> str | None:
    """Isolate one function definition plus the file preamble from *text*.

    The preamble is everything before the first function definition
    (includes, typedefs, globals and prototypes). Copy from the selected
    definition to the next definition or end of file. A lone definition is
    used if the name does not match. With no suitable definition, return
    None so the caller can use the whole file.
    """
    from rebrew.c_syntax.parser import find_c_function_definitions

    defs = find_c_function_definitions(text)
    if not defs:
        return None
    idx: int | None = next((i for i, (n, _ln) in enumerate(defs) if n == name), None)
    if idx is None:
        if len(defs) != 1:
            return None
        idx = 0
    if idx == 0 and len(defs) == 1:
        return text if text.strip() else None
    lines = split_source_lines(text, keepends=True)
    start = defs[idx][1]  # 1-based line of the selected definition
    end = defs[idx + 1][1] if idx + 1 < len(defs) else len(lines) + 1
    chunk = "".join(lines[: defs[0][1] - 1]) + "".join(lines[start - 1 : end - 1])
    return chunk if chunk.strip() else None


def build_scratch_payload(
    cfg: Any,
    source: Path,
    *,
    va: int,
    size: int,
    symbol: str,
    name: str,
    compiler: str,
    platform: str,
    compiler_flags: str,
    context: str,
) -> dict[str, Any]:
    """Build the decomp.me multipart scratch payload.

    Returns ``{"data": {...}, "files": {"target_obj": (filename, bytes, ctype)}}``
    ready for :func:`httpx.post`.  The target object is synthesized from the
    reference binary's function bytes via the objdiff COFF writer.
    """
    from rebrew.buildsys.objdiff import write_coff_object
    from rebrew.formats.binary_loader import extract_raw_bytes

    raw = extract_raw_bytes(cfg.target_binary, va, size)
    if not raw:
        raise ValueError(f"failed to extract target bytes at 0x{va:08x}")
    import tempfile

    # The object name travels to decomp.me as multipart form data and into the
    # ledger digest, both of which encode it as UTF-8.  A filesystem name is
    # not Unicode: `caf\xe9.c` (one raw cp1252 byte) decodes to a lone
    # surrogate and the upload dies on the first encode.  `filename_component`
    # is the project's one reduction for an untrusted name to a path piece, so
    # every legal filename produces an encodable object name.
    obj_name = f"{filename_component(source.stem)}.o"
    with tempfile.TemporaryDirectory(prefix="rebrew_decompme_") as tmp:
        obj = Path(tmp) / obj_name
        write_coff_object(obj, [(symbol or name or f"func_{va:08x}", 0, raw)])
        obj_bytes = obj.read_bytes()

    diff_label = symbol or name or f"func_{va:08x}"
    full_text, _encoding = read_source_text(source)
    # The disassembly label stays the linker symbol. The C search name
    # does not: ``hook@@12`` is ``hook`` and ``__foo`` is ``_foo``.
    c_name = name or (c_name_from_symbol(symbol) if symbol else "") or diff_label
    source_code = extract_function_text(full_text, c_name) or full_text
    data = {
        "compiler": compiler,
        "platform": platform,
        "compiler_flags": compiler_flags,
        "diff_label": diff_label,
        "diff_flags": msgspec.json.encode([f"--disassemble={diff_label}"]).decode("utf-8"),
        "context": context,
        "source_code": source_code,
        "name": name or diff_label,
    }
    files = {"target_obj": (obj_name, obj_bytes, "application/octet-stream")}
    return {"data": data, "files": files}


DecompmeErrorKind = Literal["network", "http", "validation", "protocol"]

DECOMPME_ERROR_KINDS: frozenset[str] = frozenset(get_args(DecompmeErrorKind))


@runtime_checkable
class HttpResponse(Protocol):
    """Reply members :func:`upload_scratch` / :func:`verify_compiler` read.

    An ``httpx.Response`` satisfies it.  ``close()`` is part of the contract
    here (the module-``httpx`` calls go through the top-level ``httpx.post``
    / ``httpx.get``, whose reply owns the connection); it is released
    through :func:`rebrew.utils.close_response`, which swallows a close
    failure so it cannot mask the request's own result.
    """

    @property
    def status_code(self) -> int:
        """HTTP status code."""
        ...

    @property
    def text(self) -> str:
        """Decoded body text."""
        ...

    def json(self) -> Any:
        """Decoded JSON body."""
        ...

    def close(self) -> None:
        """Release the underlying connection, if any."""
        ...


@runtime_checkable
class HttpClient(Protocol):
    """Minimal HTTP surface :func:`upload_scratch` / :func:`verify_compiler` use.

    Matches an ``httpx.Client`` and any stand-in exposing ``.post`` / ``.get``,
    so a consumer test injects a fake instead of reaching the live service.
    Its replies must satisfy :class:`HttpResponse`.
    """

    def post(self, url: str, **kwargs: Any) -> HttpResponse:
        """POST *url* and return the reply."""
        ...

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        """GET *url* and return the reply."""
        ...


class DecompmeError(RebrewError, RuntimeError):
    """Failure communicating with or creating scratches on decomp.me.

    Structured fields allow callers to branch on error conditions:

    - ``kind``: ``"network"`` / ``"http"`` / ``"validation"`` / ``"protocol"``
    - ``status_code``: HTTP status when ``kind == "http"``, else ``None``
    - ``retryable``: ``True`` only when re-sending cannot duplicate the
      scratch: connect-stage failures (``never_sent``) and HTTP 408/425/429/503
      (``_UNPROCESSED_HTTP``, rejected before commit). Read/connect timeouts
      mid-create and 500/502/504 stay ``False``.
    """

    def __init__(
        self,
        message: str,
        *,
        kind: DecompmeErrorKind = "protocol",
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        if kind not in DECOMPME_ERROR_KINDS:
            raise ValueError(
                f"DecompmeError kind must be one of {', '.join(sorted(DECOMPME_ERROR_KINDS))}, got {kind!r}"
            )
        super().__init__(message)
        self.kind = kind
        self.status_code = status_code
        self.retryable = retryable


# ``POST /api/scratch`` has no idempotency key: every accepted request makes
# a new public scratch.  A read timeout or a connection dropped mid-response
# can follow a create the service already committed, so re-POSTing it leaves
# an orphaned public scratch nobody can claim.  Only connect-stage failures
# (``never_sent``) are safe to re-send.

#: HTTP statuses that prove the create never ran: the service rejected the
#: request before committing a scratch (queue-full / rate-limit / backpressure),
#: so re-POSTing cannot orphan a duplicate. Unlike RETRYABLE_HTTP_STATUS,
#: 500/502/504 are excluded: they can arrive after the service committed the
#: scratch, and decomp.me has no idempotency key to dedup the second POST.
#: Same distinction as recompile_client's _UNPROCESSED_HTTP.
_UNPROCESSED_HTTP = frozenset({408, 425, 429, 503})

#: Ceiling on one decomp.me reply while it is read: a scratch reply is two
#: short tokens and the compiler registry a short list, so anything larger
#: is not a decomp.me answer to parse or echo into an error.
_MAX_REPLY_BYTES = 1024**2


def _post_scratch(
    post_fn: Any,
    url: str,
    payload: dict[str, Any],
    kw: dict[str, Any],
    stream_fn: Any = None,
) -> dict[str, Any]:
    """One upload attempt under a client span; see :func:`_post_scratch_attempt`."""
    # One client span per attempt so a slow/refused upload is attributable
    # in the caller's trace (retries log a warning per attempt, but nothing
    # timed the POST itself). The route is bounded; the URL's query (the
    # caller-chosen api base) is never an attribute.
    with telemetry.span("decompme.scratch", kind=telemetry.KIND_CLIENT) as opened:
        opened.set("http.request.method", "POST")
        opened.set("http.route", "/api/scratch")
        return _post_scratch_attempt(post_fn, url, payload, kw, stream_fn, opened)


def _post_scratch_attempt(
    post_fn: Any,
    url: str,
    payload: dict[str, Any],
    kw: dict[str, Any],
    stream_fn: Any,
    opened: telemetry.Span,
) -> dict[str, Any]:
    """POST *payload* and validate the reply, recording status on *opened*.

    With *stream_fn* (an injected ``httpx.Client.stream``) the reply is read
    through :data:`_MAX_REPLY_BYTES` as it arrives; the module-level
    ``httpx.post`` path already buffered, so its body is checked against the
    same cap before parsing.
    """
    try:
        if stream_fn is not None:
            with stream_fn("POST", url, data=payload["data"], files=payload["files"], **kw) as resp:
                status_code = resp.status_code
                if isinstance(status_code, int) and not isinstance(status_code, bool):
                    opened.set("http.response.status_code", status_code)
                body = read_capped_body(resp, _MAX_REPLY_BYTES)
                # Declared charset, not a UTF-8 assumption: a windows-1252
                # reply would otherwise decode to replacement soup and
                # fail JSON parsing (see utils.decode_http_body).
                text = "" if body is None else decode_http_body(body, resp.headers)
                data: Any = None
                if body is not None and 200 <= status_code < 300:
                    try:
                        data = json.loads(text)
                    except ValueError as exc:
                        raise DecompmeError(
                            f"decomp.me returned an unparseable response: {truncate_text(redact_log_personal_data(text), 200)}",
                            kind="protocol",
                        ) from exc
            if body is None:
                raise DecompmeError(
                    f"decomp.me reply exceeds {_MAX_REPLY_BYTES:,} bytes",
                    kind="protocol",
                    status_code=status_code,
                )
            if 300 <= status_code < 400:
                raise DecompmeError(
                    f"decomp.me redirected the scratch (HTTP {status_code})",
                    kind="protocol",
                    status_code=status_code,
                )
            if status_code >= 400:
                raise DecompmeError(
                    f"decomp.me rejected the scratch (HTTP {status_code}): {truncate_text(redact_log_personal_data(text), 500)}",
                    kind="http",
                    status_code=status_code,
                    retryable=status_code in _UNPROCESSED_HTTP,
                )
        else:
            resp = post_fn(url, data=payload["data"], files=payload["files"], **kw)
            try:
                _status = getattr(resp, "status_code", None)
                if isinstance(_status, int) and not isinstance(_status, bool):
                    opened.set("http.response.status_code", _status)
                content = getattr(resp, "content", None)
                if isinstance(content, (bytes, bytearray)) and len(content) > _MAX_REPLY_BYTES:
                    raise DecompmeError(
                        f"decomp.me reply exceeds {_MAX_REPLY_BYTES:,} bytes",
                        kind="protocol",
                        status_code=resp.status_code,
                    )
                if 300 <= resp.status_code < 400:
                    raise DecompmeError(
                        f"decomp.me redirected the scratch (HTTP {resp.status_code})",
                        kind="protocol",
                        status_code=resp.status_code,
                    )
                if resp.status_code >= 400:
                    raise DecompmeError(
                        f"decomp.me rejected the scratch (HTTP {resp.status_code}): "
                        f"{truncate_text(redact_log_personal_data(resp.text or ''), 500)}",
                        kind="http",
                        status_code=resp.status_code,
                        retryable=resp.status_code in _UNPROCESSED_HTTP,
                    )
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise DecompmeError(
                        f"decomp.me returned an unparseable response: {truncate_text(redact_log_personal_data(resp.text), 200)}",
                        kind="protocol",
                    ) from exc
            finally:
                close_response(resp)
    except DecompmeError as exc:
        # A protocol/HTTP refusal fails the span too: the status attr alone
        # would read green for a dead dependency in the trace.
        if exc.kind in ("http", "protocol", "network"):
            opened.fail(
                f"status {exc.status_code}"
                if exc.status_code is not None
                else f"decompme.{exc.kind}"
            )
        raise
    except Exception as exc:
        opened.fail(type(exc).__name__)
        raise DecompmeError(
            f"decomp.me request failed: {exc}",
            kind="network",
            retryable=never_sent(exc),
        ) from exc
    if not isinstance(data, dict):
        raise DecompmeError(
            f"decomp.me returned {type(data).__name__}, expected an object", kind="protocol"
        )
    for key, pattern in _REPLY_ID_RES.items():
        value = data.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise DecompmeError(
                f"decomp.me returned an invalid {key}: {value!r:.80}", kind="protocol"
            )
    return data


def _http_timeout(timeout: Any, *, default: float = 60.0) -> float:
    """Finite positive seconds for an httpx request timeout.

    A hand-passed NaN/inf is truthy and would disable the deadline (httpx
    treats non-finite timeouts as no timeout) or raise on the client; a
    non-numeric or non-positive value falls back to *default*. Compare
    before ``float()`` so a huge int does not OverflowError first.
    """
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or (isinstance(timeout, float) and not math.isfinite(timeout))
    ):
        return default
    try:
        if timeout <= 0:
            return default
        return float(timeout)
    except TypeError, OverflowError, ValueError:
        return default


def upload_scratch(
    payload: dict[str, Any],
    api: str = _DEFAULT_API,
    timeout: float = 60.0,
    *,
    client: HttpClient | None = None,
    retries: int = 0,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """POST the scratch to decomp.me; returns the response dict.

    *payload* is the mapping :func:`build_scratch_payload` returns: a ``data``
    form mapping and a ``files`` multipart mapping.  Both keys are checked
    before the request is built, so a payload the caller assembled wrongly
    raises :class:`DecompmeError` with ``kind="validation"`` rather than the
    ``KeyError`` that reading it inside the transport's ``except`` clause
    would report as a ``kind="network"`` failure, and could retry.

    Raises :class:`DecompmeError` (inherits :class:`RebrewError` and
    :class:`RuntimeError`) on a malformed *payload* or a negative *retries*
    (``kind="validation"``), transport failure, a non-2xx response
    (the body is included; decomp.me validation errors explain the reason),
    or a reply whose ``slug`` / ``claim_token`` do not have decomp.me's shapes.

    *client*, when given, must provide a ``.post(...)`` method.

    *retries* re-attempts a :class:`DecompmeError` with ``retryable=True``
    (connect-stage failures and the unprocessed HTTP statuses in
    ``_UNPROCESSED_HTTP``), sleeping :func:`rebrew.utils.retry_backoff_delay`
    between attempts.  A rejection decomp.me explained (validation, other
    4xx) fails immediately; ``retries=0`` (default) is a single attempt.
    A transport failure after the request was sent (read timeout, dropped
    connection) is not retried: the create may have committed, and a second
    POST would orphan a public scratch.

    *sleep* is that backoff's only time source, the same seam
    :func:`rebrew.compiler.recompile_client.compile_source` and
    :func:`rebrew.compiler.headless._wait_for_socket` take: inject a stepper to replay
    a retry sequence from virtual time instead of waiting it out.  Left unset
    it reads :func:`time.sleep` per attempt, so a patched clock is honoured.
    """
    import httpx  # Defer to save ~46 ms on non-decomp.me startup.

    if retries < 0:
        raise DecompmeError(f"retries must be >= 0, got {retries}", kind="validation")
    for key in ("data", "files"):
        if not isinstance(payload.get(key), Mapping):
            raise DecompmeError(
                f"scratch payload has no {key!r} mapping "
                f"(got {type(payload.get(key)).__name__}); build it with build_scratch_payload()",
                kind="validation",
            )

    post_fn = client.post if client is not None else httpx.post
    # Never follow redirects: an off-host Location would resend the
    # multipart upload (source + object bytes) to an unchosen host.
    kw: dict[str, Any] = {"follow_redirects": False}
    if client is None:
        kw["timeout"] = _http_timeout(timeout)
        kw["trust_env"] = False
    url = f"{api}/api/scratch"
    stream_fn = getattr(client, "stream", None) if client is not None else None
    if not callable(stream_fn):
        stream_fn = None
    if retries == 0:
        return _post_scratch(post_fn, url, payload, kw, stream_fn)

    attempts = retries + 1
    nap = sleep if sleep is not None else time.sleep

    def _log_retry(rs: tenacity.RetryCallState) -> None:
        exc = rs.outcome.exception() if rs.outcome is not None else None
        delay = rs.next_action.sleep if rs.next_action is not None else 0.0
        if isinstance(exc, DecompmeError):
            # One line per retry, before the sleep: the backoff is otherwise
            # silent, so an upload waiting out a flaky decomp.me looks hung and
            # the log never says which dependency is faulting or how long the
            # wait is.
            log.warning(
                "decomp.me %s attempt %d/%d failed (%s%s), retrying in %.2f s trace_id=%s: %s",
                api,
                rs.attempt_number,
                attempts,
                exc.kind,
                "" if exc.status_code is None else f" {exc.status_code}",
                delay,
                telemetry.current_trace_id(),
                retry_log_detail(exc),
            )

    retrying = tenacity.Retrying(
        stop=tenacity.stop_after_attempt(attempts),
        retry=tenacity.retry_if_exception(
            lambda exc: isinstance(exc, DecompmeError) and exc.retryable
        ),
        wait=lambda rs: retry_backoff_delay(rs.attempt_number - 1),
        before_sleep=_log_retry,
        sleep=nap,
        reraise=True,
    )
    return retrying(_post_scratch, post_fn, url, payload, kw, stream_fn)


def scratch_url(slug: str, claim_token: str, api: str = _DEFAULT_API) -> str:
    """The claim URL for a freshly-created scratch."""
    return f"{api}/scratch/{slug}/claim?token={claim_token}"


# --- Upload ledger ---------------------------------------------------------
#
# A decomp.me create always makes a new public scratch; decomp.me has no
# idempotency key, so a re-run of an unchanged `rebrew export decompme` would pile up
# duplicate scratches.  The ledger maps a digest of the exact payload to the
# slug the first run got, and a repeat prints that claim URL instead of
# uploading again.  ``--reupload`` forces a fresh scratch.

#: Project-relative ledger path (``.rebrew/`` holds other tool-owned state).
_UPLOADS_REL_PATH = ".rebrew/decompme-uploads.json"

#: Entries older than this are dropped on write, so the ledger stays bounded.
_UPLOADS_RETENTION_SECONDS = 90 * 24 * 3600

#: Hard cap on ledger size, applied after the age prune.
_UPLOADS_MAX_ENTRIES = 500

#: Mode of the ledger file: it stores claim tokens, so no group/other access.
_UPLOADS_FILE_MODE = 0o600


@contextlib.contextmanager
def _uploads_transaction(root: Path) -> Generator[None]:
    """Thread + cross-process lock around check-upload-record.

    Delegates to :func:`rebrew.metadata.locking.file_transaction`, which
    provides reentrant thread locking and cross-process flock serialization.
    """
    path = _uploads_path(root)
    with file_transaction(path.parent, path.name):
        yield


def scratch_digest(payload: dict[str, Any], api: str) -> str:
    """Content digest of a scratch payload, the ledger's idempotency key.

    Hashes the API URL, form field names and values, and attachment keys,
    filenames and bytes.

    ``surrogateescape`` on the text fields, as everywhere else a path or a
    name off disk is hashed (``rebrew.compiler.cache``,
    ``rebrew.verify.hash``): a field carrying a lone surrogate for a
    non-UTF-8 byte still gets a digest instead of raising out of the
    idempotency check.
    """
    h = hashlib.sha256()
    update = h.update
    update(api.encode("utf-8", errors="surrogateescape"))
    data_map = payload.get("data")
    if data_map:
        for key in sorted(data_map):
            val = data_map[key]
            key_s = key if isinstance(key, str) else str(key)
            val_s = val if isinstance(val, str) else str(val)
            update(key_s.encode("utf-8", errors="surrogateescape"))
            update(b"\0")
            update(val_s.encode("utf-8", errors="surrogateescape"))
            update(b"\0")
    files_map = payload.get("files")
    if files_map:
        for key in sorted(files_map):
            entry = files_map[key]
            filename, blob = entry[0], entry[1]
            key_s = key if isinstance(key, str) else str(key)
            fn_s = filename if isinstance(filename, str) else str(filename)
            update(key_s.encode("utf-8", errors="surrogateescape"))
            update(b"\0")
            update(fn_s.encode("utf-8", errors="surrogateescape"))
            update(b"\0")
            update(blob if isinstance(blob, bytes) else bytes(blob))
            update(b"\0")
    return h.hexdigest()


def _uploads_path(root: Path) -> Path:
    return root / _UPLOADS_REL_PATH


def read_uploads(root: Path) -> dict[str, dict[str, str]]:
    """The upload ledger as ``{digest: {slug, claim_token, api, at}}``.

    A missing, unreadable, or malformed file reads as empty: the ledger is a
    cache of remote state, and a corrupt one must degrade to a plain upload
    rather than fail the command.
    """
    path = _uploads_path(root)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError) as exc:
        # An existing-but-unreadable ledger is not an empty one: the next
        # upload would create a duplicate scratch the operator never asked
        # for.  Say so, as the corrupt-JSON branch below already does.
        log.warning(
            "decomp.me upload ledger %s is unreadable (%s); ignoring it; "
            "the next upload will create a duplicate scratch",
            path,
            exc,
        )
        return {}
    try:
        data = msgspec.json.decode(raw)
    except ValueError as exc:
        log.warning(
            "decomp.me upload ledger %s is corrupt (%s); ignoring it; "
            "the next upload will create a duplicate scratch",
            path,
            exc,
        )
        return {}
    if not isinstance(data, dict):
        return {}
    slug_match = _SCRATCH_ID_RE.fullmatch
    token_match = _CLAIM_TOKEN_RE.fullmatch
    entries: dict[str, dict[str, str]] = {}
    for digest, entry in data.items():
        if not isinstance(digest, str) or not isinstance(entry, dict):
            continue
        slug = entry.get("slug")
        token = entry.get("claim_token")
        if not (isinstance(slug, str) and isinstance(token, str)):
            continue
        # Same filter the network path applies: a tampered ledger must not put
        # arbitrary text into the printed claim URL.
        if slug_match(slug) is None or token_match(token) is None:
            continue
        entries[digest] = {k: v if isinstance(v, str) else str(v) for k, v in entry.items()}
    return entries


def _uploads_now(now: float | None) -> float:
    """The ledger instant: *now*, else the wall clock.

    Never ``SOURCE_DATE_EPOCH``: it pins build outputs, and the ledger's expiry
    tracks when decomp.me reclaims a scratch, which is wall-clock time.
    """
    return time.time() if now is None else now


def recorded_upload(
    root: Path, digest: str, api: str, *, now: float | None = None
) -> dict[str, str] | None:
    """The ledger entry for *digest* on *api*, or None when there is none.

    An entry recorded against a different service is not a match: the same
    payload uploaded elsewhere produced a different scratch.

    An entry past :data:`_UPLOADS_RETENTION_SECONDS` is not a match either.
    The claim token owns a scratch decomp.me reclaims long before the ledger
    prunes, and the prune runs only when a new upload is recorded, so a
    project that stops uploading reuses a dead scratch indefinitely.  The
    expiry is applied here, on the read that decides reuse.

    *now* is the same instant ``record_upload`` would prune against, so a
    caller (and a test) decides the same reuse the wall clock would.
    """
    entry = read_uploads(root).get(digest)
    if entry is None or entry.get("api") != api:
        return None
    now = _uploads_now(now)
    if not _is_recent(entry, now):
        return None
    return entry


def record_upload(
    root: Path, digest: str, slug: str, claim_token: str, api: str, *, now: float | None = None
) -> None:
    """Remember the scratch created for *digest*, pruning aged-out entries.

    The ledger holds a decomp.me claim token, which is the credential that
    owns the uploaded scratch, so the file is written owner-only (0600) rather
    than the 0644 :func:`atomic_write_text` default.  The mode is the one the
    temp file is *created* with, so the token is never on disk readable by
    another local user: creating it 0644 and chmod-ing afterwards would expose
    it for the duration of the write, and for good if the process died between
    the two calls.  Every write carries the mode, so a ledger created before
    this mode existed is tightened on the next run.

    Best-effort: a ledger that cannot be written (read-only project, full
    disk) must not turn a successful upload into a command failure, so the
    scratch is still created and only the dedup is lost.

    *now* overrides the recording instant, so the retention prune and the
    stored timestamp are reproducible instead of a function of when the
    upload happened to run (tests).  With no *now* it is the wall clock.
    """
    path = _uploads_path(root)
    now = _uploads_now(now)
    now_f = _parse_now(now)
    try:
        with _uploads_transaction(root):
            entries = read_uploads(root)
            existing = entries.get(digest)
            # Naturally idempotent: a repeat record for the same digest/api
            # leaves the ledger byte-identical (no at churn, no overwrite), and
            # a different slug/token for the same digest would orphan the first
            # claim token, so keep the first entry unless it has expired.
            if (
                existing is not None
                and existing.get("api") == api
                and now_f is not None
                and _entry_recent_at(existing, now_f) is not None
            ):
                return
            entries[digest] = {"slug": slug, "claim_token": claim_token, "api": api, "at": str(now)}
            if now_f is None:
                fresh: dict[str, dict[str, str]] = {}
            else:
                fresh_scored: list[tuple[float, str, dict[str, str]]] = []
                for k, v in entries.items():
                    at = _entry_recent_at(v, now_f)
                    if at is not None:
                        fresh_scored.append((at, k, v))
                if len(fresh_scored) > _UPLOADS_MAX_ENTRIES:
                    fresh_scored.sort(key=lambda item: item[0])
                    fresh_scored = fresh_scored[-_UPLOADS_MAX_ENTRIES:]
                fresh = {k: v for _at, k, v in fresh_scored}
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(
                path,
                msgspec.json.format(msgspec.json.encode(fresh, order="sorted"), indent=2).decode(
                    "utf-8"
                )
                + "\n",
                mode=_UPLOADS_FILE_MODE,
            )
    except (OSError, UnicodeError) as exc:
        log.warning("decomp.me upload ledger not written (%s); the next run will upload again", exc)


_UPLOADS_CLOCK_SKEW_TOLERANCE_S = 24 * 3600.0


def _parse_now(now: float) -> float | None:
    """Validate and convert *now* to a finite float, or None when unusable."""
    # ``isfinite`` coerces a bare int to float, so a ``now`` past float
    # range (``10**400``) raises OverflowError like a corrupt ``at``,
    # aborting the retention filter instead of reading expired.
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        return None
    if isinstance(now, float) and not math.isfinite(now):
        return None
    try:
        return float(now)
    except OverflowError:
        return None


def _entry_recent_at(entry: dict[str, str], now_f: float) -> float | None:
    """Return *entry*'s parsed timestamp when it is within retention of *now_f*, else None."""
    raw_at = entry.get("at", 0)
    # bool is a float() success (True -> 1.0) and would age a stamp to the
    # epoch; non-numeric containers raise TypeError, not ValueError.
    # OverflowError: a corrupt ledger int past float range must not abort
    # retention filtering (``float(10**1000)``).
    if isinstance(raw_at, bool):
        return None
    try:
        at = float(raw_at or 0)
    except TypeError, ValueError, OverflowError:
        return None
    if not math.isfinite(at):
        return None
    age = now_f - at
    # A backward NTP/manual step makes age negative; treat a future stamp as
    # newly recorded (within tolerance) instead of expiring the scratch forever.
    # Beyond tolerance the stamp is implausible (corrupt/tampered) and not reused.
    if age < 0.0:
        age = 0.0 if -age <= _UPLOADS_CLOCK_SKEW_TOLERANCE_S else age
    return at if 0.0 <= age < _UPLOADS_RETENTION_SECONDS else None


def _is_recent(entry: dict[str, str], now: float) -> bool:
    now_f = _parse_now(now)
    if now_f is None:
        return False
    return _entry_recent_at(entry, now_f) is not None


def verify_compiler(
    compiler: str,
    api: str = _DEFAULT_API,
    timeout: float = 15.0,
    *,
    client: HttpClient | None = None,
) -> None:
    """Verify *compiler* exists in the decomp.me registry.

    Best-effort: on transport failure (e.g. Cloudflare bot protection on the
    registry endpoint) the upload itself will surface a rejection, so the
    check degrades to a warning.  Raises :class:`DecompmeError` only when the
    registry was reachable and the id is unknown, with the known ids as
    suggestions (the friendly check for non-MSVC toolchains that previously
    relied on the documented ``--compiler`` override).
    """
    import httpx

    get_fn = client.get if client is not None else httpx.get
    kw: dict[str, Any] = {"follow_redirects": False}
    if client is None:
        kw["timeout"] = _http_timeout(timeout, default=15.0)
        kw["trust_env"] = False
    stream_fn = getattr(client, "stream", None) if client is not None else None
    # One client span for the registry probe either transport: a refused or
    # slow probe is otherwise only a console warning with no trace/timing.
    with telemetry.span("decompme.compiler_registry", kind=telemetry.KIND_CLIENT) as opened:
        opened.set("http.request.method", "GET")
        opened.set("http.route", "/api/compiler")
        _verify_compiler_with_span(compiler, get_fn, kw, stream_fn, opened, api=api)
        return


def _verify_compiler_with_span(
    compiler: str,
    get_fn: Any,
    kw: dict[str, Any],
    stream_fn: Any,
    opened: telemetry.Span,
    *,
    api: str,
) -> None:
    body: bytes | None = None
    body_headers: Any = None
    status_code: int
    registry_data: Any = None
    resp: Any = None
    try:
        if callable(stream_fn):
            with stream_fn("GET", f"{api}/api/compiler", **kw) as resp:
                status_code = resp.status_code
                if isinstance(status_code, int) and not isinstance(status_code, bool):
                    opened.set("http.response.status_code", status_code)
                body = read_capped_body(resp, _MAX_REPLY_BYTES)
                body_headers = resp.headers
            if body is None:
                opened.fail("registry reply too large")
                console.print(
                    "[yellow]warning:[/yellow] decomp.me registry reply too large, "
                    "skipping compiler check"
                )
                return
            if status_code >= 400:
                opened.fail(f"status {status_code}")
                console.print(
                    f"[yellow]warning:[/yellow] decomp.me registry unavailable "
                    f"(HTTP {status_code}), skipping compiler check"
                )
                return
            try:
                streamed_data: Any = json.loads(decode_http_body(body, body_headers))
            except ValueError:
                opened.fail("registry not valid JSON")
                console.print(
                    "[yellow]warning:[/yellow] decomp.me registry response is not valid JSON, "
                    "skipping compiler check"
                )
                return
            registry_data = streamed_data
            resp = None
        else:
            resp = get_fn(f"{api}/api/compiler", **kw)
    except Exception as exc:
        opened.fail(type(exc).__name__)
        console.print(
            f"[yellow]warning:[/yellow] decomp.me registry unreachable "
            f"({exc.__class__.__name__}), skipping compiler check"
        )
        return
    if resp is None:
        # Streamed reply already read under the cap; the payload check (which
        # raises for an unknown compiler) runs outside the transport try.
        _check_registry_payload(compiler, registry_data)
        return
    try:
        _status = getattr(resp, "status_code", None)
        if isinstance(_status, int) and not isinstance(_status, bool):
            opened.set("http.response.status_code", _status)
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > _MAX_REPLY_BYTES:
            opened.fail("registry reply too large")
            console.print(
                "[yellow]warning:[/yellow] decomp.me registry reply too large, "
                "skipping compiler check"
            )
            return
        if resp.status_code >= 400:
            opened.fail(f"status {resp.status_code}")
            console.print(
                f"[yellow]warning:[/yellow] decomp.me registry unavailable "
                f"(HTTP {resp.status_code}), skipping compiler check"
            )
            return
        try:
            data = resp.json()
        except ValueError:
            opened.fail("registry not valid JSON")
            console.print(
                "[yellow]warning:[/yellow] decomp.me registry response is not valid JSON, "
                "skipping compiler check"
            )
            return
        _check_registry_payload(compiler, data)
        return
    finally:
        close_response(resp)


def _check_registry_payload(compiler: str, data: Any) -> None:
    """The registry payload tail of :func:`verify_compiler` (warn or raise)."""
    compilers = data.get("compilers") if isinstance(data, dict) else None
    if not isinstance(compilers, dict):
        console.print(
            "[yellow]warning:[/yellow] decomp.me registry response has no compiler "
            "list, skipping compiler check"
        )
        return
    if compiler in compilers:
        return
    known = sorted(str(k) for k in compilers)
    hint = ", ".join(known[:8]) + ("…" if len(known) > 8 else "")
    raise DecompmeError(
        f"compiler {compiler!r} is not in the decomp.me registry "
        f"(available: {hint}); pass --compiler with a valid id",
        kind="validation",
    )


def _resolve_annotation(
    cfg: Any, source: Path, va: int | None, size_override: int | None = None
) -> tuple[Any, int, int, str]:
    """Pick the annotation for *source* (by *va* or the first FUNCTION entry).

    *size_override* (the CLI ``--size``) replaces the annotation size when
    given (including ``0``, which fails the positive-size check below); omit
    it to use the annotation. The check must not reject the case ``--size``
    exists for: a missing annotation SIZE plus a positive override.
    """
    from rebrew.config import target_module
    from rebrew.metadata.bindings import read_source_bindings

    annos = read_source_bindings(
        source,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    funcs = [a for a in annos if a.is_function]
    if not funcs:
        raise ValueError(f"no function annotations in {source}")
    ann = funcs[0]
    if va is not None:
        for a in funcs:
            if a.va == va:
                ann = a
                break
        else:
            raise ValueError(f"no annotation for VA 0x{va:08x} in {source.name}")
    # try_parse_int: bare int() truncates a corrupt float size (12.9 -> 12).
    # ``is not None``, not truthiness: ``--size 0`` must not fall through to the
    # annotation (``0 or ann_size`` would silently keep a positive SIZE).
    # An in-process float/bool/negative override (Typer normally coerces ``--size``)
    # must refuse, not truncate, invent SIZE 1 from True, or treat -N as a
    # positive length for the COFF extract.
    if size_override is not None:
        parsed = try_parse_int(size_override)
        size = parsed if parsed is not None and parsed > 0 else 0
    else:
        parsed = try_parse_int(ann.size if ann.size is not None else 0)
        size = parsed if parsed is not None and parsed > 0 else 0
    if size <= 0:
        raise ValueError(
            f"function 0x{ann.va:08x} has no size; add a SIZE annotation or pass --size"
        )
    parsed_va = try_parse_int(ann.va)
    if parsed_va is None:
        raise ValueError(f"function annotation has a non-integer VA: {ann.va!r}")
    if parsed_va < 0:
        raise ValueError(f"function annotation has a negative VA: {ann.va!r}")
    symbol = str(ann.symbol or ann.name or f"func_{ann.va:08x}")
    return ann, parsed_va, size, symbol


def _build_context(cfg: Any, context_path: Path | None, no_context: bool) -> str:
    """The scratch context: the given file, or ``rebrew export context`` output."""
    if no_context:
        return ""
    if context_path is not None:
        return context_path.read_text(encoding="utf-8", errors="replace")
    from rebrew.context import collect_context

    blocks, _count = collect_context(cfg)
    return (
        "/* ctx.c - AUTO-GENERATED by `rebrew export decompme` (from `rebrew export context`).\n"
        " * Regenerate with `rebrew export context`; pass --context FILE to override.\n"
        " */\n" + "\n\n".join(blocks) + ("\n" if blocks else "")
    )


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(..., help=SOURCE_HELP),
    va: str | None = typer.Option(None, "--va", help="Target VA in hex (default: from metadata)"),
    size: int | None = typer.Option(None, "--size", help=SIZE_HELP),
    compiler: str | None = typer.Option(
        None,
        "--compiler",
        help="decomp.me compiler id (default: mapped from the project toolchain)",
    ),
    platform: str | None = typer.Option(
        None,
        "--platform",
        help="decomp.me platform id (default: win32/msdos from the binary format)",
    ),
    cflags: str | None = typer.Option(None, "--cflags", help=CFLAGS_HELP),
    context: Path | None = typer.Option(
        None,
        "--context",
        help="C context file (default: auto-generated via `rebrew export context`)",
    ),
    no_context: bool = typer.Option(False, "--no-context", help="Send an empty context"),
    api: str | None = typer.Option(
        None, "--api", help="API base URL (default: REBREW_DECOMPME_API, then https://decomp.me)"
    ),
    reupload: bool = typer.Option(
        False, "--reupload", help="Create a new scratch even if this payload was uploaded before"
    ),
    publish: bool = typer.Option(
        False,
        "--publish",
        help="Confirm uploading the source and object bytes to the public decomp.me service",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    show_context: bool = typer.Option(
        False, "--show-context", help="Include the exact context and its SHA-256 in a JSON dry run"
    ),
    expect_context_sha256: str | None = typer.Option(
        None, "--context-sha256", help="Refuse unless the context has this SHA-256"
    ),
) -> None:
    """Upload SOURCE's function to decomp.me as a collaborative scratch."""
    cfg = require_config(target=target, json_mode=json_output)
    try:
        api = resolve_api(api)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    source_path = require_source_arg(cfg, source, json_mode=json_output).resolve()

    va_int = parse_va(va, json_mode=json_output) if va else None
    if va_int is None and not Path(source).is_file():
        _, _, va_int = select_annotation(cfg, source, None, json_mode=json_output)
    try:
        ann, ann_va, ann_size, symbol = _resolve_annotation(cfg, source_path, va_int, size)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    # ``_resolve_annotation`` already applied ``--size``; do not re-merge with
    # ``size or ann_size`` (``--size 0`` would revive the annotation SIZE).
    size_val = ann_size

    from rebrew.compiler.overrides import resolve_compile_overrides

    # Resolve the flags regardless of --compiler: --cflags defaults to the
    # function's resolved cflags, and skipping the resolution when the user
    # pins a compiler silently uploaded the scratch with no flags.
    toolchain, resolved_cflags = resolve_compile_overrides(
        cfg,
        source_path.parent,
        getattr(ann, "toolchain", ""),
        getattr(ann, "cflags", ""),
        getattr(ann, "module", ""),
    )
    if compiler is None:
        # ``resolve_compile_overrides`` returns None when no override names a
        # compiler; the project profile is the documented fallback.
        compiler = map_compiler(toolchain or cfg.compiler_profile)
        if compiler is None:
            error_exit(
                f"no decomp.me compiler mapped for toolchain {toolchain or cfg.compiler_profile!r}; "
                "pass --compiler (decomp.me ids include msvc4.0..msvc8.0; see decomp.me/api/compilers)",
                json_mode=json_output,
            )
    if cflags is None:
        cflags = resolved_cflags
    if platform is None:
        platform = map_platform(getattr(cfg, "binary_format", None) or getattr(cfg, "format", ""))
        if platform is None:
            error_exit(
                "no decomp.me platform mapped for this binary; pass --platform, "
                "for example win32, msdos, n64 or gc_wii",
                json_mode=json_output,
            )
    flags_str = cflags or ""

    context_text = _build_context(cfg, context, no_context)
    context_utf8 = (
        context_text.encode("utf-8")
        if show_context or expect_context_sha256 is not None or dry_run
        else b""
    )
    context_sha256 = (
        hashlib.sha256(context_utf8).hexdigest()
        if show_context or expect_context_sha256 is not None
        else ""
    )
    if expect_context_sha256 is not None and context_sha256 != expect_context_sha256:
        error_exit(
            "the context changed since the preview; preview again",
            json_mode=json_output,
            kind=DECOMPME_CONTEXT_CHANGED_KIND,
        )
    try:
        payload = build_scratch_payload(
            cfg,
            source_path,
            va=ann_va,
            size=size_val,
            symbol=symbol,
            name=str(ann.name or ""),
            compiler=compiler,
            platform=platform,
            compiler_flags=flags_str,
            context=context_text,
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)

    if dry_run:
        if json_output:
            json_print(
                {
                    "dry_run": True,
                    "compiler": compiler,
                    "platform": platform,
                    "flags": flags_str,
                    **(
                        {"context": context_text, "context_sha256": context_sha256}
                        if show_context
                        else {"context_bytes": len(context_utf8)}
                    ),
                    "source_file": str(source_path),
                    "va": f"0x{ann_va:08x}",
                    "target_obj_bytes": len(payload["files"]["target_obj"][1]),
                }
            )
            return
        console.print("[bold]decomp.me scratch[/bold]\nDry run: nothing was uploaded.")
        console.print(f"  compiler:    {compiler}")
        console.print(f"  platform:    {platform}")
        console.print(f"  flags:       {untrusted_text(flags_str) or '(none)'}")
        console.print(
            f"  function:    {untrusted_text(symbol)} @ 0x{ann_va:08x} ({byte_size(size_val)})"
        )
        console.print(f"  context:     {byte_size(len(context_utf8))}")
        console.print(
            f"  object:      {byte_size(len(payload['files']['target_obj'][1]))} (COFF, target code)"
        )
        return

    # Explicit consent before any byte leaves for the public service: the
    # payload carries the project's source and target bytes, and decomp.me
    # scratches are public. ``--publish`` is the non-interactive consent;
    # otherwise confirm_abort requires a terminal (or refuses).
    if not publish:
        confirm_abort(
            "Upload this function's source and object bytes to the public decomp.me service?",
            skip_flag="--publish",
        )

    # Friendly registry check: catch a wrong compiler id before the upload
    # (best-effort; degrades to a warning when the registry is unreachable).
    # A dry run never uploads, so it makes no network call.
    try:
        verify_compiler(compiler, api=api)
    except RuntimeError as exc:
        error_exit(str(exc), json_mode=json_output)

    root = Path(getattr(cfg, "root", ".") or ".")
    digest = scratch_digest(payload, api)
    # Hold the ledger lock across check-upload-record: ``record_upload``
    # locks only its own write, so without this a concurrent duplicate
    # (double-click, two terminals, a retried worker) passes the
    # ``recorded_upload`` check before the first upload is recorded and
    # creates a second scratch, orphaning the first claim token.
    # ``--reupload`` deliberately skips the check, so it stays unlocked.
    if reupload:
        try:
            result = upload_scratch(payload, api=api)
        except RuntimeError as exc:
            error_exit(str(exc), json_mode=json_output)
        slug = str(result.get("slug", ""))
        token = str(result.get("claim_token", ""))
        record_upload(root, digest, slug, token, api)
        reused = None
    else:
        with _uploads_transaction(root):
            reused = recorded_upload(root, digest, api)
            if reused is not None:
                slug = reused["slug"]
                token = reused["claim_token"]
            else:
                try:
                    result = upload_scratch(payload, api=api)
                except RuntimeError as exc:
                    error_exit(str(exc), json_mode=json_output)
                slug = str(result.get("slug", ""))
                token = str(result.get("claim_token", ""))
                record_upload(root, digest, slug, token, api)

    url = scratch_url(slug, token, api=api)
    if json_output:
        json_print(
            {
                "slug": slug,
                "claim_token": token,
                "url": url,
                "compiler": compiler,
                "platform": platform,
                "reused": reused is not None,
            }
        )
        return
    # The claim URL must print whole: the shared console redacts URL queries
    # from untrusted text, which would strip ``?token=`` and leave a URL that
    # cannot claim the scratch.  Slug/token/api are validated above
    # (``_REPLY_ID_RES`` / ``validate_http_url``), so the URL carries no markup
    # or control characters; a ``Text`` object reaches the terminal verbatim.
    if reused is not None:
        console.print(Text(f"Existing scratch: {url}"))
        console.print(
            "[dim]Identical payload was already uploaded; pass --reupload to create a new one.[/dim]"
        )
        return
    console.print(Text(f"Scratch created: {url}"))
    console.print("[dim]Open the claim URL to keep the scratch; share it for collaboration.[/dim]")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()

__all__ = [
    "DECOMPME_ERROR_KINDS",
    "DecompmeError",
    "DecompmeErrorKind",
    "HttpClient",
    "HttpResponse",
    "build_scratch_payload",
    "extract_function_text",
    "main",
    "main_entry",
    "map_compiler",
    "map_platform",
    "read_uploads",
    "record_upload",
    "recorded_upload",
    "resolve_api",
    "scratch_digest",
    "scratch_url",
    "upload_scratch",
    "verify_compiler",
]
