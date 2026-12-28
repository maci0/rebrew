"""ghidra/client.py — Low-level HTTP client for ReVa MCP endpoint communication.

Handles MCP session initialization, JSON-RPC tool invocation, and bulk function
and data fetching via ReVa HTTP endpoints.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Literal, NamedTuple, Protocol, get_args, runtime_checkable
lazy import contextlib
lazy import heapq
lazy import math
lazy import time
lazy from collections.abc import Callable, Mapping

lazy import httpx
lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew import telemetry
lazy from rebrew.ghidra.models import JsonRpcResponse, McpToolResult
lazy from rebrew.utils import (
    RETRYABLE_HTTP_STATUS,
    close_response,
    console,
    counted,
    declared_length_over_limit,
    decode_http_body,
    never_sent,
    redact_log_personal_data,
    truncate_text,
    try_parse_int,
    untrusted_ident,
    untrusted_text,
)

logger = logging.getLogger(__name__)


def _trace_id() -> str:
    """Trace id of the open span, so warnings join the span that failed."""
    return telemetry.current_trace_id()


#: How a :class:`McpError` arose; callers branch on this instead of
#: matching message substrings.
McpErrorKind = Literal["network", "http", "protocol", "validation"]

_MCP_ERROR_KINDS: frozenset[str] = frozenset(get_args(McpErrorKind))


class McpError(RebrewError, RuntimeError):
    """ReVa MCP transport or protocol failure before/outside an apply loop.

    Structured fields let callers recover without string-matching ``str(exc)``:

    - ``kind``: ``"network"`` / ``"http"`` / ``"protocol"`` / ``"validation"``
    - ``status_code``: HTTP status when known, else ``None``
    - ``retryable``: ``True`` for transport blips and transient HTTP codes
    """

    def __init__(
        self,
        message: str,
        *,
        kind: McpErrorKind = "protocol",
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        if kind not in _MCP_ERROR_KINDS:
            raise ValueError(
                f"McpError kind must be one of {', '.join(sorted(_MCP_ERROR_KINDS))}, got {kind!r}"
            )
        super().__init__(message)
        self.kind = kind
        self.status_code = status_code
        self.retryable = retryable


class McpApplyResult(NamedTuple):
    """Per-op outcome counts from :func:`apply_commands_via_mcp`.

    A named pair rather than a bare ``tuple[int, int]``: both fields are
    ``int``, so positional destructuring cannot catch a transposition.  It is
    still a 2-tuple, so existing ``success, errors = apply(...)`` code keeps
    working unchanged.
    """

    success: int
    errors: int


class McpApplyAborted(RebrewError, RuntimeError):
    """MCP apply died mid-loop after partially applying *ops*.

    Carries the (applied, errors) counts so the caller can decide whether a
    fallback re-apply is safe: re-running the full op list after partial
    application would duplicate the ops that already landed.
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "applied", "errors")

    def __init__(self, msg: str, *, applied: int, errors: int) -> None:
        super().__init__(msg)
        self.applied = applied
        self.errors = errors


class McpResponse(Protocol):
    """The response fields rebrew reads off an :class:`McpHttpClient` reply.

    An ``httpx.Response`` satisfies this structurally, and so does a plain
    stand-in with those members.  ``close()`` is absent on purpose:
    :func:`rebrew.utils.close_response` probes for it, so a stand-in that has
    no connection to release is still a valid reply.  A ``tools/call`` reply
    comes from ``stream`` and is read through ``iter_bytes`` under
    :data:`MAX_MCP_RESPONSE_BYTES` as it arrives.
    """

    @property
    def status_code(self) -> int:
        """HTTP status code."""
        ...

    @property
    def headers(self) -> Mapping[str, str]:
        """Response headers (Mcp-Session-Id source)."""
        ...

    @property
    def text(self) -> str:
        """Decoded body text."""
        ...

    def json(self) -> Any:
        """Decoded JSON body."""
        ...

    def raise_for_status(self) -> Any:
        """Raise for a 4xx/5xx status, as ``httpx`` does."""
        ...

    def iter_bytes(self) -> Any:
        """Stream body chunks for capped reads."""
        ...


@runtime_checkable
class McpHttpClient(Protocol):
    """The HTTP surface the MCP functions below actually call.

    ``httpx.Client`` satisfies this, and so does any stand-in with ``post``,
    ``delete`` and ``stream`` taking ``**kwargs``.  The keywords below are the
    ones these functions pass (the JSON-RPC ``json=`` body, the ``headers``
    session id, the per-call ``timeout``), so a stand-in is type-checked
    against the calls the implementation really makes.  Every ``client=``
    parameter in this package is typed against it.  ``tools/call`` uses
    ``stream`` only, so a stand-in must implement it.
    """

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> McpResponse:
        """POST a JSON-RPC body and return the reply."""
        ...

    def delete(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> McpResponse:
        """DELETE *url* (session teardown) and return the reply."""
        ...

    def stream(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Stream a reply for capped reads. Required for ``tools/call``."""
        ...


MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
#: ReVa MCP server the structural ops default to, and the default every
#: ``--endpoint`` option across the tree offers.
DEFAULT_MCP_ENDPOINT = "http://localhost:8080/mcp/message"
MCP_REQUEST_TIMEOUT_S = 30
#: Budget for the session-termination ``DELETE``; it runs on every exit path,
#: so a stalled server must not hold up the caller for a full request timeout.
MCP_SESSION_END_TIMEOUT_S = 5


def elapsed_seconds(started: float) -> float:
    """Seconds since *started*, clamped so a backwards/non-finite clock step
    (fake clocks in tests, exotic platforms) never logs ``nans``/``-1.0s``."""
    elapsed_s = time.perf_counter() - started
    return elapsed_s if math.isfinite(elapsed_s) and elapsed_s >= 0 else 0.0


#: Op failures printed inline; later ones are counted and reported once in the
#: run summary instead of hundreds of near-identical lines. Shared with the
#: ``ghidra-cli`` backend, which tallies suppressed failures the same way.
MCP_ERROR_PRINT_LIMIT = 30
#: Retry passes for ``parse-c-structure`` ops, whose ordering is a dependency
#: graph the server resolves across pushes.
MCP_STRUCT_RETRY_PASSES = 3
#: Longest failure text kept in the run summary; a Ghidra stack trace is
#: multi-line and would break the one-record-per-line log format.
MCP_SUMMARY_REASON_CHARS = 200

#: Hard cap on MCP list pages, for servers that keep advancing without ever
#: satisfying ``start >= total`` (``totalCount`` / ``nextStartIndex``).
MAX_MCP_PAGES = 100_000

#: Hard cap on items one paginated MCP list may retain. The page cap is not a
#: memory bound: a missing ``totalCount`` parses to ``0``, disabling the
#: ``start >= total`` check, so a list could reach
#: ``MAX_MCP_PAGES * batch_size`` entries.
MAX_MCP_ITEMS = 500_000

#: Hard ceiling, in bytes, on one MCP tool response body. Results are untrusted
#: text that rebrew parses, writes into generated C and feeds to the LLM seeder;
#: a larger body is refused unparsed, and streamed replies stop at the ceiling
#: while reading. Real decompilation and xref payloads land far below it.
MAX_MCP_RESPONSE_BYTES = 1_000_000


def _parse_sse_response(text: str) -> JsonRpcResponse | None:
    """Extract JSON-RPC result from an SSE (text/event-stream) response body.

    A ``data:`` line that is not valid JSON, or that decodes to something
    other than a JSON object (an array, a bare string, a number, ``null``),
    is skipped like a keep-alive or comment line: scanning continues so a
    later line can still carry the response, and the caller reports the one
    answer every unusable body gets, "no parseable JSON-RPC response".
    """
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("data:"):
            try:
                decoded = msgspec.json.decode(stripped[5:].lstrip())
            except ValueError:
                continue
            if not isinstance(decoded, dict):
                continue
            return JsonRpcResponse.from_dict(decoded)
    return None


def _valid_session_id(session_id: str) -> bool:
    """Whether *session_id* is safe to echo as an ``Mcp-Session-Id`` header.

    The id arrives in a response header from the MCP endpoint (itself
    config-chosen, possibly a compromised local service): a value holding
    CR/LF or other controls would inject extra headers on the next request
    httpx builds.  Only printable ASCII without controls is accepted.  An
    invalid id is dropped (the request goes out sessionless), never raised.
    """
    return bool(session_id) and all(33 <= ord(char) <= 126 for char in session_id)


def _struct_retry_safe(exc: BaseException | None) -> bool:
    """Whether a failed struct push may be re-POSTed without duplicating it.

    An explicit server refusal (``None``) may not have landed, and a
    connect-stage failure (``never_sent``) provably never left the client.
    Any other transport loss (read timeout, dropped reply) may have landed
    server-side with the reply lost, so re-POSTing could create the type
    twice; the op stays failed for the operator to re-check.
    """
    return exc is None or never_sent(exc)


def _read_body_capped(resp: Any, limit: int) -> bytes | None:
    """Read *resp*'s streamed body under *limit* bytes, or ``None`` once it passes.

    The size is policed per ``iter_bytes`` chunk, so a hostile endpoint's
    unbounded body stops at *limit* + one chunk instead of buffering whole.
    """
    declared = resp.headers.get("content-length", "")
    if declared and declared_length_over_limit(str(declared), limit):
        return None
    body = bytearray()
    try:
        for chunk in resp.iter_bytes():
            body += chunk
            if len(body) > limit:
                return None
    except Exception as exc:
        # A mid-stream transport failure (dropped connection, read timeout):
        # report it as a failure instead of trusting a partial body.
        logger.warning(
            "MCP streamed body read failed after %d bytes (%s: %s) trace_id=%s; "
            "discarding partial body",
            len(body),
            type(exc).__name__,
            exc,
            _trace_id(),
        )
        return None
    return bytes(body)


def _post_mcp_tool_streamed(
    client: McpHttpClient,
    endpoint: str,
    *,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
    tool_name: str,
    req_label: int | str,
    raise_on_http_error: bool,
) -> tuple[str | None, str, str, Any]:
    """Send one tools/call request, returning ``(failure, body_text, content_type, json_loader)``.

    The body is read through ``client.stream`` and capped as it arrives
    (:func:`_read_body_capped`).  ``failure`` is the caller-facing error
    string on a non-200 or over-limit reply, else ``None`` with the
    decoded body.
    """
    import json as _json

    with client.stream("POST", endpoint, json=payload, headers=headers, timeout=timeout) as resp:
        if raise_on_http_error:
            resp.raise_for_status()
        elif resp.status_code != 200:
            logger.warning(
                "MCP tool %s request %s failed with HTTP %s from %s trace_id=%s",
                tool_name,
                req_label,
                resp.status_code,
                endpoint,
                _trace_id(),
            )
            return f"HTTP {resp.status_code}", "", "", lambda: None
        raw = _read_body_capped(resp, MAX_MCP_RESPONSE_BYTES)
        if raw is None:
            logger.warning(
                "MCP tool %s request %s returned a body over the %d byte limit from %s trace_id=%s",
                tool_name,
                req_label,
                MAX_MCP_RESPONSE_BYTES,
                endpoint,
                _trace_id(),
            )
            return "MCP response exceeded the size limit", "", "", lambda: None
        content_type = str(resp.headers.get("content-type", ""))
        body_text = decode_http_body(raw, resp.headers)
        return None, body_text, content_type, lambda: _json.loads(body_text)


def _post_mcp_tool(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str,
    *,
    timeout: float = MCP_REQUEST_TIMEOUT_S,
    log_request_id: int | str | None = None,
    raise_on_http_error: bool = False,
) -> tuple[McpToolResult | None, str]:
    """POST one ``tools/call`` JSON-RPC request and parse its tool result.

    Returns ``(result, "")`` on success or ``(None, error_message)`` on a
    protocol, JSON-RPC, or tool error.  When *raise_on_http_error* is True,
    transport failures and non-2xx HTTP statuses propagate as
    :class:`httpx.HTTPError` (for :func:`apply_commands_via_mcp`'s abort and
    retry handling); otherwise they are logged and returned as ``(None, ...)``.
    """

    # One client span per tools/call (bulk apply and fetch paths all funnel
    # here), naming tool, status and endpoint latency. The span sends its
    # traceparent like the recompile client spans, so a ReVa server that
    # propagates joins this trace; one that ignores unknown headers is
    # unaffected. Transport errors fail the span via telemetry.span; a
    # returned (None, message) outcome fails it explicitly below.
    with telemetry.span(f"ghidra.mcp.{tool_name}", kind=telemetry.KIND_CLIENT) as opened:
        opened.set("http.request.method", "POST")
        opened.set("http.route", "/mcp")
        opened.set("ghidra.tool", tool_name)
        result = _post_mcp_tool_body(
            client,
            endpoint,
            tool_name,
            arguments,
            request_id,
            session_id,
            timeout=timeout,
            log_request_id=log_request_id,
            raise_on_http_error=raise_on_http_error,
            opened=opened,
        )
        if result[0] is None:
            # The error echoes the endpoint URL and server messages: redact
            # personal data (email, URL query/userinfo, home path) before
            # export, as the retained-log path does.
            opened.fail(
                truncate_text(redact_log_personal_data(result[1]), 200)
                if result[1]
                else "mcp tool failed"
            )
        return result


def _post_mcp_tool_body(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str,
    *,
    timeout: float = MCP_REQUEST_TIMEOUT_S,
    log_request_id: int | str | None = None,
    raise_on_http_error: bool = False,
    opened: telemetry.Span,
) -> tuple[McpToolResult | None, str]:
    """_post_mcp_tool body, recording the HTTP status on *opened*."""
    req_label = request_id if log_request_id is None else log_request_id
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    headers = dict(MCP_HEADERS)
    if session_id and _valid_session_id(session_id):
        headers["Mcp-Session-Id"] = session_id
    headers["traceparent"] = opened.traceparent
    try:
        outcome = _post_mcp_tool_streamed(
            client,
            endpoint,
            payload=payload,
            headers=headers,
            timeout=timeout,
            tool_name=tool_name,
            req_label=req_label,
            raise_on_http_error=raise_on_http_error,
        )
    except httpx.HTTPError as exc:
        if raise_on_http_error:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if isinstance(status, int):
                opened.set("http.response.status_code", status)
            raise
        logger.warning(
            "MCP tool %s request %s failed with HTTP error %s from %s trace_id=%s",
            tool_name,
            req_label,
            exc,
            endpoint,
            _trace_id(),
        )
        return None, str(exc)
    failure, body_text, content_type, json_loader = outcome
    if failure is not None:
        status_code = try_parse_int(failure.removeprefix("HTTP ").strip())
        opened.set("http.response.status_code", status_code if status_code is not None else 0)
        return None, failure
    opened.set("http.response.status_code", 200)
    body = body_text.strip()
    if not body:
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s request %s returned empty body from %s trace_id=%s",
                tool_name,
                req_label,
                endpoint,
                _trace_id(),
            )
        return None, "empty MCP response body"
    ct = content_type.lower()
    if "text/event-stream" in ct:
        data = _parse_sse_response(body)
    else:
        try:
            data = JsonRpcResponse.from_dict(json_loader())
        except ValueError:
            if not raise_on_http_error:
                logger.warning(
                    "MCP tool %s request %s returned invalid JSON from %s trace_id=%s",
                    tool_name,
                    req_label,
                    endpoint,
                    _trace_id(),
                )
            return None, "invalid MCP JSON-RPC response"
    if not data:
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s request %s returned no parseable JSON-RPC response from %s "
                "trace_id=%s",
                tool_name,
                req_label,
                endpoint,
                _trace_id(),
            )
        return None, "missing MCP JSON-RPC response"
    if data.error is not None:
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s request %s returned JSON-RPC error: %s trace_id=%s",
                tool_name,
                req_label,
                data.error.message,
                _trace_id(),
            )
        return None, str(data.error.message)
    # A JSON-RPC success must carry a tool result with ``content`` to
    # confirm the call/mutation landed.
    if not (isinstance(data.result, dict) and "content" in data.result):
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s request %s returned result without content from %s trace_id=%s",
                tool_name,
                req_label,
                endpoint,
                _trace_id(),
            )
        return None, "MCP response carried no tool-result content"
    try:
        res = McpToolResult.from_dict(data.result)
    except ValueError as exc:
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s returned invalid tool content: %s trace_id=%s",
                tool_name,
                exc,
                _trace_id(),
            )
        return None, "invalid MCP tool-result content"
    if res.isError:
        error_text = res.content[0].text if res.content else str(data.result)
        if not raise_on_http_error:
            logger.warning(
                "MCP tool %s request %s returned tool error: %s trace_id=%s",
                tool_name,
                req_label,
                error_text,
                _trace_id(),
            )
        return None, error_text
    return res, ""


def _call_mcp_tool(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str,
) -> McpToolResult | None:
    """POST a ``tools/call`` request and return the tool result, or None on failure."""
    res, _err = _post_mcp_tool(client, endpoint, tool_name, arguments, request_id, session_id)
    return res


def _text_items(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str,
) -> list[Any] | None:
    res = _call_mcp_tool(client, endpoint, tool_name, arguments, request_id, session_id)
    if res is None:
        return None
    text_items = [it for it in res.content if it.type == "text"]
    if not text_items:
        logger.warning(
            "MCP tool %s request %s returned no text content items trace_id=%s",
            tool_name,
            request_id,
            _trace_id(),
        )
        return None
    return text_items


def _decode_text_items(text_items: list[Any], tool_name: str, request_id: int) -> list[Any]:
    objects = []
    for it in text_items:
        with contextlib.suppress(ValueError):
            objects.append(msgspec.json.decode(it.text))
    if not objects:
        logger.warning(
            "MCP tool %s request %s returned only invalid JSON text items trace_id=%s",
            tool_name,
            request_id,
            _trace_id(),
        )
    return objects


def fetch_mcp_tool(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str = "",
) -> list[Any]:
    """Call a ReVa MCP tool and return parsed JSON list from text content.

    Returns an empty list on HTTP errors or JSON parse failures.
    """
    text_items = _text_items(client, endpoint, tool_name, arguments, request_id, session_id)
    if text_items is None:
        return []
    if len(text_items) > 1:
        return _decode_text_items(text_items, tool_name, request_id)
    raw = text_items[0].text
    try:
        parsed = msgspec.json.decode(raw)
        if isinstance(parsed, list):
            return parsed
        return [parsed]
    except ValueError:
        logger.warning(
            "MCP tool %s request %s returned invalid JSON text content trace_id=%s",
            tool_name,
            request_id,
            _trace_id(),
        )
    return []


def fetch_mcp_tool_raw(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: int,
    session_id: str = "",
) -> Any:
    """Call a ReVa MCP tool and return parsed JSON result (raw, not list-wrapped).

    Unlike ``fetch_mcp_tool`` which always returns ``list[Any]``, this returns
    the parsed value directly: dict, list, str, or None on failure.  Used by
    the extended pull operations (prototypes, structs, comments).
    """
    text_items = _text_items(client, endpoint, tool_name, arguments, request_id, session_id)
    if text_items is None:
        return None
    if len(text_items) == 1:
        raw = text_items[0].text
        try:
            return msgspec.json.decode(raw)
        except ValueError:
            return raw
    objects = _decode_text_items(text_items, tool_name, request_id)
    return objects if objects else None


def init_mcp_session(client: McpHttpClient, endpoint: str) -> str:
    """Initialize an MCP session and return the session ID.

    Transport failures and non-2xx replies raise :class:`McpError`
    (``kind="network"`` or ``kind="http"``, with ``status_code`` and
    ``retryable``) instead of an ``httpx`` exception.
    """
    import httpx  # Defer to save ~46 ms on non-Ghidra startup.

    init_payload = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "rebrew sync push", "version": "1.0.0"},
        },
    }
    # One client span like every tools/call: session init is the request
    # that decides whether a batch can proceed, and a hanging or refused
    # initialize otherwise leaves no span naming which leg failed.
    with telemetry.span("ghidra.mcp.initialize", kind=telemetry.KIND_CLIENT) as opened:
        opened.set("http.request.method", "POST")
        opened.set("http.route", "/mcp")
        try:
            resp = client.post(
                endpoint,
                json=init_payload,
                headers={**MCP_HEADERS, "traceparent": opened.traceparent},
                timeout=MCP_REQUEST_TIMEOUT_S,
            )
        except httpx.HTTPError as exc:
            opened.fail(type(exc).__name__)
            raise McpError(
                f"cannot open an MCP session: {exc}",
                kind="network",
                retryable=True,
            ) from exc
        try:
            _status = getattr(resp, "status_code", None)
            if isinstance(_status, int) and not isinstance(_status, bool):
                opened.set("http.response.status_code", _status)
            resp.raise_for_status()
            session_id = str(resp.headers.get("Mcp-Session-Id", ""))
            # A hostile endpoint must not smuggle CR/LF into the header echoed on
            # later requests: drop an unprintable id and continue sessionless.
            return session_id if _valid_session_id(session_id) else ""
        except httpx.HTTPStatusError as exc:
            response = exc.response
            code = response.status_code if response is not None else None
            if isinstance(code, int):
                opened.set("http.response.status_code", code)
            opened.fail(f"status {code}" if code is not None else "initialize failed")
            raise McpError(
                f"cannot open an MCP session: HTTP {code}",
                kind="http",
                status_code=code,
                retryable=code in RETRYABLE_HTTP_STATUS if code is not None else False,
            ) from exc
        finally:
            close_response(resp)


def end_mcp_session(client: McpHttpClient, endpoint: str, session_id: str) -> None:
    """Terminate *session_id* with an MCP ``DELETE`` so the server frees it.

    Every :func:`init_mcp_session` caller pairs it with this call on all exit
    paths: the server keeps per-session state until told otherwise, so one
    unterminated session per command (or per function in batch decompiles)
    accumulates for the server's lifetime.  Best-effort: a server may answer
    405 (termination unsupported) and a transport failure here must not mask
    the caller's result or exception.  An empty id (no session) is a no-op.
    """
    import httpx  # Defer to save ~46 ms on non-Ghidra startup.

    if not session_id or not _valid_session_id(session_id):
        return
    # Best-effort cleanup still gets a span: a termination that hangs or
    # fails is the leak operators chase when sessions accumulate, and the
    # warning below names it without a trace.
    with telemetry.span("ghidra.mcp.session_end", kind=telemetry.KIND_CLIENT) as opened:
        opened.set("http.request.method", "DELETE")
        opened.set("http.route", "/mcp")
        try:
            resp = client.delete(
                endpoint,
                headers={
                    **MCP_HEADERS,
                    "Mcp-Session-Id": session_id,
                    "traceparent": opened.traceparent,
                },
                timeout=MCP_SESSION_END_TIMEOUT_S,
            )
        except (httpx.HTTPError, ValueError) as exc:
            opened.fail(type(exc).__name__)
            # WARNING, not DEBUG (dropped without a DEBUG handler): this fault has
            # no other symptom, yet unreleased sessions accumulate server-side
            # until new ones are refused. Must not raise: this is cleanup.
            logger.warning(
                "MCP session %s termination failed at %s: %s trace_id=%s",
                session_id,
                endpoint,
                exc,
                _trace_id(),
            )
            return
        _status = getattr(resp, "status_code", None)
        if isinstance(_status, int) and not isinstance(_status, bool):
            opened.set("http.response.status_code", _status)
        close_response(resp)


def _paginate_mcp_list(
    client: McpHttpClient,
    endpoint: str,
    tool_name: str,
    program_path: str,
    session_id: str,
    *,
    batch_size: int,
    request_id_start: int,
    filter_default_names: bool,
) -> list[dict[str, Any]]:
    """Page through a ReVa list tool until exhausted, ``MAX_MCP_ITEMS``, or ``MAX_MCP_PAGES``.

    Shared by ``fetch_all_symbols`` / ``fetch_all_functions`` so the
    nextStartIndex / totalCount advance guards cannot drift apart.
    Returns the raw per-item dicts (metadata rows excluded).

    Every exit path logs one record naming the tool, the program, how many
    pages and items came back, how long the walk took, and whether it ran to
    the end.  A pull that stops early (a cap, a page the server would not
    advance past, a transport failure ending the walk) returns a list that is
    indistinguishable from a complete one, so without this record a truncated
    program reads as a full sync until someone counts rows against Ghidra.
    ``apply_commands_via_mcp`` already closes its run this way; the pull path
    had no equivalent.  Complete walks log at INFO, incomplete ones at
    WARNING, so a grep separates them without parsing the message.
    """
    if batch_size <= 0:
        raise McpError("batch_size must be positive", kind="validation")
    started = time.perf_counter()
    items: list[dict[str, Any]] = []
    start = 0
    request_id = request_id_start
    pages = 0

    def finish(outcome: str) -> list[dict[str, Any]]:
        """Log the one record this walk produces, then hand back its items."""
        record = logger.warning if outcome != "complete" else logger.info
        elapsed_s = elapsed_seconds(started)
        record(
            "MCP %s pull of %s: %s (%s, %s, %.1fs) trace_id=%s",
            tool_name,
            program_path,
            outcome,
            counted(pages, "page"),
            counted(len(items), "item"),
            elapsed_s,
            _trace_id(),
        )
        return items

    for _ in range(MAX_MCP_PAGES):
        raw = fetch_mcp_tool(
            client,
            endpoint,
            tool_name,
            {
                "programPath": program_path,
                "filterDefaultNames": filter_default_names,
                "maxCount": batch_size,
                "startIndex": start,
            },
            request_id,
            session_id=session_id,
        )
        request_id += 1

        metadata = None
        page: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            # A row with only ``nextStartIndex`` is metadata. Treating it
            # as a symbol would end the walk after the first page.
            if "totalCount" in item or "nextStartIndex" in item:
                metadata = item
            elif "address" in item or "name" in item:
                page.append(item)

        items.extend(page)
        pages += 1

        if metadata is None or not page:
            # ``fetch_mcp_tool`` returns [] both for logged transport, HTTP,
            # size or parse failures and for a final page; metadata marks
            # success (a short or empty page with it ends the walk;
            # ``totalCount: 0`` is complete). No metadata on the first page
            # means an unreachable endpoint: WARNING, not a clean empty pull.
            if metadata is None and not items:
                return finish("ended on the first page with no rows")
            return finish("complete")
        if len(items) >= MAX_MCP_ITEMS:
            return finish(f"stopped at the {MAX_MCP_ITEMS}-item cap")
        # Without a usable ``totalCount`` the count check cannot stop the
        # walk; it ends at a short or empty page, bounded by MAX_MCP_ITEMS.
        total = try_parse_int(metadata.get("totalCount"))
        if total is None:
            total = -1
        next_start = try_parse_int(metadata.get("nextStartIndex"))
        if next_start is None:
            next_start = start + batch_size
        # Stop on a server that echoes nextStartIndex without advancing,
        # which would otherwise loop forever.
        if next_start <= start:
            return finish("stopped: server did not advance nextStartIndex")
        start = next_start
        if total >= 0 and start >= total:
            return finish("complete")

    return finish(f"stopped at the {MAX_MCP_PAGES}-page cap")


def fetch_all_symbols(
    client: McpHttpClient,
    endpoint: str,
    program_path: str,
    session_id: str,
    batch_size: int = 200,
) -> list[dict[str, Any]]:
    """Fetch all non-default symbols from ReVa MCP with pagination.

    Similar to ``fetch_all_functions`` but uses ``get-symbols``.
    Returns dicts with ``address`` and ``name`` keys.

    A transport, HTTP, body-size, or protocol failure is logged at warning
    level by :func:`_call_mcp_tool`, not raised: it ends the walk, so the
    result is empty or holds only the pages read before it.
    :func:`init_mcp_session` raises ``McpError`` on the same failures.
    """
    return _paginate_mcp_list(
        client,
        endpoint,
        "get-symbols",
        program_path,
        session_id,
        batch_size=batch_size,
        request_id_start=200,
        filter_default_names=True,
    )


def fetch_all_functions(
    client: McpHttpClient,
    endpoint: str,
    program_path: str,
    session_id: str,
    batch_size: int = 200,
) -> list[dict[str, Any]]:
    """Fetch all functions from ReVa MCP with pagination.

    ReVa's ``get-functions`` returns at most *maxCount* entries per call.
    This helper pages through the full list and normalises the field names
    to the format expected by the data-pull path (``va``, ``tool_name``, ``size``).

    A transport, HTTP, body-size, or protocol failure is logged at warning
    level by :func:`_call_mcp_tool`, not raised: it ends the walk, so the
    result is empty or holds only the pages read before it.
    :func:`init_mcp_session` raises ``McpError`` on the same failures.
    """
    page = _paginate_mcp_list(
        client,
        endpoint,
        "get-functions",
        program_path,
        session_id,
        batch_size=batch_size,
        request_id_start=100,
        filter_default_names=False,
    )
    return [
        {
            "va": f.get("address", f.get("va")),
            "tool_name": f.get("name", f.get("ghidra_name") or f.get("tool_name", "")),
            "size": f.get("sizeInBytes", f.get("size", 0)),
        }
        for f in page
    ]


#: Hex address literal in error text / op args.
_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")

_ALREADY_EXISTS_PATTERNS: tuple[re.Pattern[str], ...] = (
    # ReVa/Ghidra "already exists" failures name operation and address; the
    # payload must pin both, never substring-match unrelated errors (a log
    # line about an existing file). JSON-RPC codes (-32700..-32603) describe
    # only the transport; create/modify tools signal this via text payload.
    re.compile(r"\bcreate-(?:function|label)\b.*\b0x[0-9a-fA-F]+\b.*\balready exists\b"),
    re.compile(r"\balready exists\b.*\bcreate-(?:function|label)\b.*\b0x[0-9a-fA-F]+\b"),
)

#: Ops whose re-application is idempotent: both backends count their "already
#: exists" failures as success. Includes structural retries (repeated function
#: creation, a ``parse-c-structure`` dependency retry after the type landed),
#: where Ghidra's duplicate-name reply is not a hard failure.
_IDEMPOTENT_OPS = frozenset(
    {
        "create-function",
        "create-label",
        "parse-c-structure",
        "set-comment",
        "set-bookmark",
        "set-function-prototype",
    }
)

#: Verb prefixes stripped when deriving a bare noun from an op slug
#: (``set-comment`` → ``comment``, ``parse-c-structure`` → ``c-structure``).
_OP_VERB_PREFIXES = ("create-", "set-", "parse-")


def _op_spellings(name: str) -> frozenset[str]:
    return frozenset({name, name.replace("-", " "), name.replace("-", "_")})


def _op_nouns(name: str, *, segments: bool = False) -> frozenset[str]:
    """Every way a server may name this op: the slug, its spaced/underscored
    spellings, and the bare noun after a verb prefix
    (``create-label`` -> ``label``, ``set-comment`` -> ``comment``).

    With *segments*, also add each hyphen/underscore piece of the bare
    noun (``parse-c-structure`` -> ``structure``) so THIS op can match
    short server wordings.  Cross-op rejection must leave *segments*
    off -- otherwise ``function`` shared by ``create-function`` and
    ``set-function-prototype`` would false-reject a valid re-apply.
    """
    bare = name
    for prefix in _OP_VERB_PREFIXES:
        if name.startswith(prefix):
            bare = name.removeprefix(prefix)
            break
    nouns = {
        name,
        bare,
        name.replace("-", " "),
        name.replace("-", "_"),
        bare.replace("-", " "),
        bare.replace("-", "_"),
    }
    if segments:
        nouns.update(
            part for part in bare.replace("-", " ").replace("_", " ").split() if len(part) > 2
        )
    return frozenset(nouns)


#: Per-tool spellings/nouns of every *other* idempotent op, precomputed (per
#: error they cost ~7us and a dozen sets on every already-exists reply).
_OTHER_OP_SPELLINGS: dict[str, frozenset[str]] = {}
_OTHER_OP_NOUNS: dict[str, frozenset[str]] = {}
_OP_NOUNS_WITH_SEGMENTS: dict[str, frozenset[str]] = {}
for _op in _IDEMPOTENT_OPS:
    _OTHER_OP_SPELLINGS[_op] = frozenset().union(
        *(_op_spellings(o) for o in _IDEMPOTENT_OPS - {_op})
    )
    _OTHER_OP_NOUNS[_op] = frozenset().union(*(_op_nouns(o) for o in _IDEMPOTENT_OPS - {_op}))
    _OP_NOUNS_WITH_SEGMENTS[_op] = _op_nouns(_op, segments=True)
del _op
_ALL_OTHER_OP_SPELLINGS: frozenset[str] = frozenset().union(*_OTHER_OP_SPELLINGS.values())
_ALL_OTHER_OP_NOUNS: frozenset[str] = frozenset().union(*_OTHER_OP_NOUNS.values())

_PHASE_LABELS: dict[str, str] = {
    "create-function": "Creating functions",
    "create-label": "Setting labels",
    "set-comment": "Adding comments",
    "set-bookmark": "Adding bookmarks",
    "parse-c-structure": "Pushing struct definitions",
    "set-function-prototype": "Setting function prototypes",
}

_STRUCT_TAG_RE = re.compile(r"\b(?:struct|union|enum)\s+([A-Za-z_]\w*)\s*\{")
_STRUCT_TYPEDEF_TAIL_RE = re.compile(r"\}\s*([A-Za-z_]\w*)\s*;")
_IDENT_WORD_RE = re.compile(r"\b[A-Za-z_]\w*\b")


def _topo_sort_struct_run(run: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stable topological order for a contiguous run of ``parse-c-structure`` ops.

    Resolves embedded struct/union/enum dependencies in one pass instead of
    linear retry passes.  Uses a min-heap keyed by original index so
    independent structs keep their exact input order; any cycle falls back
    gracefully to remaining original order.
    """
    n = len(run)
    if n < 2:
        return run

    defined_by_name: dict[str, int] = {}
    bodies: list[str] = []
    for idx, cmd in enumerate(run):
        args = cmd.get("args")
        defn = str(args.get("cDefinition", "")) if isinstance(args, dict) else ""
        brace = defn.find("{")
        rbrace = defn.rfind("}")
        bodies.append(defn[brace + 1 : rbrace] if brace >= 0 and rbrace > brace else "")
        for m in _STRUCT_TAG_RE.finditer(defn):
            defined_by_name.setdefault(m.group(1), idx)
        for m in _STRUCT_TYPEDEF_TAIL_RE.finditer(defn):
            defined_by_name.setdefault(m.group(1), idx)

    if not defined_by_name:
        return run

    dependents: list[list[int]] = [[] for _ in range(n)]
    in_degree = [0] * n
    has_edge = False
    for idx, body in enumerate(bodies):
        if not body:
            continue
        seen_deps: set[int] = set()
        for word in _IDENT_WORD_RE.findall(body):
            dep_idx = defined_by_name.get(word)
            if dep_idx is not None and dep_idx != idx and dep_idx not in seen_deps:
                seen_deps.add(dep_idx)
                dependents[dep_idx].append(idx)
                in_degree[idx] += 1
                has_edge = True

    if not has_edge:
        return run

    heap = [idx for idx in range(n) if in_degree[idx] == 0]
    heapq.heapify(heap)
    ordered_indices: list[int] = []
    while heap:
        cur = heapq.heappop(heap)
        ordered_indices.append(cur)
        for nxt in dependents[cur]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(heap, nxt)

    if len(ordered_indices) < n:
        placed = set(ordered_indices)
        ordered_indices.extend(idx for idx in range(n) if idx not in placed)

    return [run[idx] for idx in ordered_indices]


def _order_struct_commands(commands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Topologically order each contiguous run of ``parse-c-structure`` ops."""
    if len(commands) < 2 or not any(cmd.get("tool") == "parse-c-structure" for cmd in commands):
        return commands
    out: list[dict[str, Any]] = []
    i = 0
    total = len(commands)
    while i < total:
        if commands[i].get("tool") == "parse-c-structure":
            j = i + 1
            while j < total and commands[j].get("tool") == "parse-c-structure":
                j += 1
            out.extend(_topo_sort_struct_run(commands[i:j]))
            i = j
        else:
            out.append(commands[i])
            i += 1
    return out


def is_idempotent_success(op: dict[str, Any] | None, error_msg: str) -> bool:
    """True when *error_msg* is an idempotent re-apply of *op*, not a failure.

    The error arrived as the result of this op's own ``tools/call`` request,
    so the request context is known, but the text must still pin THIS op:
    an "already exists"-style marker plus the op's noun or address, and no
    mention of a different operation or a different address.  Unrelated
    errors that merely contain the substring are failures.  The caller
    dispatches on the structured result first (JSON-RPC ``error`` vs tool
    ``isError``); this only classifies the text payload.
    """
    text = str(error_msg).lower()
    if "already exists" not in text and "duplicate" not in text and "already has" not in text:
        return False
    if op is None:
        return False
    tool = str(op.get("tool", "")).lower()
    if not tool:
        return False
    args = op.get("args")
    op_addrs: set[int] = set()
    if isinstance(args, dict):
        for v in args.values():
            if type(v) is str:
                stripped = v.strip()
                if _HEX_ADDR_RE.fullmatch(stripped):
                    op_addrs.add(int(stripped, 16))
    # Compare addresses numerically: the server may echo ``0x1000`` for an op
    # that carries ``0x00001000`` (and vice versa).
    text_addrs = {int(a, 16) for a in _HEX_ADDR_RE.findall(text)}
    # A different address named → the error is about something else.
    if not text_addrs <= op_addrs:
        return False

    # Naming a different create-op means another error. Check every spelling,
    # so "create function ..." is not accepted for create-label via the slug
    # alone. Precomputed per tool; tools outside _IDEMPOTENT_OPS share the
    # union over all idempotent ops.
    other_spellings = _OTHER_OP_SPELLINGS.get(tool) or _ALL_OTHER_OP_SPELLINGS
    if any(s in text for s in other_spellings):
        return False
    # ...and the bare noun: the server may echo "function 0x1000 already
    # exists" for a create-label op, naming the other op without its slug.
    other_nouns = _OTHER_OP_NOUNS.get(tool) or _ALL_OTHER_OP_NOUNS
    if any(n in text for n in other_nouns if n):
        return False

    nouns = _OP_NOUNS_WITH_SEGMENTS.get(tool)
    if nouns is None:
        nouns = _op_nouns(tool, segments=True)
    named_op = any(noun in text for noun in nouns if noun)
    named_addr = bool(text_addrs)
    if tool in _IDEMPOTENT_OPS and (named_op or named_addr):
        return True
    # Ghidra's typed DuplicateNameException pins a name collision (tools/call
    # names the op, so the slug need not appear) and is no generic log line.
    if tool in _IDEMPOTENT_OPS and "duplicatenameexception" in text:
        return True
    # Generic patterns (op + address in either order) cover server wordings
    # that echo both without the exact tool slug.
    return any(p.search(text) for p in _ALREADY_EXISTS_PATTERNS)


def apply_commands_via_mcp(
    commands: list[dict[str, Any]],
    endpoint: str = DEFAULT_MCP_ENDPOINT,
    *,
    client: McpHttpClient | None = None,
    timeout: float = MCP_REQUEST_TIMEOUT_S,
    sleep: Callable[[float], None] | None = None,
) -> McpApplyResult:
    """Apply sync commands to Ghidra via ReVa MCP Streamable HTTP.

    Returns :class:`McpApplyResult` with ``success`` and ``errors`` counts
    (a 2-tuple, so ``success, errors = ...`` still works).

    *client*, when given, must satisfy :class:`McpHttpClient`: an
    ``httpx.Client`` or a stand-in with ``post`` / ``delete``.  The caller owns
    its lifetime; the function does not close it.

    *sleep* is the rate-limit pause's only time source (the seam
    :func:`rebrew.decompme.upload_scratch` takes): inject a stepper so a
    scripted-client replay advances virtual time instead of waiting it out.
    Left unset it reads :func:`time.sleep` per pause, so a patched clock is
    honoured.
    """
    nap = sleep if sleep is not None else time.sleep
    commands = _order_struct_commands(commands)

    success = 0
    errors = 0
    total = len(commands)
    started = time.perf_counter()
    # Count every failure by op tool and reason. Only these counts retain every failing op class
    # and frequency when bulk console output is truncated.
    unreported: dict[str, int] = {}

    def _report_op_failure(tool: str, va: object, reason: object) -> None:
        """Print the first failures inline, count the rest for the run summary."""
        if errors <= MCP_ERROR_PRINT_LIMIT:
            console.print(f"  {tool} failed at {va}: {untrusted_text(reason)}")
        elif errors == MCP_ERROR_PRINT_LIMIT + 1:
            console.print("  Later failures are counted, not printed.")
        reason_str = str(reason)
        first_line = reason_str.splitlines()[0] if reason_str.strip() else reason_str
        key = f"{tool}: {first_line}"[:MCP_SUMMARY_REASON_CHARS]
        unreported[key] = unreported.get(key, 0) + 1

    cm: Any = (
        contextlib.nullcontext(client)
        if client is not None
        else httpx.Client(timeout=timeout, trust_env=False)
    )
    with (
        cm as http,
        contextlib.ExitStack() as session_cleanup,
    ):
        try:
            session_id = init_mcp_session(http, endpoint)
            session_cleanup.callback(end_mcp_session, http, endpoint, session_id)
        except httpx.HTTPError as exc:
            raise McpError(
                f"cannot open an MCP session: {exc}",
                kind="network",
                retryable=True,
            ) from exc

        if not session_id:
            console.print(
                "[yellow]warning:[/yellow] no session ID received, proceeding without one"
            )

        headers = dict(MCP_HEADERS)
        if session_id and _valid_session_id(session_id):
            headers["Mcp-Session-Id"] = session_id

        # Best-effort: ReVa does not require this notification to succeed.
        # Spanned like init/tool calls so a slow best-effort leg is visible
        # in the trace instead of a gap operators cannot time.
        with telemetry.span(
            "ghidra.mcp.notifications_initialized", kind=telemetry.KIND_CLIENT
        ) as opened:
            opened.set("http.request.method", "POST")
            opened.set("http.route", "/mcp")
            headers["traceparent"] = opened.traceparent
            try:
                notify = http.post(
                    endpoint,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    headers=headers,
                    timeout=timeout,
                )
                try:
                    _status = getattr(notify, "status_code", None)
                    if isinstance(_status, int) and not isinstance(_status, bool):
                        opened.set("http.response.status_code", _status)
                    notify.raise_for_status()
                finally:
                    close_response(notify)
            except httpx.HTTPError as exc:
                opened.fail(type(exc).__name__)
                logger.warning(
                    "Failed to send initialized notification to %s: %s trace_id=%s",
                    endpoint,
                    exc,
                    _trace_id(),
                )

        def _send_cmd(
            cmd: dict[str, Any],
            cmd_id: int,
        ) -> tuple[bool, str]:
            """Send a single MCP command. Returns (ok, error_msg)."""
            res, error_msg = _post_mcp_tool(
                http,
                endpoint,
                str(cmd["tool"]),
                cmd["args"],
                cmd_id,
                session_id,
                timeout=timeout,
                log_request_id=f"cmd-{cmd_id}",
                raise_on_http_error=True,
            )
            if res is not None:
                return True, ""
            if is_idempotent_success(cmd, error_msg):
                return True, ""
            return False, error_msg

        current_phase = ""
        struct_failures: list[dict[str, Any]] = []
        for i, cmd in enumerate(commands):
            tool = cmd["tool"]
            if tool != current_phase:
                if current_phase:
                    console.print()  # newline after previous phase progress
                console.print(f"  {_PHASE_LABELS.get(tool, tool)}...")
                current_phase = tool

            va = cmd["args"].get("addressOrSymbol", cmd["args"].get("address", "?"))
            try:
                ok, error_msg = _send_cmd(cmd, i + 1)
                if ok:
                    success += 1
                else:
                    if tool == "parse-c-structure":
                        struct_failures.append(cmd)
                    errors += 1
                    _report_op_failure(cmd["tool"], va, error_msg)
            except httpx.HTTPError as exc:
                if tool == "parse-c-structure" and _struct_retry_safe(exc):
                    struct_failures.append(cmd)
                errors += 1
                if success > 0:
                    # Earlier ops landed (this one may have too): a fallback
                    # rerun would duplicate them. Report progress instead.
                    elapsed_s = elapsed_seconds(started)
                    logger.exception(
                        "MCP apply to %s aborted at operation %d of %d after %.1f s: %d applied, "
                        "%s trace_id=%s",
                        endpoint,
                        i + 1,
                        total,
                        elapsed_s,
                        success,
                        counted(errors, "error"),
                        _trace_id(),
                    )
                    raise McpApplyAborted(
                        f"MCP transport failed at operation {i + 1} of {total} "
                        f"({success} applied, {counted(errors, 'error')}): {exc}",
                        applied=success + errors,
                        errors=errors,
                    ) from exc
                _report_op_failure(cmd["tool"], va, exc)

            if (i + 1) % 50 == 0 or i == total - 1:
                pct = (i + 1) * 100 // total
                console.print(f"  [{pct:3d}%] {i + 1} of {total} operations applied", end="\r")

            # Rate limiting: don't overwhelm the server
            if (i + 1) % 100 == 0:
                nap(0.1)

        # Retry failed parse-c-structure ops (dependency ordering).
        # Retry ids continue past ``total`` by cumulative retry count, not
        # ``retry * 1000``: with >1000 struct failures, pass 1's ids
        # (total+1001...) collide with pass 0's tail (total+1000...),
        # and a server matching responses by JSON-RPC id can pair a
        # retry reply with the wrong op.
        next_cmd_id = total
        for retry in range(MCP_STRUCT_RETRY_PASSES):
            if not struct_failures:
                break
            console.print(
                f"\n  Sending {counted(len(struct_failures), 'struct definition')} again (pass {retry + 2})..."
            )
            still_failing: list[dict[str, Any]] = []
            for cmd in struct_failures:
                next_cmd_id += 1
                try:
                    ok, error_msg = _send_cmd(cmd, next_cmd_id)
                    if ok:
                        success += 1
                        errors -= 1
                    else:
                        still_failing.append(cmd)
                        if retry == MCP_STRUCT_RETRY_PASSES - 1:
                            defn = truncate_text(cmd["args"].get("cDefinition", ""), 80)
                            console.print(
                                f"  Failed in the last pass: {untrusted_text(error_msg)} | {untrusted_ident(defn)}"
                            )
                except httpx.HTTPError as exc:
                    if _struct_retry_safe(exc):
                        still_failing.append(cmd)
                    if retry == MCP_STRUCT_RETRY_PASSES - 1:
                        defn = truncate_text(cmd["args"].get("cDefinition", ""), 80)
                        console.print(
                            f"  Failed in the last pass: {untrusted_text(exc)} | {untrusted_ident(defn)}"
                        )
            resolved = len(struct_failures) - len(still_failing)
            if resolved > 0:
                console.print(f"  {counted(resolved, 'definition')} accepted in pass {retry + 2}")
            struct_failures = still_failing
            if struct_failures and not resolved:
                break

    console.print()  # newline after progress
    # One greppable log record per run: apply duration, failed op count, and
    # the op class and reason where console printing stopped.
    elapsed_s = elapsed_seconds(started)
    if errors:
        logger.error(
            "MCP apply to %s: %d of %s failed, %d applied, %.1fs trace_id=%s",
            endpoint,
            errors,
            counted(total, "operation"),
            success,
            elapsed_s,
            _trace_id(),
        )
        if struct_failures:
            logger.error(
                "MCP apply to %s: %s still failing after %s trace_id=%s",
                endpoint,
                counted(len(struct_failures), "parse-c-structure op"),
                counted(MCP_STRUCT_RETRY_PASSES, "retry"),
                _trace_id(),
            )
        for key, count in sorted(unreported.items(), key=lambda kv: -kv[1]):
            logger.error(
                "MCP apply to %s: %s failed: %s trace_id=%s",
                endpoint,
                counted(count, "operation"),
                key,
                _trace_id(),
            )
    else:
        logger.info(
            "MCP apply to %s: %s applied in %.1f s trace_id=%s",
            endpoint,
            counted(success, "operation"),
            elapsed_s,
            _trace_id(),
        )
    return McpApplyResult(success, errors)


__all__ = [
    "MAX_MCP_PAGES",
    "MAX_MCP_RESPONSE_BYTES",
    "MCP_HEADERS",
    "MCP_REQUEST_TIMEOUT_S",
    "McpApplyAborted",
    "McpApplyResult",
    "McpError",
    "McpErrorKind",
    "McpHttpClient",
    "McpResponse",
    "apply_commands_via_mcp",
    "elapsed_seconds",
    "end_mcp_session",
    "fetch_all_functions",
    "fetch_all_symbols",
    "fetch_mcp_tool",
    "fetch_mcp_tool_raw",
    "init_mcp_session",
    "is_idempotent_success",
]
