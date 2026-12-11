"""Property-based fuzz tests for ``rebrew.ghidra``'s MCP response parsing.

ReVa MCP replies travel over HTTP and may be truncated or malformed.
``_parse_sse_response`` decodes the stream's ``data:`` lines as JSON, and the
``rebrew.ghidra.models`` constructors read decoded reply objects.

The harnesses draw whole SSE bodies (line structure, framing fields, partial
JSON, oversized bodies, non-object payloads) and assert:

* no parser raises on any body: a line that is not valid JSON, or that
  decodes to something other than a JSON object, is skipped and scanning
  continues, so a later line can still carry the response;
* when a response is produced, its ``jsonrpc`` field is always a string and
  its ``id`` is always an ``int``, a ``str``, or ``None``;
* an oversized declared ``Content-Length`` fails the response size check
  before decoding;
* an idempotent-reapply verdict never names an operation or an address the op
  does not carry, whatever text the server sent back.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from rebrew.ghidra.client import (
    MAX_MCP_RESPONSE_BYTES,
    _parse_sse_response,
    _read_body_capped,
    is_idempotent_success,
)
from rebrew.ghidra.models import JsonRpcResponse, McpToolContent, McpToolResult

#: Decoded payloads that are valid JSON but not a JSON-RPC object.  A server
#: that answers with one of these must not take the request down.
_NON_OBJECT = st.sampled_from([[1, 2], [], 5, "x", None, True, ["a"]])
_JSON_VALUE = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20) | _NON_OBJECT,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=8), children, max_size=3),
    ),
    max_leaves=5,
)
_SSE_FIELD = st.sampled_from(
    ["", "event: message", "id: 42", "retry: 100", ": keep-alive", "data:"]
)
_LINE = st.one_of(
    _SSE_FIELD,
    st.builds(lambda prefix, value: f"{prefix} {value}", _SSE_FIELD, _JSON_VALUE.map(json.dumps)),
    st.text(max_size=60),
)
#: Lines that carry no ``data:`` payload, so a body built only from them can
#: still be scanned past rather than answered from the first line drawn.
_FRAMING_LINE = st.sampled_from(
    ["", "event: message", "event: ping", "id: 1", "retry: 0", ": keep-alive", "data:", "data:  "]
)
#: A body with a well-formed JSON-RPC object in it, so a positive match is
#: reachable alongside the malformed shapes.
_GOOD_RESULT = {"content": [{"type": "text", "text": "ok"}]}


class _FakeResponse:
    """Minimal streamed ``McpResponse``: headers plus a body in 4 KiB chunks."""

    def __init__(self, text: str, headers: dict[str, str] | None = None) -> None:
        self.text = text
        self.headers = headers or {}

    def iter_bytes(self) -> Any:
        body = self.text.encode()
        return (body[at : at + 4096] for at in range(0, len(body), 4096))


class TestSseParsing:
    """``_parse_sse_response`` splits untrusted stream bytes into a reply."""

    @given(lines=st.lists(_LINE, max_size=12))
    @settings(max_examples=300)
    def test_no_stream_raises(self, lines: list[str]) -> None:
        body = "\n".join(lines)
        response = _parse_sse_response(body)
        if response is None:
            # None only when no data: line decodes to a JSON object (the
            # sibling oracle below); a canned/empty response for every body
            # passed the old isinstance-or-None assert unchecked.
            for line in body.splitlines():
                stripped = line.lstrip()
                if not stripped.startswith("data:"):
                    continue
                try:
                    decoded = json.loads(stripped[5:].lstrip())
                except ValueError:
                    continue
                assert not isinstance(decoded, dict), (body, decoded)
            return
        assert isinstance(response, JsonRpcResponse)
        assert isinstance(response.jsonrpc, str), body

    @given(payload=_JSON_VALUE)
    @settings(max_examples=200)
    def test_a_non_object_data_line_is_skipped(self, payload: Any) -> None:
        """A bare array, string, number, or null is not a JSON-RPC object.

        The server's answer, not rebrew's request, decides the shape, so this
        is the ordinary malformed-stream case rather than an exotic one.
        """
        if isinstance(payload, dict):
            return
        body = f"data: {json.dumps(payload)}"
        assert _parse_sse_response(body) is None

    @given(
        before=st.lists(_FRAMING_LINE, max_size=5),
        unusable=st.sampled_from(
            ["data: [1, 2]", "data: 5", 'data: "x"', "data: null", "data: {", "data: not json"]
        ),
    )
    @settings(max_examples=150)
    def test_scanning_continues_past_an_unusable_line(
        self, before: list[str], unusable: str
    ) -> None:
        # A later good line must still be found, so one bad line cannot hide
        # the whole response.
        body = "\n".join([*before, unusable, f"data: {json.dumps({'result': _GOOD_RESULT})}"])
        result = _parse_sse_response(body)
        assert result is not None
        assert result.result == _GOOD_RESULT

    @given(lines=st.lists(_FRAMING_LINE, max_size=12), body=_JSON_VALUE.map(json.dumps))
    @settings(max_examples=200)
    def test_a_parsed_response_is_well_typed(self, lines: list[str], body: str) -> None:
        """A parsed response carries its decoded fields verbatim, coerced as documented.

        Type alone is vacuous here: a parser returning ``JsonRpcResponse("x")``
        for every body passes isinstance checks while dropping a real
        result, and a run where the drawn lines never yield a response
        returns early on every example. Pin each field to
        ``JsonRpcResponse.from_dict``'s coercion (``jsonrpc`` defaults to
        ``"2.0"`` and stringifies, ``id`` keeps int/str, ``result`` keeps
        dicts, ``error`` is present iff the key is present and non-null)
        for the first ``data:`` line decoding to an object, and anchor
        below with a known-good body.
        """
        all_lines = [*lines, f"data: {body}"]
        response = _parse_sse_response("\n".join(all_lines))
        payload: Any = None
        for line in all_lines:
            stripped = line.lstrip()
            if not stripped.startswith("data:"):
                continue
            try:
                decoded = json.loads(stripped[5:].lstrip())
            except ValueError:
                continue
            if isinstance(decoded, dict):
                payload = decoded
                break
        if payload is None:
            assert response is None, all_lines
            return
        assert response is not None, (all_lines, payload)
        assert response.jsonrpc == str(payload.get("jsonrpc") or "2.0"), payload
        raw_id = payload.get("id")
        # bool is an int subclass, so `isinstance` in from_dict keeps it.
        assert response.id == (raw_id if isinstance(raw_id, (int, str)) else None), payload
        raw_result = payload.get("result")
        assert response.result == (raw_result if isinstance(raw_result, dict) else None), payload
        if payload.get("error") is not None:
            assert response.error is not None, payload
            assert isinstance(response.error.code, int)
            assert isinstance(response.error.message, str)
        else:
            assert response.error is None, payload

    def test_a_wellformed_body_parses_to_its_known_fields(self) -> None:
        """Anchor: a known-good SSE body yields its exact fields (not vacuous None)."""
        ok = _parse_sse_response('data: {"jsonrpc": "2.0", "id": 7, "result": {"content": []}}')
        assert ok is not None
        assert (ok.jsonrpc, ok.id, ok.result, ok.error) == ("2.0", 7, {"content": []}, None)
        err = _parse_sse_response(
            'data: {"error": {"code": -32000, "message": "boom", "data": {"x": 1}}}'
        )
        assert err is not None and err.error is not None
        assert (err.error.code, err.error.message, err.error.data) == (-32000, "boom", {"x": 1})
        # A non-dict `result` is dropped, not kept raw.
        dropped = _parse_sse_response('data: {"id": "x", "result": [1, 2]}')
        assert dropped is not None and (dropped.id, dropped.result) == ("x", None)

    @given(body=st.text(max_size=200))
    @settings(max_examples=100)
    def test_an_empty_or_marker_only_body_is_no_response(self, body: str) -> None:
        assume("data:" not in body)
        assert _parse_sse_response(body) is None


class TestResponseSizeLimit:
    """``_read_body_capped`` is the ceiling on what rebrew will parse."""

    @given(
        length=st.one_of(
            st.integers(min_value=0, max_value=2 * MAX_MCP_RESPONSE_BYTES),
            st.text(max_size=12),
        ),
        name=st.sampled_from(["content-length", "X-Nope"]),
    )
    @settings(max_examples=200)
    def test_an_oversized_declared_length_is_refused(self, length: Any, name: str) -> None:
        resp = _FakeResponse("{}", {name: str(length)})
        read = _read_body_capped(resp, MAX_MCP_RESPONSE_BYTES)
        text = str(length)
        if name == "X-Nope" or not (text.isascii() and text.isdigit()):
            # An unrelated header or an unparsable declaration is not a licence
            # to refuse; the measured body is what decides.
            assert read == b"{}"
        else:
            assert (read is None) == (int(text) > MAX_MCP_RESPONSE_BYTES)

    @given(size=st.integers(min_value=0, max_value=2 * MAX_MCP_RESPONSE_BYTES))
    @settings(max_examples=60)
    def test_the_measured_body_is_the_real_ceiling(self, size: int) -> None:
        # A server that declares nothing (or a chunked reply) still gets the
        # byte check, so the body cannot be grown without limit.
        read = _read_body_capped(_FakeResponse("a" * size), MAX_MCP_RESPONSE_BYTES)
        assert (read is None) == (size > MAX_MCP_RESPONSE_BYTES)


class TestIdempotentReapply:
    """A server's error text decides whether an op counts as a no-op re-apply."""

    @given(
        error=st.text(max_size=120),
        tool=st.text(max_size=20),
    )
    @settings(max_examples=300)
    def test_a_verdict_is_a_typed_bool(self, error: str, tool: str) -> None:
        """Never raises, always a real bool -- and a marker-less error is
        never idempotent, so this cannot pass on an always-True verdict
        (which would swallow real Ghidra failures as no-op re-applies)."""
        op = {"tool": tool, "args": {}} if tool else None
        verdict = is_idempotent_success(op, error)
        assert isinstance(verdict, bool)
        text = error.lower()
        if "already exists" not in text and "duplicate" not in text and "already has" not in text:
            assert verdict is False, (tool, error)

    @given(
        error=st.one_of(
            st.text(max_size=60),
            st.builds(
                lambda stem: f"{stem} already exists",
                st.sampled_from(["function", "label", "bookmark", ""]),
            ),
        ),
        tool=st.sampled_from(
            ["create-function", "create-label", "set-bookmark", "unknown-tool", ""]
        ),
        addr=st.one_of(st.none(), st.integers(min_value=0, max_value=0xFFFFF)),
    )
    @settings(max_examples=200)
    def test_a_true_verdict_names_this_op_or_its_address(
        self, error: str, tool: str, addr: int | None
    ) -> None:
        """A True must be earned, not the isinstance default.

        ``test_a_verdict_is_a_typed_bool`` passes even if the function
        returned True for every input, which would swallow real Ghidra
        failures as no-op re-applies.  Pin the two-way contract: a verdict
        is True only when the text carries an already-exists marker AND
        names this op (its noun/slug) or the op's own address, and never
        when it names a different address.  A bare marker with no op named
        and no address is a failure.
        """
        args = {} if addr is None else {"address": f"0x{addr:x}"}
        op = {"tool": tool, "args": args} if tool else None
        verdict = is_idempotent_success(op, error)
        assert isinstance(verdict, bool)
        text = error.lower()
        has_marker = "already exists" in text or "duplicate" in text or "already has" in text
        if not has_marker or op is None:
            assert verdict is False, (tool, error)
            return
        text_addrs = {int(a, 16) for a in re.findall(r"0x[0-9a-f]+", text)}
        if addr is not None and text_addrs and addr not in text_addrs:
            assert verdict is False, (tool, error, addr)
            return
        if verdict:
            assert (addr is not None and addr in text_addrs) or any(
                noun in text
                for noun in (tool, tool.replace("-", " "), tool.rsplit("-", maxsplit=1)[-1])
            ), (tool, error, addr)

    @pytest.mark.parametrize(
        ("tool", "error", "args"),
        [
            # Noun arm: server names the op's noun, no address needed.
            ("set-bookmark", "bookmark already exists", {}),
            # Address arm: numeric match despite zero-padding difference.
            ("create-function", "function already exists at 0x1000", {"address": "0x00001000"}),
            # Slug-named duplicate.
            ("create-label", "create-label: label already exists", {"address": "0x123"}),
        ],
    )
    def test_a_true_verdict_is_earned(self, tool: str, error: str, args: dict[str, str]) -> None:
        """Pinned positives: the property above only checks the True arm
        hypothetically (``if verdict``); these prove the True path is
        reachable and exact, so an always-False regression fails here."""
        assert is_idempotent_success({"tool": tool, "args": args}, error) is True

    def test_a_true_verdict_does_not_transfer_to_a_different_address(self) -> None:
        op = {"tool": "create-function", "args": {"address": "0x00001000"}}
        assert is_idempotent_success(op, "function already exists at 0x1000") is True
        assert is_idempotent_success(op, "function already exists at 0x2000") is False

    @given(error=st.text(alphabet="abcXYZ ", max_size=60))
    @settings(max_examples=200)
    def test_a_missing_op_or_tool_is_never_idempotent(self, error: str) -> None:
        assert not is_idempotent_success(None, error)
        assert not is_idempotent_success({"tool": "", "args": {}}, error)
        assert not is_idempotent_success({"args": {}}, error)

    @given(
        error=st.text(alphabet="already exists duplicate ", min_size=1, max_size=60),
        tool=st.sampled_from(["set-bookmark", "create-function", "x"]),
    )
    @settings(max_examples=100)
    def test_no_op_means_no_idempotent_claim(self, error: str, tool: str) -> None:
        """Without an op, or with an op that names no operation, the marker
        text alone is not enough to call anything a no-op re-apply."""
        assert not is_idempotent_success(None, error)
        assert not is_idempotent_success({"tool": "", "args": {}}, error)
        assert not is_idempotent_success({"args": {}}, error)
        # With an op present the marker alone still earns nothing: the text
        # must also name this op or its address (see the sibling contract
        # test), so a verdict here is pinned, not merely typed.
        verdict = is_idempotent_success({"tool": tool, "args": {}}, error)
        assert isinstance(verdict, bool)
        if verdict:
            text = error.lower()
            assert any(
                noun in text
                for noun in (tool, tool.replace("-", " "), tool.rsplit("-", maxsplit=1)[-1])
                if noun
            ), (tool, error)


class TestModelConstructors:
    """``from_dict`` reads a decoded payload of unknown shape."""

    @given(payload=_JSON_VALUE)
    @settings(max_examples=300)
    def test_json_rpc_response_from_any_json_value(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            # Non-objects never reach the constructor; the caller filters them.
            return
        response = JsonRpcResponse.from_dict(payload)
        assert response.jsonrpc == str(payload.get("jsonrpc") or "2.0"), payload
        assert response.jsonrpc != "None"
        raw_id = payload.get("id")
        assert response.id == (raw_id if isinstance(raw_id, (int, str)) else None), payload
        raw_result = payload.get("result")
        assert response.result == (raw_result if isinstance(raw_result, dict) else None), payload
        if payload.get("error") is not None:
            assert response.error is not None, payload
        else:
            assert response.error is None, payload

    @given(content=st.lists(_JSON_VALUE, max_size=4))
    @settings(max_examples=200)
    def test_tool_result_skips_non_object_content(self, content: list[Any]) -> None:
        result = McpToolResult.from_dict({"content": content, "isError": True})
        assert result.isError is True
        # A non-object content entry is dropped, not a crash; the result
        # stays an indexable list. Pin kept items exactly: empty stubs per
        # dict entry would pass isinstance/length checks yet lose the text.
        expected = [
            McpToolContent(type=str(d.get("type") or ""), text=str(d.get("text") or ""))
            for d in content
            if isinstance(d, dict)
        ]
        assert result.content == expected

    @given(
        payload=st.fixed_dictionaries(
            {},
            optional={"type": _JSON_VALUE, "text": _JSON_VALUE},
        )
    )
    @settings(max_examples=150)
    def test_content_from_dict_coerces_its_fields(self, payload: dict[str, Any]) -> None:
        # Exact coercion, not type-only: McpToolContent("", "") for every
        # payload passes isinstance/!= "None" while dropping real text.
        content = McpToolContent.from_dict(payload)
        assert content.type == str(payload.get("type") or "")
        assert content.text == str(payload.get("text") or "")
        # A JSON null is an absent field: null text must not decode as
        # "None" or the string ``null``. A literal "None" string keeps its text.
        if payload.get("type") != "None":
            assert content.type != "None"
        if payload.get("text") != "None":
            assert content.text != "None"


class TestJsonRpcErrorPresence:
    """A present-but-empty ``error`` member is still an error reply."""

    def test_empty_error_object_is_not_success(self) -> None:
        response = JsonRpcResponse.from_dict({"id": 1, "error": {}})
        assert response.error is not None
        assert response.error.code == -1
        assert response.error.message == "Unknown error"

    def test_missing_error_member_is_not_an_error(self) -> None:
        response = JsonRpcResponse.from_dict({"id": 1, "result": {"content": []}})
        assert response.error is None
