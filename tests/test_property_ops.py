"""Property-based fuzz tests for the ops worker's request decoder.

``rebrew.ops.dispatch`` takes JSON from ``rebrew ops call <op>`` on stdin
or ``POST /<op>`` over HTTP. It passes the decoded object to
``parse_request``, which checks the request dataclass's field types.
Malformed bodies must produce a structured refusal with status 400 or 413.
A valid request must decode to the same field values.

The harnesses draw raw request bodies, arbitrary JSON payloads, and
structure-aware requests for one simple and one nested request class, and assert:

* ``dispatch`` on an unconfigured worker returns a JSON object and a status.
  A refusal has the shared ``{"error", "detail", "status"}`` shape;
* no request class raises anything but ``OpsError`` from ``parse_request``
  on arbitrary JSON values, and every accepted value round-trips through
  ``dataclasses.asdict``-style field equality;
* base64 ``bytes`` fields that are declared reject non-strings and invalid
  base64, and accept only decodable strings.
"""

from __future__ import annotations

import base64
import json
from dataclasses import fields
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.ops import (
    OPS,
    DisassembleBytesRequest,
    DisassembleRequest,
    OperandLocationsRequest,
    OpsError,
    WorkerConfig,
    dispatch,
    has_lone_surrogate,
    parse_request,
)

_MAX_EXAMPLES = 100

_JSON_SCALAR = (
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=True, allow_infinity=True)
    | st.text(max_size=24)
)
_JSON_VALUE = st.recursive(
    _JSON_SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=8), children, max_size=3),
    ),
    max_leaves=12,
)

#: Request classes for decoder tests. ``DisassembleBytesRequest.code``
#: exercises the base64 arm of ``_decode``.
_SIMPLE_REQUESTS = (DisassembleRequest, DisassembleBytesRequest)

#: Every wire op's request class: the Atheris harness in
#: tests/fuzz_ops.py covers the same set coverage-guided; Hypothesis
#: drives it in CI. ``_SIMPLE_REQUESTS`` above stays the scalar-only
#: subset whose accepted fields can be checked for exact type equality.
_ALL_REQUESTS = sorted({op.request for op in OPS.values()}, key=lambda cls: cls.__name__)

_OPS = (
    "rebrew.disassemble",
    "rebrew.disassemble_bytes",
    "rebrew.address",
    "rebrew.decompile",
    "rebrew.structs",
    "rebrew.splat_parse",
    "rebrew.data_set",
    "rebrew.fingerprint",
    "rebrew.nope",
)


class TestDispatchNeverCrashes:
    @given(st.sampled_from(_OPS), st.binary(max_size=512))
    @settings(max_examples=_MAX_EXAMPLES)
    def test_raw_body_never_raises(self, op: str, body: bytes) -> None:
        status, reply = dispatch(WorkerConfig(), op, body)
        assert isinstance(status, int)
        decoded = json.loads(reply)
        assert isinstance(decoded, dict)
        if status != 200:
            assert set(decoded) == {"error", "detail", "status"}
            assert decoded["status"] == status


class TestParseRequestNeverCrashes:
    @given(st.sampled_from(_SIMPLE_REQUESTS), _JSON_VALUE)
    @settings(max_examples=_MAX_EXAMPLES)
    def test_arbitrary_json_only_raises_ops_error(self, cls: type[Any], raw: Any) -> None:
        try:
            value = parse_request(cls, raw)
        except OpsError:
            return
        # An accepted value is a detached instance of the request class, and
        # every present field equals the decoded input. A type-only check
        # would pass if ``code`` stayed the base64 string or ``va`` was
        # replaced by a default.
        assert isinstance(value, cls)
        _assert_decoded_fields(cls, raw, value)

    @given(
        st.dictionaries(
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", max_size=16),
            _JSON_VALUE,
            max_size=6,
        )
    )
    @settings(max_examples=_MAX_EXAMPLES)
    def test_dict_payloads_never_crash(self, raw: dict[str, Any]) -> None:
        for cls in _SIMPLE_REQUESTS:
            try:
                value = parse_request(cls, raw)
            except OpsError:
                continue
            assert isinstance(value, cls)
            # Accepted fields must be the decoded form, never raw JSON values
            # leaked through (e.g. a str standing in for a bytes field).
            _assert_decoded_fields(cls, raw, value)
            if cls is DisassembleBytesRequest:
                assert isinstance(value.code, bytes)
                assert isinstance(value.va, int) and isinstance(value.arch, str)


def _assert_decoded_fields(cls: type[Any], raw: dict[str, Any], value: Any) -> None:
    """Each supplied field equals what ``_decode`` must produce from it."""
    for spec in fields(cls):
        if spec.name not in raw:
            continue
        got = getattr(value, spec.name)
        incoming = raw[spec.name]
        if spec.type is bytes or spec.name == "code":
            assert isinstance(incoming, str)
            assert got == base64.b64decode(incoming, validate=True)
        else:
            assert got == incoming
            assert type(got) is type(incoming)


class TestBytesField:
    @given(st.text(max_size=32))
    @settings(max_examples=_MAX_EXAMPLES)
    def test_bytes_field_accepts_only_base64_strings(self, code: str) -> None:
        import base64

        raw = {"code": code, "va": 0, "arch": ""}
        try:
            value = parse_request(DisassembleBytesRequest, raw)
        except OpsError:
            try:
                base64.b64decode(code, validate=True)
            except Exception:
                return
            raise AssertionError(f"{code!r} is valid base64 but was refused") from None
        assert value.code == base64.b64decode(code, validate=True)

    @given(_JSON_SCALAR)
    @settings(max_examples=_MAX_EXAMPLES)
    def test_bytes_field_rejects_non_strings(self, code: Any) -> None:
        if isinstance(code, str):
            return
        raw = {"code": code, "va": 0, "arch": ""}
        with pytest.raises(OpsError):
            parse_request(DisassembleBytesRequest, raw)


_ARCHES = st.sampled_from(
    [
        "",
        "x86_32",
        "x86_16",
        "x86_64",
        "arm32",
        "arm64",
        "mips32",
        "mips64",
        "ppc32",
        "ppc64",
        "sh2",
        "xtensa",
        "bogus",
        "MIPS32",
    ]
)


class TestDisassembleBytesExecution:
    """Fuzz handler behind ``rebrew.disassemble_bytes``: raw code bytes via
    NASM (x86_32) or capstone (other arch) listing arms.

    Prior tests fuzzed only the request decoder; handler itself —
    ``disassemble_to_nasm``/``disasm_insns`` on attacker bytes plus arch
    dispatch — had no property harness.  Assertions pin valid output
    shape so logic bugs (wrong va, invented instructions) fail fuzzer.
    """

    @given(st.binary(max_size=256), st.integers(min_value=0, max_value=0xFFFFFFFF), _ARCHES)
    @settings(max_examples=150, deadline=None)
    def test_disassemble_bytes_never_crashes(self, code: bytes, va: int, arch: str) -> None:
        import base64

        body = json.dumps(
            {"code": base64.b64encode(code).decode(), "va": va, "arch": arch}
        ).encode()
        status, reply = dispatch(WorkerConfig(), "rebrew.disassemble_bytes", body)
        assert isinstance(status, int)
        decoded = json.loads(reply)
        if status == 200:
            assert set(decoded) == {"text", "renderer"}
            assert isinstance(decoded["text"], str)
        else:
            assert set(decoded) == {"error", "detail", "status"}
            assert decoded["status"] == status
            assert status in (400, 413, 500)

    @given(st.binary(max_size=128), st.integers(min_value=0, max_value=0xFFFFFFFF))
    @settings(max_examples=100, deadline=None)
    def test_nasm_listing_covers_input_bytes(self, code: bytes, va: int) -> None:
        from rebrew.ops import disassemble_bytes

        result = disassemble_bytes(
            WorkerConfig(), DisassembleBytesRequest(code=code, va=va, arch="")
        )
        text = result["text"]
        assert isinstance(text, str)
        assert f"org 0x{va:08x}" in text.lower()
        if code:
            # Instructions are annotated with their bytes (`; VA  hex`) and a
            # trailing undecodable tail becomes ``db 0x.., ..`` lines, so every
            # input byte appears in the listing in order.  Rebuild it and
            # require equality: a listing truncated after byte 0 passes a
            # first-byte substring check but fails here.
            listed: list[int] = []
            for line in text.lower().splitlines():
                body = line.split(";", 1)[0].strip()
                if body.startswith("db "):
                    listed.extend(
                        int(tok.removeprefix("0x"), 16)
                        for tok in body[3:].replace(",", " ").split()
                    )
                    continue
                comment = line.rpartition(";")[2].strip()
                parts = comment.split()
                if (
                    len(parts) == 2
                    and all(ch in "0123456789abcdef" for ch in parts[0])
                    and len(parts[1]) % 2 == 0
                    and all(ch in "0123456789abcdef" for ch in parts[1])
                ):
                    listed.extend(bytes.fromhex(parts[1]))
            assert bytes(listed) == code, text

    @given(st.binary(max_size=128), st.integers(min_value=0, max_value=0xFFFFFFFF))
    @settings(max_examples=100, deadline=None)
    def test_capstone_listing_insns_stay_in_range(self, code: bytes, va: int) -> None:
        from rebrew.binary.analysis import disasm_insns
        from rebrew.ops import capstone_for

        for arch in ("arm32", "arm64", "mips32", "ppc32", "x86_64"):
            cs_arch, cs_mode = capstone_for(arch)
            insns = disasm_insns(code, va, cs_arch, cs_mode)
            cursor = va
            for insn in insns:
                assert insn.va == cursor
                assert insn.size >= 1
                assert cursor + insn.size <= va + len(code)
                assert insn.raw == code[cursor - va : cursor - va + insn.size]
                assert isinstance(insn.mnemonic, str) and insn.mnemonic
                cursor += insn.size

    def test_capstone_listing_decodes_known_bytes_per_arch(self) -> None:
        """Anchor: a decoder returning ``[]`` for every input passes the
        property above vacuously (its asserts live inside the loop), so
        pin one known-valid instruction per arch to its exact decode."""
        from rebrew.binary.analysis import disasm_insns
        from rebrew.ops import capstone_for

        known = {
            "arm32": (bytes.fromhex("0000a0e3"), "mov"),
            "arm64": (bytes.fromhex("000080d2"), "mov"),
            "mips32": (bytes.fromhex("00000000"), "nop"),
            "ppc32": (bytes.fromhex("60000000"), "nop"),
            "x86_64": (b"\x55", "push"),
        }
        for arch, (code, mnemonic) in known.items():
            cs_arch, cs_mode = capstone_for(arch)
            insns = disasm_insns(code, 0x1000, cs_arch, cs_mode)
            assert len(insns) == 1, (arch, insns)
            assert insns[0].va == 0x1000
            assert insns[0].raw == code
            assert insns[0].mnemonic == mnemonic


class TestNestedRequest:
    @given(_JSON_VALUE)
    @settings(max_examples=_MAX_EXAMPLES)
    def test_operand_locations_never_crashes(self, raw: Any) -> None:
        try:
            value = parse_request(OperandLocationsRequest, raw)
        except OpsError:
            return
        assert isinstance(value, OperandLocationsRequest)
        # Every function entry decodes to an int pair.
        for fn in value.functions:
            assert isinstance(fn.va, int) and isinstance(fn.size, int)


class TestAllRequestClasses:
    """Every op's decoder, not just the simple/nested exemplars.

    Reports and the retained-source mutation carry nested coverage
    envelopes, ``Attribution`` unions and a ``Literal`` context mode
    that msgspec strict mode must refuse cleanly; a type-only check
    would pass if an accepted value silently substituted a default.
    Pair assertion: scalar fields of an accepted value equal the wire
    values exactly (base64 decoded for ``bytes``), and int fields stay
    inside the signed 64-bit wire range ``_check_json_value`` enforces.
    """

    @given(st.sampled_from(_ALL_REQUESTS), _JSON_VALUE)
    @settings(max_examples=_MAX_EXAMPLES)
    def test_arbitrary_json_only_raises_ops_error(self, cls: type[Any], raw: Any) -> None:
        try:
            value = parse_request(cls, raw)
        except OpsError:
            return
        assert isinstance(value, cls)
        if type(raw) is not dict:
            return
        for spec in fields(cls):
            if spec.name not in raw:
                continue
            got = getattr(value, spec.name)
            incoming = raw[spec.name]
            if spec.type is bytes or spec.name == "code":
                assert isinstance(incoming, str)
                assert got == base64.b64decode(incoming, validate=True)
            elif isinstance(incoming, bool):
                assert got is incoming
            elif isinstance(incoming, (str, int)):
                assert type(got) is type(incoming)
                assert got == incoming
                if isinstance(got, int):
                    assert -(1 << 63) <= got < (1 << 63)

    @given(st.sampled_from(_ALL_REQUESTS))
    @settings(max_examples=_MAX_EXAMPLES)
    def test_empty_object_never_crashes(self, cls: type[Any]) -> None:
        # `{}` is missing every required field, so the only classes that
        # may decode are all-default ones (ReleaseRequest,
        # VocabularyRequest today). A class with a required field that
        # silently accepted `{}` (defaulting it) would pass the bare
        # isinstance check; pin the refusal to name a missing field.
        try:
            value = parse_request(cls, {})
        except OpsError as exc:
            assert "missing" in str(exc), (cls.__name__, exc)
            return
        assert isinstance(value, cls)
        # All-default classes: every field has a default, so `{}` is a
        # complete request. Any required-field class reaching here is a bug.
        import dataclasses

        assert all(
            f.default is not dataclasses.MISSING or f.default_factory is not dataclasses.MISSING
            for f in fields(cls)
        ), cls.__name__


@settings(max_examples=500, deadline=None)
@given(
    st.text(
        alphabet=st.characters(exclude_categories=()) | st.sampled_from("\ud800\udfffa\xe9"),
        max_size=64,
    )
)
def test_the_surrogate_check_answers_the_per_character_scan(value: str) -> None:
    """The codec check against its scalar twin, one comparison per character."""
    assert has_lone_surrogate(value) is any(0xD800 <= ord(char) <= 0xDFFF for char in value)
