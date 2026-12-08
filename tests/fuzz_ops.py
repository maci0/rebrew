"""Atheris (libFuzzer) target: ops wire decoder (``parse_request`` + ``dispatch``).

``dispatch`` is the trust boundary for every ops call: the body arrives
from ``rebrew ops call`` stdin or ``POST /<op>`` over HTTP, is decoded
with duplicate-key rejection, and must either answer or refuse with a
structured ``OpsError`` -- never raise. ``parse_request`` alone is the
second surface: it must refuse every non-object / unknown-field /
wrong-type / out-of-range value with ``OpsError`` and accept only
values that decode to the declared dataclass fields.

Same harness body and invariants as tests/test_property_ops.py
(Hypothesis drives it in CI with structure-aware strategies; this file
is the coverage-guided libFuzzer entry point for local/OSSFuzz runs).
The Hypothesis harness previously covered only DisassembleRequest,
DisassembleBytesRequest and OperandLocationsRequest; this target
covers every request class in ``OPS`` the same way.

    uv run --frozen --group fuzz --group dev python tests/fuzz_ops.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ops.py tests/fixtures/ops_wire -runs=1000

Seed corpus: tests/fixtures/ops_wire/*.json (real committed shapes --
one valid body per request flavour plus an invalid one -- never
production traffic).
"""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.ops import OPS, OpsError, WorkerConfig, dispatch, parse_request
from rebrew.ops.named_snapshot import unique_json_object

_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


def _assert_decoded_fields(cls: type, raw: Any, value: Any) -> None:
    """Every supplied primitive field survives decoding unchanged.

    Pair assertion across the trust boundary: the instance
    ``parse_request`` hands the handler must carry exactly the values
    the wire sent (with base64 decoded for ``bytes`` fields), never a
    leaked raw JSON value or a substituted default. Nested dataclass
    and list fields are checked for shape only, since msgspec applies
    its own coercions there (tuples, nested instances).
    """
    assert isinstance(value, cls)
    assert is_dataclass(value)
    assert is_dataclass(value)
    assert type(raw) is dict
    for spec in fields(cast("type[Any]", cls)):
        if spec.name not in raw:
            continue
        got = getattr(value, spec.name)
        incoming = raw[spec.name]
        if spec.type is bytes:
            assert isinstance(incoming, str)
            assert got == base64.b64decode(incoming, validate=True)
        elif isinstance(incoming, bool):
            assert got is incoming
        elif isinstance(incoming, (str, int)):
            # msgspec strict mode: int fields stay int, str fields stay str.
            assert type(got) is type(incoming), (spec.name, got, incoming)
            assert got == incoming


def TestOneInput(data: bytes) -> None:
    """The decoder must fail only with ``OpsError``; ``dispatch`` must
    never raise and must answer with JSON of the documented shape.

    The first byte selects the op, so one corpus exercises every wire
    op in turn rather than only the simple request classes."""
    if not data:
        return
    # Select op deterministically from the first byte; body is the rest
    # (falling back to the whole input when it is a single byte).
    names = sorted(OPS)
    op_name = names[data[0] % len(names)]
    body = data[1:] if len(data) > 1 else data
    op = OPS[op_name]
    cls = op.request

    # dispatch surface: raw bytes in, JSON reply out, never raises.
    # The unconfigured worker refuses project ops before touching the
    # filesystem for most shapes; any status is acceptable here, the
    # invariant is the reply shape.
    status, reply = dispatch(WorkerConfig(), op_name, body)
    assert isinstance(status, int)
    assert isinstance(reply, bytes)
    decoded = json.loads(reply.decode("utf-8"))
    assert isinstance(decoded, dict)
    if status != 200:
        assert "error" in decoded and "detail" in decoded and "status" in decoded
        assert decoded["status"] == status

    # parse_request surface: JSON-decoded input (duplicate keys refused
    # exactly as _run_op decodes) must raise only OpsError, and any
    # accepted value must round-trip its supplied primitive fields.
    if len(body) > 65536:
        return
    try:
        raw = json.loads(body, object_pairs_hook=unique_json_object)
    except ValueError, RecursionError, UnicodeDecodeError:
        return
    try:
        value: Any = parse_request(cls, raw)
    except OpsError:
        return
    except RecursionError:
        raise AssertionError("parse_request leaked RecursionError") from None
    assert isinstance(value, cls)
    if type(raw) is dict:
        _assert_decoded_fields(cls, raw, value)
        # Int fields never escape the signed 64-bit wire range.
        for spec in fields(value):
            got = getattr(value, spec.name)
            if isinstance(got, int) and not isinstance(got, bool):
                assert _INT64_MIN <= got <= _INT64_MAX
    # Nested shape: list-of-dataclass fields hold dataclass instances.
    for spec in fields(value):
        got = getattr(value, spec.name)
        if isinstance(got, list) and got and is_dataclass(got[0]):
            assert all(is_dataclass(item) for item in got)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
