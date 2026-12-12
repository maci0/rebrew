"""Atheris (libFuzzer) target: ops reply schema validator.

``rebrew.ops.replies.reply_schema_error`` decodes an emitted reply and
walks it against the published dispatch schema; ``dispatch`` turns its
return value into the refusal for a reply outside the schema. Its
contract: malformed JSON, an unknown op name, or nesting too deep to
walk answer as a violation string, never an exception -- a decode
failure escaping here would crash the refusal path it feeds.

Same harness body and invariants as ``tests/test_fuzz_reply_schema.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs). The first byte selects the op, the
rest is the reply bytes handed to the validator.

    uv run --frozen --group fuzz --group dev python tests/fuzz_reply_schema.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_reply_schema.py tests/fixtures/reply_schema -runs=1000

Seed corpus: ``tests/fixtures/reply_schema/*`` (committed real reply
shapes and hostile mutations, never production traffic).
"""

from __future__ import annotations

import json

from fuzz_harness import run_main

from rebrew.ops.replies import _response_schemas, reply_schema_error

_MAX_INPUT = 65536

#: Ops the selector can name, plus one unknown name and the empty name.


def _op_names() -> tuple[str, ...]:
    return tuple(sorted(_response_schemas())) + ("rebrew.bogus", "")


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    Pair assertions across the trust boundary: a violation is stable
    (the same bytes read back give the same string), a ``None`` verdict
    means the bytes decode to a value the independent ``json`` parser
    also accepts, and bytes no JSON parser accepts never claim ``None``.
    """
    if len(data) > _MAX_INPUT:
        return
    if not data:
        data = b"\x00{}"
    names = _op_names()
    name = names[data[0] % len(names)]
    reply = data[1:] if len(data) > 1 else b""
    # No exception may escape: any DecodeError/KeyError/RecursionError
    # leaking past the documented ``str | None`` is the bug.
    verdict = reply_schema_error(name, reply)
    assert verdict is None or isinstance(verdict, str)
    assert reply_schema_error(name, reply) == verdict
    try:
        json.loads(reply)
    except ValueError, RecursionError:
        # Undecodable bytes cannot be a conforming reply for any op.
        assert verdict is not None, (name, reply[:200])
        return
    if verdict is None:
        # Pair: every op claims only replies that decode (checked above).
        assert name in _response_schemas()
    # Pair: the empty reply is malformed for every name, known or not.
    assert reply_schema_error(name, b"") is not None
    assert reply_schema_error("rebrew.bogus", reply) is not None


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
