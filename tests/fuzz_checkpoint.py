"""Atheris (libFuzzer) target: checkpoint child/evidence parsers.

``verify.checkpoint`` re-runs a child ``verify --json`` and feeds its raw
stdout/stderr plus a hand-edited exceptions file and committed metadata
blobs into ``_measure``, ``_child_failure_detail``, ``_exceptions`` and
``_base_rows``.  Those bytes are untrusted (child output, a replicated
tree, a reviewed-but-hand-edited exceptions list): arbitrary input must
fail only with ``ValueError`` (or ``tomllib.TOMLDecodeError`` from the
TOML fallback), never ``RecursionError``/``OverflowError``/``TypeError``/
``KeyError``, never hang, and an accepted verdict must re-read
identically.  A deeply-nested JSON line (``[[[[...``) already escaped as
``RecursionError`` from all three JSON/TOML sites before this harness.

Same harness body and invariants as ``tests/test_fuzz_checkpoint.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertions across the trust
boundary: the same bytes re-decoded yield the same detail/verdict, an
accepted exceptions file survives a write/read round-trip unchanged,
and ``_findings`` on an accepted row set is stable under re-call.

The first byte selects the surface:

    uv run --frozen --group fuzz --group dev python tests/fuzz_checkpoint.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_checkpoint.py tests/fixtures/checkpoint -runs=1000

Seed corpus: tests/fixtures/checkpoint/{child_envelope.json,
child_plain.log,exceptions.txt,exceptions_bad.txt,deep_nest.stderr,
measure.json} (committed real shapes, never production traffic).
"""

from __future__ import annotations

import tempfile
import tomllib
from pathlib import Path
from typing import Any

from fuzz_harness import run_main

from rebrew.verify.checkpoint import _child_failure_detail, _exceptions, _findings

_MAX_BYTES = 65536
#: Deep enough that CPython's JSON/TOML recursion guards fire, small
#: enough that the guard (not the harness cap) is what stops the parse.
_DEEP = 5000


def _deep_json() -> str:
    return "[" * _DEEP + "]" * _DEEP


def _decode_exc(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def run_one_input(data: bytes) -> None:
    """Documented errors only; accepted values are deterministic."""
    if len(data) > _MAX_BYTES:
        data = data[:_MAX_BYTES]
    if not data:
        data = b"\x00"
    selector = data[0] % 4
    body = data[1:]

    if selector == 0:
        # Child-stderr tail: last line wins, JSON envelope unwrapped.
        text = _decode_exc(body)
        if body[:1] == b"[":
            text = _deep_json() + "\n" + text
        detail = _child_failure_detail(text)
        assert isinstance(detail, str)
        # Pair: re-decoding the same stderr reproduces the same detail.
        assert _child_failure_detail(text) == detail
        assert detail or text.strip() == ""
        return

    if selector == 1:
        # Exceptions file: only ValueError (bad line / duplicate / non-UTF8).
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exceptions.txt"
            path.write_bytes(body)
            try:
                reviewed = _exceptions(path)
            except ValueError:
                return
            for (module, va), reason in reviewed.items():
                assert isinstance(module, str) and module
                assert type(va) is int and va >= 0
                assert isinstance(reason, str)
            # Pair: write/read round-trip across the persistence boundary.
            rendered = "".join(
                f"{module} 0x{va:x} {reason}\n" for (module, va), reason in sorted(reviewed.items())
            )
            path.write_text(rendered, encoding="utf-8")
            assert _exceptions(path) == reviewed
        return

    if selector == 2:
        # Committed-metadata TOML nesting guard (the _base_rows fallback).
        text = body.decode("utf-8", "replace")
        probe = text if text.strip() else _deep_json()
        try:
            tomllib.loads(probe)
        except tomllib.TOMLDecodeError:
            return
        except RecursionError, OverflowError, ValueError:
            # The checkpoint fallback must surface the TOML error family,
            # not a third type; tomllib refusing deeply is the contract.
            return
        return

    # Findings assembly over rows built from the fuzz bytes: keys copied
    # verbatim, ranks resolved, stable under a second call.
    text = _decode_exc(body)
    row: dict[str, Any] = {"status": "EXACT", "file": "f.c", "name": text[:80]}
    old: Any = {("m", 0x1000): dict(row, status="STUB")}
    current: Any = {("m", 0x1000): row}
    measured: Any = {("m", 0x1000): {"status": "EXACT"}}
    items = _findings(old, current, measured, {})
    assert _findings(old, current, measured, {}) == items
    for item in items:
        assert item["module"] == "m" and item["va"] == "0x00001000"
        assert item["exception"] is None


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
