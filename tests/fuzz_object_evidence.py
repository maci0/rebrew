"""Atheris (libFuzzer) target: COFF object-evidence selection.

``rebrew.object_evidence.object_function`` parses an untrusted ``.obj``
(LIEF header, section table, symbol table, relocation table, string
table) to extract one function's bytes, its relocations, and any
compiler-literal payloads.  Arbitrary bytes must never raise anything
past the documented ``ValueError`` (refusals name the incomplete or
ambiguous evidence), and an accepted result must keep the invariants
callers rely on without re-checking: ``code`` is exactly the drawn
size, every relocation sits inside ``code`` with a named target, a
literal with no recorded error carries exactly its declared extent,
and the local-symbol map is file-local.

Same harness body and invariants as
``tests/test_property_object_evidence.py``, which Hypothesis drives
in CI; this file is the coverage-guided libFuzzer entry point for
local/OSSFuzz runs.  Pair assertion across the trust boundary:
re-parsing the same bytes is deterministic.

    uv run --frozen --group fuzz --group dev python tests/fuzz_object_evidence.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_object_evidence.py tests/fixtures/object_evidence -runs=1000

Seed corpus: tests/fixtures/object_evidence/* (small COFF objects built
with ``tests/bin_util.make_coff_obj``: a plain function, one with a
call relocation, one with a string-literal relocation).  The first two
bytes select the symbol and size: byte 0 indexes
``(_myfunc, _helper, _end, _boundary, _callee)``, byte 1 is the size
low byte (``size = byte1 % 32 + 1``); mutations land on the header,
section, symbol, and relocation spans the parser branches on.
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.object_evidence import object_function

_MAX_BYTES = 65536
_SYMBOLS = ("_myfunc", "_helper", "_end", "_boundary", "_callee")


def run_one_input(data: bytes) -> None:
    """Malformed objects refuse with ``ValueError`` only; accepted shape holds."""
    data = data[:_MAX_BYTES]
    if len(data) < 2:
        return
    symbol = _SYMBOLS[data[0] % len(_SYMBOLS)]
    size = data[1] % 32 + 1
    blob = data[2:]
    try:
        result = object_function(blob, symbol, size)
    except ValueError:
        return
    assert len(result.code) == size
    for reloc in result.relocs:
        assert 0 <= reloc.offset < size
        assert reloc.symbol
    for literal in result.literals:
        if not literal.error:
            assert literal.value
            assert literal.offset + len(literal.value) <= size
    for offset in result.local_symbols.values():
        assert 0 <= offset < size
    assert result.excluded_padding >= 0
    # Pair: deterministic on the same bytes.
    assert object_function(blob, symbol, size) == result


def main() -> None:
    """Run the Atheris/libFuzzer entry point."""
    run_main(run_one_input)


if __name__ == "__main__":
    main()
