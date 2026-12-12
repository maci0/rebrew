"""Atheris (libFuzzer) target: MSVC struct layout from untrusted C text.

``rebrew.c_syntax.types.parse_structs`` / ``type_size`` lay out
``typedef struct {...} Name;`` definitions parsed from decompiler / LLM
C text, which is untrusted in the same way a downloaded binary is: the
field types, array bounds, declarator shapes, and ``#pragma pack``
directives are all attacker controlled, and layouts are built to a
fixed point over struct dependencies.  A forged bound must not yield a
negative or overflowing size, an unknown field must truncate the
parseable prefix rather than overlap the next field, and an embedding
cycle must terminate incomplete.  Arbitrary bytes must surface only as
a shaped ``{name: StructDef}`` map -- never raise -- and every accepted
layout must keep the geometry callers rely on without re-checking:
field offsets non-negative, non-decreasing and inside the struct,
sizes inside the 32-bit object cap, ``complete`` layouts tiling their
fields exactly, and re-parsing (packed and unpacked) deterministic.

Same harness body and invariants as ``tests/test_property_struct_types.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_struct_types.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_struct_types.py tests/fixtures/struct_types -runs=1000

Seed corpus: ``tests/fixtures/struct_types/*.c`` (real committed shapes
-- scalar/array/pointer fields, pack pragmas, nested and self-embedding
structs, hostile bounds -- never production traffic).  The first byte
selects the surface: ``P`` packed layout, anything else unpacked.
Bytes are decoded lossily, exactly as callers read a source file.
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.c_syntax.types import StructDef, parse_structs, type_size

_MAX_BYTES = 65536
_MAX_OBJECT_BYTES = 0xFFFFFFFF


def _assert_struct_map(structs: dict[str, StructDef]) -> None:
    for name, sdef in structs.items():
        assert isinstance(name, str) and name, name
        assert isinstance(sdef, StructDef)
        assert sdef.name == name
        assert isinstance(sdef.size, int) and not isinstance(sdef.size, bool)
        assert 0 <= sdef.size <= _MAX_OBJECT_BYTES
        assert isinstance(sdef.complete, bool)
        assert isinstance(sdef.alignment, int) and 1 <= sdef.alignment <= 16
        prev_offset = -1
        prev_end = 0
        for field_name, spelling, offset in sdef.fields:
            assert isinstance(field_name, str) and field_name
            assert isinstance(spelling, str) and spelling
            assert "\x00" not in field_name and "\x00" not in spelling
            assert isinstance(offset, int) and not isinstance(offset, bool)
            assert 0 <= offset <= sdef.size, (name, field_name, offset, sdef.size)
            assert offset >= prev_offset, (name, field_name, offset, prev_offset)
            # A field's extent, when its size is known, stays inside the
            # struct: no field may claim bytes past the padded size.
            size = type_size(spelling, structs)
            if size is not None:
                assert offset + size <= sdef.size or not sdef.complete, (
                    name,
                    field_name,
                    offset,
                    size,
                    sdef.size,
                )
                if sdef.complete:
                    assert offset >= prev_end, (name, field_name, offset, prev_end)
                    prev_end = offset + size
            prev_offset = offset
        if sdef.complete and sdef.fields:
            assert sdef.size >= prev_end


def _shape(
    structs: dict[str, StructDef],
) -> tuple[tuple[str, int, bool, int, tuple[tuple[str, str, int], ...]], ...]:
    return tuple(
        (name, sdef.size, sdef.complete, sdef.alignment, tuple(sdef.fields))
        for name, sdef in sorted(structs.items())
    )


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    packed = data[:1] == b"P"
    body = data[1:] if packed or data[:1] == b"U" else data
    text = body.decode("utf-8", "replace")

    structs = parse_structs(text, packed=packed)
    _assert_struct_map(structs)
    # Pair: re-parsing identical text is deterministic, in both modes.
    assert _shape(parse_structs(text, packed=packed)) == _shape(structs)
    other = parse_structs(text, packed=not packed)
    _assert_struct_map(other)
    assert _shape(parse_structs(text, packed=not packed)) == _shape(other)

    # type_size surface: a spelling sizes to None or a bounded
    # non-negative int, deterministically, and never raises.
    for spelling in (
        "int",
        "char[4]",
        "void *",
        "char[-2]",
        "struct Missing",
        "",
        spelling_of(text),
    ):
        sized = type_size(spelling, structs)
        assert sized is None or (isinstance(sized, int) and 0 <= sized <= _MAX_OBJECT_BYTES)
        assert type_size(spelling, structs) == sized
    assert type_size("void *", structs, pointer_width=0) is None
    assert type_size("int *", structs, pointer_width=-4) is None


def spelling_of(text: str) -> str:
    """First field-shaped token of *text*, or empty: a drawn spelling."""
    for token in text.replace(";", " ").split():
        if "[" in token or token in ("int", "char", "void"):
            return token.rstrip("[]0123456789;") or token
    return "int[3]"


def TestOneInput(data: bytes) -> None:
    """Accepted layouts are self-consistent; nothing raises."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
