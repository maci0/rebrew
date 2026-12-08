"""Property-based fuzzing for the C-source parsers (``rebrew.c_syntax.parser``,
``rebrew.c_syntax.struct_parser``).

Both modules read hand-written or machine-written (decompiler / LLM) C source,
which is untrusted input in the same way a downloaded binary is: arbitrary
bytes, no guarantee a declarator or struct body is terminated.  The harnesses
below build translation units out of declarations, function definitions,
struct/union/enum bodies and raw byte noise — the shapes these parsers branch
on — plus an arbitrary-byte strategy, and assert the shape invariants every
caller relies on:

* every ``ExternVar`` carries a non-empty name, and every ``array_suffix`` is
  empty or a run of balanced ``[...]`` spans.  ``data_scan`` and
  ``binsync.export`` paste ``type_str`` into a generated header and persist its
  size, so a suffix with a dangling ``[`` renders a header no compiler reads.
  Regression: tree-sitter's zero-width ``]`` recovery on a truncated declarator
  (``extern int a[;``) used to yield ``array_suffix="["``, leaving the reported
  type unbalanced;
* the reported ``type_str`` keeps its ``[``/``]`` pairs balanced, so
  ``estimate_type_size`` counts whole dimensions rather than a partial one;
* every definition ``struct_parser`` hands to Ghidra's ``parse-c-structure``
  has balanced braces and no NUL (the plugin truncates its payload at a NUL);
* no parser raises on arbitrary bytes — a malformed declaration is skipped.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
lazy from types import ModuleType

from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.c_syntax.parser import (
    ExternVar,
    find_extern_variables,
    mask_msvc_syntax,
    protected_spans,
)
from rebrew.c_syntax.struct_parser import (
    extract_enums_from_file,
    extract_structs_from_file,
    extract_type_definitions,
)

_EXTRACTORS = (extract_structs_from_file, extract_type_definitions, extract_enums_from_file)

_IDENT = st.sampled_from(["a", "b", "g_x", "Foo", "_t", "x1", "é", "struct", "__declspec"])
_TYPE = st.sampled_from(
    ["int", "char *", "unsigned long", "struct S", "enum E", "MyType", "const char *", "void"]
)
#: Bracket forms that reach the array-suffix extractor, including the truncated
#: ones that must not produce a dangling ``[`` suffix.
_ARRAY = st.lists(
    st.sampled_from(
        [
            "[4]",
            "[]",
            "[0]",
            "[0x10]",
            "[a+b]",
            "[",
            "]",
            "[]]",
            "[1][2]",
            "[999999999]",
            "[*]",
            "[ ]",
        ]
    ),
    max_size=3,
).map(lambda parts: "".join(parts))
_DECL = st.builds(lambda t, n, a: f"extern {t} {n}{a};", _TYPE, _IDENT, _ARRAY)
_FUNCTION = st.builds(
    lambda t, n, params: f"{t} __cdecl {n}({params}) {{ return 0; }}",
    _TYPE,
    _IDENT,
    st.lists(_TYPE, max_size=3).map(", ".join),
)
_MEMBER = st.sampled_from(
    ["int x;", "char *p;", "struct { int y; } n;", "};", "{", "unsigned a, b;", "enum { A } e;"]
)
_BODY = st.builds(
    lambda kind, members: f"typedef {kind} {{ {' '.join(members)} }} Alias{kind};",
    st.sampled_from(["struct", "union", "enum"]),
    st.lists(_MEMBER, max_size=6),
)
_NOISE = st.binary(max_size=64).map(lambda b: b.decode("utf-8", "replace"))
_UNIT = st.lists(st.one_of(_DECL, _FUNCTION, _BODY, _NOISE), max_size=5).map("\n".join)


def _assert_well_formed(var: ExternVar, source: str) -> None:
    """Every bracket ``_extract_array_suffix`` reported is a closed span."""
    suffix = var.array_suffix
    assert suffix == "" or (suffix.startswith("[") and suffix.endswith("]")), (source, var)
    assert suffix.count("[") == suffix.count("]"), (source, var)
    assert var.type_str.count("[") == var.type_str.count("]"), (source, var)
    assert var.name and var.name.strip() == var.name, (source, var)


@settings(max_examples=200, deadline=None)
@given(_UNIT, st.booleans())
def test_find_extern_variables_yields_balanced_declarations(  # type: ignore[misc]
    source: str, include_definitions: bool
) -> None:
    """No ``ExternVar`` carries an unbalanced bracket run, whatever the source."""
    for var in find_extern_variables(source, include_definitions=include_definitions):
        _assert_well_formed(var, source)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=128))
def test_find_extern_variables_survives_arbitrary_bytes(blob: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes are a declaration to skip, never a crash."""
    source = blob.decode("utf-8", "replace")
    for var in find_extern_variables(source, include_definitions=True):
        _assert_well_formed(var, source)


@settings(max_examples=100, deadline=None)
@given(_UNIT)
def test_struct_definitions_are_gherkin_ready(source: str) -> None:  # type: ignore[misc]
    """Every definition handed to Ghidra is a balanced, NUL-free C fragment."""
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "unit.c"
        path.write_bytes(source.encode("utf-8", "surrogateescape"))
        for extract in _EXTRACTORS:
            for definition in extract(path):
                assert definition.count("{") == definition.count("}"), (source, definition)
                assert "\0" not in definition, (source, definition)
        # Non-vacuity: a generated unit may carry no definition at all,
        # leaving the loops above vacuous. Planted definitions must be
        # extracted verbatim by every extractor that owns their kind.
        planted = Path(td) / "planted.c"
        planted.write_text(
            "typedef struct { int x; } Alias;\nstruct S { int y; };\nenum E { A };\n",
            encoding="utf-8",
        )
        assert sorted(extract_structs_from_file(planted)) == [
            "struct S { int y; };",
            "typedef struct { int x; } Alias;",
        ]
        assert list(extract_enums_from_file(planted)) == ["enum E { A };"]


@settings(max_examples=100, deadline=None)
@given(_UNIT)
def test_protected_spans_are_ordered_and_bounded(source: str) -> None:  # type: ignore[misc]
    """``protected_spans`` returns sorted, non-overlapping spans inside the text."""
    raw = source.encode("utf-8", "surrogateescape")
    spans = protected_spans(source)
    assert all(0 <= start <= end <= len(raw) for start, end in spans)
    assert spans == sorted(spans)
    assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))


_ASM_NOISE = st.sampled_from(
    ["__asm { mov eax, a }", "_asm mov eax, b\n", "__asm {", "}", "int __cdecl", "/* __asm */"]
)


@settings(max_examples=100, deadline=None)
@given(st.lists(st.one_of(_UNIT, _ASM_NOISE), max_size=6).map("\n".join))
def test_msvc_mask_keeps_every_byte_offset(source: str) -> None:  # type: ignore[misc]
    """``mask_msvc_syntax`` only blanks bytes: lengths and newlines are unchanged.

    ``rebrew source rename`` parses the masked text and rewrites the original
    at the tree's offsets, so a shifted byte would rewrite the wrong text.
    """
    masked = mask_msvc_syntax(source)
    raw = source.encode("utf-8", "surrogateescape")
    out = masked.encode("utf-8", "surrogateescape")
    assert len(out) == len(raw)
    assert all(b in (a, 0x20) for a, b in zip(raw, out, strict=True))
    assert [i for i, b in enumerate(raw) if b == 10] == [i for i, b in enumerate(out) if b == 10]


# --- Atheris twin: tests/fuzz_c_parser.py shares this harness body ---


def _load_c_fuzz() -> ModuleType:
    """Import the Atheris twin without atheris at pytest time (lazy)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "fuzz_c_parser", Path(__file__).with_name("fuzz_c_parser.py")
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=256))
def test_atheris_twin_arbitrary_bytes(blob: bytes) -> None:  # type: ignore[misc]
    """The shared harness body over arbitrary bytes (template-biased decode)."""
    module = _load_c_fuzz()
    run_one = module.run_one_input  # type: ignore[attr-defined]
    run_one(blob)


@settings(max_examples=60, deadline=None)
@given(_UNIT)
def test_atheris_twin_structure_aware(source: str) -> None:  # type: ignore[misc]
    """Built translation units through the Atheris body (extern/mask/pseudo)."""
    module = _load_c_fuzz()
    run_one = module.run_one_input  # type: ignore[attr-defined]
    run_one(source.encode("utf-8", "surrogateescape"))
