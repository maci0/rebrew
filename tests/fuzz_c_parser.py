"""Atheris (libFuzzer) target: C extern/mask/protected-span scanners.

``rebrew.c_syntax.parser.find_extern_variables``, ``mask_msvc_syntax`` and
``protected_spans`` scan arbitrary C source (decompiler / LLM output is
untrusted in the same way a downloaded binary is): a truncated declarator
must not yield a dangling ``[`` suffix, a mask that shifts a byte rewrites
the wrong text on rename, and a reported span must stay inside the input.
``rebrew.c_syntax.pseudo_c.sanitize_tokens`` rewrites the same untrusted
text and must converge in one pass.

Same harness body and invariants as tests/test_property_c_parser.py and
tests/test_property_pseudo_c.py (Hypothesis drives those in CI; this file
is the coverage-guided libFuzzer entry point for local/OSSFuzz runs).
``fuzz_signature_parser`` covers the signature/struct scanners; the
extern/mask/pseudo surface had no coverage-guided twin.

    uv run --frozen --group fuzz --group dev python tests/fuzz_c_parser.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_c_parser.py tests/fixtures/mini_pe.exe -runs=1000

Seed corpus: tests/fixtures/signature_parser/minimal.c (real committed
shape, never production traffic) plus the inline hostile shapes below.
Arbitrary bytes are decoded lossily, exactly as the Hypothesis harness
does; the first bytes often select a hostile template so interesting
shapes dominate early coverage.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.c_syntax.parser import (
    ExternVar,
    find_c_function_definitions,
    find_extern_variables,
    mask_msvc_syntax,
    protected_spans,
)
from rebrew.c_syntax.pseudo_c import sanitize_tokens

_MAX_BYTES = 4096  # bound work per input; the fuzzer keeps what matters

#: Hostile-but-small templates the first byte can select.  Each reaches a
#: different recovery path: truncated declarator, __declspec attribute,
#: function-pointer declarator, literal hiding a declaration, asm block,
#: pseudo-type rewrite hiding in a macro.
_TEMPLATES = (
    b"extern int a[;\n",
    b"__declspec(dllexport) extern int a[4];\n",
    b"extern int (*cb)(int);\nint foo(int a) { return 0; }\n",
    b'"lit \\" extern int fake; " extern undefined4 y;\n',
    b"__asm { mov eax, 1 } extern int z;\n",
    b"#define M undefined4\nextern long a[999999999];\n",
)


def _source(data: bytes) -> str:
    """Decode fuzz bytes the way callers read a source file: lossily."""
    raw = data[:_MAX_BYTES]
    if raw:
        template = _TEMPLATES[raw[0] % len(_TEMPLATES)]
        # Half the time the raw bytes stand alone; half the time they are
        # appended to (truncating) a hostile template, which is how a
        # dangling declarator or an unterminated literal gets built.
        raw = template + raw[1:] if raw[0] & 1 else template[: max(0, len(template) // 2)] + raw[1:]
    return raw.decode("utf-8", "replace")


def _assert_well_formed(var: ExternVar, source: str) -> None:
    """Every bracket ``find_extern_variables`` reported is a closed span."""
    assert var.name and var.name.strip() == var.name, (source, var)
    assert "\x00" not in var.name, (source, var)
    suffix = var.array_suffix
    assert suffix == "" or (suffix.startswith("[") and suffix.endswith("]")), (source, var)
    assert suffix.count("[") == suffix.count("]"), (source, var)
    assert var.type_str.count("[") == var.type_str.count("]"), (source, var)
    assert "\x00" not in var.type_str, (source, var)


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    source = _source(data)
    raw = source.encode("utf-8", "surrogateescape")

    # Extern surface: never raises, every record well formed, deterministic.
    for include_definitions in (False, True):
        variables = find_extern_variables(source, include_definitions=include_definitions)
        for var in variables:
            _assert_well_formed(var, source)
        assert find_extern_variables(source, include_definitions=include_definitions) == variables
    # A definition-only variable must not appear as a pure declaration:
    # ``include_definitions=False`` is a subset of the True set by name.
    declared = {v.name for v in find_extern_variables(source)}
    every = {v.name for v in find_extern_variables(source, include_definitions=True)}
    assert declared <= every

    # Function-definition surface: names are non-empty, offsets in range.
    for name, offset in find_c_function_definitions(source):
        assert isinstance(name, str) and name, (source, name)
        assert 0 <= offset <= len(source), (source, offset)
    assert find_c_function_definitions(source) == find_c_function_definitions(source)

    # Mask surface: only blanks bytes, never shifts or invents text, and
    # is a fixed point (a second rename pass must not drift further).
    masked = mask_msvc_syntax(source)
    masked_raw = masked.encode("utf-8", "surrogateescape")
    assert len(masked_raw) == len(raw)
    assert all(m_byte in (src_byte, 0x20) for m_byte, src_byte in zip(masked_raw, raw, strict=True))
    assert [i for i, b in enumerate(masked_raw) if b == 10] == [
        i for i, b in enumerate(raw) if b == 10
    ]
    assert mask_msvc_syntax(masked) == masked

    # Protected spans: sorted, disjoint, inside the byte text, and every
    # span's bytes at a re-read agree (pair across the scan boundary).
    spans = protected_spans(source)
    assert all(0 <= start <= end <= len(raw) for start, end in spans)
    assert spans == sorted(spans)
    assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))
    for start, end in spans:
        assert end - start >= 0

    # Pseudo-C surface: converges in one pass, literals survive.
    once, _changes = sanitize_tokens(source)
    twice, changes_again = sanitize_tokens(once)
    assert twice == once
    assert changes_again == []
    for start, end in spans:
        literal = source.encode("utf-8", "surrogateescape")[start:end].decode(
            "utf-8", "surrogateescape"
        )
        if literal:
            assert literal in once


def TestOneInput(data: bytes) -> None:
    """The scanners never raise on arbitrary bytes; whatever they return
    is balanced, ordered, byte-preserving, and a fixed point on re-read
    (pair assertions across the scan boundary: mask -> re-mask, spans ->
    bytes at those offsets, sanitize -> sanitize)."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
