"""Atheris (libFuzzer) target: linker-output and extern-decl parsers.

``rebrew.buildsys.gen_stubs`` reads a build log (saved file or stdin) and
the reversed sources' ``extern`` declarations, then emits a stub TU the
build compiles.  The log is build-machine output a hostile or corrupted
build can shape arbitrarily, and every symbol name it yields flows into
generated C; an ``extern`` line's type/params are pasted back verbatim.
Arbitrary bytes must never raise a wrong-type exception, every extracted
symbol must be a quote-free token, decoration helpers must stay total on
unbounded digit strings, and any accepted ``parse_extern_decl`` result
must be paste-safe: its type/params carry no ``;``/``{}``/``#`` that
would escape the declarator.

Same harness body and invariants as ``tests/test_property_gen_stubs.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the
persistence boundary: the same bytes staged as a library CSV must yield
exactly the ``library``-tagged symbol columns, and re-parsing is
deterministic.

    uv run --frozen --group fuzz --group dev python tests/fuzz_gen_stubs.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_gen_stubs.py tests/fixtures/gen_stubs_linker -runs=1000

Seed corpus: tests/fixtures/gen_stubs_linker/linker_output.txt (the
LNK2001/LNK2019 + TLINK32 and pipe-CSV shapes from
``tests/test_gen_stubs.py``, never production traffic).
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from fuzz_harness import run_main

from rebrew.buildsys.gen_stubs import (
    demangle_cdecl,
    fastcall_arity,
    is_import_symbol,
    load_library_symbols,
    parse_extern_decl,
    parse_unresolved_symbols,
    simplify_type_for_stub,
    stdcall_arity,
)
from rebrew.utils import is_safe_c_ident

_MAX_BYTES = 65536

#: Smallest real linker output: one MSVC and one Borland line.
_MINIMAL = (
    b"foo.obj : error LNK2019: unresolved external symbol _write_log referenced in function _main\n"
    b"bor.obj : Error: Unresolved external '_borland_fn' referenced from module a.c\n"
)


def _assert_symbol(symbol: object) -> None:
    assert isinstance(symbol, str) and symbol
    assert '"' not in symbol and "'" not in symbol
    assert not any(c.isspace() for c in symbol), symbol


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    text = data.decode("utf-8", errors="replace")

    symbols = parse_unresolved_symbols(text)
    assert isinstance(symbols, set)
    for symbol in symbols:
        _assert_symbol(symbol)
        # Decoration helpers are total: no int() bound traps, whatever the
        # digit run a hostile log carries.
        demangled = demangle_cdecl(symbol)
        assert isinstance(demangled, str)
        arity = stdcall_arity(symbol)
        assert arity is None or 0 <= arity <= 0xFFFF // 4 + 2
        fast = fastcall_arity(symbol)
        assert fast is None or 0 <= fast <= 0xFFFF // 4 + 2
        assert isinstance(is_import_symbol(symbol), bool)
    # Deterministic on the same bytes.
    assert parse_unresolved_symbols(text) == symbols

    # Pair across the persistence boundary: stage the same text as the
    # pipe-delimited library CSV; only ``library``-tagged rows contribute,
    # and only their two symbol columns.
    with tempfile.TemporaryDirectory() as tmp:
        csv_path = Path(tmp) / "funcs.csv"
        csv_path.write_bytes(data)
        try:
            library = load_library_symbols(csv_path)
        except UnicodeDecodeError, ValueError:
            library = None
        if library is not None:
            assert isinstance(library, set)
            expected: set[str] = set()
            for line in text.splitlines():
                parts = line.split("|")
                if len(parts) >= 5 and parts[3] == "library":
                    if parts[2]:
                        expected.add(parts[2])
                    if parts[1]:
                        expected.add(parts[1])
            assert library == expected
            for symbol in library:
                assert isinstance(symbol, str)

    # Extern-decl surface: any accepted decl must be paste-safe.
    for line in text.splitlines()[:64]:
        info = parse_extern_decl(line)
        if info is None:
            continue
        name = info["name"]
        assert isinstance(name, str) and is_safe_c_ident(name), name
        for field in ("type", "params"):
            value = info.get(field)
            if value is None:
                continue
            assert isinstance(value, str) and not any(c in value for c in ";{}#"), value
        assert isinstance(info["is_func"], bool)
        simplified = simplify_type_for_stub(str(info.get("type") or ""))
        assert isinstance(simplified, str) and simplified
        assert not any(c in simplified for c in ";{}#"), simplified

    # Non-vacuity: the planted minimal log must yield both symbols.
    planted = parse_unresolved_symbols(_MINIMAL.decode("ascii"))
    assert planted == {"_write_log", "_borland_fn"}
    assert demangle_cdecl("_WinMain@16") == "WinMain"
    assert stdcall_arity("_WinMain@16") == 4
    assert fastcall_arity("@fast@8") == 2
    assert parse_extern_decl("extern int g_counter;") is not None


def TestOneInput(data: bytes) -> None:
    """Arbitrary bytes: documented shapes only, never a wrong-type raise."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
