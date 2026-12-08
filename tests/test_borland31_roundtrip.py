"""Borland Turbo C++ 3.1 profile round trip through ``compile_to_obj``."""

from __future__ import annotations

from pathlib import Path

import pytest

from rebrew.compiler.dosbox import make_sandbox_dir
from rebrew.compiler.toolchain_paths import toolchains_repo

_REPO_TC16 = toolchains_repo() / "borland" / "3.1-win16" / "source"


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
def test_tc16_compile_parse_match_roundtrip() -> None:
    """End-to-end: TCC → Borland OMF → parse → compile_and_compare against
    the object's own bytes yields EXACT (the full matching loop)."""
    from types import SimpleNamespace

    from rebrew.compiler.compile import compile_and_compare, compile_to_obj

    work = make_sandbox_dir("tc16-match-")
    src_dir = work / "src"
    src_dir.mkdir()
    src = src_dir / "add.c"
    src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
    cfg = SimpleNamespace(
        root=Path("."),
        compiler_profile="borland-3.1",
        compiler_command="TCC.EXE",
        compiler_runner="",
        posix_style=True,
        compiler_includes=src_dir,
        base_cflags="",
        cflags="",
        cflags_presets={},
        compile_timeout=240,
    )
    obj, err = compile_to_obj(cfg, src, [], work, use_cache=False)
    assert obj is not None, err
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    code, relocs, records = parse_obj_symbol_and_relocs(obj, "_add")
    assert code is not None
    assert code[:2] == bytes.fromhex("55 8b")  # push bp; mov bp,sp (Borland cdecl)
    res = compile_and_compare(cfg, src, "_add", code, [], use_cache=False)
    assert res.matched is True
    assert res.match_percent == 100.0
