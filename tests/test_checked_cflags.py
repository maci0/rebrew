"""checked_cflags: a person-supplied flag string reaches a compiler, so it is bounded plain tokens."""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from rebrew.ops import CFLAGS_MAX_CHARS, OpsError, checked_cflags


@pytest.mark.parametrize(
    ("given_flags", "expected"),
    [
        ("", ""),
        ("/O1 /Gd", "/O1 /Gd"),
        ("  /O1   /Gd /MT ", "/O1 /Gd /MT"),
        ("/fp:precise /EHsc /D_X=1 /Zi", "/fp:precise /EHsc /D_X=1 /Zi"),
        ("-O1 -Wall -m32", "-O1 -Wall -m32"),
        ("/Ob2 /Oy- /Os /TC /Zp1", "/Ob2 /Oy- /Os /TC /Zp1"),
        ("-std=c17 --std=c17 -fPIC", "-std=c17 --std=c17 -fPIC"),
    ],
)
def test_plain_flags_are_kept(given_flags: str, expected: str) -> None:
    assert checked_cflags(given_flags) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "/Fo",
        "/Fdx.pdb",
        "/Fe",
        "/Fa",
        "/FI",
        "/I",
        "/Ifoo",
        "/Yu",
        "/Tcfoo.c",
        "/Tpfoo.cpp",
        # CL option names are case-insensitive: the lowercase spellings name
        # the same output/include/linker options as the uppercase ones.
        "/fobuild.obj",
        "/yx.h",
        "/tcfoo.c",
        "/analyze:PLUGIN=x.dll",
        "/Export:foo",
        "/link",
        "/LINK",
        "/LD",
        "/E",
        "/P",
        "/EP",
        "-o",
        "-I.",
        "-lm",
        "-include",
        # Options that consume the next token as a path/sysroot/overlay/
        # plugin/pass-through: the payload is the following token, so the
        # token tail cannot name it.
        "-imacros",
        "-idirafter",
        "-iwithprefix",
        "-internal-isystem",
        "-isysroot",
        "--sysroot",
        "--sysroot=/x",
        "-resource-dir",
        "-ivfsoverlay",
        "-gcc-toolchain",
        "-Xpreprocessor",
        "-Xassembler",
        "-Xcompiler",
        "-Xclang",
        "-mllvm",
        "-plugin",
        "-Wa",
        "-Wp",
        "/export:foo",
        "/ALTERNATENAME:x",
        "/merge:x",
        "/analyze:plugin=x",
        # Long ``--`` spellings gcc/clang honor for the same file options,
        # plus the file-writing/inspection forms in either dash spelling.
        "--include",
        "--include=/etc/hostname",
        "--output=/tmp/x.o",
        "--specs=/tmp/x.specs",
        "--specs",
        "--wrapper",
        "--isystem",
        "--isystem=/tmp",
        "--I/tmp",
        "--B/tmp",
        "-save-temps",
        "--save-temps",
        "--save-temps=cwd",
        "-aux-info=/tmp/x",
        "-dumpbase=/tmp/x",
        "-dumpdir=/tmp/x",
        "-dumpmachine",
        "-print-prog-name=cc1",
        "-print-file-name=x",
        "-print-search-dirs",
        "--print-search-dirs",
        "--dependency-file=/tmp/x",
        "-plugin-arg-x-y",
        "-fplugin-arg-x-y",
        # File-writing coverage/profile/dump/module options and glued
        # comma pass-through tails: the payload rides in the token tail, so
        # the whole-token ``(?:$|[=])`` pass-through arm missed
        # ``-Wp,<tail>`` (gcc splits ``-Wp,-MD,foo.d`` on the comma and writes
        # ``foo.d``), and these write ``.gcno``/dump/module files under a
        # relative name. ``-Wall`` stays allowed: no comma, no pass-through.
        "-Wa,--output=foo.o",
        "-Wp,-MD,foo.d",
        "-Wl,--output=foo.o",
        "-ftest-coverage",
        "--coverage",
        "-fprofile-generate",
        "-fprofile-use",
        "-fprofile-arcs",
        "-fprofile-instr-generate=foo.profraw",
        "-fdump-tree-all",
        "-fdump-foo",
        "-serialize-diagnosticsfoo.dia",
        "-serialize-diagnostics=foo.dia",
        "-fmodule-file=foo.pcm",
        "-fmodules-cache-path=cache",
        "-fstack-usage",
        "-cc1",
        "-cc1as",
        "-pass-exit-codes",
        "--",
        "-",
        "---x",
        "@resp.rsp",
        "/tmp/x",
        "/O1;rm",
        "O1",
        "/",
        "/O1\x00",
    ],
)
def test_file_naming_or_command_changing_tokens_are_refused(bad: str) -> None:
    with pytest.raises(OpsError, match="invalid-cflags") as err:
        checked_cflags(f"/O1 {bad}")
    assert err.value.status == 400


def test_over_the_bound_is_refused() -> None:
    with pytest.raises(OpsError, match="invalid-cflags"):
        checked_cflags("/O1 " * (CFLAGS_MAX_CHARS // 4 + 1))


def test_the_bound_counts_nfc_characters() -> None:
    """An NFD spelling at the NFC limit is not over-long; past it, it is."""
    at_limit = "/D" + "e\u0301" * 254
    assert len(at_limit) > CFLAGS_MAX_CHARS
    with pytest.raises(OpsError, match="is not a plain option token"):
        checked_cflags(at_limit)
    with pytest.raises(OpsError, match="longer than"):
        checked_cflags("/D" + "e\u0301" * 255)


@given(st.text(max_size=400))
def test_fuzz_an_accepted_string_is_stable_plain_tokens(text: str) -> None:  # type: ignore[misc]
    try:
        out = checked_cflags(text)
    except OpsError:
        return
    assert checked_cflags(out) == out and len(out) <= CFLAGS_MAX_CHARS
    assert all(token[0] in "/-" and "/" not in token[1:] for token in out.split())


def test_a_remote_compile_reports_its_flags_and_execution_in_the_test_result() -> None:
    from rebrew.compiler.compile import CompareResult
    from rebrew.verify.test import build_result_dict_from_compare

    def result(remote: dict[str, Any] | None) -> dict[str, Any]:
        cmp = CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90",
            reloc_offsets=[],
            remote_compile=remote,
        )
        return build_result_dict_from_compare("a.c", "f", "0x1000", 1, cmp, b"\x90")

    assert result(None)["compile"] is None
    record = {"flags": ["/nologo", "/O1"], "execution": {"status": "admitted"}}
    assert result(record)["compile"] == record


def test_project_cflags_go_into_the_snapshot_config_and_a_target_override(tmp_path: Path) -> None:
    import tomllib

    from rebrew.ops import apply_project_cflags

    config = tmp_path / "rebrew-project.toml"
    config.write_text(
        '[project]\nname = "p"\n[targets.mini]\nbinary = "b"\n[targets.mini.compiler]\ncflags = "/O2"\n'
        '[compiler]\nprofile = "msvc-6.0"\ncflags = "/O2 /Gd"  # the project default\n',
        encoding="utf-8",
    )
    rewritten = apply_project_cflags(tmp_path, "mini", "/O1   /Gd")
    data = tomllib.loads(config.read_text(encoding="utf-8"))
    assert data["compiler"]["cflags"] == "/O1 /Gd" and data["compiler"]["profile"] == "msvc-6.0"
    assert data["targets"]["mini"]["compiler"]["cflags"] == "/O1 /Gd"
    assert "# the project default" in config.read_text(encoding="utf-8")
    assert rewritten is not None and rewritten[0] == config.stat().st_size


def test_project_cflags_preserve_crlf_line_endings(tmp_path: Path) -> None:
    """Setting project cflags in a CRLF config must not rewrite it as LF."""
    from rebrew.ops import apply_project_cflags

    config = tmp_path / "rebrew-project.toml"
    config.write_bytes(
        b'[project]\r\nname = "p"\r\n[compiler]\r\ncflags = "/O2 /Gd"  # the project default\r\n'
    )
    apply_project_cflags(tmp_path, "mini", "/O1 /Gd")
    text = config.read_bytes()
    assert b"# the project default\r\n" in text
    assert b"\n" not in text.replace(b"\r\n", b"")


def test_project_cflags_create_the_compiler_table_and_empty_flags_touch_nothing(
    tmp_path: Path,
) -> None:
    import tomllib

    from rebrew.ops import OpsError, apply_project_cflags

    config = tmp_path / "rebrew-project.toml"
    config.write_text('[project]\nname = "p"\n', encoding="utf-8")
    assert apply_project_cflags(tmp_path, "mini", "  ") is None
    assert config.read_text(encoding="utf-8") == '[project]\nname = "p"\n'
    apply_project_cflags(tmp_path, "mini", "/Os")
    assert tomllib.loads(config.read_text(encoding="utf-8"))["compiler"]["cflags"] == "/Os"
    with pytest.raises(OpsError, match="invalid-cflags"):
        apply_project_cflags(tmp_path, "mini", "/Fo")
