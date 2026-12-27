"""Tests for rebrew build check.

``build/`` is gitignored in every rebrew project, so a hand-edited
``build.make`` is invisible to ``git status``, ``rebrew lint`` and
``rebrew verify`` while silently redefining every measurement taken from the
tree. The checker must stay quiet on a CMake-written tree and fire on a
hand-edited one.
"""

from __future__ import annotations

import os
import subprocess
lazy from pathlib import Path

import pytest
from cli_json import cli_payload

from rebrew.buildsys import check as build_check
from rebrew.buildsys.check import check, parse_compile_lines, parse_recorded


def test_objects_detect_header_changes_without_building(tmp_path):
    """A header alone can invalidate an object; the check must leave it untouched."""
    build = _tree(tmp_path, BUILD_MAKE)
    flags = build / "flags.make"
    flags.write_text("")
    os.utime(flags, (100, 100))
    bm = build / "CMakeFiles/server_dll.dir/build.make"
    objects = [obj for obj, _ in parse_compile_lines(BUILD_MAKE)]
    header = tmp_path / "shared.h"
    header.write_text("/* header */\n")
    os.utime(header, (100, 100))
    rules = []
    for obj in objects:
        path = build / obj
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"native object")
        os.utime(path, (200, 200))
        rules.append(f"{obj}: {header}\n\t@touch {obj}\n")
    bm.write_text(BUILD_MAKE + "\n" + "\n".join(rules))
    assert check(build, objects=True)["status"] == "ok"
    os.utime(header, (300, 300))
    assert check(build, objects=True)["status"] == "drift"
    assert all((build / obj).stat().st_mtime == 200 for obj in objects)


FLAGS_MAKE = """\
# Custom flags: CMakeFiles/server_dll.dir/src/a/one.c.obj_FLAGS = /O2 /Gd
# Custom options: CMakeFiles/server_dll.dir/src/a/one.c.obj_OPTIONS = /REBREW_TOOLCHAIN:msvc-6.0-sp5-pp
# Custom flags: CMakeFiles/server_dll.dir/src/b/two.c.obj_FLAGS = /Ox /Gd
"""

BUILD_MAKE = """\
CMakeFiles/server_dll.dir/src/a/one.c.obj: flags.make
\tcl /nologo /O2 /Gd /REBREW_TOOLCHAIN:msvc-6.0-sp5-pp /FoCMakeFiles/server_dll.dir/src/a/one.c.obj /FdCMakeFiles/server_dll.dir/ -c src/a/one.c
CMakeFiles/server_dll.dir/src/b/two.c.obj: flags.make
\tcl /nologo /Ox /Gd /FoCMakeFiles/server_dll.dir/src/b/two.c.obj /FdCMakeFiles/server_dll.dir/ -c src/b/two.c
CMakeFiles/server_dll.dir/src/c/three.c.obj: flags.make
\tcl /nologo /FoCMakeFiles/server_dll.dir/src/c/three.c.obj /FdCMakeFiles/server_dll.dir/ -c src/c/three.c
"""


def test_parse_recorded_reads_multiline_flags_make():
    """re.M is required: without it ``$`` anchors to end-of-string.

    Regression guard: a ``flags.make`` with hundreds of Custom comments yielded
    zero objects, so the checker reported "clean" while comparing nothing.
    """
    recorded = parse_recorded(FLAGS_MAKE)
    assert len(recorded) == 2
    assert recorded["CMakeFiles/server_dll.dir/src/a/one.c.obj"] == {
        "/O2",
        "/Gd",
        "/REBREW_TOOLCHAIN:msvc-6.0-sp5-pp",
    }


def test_parse_recorded_strips_crlf_before_flag_split():
    """A CRLF flags.make must yield the same tokens as the LF one.

    ``re.M`` anchors ``$`` before the ``\\n``, so a bare ``$`` left the ``\\r``
    glued to the last flag token while ``parse_compile_lines`` reads build.make
    through ``splitlines()``, which strips it.  The two halves then disagreed on
    a token neither side held, and the check reported drift in a clean tree.
    """
    crlf = FLAGS_MAKE.replace("\n", "\r\n")
    assert parse_recorded(crlf) == parse_recorded(FLAGS_MAKE)


def test_parse_compile_lines_skips_listing_rules():
    text = BUILD_MAKE + (
        "CMakeFiles/server_dll.dir/src/a/one.c.s: flags.make\n"
        "\tcl /nologo /FAs /FaCMakeFiles/server_dll.dir/src/a/one.c.s /c src/a/one.c\n"
    )
    objs = [o for o, _ in parse_compile_lines(text)]
    assert "CMakeFiles/server_dll.dir/src/a/one.c.s" not in objs
    assert len(objs) == 3


def _tree(tmp_path: Path, build_make: str, *, sources: bool = True) -> Path:
    """A minimal build tree.  ``sources`` creates the .c files build.make names.

    The checker verifies those exist, so a fixture that omits them is not a
    clean tree -- it is a stale one, and `sources=False` is how the stale case is
    built.
    """
    d = tmp_path / "build" / "CMakeFiles" / "server_dll.dir"
    d.mkdir(parents=True)
    (d / "build.make").write_text(build_make, encoding="utf-8")
    (d / "flags.make").write_text(FLAGS_MAKE, encoding="utf-8")
    # Paths in build.make are relative to the project root, which is the
    # build dir's parent.
    if sources:
        for src in ("src/a/one.c", "src/b/two.c", "src/c/three.c"):
            path = tmp_path / src
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("int x;\n", encoding="utf-8")
    return tmp_path / "build"


def test_clean_tree_is_ok(tmp_path):
    result = check(_tree(tmp_path, BUILD_MAKE))
    assert result["status"] == "ok"
    # two of the three objects have a Custom comment; the third uses global flags
    assert result["checked"] == 2
    assert result["drift"] == []


@pytest.mark.parametrize("mutation", ["none", "compiler", "append"])
def test_generated_compiler_pin_uses_active_cmake_record(tmp_path: Path, mutation: str) -> None:
    prefix = "build driver cl -- /REBREW_TOOLCHAIN:msvc-6.0-sp5"
    text = BUILD_MAKE.replace("\tcl ", "\trebrew " + prefix + " ")
    if mutation == "compiler":
        text = text.replace(prefix, prefix.replace("sp5", "sp6"), 1)
    elif mutation == "append":
        text = text.replace(" /Fo", " /REBREW_TOOLCHAIN:msvc-6.0-sp5 /Fo", 1)
    build = _tree(tmp_path, text)
    record = build / "CMakeFiles/current/CMakeCCompiler.cmake"
    record.parent.mkdir()
    record.write_text(f'set(CMAKE_C_COMPILER_ARG1 "{prefix}")\n')
    (build / "CMakeFiles/Makefile.cmake").write_text(
        'set(CMAKE_MAKEFILE_DEPENDS\n "CMakeFiles/current/CMakeCCompiler.cmake"\n)\n'
    )
    stale = build / "CMakeFiles/old/CMakeCCompiler.cmake"
    stale.parent.mkdir()
    stale.write_text('set(CMAKE_C_COMPILER_ARG1 "unrelated old arguments")\n')
    result = check(build)
    assert result["status"] == ("ok" if mutation == "none" else "drift")


def test_non_ascii_source_path_decodes_as_utf8(tmp_path: Path) -> None:
    """build.make may name a UTF-8 path; platform-default decode must not be used.

    Concrete input: ``src/a/café.c`` (U+00E9).  Without ``encoding="utf-8"``,
    a cp1252 locale would mis-decode the path bytes and report a false MISSING
    SOURCE drift.
    """
    cafe = "caf\u00e9"
    build = BUILD_MAKE.replace("src/a/one.c", f"src/a/{cafe}.c").replace(
        "one.c.obj", f"{cafe}.c.obj"
    )
    flags = FLAGS_MAKE.replace("one.c.obj", f"{cafe}.c.obj")
    d = tmp_path / "build" / "CMakeFiles" / "server_dll.dir"
    d.mkdir(parents=True)
    (d / "build.make").write_text(build, encoding="utf-8")
    (d / "flags.make").write_text(flags, encoding="utf-8")
    for src in (f"src/a/{cafe}.c", "src/b/two.c", "src/c/three.c"):
        path = tmp_path / src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("int x;\n", encoding="utf-8")
    result = check(tmp_path / "build", project_root=tmp_path)
    assert result["status"] == "ok"
    assert result["drift"] == []


def test_hand_edited_build_make_is_drift(tmp_path):
    """A flag in build.make that flags.make does not record was added by hand."""
    edited = BUILD_MAKE.replace("/Ox /Gd", "/Ox /Gd /Ob1")
    result = check(_tree(tmp_path, edited))
    assert result["status"] == "drift"
    assert [(d["flag"]) for d in result["drift"]] == ["/Ob1"]


def test_object_without_custom_comment_is_not_drift(tmp_path):
    """No Custom comment means no per-file flags -- the global C_FLAGS apply.

    Treating that as drift would flag most of a normal tree, because most files
    have no per-file entry.
    """
    result = check(_tree(tmp_path, BUILD_MAKE))
    assert result["status"] == "ok", result
    assert [d for d in result["drift"] if "three.c.obj" in d["obj"]] == [], (
        "an object with no recorded flags must not be reported"
    )


def test_missing_build_dir_is_not_configured(tmp_path):
    result = check(tmp_path / "build")
    assert result["status"] == "not-configured"
    assert result["drift"] == []


def test_not_configured_names_the_missing_file(tmp_path):
    """The message must say WHAT is absent, so a typo is diagnosable."""
    result = check(tmp_path / "typo-dir")
    assert "build.make" in result["message"]
    assert "typo-dir" in result["message"]


def test_not_configured_is_not_ok(tmp_path):
    """Regression guard: a mistyped --build-dir must not read as clean.

    ``check`` returning ``not-configured`` and the CLI exiting 0 on it would
    reproduce exactly the silent-pass failure this command exists to catch.
    Pin the distinction at the data level, because ``main`` calls
    ``typer.Exit`` and cannot be asserted on directly here.
    """
    assert check(tmp_path / "typo")["status"] == "not-configured"


def test_cli_exits_nonzero_when_not_configured(tmp_path, monkeypatch):
    """The CLI must fail when there is nothing to check, not report success."""
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app
    from rebrew.cli import EXIT_ERROR

    runner = CliRunner()
    result = runner.invoke(app, ["--build-dir", str(tmp_path / "nope"), "--json"])
    assert result.exit_code == EXIT_ERROR, result.output
    # Exit code alone also passes a refusal for the wrong reason: pin the
    # not-configured verdict the error exit must carry.
    payload = cli_payload(result)
    assert payload["status"] == "not-configured"
    assert "is not configured" in payload["message"]


def test_cli_exits_zero_on_a_clean_tree(tmp_path):
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app

    runner = CliRunner()
    tree = _tree(tmp_path, BUILD_MAKE)
    result = runner.invoke(app, ["--build-dir", str(tree), "--json"])
    assert result.exit_code == 0, result.output
    # Exit 0 alone also passes a CLI that checks nothing and reports success
    # unconditionally: pin the payload the clean-tree verdict carries.
    payload = cli_payload(result)
    assert payload["status"] == "ok"
    assert payload["checked"] == 2
    assert payload["drift"] == []
    assert payload["message"] == "build.make agrees with flags.make (2 objects checked)"


def test_cli_reads_a_target_of_any_name(tmp_path):
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app

    tree = _tree(tmp_path, BUILD_MAKE)
    (tree / "CMakeFiles" / "server_dll.dir").rename(tree / "CMakeFiles" / "game.dir")
    result = CliRunner().invoke(app, ["--build-dir", str(tree), "--json"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert (payload["status"], payload["checked"]) == ("ok", 2)


def test_cli_checks_every_target(tmp_path):
    """A clean first target does not hide drift in the next one."""
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app
    from rebrew.cli import EXIT_MISMATCH

    tree = _tree(tmp_path, BUILD_MAKE)
    edited = tree / "CMakeFiles" / "zz_tool.dir"
    edited.mkdir()
    (edited / "build.make").write_text(
        BUILD_MAKE.replace("/Ox /Gd", "/Ox /Gd /Ob1"), encoding="utf-8"
    )
    (edited / "flags.make").write_text(FLAGS_MAKE, encoding="utf-8")
    result = CliRunner().invoke(app, ["--build-dir", str(tree), "--json"])
    assert result.exit_code == EXIT_MISMATCH, result.output
    assert [d["flag"] for d in cli_payload(result)["drift"]] == ["/Ob1"]


def test_target_with_only_global_flags_is_not_a_refusal(tmp_path):
    """The no-Custom-comment refusal looks at the whole tree, not each target."""
    tree = _tree(tmp_path, BUILD_MAKE)
    tool = tree / "CMakeFiles" / "zz_tool.dir"
    tool.mkdir()
    (tool / "build.make").write_text(BUILD_MAKE, encoding="utf-8")
    (tool / "flags.make").write_text("C_FLAGS = /nologo\n", encoding="utf-8")
    result = check(tree)
    assert (result["status"], result["checked"]) == ("ok", 2), result


def test_cli_exits_nonzero_on_drift(tmp_path):
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app
    from rebrew.cli import EXIT_MISMATCH

    edited = BUILD_MAKE.replace("/Ox /Gd", "/Ox /Gd /Ob1")
    runner = CliRunner()
    result = runner.invoke(app, ["--build-dir", str(_tree(tmp_path, edited)), "--json"])
    assert result.exit_code == EXIT_MISMATCH, result.output
    payload = cli_payload(result)
    assert payload["status"] == "drift"
    assert [d["flag"] for d in payload["drift"]] == ["/Ob1"]


@pytest.mark.parametrize("token", ["/O2", "/Gd", "/REBREW_TOOLCHAIN:msvc-6.0-sp5-pp"])
def test_recorded_tokens_are_not_drift(tmp_path, token):
    """A token flags.make records is never reported, whichever build.make has.

    Drift is one-directional: the checker reports build.make tokens missing from
    flags.make, so a recorded token stays quiet both while it is in the compile
    line and after a hand-edit drops it.
    """
    dropped = BUILD_MAKE.replace(f" {token}", "")
    assert token not in dropped, "the edit must actually remove the token"
    for i, build_make in enumerate((BUILD_MAKE, dropped)):
        result = check(_tree(tmp_path / f"case{i}", build_make))
        assert result["status"] == "ok", result["message"]
        assert all(d["flag"] != token for d in result["drift"])
        assert result["checked"] == 2


def test_missing_source_is_drift(tmp_path):
    """A rename leaves build.make naming an object that no longer exists.

    Regression on guild-rebrew: `rebrew source rename` rewrote the source
    but not the gitignored build/, so split_link.sh died at exit 157 while this
    check reported clean.  Flags on the stale object all still agreed, and the
    object was skipped rather than flagged, because the flag loop only inspects
    objects carrying a Custom comment.
    """
    result = check(_tree(tmp_path, BUILD_MAKE, sources=False))
    assert result["status"] == "drift"
    assert "no longer exist" in result["message"]
    assert any(d["flag"] == "MISSING SOURCE" for d in result["drift"])


def test_missing_source_names_the_file(tmp_path):
    result = check(_tree(tmp_path, BUILD_MAKE, sources=False))
    named = " ".join(d["obj"] for d in result["drift"])
    assert "one.c" in named


def test_stale_source_reported_before_flags(tmp_path):
    """A stale tree makes every flag comparison meaningless, so it wins."""
    edited = BUILD_MAKE.replace("/Ox /Gd", "/Ox /Gd /Ob1")
    result = check(_tree(tmp_path, edited, sources=False))
    assert result["status"] == "drift"
    assert "no longer exist" in result["message"]
    assert result["checked"] == 0


def test_cli_exits_nonzero_on_missing_source(tmp_path):
    from typer.testing import CliRunner

    from rebrew.buildsys.check import app
    from rebrew.cli import EXIT_MISMATCH

    runner = CliRunner()
    result = runner.invoke(
        app, ["--build-dir", str(_tree(tmp_path, BUILD_MAKE, sources=False)), "--json"]
    )
    assert result.exit_code == EXIT_MISMATCH, result.output
    payload = cli_payload(result)
    assert payload["status"] == "drift"
    assert "no longer exist" in payload["message"]
    assert any(d["flag"] == "MISSING SOURCE" for d in payload["drift"])


def test_cli_json_goes_to_stdout_status_to_stderr(tmp_path) -> None:
    """Human status stays on stderr so ``--json`` can be piped cleanly."""

    from typer.testing import CliRunner

    from rebrew.buildsys.check import app

    runner = CliRunner()
    build = _tree(tmp_path, BUILD_MAKE)
    human = runner.invoke(app, ["--build-dir", str(build)])
    assert human.exit_code == 0, human.stdout + human.stderr
    assert human.stdout == ""
    assert "agrees with flags.make" in human.stderr

    coded = runner.invoke(app, ["--build-dir", str(build), "--json"])
    assert coded.exit_code == 0, coded.stdout + coded.stderr
    assert coded.stderr == ""
    payload = cli_payload(coded)
    assert payload["status"] == "ok"


def test_per_file_pin_reads_toolchain_and_flags(tmp_path: Path) -> None:
    """A CMake-pinned file exposes its /REBREW_TOOLCHAIN + COMPILE_FLAGS so
    test/verify can match the linked compile."""
    from rebrew.buildsys.check import per_file_pin

    build = _tree(tmp_path, BUILD_MAKE)
    tc, flags = per_file_pin(tmp_path / "src/a/one.c", build)
    assert tc == "msvc-6.0-sp5-pp"
    # Recorded order, the same in every process (a set reordered it per hash seed).
    assert flags == "/O2 /Gd"

    # Flags-only pin (no /REBREW_TOOLCHAIN).
    tc2, flags2 = per_file_pin(tmp_path / "src/b/two.c", build)
    assert tc2 is None
    assert "Ox" in flags2 and "Gd" in flags2


def test_per_file_pin_unpinned_file_returns_empty(tmp_path: Path) -> None:
    """A source with no Custom comment is not pinned -- caller keeps defaults."""
    from rebrew.buildsys.check import per_file_pin

    build = _tree(tmp_path, BUILD_MAKE)
    tc, flags = per_file_pin(tmp_path / "src/c/three.c", build)
    assert tc is None and flags == ""


def test_per_file_pin_absent_build_returns_empty(tmp_path: Path) -> None:
    from rebrew.buildsys.check import per_file_pin

    assert per_file_pin(tmp_path / "f.c", tmp_path / "no-build") == (None, "")


def test_parse_compile_commands_hands_out_copies_not_the_cache(tmp_path: Path) -> None:
    """A caller mutating its entries must not poison the memoized parse.

    Regression for the concurrency race: the cached list was returned by
    identity, so one thread appending a token made every later reader
    (and a concurrent ``check``) treat it as recorded.
    """
    import json

    from rebrew.buildsys.check import parse_compile_commands

    build = tmp_path / "cc_build"
    build.mkdir()
    (build / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "directory": str(build),
                    "arguments": ["cl", "/nologo", "/O2", "-c", str(tmp_path / "one.c")],
                    "file": str(tmp_path / "one.c"),
                }
            ]
        ),
        encoding="utf-8",
    )
    first = parse_compile_commands(build)
    assert first is not None
    first[0]["tokens"].append("/OPOISON")
    first.append({"file": "x.c", "directory": "", "output": "", "tokens": []})
    second = parse_compile_commands(build)
    assert second is not None
    assert "/OPOISON" not in second[0]["tokens"]
    assert len(second) == 1


def _pinned_project(root: Path) -> Path:
    """A project whose ``build/compile_commands.json`` pins ``src/function.c``."""
    import json

    from bin_util import make_pe
    from source_util import write_source

    (root / "rebrew-project.toml").write_text(
        '[project]\nname="pin"\ndefault_target="good"\nshared_dir=""\n'
        '[compiler]\nprofile="msvc-6.0"\nincludes=""\nlibs=""\n'
        '[targets.good]\nbinary="game.exe"\nreversed_dir="src"\nmodule="GOOD"\n'
    )
    (root / "game.exe").write_bytes(make_pe(b"\xc3"))
    source = root / "src" / "function.c"
    source.parent.mkdir()
    write_source(
        source,
        "/* ADDRESS: GOOD 0x401000 */\nint foo(void) { return 0; }\n",
        metadata_dir=root,
        metadata_fields={"GOOD.0x401000": {"kind": "FUNCTION", "name": "foo", "size": 1}},
    )
    (root / "build").mkdir()
    command = f"cl /nologo /c /O1 /REBREW_TOOLCHAIN:msvc-5.0 {source}"
    entry = {"directory": str(root / "build"), "file": str(source), "command": command}
    (root / "build" / "compile_commands.json").write_text(json.dumps([entry]))
    return source


@pytest.mark.parametrize("cwd", [".", "src"])
def test_rebrew_test_honours_the_project_pin_from_any_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str
) -> None:
    """The pin comes from the project's build tree, not ``./build`` of the process
    (D-engines10-1606)."""
    from typer_command_cache import cached_command, fresh_runner

    from rebrew.app.main import app
    from rebrew.compiler.compile import CompareResult

    source = _pinned_project(tmp_path)
    seen: list[tuple[str, str]] = []

    def compare(*args: object, **kwargs: object) -> CompareResult:
        seen.append((str(kwargs["toolchain"]), str(args[4])))
        return CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\xc3",
            reloc_offsets=[],
            message="EXACT",
        )

    monkeypatch.setattr("rebrew.verify.test.compile_and_compare", compare)
    monkeypatch.chdir(tmp_path / cwd)
    result = fresh_runner().invoke(
        cached_command(app), ["test", str(source), "--json", "--no-promote"]
    )
    assert result.exit_code == 0, result.output
    assert len(seen) == 1
    toolchain, cflags = seen[0]
    assert toolchain == "msvc-5.0"
    assert "/O1" in cflags.split()


def test_selected_raw_link_controls_test_and_diagnose_pins(tmp_path: Path) -> None:
    import json

    from rebrew.config import load_config
    from rebrew.diagnose import diagnose_source
    from rebrew.verify.test import _cmake_pin_for

    source = _pinned_project(tmp_path)
    config = tmp_path / "rebrew-project.toml"
    with config.open("a") as handle:
        handle.write('raw_link="build-other/game.exe"\n')
    cfg = load_config(tmp_path, target="good")
    assert _cmake_pin_for(source, cfg) == (None, "")
    build = tmp_path / "build-other"
    build.mkdir()
    entry = {
        "directory": str(build),
        "file": str(source),
        "arguments": ["cl", "/c", "/D", "WIN32", "/REBREW_TOOLCHAIN:msvc-6.0", "/O2", str(source)],
    }
    (build / "compile_commands.json").write_text(json.dumps([entry]))
    assert _cmake_pin_for(source, cfg) == ("msvc-6.0", "/O2")
    effective = diagnose_source(cfg, source)["functions"][0]["effective"]
    assert effective == {"toolchain": "msvc-6.0", "cflags": "/O2"}


def test_foreign_compile_command_cannot_promote_with_its_toolchain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer_command_cache import cached_command, fresh_runner

    from rebrew.app.main import app
    from rebrew.compiler.compile import CompareResult
    from rebrew.config import load_config
    from rebrew.diagnose import diagnose_source
    from rebrew.metadata.functions import get_entry
    from rebrew.verify.hash import DEFAULT_TOOLCHAIN, compiler_config_hash

    source = _pinned_project(tmp_path)
    with (tmp_path / "rebrew-project.toml").open("a") as handle:
        handle.write(
            '[targets.good.compiler]\nprofile="msvc-6.0-sp5-pp"\ncflags="/Od"\n'
            '[targets.server]\nbinary="game.exe"\nreversed_dir="src"\nraw_link="build/server.dll"\n'
        )
    cfg = load_config(tmp_path, target="good")

    def compare(*args, **kwargs) -> CompareResult:
        assert (kwargs["toolchain"] or args[0].compiler_profile) == "msvc-6.0-sp5-pp"
        assert "/Od" in args[4].split() and "/O1" not in args[4].split()
        return CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100,
            delta=0,
            obj_bytes=b"\xc3",
            reloc_offsets=[],
            message="EXACT",
        )

    monkeypatch.setattr("rebrew.verify.test.compile_and_compare", compare)
    monkeypatch.chdir(tmp_path)
    result = fresh_runner().invoke(
        cached_command(app), ["test", "0x401000", "--target", "good", "--json"]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    evidence = get_entry(cfg, 0x401000, "GOOD")["verification"]
    assert evidence["toolchain"] == DEFAULT_TOOLCHAIN
    assert evidence["compiler_hash"] == compiler_config_hash(cfg)
    effective = diagnose_source(cfg, source)["functions"][0]["effective"]
    assert effective["toolchain"] == cfg.compiler_profile
    assert "/Od" in effective["cflags"].split()


def test_cmake_pin_ignores_a_same_named_source_of_another_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the same source path matches: another tree's ``function.c`` is no pin for this
    project's, and a working directory holding that tree changes nothing (D-engines10-1606)."""
    import json

    from rebrew.config import load_config
    from rebrew.verify.test import _cmake_pin_for

    (tmp_path / "project").mkdir()
    source = _pinned_project(tmp_path / "project")
    other = tmp_path / "other"
    (other / "build").mkdir(parents=True)
    command = "cl /nologo /c /Od /REBREW_TOOLCHAIN:msvc-4.2 /elsewhere/function.c"
    entry = {"directory": str(other / "build"), "file": "/elsewhere/function.c", "command": command}
    (other / "build" / "compile_commands.json").write_text(json.dumps([entry]))
    cfg = load_config(tmp_path / "project", target="good")
    monkeypatch.chdir(other)
    assert _cmake_pin_for(source, cfg) == ("msvc-5.0", "/O1")
    project_db = tmp_path / "project" / "build" / "compile_commands.json"
    project_db.write_text(json.dumps([{**entry, "directory": str(project_db.parent)}]))
    assert _cmake_pin_for(source, cfg) == (None, "")


def test_cmake_pin_for_uses_raw_link_dir_when_build_dir_is_default(tmp_path: Path) -> None:
    """When build_dir is the default 'build', raw_link's dir avoids reading another target's pin."""
    from rebrew.config import ProjectConfig
    from rebrew.verify.test import _cmake_pin_for

    _tree(tmp_path, BUILD_MAKE)
    other_dir = tmp_path / "build-other"
    other_dir.mkdir()
    cfg = ProjectConfig(root=tmp_path, raw_link=other_dir / "other.dll")
    assert _cmake_pin_for(tmp_path / "src/a/one.c", cfg) == (None, "")


def test_extract_pin_skips_define_tokens() -> None:
    """_extract_pin must not leak bare /D or -D tokens from flags.make."""
    from rebrew.buildsys.check import _extract_pin

    tc, flags = _extract_pin(["/REBREW_TOOLCHAIN:msvc-6.0-sp5", "/D", "/O2", "/Gd", "-DFOO=1"])
    assert tc == "msvc-6.0-sp5"
    assert flags == "/O2 /Gd"


def test_pin_generated_from_metadata_does_not_block_a_cflags_write() -> None:
    """The per-file flags CMake records come from the metadata (via
    `rebrew build cmake-flags`), so matching flags are the metadata's own value and
    a new --cflags reaches the build on the next configure.  Only flags the
    metadata did not produce are a CMakeLists pin that --cflags cannot change.

    Regression: every function with a metadata cflags entry read as
    CMake-pinned, so its flags could never be changed through `rebrew test`.
    """
    from rebrew.verify.test import _pin_overrides_metadata

    assert not _pin_overrides_metadata("/O2 /Gd /Ow", "/Ow /O2 /Gd")
    assert not _pin_overrides_metadata("", "/O2 /Gd")
    assert _pin_overrides_metadata("/O2 /Gd /Oa", "/O2 /Gd")
    # cmake-flags drops defines from the per-file flags it writes; a define in
    # the metadata is not a pin mismatch (guild-rebrew gv_ExAllocGraveyardWorker).
    assert not _pin_overrides_metadata("/O2 /Gd /Ow", "/DREBREW_ALLOW_NAKED /O2 /Gd /Ow")
    assert not _pin_overrides_metadata("/O2 /Gd /Ow", "-DX=1 /O2 /Gd /Ow")
    assert _pin_overrides_metadata("/O2 /Gd /Ow", "/DREBREW_ALLOW_NAKED /O2 /Gd")


def test_flags_make_without_custom_comments_is_not_configured(tmp_path):
    """No recorded Custom comment means nothing was compared.

    Reporting "ok" here is the silent pass this command exists to prevent: a
    CMake format change or a hand-edited flags.make would make every object
    unrecorded and the checker would compare nothing while claiming a clean tree.
    """
    build = _tree(tmp_path, BUILD_MAKE)
    (build / "CMakeFiles" / "server_dll.dir" / "flags.make").write_text(
        "# nothing recorded\n", encoding="utf-8"
    )
    result = check(build)
    assert result["status"] == "not-configured"
    assert result["checked"] == 0
    assert "one.c.obj" in result["message"]


def test_object_freshness_timeout_is_not_reported_as_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``make -q`` that never returns lands in not-configured (exit 2), not ok."""
    build = _tree(tmp_path, BUILD_MAKE)

    def _hang(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=["make", "-q"], timeout=1.0)

    monkeypatch.setattr(build_check, "run_process_group", _hang)
    result = check(build, objects=True)
    assert result["status"] == "not-configured"
    assert result["drift"] == []
    assert "timed out" in result["message"]


def test_object_freshness_make_missing_is_not_reported_as_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A make that cannot be spawned is the same non-pass, not a clean tree."""

    def _missing(*args: object, **kwargs: object) -> None:
        raise OSError(2, "No such file or directory")

    build = _tree(tmp_path, BUILD_MAKE)
    monkeypatch.setattr(build_check, "run_process_group", _missing)
    result = check(build, objects=True)
    assert result["status"] == "not-configured"
    assert "could not run make" in result["message"]
    assert "No such file" in result["message"]


@pytest.mark.parametrize("status, code", [("ok", 0), ("drift", 1), ("not-configured", 2)])
def test_json_and_objects_remain_independent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, code: int
) -> None:

    from typer.main import get_command
    from typer.testing import CliRunner

    seen: dict = {}

    def _check(build_dir: Path, *, objects: bool) -> dict:
        seen.update(build_dir=build_dir, objects=objects)
        return {"status": status, "message": "checked", "drift": []}

    monkeypatch.setattr(build_check, "check", _check)
    result = CliRunner().invoke(
        build_check.app, ["--build-dir", str(tmp_path), "--objects", "--json"]
    )
    assert result.exit_code == code, result.output
    assert cli_payload(result)["status"] == status
    assert seen == {"build_dir": tmp_path, "objects": True}
    names = [param.name for param in get_command(build_check.app).params]
    assert names.index("objects") < names.index("json_output")


class TestQueryExecutionRefusals:
    @pytest.mark.parametrize("depth", [31, 32, 33])
    @pytest.mark.parametrize("unsafe", [False, True])
    def test_include_depth_is_fail_closed_with_real_make(
        self, tmp_path: Path, depth: int, unsafe: bool
    ) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        build = _tree(tmp_path, BUILD_MAKE + "\ninclude audit-1.mk\n")
        flags = build / "flags.make"
        flags.write_text("")
        os.utime(flags, (100, 100))
        for obj, _line in parse_compile_lines(BUILD_MAKE):
            path = build / obj
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"native object")
            os.utime(path, (200, 200))
        for number in range(1, depth + 1):
            leaf = (
                "AUDIT := $(shell printf reached > audit-marker.txt)\n"
                if unsafe
                else "AUDIT := safe\n"
            )
            text = f"include audit-{number + 1}.mk\n" if number < depth else leaf
            (build / f"audit-{number}.mk").write_text(text)
        result = fresh_runner().invoke(
            cached_command(app),
            ["build", "check", "--build-dir", str(build), "--objects", "--json"],
        )
        assert not (build / "audit-marker.txt").exists(), result.output
        payload = cli_payload(result)
        if depth >= 32:
            assert result.exit_code == 2, result.output
            assert payload["status"] == "not-configured"
            assert "make include depth cap 32" in payload["message"]
        elif unsafe:
            assert result.exit_code == 2, result.output
            assert "expands make functions" in payload["message"]
        else:
            assert result.exit_code == 0, result.output
            assert payload["status"] == "ok"

    @pytest.mark.parametrize("form", ["+", "@-+", "$(MAKE)", "${MAKE}"])
    @pytest.mark.parametrize("included", [False, True])
    def test_recursive_recipe_forms_are_refused_with_real_make(
        self, tmp_path: Path, form: str, included: bool
    ) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        prefix = form if "+" in form else ""
        reference = "" if prefix else form
        recipe = f"\t{prefix}printf reached > audit-marker.txt # {reference} cl "
        text = BUILD_MAKE.replace("\tcl ", recipe, 1)
        build = _tree(tmp_path, BUILD_MAKE + "\ninclude recipes.mk\n" if included else text)
        (build / "flags.make").write_text("")
        if included:
            (build / "recipes.mk").write_text(text)
        result = fresh_runner().invoke(
            cached_command(app),
            ["build", "check", "--build-dir", str(build), "--objects", "--json"],
        )
        assert not (build / "audit-marker.txt").exists(), result.output
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["status"] == "not-configured"
        filename = "recipes.mk" if included else "build.make"
        assert f"{filename}:2" in payload["message"]


def _file_api_tree(
    tmp_path: Path,
    *,
    sources: bool = True,
    ninja: bool = False,
    ninja_extra_flag: str = "",
    compile_commands: bool = False,
    cc_extra_flag: str = "",
) -> Path:
    """Create a CMake File API (codemodel-v2) build tree with optional Ninja / compile_commands."""
    import json

    build = tmp_path / "build"
    reply = build / ".cmake" / "api" / "v1" / "reply"
    reply.mkdir(parents=True)
    if sources:
        for src in ("src/a/one.c", "src/b/two.c"):
            p = tmp_path / src
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("int x;\n", encoding="utf-8")

    (reply / "index-2026-01-01T00-00-00-0000.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "kind": "codemodel",
                        "version": {"major": 2, "minor": 6},
                        "jsonFile": "codemodel-v2-abc.json",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (reply / "codemodel-v2-abc.json").write_text(
        json.dumps(
            {
                "paths": {"source": str(tmp_path), "build": str(build)},
                "configurations": [
                    {
                        "name": "Release",
                        "targets": [{"name": "server_dll", "jsonFile": "target-server_dll.json"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (reply / "target-server_dll.json").write_text(
        json.dumps(
            {
                "name": "server_dll",
                "compileGroups": [
                    {
                        "language": "C",
                        "compileCommandFragments": [
                            {"fragment": "/O2 /Gd"},
                            {"fragment": "/REBREW_TOOLCHAIN:msvc-6.0-sp5-pp"},
                        ],
                    },
                    {
                        "language": "C",
                        "compileCommandFragments": [{"fragment": "/Ox /Gd"}],
                    },
                ],
                "sources": [
                    {"path": "src/a/one.c", "compileGroupIndex": 0},
                    {"path": "src/b/two.c", "compileGroupIndex": 1},
                    {"path": "include/hdr.h"},
                ],
            }
        ),
        encoding="utf-8",
    )
    if ninja:
        extra = f" {ninja_extra_flag}" if ninja_extra_flag else ""
        (build / "build.ninja").write_text(
            f"build CMakeFiles/server_dll.dir/src/a/one.c.obj: C_COMPILER__server_dll_Release {tmp_path / 'src/a/one.c'}\n"
            f"  FLAGS = /nologo /O2 /Gd /REBREW_TOOLCHAIN:msvc-6.0-sp5-pp\n"
            f"build CMakeFiles/server_dll.dir/src/b/two.c.obj: C_COMPILER__server_dll_Release {tmp_path / 'src/b/two.c'}\n"
            f"  FLAGS = /nologo /Ox /Gd{extra}\n",
            encoding="utf-8",
        )
    if compile_commands:
        extra = f" {cc_extra_flag}" if cc_extra_flag else ""
        (build / "compile_commands.json").write_text(
            json.dumps(
                [
                    {
                        "directory": str(build),
                        "command": f"cl /nologo /O2 /Gd /REBREW_TOOLCHAIN:msvc-6.0-sp5-pp /Foone.obj -c {tmp_path / 'src/a/one.c'}",
                        "file": str(tmp_path / "src/a/one.c"),
                        "output": "CMakeFiles/server_dll.dir/src/a/one.c.obj",
                    },
                    {
                        "directory": str(build),
                        "command": f"cl /nologo /Ox /Gd{extra} /Fotwo.obj -c {tmp_path / 'src/b/two.c'}",
                        "file": str(tmp_path / "src/b/two.c"),
                        "output": "CMakeFiles/server_dll.dir/src/b/two.c.obj",
                    },
                ]
            ),
            encoding="utf-8",
        )
    return build


class TestCMakeFileApiAndCompileCommands:
    def test_shared_source_pin_belongs_to_the_linked_artifact(self, tmp_path: Path) -> None:
        import json

        from rebrew.buildsys.check import target_file_pin
        from rebrew.config import ProjectConfig

        build = _file_api_tree(tmp_path, compile_commands=True)
        reply = build / ".cmake/api/v1/reply"
        server_file = reply / "target-server_dll.json"
        server = json.loads(server_file.read_text())
        server["artifacts"] = [{"path": "server.dll"}]
        server_file.write_text(json.dumps(server))
        flags = "/REBREW_TOOLCHAIN:msvc-6.0 /Od /REBREW_TOOLCHAIN:msvc-5.0 /O2"
        client = {
            "artifacts": [{"path": "Release/client.exe"}],
            "sources": server["sources"][:1],
            "compileGroups": [{"compileCommandFragments": [{"fragment": flags}]}],
        }
        (reply / "client.json").write_text(json.dumps(client))
        model_file = reply / "codemodel-v2-abc.json"
        model = json.loads(model_file.read_text())
        model["configurations"].append(
            {"name": "ReleaseClient", "targets": [{"jsonFile": "client.json"}]}
        )
        model_file.write_text(json.dumps(model))
        source = tmp_path / "src/a/one.c"
        cfg = ProjectConfig(
            root=tmp_path, target_name="server.dll", all_targets=["server.dll", "client", "other"]
        )
        assert target_file_pin(source, cfg) == ("msvc-6.0-sp5-pp", "/O2 /Gd")
        cfg.target_name = "client"
        cfg.raw_link = build / "Release/client.exe"
        assert target_file_pin(source, cfg) == ("msvc-5.0", "/Od /O2")
        cfg.target_name = "other"
        cfg.raw_link = build / "other.exe"
        assert target_file_pin(source, cfg) == (None, "")

    def test_file_api_ninja_clean_and_drift(self, tmp_path: Path) -> None:
        clean = _file_api_tree(tmp_path / "clean", ninja=True)
        res = check(clean)
        assert res["status"] == "ok", res
        assert res["checked"] == 2
        assert res["drift"] == []

        drifted = _file_api_tree(tmp_path / "drift", ninja=True, ninja_extra_flag="/Ob1")
        res2 = check(drifted)
        assert res2["status"] == "drift"
        assert [d["flag"] for d in res2["drift"]] == ["/Ob1"]

    def test_file_api_missing_source_is_drift(self, tmp_path: Path) -> None:
        stale = _file_api_tree(tmp_path, sources=False, ninja=True)
        res = check(stale)
        assert res["status"] == "drift"
        assert "no longer exist" in res["message"]
        assert any(d["flag"] == "MISSING SOURCE" for d in res["drift"])

    def test_file_api_with_compile_commands_detects_flag_drift(self, tmp_path: Path) -> None:
        clean = _file_api_tree(tmp_path / "clean", compile_commands=True)
        assert check(clean)["status"] == "ok"

        drifted = _file_api_tree(tmp_path / "drift", compile_commands=True, cc_extra_flag="/Oa")
        res = check(drifted)
        assert res["status"] == "drift"
        assert [d["flag"] for d in res["drift"]] == ["/Oa"]

    def test_per_file_pin_reads_file_api_and_compile_commands(self, tmp_path: Path) -> None:
        from rebrew.buildsys.check import per_file_pin

        build = _file_api_tree(tmp_path)
        tc, flags = per_file_pin(tmp_path / "src/a/one.c", build)
        assert tc == "msvc-6.0-sp5-pp"
        assert "/O2" in flags and "/Gd" in flags
        tc2, flags2 = per_file_pin(tmp_path / "src/b/two.c", build)
        assert tc2 is None
        assert "/Ox" in flags2

        # Standalone compile_commands.json (no File API, no flags.make)
        import json

        cc_dir = tmp_path / "cc_build"
        cc_dir.mkdir()
        (cc_dir / "compile_commands.json").write_text(
            json.dumps(
                [
                    {
                        "directory": str(cc_dir),
                        "arguments": [
                            "cl",
                            "/nologo",
                            "/O2",
                            "/REBREW_TOOLCHAIN:msvc-6.0",
                            "-c",
                            str(tmp_path / "src/a/one.c"),
                        ],
                        "file": str(tmp_path / "src/a/one.c"),
                    }
                ]
            ),
            encoding="utf-8",
        )
        tc3, flags3 = per_file_pin(tmp_path / "src/a/one.c", cc_dir)
        assert tc3 == "msvc-6.0"
        assert flags3 == "/O2"

    def test_per_file_pin_cache_sees_a_reconfigured_reply_tree(self, tmp_path: Path) -> None:
        """The memoized File API model must not serve stale pins after a reconfigure."""
        import json
        import os

        from rebrew.buildsys.check import per_file_pin

        build = _file_api_tree(tmp_path)
        tc, _flags = per_file_pin(tmp_path / "src/a/one.c", build)
        assert tc == "msvc-6.0-sp5-pp"

        reply = build / ".cmake" / "api" / "v1" / "reply"
        target = json.loads((reply / "target-server_dll.json").read_text(encoding="utf-8"))
        target["compileGroups"][0]["compileCommandFragments"][1] = {
            "fragment": "/REBREW_TOOLCHAIN:msvc-5.0"
        }
        target_path = reply / "target-server_dll.json"
        target_path.write_text(json.dumps(target), encoding="utf-8")
        # Invalidate by identity, not by wall-clock luck: bump mtime past any
        # coarse-grained filesystem tick the first write landed on.
        st = target_path.stat()
        os.utime(target_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

        tc2, flags2 = per_file_pin(tmp_path / "src/a/one.c", build)
        assert tc2 == "msvc-5.0"
        assert "/O2" in flags2

    def test_compile_commands_only_with_ninja_checks_drift_and_freshness(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        src = tmp_path / "src/a/one.c"
        src.parent.mkdir(parents=True)
        src.write_text("int x;\n", encoding="utf-8")
        build = tmp_path / "build"
        build.mkdir()
        (build / "compile_commands.json").write_text(
            json.dumps(
                [
                    {
                        "directory": str(build),
                        "command": f"cl /nologo /O2 /Gd -c {src}",
                        "file": str(src),
                    }
                ]
            ),
            encoding="utf-8",
        )
        (build / "build.ninja").write_text(
            f"build CMakeFiles/app.dir/src/a/one.c.obj: C_COMPILER__app_Release {src}\n"
            "  FLAGS = /nologo /O2 /Gd\n",
            encoding="utf-8",
        )
        assert check(build)["status"] == "ok"

        monkeypatch.setattr(
            "shutil.which", lambda name: "/usr/bin/ninja" if name == "ninja" else None
        )
        # Freshness must not depend on Ninja's idle sentence wording: empty
        # stdout, a renamed ``ninja:`` status line, and today's
        # ``no work to do`` message all mean no recipes would run.
        for idle_stdout in (
            "ninja: no work to do.\n",
            "",
            "ninja: nothing left to build\n",
            "ninja: no work to do.\nninja: warning: unused pool\n",
        ):
            monkeypatch.setattr(
                build_check,
                "run_process_group",
                lambda *a, idle=idle_stdout, **k: subprocess.CompletedProcess(a[0], 0, idle, ""),
            )
            assert check(build, objects=True)["status"] == "ok", repr(idle_stdout)

        monkeypatch.setattr(
            build_check,
            "run_process_group",
            lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "[1/1] Building C object\n", ""),
        )
        stale = check(build, objects=True)
        assert stale["status"] == "drift"
        assert stale["drift"] == [{"obj": str(build), "flag": "STALE OBJECTS"}]

        # A status line plus a recipe still means work (do not stop at the
        # first ``ninja:`` prefix and call the tree fresh).
        monkeypatch.setattr(
            build_check,
            "run_process_group",
            lambda *a, **k: subprocess.CompletedProcess(
                a[0], 0, "ninja: warning: unused pool\ncc -c one.c -o one.o\n", ""
            ),
        )
        mixed = check(build, objects=True)
        assert mixed["status"] == "drift"
        assert mixed["drift"] == [{"obj": str(build), "flag": "STALE OBJECTS"}]

        # Hand-edit build.ninja to add an unrecorded flag.
        (build / "build.ninja").write_text(
            f"build CMakeFiles/app.dir/src/a/one.c.obj: C_COMPILER__app_Release {src}\n"
            "  FLAGS = /nologo /O2 /Gd /Ob1\n",
            encoding="utf-8",
        )
        drifted = check(build)
        assert drifted["status"] == "drift"
        assert [d["flag"] for d in drifted["drift"]] == ["/Ob1"]


def test_groups_exact_index_hands_out_copies_not_the_cache(tmp_path: Path) -> None:
    """A caller mutating its index must not poison the memoized File API index."""
    from rebrew.buildsys import check as build_check

    build = tmp_path / "build"
    build.mkdir()
    identity = (("index-1.json", 1, 1, 1),)
    groups = {"src/a.c": [["/O2"]]}
    first = build_check._groups_exact_index(build, None, groups, tmp_path, identity)
    first[0]["poison"] = (0, "poison")
    second = build_check._groups_exact_index(build, None, groups, tmp_path, identity)
    assert "poison" not in second[0]


def test_cc_pin_index_hands_out_copies_not_the_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller mutating its pins must not poison the memoized compile-commands pins."""
    import json

    from rebrew.buildsys import check as build_check

    monkeypatch.setattr(build_check, "is_racy_stat", lambda _ns: False)
    build = tmp_path / "build"
    build.mkdir()
    (build / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "directory": str(build),
                    "arguments": ["cl", "/O2", "-c", str(tmp_path / "one.c")],
                    "file": str(tmp_path / "one.c"),
                }
            ]
        ),
        encoding="utf-8",
    )
    cc = build_check.parse_compile_commands(build)
    assert cc is not None
    first_result = build_check._cc_pin_index(build, cc)
    assert first_result is not None
    first, _index = first_result
    key = next(iter(first))
    first[key] = ("evil", "/OPOISON")
    second_result = build_check._cc_pin_index(build, cc)
    assert second_result is not None
    second, _index2 = second_result
    assert second[key] != ("evil", "/OPOISON")
    assert build_check.per_file_pin(tmp_path / "one.c", build) != ("evil", "/OPOISON")
