"""`rebrew build cmake-flags`: the build must compile what the tools measure.

The command exists because a CMake build that reads the `.c`'s inline
``// CFLAGS:`` compiles a different translation unit than every rebrew tool,
which resolves flags from ``rebrew-functions.toml``.  guild-rebrew's
``gm_AllocSpieler`` ran that way: annotation ``/O2 /Gd /Oa``, metadata
``/Oa /Ow``, notes measured on the metadata, linked function 363 bytes behind.
"""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source, write_store_fixture
from typer.testing import CliRunner

from rebrew.buildsys.cmake_flags import HEADER, _defines, app, collect
from rebrew.cli import EXIT_ERROR
from rebrew.config import ProjectConfig, load_config
from rebrew.lint.cflags import codegen_cflags_key

TOML = """\
[project]
default_target = "server_dll"

[targets.server_dll]
binary = "original/server.dll"
format = "pe"
arch = "x86_32"
reversed_dir = "src/server_dll"
module = "SERVER"

[compiler]
profile = "msvc-6.0"
"""


def _project(tmp_path: Path, functions_toml: str, sources: dict[str, str]) -> ProjectConfig:
    write_source(tmp_path / "rebrew-project.toml", TOML, encoding="utf-8")
    (tmp_path / "src/server_dll").mkdir(parents=True, exist_ok=True)
    write_source(
        tmp_path / "src/rebrew-functions.toml",
        functions_toml
        if functions_toml.startswith("format = 3")
        else "format = 3\n" + functions_toml,
        encoding="utf-8",
    )
    for name, body in sources.items():
        write_source(tmp_path / "src/server_dll" / name, body, encoding="utf-8")
    return load_config(root=tmp_path, target="server_dll")


def test_metadata_flags_are_emitted(tmp_path: Path) -> None:
    """The TOML value wins; that is the command's purpose."""
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    files, problems, _notes = collect(cfg, "SERVER")
    assert problems == []
    assert list(files.values()) == ["/Ox /Gd"]


@pytest.mark.parametrize(
    "defines",
    [["REBREW_SERVER"], ['LABEL="ab"', r"PATH=C:\data", "CHOICES=a;b"]],
)
def test_target_defines_reach_annotated_and_listed_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defines: list[str]
) -> None:
    """CMake must retain the target branch used by test/verify, even for support C."""
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("cmake is required to check the generated source properties")
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd /DREBREW_ALLOW_NAKED"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
            "extra.c": "int extra(void) { return 1; }\n",
        },
    )
    (tmp_path / "rebrew-project.toml").write_text(
        TOML.replace('module = "SERVER"', 'module = "SERVER"\ndefines = ' + json.dumps(defines)),
        encoding="utf-8",
    )
    listed = tmp_path / "sources.txt"
    listed.write_text("src/server_dll/a.c\nsrc/server_dll/extra.c\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--json", "--sources-file", str(listed), "-o", "flags.cmake"])
    assert result.exit_code == 0, result.output
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.15)\nproject(check_defines NONE)\n"
        "include(flags.cmake)\n"
        "foreach(name a extra)\n"
        '  get_source_file_property(defs "${CMAKE_CURRENT_SOURCE_DIR}/src/server_dll/${name}.c" COMPILE_DEFINITIONS)\n'
        '  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/${name}.txt" "")\n'
        "  foreach(def IN LISTS defs)\n"
        '    file(APPEND "${CMAKE_CURRENT_BINARY_DIR}/${name}.txt" "${def}\\n")\n'
        "  endforeach()\n"
        "endforeach()\n",
        encoding="utf-8",
    )
    configured = subprocess.run(
        [cmake, "-S", str(tmp_path), "-B", str(tmp_path / "build")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    for name in ("a", "extra"):
        assert (tmp_path / "build" / f"{name}.txt").read_text().splitlines() == defines
    assert cli_payload(result)["defines"] == defines
    assert "DREBREW_ALLOW_NAKED" not in cli_payload(result)["files"]["src/server_dll/a.c"]


def test_target_defines_do_not_leak_between_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(
        tmp_path,
        "",
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\n/* ADDRESS: CLIENT 0x401000 */\nint a(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "CLIENT.0x401000": {"kind": "FUNCTION"},
                },
            )
        },
    )
    (tmp_path / "rebrew-project.toml").write_text(
        TOML.replace('module = "SERVER"', 'module = "SERVER"\ndefines = ["SERVER_BUILD"]')
        + '\n[targets.client]\nbinary = "original/client.exe"\nformat = "pe"\n'
        'arch = "x86_32"\nreversed_dir = "src/server_dll"\nmodule = "CLIENT"\n'
        'defines = ["CLIENT_BUILD"]\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    for target, define in [("server_dll", "SERVER_BUILD"), ("client", "CLIENT_BUILD")]:
        result = CliRunner().invoke(app, ["--json", "--dry-run", "--target", target])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["defines"] == [define]


@pytest.mark.parametrize("reverse", [False, True])
def test_shared_source_flags_are_scoped_in_one_cmake_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reverse: bool
) -> None:
    cmake = shutil.which("cmake")
    if cmake is None or shutil.which("cc") is None:
        pytest.skip("cmake and a C compiler are required for generated-rule checks")
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O1"\n["CLIENT.0x401000"]\ncflags = "/O2"\n',
        {
            "a.c": SourceFixture(
                "int a(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "CLIENT.0x401000": {"kind": "FUNCTION"},
                },
            )
        },
    )
    (tmp_path / "rebrew-project.toml").write_text(
        TOML.replace('module = "SERVER"', 'module = "SERVER"\ndefines = ["SERVER_BUILD"]')
        + '\n[targets.client]\nbinary = "original/client.exe"\nformat = "pe"\n'
        'arch = "x86_32"\nreversed_dir = "src/server_dll"\nmodule = "CLIENT"\n'
        'defines = ["CLIENT_BUILD", \'LABEL="ab"\', "CHOICES=a;b"]\n',
    )
    monkeypatch.chdir(tmp_path)
    for target, cmake_target in [("server_dll", "server_build"), ("client", "client_build")]:
        result = CliRunner().invoke(
            app,
            [
                "--json",
                "--target",
                target,
                "--cmake-target",
                cmake_target,
                "-o",
                f"{cmake_target}.cmake",
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["cmake_target"] == cmake_target
    includes = ["server_build", "client_build"]
    if reverse:
        includes.reverse()
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.15)\nproject(scoped C)\n"
        "set(CMAKE_EXPORT_COMPILE_COMMANDS ON)\n"
        + "".join(
            f"add_library({name} OBJECT src/server_dll/a.c)\n"
            for name in ("server_build", "client_build", "unrelated")
        )
        + "".join(f"include({name}.cmake)\n" for name in includes),
    )
    configured = subprocess.run(
        [cmake, "-S", str(tmp_path), "-B", str(tmp_path / "build")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    commands = json.loads((tmp_path / "build/compile_commands.json").read_text())
    # Non-vacuity: an empty compile_commands (or one missing either scoped
    # target) passed the loop below via only the else branch -- flags
    # leaking between targets, the bug under test, went unasserted.
    assert commands, "cmake produced no compile commands; scoped-flag checks would be vacuous"
    seen_targets = {
        label
        for command in commands
        if (
            label := (
                "server_build"
                if "server_build.dir" in command["command"]
                else "client_build"
                if "client_build.dir" in command["command"]
                else ""
            )
        )
    } - {""}
    assert seen_targets == {"server_build", "client_build"}, seen_targets
    for command in commands:
        argv = shlex.split(command["command"])
        if "server_build.dir" in command["command"]:
            assert "/O1" in argv and "/O2" not in argv
            assert "-DSERVER_BUILD" in argv and "-DCLIENT_BUILD" not in argv
            assert not any(arg.startswith("-DLABEL") for arg in argv)
        elif "client_build.dir" in command["command"]:
            assert "/O2" in argv and "/O1" not in argv
            assert "-DCLIENT_BUILD" in argv and "-DSERVER_BUILD" not in argv
            assert '-DLABEL="ab"' in argv and "-DCHOICES=a;b" in argv
        else:
            assert "/O1" not in argv and "/O2" not in argv
            assert not any(arg.startswith(("-DCLIENT_BUILD", "-DSERVER_BUILD")) for arg in argv)


@pytest.mark.parametrize("name", ["bad name", 'bad"name', "bad;name", "a::b", "$<NAME>"])
def test_invalid_cmake_target_preserves_existing_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _project(tmp_path, "", {})
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "flags.cmake"
    output.write_text("existing table\n")
    result = CliRunner().invoke(app, ["--json", "--cmake-target", name, "-o", str(output)])
    assert result.exit_code == EXIT_ERROR, result.output
    assert "CMake build target name" in str(cli_payload(result))
    assert output.read_text() == "existing table\n"


def test_scoped_include_requires_declared_cmake_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("cmake is required to check generated target validation")
    _project(tmp_path, "", {})
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app, ["--json", "--cmake-target", "missing_build", "-o", "flags.cmake"]
    )
    assert result.exit_code == 0, result.output
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.15)\nproject(scoped NONE)\ninclude(flags.cmake)\n"
    )
    configured = subprocess.run(
        [cmake, "-S", str(tmp_path), "-B", str(tmp_path / "build")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode != 0
    assert "Unknown CMake build target: missing_build" in configured.stderr


def test_conflicting_functions_in_one_file_are_reported(tmp_path: Path) -> None:
    """A TU compiles with one flag set, so this cannot be honoured silently."""
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd"\n["SERVER.0x10001020"]\ncflags = "/O2 /Ob0 /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n/* ADDRESS: SERVER 0x10001020 */\nint b(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "SERVER.0x10001020": {"kind": "FUNCTION"},
                },
            )
        },
    )
    files, problems, _notes = collect(cfg, "SERVER")
    assert "a.c" in problems[0]
    assert "/Ob0" in problems[0]
    assert files == {}  # no guess is emitted for the ambiguous file


def test_define_alone_is_not_a_conflict_and_is_not_emitted(tmp_path: Path) -> None:
    """`/DREBREW_ALLOW_NAKED` gates a reconstruction the shipped build must not
    compile, so a file whose functions differ only by it stays usable, and the
    define is dropped, visibly, rather than silently."""
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd /DREBREW_ALLOW_NAKED"\n["SERVER.0x10001020"]\ncflags = "/O2 /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n/* ADDRESS: SERVER 0x10001020 */\nint b(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "SERVER.0x10001020": {"kind": "FUNCTION"},
                },
            )
        },
    )
    files, problems, notes = collect(cfg, "SERVER")
    assert problems == []
    assert list(files.values()) == ["/O2 /Gd"]
    assert any("DREBREW_ALLOW_NAKED" in n for n in notes)


def test_codegen_key_ignores_order_and_defines() -> None:
    assert codegen_cflags_key("/Gd /O2") == codegen_cflags_key("/O2 /Gd")
    assert codegen_cflags_key("/O2 /Gd /DX=1") == codegen_cflags_key("/O2 /Gd")
    assert codegen_cflags_key("/O2 /Gd") != codegen_cflags_key("/O2 /Gd /Ow")
    assert _defines("/O2 /Gd /DX=1 -DY") == {"/DX=1", "-DY"}


def test_data_marker_does_not_count_as_a_function(tmp_path: Path) -> None:
    """A generated `// DATA:` blob in the same file carries no compile flags.

    Treating it as a function made the file look self-contradictory (default
    flags vs the function's `/Oy-`) and the command refused to emit anything --
    which broke the configure step of the build that consumes it.
    """
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd /Oy-"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10002000 */\nchar blob[4] = {0};\n/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10002000": {"kind": "DATA"}, "SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    files, problems, _notes = collect(cfg, "SERVER")
    assert problems == []
    assert list(files.values()) == ["/O2 /Gd /Oy-"]


def test_written_include_is_valid_cmake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The emitted include must be something CMake can swallow.

    Driven through the command, so the assertion reads the file the writer
    actually produced; a hand-built copy of the f-string would agree with
    itself no matter what the writer emitted.
    """
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd /Ow"\n',
        {
            "a b.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "flags.cmake"
    result = CliRunner().invoke(app, ["-o", str(out)])
    assert result.exit_code == 0, result.output
    assert out.read_text(encoding="utf-8") == HEADER + (
        'set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/server_dll/a b.c"\n'
        '    PROPERTIES COMPILE_FLAGS "/O2 /Gd /Ow")\n'
    )


def test_written_include_escapes_backslashes_and_quotes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Flags pass through as one quoted CMake argument, as with --cmake-target."""
    _project(
        tmp_path,
        "format = 3\n[\"SERVER.0x10001000\"]\ncflags = '/O2 /IC:\\VC98\\include'\n",
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "flags.cmake"
    result = CliRunner().invoke(app, ["-o", str(out)])
    assert result.exit_code == 0, result.output
    assert '    PROPERTIES COMPILE_FLAGS "/O2 /IC:\\\\VC98\\\\include")\n' in out.read_text(
        encoding="utf-8"
    )


def test_cli_json_dry_run_stdout_is_pure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``--json --dry-run`` must emit only JSON on stdout (no CMake include text)."""
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--json", "--dry-run"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert payload["written"] is None
    assert payload["problems"] == []
    assert "set_source_files_properties" not in result.stdout
    assert any(str(p).endswith("a.c") for p in payload["files"])


def test_cli_conflicting_flags_exit_error_with_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Conflicting per-file flags exit EXIT_ERROR and still emit a JSON envelope."""
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/O2 /Gd"\n["SERVER.0x10001020"]\ncflags = "/O2 /Ob0 /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n/* ADDRESS: SERVER 0x10001020 */\nint b(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "SERVER.0x10001020": {"kind": "FUNCTION"},
                },
            )
        },
    )
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--json", "-o", str(tmp_path / "out.cmake")])
    assert result.exit_code == EXIT_ERROR, result.output
    payload = cli_payload(result)
    assert payload["written"] is None
    assert payload["problems"]
    assert not (tmp_path / "out.cmake").exists()

    # Conflicts must fail under --dry-run too (preview is not a free pass).
    dry = CliRunner().invoke(app, ["--json", "--dry-run"])
    assert dry.exit_code == EXIT_ERROR
    assert cli_payload(dry)["problems"]


def test_toolchain_pin_reaches_the_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A per-function toolchain is written as the pseudo-flag the build driver honours.

    `rebrew build driver` selects the compiler per file from
    `/REBREW_TOOLCHAIN:<name>` in COMPILE_FLAGS, and `rebrew test` reads that
    pin back from the build tree, so the linked bytes and the score agree.
    """
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ntoolchain = "msvc-6.0"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            )
        },
    )
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "flags.cmake"
    result = CliRunner().invoke(app, ["-o", str(out), "--json"])
    assert result.exit_code == 0, result.output
    assert cli_payload(result)["notes"] == []
    assert 'COMPILE_FLAGS "/REBREW_TOOLCHAIN:msvc-6.0 ' in out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("stored", "flags"),
    [
        ("server_dll/lib.c", None),
        ("src/server_dll/lib.c", "/REBREW_TOOLCHAIN:msvc-4.2 /O2 /Gd"),
    ],
)
def test_a_library_row_binds_its_source_only_by_the_project_relative_spelling(
    tmp_path: Path, stored: str, flags: str | None
) -> None:
    """With the store in ``src/``, a LIBRARY row binds a compiled source project-relative.

    Every binding reader drops a metadata-relative LIBRARY spelling, so its pin
    must not reach the build either: the build would compile a file with a
    compiler the tools do not measure.
    """
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\nname = "lib_fn"\nsymbol = "_lib_fn"\n'
        f'kind = "LIBRARY"\nfile = "{stored}"\ntoolchain = "msvc-4.2"\n',
        {"lib.c": "int lib_fn(void) { return 0; }\n"},
    )
    assert cfg.metadata_dir == tmp_path / "src"
    files, problems, _notes = collect(cfg, "SERVER")
    assert problems == []
    assert {path.name: value for path, value in files.items()} == (
        {} if flags is None else {"lib.c": flags}
    )


def test_a_malformed_anchor_in_an_unindexed_source_refuses_the_flags(tmp_path: Path) -> None:
    """The binding read refuses the file, and the flags read fails with that refusal."""
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
            "b.c": "int pad; /* ADDRESS: SERVER 0x10002000 */\nint b(void) { return 0; }\n",
        },
    )
    with pytest.raises(ValueError, match=r"b\.c"):
        collect(cfg, "SERVER")


def test_two_toolchain_pins_in_one_file_are_a_problem(tmp_path: Path) -> None:
    """One file is one compile: functions pinned to different compilers cannot share it."""
    cfg = _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ntoolchain = "msvc-6.0"\n'
        '["SERVER.0x10001010"]\ntoolchain = "msvc-4.2"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n"
                "/* ADDRESS: SERVER 0x10001010 */\nint b(void) { return 0; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "SERVER.0x10001010": {"kind": "FUNCTION"},
                },
            )
        },
    )
    _files, problems, _notes = collect(cfg, "SERVER")
    assert len(problems) == 1
    assert "msvc-4.2" in problems[0] and "msvc-6.0" in problems[0]


def test_sources_file_unannotated_appears_in_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--sources-file`` entries without annotations must still show in ``--json``."""
    _project(
        tmp_path,
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
            "extra.c": "int extra(void) { return 1; }\n",
        },
    )
    listed = tmp_path / "sources.txt"
    listed.write_text("src/server_dll/a.c\nsrc/server_dll/extra.c\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--json", "--dry-run", "--sources-file", str(listed)])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert "src/server_dll/a.c" in payload["files"]
    assert "src/server_dll/extra.c" in payload["files"]
    assert payload["files"]["src/server_dll/a.c"] == "/Ox /Gd"


@pytest.mark.parametrize("listed_sources", [["src/server_dll/a.c"], []])
def test_sources_file_excludes_unselected_flag_conflicts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, listed_sources: list[str]
) -> None:
    """An unrelated TU cannot reject a selected build's flag table."""
    _project(
        tmp_path,
        '["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n'
        '["SERVER.0x10002000"]\ncflags = "/O1 /Gd"\n'
        '["SERVER.0x10002010"]\ncflags = "/O2 /Gd"\n',
        {
            "a.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
            "unselected.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10002000 */\nint b(void) { return 0; }\n"
                "/* ADDRESS: SERVER 0x10002010 */\nint c(void) { return 1; }\n",
                {
                    "SERVER.0x10002000": {"kind": "FUNCTION"},
                    "SERVER.0x10002010": {"kind": "FUNCTION"},
                },
            ),
        },
    )
    listed = tmp_path / "sources.txt"
    listed.write_text("\n".join(listed_sources), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--json", "--sources-file", str(listed), "-o", "flags.cmake"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert set(payload["files"]) == set(listed_sources)
    assert payload["problems"] == []
    assert "unselected.c" not in (tmp_path / "flags.cmake").read_text(encoding="utf-8")

    # Omitting the selection still checks every TU, including the conflict.
    all_sources = CliRunner().invoke(app, ["--json", "--dry-run"])
    assert all_sources.exit_code == EXIT_ERROR, all_sources.output
    assert len(cli_payload(all_sources)["problems"]) == 1


def test_shared_sources_are_collected(tmp_path: Path) -> None:
    """A shared file's marker for this target decides its CMake flags; the
    old reversed_dir-only rglob left every shared TU flagless in the build."""
    (tmp_path / "rebrew-project.toml").write_text(
        TOML.replace(
            'default_target = "server_dll"',
            'default_target = "server_dll"\nshared_dir = "src/shared"',
        ),
        encoding="utf-8",
    )
    (tmp_path / "src/server_dll").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src/shared").mkdir(parents=True, exist_ok=True)
    write_store_fixture(
        tmp_path / "src/rebrew-functions.toml",
        'format = 3\n["SERVER.0x10001000"]\ncflags = "/Ox /Gd"\n',
        encoding="utf-8",
    )
    write_source(
        tmp_path / "src/shared" / "common.c",
        "/* ADDRESS: SERVER 0x10001000 */\nint a(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
    )
    cfg = load_config(root=tmp_path, target="server_dll")
    files, problems, _notes = collect(cfg, "SERVER")
    assert problems == []
    assert any(Path(p).name == "common.c" and flags == "/Ox /Gd" for p, flags in files.items()), (
        files
    )
