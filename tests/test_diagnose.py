"""Tests for `rebrew diagnose` — the compile-config resolution trace.

Walks the declared-dependency chain (per-function metadata → nearest
rebrew-libraries.toml → project defaults) for a source file and validates the
declarations (unknown toolchains, preset contradictions, family drift).
"""

from __future__ import annotations

from types import SimpleNamespace
lazy from pathlib import Path

from source_util import SourceFixture, write_source

from rebrew.diagnose import _warnings_for, diagnose_source


def _cfg(tmp_path: Path, **over: object) -> SimpleNamespace:
    """A minimal project config (SimpleNamespace — diagnose reads via getattr)."""
    base: dict[str, object] = {
        "root": tmp_path,
        "metadata_dir": tmp_path,
        "compiler_profile": "msvc-6.0",
        "cflags": "",
        "cflags_explicit": False,
        "cflags_presets": {},
        "posix_style": False,
    }
    base.update(over)
    return SimpleNamespace(**base)


def _src(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    write_source(path, body, encoding="utf-8")
    return path


def _lib(tmp_path: Path, body: str) -> Path:
    lib = tmp_path / "lib"
    lib.mkdir(exist_ok=True)
    write_source(lib / "rebrew-libraries.toml", body, encoding="utf-8")
    return lib


_FN = SourceFixture(
    "/* ADDRESS: DEMO 0x01001000 */\nint f(int a) {{ return a + 1; }}\n",
    {"DEMO.0x01001000": {"kind": "FUNCTION"}},
)


class TestDiagnoseSource:
    def test_project_default_chain(self, tmp_path: Path) -> None:
        src = _src(tmp_path, "f.c", _FN)
        entry = diagnose_source(_cfg(tmp_path), src)
        fn = entry["functions"][0]
        assert fn["va"] == 0x01001000
        assert [s["source"] for s in fn["steps"]] == ["function", "library", "project"]
        assert fn["steps"][0] == {"source": "function", "toolchain": "", "cflags": ""}
        assert fn["steps"][1] == {"source": "library", "path": None}
        assert fn["effective"] == {"toolchain": "msvc-6.0", "cflags": "/O2 /Gd"}
        assert fn["warnings"] == []

    def test_library_preset_chain(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'library = "watcom-runtime"\n')
        src = _src(
            lib,
            "g.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01002000 */\nint g(int a) { return a * 2; }\n",
                {"DEMO.0x01002000": {"kind": "FUNCTION"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        lib_step = fn["steps"][1]
        assert lib_step["presets"] == ["watcom-runtime"]
        assert fn["effective"] == {"toolchain": "watcom-2.0-win32", "cflags": "-ot"}
        assert fn["warnings"] == []

    def test_function_metadata_beats_all(self, tmp_path: Path) -> None:
        src = _src(
            tmp_path,
            "f2.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01003000 */\n\n\nint f2(int a) { return a - 1; }\n",
                {
                    "DEMO.0x01003000": {
                        "kind": "FUNCTION",
                        "toolchain": "msvc-6.0-sp6",
                        "cflags": "/O1",
                    }
                },
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert fn["steps"][0] == {
            "source": "function",
            "toolchain": "msvc-6.0-sp6",
            "cflags": "/O1",
        }
        assert fn["effective"] == {"toolchain": "msvc-6.0-sp6", "cflags": "/O1"}

    def test_explicit_empty_cflags_suppresses_fallback(self, tmp_path: Path) -> None:
        src = _src(tmp_path, "f.c", _FN)
        cfg = _cfg(tmp_path, cflags="", cflags_explicit=True)
        fn = diagnose_source(cfg, src)["functions"][0]
        assert fn["effective"]["cflags"] == ""  # no silent /O2 /Gd

    def test_posix_profile_no_fallback(self, tmp_path: Path) -> None:
        src = _src(tmp_path, "f.c", _FN)
        cfg = _cfg(tmp_path, compiler_profile="mingw-16.2.0", posix_style=True)
        fn = diagnose_source(cfg, src)["functions"][0]
        assert fn["effective"]["cflags"] == ""

    def test_no_annotations_reports_default(self, tmp_path: Path) -> None:
        src = _src(tmp_path, "plain.c", "int f(int a) { return a; }\n")
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert fn["va"] is None
        assert fn["effective"] == {"toolchain": "msvc-6.0", "cflags": "/O2 /Gd"}


class TestDeclaredResolutionValidation:
    def test_unknown_function_toolchain_warning(self, tmp_path: Path) -> None:
        src = _src(
            tmp_path,
            "bad.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01004000 */\n\nint bad(int a) { return a; }\n",
                {"DEMO.0x01004000": {"kind": "FUNCTION", "toolchain": "msvc9"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert any("unknown toolchain 'msvc9'" in w for w in fn["warnings"])

    def test_unknown_library_toolchain_warning(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'toolchain = "msvc9"\n')
        src = _src(
            lib,
            "g.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01005000 */\nint g(int a) { return a; }\n",
                {"DEMO.0x01005000": {"kind": "FUNCTION"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert any("unknown toolchain 'msvc9'" in w for w in fn["warnings"])

    def test_preset_contradiction_warning(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'library = "watcom-runtime"\n')
        src = _src(
            lib,
            "g.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01006000 */\n\nint g(int a) { return a; }\n",
                {"DEMO.0x01006000": {"kind": "FUNCTION", "toolchain": "msvc-6.0"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert any("watcom-runtime" in w and "conflicting" in w for w in fn["warnings"])

    def test_family_mismatch_warning(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'toolchain = "watcom-2.0-win32"\n')
        src = _src(
            lib,
            "g.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01007000 */\n\nint g(int a) { return a; }\n",
                {"DEMO.0x01007000": {"kind": "FUNCTION", "toolchain": "msvc-6.0"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert any("family msvc" in w and "family watcom" in w for w in fn["warnings"])

    def test_consistent_declarations_no_warnings(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'toolchain = "watcom-2.0-win32"\n')
        src = _src(
            lib,
            "g.c",
            SourceFixture(
                "/* ADDRESS: DEMO 0x01008000 */\nint g(int a) { return a; }\n",
                {"DEMO.0x01008000": {"kind": "FUNCTION"}},
            ),
        )
        fn = diagnose_source(_cfg(tmp_path), src)["functions"][0]
        assert fn["warnings"] == []

    def test_second_preset_contradiction_warned(self) -> None:
        """Every declared preset is validated — a contradiction in
        presets[1] must warn even when presets[0] is consistent."""
        steps = [
            {"source": "function", "toolchain": "", "cflags": ""},
            {
                "source": "library",
                "path": "rebrew-libraries.toml",
                "toolchain": "msvc-6.0",
                "cflags": "",
                "presets": ["msvcrt-static", "watcom-runtime"],
            },
        ]
        warnings = _warnings_for(steps, "msvc-6.0")
        assert any("watcom-runtime" in w and "conflicting" in w for w in warnings)
        assert not any("msvcrt-static" in w and "conflicting" in w for w in warnings)


class TestWarningsHelper:
    def test_empty_steps_no_warnings(self) -> None:
        assert _warnings_for([], None) == []

    def test_unknown_toolchain_flags_library_declaration(self, tmp_path: Path) -> None:
        lib = _lib(tmp_path, 'toolchain = "msvc9"\n')
        steps = [
            {"source": "function", "toolchain": "", "cflags": ""},
            {
                "source": "library",
                "path": str(lib / "rebrew-libraries.toml"),
                "toolchain": "msvc9",
                "cflags": "",
                "presets": [],
            },
        ]
        warnings = _warnings_for(steps, None)
        assert any("unknown toolchain 'msvc9'" in w for w in warnings)


def test_cmake_pin_is_the_effective_compile_when_metadata_is_silent(tmp_path: Path) -> None:
    """`rebrew test` compiles a CMake-pinned file with the pin; the trace says so."""
    from test_build_check import BUILD_MAKE, _tree

    build = _tree(tmp_path, BUILD_MAKE)
    src = tmp_path / "src" / "a" / "one.c"
    write_source(src, _FN, encoding="utf-8")
    fn = diagnose_source(_cfg(tmp_path, build_dir=build), src)["functions"][0]
    # per_file_pin joins a token set, so the flag order varies between processes.
    step = fn["steps"][-1]
    assert (step["source"], step["toolchain"]) == ("cmake", "msvc-6.0-sp5-pp")
    assert fn["effective"]["toolchain"] == "msvc-6.0-sp5-pp"
    for flags in (step["cflags"], fn["effective"]["cflags"]):
        assert sorted(flags.split()) == ["/Gd", "/O2"]
