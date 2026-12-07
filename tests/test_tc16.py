"""Tests for rebrew.compiler.tc16 — Turbo C++ 3.1 (16-bit DOS) compilation support."""

from __future__ import annotations

from pathlib import Path

import pytest

from rebrew.compiler.dosbox import make_sandbox_dir
from rebrew.compiler.tc16 import Tc16Error, compile_c

# The compile_c path symlinks the read-only vendored toolchain into the DOSBox
# sandbox; without the tree present (CI: trees are vendored into the
# recompile-toolchains checkout, not committed) the class can only fail at
# staging, so skip rather than red.
from rebrew.compiler.toolchain_paths import toolchains_repo

_REPO_TC16 = toolchains_repo() / "borland" / "3.1-win16" / "source"

#: The shared image wrapper lives in the sibling checkout (not this repo), so
#: these two tests can only run where it is present.
_WRAPPER_COMMON = toolchains_repo() / "base" / "wrapper-common.sh"


def _fake_tcc(monkeypatch, sandbox: Path) -> None:
    """Simulate a successful DOSBox run: write the TCC log + a .OBJ."""

    def _run(args, **kwargs):
        (sandbox / "TCOUT.TXT").write_text("src.c\n", encoding="utf-8")
        (sandbox / "SRC.OBJ").write_bytes(b"\x80\x08\x00fake")
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run)


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
class TestTc16Compile:
    def test_compile_c_produces_obj(self, tmp_path: Path, monkeypatch) -> None:
        _fake_tcc(monkeypatch, tmp_path)
        src = tmp_path / "add.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        res = compile_c(src, tmp_path)
        assert res.obj_path.exists()
        assert res.obj_path.name == "SRC.OBJ"

    def test_compile_c_no_object_raises(self, tmp_path: Path, monkeypatch) -> None:
        def _run(args, **kwargs):
            (tmp_path / "TCOUT.TXT").write_text("Error: cannot open", encoding="utf-8")

        monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run)
        src = tmp_path / "bad.c"
        src.write_text("int x;\n", encoding="utf-8")
        with pytest.raises(Tc16Error, match="produced no object"):
            compile_c(src, tmp_path)

    def test_compile_c_missing_toolchain_raises(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(
            "rebrew.compiler.tc16._find_tc16",
            lambda version="3.1": (_ for _ in ()).throw(Tc16Error("not vendored")),
        )
        with pytest.raises(Tc16Error, match="not vendored"):
            compile_c("int x;\n", tmp_path)


class TestDosCommandInjection:
    """Flags splice into a DOSBox autoexec line; a DOS separator or ``%``
    in one would run a second DOS command instead of reaching TCC."""

    @pytest.mark.parametrize(
        "flag", ["-c & echo pwned", "/D%PATH%", '-DNAME="x y"', "", "-c\nmount z /"]
    )
    def test_refuses_dos_separators(self, tmp_path: Path, flag: str) -> None:
        with pytest.raises(Tc16Error, match="command separators"):
            compile_c("int x;\n", tmp_path, cflags=[flag])


class TestFindStagedObjectUnicode:
    def test_nfd_object_matches_nfc_staged_name(self, tmp_path: Path) -> None:
        from rebrew.compiler.dosbox import find_staged_object

        (tmp_path / "cafe\u0301.OBJ").write_bytes(b"x")
        found = find_staged_object(tmp_path, "CAFÉ.C")
        assert found is not None
        assert found.name == "cafe\u0301.OBJ"

    def test_sharp_s_object_matches_expanded_staged_name(self, tmp_path: Path) -> None:
        from rebrew.compiler.dosbox import find_staged_object

        (tmp_path / "STRASSE.OBJ").write_bytes(b"x")
        found = find_staged_object(tmp_path, "straße.C")
        assert found is not None
        assert found.name == "STRASSE.OBJ"

    def test_drop_stale_object_unifies_spellings(self, tmp_path: Path) -> None:
        from rebrew.compiler.dosbox import _drop_stale_object

        (tmp_path / "cafe\u0301.OBJ").write_bytes(b"x")
        _drop_stale_object(tmp_path, "CAFÉ")
        assert list(tmp_path.iterdir()) == []


class TestHeadlessDosbox:
    """DOSBox must run fully headless — the dummy video/audio drivers are
    the guarantee that a compile never pops a window or touches audio."""

    def test_run_dosbox_env_is_headless(self, tmp_path: Path, monkeypatch) -> None:

        from rebrew.compiler import dosbox as dosbox_mod

        captured: dict = {}

        def _fake_run(args, **kwargs):
            captured["env"] = kwargs.get("env", {})
            return type("R", (), {"returncode": 0})()

        monkeypatch.setattr(dosbox_mod.shutil, "which", lambda _: "/usr/bin/dosbox")
        monkeypatch.setattr(dosbox_mod, "run_process_group", _fake_run)
        (tmp_path / "probe.c").write_text("int x;\n", encoding="utf-8")
        dosbox_mod.run_dosbox(tmp_path, ["dir"])
        env = captured["env"]
        assert env.get("SDL_VIDEODRIVER") == "dummy"
        assert env.get("SDL_AUDIODRIVER") == "dummy"

    @pytest.mark.skipif(
        not _WRAPPER_COMMON.is_file(),
        reason="recompile-toolchains checkout not present (base/wrapper-common.sh)",
    )
    def test_wrapper_common_dosbox_is_headless(self) -> None:
        text = _WRAPPER_COMMON.read_text(encoding="utf-8")
        assert "SDL_VIDEODRIVER=dummy" in text
        assert "SDL_AUDIODRIVER=dummy" in text


class TestDosboxDriverSync:
    """Keep the host and image DOSBox configurations in sync.

    The host compiler adapters use ``rebrew.compiler.dosbox``. The images
    use ``rebrew_dosbox_run`` from wrapper-common.sh. Both paths need the
    same headless settings.
    """

    @pytest.mark.skipif(
        not _WRAPPER_COMMON.is_file(),
        reason="recompile-toolchains checkout not present (base/wrapper-common.sh)",
    )
    def test_host_and_image_conf_templates_match(self) -> None:
        from rebrew.compiler import dosbox as dosbox_mod

        wtext = _WRAPPER_COMMON.read_text(encoding="utf-8")
        sandbox = "/tmp/sbx"
        autoexec = "C:\\BIN\\TCC.EXE -c t.c"

        # Host side: the shared conf builder.
        host_conf = dosbox_mod._build_dosbox_conf(Path(sandbox), [autoexec])

        # Image side: the wrapper's printf pair (header + body) builds the
        # same config; concatenate both single-quoted formats.
        import re

        m = re.search(
            r"printf '(\[sdl\][^']*)'\n\s*printf '(mount c[^']*)' \\",
            wtext,
        )
        assert m, "wrapper-common.sh conf printf not found"
        # Emulate shell printf escape handling: \\ -> backslash first, then
        # \n -> newline (a plain \n replace would turn \\n into '\<NL>' and
        # double every backslash before a newline).
        fmt = (
            (m.group(1) + m.group(2))
            .replace("\\\\", "\x00")
            .replace("\\n", "\n")
            .replace("\x00", "\\")
            .replace("%s", "{}")
        )
        image_conf = fmt.format(sandbox, autoexec)

        assert host_conf == image_conf, (
            "host and image DOSBox confs drifted — update both "
            "(src/rebrew/compiler/dosbox.py and recompile-toolchains/base/wrapper-common.sh)"
        )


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


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
def test_tc16_object_no_trailing_checksum_byte() -> None:
    """TCC/wcc16 LEDATA records end with an OMF checksum byte (whole-record
    sum ≡ 0 mod 256); the omf16 parser must drop it or the code slice
    carries a spurious trailing byte that breaks byte-matching."""

    from rebrew.compiler.tc16 import compile_c
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    wd = make_sandbox_dir("tc16-chk-")
    src = wd / "add.c"
    src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
    r = compile_c(src, wd, timeout=120)
    code, relocs, _ = parse_obj_symbol_and_relocs(r.obj_path, "_add")
    # The exact bytes of `add` in the TCC-built tc16_hello.exe fixture.
    assert code == bytes.fromhex("55 8b ec 8b 46 04 03 46 06 eb 00 5d c3")


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
def test_mz_fixture_add_matches() -> None:
    """End-to-end DOS match: the `add` function extracted from the MZ
    fixture at its discovered VA (0x291) equals the tc16-compiled code."""
    from types import SimpleNamespace

    from rebrew.compiler.compile import compile_and_compare
    from rebrew.compiler.tc16 import compile_c
    from rebrew.formats.binary_loader import extract_raw_bytes
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
    assert fixture.exists(), "tc16_hello.exe fixture missing"
    target = extract_raw_bytes(fixture, 0x291, 13)
    assert target == bytes.fromhex("55 8b ec 8b 46 04 03 46 06 eb 00 5d c3")

    wd = make_sandbox_dir("tc16-mz-")
    src = wd / "add.c"
    src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
    r = compile_c(src, wd, timeout=120)
    code, relocs, _ = parse_obj_symbol_and_relocs(r.obj_path, "_add")
    assert code == target
    res = compile_and_compare(
        SimpleNamespace(
            root=Path("."),
            compiler_profile="borland-3.1",
            compiler_command="TCC.EXE",
            compiler_runner="",
            posix_style=True,
            compiler_includes=wd,
            base_cflags="",
            cflags="",
            cflags_presets={},
            compile_timeout=240,
        ),
        src,
        "_add",
        target,
        [],
        use_cache=False,
    )
    assert res.status == "EXACT"


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
def test_mz_fixture_main_matches_with_reloc() -> None:
    """`main` from the MZ fixture calls `add` (e8 rel16) — the intra-binary
    call slot must be relocation-masked for the match (RELOC, 20/20)."""
    from types import SimpleNamespace

    from rebrew.compiler.compile import compile_and_compare
    from rebrew.compiler.tc16 import compile_c
    from rebrew.formats.binary_loader import extract_raw_bytes
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
    target = extract_raw_bytes(fixture, 0x29E, 20)
    assert target[:2] == bytes.fromhex("55 8b")  # push bp; mov bp,sp

    wd = make_sandbox_dir("tc16-mz-main-")
    src = wd / "main.c"
    src.write_text(
        "int add(int a, int b);\nint main(void) { return add(2, 3); }\n", encoding="utf-8"
    )
    r = compile_c(src, wd, timeout=120)
    code, relocs, _ = parse_obj_symbol_and_relocs(r.obj_path, "_main")
    assert code is not None
    assert any(k < 20 for k in (relocs or {}))  # the e8 call slot is a reloc
    res = compile_and_compare(
        SimpleNamespace(
            root=Path("."),
            compiler_profile="borland-3.1",
            compiler_command="TCC.EXE",
            compiler_runner="",
            posix_style=True,
            compiler_includes=wd,
            base_cflags="",
            cflags="",
            cflags_presets={},
            compile_timeout=240,
        ),
        src,
        "_main",
        target,
        [],
        use_cache=False,
    )
    assert res.status == "RELOC"
    assert res.match_percent == 100.0


_REPO_TC20 = toolchains_repo() / "borland" / "2.0-win16" / "source"


@pytest.mark.skipif(
    not (_REPO_TC20 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C 2.0 toolchain not present (recompile-toolchains/borland/2.0-win16)",
)
def test_tc20_compiles_and_parses() -> None:
    """Turbo C 2.0 (the 1988/89 compiler — Keen-era DOS games) compiles to
    the same Borland 16-bit OMF and parses through omf16 with the classic
    cdecl prologue (identical simple-function codegen to TCC 3.1)."""

    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    wd = make_sandbox_dir("tc20-")
    src = wd / "add.c"
    src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
    r = compile_c(src, wd, timeout=120, version="2.0")
    code, relocs, _ = parse_obj_symbol_and_relocs(r.obj_path, "_add")
    assert code == bytes.fromhex("55 8b ec 8b 46 04 03 46 06 eb 00 5d c3")
    assert relocs == {}
    assert "Turbo C" in r.log or "Version 2" in r.log


@pytest.mark.skipif(
    not (_REPO_TC16 / "BIN" / "TCC.EXE").exists(),
    reason="vendored Turbo C++ 3.1 toolchain not present (recompile-toolchains/borland/3.1-win16)",
)
def test_tc16_pascal_symbol_matches_via_cdecl_name() -> None:
    """A `pascal` function compiles to an UPPERCASE no-underscore OMF symbol
    (FCN_042E); looking it up by the C-level name (_fcn_042e) must resolve."""

    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    wd = make_sandbox_dir("tc16-pascal-")
    src = wd / "f.c"
    src.write_text("int pascal fcn_042e(int a, int b) { return a + b; }\n", encoding="utf-8")
    r = compile_c(src, wd, timeout=120, version="3.1")
    code, relocs, _ = parse_obj_symbol_and_relocs(r.obj_path, "_fcn_042e")
    assert code is not None
    # pascal pushes args left-to-right, so [bp+4] is the LAST arg.
    assert code == bytes.fromhex("55 8b ec 8b 46 06 03 46 04 eb 00 5d c2 04 00")


class TestStaleOutputIsNotSuccess:
    def test_failed_compile_does_not_report_stale_obj(self, tmp_path: Path, monkeypatch) -> None:
        """A reused caller-supplied workdir keeps the previous run's SRC.OBJ, so
        a failed compile still found "output" and was reported as success."""
        from rebrew.compiler.tc16 import Tc16Error, compile_c

        tree = tmp_path / "borland-3.1"
        for sub in ("BIN", "INCLUDE", "LIB"):
            (tree / sub).mkdir(parents=True)
        monkeypatch.setattr("rebrew.compiler.tc16._find_tc16", lambda version="3.1": tree)
        monkeypatch.setattr("rebrew.compiler.dosbox.run_dosbox", lambda *a, **k: None)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        workdir = tmp_path / "sandbox"
        workdir.mkdir()
        (workdir / "SRC.OBJ").write_bytes(b"stale")
        with pytest.raises(Tc16Error, match="no object"):
            compile_c(src, workdir)

    def test_stages_legacy_bytes_verbatim(self, tmp_path: Path, monkeypatch) -> None:
        """CP1252 source bytes must reach SRC.C unchanged (no UTF-8 replace)."""
        from rebrew.compiler.tc16 import compile_c

        tree = tmp_path / "borland-3.1"
        for sub in ("BIN", "INCLUDE", "LIB"):
            (tree / sub).mkdir(parents=True)
        monkeypatch.setattr("rebrew.compiler.tc16._find_tc16", lambda version="3.1": tree)
        staged: dict[str, bytes] = {}

        def _capture(sandbox: Path, *_a, **_k) -> None:
            staged["src"] = (sandbox / "SRC.C").read_bytes()
            (sandbox / "SRC.OBJ").write_bytes(b"\x80\x08")

        monkeypatch.setattr("rebrew.compiler.dosbox.run_dosbox", _capture)
        raw = b'char *s = "Caf\xe9";\nint f(void) { return 0; }\n'
        src = tmp_path / "cafe.c"
        src.write_bytes(raw)
        workdir = tmp_path / "sandbox"
        compile_c(src, workdir)
        assert staged["src"] == raw
