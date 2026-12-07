"""Tests for rebrew.compiler.msvc16 — MSVC 1.52 (16-bit) compilation support."""

from __future__ import annotations

lazy from pathlib import Path

import pytest

from rebrew.compiler.msvc16 import Msvc16Error, compile_c
from rebrew.compiler.toolchain_paths import toolchains_repo

# The compile_c path symlinks the read-only vendored toolchain into the DOSBox
# sandbox; without recompile-toolchains/msvc/1.52-win16 vendored (CI: the tree is
# not committed) the whole class can only fail at staging, so skip rather than
# red.
_HAS_VENDORED_VC152 = (toolchains_repo() / "msvc" / "1.52-win16" / "source" / "BIN").is_dir()


def _fake_cl(monkeypatch, sandbox: Path) -> None:
    """Simulate a successful DOSBox run: write the CL log + a .OBJ."""

    def _run(args, **kwargs):
        (sandbox / "CLOUT.TXT").write_text("src.c\n", encoding="utf-8")
        (sandbox / "SRC.OBJ").write_bytes(b"\x80\x08\x00fake")
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run)


@pytest.mark.skipif(
    not _HAS_VENDORED_VC152,
    reason="vendored MSVC 1.52 toolchain not present (recompile-toolchains/msvc/1.52-win16)",
)
class TestCompileC:
    def test_compiles_and_finds_obj(self, tmp_path: Path, monkeypatch) -> None:
        src = tmp_path / "test.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "sandbox"
        _fake_cl(monkeypatch, workdir)
        r = compile_c(src, workdir)
        # Source is staged under the short 8.3-safe name SRC.C (CL 1.52
        # cannot open long filenames in DOSBox); the object keeps its stem.
        assert r.obj_path.name == "SRC.OBJ"  # FAT-uppercased
        assert "src.c" in r.log

    def test_long_source_name_compiles(self, tmp_path: Path, monkeypatch) -> None:
        """A long source basename (fcn_010015ec.c) must not reach CL verbatim
        — it would 8.3-truncate in DOSBox and fail with C1083."""
        src = tmp_path / "fcn_010015ec.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        workdir = tmp_path / "sandbox"
        _fake_cl(monkeypatch, workdir)
        r = compile_c(src, workdir)
        assert r.obj_path.name == "SRC.OBJ"

    def test_stages_toolchain_symlinks(self, tmp_path: Path, monkeypatch) -> None:
        src = tmp_path / "test.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        workdir = tmp_path / "sandbox"
        _fake_cl(monkeypatch, workdir)
        compile_c(src, workdir)
        assert (workdir / "BIN" / "CL.EXE").exists()
        assert (workdir / "INCLUDE").is_dir()
        assert (workdir / "LIB").is_dir()

    def test_no_obj_raises(self, tmp_path: Path, monkeypatch) -> None:
        src = tmp_path / "test.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")

        def _run_no_output(args, **kwargs):
            return type("R", (), {"returncode": 0})()

        monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run_no_output)
        with pytest.raises(Msvc16Error, match="no object"):
            compile_c(src, tmp_path / "sandbox")

    def test_missing_toolchain_raises(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(
            "rebrew.compiler.msvc16._find_vc152",
            lambda version: (_ for _ in ()).throw(Msvc16Error("not found")),
        )
        src = tmp_path / "test.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        with pytest.raises(Msvc16Error, match="not found"):
            compile_c(src, tmp_path / "sandbox")


class TestDosCommandInjection:
    """Flags splice into a DOSBox autoexec line; a DOS separator or ``%``
    in one would run a second DOS command instead of reaching CL."""

    @pytest.mark.parametrize(
        "flag", ["/c & echo pwned", "/D%PATH%", '/DNAME="x y"', "", "/c\nmount z /"]
    )
    def test_refuses_dos_separators(self, tmp_path: Path, flag: str) -> None:
        with pytest.raises(Msvc16Error, match="command separators"):
            compile_c("int x;\n", tmp_path, cflags=[flag])


class TestStageTreeSource:
    def test_symlink_failure_copies_tree(self, tmp_path: Path, monkeypatch) -> None:
        """Windows without Developer Mode cannot symlink; staging copies."""
        from rebrew.compiler.dosbox import stage_tree_source

        tree = tmp_path / "tree"
        for sub in ("BIN", "INCLUDE", "LIB"):
            (tree / sub).mkdir(parents=True)
            (tree / sub / "tool.exe").write_bytes(b"fake")
        sandbox = tmp_path / "sandbox"

        def _no_symlink(self, target, target_is_directory=False):
            raise OSError(22, "Invalid argument")

        monkeypatch.setattr(Path, "symlink_to", _no_symlink)
        stage_tree_source(sandbox, tree, "int f(void) { return 1; }\n")
        assert (sandbox / "BIN" / "tool.exe").read_bytes() == b"fake"
        assert (sandbox / "SRC.C").is_file()


class TestDosboxRunner:
    def test_run_dosbox_writes_conf(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.dosbox import run_dosbox

        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(cmd)
            return type("R", (), {"returncode": 0})()

        monkeypatch.setattr(
            "rebrew.compiler.dosbox.shutil.which", lambda *a, **k: "/usr/bin/dosbox"
        )
        monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run)
        run_dosbox(tmp_path, ["C:\\DCC.EXE hello.dpr"])
        conf = (tmp_path / "run.conf").read_text(encoding="utf-8")
        assert f'mount c "{tmp_path}"' in conf
        assert "C:\\DCC.EXE hello.dpr" in conf
        assert calls[0][0] == "dosbox"

    def test_missing_dosbox_raises(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.dosbox import DosboxError, run_dosbox

        monkeypatch.setattr("rebrew.compiler.dosbox.shutil.which", lambda *a, **k: None)
        with pytest.raises(DosboxError, match="dosbox"):
            run_dosbox(tmp_path, [])

    def test_nonzero_exit_raises_with_output(self, tmp_path: Path, monkeypatch) -> None:
        """A dosbox crash (nonzero exit) must surface its output, not leave
        callers reporting an empty compile log."""
        from rebrew.compiler.dosbox import DosboxError, run_dosbox

        def _run(cmd, **kwargs):
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": "SDL init failed"})()

        monkeypatch.setattr(
            "rebrew.compiler.dosbox.shutil.which", lambda *a, **k: "/usr/bin/dosbox"
        )
        monkeypatch.setattr("rebrew.compiler.dosbox.run_process_group", _run)
        with pytest.raises(DosboxError, match="SDL init failed"):
            run_dosbox(tmp_path, ["dir"])


class TestStaleOutputIsNotSuccess:
    def test_failed_compile_does_not_report_stale_obj(self, tmp_path: Path, monkeypatch) -> None:
        """A reused caller-supplied workdir keeps the previous run's SRC.OBJ, so
        a failed compile still found "output" and was reported as success."""
        tree = tmp_path / "vc152"
        for sub in ("BIN", "INCLUDE", "LIB"):
            (tree / sub).mkdir(parents=True)
        monkeypatch.setattr("rebrew.compiler.msvc16._find_vc152", lambda version: tree)
        monkeypatch.setattr("rebrew.compiler.dosbox.run_dosbox", lambda *a, **k: None)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        workdir = tmp_path / "sandbox"
        workdir.mkdir()
        (workdir / "SRC.OBJ").write_bytes(b"stale")
        with pytest.raises(Msvc16Error, match="no object"):
            compile_c(src, workdir)

    def test_stages_legacy_bytes_verbatim(self, tmp_path: Path, monkeypatch) -> None:
        """A CP1252 source must reach SRC.C byte-identical — UTF-8 replace
        would turn 0xE9 into U+FFFD and the DOS compiler would see wrong
        string-literal bytes."""
        tree = tmp_path / "vc152"
        for sub in ("BIN", "INCLUDE", "LIB"):
            (tree / sub).mkdir(parents=True)
        monkeypatch.setattr("rebrew.compiler.msvc16._find_vc152", lambda version: tree)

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
