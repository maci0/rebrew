"""BSS layout lookup, PE section reading and calibration rollback.

The rollback tests stub linking and compilation to exercise source restoration
and failure reporting without a toolchain image.
"""

from pathlib import Path
from typing import Any

import pytest

from rebrew.data.calibrate_bss import _layout_data_vs, read_data_vs

_FIXTURE = Path(__file__).parent / "fixtures" / "mini_pe.exe"


class TestLayoutDataVs:
    def _project(self, root: Path, toml: str) -> Path:
        (root / "rebrew-project.toml").write_text(toml, encoding="utf-8")
        return root

    def _pkg(self, root: Path, target: str, sections: str, base: int = 0) -> None:
        pkg = root / "layout" / target
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "rebrew-layout.toml").write_text(
            "[layout]\n"
            f'target = "{target}"\n'
            f"image_base = {base}\n"
            f"sections = [{sections}]\n"
            "imports = []\n"
            "exports = []\n",
            encoding="utf-8",
        )

    def test_reads_default_target_data_vs(self, tmp_path: Path) -> None:
        self._project(tmp_path, '[project]\ndefault_target = "A"\n')
        self._pkg(
            tmp_path, "A", '{ name = ".data", va = 0, raw = 0, vs = 4096, ptr = 0, chars = 0 }'
        )
        assert _layout_data_vs(tmp_path) == 4096

    def test_missing_layout_returns_none(self, tmp_path: Path) -> None:
        self._project(tmp_path, '[project]\ndefault_target = "A"\n')
        assert _layout_data_vs(tmp_path) is None

    def test_missing_toml_returns_none(self, tmp_path: Path) -> None:
        assert _layout_data_vs(tmp_path) is None

    def test_no_data_section_returns_none(self, tmp_path: Path) -> None:
        self._project(tmp_path, '[project]\ndefault_target = "A"\n')
        self._pkg(
            tmp_path, "A", '{ name = ".text", va = 0, raw = 0, vs = 128, ptr = 0, chars = 0 }'
        )
        assert _layout_data_vs(tmp_path) is None


class TestReadDataVs:
    def test_missing_data_section_raises(self) -> None:
        import pytest

        with pytest.raises(ValueError, match="no .data section"):
            read_data_vs(_FIXTURE)


class TestCalibrateLoop:
    """The in-place stub rewrite must be reverted when calibration fails."""

    def _project(self, tmp_path: Path) -> Path:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "A"\n[targets.A]\n', encoding="utf-8"
        )
        stub = tmp_path / "src" / "link_stubs.c"
        stub.parent.mkdir(parents=True)
        stub.write_text("char g_bss_tail[0x10];\n", encoding="utf-8")
        # The object a build left under the patched target dir (tmp_path).
        (tmp_path / "src" / "link_stubs.c.obj").write_bytes(b"")
        return stub

    def _invoke(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        monkeypatch.chdir(tmp_path)
        return CliRunner().invoke(app, ["build", "calibrate-bss", *args])

    def test_failed_compile_restores_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import subprocess

        from rebrew.data import calibrate_bss as cb

        stub = self._project(tmp_path)
        original = stub.read_text(encoding="utf-8")

        monkeypatch.setattr(
            cb,
            "find_link_cmd",
            lambda root, target=None, json_mode=False: (tmp_path, "true {out}", tmp_path),
        )
        # Raw .data VS is 0x10 against a 0x20 target, so the tail is rewritten
        # before the compile that then fails.
        monkeypatch.setattr(cb, "read_data_vs", lambda path: 0x10)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            # The raw link ("true ...") succeeds; the stub compile fails.
            if cmd[0] != "true":
                assert cmd[:4] == ["rebrew", "cmake-driver", "cl", "--"]
            rc = 0 if cmd[0] == "true" else 1
            return subprocess.CompletedProcess(cmd, rc, b"", b"boom")

        monkeypatch.setattr(cb, "run_process_group", fake_run)

        result = self._invoke(
            tmp_path, monkeypatch, "--stub", str(stub), "--target-vs", "0x20", "--json"
        )
        assert result.exit_code != 0
        assert stub.read_text(encoding="utf-8") == original

    def test_failed_compile_restores_cp1252_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A CP1252 comment in the stub must survive a failed calibrate restore.

        Concrete bytes: ``Caf\\xe9`` (é in CP1252).  An utf-8-only
        read/write path would replace it with U+FFFD and rewrite UTF-8.
        """
        import subprocess

        from rebrew.data import calibrate_bss as cb

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "A"\n[targets.A]\n', encoding="utf-8"
        )
        stub = tmp_path / "src" / "link_stubs.c"
        stub.parent.mkdir(parents=True)
        original = b"// Caf\xe9\nchar g_bss_tail[0x10];\n"
        stub.write_bytes(original)
        (tmp_path / "src" / "link_stubs.c.obj").write_bytes(b"")

        monkeypatch.setattr(
            cb,
            "find_link_cmd",
            lambda root, target=None, json_mode=False: (tmp_path, "true {out}", tmp_path),
        )
        monkeypatch.setattr(cb, "read_data_vs", lambda path: 0x10)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            # The raw link ("true ...") succeeds; the stub compile fails.
            rc = 0 if cmd[0] == "true" else 1
            return subprocess.CompletedProcess(cmd, rc, b"", b"boom")

        monkeypatch.setattr(cb, "run_process_group", fake_run)

        result = self._invoke(
            tmp_path, monkeypatch, "--stub", str(stub), "--target-vs", "0x20", "--json"
        )
        assert result.exit_code != 0
        assert stub.read_bytes() == original

    def test_failing_restore_reports_the_compile_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A restore that fails must not replace the failure being propagated.

        The stub is the user's real source; an OSError from the restore would
        otherwise surface as the exception and hide the compile failure that
        actually stopped the run.
        """
        import subprocess

        from rebrew.data import calibrate_bss as cb
        from rebrew.utils import atomic_write_text as real_write

        stub = self._project(tmp_path)
        seen = {"calibrated": False}

        def flaky_write(path: Path, text: str, **kwargs: Any) -> None:
            if Path(path) == stub and text != "char g_bss_tail[0x10];\n":
                seen["calibrated"] = True
                real_write(path, text, **kwargs)
                return
            if seen["calibrated"]:
                raise OSError("read-only file system")
            real_write(path, text, **kwargs)

        monkeypatch.setattr(
            cb,
            "find_link_cmd",
            lambda root, target=None, json_mode=False: (tmp_path, "true {out}", tmp_path),
        )
        monkeypatch.setattr(cb, "read_data_vs", lambda path: 0x10)
        monkeypatch.setattr(cb, "atomic_write_text", flaky_write)

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            rc = 0 if cmd[0] == "true" else 1
            return subprocess.CompletedProcess(cmd, rc, b"", b"boom")

        monkeypatch.setattr(cb, "run_process_group", fake_run)

        result = self._invoke(
            tmp_path, monkeypatch, "--stub", str(stub), "--target-vs", "0x20", "--json"
        )
        assert result.exit_code != 0
        # The compile failure is the reported error, not the restore OSError.
        # Rich wraps at the console width, and the message embeds a tmp path.
        output = " ".join(result.output.split())
        assert "stub compile failed" in output
        assert "read-only file system" in output

    def _cmake_build(self, tmp_path: Path) -> Path:
        """A CMake build tree whose link line names the stub's ``.c.obj``; returns that object."""
        target_dir = tmp_path / "build" / "CMakeFiles" / "A.dir"
        target_dir.mkdir(parents=True)
        (target_dir / "link.txt").write_text(
            "link /nologo CMakeFiles/A.dir/src/link_stubs.c.obj /out:a.dll\n", encoding="utf-8"
        )
        obj = target_dir / "src" / "link_stubs.c.obj"
        obj.parent.mkdir()
        obj.write_text("10", encoding="utf-8")
        return obj

    def test_recompiles_the_object_the_link_line_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each relink measures the recompiled stub, so calibration converges."""
        import json
        import re
        import subprocess

        from rebrew.data import calibrate_bss as cb

        stub = self._project(tmp_path)
        self._cmake_build(tmp_path)
        linked = {"vs": 0}

        def fake_run(
            cmd: list[str], cwd: Path, **kwargs: object
        ) -> subprocess.CompletedProcess[bytes]:
            if cmd[0] == "link":  # .data VS = 0x1000 + the tail the linked object holds
                linked["vs"] = 0x1000 + int((cwd / cmd[2]).read_text(encoding="utf-8"), 16)
            else:  # the compile writes the stub's tail to its /Fo path
                out = next(Path(a[3:]) for a in cmd if a.startswith("/Fo"))
                tail = re.search(r"\[0x([0-9a-f]+)\]", stub.read_text(encoding="utf-8"))
                assert tail is not None
                out.write_text(tail.group(1), encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        monkeypatch.setattr(cb, "run_process_group", fake_run)
        monkeypatch.setattr(cb, "read_data_vs", lambda path: linked["vs"])

        result = self._invoke(tmp_path, monkeypatch, "--target-vs", "0x1020", "--json")
        assert result.exit_code == 0, result.output
        assert [row["delta"] for row in json.loads(result.output)["iters"]] == [0x10, 0]
        assert stub.read_text(encoding="utf-8") == "char g_bss_tail[0x20];\n"

    def test_relinks_the_selected_target_in_a_multi_target_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The link whose ``/out:`` is the target, not the first ``CMakeFiles`` entry."""
        import subprocess

        from rebrew.data import calibrate_bss as cb

        stub = self._project(tmp_path)
        for name in ("a", "b"):
            target_dir = tmp_path / "build" / "CMakeFiles" / f"{name.upper()}.dir"
            (target_dir / "src").mkdir(parents=True)
            (target_dir / "link.txt").write_text(
                f"link /nologo CMakeFiles/{name.upper()}.dir/src/link_stubs.c.obj "
                f"/out:{name}.dll\n",
                encoding="utf-8",
            )
            (target_dir / "src" / "link_stubs.c.obj").write_text("10", encoding="utf-8")
        linked: list[str] = []

        def fake_run(
            cmd: list[str], cwd: Path, **kwargs: object
        ) -> subprocess.CompletedProcess[bytes]:
            if cmd[0] == "link":
                linked.append(cmd[2])
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        monkeypatch.setattr(cb, "run_process_group", fake_run)
        monkeypatch.setattr(cb, "read_data_vs", lambda path: 0x1020)
        result = self._invoke(
            tmp_path, monkeypatch, "--target", "b.dll", "--target-vs", "0x1020", "--json"
        )
        assert result.exit_code == 0, result.output
        assert linked == ["CMakeFiles/B.dir/src/link_stubs.c.obj"]
        assert stub.read_text(encoding="utf-8") == "char g_bss_tail[0x10];\n"

        linked.clear()
        result = self._invoke(tmp_path, monkeypatch, "--target", "c.dll", "--target-vs", "0x1020")
        assert result.exit_code != 0
        assert "unresolved CMake link output for 'c.dll'" in " ".join(result.output.split())
        assert linked == []

    def test_refuses_when_the_build_left_no_stub_object(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.data import calibrate_bss as cb

        stub = self._project(tmp_path)
        self._cmake_build(tmp_path).unlink()

        def no_run(cmd: list[str], **kwargs: object) -> None:
            raise AssertionError(f"ran {cmd[0]} without the stub object")

        monkeypatch.setattr(cb, "run_process_group", no_run)
        result = self._invoke(tmp_path, monkeypatch, "--target-vs", "0x1020")
        assert result.exit_code != 0
        assert "link_stubs.c.obj" in " ".join(result.output.split())
        assert stub.read_text(encoding="utf-8") == "char g_bss_tail[0x10];\n"

    def test_max_iters_must_be_positive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = self._project(tmp_path)
        result = self._invoke(
            tmp_path, monkeypatch, "--stub", str(stub), "--target-vs", "0x20", "--max-iters", "0"
        )
        assert result.exit_code != 0
        assert "max-iters" in result.output

    def test_bad_target_vs_errors_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = self._project(tmp_path)
        result = self._invoke(tmp_path, monkeypatch, "--stub", str(stub), "--target-vs", "nope")
        assert result.exit_code != 0
        assert "target-vs" in result.output


class TestDefaultTargetUnderProjectTable:
    def test_default_target_read_from_project_table(self, tmp_path: Path) -> None:
        """`default_target` lives under [project]; reading it at the top level
        always missed it and fell back to the FIRST declared target, so a
        multi-target project calibrated the wrong binary."""
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "B"\n', encoding="utf-8"
        )
        for target, vs in (("A", 111), ("B", 4096)):
            pkg = tmp_path / "layout" / target
            pkg.mkdir(parents=True)
            (pkg / "rebrew-layout.toml").write_text(
                "[layout]\n"
                f'target = "{target}"\n'
                "image_base = 0\n"
                f'sections = [{{ name = ".data", va = 0, raw = 0, vs = {vs}, ptr = 0, chars = 0 }}]\n'
                "imports = []\n"
                "exports = []\n",
                encoding="utf-8",
            )
        assert _layout_data_vs(tmp_path) == 4096
