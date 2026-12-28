"""Tests for rebrew.doctor.checks: check_compiler / check_runner branches."""

from pathlib import Path
from types import SimpleNamespace

import pytest
from cli_json import cli_payload
from source_util import write_store_fixture

from rebrew.doctor import check_compiler, check_runner
from rebrew.doctor.checks import FAIL, OK, SKIP, WARN


def _cfg(**overrides: object) -> SimpleNamespace:
    defaults: dict = {
        "compiler_command": "gcc",
        "root": Path("/tmp/proj"),
        "compiler_runner": "",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestCheckCompiler:
    def test_x86_16_target_warns_not_fails(self) -> None:
        """A 16-bit target without a compatible configured toolchain produces a warning."""
        result = check_compiler(_cfg(arch="x86_16", compiler_command="wine missing/CL.EXE"))
        assert result.status == WARN
        assert "16-bit" in result.message

    def test_x86_16_with_msvc152_checks_image(self, monkeypatch) -> None:
        """With the msvc-1.52 profile configured, the compiler check must
        validate the docker image (execution is docker-only), not hand-wave
        with the stale 'future 16-bit profile' notice."""
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        result = check_compiler(
            _cfg(
                arch="x86_16",
                compiler_profile="msvc-1.52",
                compiler_command="",
            )
        )
        assert result.status == FAIL  # image not built -> real failure
        assert "not built" in result.message
        assert "toolchain build" in (result.fix or "")
        # and a built image passes
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        result2 = check_compiler(
            _cfg(
                arch="x86_16",
                compiler_profile="msvc-1.52",
                compiler_command="toolchain/msvc/1.52-win16/BIN/CL.EXE",
                root=Path("/"),
            )
        )
        assert result2.status == OK
        assert "future" not in (result2.fix or "")

    def test_x86_32_target_still_checks(self) -> None:
        result = check_compiler(_cfg(arch="x86_32", compiler_command=""))
        assert result.status == FAIL


class TestCompilerAvailability:
    @pytest.mark.parametrize("present", [False, True])
    def test_delphi_uses_the_image_check_without_host_dosbox(
        self, monkeypatch: pytest.MonkeyPatch, present: bool
    ) -> None:
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda _tag: present)
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda _exe: None)
        result = check_compiler(
            _cfg(arch="x86_16", compiler_profile="delphi-1.0", compiler_command="")
        )
        assert result.status == (OK if present else FAIL)

    def test_shlex_valueerror_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Unbalanced quotes → shlex.split raises → plain split fallback."""
        import shlex

        monkeypatch.setattr(shlex, "split", lambda s: (_ for _ in ()).throw(ValueError()))
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: f"/usr/bin/{exe}")
        result = check_compiler(_cfg(compiler_command='gcc "unclosed'))
        assert result.status == OK

    def test_exe_not_in_path_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: None)
        result = check_compiler(_cfg(compiler_command="clang-99"))
        assert result.status == FAIL
        assert "not found in PATH" in result.message

    def test_native_compiler_pass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: f"/usr/bin/{exe}")
        result = check_compiler(_cfg(compiler_command="gcc"))
        assert result.status == OK

    def test_wine_not_installed_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: None)
        result = check_compiler(_cfg(compiler_command="wine CL.EXE"))
        assert result.status == FAIL
        assert "Wine is not installed" in result.message

    def test_wine_cl_missing_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(
            _cfg(compiler_command="wine tools/CL.EXE", root=Path("/tmp/msvc-6.0toolchain"))
        )
        assert result.status == FAIL
        assert "CL.EXE not found" in result.message
        assert "34d4fc4004e880b8d5c44ae5babd7229eeaad993" in result.fix  # pinned msvc-6.0 commit

    def test_wine_cl_missing_msvc400_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(
            _cfg(compiler_command="wine tools/CL.EXE", root=Path("/opt/msvc-4.0"))
        )
        assert (
            "https://github.com/archaic-toolchains/msvc400/releases/download/2026-11-10/MSVC400-master.tar.gz"
            in result.fix
        )

    @pytest.mark.parametrize(
        ("root", "command", "needle"),
        [
            # The SP3 toolchain is OmniBlade's `msvc6.3`, kept in archaic-toolchains, not itsmattkc.
            (
                "/opt/msvc-6.0-sp3-win32",
                "wine Bin/CL.EXE",
                "https://github.com/archaic-toolchains/msvc600-win9x/releases/download/2026-11-10/msvc6.3.tar.gz",
            ),
            # VC5.0 (archaic-msvc) gets the codeload URL, not itsmattkc.
            ("/opt/msvc-5.0-win32", "wine bin/cl.exe", "archaic-msvc"),
            ("/opt/msvc-5.0-win32", "wine bin/cl.exe", "msvc500"),
            ("/opt/wcc11", "wine bin/wcc.exe", "Watcom"),
        ],
    )
    def test_wine_cl_missing_hint(
        self, monkeypatch: pytest.MonkeyPatch, root: str, command: str, needle: str
    ) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(_cfg(compiler_command=command, root=Path(root)))
        assert needle in result.fix
        if root.endswith("msvc-6.0-sp3-win32"):
            assert "itsmattkc" not in result.fix  # must not hit the SP6-era hint

    def test_wine_cl_missing_msvc70_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(
            _cfg(compiler_command="wine Bin/cl.exe", root=Path("/opt/msvc-7.0-win32"))
        )
        # The msvc7.0.tar.gz mirror carries the 7.1 compiler, not msvc-7.0's.
        assert "rebrew toolchain vendor msvc-7.0" in result.fix
        assert "msvc7.0.tar.gz" not in result.fix

    def test_wine_cl_missing_msvc_6_06_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(
            _cfg(compiler_command="wine Bin/CL.EXE", root=Path("/opt/msvc-6.0-sp6-win32"))
        )
        assert (
            "https://github.com/archaic-toolchains/msvc600-win9x/releases/download/2026-11-10/msvc6.6.tar.gz"
            in result.fix
        )

    def test_wine_smoke_test_pass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        cl = Path("/tmp/proj/tools/CL.EXE")
        cl.parent.mkdir(parents=True, exist_ok=True)
        cl.touch()

        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )

        def _run(*a, **k):
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        # The smoke test calls rebrew.utils.run_process_group (kills the process
        # group on timeout), not subprocess.run; patch it or real wine runs.
        monkeypatch.setattr("rebrew.utils.run_process_group", _run)
        result = check_compiler(_cfg(compiler_command=f"wine {cl}", root=Path("/tmp/proj")))
        assert result.status == OK
        assert "reachable" in result.message

    def test_wine_smoke_timeout_warns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import subprocess

        cl = Path("/tmp/proj/tools/CL.EXE")
        cl.parent.mkdir(parents=True, exist_ok=True)
        cl.touch()
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )

        def _run(*a, **k):
            raise subprocess.TimeoutExpired("wine", 10)

        monkeypatch.setattr("rebrew.utils.run_process_group", _run)
        result = check_compiler(_cfg(compiler_command=f"wine {cl}", root=Path("/tmp/proj")))
        assert result.status == WARN
        assert "timed out" in result.message

    def test_wine_smoke_filenotfound_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        cl = Path("/tmp/proj/tools/CL.EXE")
        cl.parent.mkdir(parents=True, exist_ok=True)
        cl.touch()
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )

        def _run(*a, **k):
            raise FileNotFoundError("wine")

        monkeypatch.setattr("rebrew.utils.run_process_group", _run)
        result = check_compiler(_cfg(compiler_command=f"wine {cl}", root=Path("/tmp/proj")))
        assert result.status == FAIL
        assert "Failed to invoke Wine" in result.message

    def test_wine_backslash_cl_path_not_mangled(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A Windows-path CL (``wine tools\\CL.EXE``) keeps its backslashes.

        POSIX ``shlex.split`` would read the second token as
        ``toolsCL.EXE`` and report the absent *mangled* path, hiding the
        configured one; ``safe_shlex_split`` is the shared compiler-command
        splitter every compile path already uses.
        """
        cl = tmp_path / "tools" / "CL.EXE"
        cl.parent.mkdir(parents=True)
        cl.touch()
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        monkeypatch.setattr(
            "rebrew.utils.run_process_group",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout=b"", stderr=b""),
        )
        result = check_compiler(_cfg(compiler_command=r"wine tools\CL.EXE", root=tmp_path))
        assert result.status == OK
        assert "CL.EXE not found" not in result.message

    def test_wine_without_cl_path_warns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(_cfg(compiler_command="wine"))
        assert result.status == WARN
        assert "no CL.EXE path specified" in result.message


class TestCheckRunner:
    def test_no_runner_pass(self) -> None:
        result = check_runner(_cfg())
        assert result.status == OK

    def test_runner_in_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: f"/usr/bin/{exe}")
        result = check_runner(_cfg(compiler_runner="wibo"))
        assert result.status == OK

    def test_wibo_found_via_finder(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: None)
        monkeypatch.setattr("rebrew.wibo.find_wibo", lambda root: Path("/tmp/wibo"))
        result = check_runner(_cfg(compiler_runner="wibo"))
        assert result.status == OK
        assert "wibo found" in result.message

    def test_wibo_missing_warns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: None)
        monkeypatch.setattr("rebrew.wibo.find_wibo", lambda root: None)
        result = check_runner(_cfg(compiler_runner="wibo"))
        assert result.status == WARN
        assert "wibo not found" in result.message

    def test_wine_runner_pass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_runner(_cfg(compiler_runner="wine"))
        assert result.status == OK

    def test_wine_with_wibo_available_keeps_wine_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """wine configured + a wibo binary around → informational note, NOT a
        recommended switch: wibo fails on some tools, wine is the compatible
        default (the docker images also run wine by default)."""
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        monkeypatch.setattr("rebrew.wibo.find_wibo", lambda root: Path("/tmp/wibo"))
        result = check_runner(_cfg(compiler_runner="wine"))
        assert result.status == OK
        assert "wibo" in result.message
        assert "fails on some tools" in result.message
        assert (result.fix or "") == ""

    def test_unknown_runner_warns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda exe: None)
        result = check_runner(_cfg(compiler_runner="mystery"))
        assert result.status == WARN
        assert "Unknown runner" in result.message


class TestCheckCompilerMore:
    def test_wine_cl_missing_msvc420_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.doctor.shutil.which", lambda exe: "/usr/bin/wine" if exe == "wine" else None
        )
        result = check_compiler(
            _cfg(compiler_command="wine tools/CL.EXE", root=Path("/opt/msvc-4.2"))
        )
        # The hint must match the PINNED ToolchainSource (archaic-msvc/msvc420),
        # not the older itsmattkc mirror: vendor reproduces the vendored tree.
        assert "archaic-msvc/msvc420" in result.fix
        assert "itsmattkc" not in result.fix


class TestCheckMetadataFiles:
    def test_missing_metadata_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_metadata_files

        cfg = SimpleNamespace(metadata_dir=tmp_path)
        result = check_metadata_files(cfg)  # type: ignore[arg-type]
        assert result.status == WARN
        assert "Missing" in result.message

    def test_present_metadata_passes(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_metadata_files

        write_store_fixture(tmp_path / "rebrew-functions.toml", "", encoding="utf-8")
        write_store_fixture(tmp_path / "rebrew-data.toml", "", encoding="utf-8")
        cfg = SimpleNamespace(metadata_dir=tmp_path)
        result = check_metadata_files(cfg)  # type: ignore[arg-type]
        assert result.status == OK


class TestDoctorCli:
    def _invoke(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]) -> object:
        from typer.testing import CliRunner

        from rebrew.doctor import app

        def _run_doctor(target=None):
            from rebrew.doctor import DoctorReport

            return DoctorReport(checks=[])

        monkeypatch.setattr("rebrew.doctor.run_doctor", _run_doctor)
        return CliRunner().invoke(app, args)

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        result = self._invoke(tmp_path, monkeypatch, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["checks"] == []
        assert data["passed"] is True

    def test_terminal_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._invoke(tmp_path, monkeypatch, [])
        assert result.exit_code == 0
        assert "Doctor" in result.output
        assert "no checks ran" in result.output

    def test_install_wibo_updates_toml(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.toolchain_cli import app

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        monkeypatch.setattr("rebrew.toolchain_cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.wibo.download_wibo", lambda p: "v1.0")
        toml = tmp_path / "rebrew-project.toml"
        toml.write_text('[compiler]\ncommand = "cl"\n', encoding="utf-8")
        monkeypatch.setattr(
            "rebrew.doctor.run_doctor",
            lambda target=None: __import__("rebrew.doctor", fromlist=["DoctorReport"]).DoctorReport(
                checks=[]
            ),
        )
        result = CliRunner().invoke(app, ["install-wibo"])
        assert result.exit_code == 0
        text1 = toml.read_text(encoding="utf-8")
        assert 'runner = "tools/wibo"' in text1
        assert text1.count('runner = "tools/wibo"') == 1

        # Re-running must be an idempotent no-op (no duplicate runner keys)
        result2 = CliRunner().invoke(app, ["install-wibo"])
        assert result2.exit_code == 0
        text2 = toml.read_text(encoding="utf-8")
        assert text2 == text1

    @pytest.mark.parametrize(
        ("project", "expected"),
        [
            (
                '[compiler]\ncommand = "cl"\n'
                '[targets.SERVER.compiler]\nrunner = "wine"\n'
                '[targets.CLIENT.compiler]\nrunner = "wine"\n',
                {"SERVER": "tools/wibo", "CLIENT": "wine", "global": None},
            ),
            (
                '[targets.SERVER]\nbinary = "s.dll"\n',
                {"SERVER": None, "CLIENT": None, "global": "tools/wibo"},
            ),
        ],
        ids=["target-runner", "no-compiler-table"],
    )
    def test_install_wibo_sets_only_the_selected_targets_runner(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        project: str,
        expected: dict[str, str | None],
    ) -> None:
        import tomllib

        from typer.testing import CliRunner

        from rebrew.toolchain_cli import app

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        monkeypatch.setattr("rebrew.toolchain_cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.wibo.download_wibo", lambda p: "v1.0")
        toml = tmp_path / "rebrew-project.toml"
        toml.write_text(project, encoding="utf-8")
        result = CliRunner().invoke(app, ["install-wibo", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["runner_updated"] is True
        doc = tomllib.loads(toml.read_text(encoding="utf-8"))
        targets = doc.get("targets", {})
        assert {
            "SERVER": targets.get("SERVER", {}).get("compiler", {}).get("runner"),
            "CLIENT": targets.get("CLIENT", {}).get("compiler", {}).get("runner"),
            "global": doc.get("compiler", {}).get("runner"),
        } == expected

    def test_install_wibo_skips_rewrite_for_docker_backed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--install-wibo must NOT rewrite runner=tools/wibo for docker-backed
        profiles: the image runs wine by default and wibo fails on some tools —
        the config runner is obsolete for them (regression for the
        'make wine the default' directive)."""
        from typer.testing import CliRunner

        from rebrew.toolchain_cli import app

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", compiler_profile="msvc-6.0")
        monkeypatch.setattr("rebrew.toolchain_cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.wibo.download_wibo", lambda p: "v1.0")
        toml = tmp_path / "rebrew-project.toml"
        toml.write_text('[compiler]\nrunner = "wine"\ncommand = "cl"\n', encoding="utf-8")
        monkeypatch.setattr(
            "rebrew.doctor.run_doctor",
            lambda target=None: __import__("rebrew.doctor", fromlist=["DoctorReport"]).DoctorReport(
                checks=[]
            ),
        )
        result = CliRunner().invoke(app, ["install-wibo"])
        assert result.exit_code == 0
        content = toml.read_text(encoding="utf-8")
        assert 'runner = "wine"' in content
        assert "tools/wibo" not in content
        assert "runs in its Docker image" in result.stderr


class TestInstallWiboToml:
    def _invoke(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]) -> object:
        from typer.testing import CliRunner

        from rebrew.doctor import DoctorReport
        from rebrew.toolchain_cli import app

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        monkeypatch.setattr("rebrew.toolchain_cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.wibo.download_wibo", lambda p: "v1.0")
        monkeypatch.setattr("rebrew.doctor.run_doctor", lambda target=None: DoctorReport(checks=[]))
        return CliRunner().invoke(app, args)

    def test_replaces_existing_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        toml = tmp_path / "rebrew-project.toml"
        toml.write_text('[compiler]\nrunner = "wine"\n', encoding="utf-8")
        result = self._invoke(tmp_path, monkeypatch, ["install-wibo"])
        assert result.exit_code == 0
        content = toml.read_text(encoding="utf-8")
        assert 'runner = "tools/wibo"' in content
        assert "wine" not in content

    def test_a_crlf_project_file_keeps_its_line_endings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Setting the runner in a CRLF config must not rewrite it as LF."""
        toml = tmp_path / "rebrew-project.toml"
        toml.write_bytes(b'[compiler]\r\nrunner = "wine"\r\n')
        result = self._invoke(tmp_path, monkeypatch, ["install-wibo"])
        assert result.exit_code == 0
        content = toml.read_bytes()
        assert b'runner = "tools/wibo"\r\n' in content
        assert b"\n" not in content.replace(b"\r\n", b"")

    def test_no_toml_no_crash(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._invoke(tmp_path, monkeypatch, ["install-wibo"])
        assert result.exit_code == 0
        assert "Downloaded wibo" in result.output
        assert not (tmp_path / "rebrew-project.toml").exists()


class TestCheckOptionalTools:
    def test_missing_both_warns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys

        from rebrew.doctor import check_optional_tools

        monkeypatch.setitem(sys.modules, "angr", None)  # import fails
        monkeypatch.setitem(sys.modules, "claripy", None)  # import fails
        result = check_optional_tools()
        assert result.status == WARN
        assert "angr" in result.message
        assert "claripy" in result.message

    def test_registered_in_run_doctor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.doctor import CheckResult, check_optional_tools, run_doctor

        # A missing config returns early with target "x", which skips Optional
        # tools registration; drive a full run with a fake config.
        cfg = SimpleNamespace(
            root=tmp_path,
            target_name="SERVER",
            target_binary=tmp_path / "missing.exe",
            binary_format="pe",
            arch="x86_32",
            compiler_command="gcc",
            compiler_includes=tmp_path / "inc",
            compiler_libs=tmp_path / "lib",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            bin_dir=tmp_path / "bin",
            source_ext=".c",
            compiler_runner="",
        )
        monkeypatch.setattr(
            "rebrew.doctor.check_config_parse",
            lambda target=None: (CheckResult(name="Config", status=OK, message="ok"), cfg),
        )

        def _noop(*_a: object, **_k: object) -> CheckResult:
            return CheckResult(name="noop", status=OK, message="ok")

        # Stub other checks; only the optional tools append matters.
        for name in (
            "check_target_binary",
            "check_arch_format",
            "check_compiler",
            "check_runner",
            "check_includes",
            "check_libs",
            "check_function_list",
            "check_source_files",
            "check_bin_dir",
            "check_metadata_files",
        ):
            monkeypatch.setattr(f"rebrew.doctor.{name}", _noop)

        report = run_doctor(target="SERVER")
        assert any(c.name == "Optional tools" for c in report.checks)
        # And the real check_optional_tools is still what produces that name.
        assert check_optional_tools().name == "Optional tools"


class TestCheckToolchainAlignment:
    def _cfg(self, **overrides: object) -> SimpleNamespace:
        defaults: dict = {
            "target_binary": Path("/nonexistent.exe"),
            "compiler_profile": "msvc-6.0",
            "compiler_command": "wine CL.EXE",
            "compiler_runner": "wine",
            "root": Path("/tmp/proj"),
        }
        defaults.update(overrides)
        return SimpleNamespace(**defaults)

    def _cfg_with_binary(self, tmp_path: Path, **overrides: object) -> SimpleNamespace:
        binary = tmp_path / "original" / "game.exe"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"MZ")
        return self._cfg(target_binary=binary, **overrides)

    def test_missing_binary_skips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.doctor import check_toolchain_alignment

        result = check_toolchain_alignment(self._cfg())
        assert result.status == SKIP

    def test_mismatch_fails(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from rebrew.doctor import check_toolchain_alignment
        from rebrew.toolchain_detect import ToolchainInfo

        # A MinGW-built binary with the msvc-6.0 profile configured is a hard
        # failure (a compiler exists but is wrong).
        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda *a, **k: ToolchainInfo(family="mingw", confidence="high", version_hint="GCC 8"),
        )
        result = check_toolchain_alignment(self._cfg_with_binary(tmp_path))
        assert result.status == FAIL
        assert "GCC 8" in result.message
        assert (result.fix or "").startswith("Set the compiler profile to mingw-16.2.0. ")

    def test_delphi_mismatch_fails(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """A Delphi target with the default msvc-6.0 profile fails alignment;
        delphi-1.0 is the profile that compares the NE spans."""
        from rebrew.doctor import check_toolchain_alignment
        from rebrew.toolchain_detect import ToolchainInfo

        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda *a, **k: ToolchainInfo(
                family="delphi", confidence="high", version_hint="Borland Delphi 2"
            ),
        )
        result = check_toolchain_alignment(self._cfg_with_binary(tmp_path))
        assert result.status == FAIL
        assert "Borland Delphi 2" in result.message
        assert "delphi-1.0" in (result.fix or "")

    def test_aligned_passes(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from rebrew.doctor import check_toolchain_alignment
        from rebrew.toolchain_detect import ToolchainInfo

        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda *a, **k: ToolchainInfo(
                family="msvc", confidence="high", version_hint="MSVC 6.0"
            ),
        )
        result = check_toolchain_alignment(self._cfg_with_binary(tmp_path))
        assert result.status == OK

    def test_zig_caveat_warns(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from rebrew.doctor import check_toolchain_alignment
        from rebrew.toolchain_detect import ToolchainInfo

        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda *a, **k: ToolchainInfo(family="zig", confidence="high", version_hint="Zig/LLVM"),
        )
        result = check_toolchain_alignment(
            self._cfg_with_binary(tmp_path, compiler_profile="mingw-16.2.0")
        )
        assert result.status == WARN
        assert "structural" in (result.fix or "")


class TestCheckToolchainBacked:
    def test_skipped_for_imageless_plugin_profile(self, monkeypatch) -> None:
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.compiler.toolchain_spec import ToolchainSpec
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr(
            toolchain_mod,
            "TOOLCHAINS",
            {**TOOLCHAINS, "hostcc": ToolchainSpec(name="hostcc", image=None, binary="hostcc")},
        )
        result = check_toolchain_backed(
            SimpleNamespace(compiler_profile="hostcc", root=Path("/tmp"))
        )
        assert result.status == SKIP

    def test_mingw_reports_its_image(self, monkeypatch) -> None:
        """mingw-16.2.0 is image-backed now — the docker-backed check reports the
        image state instead of skipping it as a native profile."""
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        result = check_toolchain_backed(
            SimpleNamespace(compiler_profile="mingw-16.2.0", root=Path("/tmp"))
        )
        assert result.status == OK
        assert "rebrew/mingw:16.2.0-win32" in result.message

    def test_watcom_image_present_passes(self, monkeypatch) -> None:
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        cfg = SimpleNamespace(compiler_profile="watcom-2.0-win32", root=Path("/tmp"))
        result = check_toolchain_backed(cfg)
        assert result.status == OK
        assert "pulled" in result.message

    def test_missing_image_fails(self, monkeypatch) -> None:
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        cfg = SimpleNamespace(compiler_profile="watcom-2.0-win32", root=Path("/tmp"))
        result = check_toolchain_backed(cfg)
        assert result.status == FAIL
        assert "toolchain build" in (result.fix or "")

    def test_missing_image_is_named_beside_the_vendored_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The tree alone cannot compile, so the message names what is missing first."""
        from dataclasses import replace

        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.doctor import check_toolchain_backed

        spec = replace(toolchain_mod.TOOLCHAINS["msvc-6.0"], host_path=str(tmp_path))
        monkeypatch.setattr(
            toolchain_mod, "TOOLCHAINS", {**toolchain_mod.TOOLCHAINS, "msvc-6.0": spec}
        )
        monkeypatch.setattr(toolchain_mod, "image_present", lambda tag: False)
        result = check_toolchain_backed(SimpleNamespace(compiler_profile="msvc-6.0", root=tmp_path))
        assert result.status == FAIL
        assert result.message == (
            f"msvc-6.0: image {spec.image} not built, "
            f"vendored tree {tmp_path} present (build source)"
        )


class TestCheckCompilerRelativeCommand:
    """check_compiler resolves a project-relative command (e.g.
    toolchain/msvc/1.52-win16/BIN/CL.EXE) against the project root — the msvc-1.52
    direct command is not on PATH."""

    def test_relative_command_resolves(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.doctor import check_compiler

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        cl = tmp_path / "toolchain" / "msvc" / "1.52-win16" / "BIN" / "CL.EXE"
        cl.parent.mkdir(parents=True)
        cl.write_bytes(b"")  # presence is what matters
        cfg = SimpleNamespace(
            root=tmp_path,
            arch="x86_16",
            compiler_profile="msvc-1.52",
            compiler_command="toolchain/msvc/1.52-win16/BIN/CL.EXE",
            compiler_runner="",
        )
        result = check_compiler(cfg)
        assert result.status == OK

    def test_missing_image_fails(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.doctor import check_compiler

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        cfg = SimpleNamespace(
            root=tmp_path,
            arch="x86_16",
            compiler_profile="msvc-1.52",
            compiler_command="toolchain/msvc/1.52-win16/BIN/CL.EXE",
            compiler_runner="",
        )
        result = check_compiler(cfg)
        assert result.status == FAIL
        assert "not built" in result.message


class TestToolchainDownloadHint:
    """check_compiler's fix text includes a download URL for the missing
    vendored toolchain — including msvc-1.52 (direct DOSBox command)."""

    def test_msvc152_hint(self) -> None:
        from rebrew.doctor.checks import toolchain_download_hint

        hint = toolchain_download_hint("tools/msvc152/bin/cl.exe")
        assert "archive.org" in hint
        assert "MSVC 1.52" in hint

    def test_watcom_hint(self) -> None:
        from rebrew.doctor.checks import toolchain_download_hint

        hint = toolchain_download_hint("tools/watcom/binl/wcc386")
        assert hint == (
            " Download (Watcom C/C++): "
            "https://github.com/archaic-toolchains/watcom1x/releases/download/2026-11-10/wcc11.0.tar.gz"
        )

    def test_msvc_6_0_3_before_msvc_6_0_order(self) -> None:
        from rebrew.doctor.checks import toolchain_download_hint

        hint = toolchain_download_hint("toolchain/msvc/6.0-sp3-win32/bin/cl.exe")
        assert hint.endswith(
            "/msvc600-win9x/releases/download/2026-11-10/msvc6.3.tar.gz"
        )  # not msvc-6.0

    def test_unknown_no_hint(self) -> None:
        from rebrew.doctor.checks import toolchain_download_hint

        assert toolchain_download_hint("tools/weird/cc") == ""

    def test_msvc_hints_pin_commits_not_branch_heads(self) -> None:
        """Doctor hints name toolchains.json commits, not refs/heads/master."""
        from rebrew.doctor.checks import toolchain_download_hint

        for path, commit in (
            ("toolchain/msvc/5.0-win32/bin/cl.exe", "8abf95ce980161ad87b0b02402269cce76988953"),
            ("toolchain/msvc/6.0-win32/bin/cl.exe", "34d4fc4004e880b8d5c44ae5babd7229eeaad993"),
            ("toolchain/msvc/4.2-win32/bin/cl.exe", "b42c244f0a83ba15ba2ffb62b0dc240d7b2dea50"),
        ):
            hint = toolchain_download_hint(path)
            assert commit in hint, (path, hint)
            assert "refs/heads/" not in hint, (path, hint)

    def test_missing_image_fix_has_build_hint(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.doctor import check_compiler

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        cfg = SimpleNamespace(
            root=tmp_path,
            arch="x86_16",
            compiler_profile="msvc-1.52",
            compiler_command="toolchain/msvc/1.52-win16/BIN/CL.EXE",
            compiler_runner="",
        )
        result = check_compiler(cfg)
        assert result.status == FAIL
        assert "toolchain build" in (result.fix or "")


class TestCheckToolchainBackedNewProfiles:
    def test_borland_3_1_image_present_passes(self, monkeypatch) -> None:
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        cfg = SimpleNamespace(compiler_profile="borland-3.1", root=Path("/tmp"))
        result = check_toolchain_backed(cfg)
        assert result.status == OK
        assert "pulled" in result.message

    def test_borlandc55_image_present_passes(self, monkeypatch) -> None:
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        cfg = SimpleNamespace(compiler_profile="borland-5.5", root=Path("/tmp"))
        result = check_toolchain_backed(cfg)
        assert result.status == OK

    def test_watcom_2_0_win16_reports_its_image(self, monkeypatch) -> None:
        """watcom-2.0-win16 is image-backed now (rebrew/watcom:2.0-win16) — the
        docker-backed check reports the image state, not a native skip."""
        from rebrew.doctor import check_toolchain_backed

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        result = check_toolchain_backed(
            SimpleNamespace(compiler_profile="watcom-2.0-win16", root=Path("/tmp"))
        )
        assert result.status == OK
        assert "rebrew/watcom:2.0-win16" in result.message


class TestCheckCompiler16BitProfiles:
    """The 16-bit compiler check accepts any 16-bit-capable profile
    (msvc-1.52, borland-3.1, watcom-2.0-win16) and suggests the right one via the
    detector for 32-bit profiles on 16-bit targets."""

    def test_borland_3_1_profile_not_warned(self, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        result = check_compiler(
            _cfg(arch="x86_16", compiler_profile="borland-3.1", compiler_command="")
        )
        assert result.status == FAIL  # image not built -> real failure, not the 16-bit warn
        assert "16-bit" not in (result.message or "")

    def test_watcom_2_0_win16_profile_not_warned(self) -> None:
        result = check_compiler(
            _cfg(arch="x86_16", compiler_profile="watcom-2.0-win16", compiler_command="")
        )
        assert "16-bit" not in (result.message or "")

    @pytest.mark.parametrize("profile", ["msvc-1.0", "msvc-1.5", "delphi-1.0"])
    def test_other_bits16_profiles_not_warned(
        self, monkeypatch: pytest.MonkeyPatch, profile: str
    ) -> None:
        """Registry bits=16 profiles are 16-bit compilers, not a missing one."""
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        result = check_compiler(_cfg(arch="x86_16", compiler_profile=profile, compiler_command=""))
        assert result.status == FAIL
        assert "not built" in (result.message or "")
        assert "configure a 16-bit" not in (result.message or "")

    def test_borland_mz_suggests_borland_3_1(self, monkeypatch, tmp_path: Path) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda p: ToolchainInfo(
                family="borlandc",
                version_hint="Borland C/C++ 1991",
                confidence="high",
                detected_by="die",
                arch="x86_16",
            ),
        )
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ" + b"\x00" * 64)
        result = check_compiler(
            _cfg(
                arch="x86_16",
                compiler_profile="msvc-6.0",
                compiler_command="missing",
                target_binary=binary,
            )
        )
        assert result.status == WARN
        assert "borland-3.1" in (result.message or "") + (result.fix or "")


class TestRunnerSetupContract:
    @pytest.mark.parametrize("already_installed", [False, True])
    def test_json_setup_is_idempotent_and_keeps_docker_configuration(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, already_installed: bool
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg = SimpleNamespace(root=tmp_path, compiler_profile="msvc-6.0")
        monkeypatch.setattr("rebrew.toolchain_cli.require_config", lambda **kw: cfg)
        toml = tmp_path / "rebrew-project.toml"
        before = '[compiler]\nrunner = "wine"\n'
        toml.write_text(before)
        wibo = tmp_path / "tools" / "wibo"
        downloads: list[Path] = []
        if already_installed:
            wibo.parent.mkdir()
            wibo.write_bytes(b"existing")

        def download(path: Path) -> str:
            downloads.append(path)
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"downloaded")
            return "v1.0"

        monkeypatch.setattr("rebrew.wibo.download_wibo", download)
        result = CliRunner().invoke(app, ["toolchain", "install-wibo", "--json"])
        assert result.exit_code == 0, result.output
        output = cli_payload(result)
        assert output["downloaded"] is not already_installed
        assert output["runner_updated"] is False
        assert downloads == ([] if already_installed else [wibo])
        assert toml.read_text() == before
        assert wibo.read_bytes() == (b"existing" if already_installed else b"downloaded")
