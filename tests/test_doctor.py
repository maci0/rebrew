"""Tests for rebrew doctor diagnostic command."""

import ast
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from source_util import write_source

from rebrew.cli import EXIT_ERROR, EXIT_OK
from rebrew.doctor import (
    CheckResult,
    DoctorReport,
    check_arch_format,
    check_backup_readiness,
    check_bin_dir,
    check_config_parse,
    check_function_list,
    check_includes,
    check_libs,
    check_source_files,
    check_target_binary,
    run_doctor,
)
from rebrew.doctor.checks import FAIL, OK, WARN


def _make_project(tmp_path: Path, toml: str) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(toml, encoding="utf-8")
    return tmp_path


def _make_cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    defaults = {
        "root": tmp_path,
        "target_name": "test",
        "target_binary": tmp_path / "test.exe",
        "binary_format": "pe",
        "arch": "x86_32",
        "compiler_command": "gcc",
        "compiler_includes": tmp_path / "includes",
        "compiler_libs": tmp_path / "libs",
        "reversed_dir": tmp_path / "src",
        "metadata_dir": tmp_path,
        "bin_dir": tmp_path / "bin",
        "source_ext": ".c",
        "module": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestCheckResult:
    def test_to_dict_minimal(self) -> None:
        r = CheckResult(name="test", status=OK, message="ok")
        d = r.to_dict()
        assert d["name"] == "test"
        assert d["status"] == OK
        assert d["message"] == "ok"
        assert "fix" not in d

    def test_to_dict_with_fix(self) -> None:
        r = CheckResult(name="test", status=FAIL, message="bad", fix="do X")
        d = r.to_dict()
        assert d["fix"] == "do X"


class TestDoctorReport:
    def test_empty_report_passes(self) -> None:
        r = DoctorReport()
        assert r.passed is True
        assert r.pass_count == 0
        assert r.fail_count == 0

    def test_all_pass(self) -> None:
        r = DoctorReport(
            checks=[
                CheckResult(name="a", status=OK, message="ok"),
                CheckResult(name="b", status=OK, message="ok"),
            ]
        )
        assert r.passed is True
        assert r.pass_count == 2

    def test_one_fail(self) -> None:
        r = DoctorReport(
            checks=[
                CheckResult(name="a", status=OK, message="ok"),
                CheckResult(name="b", status=FAIL, message="bad"),
            ]
        )
        assert r.passed is False
        assert r.fail_count == 1

    def test_warn_still_passes(self) -> None:
        r = DoctorReport(
            checks=[
                CheckResult(name="a", status=WARN, message="hmm"),
            ]
        )
        assert r.passed is True
        assert r.warn_count == 1

    def test_to_dict(self) -> None:
        r = DoctorReport(
            target="test",
            checks=[
                CheckResult(name="a", status=OK, message="ok"),
            ],
        )
        d = r.to_dict()
        assert d["target"] == "test"
        assert d["passed"] is True
        assert d["summary"]["pass"] == 1
        assert len(d["checks"]) == 1


class TestCheckConfigParse:
    def test_valid_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path, "[project]\ndefault_target = 'main'\n\n[targets.main]\nbinary = 'test.exe'\n"
        )
        monkeypatch.chdir(tmp_path)
        result, cfg = check_config_parse(target=None)
        assert result.status == OK
        assert cfg is not None

    def test_missing_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        result, cfg = check_config_parse(target=None)
        assert result.status == FAIL
        assert cfg is None
        assert result.fix


class TestCheckTargetBinary:
    def test_missing_binary(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_target_binary(cfg)
        assert result.status == FAIL
        assert "Not found" in result.message

    def test_existing_non_pe(self, tmp_path: Path) -> None:
        binary = tmp_path / "test.exe"
        binary.write_bytes(b"not a real binary")
        cfg = _make_cfg(tmp_path)
        result = check_target_binary(cfg)
        assert result.status == FAIL
        assert result.message.startswith("Failed to load: ")
        assert result.fix is not None and "format" in result.fix


class TestCheckArchFormat:
    def test_valid(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_arch_format(cfg)
        assert result.status == OK

    def test_unknown_arch(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path, arch="riscv32")
        result = check_arch_format(cfg)
        assert result.status == WARN

    def test_unknown_format(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path, binary_format="coff")
        result = check_arch_format(cfg)
        assert result.status == WARN

    def test_mz_format_is_known(self, tmp_path: Path) -> None:
        """`format = "mz"` is accepted by the config loader, so the doctor must
        not report it as unknown (and suggest changing it)."""
        cfg = _make_cfg(tmp_path, binary_format="mz", arch="x86_16")
        result = check_arch_format(cfg)
        assert result.status == OK


class TestCheckIncludes:
    def test_exists(self, tmp_path: Path) -> None:
        inc = tmp_path / "includes"
        inc.mkdir()
        (inc / "stdio.h").write_text("", encoding="utf-8")
        cfg = _make_cfg(tmp_path)
        result = check_includes(cfg)
        assert result.status == OK
        assert "1 headers" in result.message

    def test_missing(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_includes(cfg)
        assert result.status == FAIL


class TestDockerIncludeLibs:
    """Docker-backed profiles get includes/libs from their image — a dangling
    host path (a fresh intake's placeholder) must not fail doctor."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return _make_cfg(
            tmp_path,
            compiler_profile="msvc-6.0",
            compiler_includes=tmp_path / "nope" / "include",
            compiler_libs=tmp_path / "nope" / "lib",
        )

    def test_docker_profile_with_image_passes(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda img: True)
        inc = check_includes(self._cfg(tmp_path))
        assert inc.status == OK
        assert "toolchain image" in inc.message
        lib = check_libs(self._cfg(tmp_path))
        assert lib.status == OK
        assert "toolchain image" in lib.message

    def test_docker_profile_without_image_warns_with_fix(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda img: False)
        inc = check_includes(self._cfg(tmp_path))
        assert inc.status == WARN
        assert "toolchain build" in inc.fix
        lib = check_libs(self._cfg(tmp_path))
        assert lib.status == WARN

    def test_image_backed_mingw_ignores_the_host_include_path(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """mingw-16.2.0 is image-backed: its headers come from the image, so a
        dangling host includes path is not a failure."""
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda img: True)
        cfg = _make_cfg(
            tmp_path,
            compiler_profile="mingw-16.2.0",
            compiler_includes=tmp_path / "nope" / "include",
        )
        result = check_includes(cfg)
        assert result.status == OK
        assert "toolchain image" in result.message


class TestConfiguredRunner:
    @pytest.mark.parametrize("backend", ["docker", "podman"])
    def test_image_checks_use_selected_runtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
    ) -> None:
        import rebrew.doctor as doctor

        inspected: list[str | None] = []

        def image_present(image: str, *, runtime: str | None = None) -> bool:
            inspected.append(runtime)
            return True

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", image_present)
        cfg = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend=backend)
        for check in (
            doctor.check_compiler,
            doctor.check_toolchain_backed,
            doctor.check_runner,
            doctor.check_includes,
            doctor.check_libs,
        ):
            assert check(cfg).status == OK
        assert inspected == [backend] * 5
        assert backend in doctor.check_runner(cfg).message

    def test_unshare_probes_namespaces(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        probed: list[str] = []
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda image: True)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.check_experimental_unshare",
            lambda spec: probed.append(spec.name),
        )
        cfg = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend="unshare")
        result = doctor.check_runner(cfg)
        assert result.status == OK
        assert "unshare" in result.message
        assert probed == ["msvc-6.0"]

    def test_unshare_failure_does_not_claim_ready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor
        from rebrew.compiler.toolchain import ToolchainError

        def fail_probe(spec) -> None:
            raise ToolchainError("user namespaces unavailable", name=spec.name)

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda image: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.check_experimental_unshare", fail_probe)
        cfg = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend="unshare")
        result = doctor.check_runner(cfg)
        assert result.status == FAIL
        assert "user namespaces unavailable" in result.message

    def test_default_runner_follows_runtime_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda image: True)
        result = doctor.check_runner(_make_cfg(tmp_path, compiler_profile="msvc-6.0"))
        assert result.status == OK
        assert "podman" in result.message

    def test_missing_image_does_not_probe_unshare(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda image: False)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.unshare_image_id", lambda image, record=True: ""
        )
        monkeypatch.setattr("rebrew.compiler.unshare.recorded_image_id", lambda tag: "")

        def unexpected_probe(spec) -> None:
            pytest.fail("a missing image cannot be admitted to unshare")

        monkeypatch.setattr(
            "rebrew.compiler.toolchain.check_experimental_unshare", unexpected_probe
        )
        cfg = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend="unshare")
        result = doctor.check_runner(cfg)
        assert result.status == WARN
        assert "unshare" in result.message
        assert "toolchain build" in result.fix

    def test_exported_unshare_image_needs_no_container_runtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        monkeypatch.setattr(
            "rebrew.compiler.toolchain.image_present", lambda image, runtime=None: False
        )
        monkeypatch.setattr(
            "rebrew.compiler.unshare.recorded_image_id", lambda tag: "sha256:" + "0" * 64
        )
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.check_experimental_unshare", lambda spec: None
        )
        cfg = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend="unshare")
        for check in (doctor.check_runner, doctor.check_compiler, doctor.check_toolchain_backed):
            assert check(cfg).status == OK
        docker = _make_cfg(tmp_path, compiler_profile="msvc-6.0", execution_backend="docker")
        assert doctor.check_compiler(docker).status == FAIL


class TestCheckLibs:
    def test_exists(self, tmp_path: Path) -> None:
        lib = tmp_path / "libs"
        lib.mkdir()
        cfg = _make_cfg(tmp_path)
        result = check_libs(cfg)
        assert result.status == OK

    def test_missing_is_warn(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_libs(cfg)
        assert result.status == WARN


class TestCheckFunctionList:
    def _write_structure(self, tmp_path: Path, entries: list[dict]) -> None:
        import json

        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / "function_structure.json").write_text(json.dumps(entries), encoding="utf-8")

    def test_exists(self, tmp_path: Path) -> None:
        self._write_structure(
            tmp_path,
            [
                {"va": 0x1000, "size": 16, "name": "func_a"},
                {"va": 0x2000, "size": 16, "name": "func_b"},
            ],
        )
        cfg = _make_cfg(tmp_path)
        result = check_function_list(cfg)
        assert result.status == OK
        assert "2 entries" in result.message

    def test_missing_is_warn(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_function_list(cfg)
        assert result.status == WARN

    def test_no_parseable_entries_warns(self, tmp_path: Path) -> None:
        """An inventory with no valid-VA entries warns, like a missing one."""
        self._write_structure(tmp_path, [{"va": 0, "size": 0, "name": "null"}])
        cfg = _make_cfg(tmp_path)
        result = check_function_list(cfg)
        assert result.status == WARN


class TestCheckSourceFiles:
    def test_has_sources(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "func_a.c",
            "/* ADDRESS: SERVER 0x1000 */\nvoid f(void) {}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = _make_cfg(tmp_path)
        result = check_source_files(cfg)
        assert result.status == OK
        assert "1 source" in result.message

    def test_no_sources(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        src.mkdir()
        cfg = _make_cfg(tmp_path)
        result = check_source_files(cfg)
        assert result.status == WARN

    def test_missing_dir(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_source_files(cfg)
        assert result.status == WARN

    def test_missing_dir_windows_fix_names_no_posix_verbs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """On Windows the remediation must not paste ``mkdir -p``/``touch``.

        Neither verb exists in cmd/PowerShell (a claimed end-user host);
        the fix names ``mkdir`` with a double-quoted spaced path instead.
        """
        import rebrew.doctor.checks as checks

        monkeypatch.setattr(checks.os, "name", "nt")
        cfg = _make_cfg(tmp_path)
        result = check_source_files(cfg)
        assert result.status == WARN
        assert "mkdir -p" not in result.fix
        assert result.fix.startswith("Create the directory: mkdir ")


class TestCheckBinDir:
    def test_exists(self, tmp_path: Path) -> None:
        (tmp_path / "bin").mkdir()
        cfg = _make_cfg(tmp_path)
        result = check_bin_dir(cfg)
        assert result.status == OK

    def test_missing_still_passes(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        result = check_bin_dir(cfg)
        assert result.status == OK
        assert "will be created" in result.message


class TestRunDoctor:
    def test_full_run_missing_toml(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        report = run_doctor()
        assert not report.passed
        assert report.fail_count >= 1

    def test_full_run_with_toml(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path, "[project]\ndefault_target = 'main'\n\n[targets.main]\nbinary = 'test.exe'\n"
        )
        monkeypatch.chdir(tmp_path)
        report = run_doctor()
        assert report.target == "main"
        assert len(report.checks) >= 5
        names = [c.name for c in report.checks]
        # A missing binary must not drop the core rows run_doctor wires up;
        # >=5 alone passes even if e.g. the toolchain row regresses out.
        for required in ("rebrew-project.toml", "Target binary", "Toolchain", "Compiler"):
            assert required in names, names
        d = report.to_dict()
        assert d["target"] == "main"
        assert d["checks"] == [
            {
                "name": c.name,
                "status": c.status,
                "message": c.message,
                **({"fix": c.fix} if c.fix else {}),
            }
            for c in report.checks
        ]
        summary = d["summary"]
        assert summary["pass"] + summary["fail"] + summary["warn"] + summary["skip"] == len(
            report.checks
        )
        assert summary["fail"] == report.fail_count
        assert summary["pass"] == report.pass_count

    def test_no_delphi_row_for_x86_32(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Delphi 1.0 check is 16-bit-only — a 32-bit project must not
        show the 'not a 16-bit target' skip row (doctor is environment
        health; structurally inapplicable checks stay hidden)."""
        _make_project(
            tmp_path,
            "[project]\ndefault_target = 'main'\n\n"
            "[targets.main]\nbinary = 'test.exe'\nformat = 'pe'\narch = 'x86_32'\n",
        )
        monkeypatch.chdir(tmp_path)
        report = run_doctor()
        assert "Delphi 1.0 toolchain" not in [c.name for c in report.checks]

    def test_delphi_uses_shared_compiler_checks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            "[project]\ndefault_target = 'main'\n\n"
            "[targets.main]\nbinary = 'test.exe'\nformat = 'ne'\narch = 'x86_16'\n",
        )
        monkeypatch.chdir(tmp_path)
        report = run_doctor()
        names = [c.name for c in report.checks]
        assert "Compiler" in names
        assert "Delphi 1.0 toolchain" not in names


class TestExtraBranches:
    def test_config_parse_keyerror(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.doctor as doctor

        def boom(target=None):
            raise KeyError("no [targets]")

        monkeypatch.setattr(doctor, "load_config", boom)
        result, cfg = doctor.check_config_parse("x")
        assert result.status == FAIL
        assert cfg is None

    def test_config_parse_valueerror(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.doctor as doctor

        monkeypatch.setattr(
            doctor, "load_config", lambda target=None: (_ for _ in ()).throw(ValueError("bad toml"))
        )
        result, cfg = doctor.check_config_parse("x")
        assert result.status == FAIL
        assert "Unexpected error" in result.message

    def test_target_binary_load_success(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        f = tmp_path / "x.dll"
        f.write_bytes(b"MZ")
        cfg = SimpleNamespace(target_binary=f, binary_format="pe")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p, fmt=None: SimpleNamespace(
                image_base=0x400000, text_va=0x401000, sections={".text": 1, ".data": 1}
            ),
        )
        result = doctor.check_target_binary(cfg)
        assert result.status == OK
        assert "2 sections" in result.message

    def test_target_binary_load_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        f = tmp_path / "x.dll"
        f.write_bytes(b"MZ")
        cfg = SimpleNamespace(target_binary=f, binary_format="pe")

        def boom(p, fmt=None):
            raise ValueError("bad format")

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", boom)
        result = doctor.check_target_binary(cfg)
        assert result.status == FAIL
        assert "Failed to load" in result.message

    def test_runner_checked_by_compiler(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.doctor as doctor

        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda _name: None)
        cfg = SimpleNamespace(compiler_runner="wine", root=tmp_path)
        result = doctor.check_runner(cfg)
        assert result.status == OK
        assert "checked by compiler check" in result.message


class TestCheckFlirtSigs:
    """check_flirt_sigs: presence + parseability of .pat/.sig files."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(root=tmp_path)

    def test_missing_dir_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs

        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == WARN
        assert "not found" in result.message
        assert "rebrew library signatures" in result.fix

    def test_empty_dir_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs

        (tmp_path / "flirt_sigs").mkdir()
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == WARN
        assert "no .pat/.sig" in result.message

    def test_valid_pat_passes(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        sig_dir = tmp_path / "flirt_sigs"
        sig_dir.mkdir()
        line = bytes_to_pat_line("_f", bytes(range(40)), set())
        (sig_dir / "test.pat").write_text(line + "\n---\n", encoding="utf-8")
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == OK
        assert "1 signatures" in result.message

    def test_corrupt_pat_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs

        sig_dir = tmp_path / "flirt_sigs"
        sig_dir.mkdir()
        (sig_dir / "broken.pat").write_text("this is not a pat file", encoding="utf-8")
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == WARN
        assert "problem file" in result.message
        assert "broken.pat" in result.fix
        assert "rebrew library signatures" in result.fix

    def test_non_utf8_pat_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        sig_dir = tmp_path / "flirt_sigs"
        sig_dir.mkdir()
        line = bytes_to_pat_line("_f", bytes(range(40)), set()).encode("utf-8")
        (sig_dir / "latin1.pat").write_bytes(line.replace(b"_f", b"_f\xe9") + b"\n---\n")
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == WARN
        assert "latin1.pat (corrupt:" in result.fix

    def test_zero_signature_pat_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_flirt_sigs

        sig_dir = tmp_path / "flirt_sigs"
        sig_dir.mkdir()
        (sig_dir / "empty.pat").write_text("---\n", encoding="utf-8")
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == WARN
        assert "0 sigs" in result.message
        assert "0 signatures" in result.fix
        assert "Remove signature files" in result.fix
        assert "gen-flirt-pat" not in result.fix

    def test_missing_python_flirt_skips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from rebrew.doctor import check_flirt_sigs

        sig_dir = tmp_path / "flirt_sigs"
        sig_dir.mkdir()
        (sig_dir / "a.pat").write_text("---\n", encoding="utf-8")
        monkeypatch.setitem(sys.modules, "flirt", None)  # make `import flirt` fail
        result = check_flirt_sigs(self._cfg(tmp_path))
        assert result.status == "skip"
        assert "python-flirt" in result.message


class TestCheckObjconv:
    """check_objconv: warn with a wheel-install fix when objconv is unreachable."""

    def test_missing_warns_with_path_fix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.doctor import check_objconv

        # Vendored copy unreachable (wheel install) and nothing on PATH.
        monkeypatch.setattr("rebrew.utils.find_install_tool", lambda _rel: None)
        monkeypatch.setattr("rebrew.doctor.checks.shutil.which", lambda _name: None)
        result = check_objconv()
        assert result.status == WARN
        assert "objconv not found" in result.message
        assert "PATH" in result.fix
        assert "make build-objconv" in result.fix

    def test_on_path_passes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.doctor import check_objconv

        monkeypatch.setattr("rebrew.utils.find_install_tool", lambda _rel: None)
        monkeypatch.setattr("rebrew.doctor.checks.shutil.which", lambda _name: "/usr/bin/objconv")
        result = check_objconv()
        assert result.status == OK
        assert "/usr/bin/objconv" in result.message

    def test_vendored_passes(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from rebrew.doctor import check_objconv

        vendored = tmp_path / "objconv"
        monkeypatch.setattr("rebrew.utils.find_install_tool", lambda _rel: vendored)
        monkeypatch.setattr("rebrew.doctor.checks.shutil.which", lambda _name: None)
        result = check_objconv()
        assert result.status == OK
        assert str(vendored) in result.message


class TestCheckOptionalToolsClaripy:
    """The bundled Claripy solver must import with angr."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(root=tmp_path)

    def test_both_present_passes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys
        from types import ModuleType

        from rebrew.doctor import check_optional_tools

        fake = ModuleType("angr")
        fake.claripy = ModuleType("claripy")
        monkeypatch.setitem(sys.modules, "angr", fake)
        result = check_optional_tools()
        assert result.status == OK

    def test_probe_silences_optional_engine_log_and_restores_level(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging
        import sys
        from types import ModuleType

        from rebrew.doctor import check_optional_tools

        class FakeAngr(ModuleType):
            def __getattr__(self, name: str) -> ModuleType:
                if name == "claripy":
                    logging.getLogger("angr").error("optional engine unavailable")
                    return ModuleType("claripy")
                raise AttributeError(name)

        monkeypatch.setitem(sys.modules, "angr", FakeAngr("angr"))
        angr_logger = logging.getLogger("angr")
        previous_level = angr_logger.level
        assert check_optional_tools().status == OK
        assert "optional engine unavailable" not in caplog.text
        assert angr_logger.level == previous_level

    def test_angr_without_claripy_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys
        from types import ModuleType

        from rebrew.doctor import check_optional_tools

        monkeypatch.setitem(sys.modules, "angr", ModuleType("angr"))
        monkeypatch.delitem(sys.modules, "angr.claripy", raising=False)
        result = check_optional_tools()
        assert result.status == WARN
        assert "claripy" in result.message
        assert "--editable '/path/to/rebrew[prove]'" in (result.fix or "")
        assert "uv sync --extra prove" not in (result.fix or "")

    def test_claripy_without_angr_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys
        from types import ModuleType

        from rebrew.doctor import check_optional_tools

        monkeypatch.setitem(sys.modules, "claripy", ModuleType("claripy"))
        monkeypatch.setitem(sys.modules, "angr", None)
        result = check_optional_tools()
        assert result.status == WARN
        assert "missing" in result.message

    def test_neither_warns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys

        from rebrew.doctor import check_optional_tools

        monkeypatch.setitem(sys.modules, "angr", None)
        monkeypatch.setitem(sys.modules, "claripy", None)
        result = check_optional_tools()
        assert result.status == WARN
        assert "missing" in result.message


class TestCheckGhidraSync:
    def _cfg(self, tmp_path: Path, **overrides: object) -> SimpleNamespace:
        d: dict[str, object] = {
            "root": tmp_path,
            "ghidra_backend": "reva",
            "ghidra_program_path": "/server.dll",
        }
        d.update(overrides)
        return SimpleNamespace(**d)

    def test_reva_backend_ready(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_ghidra_sync

        result = check_ghidra_sync(self._cfg(tmp_path))  # type: ignore[arg-type]
        assert result.status == OK

    def test_reva_without_program_path_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_ghidra_sync

        result = check_ghidra_sync(
            self._cfg(tmp_path, ghidra_program_path="")  # type: ignore[arg-type]
        )
        assert result.status == WARN
        assert "ghidra_program_path" in result.message

    def test_cli_backend_binary_missing_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.ghidra.cli_backend as cb

        monkeypatch.setattr(cb.shutil, "which", staticmethod(lambda n: None))
        cfg = self._cfg(tmp_path, ghidra_backend="cli")
        assert cb.resolve_ghidra_cli(cfg) is None

    def _no_ghidra_cli_on_path(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The lookup reads PATH first; a host's own ghidra-cli must not answer for tools/."""
        empty = tmp_path / "empty-path"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))

    def test_cli_backend_binary_in_tools(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.doctor import check_ghidra_sync

        self._no_ghidra_cli_on_path(tmp_path, monkeypatch)
        tools_bin = tmp_path / "tools"
        tools_bin.mkdir()
        bin_file = tools_bin / "ghidra-cli"
        bin_file.write_bytes(b"#!/bin/sh\n")
        bin_file.chmod(0o755)
        cfg = self._cfg(tmp_path, ghidra_backend="cli")
        result = check_ghidra_sync(cfg)  # type: ignore[arg-type]
        assert result.status == OK
        assert str(bin_file) in result.message

    def test_cli_backend_non_executable_tools_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.doctor import check_ghidra_sync

        self._no_ghidra_cli_on_path(tmp_path, monkeypatch)
        tools_bin = tmp_path / "tools"
        tools_bin.mkdir()
        (tools_bin / "ghidra-cli").write_bytes(b"not executable")  # no chmod
        cfg = self._cfg(tmp_path, ghidra_backend="cli")
        result = check_ghidra_sync(cfg)  # type: ignore[arg-type]
        assert result.status == WARN
        assert "no ghidra-cli binary" in result.message


class TestCheckArchFormat16Bit:
    """ne/x86_16 are valid for 16-bit NE targets (msvc-1.52 pipeline live)."""

    def test_ne_format_valid(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path, binary_format="ne", arch="x86_16")
        result = check_arch_format(cfg)
        assert result.status == OK

    def test_x86_16_arch_valid(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path, binary_format="pe", arch="x86_16")
        result = check_arch_format(cfg)
        assert result.status == OK


class TestCheckIncludes16BitProfiles:
    """The include check must accept every 16-bit-capable profile
    check_compiler accepts, not only msvc-1.52."""

    @pytest.mark.parametrize(
        "profile",
        [
            "borland-3.1",
            "borland-2.0",
            "watcom-2.0-win16",
            "msvc-1.52",
            "msvc-1.5",
            "msvc-1.0",
            "delphi-1.0",
        ],
    )
    def test_bits16_profile_not_warned(self, tmp_path: Path, monkeypatch, profile: str) -> None:

        # The docker-image probe is environment-dependent (the image is not
        # built on a CI runner); this test is about the include-path guard.
        monkeypatch.setattr("rebrew.doctor.checks.image_toolchain_check", lambda *a, **k: None)
        cfg = _make_cfg(tmp_path, arch="x86_16", compiler_profile=profile)
        result = check_includes(cfg)
        # The missing include dir is a real FAIL; the 16-bit guard must not
        # short-circuit a bits=16 project into "configure a 16-bit profile".
        assert result.status != WARN, result.message


class TestCrtLinkage:
    def _cfg(self, tmp_path: Path, **overrides: object) -> SimpleNamespace:
        from rebrew.doctor import check_crt_linkage

        self.check = check_crt_linkage
        exe = tmp_path / "test.exe"
        exe.write_bytes(b"MZ")
        return SimpleNamespace(
            root=tmp_path,
            target_binary=exe,
            compiler_profile=overrides.pop("compiler_profile", "msvc-6.0"),
            base_cflags=overrides.pop("base_cflags", "/nologo /c /MT"),
        )

    def test_matching_md(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td,
            "detect_toolchain",
            lambda *a, **k: SimpleNamespace(
                crt="msvcrt.dll", crt_linkage="dynamic", base_cflags="/MD"
            ),
        )
        cfg = self._cfg(tmp_path, base_cflags="/nologo /c /MD")
        res = self.check(cfg)
        assert res.status == OK

    def test_mismatch_md_vs_mt(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td,
            "detect_toolchain",
            lambda *a, **k: SimpleNamespace(
                crt="msvcrt.dll", crt_linkage="dynamic", base_cflags="/MD"
            ),
        )
        cfg = self._cfg(tmp_path, base_cflags="/nologo /c /MT")
        res = self.check(cfg)
        assert res.status == WARN
        assert "/MD" in res.fix

    def test_non_msvc_skips(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path, compiler_profile="mingw-16.2.0")
        res = self.check(cfg)
        assert res.status == "skip"

    def test_static_imports_do_not_require_mt(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td,
            "detect_toolchain",
            lambda *a, **k: SimpleNamespace(crt="", crt_linkage="static", base_cflags=""),
        )
        cfg = self._cfg(tmp_path, base_cflags="/nologo /c /ML")
        result = self.check(cfg)
        assert result.status == "skip"
        assert "cannot distinguish static LIBC from LIBCMT" in result.message

    def test_unknown_crt_skips(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td,
            "detect_toolchain",
            lambda *a, **k: SimpleNamespace(crt="", crt_linkage="", base_cflags=""),
        )
        cfg = self._cfg(tmp_path)
        res = self.check(cfg)
        assert res.status == "skip"

    def test_a_crt_dll_of_another_compiler_is_no_msvc_flag(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td,
            "detect_toolchain",
            lambda *a, **k: SimpleNamespace(
                crt="msvcrt.dll", crt_linkage="dynamic", base_cflags=""
            ),
        )
        cfg = self._cfg(tmp_path)
        res = self.check(cfg)
        assert res.status == "skip"
        assert res.message == "msvcrt.dll (dynamic): the binary is not from MSVC"


class TestOptLevel:
    """doctor must warn when the project optimization flag disagrees with the
    binary's codegen fingerprint — /O1 vs /O2 change wrapper codegen."""

    def _cfg(self, tmp_path: Path, **overrides: object) -> SimpleNamespace:
        from rebrew.doctor import check_opt_level

        self.check = check_opt_level
        exe = tmp_path / "test.exe"
        exe.write_bytes(b"MZ")
        return SimpleNamespace(
            root=tmp_path,
            target_binary=exe,
            compiler_profile=overrides.pop("compiler_profile", "msvc-6.0"),
            cflags=overrides.pop("cflags", "/O2 /Gd"),
            external_libs=overrides.pop("external_libs", {}),
        )

    def test_matching_o2(self, tmp_path: Path, monkeypatch: object) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td, "detect_toolchain", lambda *a, **k: SimpleNamespace(opt_level="/O2")
        )
        cfg = self._cfg(tmp_path)
        res = self.check(cfg)
        assert res.status == OK

    def test_mismatch_o1_vs_o2_warns(self, tmp_path: Path, monkeypatch: object) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td, "detect_toolchain", lambda *a, **k: SimpleNamespace(opt_level="/O1")
        )
        cfg = self._cfg(tmp_path, cflags="/O2 /Gd")
        res = self.check(cfg)
        assert res.status == WARN
        assert "/O1" in res.fix

    def test_mixed_with_pinned_flag_pass_hint(self, tmp_path: Path, monkeypatch: object) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(
            td, "detect_toolchain", lambda *a, **k: SimpleNamespace(opt_level="mixed (/O1 + /O2)")
        )
        cfg = self._cfg(tmp_path, cflags="/O2 /Gd")
        res = self.check(cfg)
        assert res.status == WARN
        assert "rebrew match flags" in (res.fix or "")

    @pytest.mark.parametrize("detected", ["/O1", "mixed (/O1 + /O2)"])
    def test_static_libcmt_can_dominate_program_fingerprint(
        self, tmp_path: Path, monkeypatch: object, detected: str
    ) -> None:
        import rebrew.doctor as doctor_mod
        import rebrew.toolchain_detect as td

        info = SimpleNamespace(
            opt_level=detected,
            crt="",
            crt_linkage="static",
            o2_wrapper_sites=[1, 2, 3],
            o1_wrapper_sites=[4, 5, 6, 7],
        )
        monkeypatch.setattr(td, "detect_toolchain", lambda *a, **k: info)
        monkeypatch.setattr("rebrew.toolchain_cli.external_ranges", lambda cfg: [])
        monkeypatch.setattr(doctor_mod, "library_site_counts", lambda cfg, found: (1, 4))
        cfg = self._cfg(tmp_path, external_libs={"LIBCMT": "LIBCMT.lib"})
        res = self.check(cfg)
        assert res.status == OK
        assert "/O2" in res.message
        assert "LIBCMT" in res.message

    def test_inconclusive_skips(self, tmp_path: Path, monkeypatch: object) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(td, "detect_toolchain", lambda *a, **k: SimpleNamespace(opt_level=""))
        cfg = self._cfg(tmp_path)
        res = self.check(cfg)
        assert res.status == "skip"

    def test_non_msvc_skips(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path, compiler_profile="mingw-16.2.0")
        res = self.check(cfg)
        assert res.status == "skip"


class TestRedundantCflagsMoved:
    """check_redundant_cflags now lives in lint as W029 — smoke the new home."""

    def test_w029_importable_from_lint(self) -> None:
        # A preset restating project cflags (any order) hits W029; a
        # differing preset and a None config do not. Pins behaviour a
        # callable() smoke test would miss.
        from rebrew.lint import check_redundant_cflags as lint_cflags

        cfg = SimpleNamespace(
            cflags="/O2 /Gd",
            cflags_explicit=True,
            cflags_presets={"SERVER": "/Gd /O2", "CLIENT": "/O1"},
            posix_style=False,
            metadata_dir=Path("/nonexistent"),
        )
        presets, functions = lint_cflags(cfg, {})  # type: ignore[arg-type]
        assert [(p.module, p.cflags, p.inherited) for p in presets] == [
            ("SERVER", "/Gd /O2", "/O2 /Gd")
        ]
        assert functions == []
        assert lint_cflags(None) == ([], [])


class TestBackupReadiness:
    """The doctor reports whether the durable stores can be backed up."""

    def _cfg(
        self,
        tmp_path: Path,
        backend: str = "toml",
        *,
        binary: str = "game.exe",
        binsync_state_dir: str = "",
    ):
        (tmp_path / "src").mkdir(exist_ok=True)
        extra = (
            '\n[metadata.pgsql]\ndsn = "service=rebrew sslmode=require"\nproject = "game"\n'
            if backend == "pgsql"
            else ""
        )
        sync_line = f'\nbinsync_state_dir = "{binsync_state_dir}"' if binsync_state_dir else ""
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\nshared_dir = ""\n'
            f'[targets.game]\nbinary = "{binary}"\nreversed_dir = "src"\n'
            f'module = "GAME"{sync_line}\n'
            f'[metadata]\nbackend = "{backend}"\n{extra}'
        )
        from rebrew.config import load_config

        return load_config(tmp_path)

    def test_absolute_target_binary_warns_not_carried(self, tmp_path: Path) -> None:
        # An absolute binary path is skipped by the backup bundle; doctor
        # must not claim it rides in the bundle.
        outside = tmp_path / "elsewhere.exe"
        outside.write_bytes(b"MZ")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        result = check_backup_readiness(self._cfg(tmp_path, binary=str(outside)))
        assert result.status == WARN, result.message
        assert f"Not in the backup: target binary {outside}" in result.message

    def test_absolute_binsync_dir_warns_not_carried(self, tmp_path: Path) -> None:
        state = tmp_path / "absstate"
        state.mkdir()
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        result = check_backup_readiness(self._cfg(tmp_path, binsync_state_dir=str(state)))
        assert result.status == WARN, result.message
        assert f"Not in the backup: BinSync state {state}" in result.message

    def test_absolute_ga_output_dir_named_as_ga_not_binsync(self, tmp_path: Path) -> None:
        # An absolute [project].output_dir puts ga_runs checkpoints
        # outside the bundle; doctor must label them GA state, not
        # BinSync state (they ride in a separate tuple).
        (tmp_path / "rebrew-project.toml").write_text(
            f'[project]\ndefault_target = "game"\nshared_dir = ""\noutput_dir = "{tmp_path / "absout"}"\n'
            '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "toml"\n'
        )
        ga_runs = tmp_path / "absout" / "ga_runs" / "SYM"
        ga_runs.mkdir(parents=True)
        (ga_runs / "best.c").write_text("int x;\n", encoding="utf-8")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        from rebrew.config import load_config

        result = check_backup_readiness(load_config(tmp_path))
        assert result.status == WARN, result.message
        assert "Not in the backup: GA output dir" in result.message

    def test_parent_relative_ga_output_dir_resolves_against_the_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # GA writes under root / output_dir, so the check must look there
        # whatever directory doctor runs from.
        root = tmp_path / "proj"
        root.mkdir()
        (root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\nshared_dir = ""\noutput_dir = "../out"\n'
            '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "toml"\n'
        )
        ga_runs = tmp_path / "out" / "ga_runs" / "SYM"
        ga_runs.mkdir(parents=True)
        (ga_runs / "best.c").write_text("int x;\n", encoding="utf-8")
        (root / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        elsewhere = root / "src"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)
        from rebrew.config import load_config

        result = check_backup_readiness(load_config(root))
        assert "Not in the backup: GA output dir" in result.message

    def test_toml_stores_present_is_ready(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        result = check_backup_readiness(self._cfg(tmp_path))
        # Stores exist but no backup was ever recorded: readiness must
        # not pass on coverage alone (the silent-stale-backup gap).
        assert result.status == WARN, result.message
        assert "No backup is recorded." in result.message

    def test_no_stores_warns(self, tmp_path: Path) -> None:
        result = check_backup_readiness(self._cfg(tmp_path))
        assert result.status == WARN, result.message

    def test_pgsql_warns_with_pg_dump_fix(self, tmp_path: Path) -> None:
        result = check_backup_readiness(self._cfg(tmp_path, "pgsql"))
        assert result.status == WARN, result.message
        assert "pg_dump" in result.fix

    def test_pgsql_warns_uncarried_binary_and_binsync(self, tmp_path: Path) -> None:
        # The pgsql branch must name out-of-tree state no metadata backup
        # carries, like the toml/sqlite branches do.
        outside = tmp_path / "elsewhere.exe"
        outside.write_bytes(b"MZ")
        result = check_backup_readiness(self._cfg(tmp_path, "pgsql", binary=str(outside)))
        assert result.status == WARN, result.message
        assert "pg_dump" in result.fix
        assert f"Not in the backup: target binary {outside}" in result.message

    def test_pgsql_snapshot_count_includes_rotated_copies(self, tmp_path: Path) -> None:
        snap = tmp_path / ".rebrew" / "pgsql-before-transfer"
        snap.mkdir(parents=True)
        (snap / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (snap / "rebrew-functions.toml.1").write_text("format=3\n", encoding="utf-8")
        result = check_backup_readiness(self._cfg(tmp_path, "pgsql"))
        assert "2 before-transfer snapshots" in result.message, result.message
        # No bundle carries them: `rebrew metadata backup` refuses pgsql,
        # so doctor must not claim a bundle carries the snapshots.
        assert "snapshot(s) carried by" not in result.message, result.message
        assert "manual project-file copy" in result.message, result.message
        assert ".rebrew/" in result.fix, result.fix

    def test_off_tree_coverage_export_warns_bundle_skips_it(self, tmp_path: Path) -> None:
        # An off-tree `coverage export --output` holds the only copy of its
        # history; the writer records it in .rebrew/coverage-exports.json
        # so doctor names it long after the export-time warning.
        import json

        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        outside = tmp_path.parent / f"{tmp_path.name}-coverage-out"
        outside.mkdir()
        try:
            record = tmp_path / ".rebrew" / "coverage-exports.json"
            record.parent.mkdir(parents=True, exist_ok=True)
            record.write_text(json.dumps({"dirs": [str(outside.resolve())]}), encoding="utf-8")
            result = check_backup_readiness(self._cfg(tmp_path))
            assert result.status == WARN, result.message
            assert f"coverage export dir {outside.resolve()}" in result.message
            # A stale record for a deleted directory names nothing.
            outside.rmdir()
            result = check_backup_readiness(self._cfg(tmp_path))
            assert "coverage export dir" not in result.message, result.message
        finally:
            if outside.exists():
                outside.rmdir()

    def test_missing_sqlite_database_warns(self, tmp_path: Path) -> None:
        result = check_backup_readiness(self._cfg(tmp_path, "sqlite"))
        assert result.status == WARN, result.message

    def test_binsync_state_dir_noted_in_backup_readiness(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        binsync = tmp_path / "binsync_state"
        binsync.mkdir()
        # Carried only when the config names it project-relative; setting
        # the cfg attribute alone does not put it in the bundle.
        cfg = self._cfg(tmp_path, binsync_state_dir="binsync_state")
        result = check_backup_readiness(cfg)
        # No backup receipt exists yet, so readiness warns on the
        # missing evidence even though the bundle has the BinSync state.
        assert result.status == WARN, result.message
        assert "BinSync" not in result.message
        assert "No backup is recorded." in result.message

    def test_absolute_binary_warns_bundle_skips_it(self, tmp_path: Path) -> None:
        # An absolute-path target binary is skipped by the bundle
        # (_config_relpaths); doctor must not claim it rides along.
        outside = tmp_path.parent / f"{tmp_path.name}-elsewhere.exe"
        outside.write_bytes(b"MZ")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        cfg = self._cfg(tmp_path)
        cfg.target_binary = outside
        result = check_backup_readiness(cfg)
        assert result.status == WARN, result.message
        assert f"target binary {outside}" in result.message.partition("Not in the backup: ")[2]
        assert "separately" in result.fix

    def test_absolute_binsync_warns_bundle_skips_it(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        binsync = tmp_path.parent / f"{tmp_path.name}-abs-binsync"
        binsync.mkdir()
        cfg = self._cfg(tmp_path)
        cfg.binsync_state_dir = str(binsync)
        result = check_backup_readiness(cfg)
        assert result.status == WARN, result.message
        assert f"BinSync state {binsync}" in result.message.partition("Not in the backup: ")[2]

    def test_in_tree_binary_still_rides_along(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "game.exe").write_bytes(b"MZ")
        result = check_backup_readiness(self._cfg(tmp_path))
        assert "target binary" not in result.message

    def test_receipt_for_other_backend_warns(self, tmp_path: Path) -> None:
        # A fresh receipt for another backend (e.g. a pre-migration TOML
        # backup) must not pass a SQLite project: it proves only its own.
        import json
        import time

        (tmp_path / "rebrew-metadata.sqlite3").write_bytes(b"x")
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 2, "recorded_at_ns": time.time_ns()}),
            encoding="utf-8",
        )
        result = check_backup_readiness(self._cfg(tmp_path, "sqlite"))
        assert result.status == WARN, result.message
        assert "not the active 'sqlite' backend" in result.message

    def test_source_tree_uncarried_warns_even_with_fresh_receipt(self, tmp_path: Path) -> None:
        # The bundle never carries C sources: a fresh receipt must not
        # pass a project whose canonical sources exist only in-tree.
        import json
        import time

        src = tmp_path / "src" / "game.c"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("int x;\n", encoding="utf-8")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 2, "recorded_at_ns": time.time_ns()}),
            encoding="utf-8",
        )
        result = check_backup_readiness(self._cfg(tmp_path))
        assert result.status == WARN, result.message
        assert "Not in the backup: source tree src." in result.message

    def test_recent_receipt_restores_pass(self, tmp_path: Path) -> None:
        import json
        import time

        # No source tree exists, so nothing canonical is lost unbacked.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 2, "recorded_at_ns": time.time_ns()}),
            encoding="utf-8",
        )
        cfg = self._cfg(tmp_path)
        (tmp_path / "src").rmdir()
        result = check_backup_readiness(cfg)
        assert result.status == OK, result.message
        assert "Last backup: 0.0 hours ago" in result.message

    def test_fresh_receipt_with_deleted_bundle_warns(self, tmp_path: Path) -> None:
        # A fresh receipt proves a bundle published once, not that it
        # still exists: a deleted recorded bundle must not pass doctor.
        import json
        import time

        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps(
                {
                    "backend": "toml",
                    "bundle": str(tmp_path / "gone" / "rebrew-metadata.backup.toml"),
                    "files": 2,
                    "recorded_at_ns": time.time_ns(),
                }
            ),
            encoding="utf-8",
        )
        result = check_backup_readiness(self._cfg(tmp_path))
        assert result.status == WARN, result.message
        assert "no longer verifies" in result.message

    def test_bool_receipt_stamp_is_no_receipt(self, tmp_path: Path) -> None:
        # JSON ``true`` parses to Python ``True`` (an int subclass); a boolean
        # recorded_at_ns is not an instant, so the receipt reads as absent.
        import json

        from rebrew.metadata.sqlite import backup_receipt_age

        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 2, "recorded_at_ns": True}),
            encoding="utf-8",
        )
        assert backup_receipt_age(tmp_path) is None

    def test_huge_receipt_stamp_is_no_receipt(self, tmp_path: Path) -> None:
        # A JSON int past float range passes the int type check but the
        # ns-to-seconds division raises OverflowError; it reads as absent.
        import json

        from rebrew.metadata.sqlite import backup_receipt_age

        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 2, "recorded_at_ns": 10**400}),
            encoding="utf-8",
        )
        assert backup_receipt_age(tmp_path) is None

    def test_stale_receipt_warns(self, tmp_path: Path) -> None:
        import json
        import time

        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(
            json.dumps(
                {
                    "backend": "toml",
                    "files": 2,
                    "recorded_at_ns": time.time_ns() - 30 * 24 * 3600 * 1_000_000_000,
                }
            ),
            encoding="utf-8",
        )
        result = check_backup_readiness(self._cfg(tmp_path))
        assert result.status == WARN, result.message
        assert "30.0 days old" in result.message

    def test_unreadable_config_warns_instead_of_raising(self, tmp_path: Path, monkeypatch) -> None:
        # A config unreadable after load is a WARN naming the failure, not a
        # crash or a silent "nothing uncarried".
        cfg = self._cfg(tmp_path)
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")

        def _boom(_path):
            raise OSError("config vanished")

        import rebrew.metadata.sqlite as sqlite_mod

        monkeypatch.setattr(sqlite_mod, "_read_project_config", _boom)
        result = check_backup_readiness(cfg)
        assert result.status == WARN, result.message
        assert "cannot be verified" in result.message


class TestCheckBinsyncState:
    """The BinSync field-sync relay health check."""

    def _check(self, tmp_path: Path, **cfg_overrides: object):
        from rebrew.doctor import check_binsync_state

        # Without declib, check_binsync_state FAILs before the state-dir
        # checks, so these tests pin WARN/OK only with declib installed.
        pytest.importorskip("declib")
        return check_binsync_state(_make_cfg(tmp_path, **cfg_overrides))

    def test_no_config_warns(self, tmp_path: Path) -> None:
        r = self._check(tmp_path)
        assert r.status == WARN
        assert "binsync_state_dir" in r.message

    def test_configured_without_declib_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "declib", None)
        # declib is poisoned to None, so _check would skip; call
        # check_binsync_state directly.
        from rebrew.doctor import check_binsync_state

        r = check_binsync_state(_make_cfg(tmp_path, binsync_state_dir=str(tmp_path / "state")))
        assert r.status == FAIL
        assert "declib" in r.message

    def test_configured_missing_warns(self, tmp_path: Path) -> None:
        r = self._check(tmp_path, binsync_state_dir=str(tmp_path / "state"))
        assert r.status == WARN
        assert "not found" in r.message

    def test_not_git_warns(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        state.mkdir()
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == WARN
        assert "git repository" in r.message

    def test_git_recent_passes(self, tmp_path: Path) -> None:
        import subprocess

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(state),
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
            check=True,
        )
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == OK

    def test_git_stale_warns(self, tmp_path: Path) -> None:
        import subprocess

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(state),
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
            check=True,
        )
        import datetime as dt

        old = int(dt.datetime.now(dt.UTC).timestamp() - 30 * 86400)
        # Identity via env, not repo/global config: a CI runner has none set,
        # and the amend would fail with "please tell me who you are".
        subprocess.run(
            ["git", "-C", str(state), "commit", "-q", "--amend", "--no-edit", "--allow-empty"],
            check=True,
            env={
                **__import__("os").environ,
                "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@t",
                "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@t",
                "GIT_AUTHOR_DATE": f"@{old}",
                "GIT_COMMITTER_DATE": f"@{old}",
            },
        )
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == WARN
        assert "not been committed" in r.message

    @pytest.mark.parametrize(
        ("timestamp", "status", "message"),
        [
            ("253402300800", WARN, "unchecked"),
            ("999999999999999999999999", WARN, "unchecked"),
            ("invalid", WARN, "unchecked"),
            ("1_767_225_600", WARN, "unchecked"),
            ("", WARN, "unchecked"),
            ("0", WARN, "not been committed"),
            ("946684800", WARN, "not been committed"),
            ("4102444800", WARN, "future-dated"),
        ],
    )
    def test_commit_timestamp(
        self, tmp_path: Path, timestamp: str, status: str, message: str
    ) -> None:
        from unittest.mock import patch

        from rebrew.binsync.git import git_argv

        state = tmp_path / "state"
        state.mkdir()
        exists = Path.exists

        def git(argv: list[str], **_kwargs: object) -> SimpleNamespace:
            # The state directory's config lists no keys and has no info/attributes.
            stdout = timestamp if "log" in argv else ""
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

        with (
            patch.object(Path, "exists", lambda p: p == state / ".git" or exists(p)),
            patch("rebrew.binsync.git.run_process_group", side_effect=git) as run,
        ):
            result = self._check(tmp_path, binsync_state_dir=str(state))
        assert run.call_args.args[0] == git_argv(state, "log", "-1", "--format=%ct")
        assert run.call_args.kwargs["timeout"] == 10
        assert result.status == status
        assert message in result.message

    def test_staleness_now_seam_replays(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The staleness verdict is a function of its *now*, not the wall clock.

        The same last commit is fresh one day on and stale thirty days on;
        an explicit *now* must decide that, so a replayed run judges the
        commit as the first run did.
        """
        import datetime as dt
        import subprocess

        pytest.importorskip("declib")
        from rebrew.doctor import check_binsync_state

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(state),
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
            check=True,
        )
        last = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
        env = {
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
            "GIT_AUTHOR_DATE": f"@{int(last.timestamp())}",
            "GIT_COMMITTER_DATE": f"@{int(last.timestamp())}",
        }
        subprocess.run(
            ["git", "-C", str(state), "commit", "-q", "--amend", "--no-edit", "--allow-empty"],
            check=True,
            env={**__import__("os").environ, **env},
        )
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        cfg = _make_cfg(tmp_path, binsync_state_dir=str(state))
        fresh = check_binsync_state(cfg, now=last + dt.timedelta(days=1))
        stale = check_binsync_state(cfg, now=last + dt.timedelta(days=30))
        assert fresh.status == OK
        assert stale.status == WARN
        assert "not been committed" in stale.message
        assert "30.0 days" in stale.message
        nearly = check_binsync_state(cfg, now=last + dt.timedelta(days=30, hours=23))
        assert "30.9 days" in nearly.message
        # The build epoch never pins the default: the age is from the wall clock.
        monkeypatch.setenv("SOURCE_DATE_EPOCH", str(int(last.timestamp())))
        assert check_binsync_state(cfg).status == WARN

    def test_git_no_commits_warns_never_pass(self, tmp_path: Path) -> None:
        """A git state dir with no commits has an unchecked relay state —
        the check must warn, never report ready."""
        import subprocess

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == WARN
        assert "no commits" in r.message

    def test_binary_hash_mismatch_warns(self, tmp_path: Path) -> None:
        """A state dir bound to another binary must never report ready: its
        addresses do not name this target."""
        (tmp_path / "test.exe").write_bytes(b"pe-this-binary")
        state = tmp_path / "state"
        state.mkdir()
        (state / "binary_hash").write_text("0" * 32, encoding="utf-8")
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == WARN
        assert "different binary" in r.message

    def test_unreadable_binary_hash_never_passes(self, tmp_path: Path) -> None:
        """A present-but-unreadable binary_hash is not the same as an absent
        one: reading it as "" would skip the mismatch check and report a state
        dir whose addresses may name another binary as ready."""
        (tmp_path / "test.exe").write_bytes(b"pe-this-binary")
        state = tmp_path / "state"
        state.mkdir()
        hash_file = state / "binary_hash"
        hash_file.write_text("0" * 32, encoding="utf-8")
        hash_file.chmod(0o000)
        try:
            r = self._check(tmp_path, binsync_state_dir=str(state))
        finally:
            hash_file.chmod(0o644)
        assert r.status == WARN
        assert "could not read" in r.message

    def test_binary_hash_match_passes(self, tmp_path: Path) -> None:
        import hashlib
        import subprocess

        binary = tmp_path / "test.exe"
        binary.write_bytes(b"pe-this-binary")
        state = tmp_path / "state"
        state.mkdir()
        (state / "binary_hash").write_text(
            hashlib.md5(binary.read_bytes()).hexdigest(), encoding="utf-8"
        )
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(state),
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
            check=True,
        )
        r = self._check(tmp_path, binsync_state_dir=str(state))
        assert r.status == OK


class TestModuleExecution:
    def test_python_m_doctor_does_not_nameerror(self, tmp_path: Path) -> None:
        """`python -m rebrew.doctor` ran `main_entry()` at import position 1208,
        before the six `check_*` helpers defined below it, so the first check
        raised NameError instead of printing the report."""
        import subprocess
        import sys

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n\n[targets.T]\nbinary = "t.exe"\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, "-m", "rebrew.doctor"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        assert "NameError" not in proc.stderr
        assert "Traceback" not in proc.stderr
        # The only failing check here is the missing target binary, so the
        # report must name it and exit as a failure (2): a doctored-down
        # entry point that printed nothing and exited 0 also satisfies the
        # two asserts above.
        assert proc.returncode == 2, proc.stdout + proc.stderr
        # Report goes to stderr (the shared console), so check both streams.
        # The binary is "t.exe" in this fixture (target T), not "test.exe".
        assert "t.exe" in proc.stdout + proc.stderr, proc.stdout + proc.stderr
        assert "target binary" in (proc.stdout + proc.stderr).lower(), proc.stdout + proc.stderr


class TestCheckLayoutPackage:
    def test_missing_warns_with_fix(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_layout_package

        result = check_layout_package(_make_cfg(tmp_path))  # type: ignore[arg-type]
        assert result.status == "warn"
        assert "rebrew-layout.toml" in result.message
        assert "rebrew build layout" in (result.fix or "")

    def test_present_passes(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_layout_package

        pkg = tmp_path / "layout" / "test" / "rebrew-layout.toml"
        pkg.parent.mkdir(parents=True)
        pkg.write_text("[layout]\n", encoding="utf-8")
        result = check_layout_package(_make_cfg(tmp_path))  # type: ignore[arg-type]
        assert result.status == "pass"


class TestCheckSharedSources:
    def test_single_target_skips(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_shared_sources

        result = check_shared_sources(_make_cfg(tmp_path, all_targets=["V1"]))  # type: ignore[arg-type]
        assert result.status == "skip"

    def test_multi_target_missing_dir_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_shared_sources

        cfg = _make_cfg(
            tmp_path,
            all_targets=["V1", "V2"],
            shared_dir=tmp_path / "src" / "shared",
        )
        result = check_shared_sources(cfg)  # type: ignore[arg-type]
        assert result.status == "warn"
        assert "--shared" in (result.fix or "")

    def test_multi_target_disabled_warns(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_shared_sources

        cfg = _make_cfg(tmp_path, all_targets=["V1", "V2"], shared_dir=None)
        result = check_shared_sources(cfg)  # type: ignore[arg-type]
        assert result.status == "warn"

    def test_multi_target_present_passes(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_shared_sources

        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        cfg = _make_cfg(tmp_path, all_targets=["V1", "V2"], shared_dir=shared)
        result = check_shared_sources(cfg)  # type: ignore[arg-type]
        assert result.status == "pass"


class TestDoctorTableRendering:
    """Check text is data, not Rich markup: brackets must survive rendering."""

    def test_brackets_in_fix_render_literally(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import io

        from rich.console import Console
        from typer.testing import CliRunner

        import rebrew.doctor as doctor

        out = io.StringIO()
        # Width alone is ignored when Rich sees a dumb terminal (TERM=dumb and
        # any FORCE_COLOR, including "0"): size falls back to 80x25 and the
        # cells wrap. Height set with width keeps the explicit size.
        monkeypatch.setattr(doctor, "console", Console(file=out, width=400, height=40))
        report = DoctorReport(
            target="t",
            checks=[
                CheckResult(
                    name="[x] name",
                    status=WARN,
                    message="missing [targets] section",
                    fix="pip-free: 'rebrew[prove] @ git+url' and [compiler] profile",
                )
            ],
        )
        monkeypatch.setattr(doctor, "run_doctor", lambda target=None: report)
        CliRunner().invoke(doctor.app, [])
        text = out.getvalue()
        assert "[x] name" in text
        assert "missing [targets] section" in text
        assert "'rebrew[prove] @ git+url' and [compiler] profile" in text


class TestDoctorExitCode:
    """A failed check is an environment/config error, never a byte mismatch."""

    def test_failing_check_exits_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        import rebrew.doctor as doctor

        report = DoctorReport(
            target="t",
            checks=[CheckResult(name="rebrew-project.toml", status=FAIL, message="not found")],
        )
        monkeypatch.setattr(doctor, "run_doctor", lambda target=None: report)
        result = CliRunner().invoke(doctor.app, ["--json"])
        assert result.exit_code == EXIT_ERROR
        assert result.output.lstrip().startswith("{")

    def test_clean_report_exits_ok(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        import rebrew.doctor as doctor

        report = DoctorReport(
            target="t",
            checks=[CheckResult(name="rebrew-project.toml", status=OK, message="ok")],
        )
        monkeypatch.setattr(doctor, "run_doctor", lambda target=None: report)
        result = CliRunner().invoke(doctor.app, ["--json"])
        assert result.exit_code == EXIT_OK
        payload = json.loads(result.output)
        assert payload == {
            "target": "t",
            "passed": True,
            "summary": {"pass": 1, "fail": 0, "warn": 0, "skip": 0},
            "checks": [{"name": "rebrew-project.toml", "status": "pass", "message": "ok"}],
        }


class TestLibcmtIndexFailures:
    def test_parse_failure_is_not_absorbed(self, tmp_path: Path, monkeypatch) -> None:
        """index_library reports through error_exit; doctor must not swallow it.

        Absorbing the Exit leaves its JSON envelope inside doctor's --json
        document and lets the check report a verdict computed without the
        library refinement.
        """
        import typer

        import rebrew.doctor as doctor_mod
        import rebrew.library.match as lib_match

        monkeypatch.setattr(
            lib_match, "stock_lib_cache", lambda root, name, profile: tmp_path / "x.lib"
        )
        monkeypatch.setattr(lib_match, "ensure_stock_lib", lambda *a, **k: True)

        def _unparsable(path: Path) -> None:
            raise typer.Exit(code=2)

        monkeypatch.setattr(lib_match, "index_library", _unparsable)
        cfg = SimpleNamespace(root=str(tmp_path), compiler_profile="msvc-6.0")
        with pytest.raises(typer.Exit):
            doctor_mod.libcmt_index(cfg)

    def test_unreadable_archive_degrades_to_a_skip(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.doctor as doctor_mod
        import rebrew.library.match as lib_match

        monkeypatch.setattr(
            lib_match, "stock_lib_cache", lambda root, name, profile: tmp_path / "x.lib"
        )
        monkeypatch.setattr(lib_match, "ensure_stock_lib", lambda *a, **k: True)

        def _unreadable(path: Path) -> None:
            raise OSError("permission denied")

        monkeypatch.setattr(lib_match, "index_library", _unreadable)
        cfg = SimpleNamespace(root=str(tmp_path), compiler_profile="msvc-6.0")
        with pytest.raises(doctor_mod.LibIndexUnavailable):
            doctor_mod.libcmt_index(cfg)


class TestInventorySpanNumbers:
    @pytest.mark.parametrize("field", ["va", "size"])
    @pytest.mark.parametrize("value", [float("inf"), 1.5, True])
    def test_invalid_inventory_numbers_are_ignored(
        self, tmp_path: Path, field: str, value: float
    ) -> None:
        import json

        from rebrew.doctor.integrations import inventory_spans

        row = {"va": 0x1000, "size": 16, field: value}
        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(json.dumps([row]), encoding="utf-8")
        assert inventory_spans(_make_cfg(tmp_path)) == []

    def test_hex_inventory_numbers_are_preserved(self, tmp_path: Path) -> None:
        import json

        from rebrew.doctor.integrations import inventory_spans

        src = tmp_path / "src"
        src.mkdir()
        (src / "function_structure.json").write_text(
            json.dumps([{"va": "0x1000", "size": "0x10"}]), encoding="utf-8"
        )
        assert inventory_spans(_make_cfg(tmp_path)) == [(0x1000, 16)]


@pytest.mark.parametrize("arch", ["x86_32", "arm32"])
def test_doctor_lists_each_decompiler_and_what_it_lacks(
    monkeypatch: pytest.MonkeyPatch, arch: str
) -> None:
    """Report backend availability for the selected architecture."""
    from rebrew import decompiler
    from rebrew.doctor import check_decompilers

    monkeypatch.setattr(decompiler, "_states", {})
    monkeypatch.setattr(
        decompiler,
        "_check",
        lambda name, _endpoint: (
            decompiler.BackendState(name, "available")
            if name == "kuna"
            else decompiler.BackendState(name, "not-installed", "no-rizin")
        ),
    )
    result = check_decompilers(arch=arch)
    assert result.status == OK
    assert result.message.startswith("available: kuna; not available: r2ghidra (neither rizin")
    assert ("m2c" in result.message) == (arch == "arm32")


def test_every_fix_is_an_instruction() -> None:
    """``fix:`` starts with what to do, as a sentence."""
    from rebrew.doctor import checks

    literals: list[tuple[str, int, str, str]] = []
    for path in sorted(Path(checks.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.keyword) or node.arg != "fix":
                continue
            value = node.value
            parts = value.values if isinstance(value, ast.JoinedStr) else [value]
            if not all(isinstance(part, ast.Constant | ast.FormattedValue) for part in parts):
                continue
            ends = [part.value if isinstance(part, ast.Constant) else "?" for part in parts]
            if ends != [""]:
                literals.append((path.name, value.lineno, str(ends[0]), str(ends[-1])))
    assert len(literals) > 40
    assert [
        item for item in literals if not item[2][:1].isupper() or not item[3].endswith((".", "?"))
    ] == []
