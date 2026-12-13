"""The Delphi build stages fresh inputs and runs only its Docker toolchain."""

from pathlib import Path
from typing import Any

import pytest
from bin_util import make_ne

from rebrew.compiler.delphi16 import Delphi16Error, compile_ne
from rebrew.compiler.toolchain import RunResult, ToolchainError, image_present

_IMAGE = "rebrew/delphi:1.0-win16"


def _runtime_can_bind_mount(directory: Path) -> bool:
    """True when the container runtime can see a host directory's files.

    A rootless or namespace-sandboxed daemon may resolve a bind-mount source
    in its own mount namespace: pytest's tmp directory then mounts empty and
    the compiler reports a missing source. That is an environment limit, not
    a compiler result, so the integration below skips instead of failing.
    """
    import subprocess

    from rebrew.compiler.toolchain import container_runtime

    marker = directory / "mount-probe"
    marker.write_text("probe", encoding="utf-8")
    try:
        proc = subprocess.run(
            [
                container_runtime(),
                "run",
                "--rm",
                "--network=none",
                "-v",
                f"{directory}:/probe",
                "--entrypoint",
                "/bin/sh",
                _IMAGE,
                "-c",
                f"test -f /probe/{marker.name}",
            ],
            capture_output=True,
            timeout=120,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return False
    finally:
        marker.unlink(missing_ok=True)
    return proc.returncode == 0


def _fake_runner(
    monkeypatch: pytest.MonkeyPatch, *, produce_map: bool = True
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def run(
        spec: Any, args: list[str], *, workdir: Path, timeout: int, execution_backend: str | None
    ) -> RunResult:
        calls.append(
            {"spec": spec, "args": args, "workdir": workdir, "execution_backend": execution_backend}
        )
        stem = Path(args[-1]).stem.upper()
        code = b"\x01\x00\x55\x8b\xec\x5d\xc3" + b"\x90" * 8
        (workdir / f"{stem}.EXE").write_bytes(make_ne(segments=[(code, 0)]))
        (workdir / "DCCOUT.TXT").write_text("compiled fresh units\n")
        if produce_map and "-GS" in args:
            (workdir / f"{stem}.MAP").write_text("fresh map\n")
        return RunResult(0, "", "", backend="docker")

    monkeypatch.setattr("rebrew.compiler.delphi16.run_toolchain", run)
    return calls


class TestCompileNe:
    def test_docker_build_preserves_source_and_map_switches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_bytes(b"program Hello; begin end.\r\n")
        calls = _fake_runner(monkeypatch)
        result = compile_ne(
            source, tmp_path / "work", extra_args=("-$S-",), map_file=True, execution_backend="sbx"
        )
        assert calls[0]["spec"].image == "rebrew/delphi:1.0-win16"
        assert calls[0]["args"] == ["-B", "-$S-", "-GS", "HELLO.DPR"]
        assert calls[0]["execution_backend"] == "sbx"
        assert (result.exe_path.parent / "HELLO.DPR").read_bytes() == source.read_bytes()
        assert result.map_path is not None and result.map_path.read_text() == "fresh map\n"
        # zero-based VA space: segment 1 starts at 0x00000
        assert result.funcs[0].va == 0x0002
        assert "compiled fresh" in result.log

    def test_stages_units_resources_and_custom_library(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; uses Mine; begin end.")
        for name in ("MINE.PAS", "MINE.DFM", "HELLO.RES", "MINE.INC"):
            (tmp_path / name).write_bytes(b"\xfflegacy bytes\r\n")
        (tmp_path / "UNRELATED_PROGRAM.DPR").write_text("program Other; begin end.")
        units = tmp_path / "lib"
        units.mkdir()
        (units / "SYSUTILS.DCU").write_bytes(b"unit revision")
        _fake_runner(monkeypatch)
        result = compile_ne(
            source,
            tmp_path / "work",
            units_dir=units,
            dcc_cfg=b"/uC:\\DELPHI\\LIB\r\n;\xff legacy configuration\r\n",
        )
        sandbox = result.exe_path.parent
        assert (sandbox / "MINE.PAS").read_bytes() == b"\xfflegacy bytes\r\n"
        assert (sandbox / "HELLO.RES").is_file()
        assert not (sandbox / "UNRELATED_PROGRAM.DPR").exists()
        assert (sandbox / "DELPHI/LIB/SYSUTILS.DCU").read_bytes() == b"unit revision"
        assert (
            sandbox / "DCC.CFG"
        ).read_bytes() == b"/uC:\\DELPHI\\LIB\r\n;\xff legacy configuration\r\n"
        assert not (sandbox / "DCC.EXE").exists()

    def test_explicit_workdir_sandbox_uses_swept_prefix(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # An abandoned explicit-workdir sandbox must be reclaimable by the
        # stale sweep, whose filter is _TEMP_DIR_PREFIXES ("delphi16-").
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        _fake_runner(monkeypatch)
        result = compile_ne(source, tmp_path / "work")
        assert result.exe_path.parent.name.startswith("delphi16-")

    def test_each_call_has_fresh_inputs_and_outputs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        unit = tmp_path / "MINE.PAS"
        unit.write_text("unit Mine; interface implementation end.")
        _fake_runner(monkeypatch)
        first = compile_ne(source, tmp_path / "work", map_file=True)
        unit.unlink()
        calls = _fake_runner(monkeypatch, produce_map=False)
        with pytest.raises(Delphi16Error, match="no requested map"):
            compile_ne(source, tmp_path / "work", map_file=True)
        assert calls[0]["workdir"] != first.exe_path.parent
        assert not (calls[0]["workdir"] / "MINE.PAS").exists()
        assert first.map_path is not None and first.map_path.is_file()

    def test_stale_executable_cannot_satisfy_a_failed_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "PROBE.EXE").write_bytes(make_ne())
        monkeypatch.setattr(
            "rebrew.compiler.delphi16.run_toolchain",
            lambda *_a, **_kw: RunResult(0, "failed to compile", "", backend="docker"),
        )
        with pytest.raises(Delphi16Error, match="no executable"):
            compile_ne("program Probe; begin end.", tmp_path)

    def test_missing_image_has_no_host_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def run(*_args: Any, **_kwargs: Any) -> RunResult:
            raise ToolchainError(
                "docker image missing; run rebrew toolchain build delphi-1.0", kind="missing"
            )

        monkeypatch.setattr("rebrew.compiler.delphi16.run_toolchain", run)
        with pytest.raises(Delphi16Error, match="docker image missing"):
            compile_ne("program Probe; begin end.", tmp_path)

    @pytest.mark.parametrize(
        "name,wanted",
        [("hello.dpr", "hello.dpr"), ("longername.dpr", "SRC.DPR"), ("a+b.dpr", "SRC.DPR")],
    )
    def test_program_basename_contract(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, wanted: str
    ) -> None:
        source = tmp_path / name
        source.write_text("program Hello; begin end.")
        calls = _fake_runner(monkeypatch)
        compile_ne(source, tmp_path / "work")
        assert calls[0]["args"][-1] == wanted

    def test_refuses_non_dos_unit_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        (tmp_path / "longerunit.pas").write_text("unit LongerUnit; interface implementation end.")
        _fake_runner(monkeypatch)
        with pytest.raises(Delphi16Error, match="8.3-truncate"):
            compile_ne(source, tmp_path / "work")
        assert compile_ne(source, tmp_path / "work", stage_siblings=False).exe_path.is_file()

    def test_returned_sandboxes_survive_peer_sweeps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Verify/ops pool workers compile concurrently against the shared
        # default base. A peer's sweep must not delete a sandbox whose
        # result was just handed out: the owner reads its exe after
        # compile_ne returns (compare_ne_function read_bytes).
        import threading
        from concurrent.futures import ThreadPoolExecutor

        import rebrew.compiler.delphi16 as delphi16

        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        _fake_runner(monkeypatch)
        barrier = threading.Barrier(8)

        def build(_index: int) -> bool:
            result = compile_ne(source)
            barrier.wait(timeout=30)
            return result.exe_path.is_file()

        with ThreadPoolExecutor(max_workers=8) as pool:
            assert all(pool.map(build, range(8)))
        assert delphi16._RETURNED_SANDBOXES

    def test_default_base_sweeps_older_successes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Long-lived callers loop compile_ne with the default reused base:
        # success retains each result tree, so without a bound the base
        # grows one tree per call until process exit. Results still
        # registered as handed out survive a peer's sweep (a concurrent
        # caller reads its exe after compile_ne returns); once a result
        # ages out of that registry the sweep bounds the base again.
        import rebrew.compiler.delphi16 as delphi16

        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        _fake_runner(monkeypatch)
        results = [compile_ne(source) for _ in range(delphi16._SANDBOX_KEEP + 2)]
        kept = [r.exe_path.parent for r in results if r.exe_path.is_file()]
        assert results[-1].exe_path.is_file()
        assert len(kept) == len(results)
        for result in results:
            delphi16._RETURNED_SANDBOXES.pop(result.exe_path.parent, None)
        delphi16._sweep_stale_sandboxes(
            results[-1].exe_path.parent.parent, keep=results[-1].exe_path.parent
        )
        kept = [r.exe_path.parent for r in results if r.exe_path.is_file()]
        assert results[-1].exe_path.is_file()
        assert len(kept) <= delphi16._SANDBOX_KEEP
        # Which tied-mtime siblings go is arbitrary (see sweep); the bound
        # and the newest result are the guarantees, not that [0] is gone.

    def test_sweep_survives_sibling_vanishing_before_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One sibling vanishing between glob and stat must not abort the sweep.

        The sort key stat'ed every sibling inside one ``try``: a peer's
        concurrent sweep deleting one raised FileNotFoundError there and
        discarded the whole sweep silently, leaving every stale tree.
        """
        import rebrew.compiler.delphi16 as delphi16

        base = tmp_path / "base"
        base.mkdir()
        keep = base / "delphi16-build-keep"
        keep.mkdir()
        siblings = [base / f"delphi16-build-{i}" for i in range(6)]
        for sibling in siblings:
            sibling.mkdir()
        original_stat = Path.stat

        def flaky_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "delphi16-build-2":
                raise FileNotFoundError("vanished mid-sweep")
            return original_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", flaky_stat)
        discarded: list[Path] = []
        monkeypatch.setattr(delphi16, "_discard_sandbox", discarded.append)
        delphi16._sweep_stale_sandboxes(base, keep=keep)
        # Excess over _SANDBOX_KEEP (keep + 4 kept): the vanished sibling
        # sorts oldest, the next-oldest real one is discarded too.
        assert len(discarded) == len(siblings) + 1 - delphi16._SANDBOX_KEEP
        assert keep not in discarded

    def test_returned_paths_exist_with_or_without_workdir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        _fake_runner(monkeypatch)
        default_result = compile_ne(source, map_file=True)
        assert default_result.exe_path.is_file()
        assert default_result.map_path is not None and default_result.map_path.is_file()
        explicit_result = compile_ne(source, tmp_path / "work")
        assert explicit_result.exe_path.is_file()

    def test_explicit_workdir_sweeps_older_successes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A long-lived caller looping compile_ne with an explicit workdir
        # retained one sandbox per call for the process lifetime. Handed-out
        # results stay registered against peer sweeps; once unregistered the
        # sweep bounds the workdir again, newest always kept.
        import rebrew.compiler.delphi16 as delphi16

        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        _fake_runner(monkeypatch)
        work = tmp_path / "work"
        results = [compile_ne(source, work) for _ in range(delphi16._SANDBOX_KEEP + 2)]
        kept = [r.exe_path.parent for r in results if r.exe_path.is_file()]
        assert results[-1].exe_path.is_file()
        assert len(kept) == len(results)
        for result in results:
            delphi16._RETURNED_SANDBOXES.pop(result.exe_path.parent, None)
        delphi16._sweep_stale_sandboxes(work, keep=results[-1].exe_path.parent)
        kept = [r.exe_path.parent for r in results if r.exe_path.is_file()]
        assert results[-1].exe_path.is_file()
        assert len(kept) <= delphi16._SANDBOX_KEEP
        # Bound + newest kept are the guarantees under tied mtimes.

    def test_build_delphi_without_work_dir_writes_output_and_removes_sandbox(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``rebrew build delphi`` through the real ``compile_ne``; only DCC is faked."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app

        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        reference = tmp_path / "original.exe"
        reference.write_bytes(b"reference")
        cfg = SimpleNamespace(
            compiler_profile="delphi-1.0",
            compile_timeout=180,
            base_cflags="",
            cflags="",
            bin_dir=tmp_path / "bin",
            target_binary=reference,
        )
        monkeypatch.setattr("rebrew.buildsys.delphi.require_config", lambda **_kw: cfg)
        calls = _fake_runner(monkeypatch)
        output = tmp_path / "out.exe"
        result = CliRunner().invoke(
            app, ["build", "delphi", str(source), "--output", str(output), "--json"]
        )
        assert result.exit_code == 0, result.output
        assert output.read_bytes().startswith(b"MZ")
        assert not calls[0]["workdir"].exists()

    def test_refuses_case_colliding_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; begin end.")
        for name in ("MINE.PAS", "mine.pas"):
            (tmp_path / name).write_text("unit Mine; interface implementation end.")
        _fake_runner(monkeypatch)
        with pytest.raises(Delphi16Error, match="collides"):
            compile_ne(source, tmp_path / "work")

    @pytest.mark.parametrize("argument", ["-$S-\nexit", "-$S-&echo", "%PATH%", "|exit"])
    def test_refuses_dos_command_injection(self, tmp_path: Path, argument: str) -> None:
        with pytest.raises(Delphi16Error, match="command separators"):
            compile_ne("program Probe; begin end.", tmp_path, extra_args=(argument,))

    def test_missing_explicit_inputs_are_errors(self, tmp_path: Path) -> None:
        with pytest.raises(Delphi16Error, match="source not found"):
            compile_ne(tmp_path / "missing.dpr", tmp_path / "work")
        with pytest.raises(Delphi16Error, match="units directory not found"):
            compile_ne(
                "program Probe; begin end.", tmp_path / "work", units_dir=tmp_path / "missing"
            )


try:
    _image_available = image_present(_IMAGE)
except ToolchainError:
    _image_available = False


class TestDockerIntegration:
    @pytest.mark.skipif(not _image_available, reason="delphi-1.0 image unavailable")
    def test_real_multi_unit_program_and_map(self, tmp_path: Path) -> None:
        (tmp_path / "MINE.PAS").write_text(
            "unit Mine; interface procedure Touch; implementation procedure Touch; begin end; end.\n"
        )
        if not _runtime_can_bind_mount(tmp_path):
            pytest.skip(
                "container runtime cannot bind-mount the pytest tmp directory "
                "(sandboxed /tmp); run the suite with TMPDIR on a shared filesystem"
            )
        source = tmp_path / "HELLO.DPR"
        source.write_text("program Hello; uses Mine; begin Touch; end.\n")
        result = compile_ne(source, tmp_path / "work", extra_args=("-$S-",), map_file=True)
        assert result.exe_path.is_file()
        assert result.map_path is not None and result.map_path.stat().st_size > 0
        assert result.funcs
