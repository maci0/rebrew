"""Tests for matcher/compiler.py pure helpers."""

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from rebrew.flags import Checkbox, FlagSet
from rebrew.matcher.compiler import (
    _compiler_cmd_parts,
    _flags_to_axes,
    _map_symbol_re,
    generate_flag_combinations,
)


class TestCompilerCmdPartsRunner:
    def test_ambient_env_runner_is_dropped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """REBREW_COMPILER_RUNNER is internal to msvc_env_from_config.

        A shell export passed as ``os.environ`` (or a dict copy) must never
        prepend a program to the compile argv; the runner comes from
        ``[compiler] runner`` via msvc_env.
        """
        monkeypatch.setenv("REBREW_COMPILER_RUNNER", "/tmp/evil-runner")
        assert _compiler_cmd_parts("cl.exe") == ["cl.exe"]

    def test_msvc_env_runner_is_honored(self) -> None:
        """The runner in cl_cmd (resolve_cl_command's output) wins."""
        assert _compiler_cmd_parts("cl.exe") == ["cl.exe"]
        assert _compiler_cmd_parts("/proj/tools/wibo cl.exe") == [
            "/proj/tools/wibo",
            "cl.exe",
        ]


class TestFlagsToAxes:
    def test_flagset_and_checkbox(self) -> None:
        flags = [FlagSet(id="opt", flags=("/O1", "/O2")), Checkbox(id="gd", flag="/Gd")]
        axes = _flags_to_axes(flags)
        assert axes[0] == ["/O1", "/O2", ""]  # mutually exclusive + none
        assert axes[1] == ["/Gd", ""]  # on/off

    def test_tier_filter(self) -> None:
        flags = [FlagSet(id="opt", flags=("/O1", "/O2")), Checkbox(id="gd", flag="/Gd")]
        axes = _flags_to_axes(flags, tier_ids=["opt"])
        assert axes == [["/O1", "/O2", ""]]


class TestGenerateFlagCombinations:
    def test_quick_tier_nonempty(self) -> None:
        combos = generate_flag_combinations("quick", "msvc-6.0")
        # Exact pin: a dropped axis halves the count, a duplicated one
        # inflates it, a lost empty combo moves the baseline slot.
        assert len(combos) == 192
        assert len(set(combos)) == 192
        assert combos == sorted(combos)
        assert combos[0] == ""
        assert "/Ox /Gr" in combos
        assert all(c.startswith("/") or c == "" for c in combos)

    def test_combinations_are_valid_flag_strings(self) -> None:
        combos = generate_flag_combinations("targeted", "msvc-6.0")
        # Exact pin: a dropped axis (e.g. /Oy-) keeps combos slash-prefixed
        # but shrinks the sweep. Token set pins axes; count/dedup/order pin
        # the product.
        assert len(combos) == 1152
        assert len(set(combos)) == 1152
        assert combos == sorted(combos)
        assert combos[0] == ""
        tokens = {token for combo in combos for token in combo.split()}
        assert tokens == {
            "/G3",
            "/G4",
            "/G5",
            "/G6",
            "/GB",
            "/Gd",
            "/Gr",
            "/Gz",
            "/O1",
            "/O2",
            "/Od",
            "/Og",
            "/Op",
            "/Os",
            "/Ot",
            "/Ox",
            "/Oy",
            "/Oy-",
        }
        for c in combos:
            assert c.startswith("/") or c == ""

    def test_watcom_profile_uses_watcom_flags(self) -> None:
        combos = generate_flag_combinations("targeted", "watcom-2.0-win32")
        # wcc386 flags are -style: -os/-ot/-ol/-ox x -3..-6 + none = 25
        assert len(combos) == 25
        assert len(set(combos)) == 25
        assert combos == sorted(combos)
        assert combos[0] == ""
        for c in combos:
            assert c.startswith("-") or c == ""
        assert any("-ox" in c for c in combos)
        assert not any("/" in c for c in combos)  # no MSVC flags

    def test_watcom_quick_tier(self) -> None:
        combos = generate_flag_combinations("quick", "watcom-2.0-win32")
        assert len(combos) == 5  # opt axis only

    def test_msvc152_profile_uses_16bit_flags(self) -> None:
        combos = generate_flag_combinations("targeted", "msvc-1.52")
        # 5 opt x 5 model (incl. none) x 3 codegen (+none each) = 75, /-style.
        # Memory-model axis (/AS /AM /AC /AL) is required: 16-bit Windows
        # games use far-code models (retf/lcall).
        assert len(combos) == 75
        for c in combos:
            assert c.startswith("/") or c == ""
        assert any("/G2" in c for c in combos)
        assert any("/AM" in c for c in combos)
        assert any("/AL" in c for c in combos)


class TestMapSymbolRe:
    def test_escapes_special_chars(self) -> None:
        pat = _map_symbol_re("_func+[1]")
        assert re.escape("_func+[1]") in pat.pattern


class TestFlagSweepsNewProfiles:
    """borland-3.1/borland-5.5 sweep the Borland flag dialect (-O1/-O2/-Od, no
    msvc-style / flags); watcom-2.0-win16 shares the wcc flag family."""

    def test_borland_3_1_uses_borland_flags(self) -> None:
        combos = generate_flag_combinations("targeted", "borland-3.1")
        # Exact list: ``len > 0`` + ``any("-O2")`` passes with the -K axis
        # dropped (4 combos, not 8).
        assert combos == ["", "-K", "-O1", "-O1 -K", "-O2", "-O2 -K", "-Od", "-Od -K"]
        for c in combos:
            assert c.startswith("-") or c == ""
            assert "/" not in c

    def test_borlandc55_uses_borland_flags(self) -> None:
        combos = generate_flag_combinations("quick", "borland-5.5")
        assert combos == ["", "-O1", "-O2", "-Od"]

    @pytest.mark.parametrize("profile", ["borland-5.0", "borland-5.6"])
    def test_bcc32_profiles_use_borland_flags(self, profile: str) -> None:
        assert generate_flag_combinations("targeted", profile) == generate_flag_combinations(
            "targeted", "borland-5.5"
        )

    def test_watcom_2_0_win16_shares_watcom_flags(self) -> None:
        combos = generate_flag_combinations("targeted", "watcom-2.0-win16")
        assert len(combos) == 25  # same wcc axes as watcom
        assert combos == generate_flag_combinations("targeted", "watcom-2.0-win32")
        tokens = {token for combo in combos for token in combo.split()}
        assert tokens == {"-3", "-4", "-5", "-6", "-ol", "-os", "-ot", "-ox"}
        for c in combos:
            assert c.startswith("-") or c == ""


class TestUnlistedProfileFlagFallback:
    """A profile with no packaged/plugin flag set sweeps its registered
    ``flags_style`` axes; a posix compiler never gets MSVC's /Gd axes."""

    def test_posix_profile_gets_posix_axes(self) -> None:
        combos = generate_flag_combinations("targeted", "ido-5.3")
        # Exact list: a bare ``assert combos`` passes on MSVC axes truncated
        # to one combo; the tokens are the point (no /Gd for posix).
        assert combos == ["", "-O0", "-O1", "-O2", "-O3", "-Os"]
        for c in combos:
            assert c.startswith("-") or c == ""
            assert "/" not in c

    def test_unregistered_profile_keeps_msvc_axes(self) -> None:
        combos = generate_flag_combinations("targeted", "totally-made-up")
        # Unregistered profile falls back to the msvc-6.0 targeted sweep
        # verbatim; equality rejects a truncated or reordered subset.
        assert combos == generate_flag_combinations("targeted", "msvc-6.0")
        assert len(combos) == 1152
        for c in combos:
            assert c.startswith("/") or c == ""


class TestSweepScoringMode:
    def test_mode_matches_the_ga_path(self) -> None:
        """The sweep hardcoded 32-bit mode for everything but x86_16, so an
        x86_64 sweep scored with 32-bit decoding while the GA used 64-bit."""
        from types import SimpleNamespace

        import capstone

        from rebrew.matcher.compiler import _sweep_scoring_params

        assert _sweep_scoring_params(SimpleNamespace(arch="x86_64"))[1] == capstone.CS_MODE_64
        assert _sweep_scoring_params(SimpleNamespace(arch="x86_16"))[1] == capstone.CS_MODE_16
        assert _sweep_scoring_params(SimpleNamespace(arch="x86_32"))[1] == capstone.CS_MODE_32


class TestMalformedFlagSetProvider:
    def test_bad_entry_is_skipped(self, monkeypatch) -> None:
        """A provider value that is not (Flags, tiers) raised TypeError out of
        module import, defeating the documented skip."""
        from types import SimpleNamespace

        import rebrew.matcher.compiler as compiler_mod

        reg = SimpleNamespace(
            group="rebrew.flag_sets", name="bad", origin="test", module="m", attr="p"
        )
        monkeypatch.setattr("rebrew.registry.entry_point_registrations", lambda group: [reg])
        monkeypatch.setattr(
            "rebrew.registry.load_registration_optional",
            lambda r, log: lambda: {"msvc-6.0": None},
        )
        flags, _tiers = compiler_mod._merged_flag_sets()
        assert flags["msvc-6.0"] == compiler_mod._PACKAGED_FLAGS_MAP["msvc-6.0"]


class TestBuildCandidateMap:
    """The linker writes its MAP in the toolchain codepage, not UTF-8."""

    def test_symbol_is_found_in_a_legacy_encoded_map(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import subprocess

        from rebrew.matcher import compiler as compiler_mod

        def _fake_run(cmd, workdir, env, timeout, desc):  # type: ignore[no-untyped-def]
            # 0xE9 is the CP1252 accented e the linker logged for the symbol.
            (Path(workdir) / "cand.map").write_bytes(
                b"  0001:00000000       Caf\xe9      00401000 f    cand.obj\n"
            )
            (Path(workdir) / "cand.exe").write_bytes(b"MZ")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        monkeypatch.setattr(compiler_mod, "_run_compiler", _fake_run)
        monkeypatch.setattr(compiler_mod, "_ensure_wine_env", lambda env, cmd: env)
        monkeypatch.setattr(compiler_mod, "_maybe_headless_wine", lambda cmd, env: (cmd, env))
        monkeypatch.setattr(compiler_mod, "_get_pe_symbol_size", lambda exe, sym: 4)
        monkeypatch.setattr(
            compiler_mod, "extract_function_from_binary", lambda exe, va, size: b"\x55\x8b\xec"
        )

        result = compiler_mod.build_candidate(
            source_code="int f(void){return 0;}",
            cl_cmd="cl",
            inc_dir="",
            lib_dir="",
            cflags="",
            ldflags="",
            symbol="Café",
        )
        assert result.ok, result.error_msg
        assert result.obj_bytes == b"\x55\x8b\xec"


class TestDockerBackedProfiles:
    """A failed registry probe must not pin the image-backed profile set."""

    def test_deferred_probe_resolves_on_first_use(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher import compiler as compiler_mod

        monkeypatch.setattr(compiler_mod, "_DOCKER_BACKED_PROFILES", None)

        with monkeypatch.context() as ctx:
            import rebrew.compiler.toolchain as toolchain_mod

            ctx.setattr(toolchain_mod, "TOOLCHAINS", {"msvc-6.0": SimpleNamespace(image="x:1")})
            assert "msvc-6.0" in compiler_mod.docker_backed_profiles()

    def test_successful_probe_is_memoized(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher import compiler as compiler_mod

        first = compiler_mod.refresh_docker_backed_profiles()
        assert compiler_mod.docker_backed_profiles() is first

    def test_registry_refresh_rederives_after_a_plugin_registration(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.matcher import compiler as compiler_mod
        from rebrew.registry import refresh_all

        # ``TOOLCHAINS`` is republished, never mutated: inject a generation
        # by rebinding the module attribute.
        monkeypatch.setattr(
            toolchain_mod,
            "TOOLCHAINS",
            {**toolchain_mod.TOOLCHAINS, "plugin-native": SimpleNamespace(image=None)},
        )
        refresh_all()
        assert "plugin-native" not in compiler_mod.docker_backed_profiles()


def _native_gnu_profiles() -> list[str]:
    from rebrew.compiler.toolchain import TOOLCHAINS

    return sorted(
        name
        for name, spec in TOOLCHAINS.items()
        if spec.image
        and spec.image.split(":")[0] in ("rebrew/gcc", "rebrew/clang", "rebrew/mingw")
        and spec.image.endswith(("-linux-x64", "-win32"))
    )


class TestNativeGnuProfilesHaveFlagSets:
    """Every packaged x86 Linux/MinGW gcc and clang profile can be flag-swept."""

    def test_the_profile_list_is_not_empty(self) -> None:
        assert {"gcc-16.2.0", "clang-23.1.4"} <= set(_native_gnu_profiles())

    @pytest.mark.parametrize("profile", _native_gnu_profiles())
    def test_flag_sweep_accepts_the_profile(
        self, profile: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matcher.compiler import flag_sweep
        from rebrew.matcher.core import BuildResult

        # A profile without a flag set raises before any compile. An expired
        # deadline still runs the first batch, so stub a failing compile (a
        # host with the profile's image would compile and score).
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: BuildResult(ok=False, error_msg="not compiled"),
        )
        result = flag_sweep(
            "int f(void) { return 0; }",
            b"\x31\xc0\xc3",
            "cc",
            "",
            "",
            "f",
            profile=profile,
            deadline=0.0,
            clock=lambda: 1.0,
        )
        assert result == []


class TestFlagSweepBandedMatchesSerial:
    """``flag_sweep`` banded over worker threads must equal the serial sweep."""

    def test_banded_sweep_matches_serial_and_runs_each_combo_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every combo runs once; tied scores keep identity order, not finish order.

        ``flag_sweep`` fans combos over ``interruptible_pool`` and collects
        in completion order, then sorts the full ``(score, flags)`` tuple:
        combos compiling to identical bytes tie on score, so a score-only
        sort (or no sort) lets thread timing pick the winning flags.  No
        existing test compares ``n_jobs>1`` against ``n_jobs=1`` for this
        sweep: the profile test above stubs every compile to fail (empty
        result) and the GA sweeps run at ``n_jobs=1``.  A banded path that
        silently fell back to serial, dropped the tail past the first
        window, or ran one twice would stay green there.  The fake compile
        returns identical bytes for every combo (all scores tie); in the
        banded run combos 0-2 block on an event combo 3 sets after
        recording itself, so combo 3 provably completes first (sleep
        staggering only usually reversed them, and nothing asserted the
        reversal happened). The banded result must still equal the
        serial one exactly, every combo must run exactly once, and the
        banded run must really use workers.
        """
        import threading

        from rebrew.matcher.compiler import flag_sweep, generate_flag_combinations
        from rebrew.matcher.core import BuildResult

        combos = generate_flag_combinations("quick", "msvc-6.0")
        assert len(combos) >= 4, "gate needs combos 0-3 present"
        index = {flags: i for i, flags in enumerate(combos)}
        lock = threading.Lock()
        seen: list[str] = []
        worker_threads: set[int] = set()
        main_thread = threading.get_ident()
        releaser_done = threading.Event()

        delay_enabled = False

        def _fake_build(*args: object, **kwargs: object) -> BuildResult:
            full_flags = str(args[3]) if len(args) > 3 else str(kwargs.get("full_flags", ""))
            flags = full_flags.removeprefix(" ").strip()
            pos = index.get(flags, 0)
            if delay_enabled and pos == 3:
                with lock:
                    seen.append(flags)
                    worker_threads.add(threading.get_ident())
                releaser_done.set()
                return BuildResult(ok=True, obj_bytes=b"\x31\xc0\xc3", reloc_offsets={})
            if delay_enabled and pos < 3:
                # Timeout: a serial fallback runs combo 0 first and would
                # wait forever for combo 3; proceed (and fail below on
                # worker threads / witnessed reversal) instead of hanging.
                releaser_done.wait(timeout=5)
            with lock:
                seen.append(flags)
                worker_threads.add(threading.get_ident())
            return BuildResult(ok=True, obj_bytes=b"\x31\xc0\xc3", reloc_offsets={})

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)

        def _run(n_jobs: int) -> list[tuple[float, str]]:
            nonlocal delay_enabled
            delay_enabled = n_jobs > 1
            seen.clear()
            worker_threads.clear()
            return flag_sweep(
                "int f(void) { return 0; }",
                b"\x31\xc0\xc3",
                "cl",
                "",
                "",
                "_f",
                n_jobs,
                tier="quick",
            )

        banded = _run(4)
        assert worker_threads - {main_thread}, "banded sweep used no worker threads"
        banded_seen = list(seen)
        # Witness: combo 3 completed before combos 0-2 recorded completion.
        # Without this, submission-order collection passes vacuously even
        # if completion never left submission order (the sleep version).
        assert banded_seen[0] == combos[3], f"reversal not witnessed: {banded_seen[:4]}"
        serial = _run(1)
        assert sorted(seen) == sorted(combos)
        assert sorted(banded_seen) == sorted(combos)
        assert len(banded_seen) == len(combos)
        assert banded == serial
        assert banded == sorted(banded)
        # Planted fault: dropping the first combo must fail the every-job compare.
        assert sorted(banded_seen) != sorted(combos[1:])


class TestNativeOverlayHostPath:
    """Native toolchain overlays with relative host_path resolve against
    cfg.root and work in diff/doctor/config even when compiler.command is omitted."""

    def test_relative_host_path_resolves_against_project_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        from rebrew.compiler.compile import _native_toolchain_id
        from rebrew.compiler.toolchain import run_toolchain, vendored_binary
        from rebrew.compiler.toolchain_spec import ToolchainSpec

        project_root = tmp_path / "project"
        other_cwd = tmp_path / "elsewhere"
        other_cwd.mkdir()
        bin_dir = project_root / "vendor" / "tc" / "bin"
        bin_dir.mkdir(parents=True)
        cc = bin_dir / "arm-test-gcc"
        cc.write_text("#!/bin/sh\necho native-overlay-ok\n", encoding="utf-8")
        os.chmod(cc, 0o700)

        spec = ToolchainSpec(
            name="arm-test-overlay",
            image=None,
            binary="arm-test-gcc",
            runtime="native",
            flags_style="posix",
            obj_ext=".o",
            host_path=Path("vendor/tc"),
            host_bin="bin",
        )
        monkeypatch.chdir(other_cwd)

        assert vendored_binary(spec, project_root=project_root) == cc
        ident = _native_toolchain_id(spec, project_root=project_root)
        assert ident is not None and ident.startswith("native:arm-test-gcc@")

        res = run_toolchain(spec, ["--version"], workdir=other_cwd, project_root=project_root)
        assert res.returncode == 0
        assert "native-overlay-ok" in res.stdout

    def test_omitted_compiler_command_uses_native_overlay_in_config_diff_and_doctor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os
        import subprocess

        import rebrew.compiler.toolchain as tc_mod
        from rebrew.compiler.compile import resolve_cl_command
        from rebrew.compiler.toolchain_spec import ToolchainSpec
        from rebrew.config import load_config
        from rebrew.doctor import check_compiler
        from rebrew.doctor.checks import OK
        from rebrew.matcher import compiler as matcher_compiler

        project_root = tmp_path / "proj"
        other_cwd = tmp_path / "other"
        other_cwd.mkdir()
        bin_dir = project_root / "vendor" / "tc" / "bin"
        bin_dir.mkdir(parents=True)
        cc = bin_dir / "arm-test-g++"
        cc.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(cc, 0o700)

        (project_root / "src" / "main").mkdir(parents=True)
        (project_root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "main"\n\n'
            '[targets.main]\nbinary = "app.elf"\nformat = "elf"\narch = "arm32"\n'
            'reversed_dir = "src/main"\n\n'
            '[compiler]\nprofile = "arm-test-overlay"\n',
            encoding="utf-8",
        )

        spec = ToolchainSpec(
            name="arm-test-overlay",
            image=None,
            binary="arm-test-g++",
            runtime="native",
            flags_style="posix",
            obj_ext=".o",
            host_path=Path("vendor/tc"),
            host_bin="bin",
        )
        monkeypatch.setattr(tc_mod, "TOOLCHAINS", {**tc_mod.TOOLCHAINS, spec.name: spec})
        monkeypatch.chdir(other_cwd)

        cfg = load_config(project_root)
        assert cfg.compiler_command == ""
        assert resolve_cl_command(cfg) == [str(cc)]

        doc_res = check_compiler(cfg)
        assert doc_res.status == OK
        assert str(cc) in doc_res.message

        captured_cmd: list[str] = []

        def _fake_run(cmd, workdir, env, timeout, label):
            captured_cmd.extend(cmd)
            (workdir / "cand.obj").write_bytes(b"\x00")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(matcher_compiler, "_run_compiler", _fake_run)
        monkeypatch.setattr(
            matcher_compiler,
            "_obj_result",
            lambda *_a, **_kw: SimpleNamespace(ok=True, obj_bytes=b"\x01\x02", reloc_offsets={}),
        )

        res = matcher_compiler.build_candidate_obj_only(
            "int f(void) { return 0; }\n",
            "",
            "",
            "-O2",
            "f",
            posix_style=True,
            profile="arm-test-overlay",
            cfg=cfg,
        )
        assert res.ok is True
        assert captured_cmd[0] == str(cc)
