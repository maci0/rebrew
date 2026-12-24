"""Tests for expanded GCC flags, POSIX GCC/Clang sweep allowance, auto C++ selection, and --define-matrix."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from rebrew.flag_data import GCC_FLAGS, GCC_SWEEP_TIERS
from rebrew.matcher.compiler import (
    MAX_DEFINE_MATRIX_SIZE,
    BuildResult,
    expand_define_matrix,
    flag_sweep,
    generate_flag_combinations,
    parse_define_matrix,
)
from rebrew.matching.sweep import (
    BuildParams,
    _resolve_cxx_compiler_cmd,
    _run_flag_sweep_for,
    sweep_candidate_count,
)


class TestGccFlagsAndTiers:
    """Verify expanded GCC flags and tier references."""

    def test_proven_flags_present_in_gcc_flags(self) -> None:
        all_flags: set[str] = set()
        for entry in GCC_FLAGS:
            if hasattr(entry, "flag"):
                all_flags.add(entry.flag)
            elif hasattr(entry, "flags"):
                all_flags.update(entry.flags)

        expected_single = {
            "-fno-strict-aliasing",
            "-fno-inline-functions-called-once",
            "-fkeep-inline-functions",
            "-fno-section-anchors",
            "-ffunction-sections",
            "-fno-devirtualize-speculatively",
            "-fno-reorder-blocks",
            "-fno-schedule-insns2",
            "-fno-crossjumping",
            "-fno-cse-follow-jumps",
            "-fno-tree-ch",
            "-fno-partial-inlining",
            "--param=hot-bb-frequency-fraction=10000",
            "--param=large-unit-insns=100",
            "--param=inline-unit-growth=20",
            "--param=large-function-insns=450",
            "--param=max-inline-insns-single=40",
        }
        assert expected_single.issubset(all_flags)

    def test_all_tier_ids_exist_in_gcc_flags(self) -> None:
        known_ids = {entry.id for entry in GCC_FLAGS}
        for tier_name, ids in GCC_SWEEP_TIERS.items():
            if ids is None:
                continue
            missing = set(ids) - known_ids
            assert not missing, f"tier {tier_name!r} references unknown ids: {missing}"

    def test_quick_and_targeted_tiers_generate_expected_flags(self) -> None:
        quick = generate_flag_combinations(tier="quick", profile="gcc-14.2.0")
        assert quick == ["", "-O0", "-O1", "-O2", "-O3", "-Os"]

        normal = generate_flag_combinations(tier="normal", profile="gcc-14.2.0")
        assert any("-ffunction-sections" in c for c in normal)
        assert any("-fno-inline-functions-called-once" in c for c in normal)
        assert any("-fno-section-anchors" in c for c in normal)


class TestDefineMatrix:
    """Verify --define-matrix parsing, expansion, cap validation, and sweep wiring."""

    def test_parse_empty_and_dedup_and_prefix_strip(self) -> None:
        assert parse_define_matrix("") == []
        assert parse_define_matrix(None) == []
        assert parse_define_matrix("FOO, -DBAR, FOO, /DBAZ, ") == ["FOO", "BAR", "BAZ"]
        assert parse_define_matrix("LEVEL=2,DEBUG") == ["LEVEL=2", "DEBUG"]

    def test_parse_rejects_whitespace_and_over_cap(self) -> None:
        with pytest.raises(ValueError, match="Invalid macro name"):
            parse_define_matrix("FOO BAR")
        over = ",".join(f"M{i}" for i in range(MAX_DEFINE_MATRIX_SIZE + 1))
        with pytest.raises(ValueError, match=f"at most {MAX_DEFINE_MATRIX_SIZE} defines"):
            parse_define_matrix(over)

    def test_expand_power_set_posix_and_msvc(self) -> None:
        posix = expand_define_matrix("A,B", posix_style=True)
        assert posix == ["", "-DA", "-DB", "-DA -DB"]

        msvc = expand_define_matrix("A,B", posix_style=False)
        assert msvc == ["", "/DA", "/DB", "/DA /DB"]

    def test_expand_max_cap_produces_64_subsets(self) -> None:
        six = ",".join(f"D{i}" for i in range(MAX_DEFINE_MATRIX_SIZE))
        subsets = expand_define_matrix(six, posix_style=True)
        assert len(subsets) == 64

    def test_sweep_candidate_count_multiplies_by_define_subsets(self) -> None:
        p = BuildParams(
            cfg=SimpleNamespace(compiler_profile="gcc-14.2.0", posix_style=True),
            seed_c=Path("foo.cpp"),
            seed_src="int f() { return 0; }\n",
            cl="g++",
            inc="",
            cflags="-O2",
            symbol="f",
            target_bytes=b"\x00",
            va_int=0x1000,
            target_size=1,
            msvc_env=None,
            cc=None,
        )
        base = sweep_candidate_count(p, "quick", toolchains=False, flags=True)
        with_matrix = sweep_candidate_count(
            p, "quick", toolchains=False, flags=True, define_matrix="FOO,BAR"
        )
        # quick has 6 choices ("", -O0, -O1, -O2, -O3, -Os) -> (6 * 4) + 1 = 25 compiles
        assert base == 7
        assert with_matrix == 25

    def test_flag_sweep_expands_define_matrix(self) -> None:
        seen_flags: list[str] = []

        def fake_build(
            source_code: str,
            cl_cmd: str,
            inc_dir: str,
            full_flags: str,
            symbol: str,
            **kwargs: object,
        ) -> BuildResult:
            seen_flags.append(full_flags)
            return BuildResult(ok=True, obj_bytes=b"\xc3")

        with patch("rebrew.matcher.compiler.build_candidate_obj_only", side_effect=fake_build):
            results = flag_sweep(
                "int f(void) { return 0; }",
                b"\xc3",
                "gcc",
                "",
                "-mthumb",
                "f",
                n_jobs=1,
                tier="quick",
                profile="gcc-14.2.0",
                posix_style=True,
                define_matrix="FOO,BAR",
            )
        assert len(results) == 24
        assert len(seen_flags) == 24
        assert any("-DFOO" in f and "-DBAR" in f for f in seen_flags)
        assert any("-DFOO" not in f and "-DBAR" not in f for f in seen_flags)


class TestPosixOverlayGccAllowance:
    """Verify GCC/G++/Clang POSIX overlay toolchains are allowed in flag_sweep."""

    @pytest.mark.parametrize(
        ("profile", "binary"),
        [
            ("custom-arm-gcc", "arm-linux-gnueabi-gcc"),
            ("custom-arm-g++", "arm-linux-gnueabi-g++"),
            ("custom-clang", "clang"),
            ("custom-clang++", "clang++"),
        ],
    )
    def test_gcc_family_overlay_allowed(self, profile: str, binary: str) -> None:
        fake_spec = SimpleNamespace(binary=binary, flags_style="posix")
        with (
            patch("rebrew.compiler.toolchain.TOOLCHAINS", {profile: fake_spec}),
            patch(
                "rebrew.matcher.compiler.build_candidate_obj_only",
                return_value=BuildResult(ok=True, obj_bytes=b"\xc3"),
            ),
        ):
            results = flag_sweep(
                "int f(void) { return 0; }",
                b"\xc3",
                binary,
                "",
                "",
                "f",
                n_jobs=1,
                tier="quick",
                profile=profile,
                posix_style=True,
            )
        assert len(results) == 6

    def test_non_gcc_posix_overlay_still_rejected(self) -> None:
        fake_spec = SimpleNamespace(binary="mysterycc", flags_style="posix")
        with (
            patch("rebrew.compiler.toolchain.TOOLCHAINS", {"custom-mystery-cc": fake_spec}),
            pytest.raises(ValueError, match="no registered flag set"),
        ):
            flag_sweep(
                "int f(void) { return 0; }",
                b"\xc3",
                "mysterycc",
                "",
                "",
                "f",
                n_jobs=1,
                tier="quick",
                profile="custom-mystery-cc",
                posix_style=True,
            )


class TestAutoCppSelection:
    """Verify automatic C++ compiler binary selection and source_ext forwarding."""

    def test_resolve_cxx_compiler_cmd_for_gcc_and_clang(self) -> None:
        with patch("shutil.which", return_value="/usr/bin/arm-linux-gnueabi-g++"):
            assert (
                _resolve_cxx_compiler_cmd("arm-linux-gnueabi-gcc") == "arm-linux-gnueabi-g++"
            )
        with patch("shutil.which", return_value="/usr/bin/clang++"):
            assert _resolve_cxx_compiler_cmd("clang") == "clang++"
        with patch("shutil.which", return_value=None):
            assert _resolve_cxx_compiler_cmd("missing-gcc") is None
        assert _resolve_cxx_compiler_cmd("cl.exe") is None

    def test_run_flag_sweep_for_forwards_cpp_source_ext(self, tmp_path: Path) -> None:
        src = tmp_path / "widget.cpp"
        src.write_text("int f() { return 0; }\n", encoding="utf-8")
        p = BuildParams(
            cfg=SimpleNamespace(compiler_profile="gcc-14.2.0", compile_timeout=30),
            seed_c=src,
            seed_src=src.read_text(encoding="utf-8"),
            cl="g++",
            inc="",
            cflags="-O2",
            symbol="f",
            target_bytes=b"\xc3",
            va_int=0x1000,
            target_size=1,
            msvc_env=None,
            cc=None,
        )
        mock_sweep = MagicMock(return_value=[(0.0, "-O2")])
        with patch("rebrew.matching.sweep.flag_sweep", mock_sweep):
            _run_flag_sweep_for(p, p.cl, p.inc, "gcc-14.2.0", "quick", 1)
        assert mock_sweep.call_args.kwargs["source_ext"] == ".cpp"
