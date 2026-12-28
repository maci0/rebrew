"""Tests for shared multi-version sources (src/shared + per-target defines).

The isledecomp-style model: one source file serves multiple targets:
it carries one ``/* ADDRESS: <target> <va> */`` anchor per target (the same
function at a different VA in each version) and ``#ifdef`` deltas driven by
the per-target ``defines``.  rebrew maps this onto its per-target machinery:
a project-level ``shared_dir`` (default ``src/shared``) scanned for every
target, with per-target compile-time defines.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from source_util import write_source

from rebrew.config import ProjectConfig

CC = b"\xcc"


def _fake_run_factory(captured: dict[str, Any]):
    mini_obj = (Path(__file__).parent / "fixtures" / "mini.obj").read_bytes()

    def _fake_run(cmd, **kw):
        captured["cmd"] = cmd
        cwd = Path(kw.get("cwd", "."))
        (cwd / "cand.obj").write_bytes(mini_obj)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    return _fake_run


def _image_built(profile: str) -> bool:
    """True when the profile's docker image is built locally (the tests below
    run real compiles through the image)."""
    from rebrew.compiler.toolchain import TOOLCHAINS, image_present

    spec = TOOLCHAINS.get(profile)
    return spec is not None and spec.image is not None and image_present(spec.image)


def _cfg(
    tmp_path: Path,
    target: str = "V2",
    *,
    shared: str = "src/shared",
    defines: list[str] | None = None,
) -> ProjectConfig:
    rev = tmp_path / f"src_{target}"
    rev.mkdir(parents=True, exist_ok=True)
    if shared:
        (tmp_path / shared).mkdir(parents=True, exist_ok=True)
    return ProjectConfig(
        root=tmp_path,
        target_name=target,
        module=target,
        reversed_dir=rev,
        shared_dir=tmp_path / shared if shared else None,
        defines=defines or [],
    )


class TestConfig:
    def test_shared_dir_and_defines_parsed(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'p'\ndefault_target = 'V1'\nshared_dir = 'src/shared'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.V1]\nbinary = 'a.exe'\ndefines = ['V1']\n"
            "[targets.V2]\nbinary = 'b.exe'\ndefines = ['V2', 'DEBUG']\n",
            encoding="utf-8",
        )
        (tmp_path / "a.exe").write_bytes(b"MZ")
        (tmp_path / "b.exe").write_bytes(b"MZ")

        from rebrew.config import load_config

        cfg1 = load_config(tmp_path, target="V1")
        cfg2 = load_config(tmp_path, target="V2")
        assert cfg1.shared_dir == tmp_path / "src" / "shared"
        assert cfg1.defines == ["V1"]
        assert cfg2.defines == ["V2", "DEBUG"]

    def test_shared_dir_can_be_disabled(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'p'\ndefault_target = 'V1'\nshared_dir = ''\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.V1]\nbinary = 'a.exe'\n",
            encoding="utf-8",
        )
        (tmp_path / "a.exe").write_bytes(b"MZ")

        from rebrew.config import load_config

        assert load_config(tmp_path, target="V1").shared_dir is None

    def test_defines_reject_non_string(self, tmp_path: Path) -> None:
        """Non-string define entries fail the load, str(None)
        would otherwise become a garbage -DNone flag."""
        from rebrew.config import ConfigError, parse_defines

        with pytest.raises(ConfigError, match="non-string define"):
            parse_defines(["V2", None, 42, "", "  DEBUG  "], "targets.X.defines")

    def test_base_cflags_default_per_profile(self, tmp_path: Path) -> None:
        """A posix profile (mingw-16.2.0) must NOT default to the MSVC glue
        base_cflags (/nologo /c /MT); that breaks every gcc compile for
        hand-written tomls that omit base_cflags."""
        for profile, command, expected in (
            ("mingw-16.2.0", "i686-w64-mingw32-gcc", ""),
            ("watcom-2.0-win32", "wcc386", ""),
            ("msvc-6.0", "CL.EXE", "/nologo /c /MT"),
        ):
            proj = tmp_path / profile
            proj.mkdir(parents=True, exist_ok=True)
            (proj / "rebrew-project.toml").write_text(
                f"[project]\nname = 'p'\ndefault_target = 'T'\n"
                f"[compiler]\nprofile = '{profile}'\ncommand = '{command}'\n"
                f"[targets.T]\nbinary = 'a.exe'\n",
                encoding="utf-8",
            )
            (proj / "a.exe").write_bytes(b"MZ")

            from rebrew.config import load_config

            assert load_config(proj, target="T").base_cflags == expected


class TestIterSources:
    def test_includes_shared_sources(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "local.c").write_text("int l(void){return 1;}\n", encoding="utf-8")
        (cfg.shared_dir / "common.c").write_text("int c(void){return 1;}\n", encoding="utf-8")

        from rebrew.source.discovery import iter_sources

        files = iter_sources(cfg.reversed_dir, cfg)
        assert (cfg.reversed_dir / "local.c") in files
        assert (cfg.shared_dir / "common.c") in files

    def test_shared_sources_use_the_configured_extensions(self, tmp_path: Path) -> None:
        """The shared half of the scan used to be globbed through a `cfg=None`
        recursive call, which fell back to `[".c"]`; with `source_ext = ".cpp"`
        every shared `.cpp` was invisible to coverage/matching."""
        from rebrew.source.discovery import iter_sources

        cfg = _cfg(tmp_path)
        cfg.source_ext = ".cpp"
        (cfg.reversed_dir / "local.cpp").write_text("int l(){return 1;}\n", encoding="utf-8")
        (cfg.shared_dir / "common.cpp").write_text("int c(){return 1;}\n", encoding="utf-8")
        (cfg.shared_dir / "legacy.c").write_text("int x(){return 1;}\n", encoding="utf-8")

        files = iter_sources(cfg.reversed_dir, cfg)
        assert (cfg.reversed_dir / "local.cpp") in files
        assert (cfg.shared_dir / "common.cpp") in files
        assert (cfg.shared_dir / "legacy.c") not in files  # not a configured ext

    def test_disabled_shared_dir_excluded(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path, shared="")
        (cfg.reversed_dir / "local.c").write_text("x", encoding="utf-8")

        from rebrew.source.discovery import iter_sources

        files = iter_sources(cfg.reversed_dir, cfg)
        assert files == [cfg.reversed_dir / "local.c"]

    def test_absent_shared_dir_is_noop(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        cfg.shared_dir = tmp_path / "src" / "nope"  # never created
        (cfg.reversed_dir / "local.c").write_text("x", encoding="utf-8")

        from rebrew.source.discovery import iter_sources

        assert iter_sources(cfg.reversed_dir, cfg) == [cfg.reversed_dir / "local.c"]

    def test_unrelated_dir_scan_excludes_shared(self, tmp_path: Path) -> None:
        """Shared sources belong to the target's reversed_dir scan ONLY, a
        scan of any other directory with cfg must not pull them in."""
        cfg = _cfg(tmp_path)
        (cfg.shared_dir / "s.c").write_text("x", encoding="utf-8")
        other = tmp_path / "elsewhere"
        other.mkdir(parents=True)
        (other / "o.c").write_text("x", encoding="utf-8")

        from rebrew.source.discovery import iter_sources

        files = iter_sources(other, cfg)
        assert files == [other / "o.c"]


class TestMultiMarkerScan:
    """One shared file, one marker per target, each target sees only its own."""

    def test_shared_file_scans_per_target(self, tmp_path: Path) -> None:
        cfg_v1 = _cfg(tmp_path, "V1")
        cfg_v2 = _cfg(tmp_path, "V2")
        write_source(
            cfg_v1.shared_dir / "common.c",
            "/* ADDRESS: V1 0x401000 */\n/* ADDRESS: V2 0x501000 */\nint common(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "V1.0x401000": {"kind": "FUNCTION"},
                "V2.0x501000": {"kind": "FUNCTION"},
            },
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        e1 = scan_reversed_dir(cfg_v1.reversed_dir, cfg_v1)
        e2 = scan_reversed_dir(cfg_v2.reversed_dir, cfg_v2)
        assert [a.va for a in e1] == [0x401000]
        assert [a.va for a in e2] == [0x501000]

        # The filepath resolves from the target's reversed_dir back to the
        # shared file (../shared/common.c).
        resolved = (cfg_v2.reversed_dir / e2[0].filepath).resolve()
        assert resolved == (cfg_v2.shared_dir / "common.c").resolve()

    @pytest.mark.parametrize("same_va", [False, True])
    def test_match_batch_work_list_is_the_targets_own(self, tmp_path: Path, same_va: bool) -> None:
        """``match batch`` for V2 compares only V2's rows against V2's binary, and a VA both
        targets use keeps V2's row (D-engines10-1207)."""
        from rebrew.matching.batch import find_all_stubs

        cfg_v1 = _cfg(tmp_path, "V1")
        cfg_v2 = _cfg(tmp_path, "V2")
        v2_va = 0x401000 if same_va else 0x501000
        write_source(
            cfg_v1.shared_dir / "common.c",
            f"/* ADDRESS: V1 0x401000 */\n/* ADDRESS: V2 0x{v2_va:x} */\n"
            "int common(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "V1.0x401000": {"kind": "FUNCTION", "status": "STUB", "size": 32},
                f"V2.0x{v2_va:x}": {"kind": "FUNCTION", "status": "STUB", "size": 32},
            },
        )
        stubs = find_all_stubs(cfg_v2.reversed_dir, cfg=cfg_v2, warn_duplicates=False)
        assert [(stub.module, int(stub.va, 16)) for stub in stubs] == [("V2", v2_va)]

    def test_local_and_shared_coexist(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "local.c",
            "/* ADDRESS: V2 0x502000 */\nint local(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"V2.0x502000": {"kind": "FUNCTION"}},
        )
        write_source(
            cfg.shared_dir / "common.c",
            "/* ADDRESS: V2 0x501000 */\nint common(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"V2.0x501000": {"kind": "FUNCTION"}},
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        vas = sorted(a.va for a in scan_reversed_dir(cfg.reversed_dir, cfg))
        assert vas == [0x501000, 0x502000]

    def test_stacked_markers_share_the_function_name(self, tmp_path: Path) -> None:
        """With one marker per target above a single implementation, only the
        last block sees the C definition, the parser must give every block
        the file's one function name (and a resolvable symbol) so each
        target's verify can extract the object symbol."""
        cfg_v1 = _cfg(tmp_path, "V1")
        cfg_v2 = _cfg(tmp_path, "V2")
        write_source(
            cfg_v1.shared_dir / "common.c",
            "/* ADDRESS: V1 0x401000 */\n\n/* ADDRESS: V2 0x501000 */\n\nint common(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "V1.0x401000": {"kind": "FUNCTION", "size": 11},
                "V2.0x501000": {"kind": "FUNCTION", "size": 11},
            },
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        e1 = scan_reversed_dir(cfg_v1.reversed_dir, cfg_v1)[0]
        e2 = scan_reversed_dir(cfg_v2.reversed_dir, cfg_v2)[0]
        assert e1.name == "common" and e1.symbol == "_common"
        assert e2.name == "common" and e2.symbol == "_common"

    def test_multi_function_file_unaffected(self, tmp_path: Path) -> None:
        """A file with genuinely different functions keeps per-block names:
        the one-name fallback does not fire."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "two.c",
            "/* ADDRESS: V2 0x502000 */\nint alpha(void){ return 1; }\n/* ADDRESS: V2 0x502010 */\nint beta(void){ return 2; }\n",
            encoding="utf-8",
            metadata_fields={
                "V2.0x502000": {"kind": "FUNCTION"},
                "V2.0x502010": {"kind": "FUNCTION"},
            },
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        names = {a.name for a in scan_reversed_dir(cfg.reversed_dir, cfg)}
        assert names == {"alpha", "beta"}

    def test_bodyless_library_block_not_misnamed(self, tmp_path: Path) -> None:
        """The stacked-marker name fallback must not leak the file's function
        name onto a bodyless LIBRARY/STUB entry (a CRT import has no C body)."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "mixed.c",
            "/* ADDRESS: V2 0x502000 */\nint real(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "V2.0x502000": {"kind": "FUNCTION"},
                "V2.0x502100": {"kind": "LIBRARY"},
            },
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        by_va = {a.va: a for a in scan_reversed_dir(cfg.reversed_dir, cfg)}
        assert by_va[0x502000].name == "real"
        assert by_va[0x502100].name == ""  # no body → no inherited name

    def test_shared_library_header_scanned(self, tmp_path: Path) -> None:
        """A library_*.h in the shared root contributes LIBRARY markers to
        every target's scan."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.shared_dir / "library_foo.h",
            "_foo_init\n",
            encoding="utf-8",
            metadata_fields={"V2.0x503000": {"kind": "LIBRARY"}},
        )

        from rebrew.catalog.loaders import scan_reversed_dir

        vas = {a.va for a in scan_reversed_dir(cfg.reversed_dir, cfg)}
        assert 0x503000 in vas


class TestDefinesCompile:
    """Per-target defines reach the compiler with the right flag style."""

    def _run_compile(
        self, tmp_path: Path, monkeypatch, profile: str, defines: list[str]
    ) -> list[str]:
        from rebrew.compiler.compile import compile_to_obj

        captured: dict[str, list[str]] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "f.obj").write_bytes(b"\x00OBJ")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)

        cfg: Any = SimpleNamespace(
            compiler_includes=tmp_path,
            base_cflags="",
            compile_timeout=3,
            msvc_env=dict,
            compiler_command="CL.EXE",
            compiler_libs=tmp_path,
            compiler_runner="",
            root=tmp_path,
            compiler_profile=profile,
            posix_style=False,
            defines=defines,
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void){ return 1; }\n", encoding="utf-8")
        wd = tmp_path / "w"
        wd.mkdir()
        compile_to_obj(cfg, src, ["-O2"], wd, use_cache=False)
        return captured["args"]

    def test_msvc_style_slash_d(self, tmp_path: Path, monkeypatch) -> None:
        args = self._run_compile(tmp_path, monkeypatch, "msvc-6.0", ["V2"])
        assert "/DV2" in args

    def test_posix_style_dash_d(self, tmp_path: Path, monkeypatch) -> None:
        args = self._run_compile(tmp_path, monkeypatch, "mingw-16.2.0", ["V2"])
        assert "-DV2" in args

    def test_matcher_raw_path_applies_defines(self, tmp_path: Path, monkeypatch) -> None:
        """The GA's raw subprocess path (native mingw-16.2.0) must compile with the
        per-target defines too, or GA results diverge from verify."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        captured: dict[str, list[str]] = {}
        monkeypatch.setattr(
            "rebrew.matcher.compiler.run_process_group", _fake_run_factory(captured)
        )

        cfg = SimpleNamespace(defines=["V2"], root=tmp_path)
        build_candidate_obj_only(
            "int f(void){ return 1; }\n",
            "i686-w64-mingw32-gcc",
            str(tmp_path),
            "-O2",
            "_f",
            env=None,
            posix_style=True,
            cfg=cfg,
        )
        assert "-DV2" in captured["cmd"]

    def test_ga_cache_key_covers_defines(self) -> None:
        """The GA's per-run build cache key must change when the per-target
        defines change (a version switch alters #ifdef-driven codegen)."""
        from rebrew.matching.ga import _ga_cache_key

        base = ("src", "-O2", "gcc", "/inc")
        k1 = _ga_cache_key(*base, defines=[])
        k2 = _ga_cache_key(*base, defines=["V2"])
        assert k1 != k2

    def test_empty_inc_dir_raw_path_compiles(self, tmp_path: Path, monkeypatch) -> None:
        """The raw subprocess path (an image-less plugin toolchain) must not
        emit a bare -I when the include dir is empty, compiler/compile.py already
        guards this; the matcher path must too."""
        import rebrew.compiler.toolchain as toolchain_mod
        import rebrew.matcher.compiler as compiler_mod
        from rebrew.compiler.toolchain_spec import ToolchainSpec
        from rebrew.matcher.compiler import build_candidate_obj_only

        # TOOLCHAINS is a mapping proxy, so the image-less profile is a new
        # registry. Drop the memo or the raw-subprocess path still sees the
        # previous image-backed set.
        registry = dict(toolchain_mod.TOOLCHAINS)
        registry["hostcc"] = ToolchainSpec(name="hostcc", image=None, binary="i686-w64-mingw32-gcc")
        monkeypatch.setattr(toolchain_mod, "TOOLCHAINS", registry)
        monkeypatch.setattr(compiler_mod, "_DOCKER_BACKED_PROFILES", None)
        captured: dict[str, list[str]] = {}

        def _fake_run(cmd, **kw):
            captured["cmd"] = cmd
            import pathlib

            (pathlib.Path(kw.get("cwd", ".")) / "cand.obj").write_bytes(b"\x00OBJ")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.matcher.compiler.run_process_group", _fake_run)

        build_candidate_obj_only(
            "int f(void){ return 1; }\n",
            "i686-w64-mingw32-gcc",
            "",  # empty include dir
            "-O2",
            "_f",
            posix_style=True,
            profile="hostcc",
            cfg=SimpleNamespace(defines=[], root=tmp_path),
        )
        assert captured.get("cmd"), "raw-path compile never invoked the compiler"
        # Joined forms count too: production emits `-I<dir>` as one argv
        # element, so an exact-element check passes on `-I/tmp/...`.
        assert not any(f.startswith(("-I", "/I")) for f in captured["cmd"]), captured["cmd"]

    def test_flag_sweep_refused_for_posix(self) -> None:
        """The flag sweep needs a registered flag database for the profile:
        a posix-style plugin toolchain without one would get the MSVC combo
        fallback (every combo invalid for that compiler); it must refuse
        loudly instead of silently wasting compiles.  (gcc/clang/mingw-16.2.0 now
        sweep normally; they ship posix flag axes.)."""
        import pytest

        from rebrew.matcher.compiler import flag_sweep

        with pytest.raises(ValueError, match="no registered flag set"):
            flag_sweep(
                "int f(void){ return 1; }\n",
                b"\xb8\x01\x00\x00\x00\xc3",
                "gcc",
                "",
                "",
                "_f",
                posix_style=True,
                profile="plugin-posix-tc",
                cfg=None,
            )


class TestGANativeEndToEnd:
    """The full GA with the mingw-16.2.0 toolchain (MinGW GCC, PE/COFF), real
    compiles through its docker image."""

    @pytest.mark.skipif(
        not _image_built("mingw-16.2.0"),
        reason="rebrew/mingw:16.2.0-win32 not built",
    )
    def test_ga_finds_exact_match_with_mingw(self, docker_project: Path) -> None:
        from bin_util import make_pe

        from rebrew.formats.binary_loader import extract_raw_bytes
        from rebrew.matching.ga import BinaryMatchingGA

        # mov eax,1; ret, the seed below compiles to exactly this.
        target = bytes.fromhex("b8 01 00 00 00 c3")
        binary = docker_project / "game.exe"
        binary.write_bytes(make_pe(target + CC * 16))

        cfg = ProjectConfig(
            root=docker_project,
            target_name="GAME",
            module="GAME",
            target_binary=binary,
            reversed_dir=docker_project / "src" / "GAME",
            shared_dir=None,
            compiler_command="i686-w64-mingw32-gcc",
            compiler_profile="mingw-16.2.0",
            base_cflags="",
            cflags="-O2",
            compiler_includes="",
            compiler_libs="",
        )
        target_bytes = extract_raw_bytes(binary, 0x401000, len(target))

        ga = BinaryMatchingGA(
            seed_source="int f(void){ return 1; }\n",
            target_bytes=target_bytes,
            cl_cmd="i686-w64-mingw32-gcc",
            inc_dir=str(docker_project),
            cflags="-O2",
            symbol="_f",
            out_dir=docker_project / "ga",
            pop_size=2,  # The exact seed competes with one real compiled mutation.
            num_generations=1,
            num_jobs=1,  # Bound real compiler concurrency independently of pytest workers.
            compile_timeout=180,  # As the other image tests: a container starts slowly on a busy host.
            rng_seed=42,
            env=None,
            posix_style=True,
            profile="mingw-16.2.0",
            cfg=cfg,
        )
        best_src, best_score = ga.run()
        assert best_score == 0.0  # exact match found by the native toolchain


class TestVerifySharedFile:
    """verify_entry resolves a shared filepath (../shared/...) and compiles it."""

    @pytest.mark.skipif(
        not _image_built("mingw-16.2.0"),
        reason="rebrew/mingw:16.2.0-win32 not built",
    )
    def test_verify_compiles_shared_function(self, docker_project: Path) -> None:
        from bin_util import make_pe

        F1 = bytes.fromhex("55 8b ec 8b 05 00 00 00 00 5d c3")
        binary = docker_project / "b.exe"
        binary.write_bytes(make_pe(F1 + CC * 16))

        cfg = ProjectConfig(
            root=docker_project,
            target_name="V2",
            module="V2",
            target_binary=binary,
            reversed_dir=docker_project / "src_V2",
            shared_dir=docker_project / "src" / "shared",
            compiler_command="i686-w64-mingw32-gcc",
            compiler_profile="mingw-16.2.0",
            base_cflags="",
            cflags="-O2",
            compiler_includes="",
            compiler_libs="",
            defines=["V2"],
        )
        (cfg.reversed_dir).mkdir(parents=True, exist_ok=True)
        cfg.shared_dir.mkdir(parents=True, exist_ok=True)
        write_source(
            cfg.shared_dir / "f.c",
            "/* ADDRESS: V2 0x401000 */\n\nint f(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"V2.0x401000": {"kind": "FUNCTION", "size": 11}},
        )

        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.verify.cli import verify_entry

        entries = scan_reversed_dir(cfg.reversed_dir, cfg)
        assert len(entries) == 1
        result = verify_entry(entries[0], cfg)
        # The shared file was found and compiled (not a tooling failure);
        # byte-exactness is not guaranteed with mingw-16.2.0.
        assert result.status not in (
            "COMPILE_ERROR",
            "EXTRACT_ERROR",
            "INTERNAL_ERROR",
            "MISSING_FILE",
        ), result.message


class TestSharedLibraryHeaderCoverage:
    def test_iter_library_headers_includes_shared_root(self, tmp_path: Path) -> None:
        """`iter_sources` adds `cfg.shared_dir`; the header scan must too, or a
        shared `library_*.h` is invisible to coverage, crt-match, the call
        graph and `rebrew export context`."""
        from rebrew.source.discovery import iter_library_headers

        cfg = _cfg(tmp_path)
        shared_hdr = cfg.shared_dir / "library_foo.h"
        write_source(
            shared_hdr,
            "_foo_init\n",
            encoding="utf-8",
            metadata_fields={"V2.0x503000": {"kind": "LIBRARY"}},
        )
        own_hdr = cfg.reversed_dir / "library_bar.h"
        write_source(
            own_hdr,
            "_bar_init\n",
            encoding="utf-8",
            metadata_fields={"V2.0x504000": {"kind": "LIBRARY"}},
        )
        # Both, when the directory IS the target's reversed_dir...
        assert set(iter_library_headers(cfg.reversed_dir, cfg)) == {shared_hdr, own_hdr}
        # ...and only the directory's own headers otherwise.
        assert iter_library_headers(cfg.reversed_dir) == [own_hdr]
        assert iter_library_headers(tmp_path / "elsewhere", cfg) == []

    def test_iter_library_headers_skips_excluded_dirs(self, tmp_path: Path) -> None:
        """The header scan must skip build/.venv/... like the source scan does:
        a `library_*.h` copied into `build/` is not a project marker."""
        from rebrew.source.discovery import iter_library_headers

        cfg = _cfg(tmp_path)
        own_hdr = cfg.reversed_dir / "library_bar.h"
        write_source(
            own_hdr,
            "_bar_init\n",
            encoding="utf-8",
            metadata_fields={"V2.0x504000": {"kind": "LIBRARY"}},
        )
        junk_dir = cfg.reversed_dir / "build"
        junk_dir.mkdir()
        write_source(
            junk_dir / "library_copied.h",
            "_x\n",
            encoding="utf-8",
            metadata_fields={"V2.0x505000": {"kind": "LIBRARY"}},
        )

        assert iter_library_headers(cfg.reversed_dir) == [own_hdr]

    def test_load_data_sees_shared_library_markers(self, tmp_path: Path) -> None:
        """`status`/`todo` count coverage via `naming.load_data`: a shared
        LIBRARY marker must appear there, not only in `rebrew coverage catalog`."""
        from rebrew.naming import load_data

        cfg = _cfg(tmp_path)
        write_source(
            cfg.shared_dir / "library_foo.h",
            "\n_foo_init\n",
            encoding="utf-8",
            metadata_fields={"V2.0x503000": {"kind": "LIBRARY"}},
        )
        _ghidra, existing, covered = load_data(cfg)
        assert 0x503000 in existing
        assert existing[0x503000]["status"] == "STUB"
        # The marker file is not an append target (find_neighbor_file's rule).
        assert covered[0x503000] == "library_foo.h"

    def test_load_data_scopes_library_markers_to_the_target(self, tmp_path: Path) -> None:
        """A LIBRARY marker counts for a target only when its module is the target's
        marker or one of the target's external_libs.

        Regression: library headers were read for every target, and a library entry
        overwrote the target's own function at the same VA. guild-rebrew's GOLD-only
        CTLFWR32 markers turned GOLDTL game functions (0x42b000, RELOC) into library.
        """
        from rebrew.naming import load_data

        cfg = _cfg(tmp_path)
        cfg.external_libs = {"LIBX": "libx.lib"}
        write_source(
            cfg.reversed_dir / "own.c",
            "/* ADDRESS: V2 0x503000 */\nint own(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"V2.0x503000": {"kind": "FUNCTION"}},
        )
        write_source(
            cfg.shared_dir / "library_other.h",
            "_other\n\n_o\n\n_x\n\n_v2\n",
            encoding="utf-8",
            metadata_fields={
                "V1.0x503000": {"kind": "LIBRARY"},
                "OTHERLIB.0x504000": {"kind": "LIBRARY"},
                "LIBX.0x505000": {"kind": "LIBRARY"},
                "V2.0x506000": {"kind": "LIBRARY"},
            },
        )
        _ghidra, existing, _covered = load_data(cfg)
        assert existing[0x503000]["kind"] == "FUNCTION"
        assert 0x504000 not in existing
        assert existing[0x505000]["kind"] == "LIBRARY"
        assert existing[0x506000]["kind"] == "LIBRARY"

    @pytest.mark.parametrize("configured", ["LIBC.SO", "libc.so.6"])
    def test_load_data_keeps_both_names_of_an_elf_library(
        self, tmp_path: Path, configured: str
    ) -> None:
        """Versions up to 6.193.0 stored libc.so.6 as LIBC.SO; a project can have both."""
        from rebrew.naming import load_data

        cfg = _cfg(tmp_path)
        cfg.external_libs = {configured: "libc.a"}
        write_source(
            cfg.shared_dir / "library_libc.so.6.h",
            "_puts\n\n_exit\n\n_sin\n",
            encoding="utf-8",
            metadata_fields={
                "LIBC.SO.0x504000": {"kind": "LIBRARY"},
                "libc.so.6.0x505000": {"kind": "LIBRARY"},
                "libm.so.6.0x506000": {"kind": "LIBRARY"},
            },
        )
        _ghidra, existing, _covered = load_data(cfg)
        assert sorted(existing) == [0x504000, 0x505000]

    def test_matcher_raw_path_adds_shared_root(self, tmp_path: Path, monkeypatch) -> None:
        """Parity with the docker path: the raw subprocess compile must also
        see the shared root, or GA/diff on a shared file diverge from verify."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        captured: dict[str, list[str]] = {}
        monkeypatch.setattr(
            "rebrew.matcher.compiler.run_process_group", _fake_run_factory(captured)
        )

        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        cfg = SimpleNamespace(defines=[], root=tmp_path, shared_dir=shared)
        build_candidate_obj_only(
            "int f(void){ return 1; }\n",
            "i686-w64-mingw32-gcc",
            str(tmp_path),
            "-O2",
            "_f",
            env=None,
            posix_style=True,
            cfg=cfg,
        )
        assert f"-I{shared.resolve()}" in captured["cmd"]
