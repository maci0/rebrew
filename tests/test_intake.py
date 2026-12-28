"""Tests for rebrew.intake: one-shot binary onboarding."""

from __future__ import annotations

import json
import os
from pathlib import Path
lazy from collections.abc import Iterator

import pytest
from source_util import write_source

from rebrew.intake import _suggest_profile, blocker_reason

FAKE_FUNCS = [(0x401000, 32, "fcn.00401000"), (0x401020, 8, "fcn.00401020")]


@pytest.fixture(autouse=True)
def _isolate_metadata_cache() -> Iterator[None]:
    """Intake addresses the store as a relative ``src`` after chdir.

    The resolved-path memo is keyed by that string. A later test in the same
    process would otherwise read the previous project.
    """
    from rebrew.metadata.functions import clear_metadata_cache

    clear_metadata_cache()
    yield
    clear_metadata_cache()


def _run_main(tmp_path: Path, monkeypatch, *, argv: list[str]) -> str:
    """Invoke the intake CLI (via the real `rebrew intake` command), capturing stdout."""
    from typer.testing import CliRunner

    import rebrew.app.main as main_mod
    from rebrew.metadata.functions import clear_metadata_cache

    clear_metadata_cache()
    runner = CliRunner()
    monkeypatch.chdir(tmp_path)

    def _fake_discover(binary: Path) -> list[tuple[int, int, str]]:
        return FAKE_FUNCS

    monkeypatch.setattr("rebrew.intake._enumerate_functions", _fake_discover)
    monkeypatch.setattr(
        "rebrew.intake._suggest_profile",
        lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
    )
    result = runner.invoke(main_mod.app, ["intake", *argv])
    assert result.exit_code == 0, result.output
    return result.stdout


class TestIntake:
    def test_dry_run_no_writes(self, tmp_path: Path, monkeypatch) -> None:
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        out = _run_main(tmp_path, monkeypatch, argv=["game.exe", "--dry-run", "--json"])
        data = json.loads(out)
        assert data["dry_run"] is True
        assert data["profile"] == "msvc-6.0"
        assert data["family"] == "msvc"
        # The preview runs the discoverers (read-only) to show the real function count.
        assert data["function_count"] == 2
        # The preview stops at enumeration, so the documented subset is unknown
        # until a real run: null says that, a 0 would read as "none of them".
        assert data["documented"] is None
        assert not (tmp_path / "rebrew-project.toml").exists()

    def test_full_intake_writes_project(self, tmp_path: Path, monkeypatch) -> None:
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        out = _run_main(tmp_path, monkeypatch, argv=["game.exe", "--json"])
        data = json.loads(out)
        assert data["functions"] == 2
        assert data["documented"] == 2
        assert data["target"] == "game"
        assert (tmp_path / ".gitignore").read_text().splitlines() == [
            "/.rebrew/",
            "/bin/",
            "/original/",
            "/output/",
            "/tools/",
        ]
        # function_structure.json written
        funcs = (tmp_path / "src" / "game" / "function_structure.json").read_text()
        assert "0x00401000" not in funcs  # VAs are ints, not hex strings
        assert "4198400" in funcs  # 0x401000
        assert "fcn.00401000" in funcs
        # STUB .c written: pure C, identity in the store.
        stub = (tmp_path / "src" / "game" / "fcn_00401000.c").read_text()
        assert "/* ADDRESS: GAME 0x00401000 */" in stub
        assert "Application code, not decompiled yet" in stub
        assert "// STUB:" not in stub
        from rebrew.metadata.functions import get_entry

        entry = get_entry(tmp_path / "src", 0x401000, "GAME")
        assert entry["kind"] == "STUB"
        assert entry["symbol"] == "_fcn_00401000"
        assert entry["name"] == "fcn_00401000"
        assert entry["file"] == "src/game/fcn_00401000.c"
        other = get_entry(tmp_path / "src", 0x401020, "GAME")
        assert other["kind"] == "STUB"
        assert other["symbol"] == "_fcn_00401020"
        assert other["name"] == "fcn_00401020"
        assert other["file"] == "src/game/fcn_00401020.c"
        assert other["blocker"] == "Short body or unknown size, needs native review"
        # metadata has blocker + STUB
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "blocker" in meta
        assert 'status = "STUB"' in meta
        # Documented stubs carry the disassembly-derived SIZE so rebrew test can
        # run them (a size-less stub reports MISSING_SIZE).
        assert "size = 32" in meta
        assert "size = 8" in meta
        # binary copied
        assert (tmp_path / "original" / "game.exe").exists()

    def test_rediscovery_does_not_recopy_or_rewrite_config(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A second intake of the same binary leaves original/ and the project file alone."""
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        _run_main(tmp_path, monkeypatch, argv=["game.exe", "--json"])
        dest = tmp_path / "original" / "game.exe"
        os.utime(dest, ns=(1_000_000_000, 1_000_000_000))
        toml = (tmp_path / "rebrew-project.toml").read_bytes()
        _run_main(tmp_path, monkeypatch, argv=["game.exe", "--json"])
        assert dest.read_bytes() == b"MZ"
        assert dest.stat().st_mtime_ns == 1_000_000_000
        assert (tmp_path / "rebrew-project.toml").read_bytes() == toml

    def test_rediscovery_replaces_a_changed_binary(self, tmp_path: Path, monkeypatch) -> None:
        """A different payload is still copied; only an identical dest is left alone."""
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        _run_main(tmp_path, monkeypatch, argv=["game.exe", "--json"])
        binary.write_bytes(b"MZ-next")
        _run_main(tmp_path, monkeypatch, argv=["game.exe", "--json"])
        assert (tmp_path / "original" / "game.exe").read_bytes() == b"MZ-next"

    def test_intake_of_binary_already_in_original(self, tmp_path: Path, monkeypatch) -> None:
        """``rebrew intake original/<name>`` must converge, not copy the file onto itself."""
        original = tmp_path / "original"
        original.mkdir()
        binary = original / "game.exe"
        binary.write_bytes(b"MZ")
        os.utime(binary, ns=(1_000_000_000, 1_000_000_000))
        out = _run_main(tmp_path, monkeypatch, argv=["original/game.exe", "--json"])
        assert json.loads(out)["functions"] == 2
        assert binary.read_bytes() == b"MZ"
        assert binary.stat().st_mtime_ns == 1_000_000_000
        toml = (tmp_path / "rebrew-project.toml").read_bytes()
        _run_main(tmp_path, monkeypatch, argv=["original/game.exe", "--json"])
        assert binary.stat().st_mtime_ns == 1_000_000_000
        assert (tmp_path / "rebrew-project.toml").read_bytes() == toml

    @pytest.mark.parametrize("status", ["STUB", "RELOC"])
    def test_rediscovery_does_not_duplicate_renamed_functions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
    ) -> None:
        from rebrew.metadata.bindings import iter_source_bindings
        from rebrew.metadata.functions import (
            get_entry,
            record_function_rows,
            update_field,
            update_source_status,
        )
        from rebrew.source.discovery import iter_sources

        (tmp_path / "game.exe").write_bytes(b"MZ")
        argv = ["game.exe", "--json"]
        _run_main(tmp_path, monkeypatch, argv=argv)
        src_dir = tmp_path / "src" / "game"
        metadata_dir = tmp_path
        original = src_dir / "fcn_00401000.c"
        nested = src_dir / "render"
        nested.mkdir()
        renamed = nested / "render_frame.c"
        original.rename(renamed)
        # The marker no longer travels inside the .c. The row's file is the
        # identity a later intake uses to see the moved source.
        record_function_rows(
            metadata_dir,
            [
                {
                    "module": "GAME",
                    "va": 0x401000,
                    "identity": {"file": "src/game/render/render_frame.c"},
                    "fields": {},
                }
            ],
        )
        update_source_status(metadata_dir, status, "GAME", 0x401000)
        update_field(metadata_dir, 0x401000, "blocker", "Needs float math", module="GAME")
        update_field(metadata_dir, 0x401000, "size", 30, module="GAME")
        expected_sources = {path: path.read_bytes() for path in iter_sources(src_dir)}

        for _ in range(2):
            _run_main(tmp_path, monkeypatch, argv=argv)
            assert not original.exists()
            assert {path: path.read_bytes() for path in iter_sources(src_dir)} == expected_sources
            annotations = [
                ann
                for _, anns in iter_source_bindings(
                    iter_sources(src_dir), target="GAME", metadata_dir=metadata_dir
                )
                for ann in anns
                if ann["va"] == 0x401000
            ]
            assert len(annotations) == 1
            assert annotations[0]["filepath"].endswith("render_frame.c")
            entry = get_entry(metadata_dir, 0x401000, "GAME")
            assert entry["status"] == status
            assert entry["blocker"] == "Needs float math"
            assert entry["size"] == 30
            assert entry["file"] == "src/game/render/render_frame.c"

    def test_binary_missing_fails(self, tmp_path: Path, monkeypatch) -> None:
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(main_mod.app, ["intake", "nope.exe", "--json"])
        assert result.exit_code != 0
        assert "not found" in result.output

    def test_docker_toolchain_message_when_link_missing(self, tmp_path: Path, monkeypatch) -> None:
        """A docker-backed profile with no tools/ symlink must say the image
        is the toolchain (with the build command), not 'symlink tools/ yourself'
        (the first-run message a new user acts on)."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda b: FAKE_FUNCS)
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile",
            lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
        )
        monkeypatch.setattr("rebrew.intake._link_toolchain", lambda project, profile: None)
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(main_mod.app, ["intake", "game.exe"])
        assert result.exit_code == 0, result.output
        combined = result.stdout + result.stderr
        assert "docker image" in combined
        assert "toolchain build" in combined
        assert "symlink tools" not in combined

    def test_empty_discovery_fails(self, tmp_path: Path, monkeypatch) -> None:
        """Regression: no discoverer finding functions must not be
        reported as a successful 'Intake complete: functions: 0'; onboarding
        with an empty function list is useless and misleading."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda b: [])
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile",
            lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
        )
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert result.exit_code != 0
        assert "no functions" in result.output
        # scaffold may exist, but no success payload
        assert '"functions"' not in result.output
        # The kind rebrew.analyse maps to 422 source-refused (D-engines8-013).
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "no_functions"

    def test_rediscovery_prunes_stale_stubs(self, tmp_path: Path, monkeypatch) -> None:
        """Regression: re-running intake after the function list changes must
        remove auto-generated stubs (and their metadata) for functions that no
        longer exist; otherwise status totals inflate (observed on the 16-bit
        SkiFree NE re-onboarding: 233 orphaned stubs from a broken first run)."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")

        def _fake_discover_v1(binary: Path) -> list[tuple[int, int, str]]:
            return [(0x401000, 32, "fcn.00401000"), (0x402000, 64, "fcn.00402000")]

        monkeypatch.setattr("rebrew.intake._enumerate_functions", _fake_discover_v1)
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile",
            lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
        )
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        out1 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out1.exit_code == 0, out1.output
        assert (tmp_path / "src" / "game" / "fcn_00402000.c").exists()

        # Re-discovery: one function vanishes, one new one appears.
        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x401000, 32, "fcn.00401000"), (0x403000, 16, "fcn.00403000")],
        )
        out2 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out2.exit_code == 0, out2.output
        # The vanished function's auto-stub is gone; the new one exists.
        assert not (tmp_path / "src" / "game" / "fcn_00402000.c").exists()
        assert (tmp_path / "src" / "game" / "fcn_00403000.c").exists()
        # Metadata entry for the vanished function is gone too.
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "0x00402000" not in meta
        assert "0x00403000" in meta

    def test_rediscovery_honours_the_configured_inventory_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The inventory is read and written at `inventory_file`, so a shorter re-discovery
        still trips the degraded-discovery guard (D-engines10-1009)."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        (tmp_path / "game.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x401000, 32, "fcn.00401000"), (0x402000, 64, "fcn.00402000")],
        )
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile", lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", [])
        )
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        assert runner.invoke(main_mod.app, ["intake", "game.exe", "--json"]).exit_code == 0
        default = tmp_path / "src" / "game" / "function_structure.json"
        override = tmp_path / "inventory" / "functions.json"
        override.parent.mkdir()
        default.rename(override)
        edited = runner.invoke(
            main_mod.app,
            ["cfg", "set", "targets.game.inventory_file", "inventory/functions.json", "--json"],
        )
        assert edited.exit_code == 0, edited.output

        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions", lambda b: [(0x401000, 32, "fcn.00401000")]
        )
        out = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out.exit_code == 0, out.output
        assert (tmp_path / "src" / "game" / "fcn_00402000.c").exists()
        assert not default.exists()
        assert [row["va"] for row in json.loads(override.read_text())] == [0x401000]

    def test_rediscovery_prunes_only_untouched_named_stubs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod
        from rebrew.metadata.functions import load_metadata, record_function_rows

        (tmp_path / "game.exe").write_bytes(b"MZ")
        record_function_rows(
            tmp_path,
            [
                {"module": "GAME", "va": va, "identity": {"name": name, "kind": "STUB"}}
                for (va, _, _), name in zip(FAKE_FUNCS, ("sound_init", "sound_stop"), strict=True)
            ],
        )
        args = ["game.exe", "--json"]
        _run_main(tmp_path, monkeypatch, argv=args)
        source = tmp_path / "src" / "game"
        stale = source / "fcn_00401000.c"
        edited = source / "fcn_00401020.c"
        assert "void sound_init(void)" in stale.read_text(encoding="utf-8")
        text = edited.read_text(encoding="utf-8")
        assert "void sound_stop(void)" in text
        edited.write_text(text.replace("needs native review", "reviewed by hand"), encoding="utf-8")

        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x402000, 32, "fcn.00402000"), (0x403000, 16, "fcn.00403000")],
        )
        reply = CliRunner().invoke(main_mod.app, ["intake", *args])
        assert reply.exit_code == 0, reply.output
        rows = load_metadata(tmp_path)
        assert not stale.exists()
        assert ("GAME", 0x401000) not in rows
        assert "reviewed by hand" in edited.read_text(encoding="utf-8")
        assert rows[("GAME", 0x401020)]["name"] == "sound_stop"

    def test_rediscovery_keeps_edited_stubs(self, tmp_path: Path, monkeypatch) -> None:
        """A stub the user has edited (no longer matching the auto-stub
        pattern) must survive re-discovery even if its VA vanishes."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x401000, 32, "fcn.00401000"), (0x402000, 64, "fcn.00402000")],
        )
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile",
            lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
        )
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        out1 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out1.exit_code == 0, out1.output

        # User replaces the stub with real source (no STUB header).
        stub = tmp_path / "src" / "game" / "fcn_00402000.c"
        stub.write_text("// my decompilation work\nint real_fn(void) { return 0; }\n")

        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x401000, 32, "fcn.00401000")],
        )
        out2 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out2.exit_code == 0, out2.output
        assert stub.exists()  # edited file survives the prune

    def test_rediscovery_never_demotes_matched_or_clobbers_blocker(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Regression: re-running intake must NOT demote a function the user
        has matched (EXACT/RELOC/NEAR_MATCHING → STUB) nor clobber a
        user-written BLOCKER; the old classify_all wrote STUB + auto blocker
        for every function on every re-run, silently resetting the corpus."""
        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda b: [(0x401000, 32, "fcn.00401000"), (0x402000, 64, "fcn.00402000")],
        )
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile",
            lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", []),
        )
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        out1 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out1.exit_code == 0, out1.output

        # User matches one function (RELOC) and hand-writes a BLOCKER on the
        # other; both must survive a re-run.
        from rebrew.metadata.functions import update_source_status

        update_source_status(tmp_path / "src", "RELOC", "game", 0x401000)
        blocker = tmp_path / "src" / "game" / "fcn_00402000.c"
        write_source(
            blocker,
            "/* ADDRESS: game 0x00402000 */\n\nvoid fcn_00402000(void)\n{\n    /* user: needs float math */\n}\n",
            metadata_fields={"game.0x00402000": {"kind": "STUB"}},
        )

        out2 = runner.invoke(main_mod.app, ["intake", "game.exe", "--json"])
        assert out2.exit_code == 0, out2.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        # The matched function is NOT demoted back to STUB.
        assert 'status = "RELOC"' in meta
        assert "0x00402000" in meta
        # The user blocker text survives (not replaced by the auto reason).
        assert "needs float math" in blocker.read_text()


class TestBlockers:
    @pytest.mark.parametrize("size", [0, 1, 6, 8])
    def test_small_size_does_not_establish_import_origin(self, size: int) -> None:
        assert blocker_reason("msvc", size, "") == (
            "Short body or unknown size, needs native review"
        )

    def test_delphi_reason(self) -> None:
        assert "Delphi" in blocker_reason("delphi", 64, "")

    def test_mingw_reason(self) -> None:
        assert "MinGW" in blocker_reason("mingw", 64, "pre-8 GCC style")

    def test_gcc_reason_does_not_name_mingw(self) -> None:
        reason = blocker_reason("gcc", 64, "GCC (Debian 12.2.0-14) 12.2.0")
        assert reason.startswith("Application code built with GCC (Debian 12.2.0-14) 12.2.0. ")
        assert "MinGW" not in reason

    def test_default_reason(self) -> None:
        assert blocker_reason("msvc", 64, "") == "Application code, not decompiled yet"

    @pytest.mark.parametrize("family", ["msvc", "mingw", "zig", "delphi"])
    @pytest.mark.parametrize("size", [4, 64])
    def test_reason_for_a_new_source_has_no_dash(self, family: str, size: int) -> None:
        reason = blocker_reason(family, size, "GCC 13-win32")
        assert "\u2014" not in reason and " -- " not in reason

    def test_version_hint_cannot_break_out_of_the_stub_comment(self) -> None:
        """The hint is a PDB/DIE string out of the target binary, and the reason
        lands in a ``/* ... */`` comment of a stub rebrew compiles."""
        reason = blocker_reason("mingw", 64, 'Zig */ system("pwned"); /*')
        assert "*/ system(" not in reason
        assert '* / system("pwned"); /*' in reason

    def test_auto_stub_body_reason_cannot_break_out(self) -> None:
        from rebrew.intake import _auto_stub_body

        body = _auto_stub_body("f", 'x*/ system("pwned"); /*')
        assert "*/ system(" not in body
        assert '* / system("pwned"); /*' in body


class TestSuggestProfile:
    def test_watcom_routes_to_watcom_profile(self, monkeypatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _fake_detect(path) -> ToolchainInfo:
            return ToolchainInfo(family="watcom", confidence="high", version_hint="Watcom C/C++")

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        profile, family, hint, notes = _suggest_profile(Path("x.exe"))
        assert profile == "watcom-2.0-win32"
        assert family == "watcom"
        assert any("watcom" in n for n in notes)

    def test_auto_detection_routing(self, monkeypatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _fake_detect(path) -> ToolchainInfo:
            return ToolchainInfo(family="mingw", confidence="high", version_hint="pre-8 GCC style")

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        profile, family, hint, notes = _suggest_profile(Path("x.exe"))
        assert profile == "mingw-16.2.0"
        assert family == "mingw"

    @pytest.mark.parametrize(
        ("arch", "expected"), [("x86_64", "gcc-14.2.0"), ("arm32", "msvc-6.0")]
    )
    def test_gcc_on_elf(self, monkeypatch, arch: str, expected: str) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        info = ToolchainInfo(family="gcc", confidence="high", arch=arch, format="elf")
        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", lambda path: info)
        profile, family, _hint, notes = _suggest_profile(Path("x"))
        assert (profile, family) == (expected, "gcc")
        assert any("no profile is suggested for gcc on arm32" in n for n in notes) == (
            arch != "x86_64"
        )


class TestSuggestProfile16Bit:
    """intake must pick the msvc-1.52 (DOSBox) profile for 16-bit NE targets:
    a 32-bit msvc-6.0 profile would produce a project that fails doctor."""

    def test_ne_routes_to_msvc152(self, monkeypatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _fake_detect(path) -> ToolchainInfo:
            return ToolchainInfo(
                family="msvc",
                arch="x86_16",
                confidence="medium",
                version_hint="16-bit MSVC-style NE (no Borland segment markers)",
            )

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        profile, family, hint, notes = _suggest_profile(Path("x.exe"))
        assert profile == "msvc-1.52"
        assert family == "msvc"
        assert any("16-bit NE" in n for n in notes)

    def test_32bit_msvc_still_routes_to_msvc_6_0(self, monkeypatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _fake_detect(path) -> ToolchainInfo:
            return ToolchainInfo(family="msvc", confidence="high", version_hint="MSVC 6.0")

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        profile, family, hint, notes = _suggest_profile(Path("x.exe"))
        assert profile == "msvc-6.0"
        assert family == "msvc"


class TestToolchainLinks:
    """intake derives the vendored-toolchain link from the registry
    (image rebrew/<family>:<tag> -> <family>/<tag>), so every profile
    works without a hand-maintained list."""

    def test_msvc152_derived(self) -> None:
        from rebrew.intake import _link_names_for

        assert _link_names_for("msvc-1.52") == ("msvc/1.52-win16", "msvc/1.52-win16")

    def test_every_matchable_profile_derived(self) -> None:
        from rebrew.intake import _link_names_for

        assert _link_names_for("msvc-6.0") == ("msvc/6.0-win32", "msvc/6.0-win32")
        assert _link_names_for("msvc-5.0") == ("msvc/5.0-win32", "msvc/5.0-win32")
        assert _link_names_for("msvc-4.2") == ("msvc/4.2-win32", "msvc/4.2-win32")
        assert _link_names_for("msvc-6.0-sp3") == ("msvc/6.0-sp3-win32", "msvc/6.0-sp3-win32")
        assert _link_names_for("msvc-6.0-sp6") == ("msvc/6.0-sp6-win32", "msvc/6.0-sp6-win32")
        assert _link_names_for("msvc-7.0") == ("msvc/7.0-win32", "msvc/7.0-win32")
        assert _link_names_for("borland-3.1") == ("borland/3.1-win16", "borland/3.1-win16")
        assert _link_names_for("borland-2.0") == ("borland/2.0-win16", "borland/2.0-win16")

    def test_unknown_profile_has_no_link(self) -> None:
        from rebrew.intake import _link_names_for

        assert _link_names_for("no-such-profile") is None

    def test_image_backed_native_profile_derived(self) -> None:
        """mingw-16.2.0 is image-backed now (rebrew/mingw:16.2.0-win32), so its
        link name derives from the image like every other profile."""
        from rebrew.intake import _link_names_for

        assert _link_names_for("mingw-16.2.0") == ("mingw/16.2.0-win32", "mingw/16.2.0-win32")
        assert _link_names_for("watcom-2.0-win16") == ("watcom/2.0-win16", "watcom/2.0-win16")


class TestExplicitToolchainWarns:
    """intake --toolchain runs init's alignment checks (warn, don't silently
    onboard the wrong profile)."""

    def test_mismatched_explicit_toolchain_warns(
        self, tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.intake import _warn_explicit_toolchain
        from rebrew.toolchain_detect import ToolchainInfo

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ" + b"\x00" * 200)

        def _fake_detect(path):
            return ToolchainInfo(family="msvc", confidence="high", version_hint="MSVC 6.0")

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        # 16-bit MZ binary with a 32-bit msvc-6.0 profile: arch warning expected
        found = _warn_explicit_toolchain(binary, "msvc-6.0")
        assert "16-bit binary" in capsys.readouterr().err
        assert found is not None and found.version_hint == "MSVC 6.0"

    def test_aligned_explicit_toolchain_silent(
        self, tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.intake import _warn_explicit_toolchain
        from rebrew.toolchain_detect import ToolchainInfo

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ" + b"\x00" * 200)

        def _fake_detect(path):
            return ToolchainInfo(
                family="borlandc",
                confidence="high",
                arch="x86_16",
                version_hint="Borland C/C++",
            )

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        _warn_explicit_toolchain(binary, "borland-3.1")
        assert "warning" not in capsys.readouterr().err


class TestWatcomLink:
    """watcom derives a registry link so intake on a Watcom binary auto-links
    toolchain/watcom/2.0-win32 (like msvc-1.52's msvc/1.52-win16)."""

    def test_watcom_has_link_entry(self) -> None:
        from rebrew.intake import _link_names_for

        assert _link_names_for("watcom-2.0-win32") == ("watcom/2.0-win32", "watcom/2.0-win32")


class TestSuggestProfileBorland:
    """intake's profile suggestion now shares the detector's
    family→profile mapping: a Borland DOS binary must suggest borland-3.1 (was
    wrongly defaulting to msvc-6.0 before the unification)."""

    def test_borlandc_suggests_borland_3_1_from_real_exe(self) -> None:
        fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
        profile, family, _, notes = _suggest_profile(fixture)
        assert family == "borlandc"
        assert profile == "borland-3.1"
        assert any("borland-3.1" in n for n in notes)

    def test_msvc16_ne_suggests_msvc152(self, monkeypatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _fake_detect(path):
            return ToolchainInfo(
                family="msvc",
                version_hint="16-bit MSVC-style NE",
                confidence="high",
                arch="x86_16",
                detected_by="ne",
            )

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        profile, family, _, notes = _suggest_profile(Path("/tmp/fake.exe"))
        assert family == "msvc"
        assert profile == "msvc-1.52"
        assert any("msvc-1.52" in n for n in notes)


class TestNativeFormatAndArch:
    """init assumes a 32-bit PE; intake corrects it from the header, so an ELF
    is not recorded as PE (nor an x86-64 one decoded as 32-bit x86)."""

    FIXTURES = Path(__file__).parent / "fixtures"

    def test_an_elf_reports_its_format_and_machine(self) -> None:
        from rebrew.intake import _native_format_and_arch

        assert _native_format_and_arch(self.FIXTURES / "mini.elf") == ("elf", "x86_32")

    def test_a_32bit_pe_or_unreadable_file_keeps_the_default(self, tmp_path: Path) -> None:
        from rebrew.intake import _native_format_and_arch

        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"not a binary")
        assert _native_format_and_arch(self.FIXTURES / "mini_pe.exe") is None
        assert _native_format_and_arch(junk) is None
        assert _native_format_and_arch(tmp_path / "missing.exe") is None

    def test_recording_arch_preserves_crlf_line_endings(self, tmp_path: Path) -> None:
        """Patching arch/format in a CRLF config must not rewrite it as LF."""
        from rebrew.intake import _set_target_arch

        config = tmp_path / "rebrew-project.toml"
        config.write_bytes(b'[targets.game]\r\nbinary = "game.exe"\r\n')
        _set_target_arch(tmp_path, "game", "x86_64", "elf")
        text = config.read_bytes()
        # Existing lines keep CRLF; tomlkit terminates appended keys with LF.
        assert text.startswith(b'[targets.game]\r\nbinary = "game.exe"\r\narch = "x86_64"')


class TestPruneStaleStubs:
    """prune_stale_stubs cleans up both line-comment and block-comment stubs."""

    def test_prunes_line_and_block_stubs(self, tmp_path: Path) -> None:
        from rebrew.intake import prune_stale_stubs
        from rebrew.metadata.functions import set_fields_batch

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        meta_dir = tmp_path / "src"

        write_source(
            src_dir / "fcn_00401000.c",
            "/* ADDRESS: TARGET 0x00401000 */\n\nvoid fcn_00401000(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401000": {"kind": "STUB"}},
            metadata_dir=meta_dir,
        )
        write_source(
            src_dir / "fcn_00401010.c",
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB"}},
            metadata_dir=meta_dir,
        )
        write_source(
            src_dir / "fcn_00401020.c",
            "/* ADDRESS: TARGET 0x00401020 */\n\nvoid fcn_00401020(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401020": {"kind": "STUB"}},
            metadata_dir=meta_dir,
        )
        set_fields_batch(
            meta_dir,
            [
                {"module": "TARGET", "va": 0x401000, "fields": {"blocker": "reason"}},
                {"module": "TARGET", "va": 0x401010, "fields": {"blocker": "reason"}},
                {"module": "TARGET", "va": 0x401020, "fields": {"blocker": "reason"}},
            ],
        )
        funcs = [(0x401000, 32, "valid_fn")]
        pruned = prune_stale_stubs(tmp_path, src_dir, "TARGET", funcs, metadata_dir=meta_dir)
        assert pruned == 2
        assert (src_dir / "fcn_00401000.c").exists()
        assert not (src_dir / "fcn_00401010.c").exists()
        assert not (src_dir / "fcn_00401020.c").exists()

        # Re-running prune_stale_stubs is idempotent (prunes 0, touches nothing)
        assert prune_stale_stubs(tmp_path, src_dir, "TARGET", funcs, metadata_dir=meta_dir) == 0

    def test_prune_snapshots_store_before_deleting(self, tmp_path: Path) -> None:
        """Mass deletion must be recoverable: snapshot first, like orphans prune."""
        from rebrew.intake import prune_stale_stubs

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        meta_dir = tmp_path / "src"
        write_source(
            src_dir / "fcn_00401010.c",
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB", "blocker": "reason"}},
            metadata_dir=meta_dir,
        )
        assert (
            prune_stale_stubs(
                tmp_path, src_dir, "TARGET", [(0x401000, 32, "valid_fn")], metadata_dir=meta_dir
            )
            == 1
        )
        assert not (src_dir / "fcn_00401010.c").exists()
        sidecar = (
            tmp_path / ".rebrew" / "prune-snapshots" / "src" / "rebrew-functions.toml.before-prune"
        )
        assert sidecar.is_file()
        assert "0x00401010" in sidecar.read_text(encoding="utf-8")

    def test_keeps_a_stub_the_user_wrote_into(self, tmp_path: Path) -> None:
        """A filled-in body keeps the marker head but is no longer auto-generated."""
        from rebrew.intake import prune_stale_stubs

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        worked = src_dir / "fcn_00401010.c"
        write_source(
            worked,
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n    g_ticks++;\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB"}},
        )
        funcs = [(0x401000, 32, "valid_fn")]
        assert prune_stale_stubs(tmp_path, src_dir, "TARGET", funcs) == 0
        assert worked.exists()

    def test_corrupt_prior_inventory_blocks_the_prune(self, tmp_path: Path) -> None:
        """An unusable inventory leaves the guard without a baseline, so it must skip.

        A corrupt function_structure.json and an absent one both used to reach
        the prune as None, which is the "no prior inventory" answer and turns
        the degraded-discovery guard off; a short discovery then deleted live
        stubs and their metadata entries.
        """
        from rebrew.intake import prune_stale_stubs
        from rebrew.metadata.functions import set_fields_batch

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        meta_dir = tmp_path / "src"
        stub = src_dir / "fcn_00401010.c"
        write_source(
            stub,
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB"}},
            metadata_dir=meta_dir,
        )
        set_fields_batch(
            meta_dir, [{"module": "TARGET", "va": 0x401010, "fields": {"blocker": "reason"}}]
        )
        (src_dir / "function_structure.json").write_text("{ truncated", encoding="utf-8")

        # A discovery that found one function, where three stubs exist: the
        # degraded case the guard exists for, with no readable baseline.
        funcs = [(0x401000, 32, "valid_fn")]
        assert prune_stale_stubs(tmp_path, src_dir, "TARGET", funcs, metadata_dir=meta_dir) == 0
        assert stub.exists()
        from rebrew.metadata.functions import get_entry

        assert get_entry(meta_dir, 0x401010, "TARGET").get("blocker") == "reason"

    def test_non_array_inventory_blocks_the_prune(self, tmp_path: Path) -> None:
        """A JSON object where the array belongs is as unusable as a parse failure."""
        from rebrew.intake import prune_stale_stubs

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        stub = src_dir / "fcn_00401010.c"
        write_source(
            stub,
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB"}},
        )
        (src_dir / "function_structure.json").write_text('{"functions": []}', encoding="utf-8")

        assert prune_stale_stubs(tmp_path, src_dir, "TARGET", [(0x401000, 32, "valid_fn")]) == 0
        assert stub.exists()

    def test_absent_inventory_still_prunes(self, tmp_path: Path) -> None:
        """No prior inventory is a first run: there is no baseline, so prune as before."""
        from rebrew.intake import prune_stale_stubs

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        stale = src_dir / "fcn_00401010.c"
        write_source(
            stale,
            "/* ADDRESS: TARGET 0x00401010 */\n\nvoid fcn_00401010(void)\n{\n    /* reason */\n}\n",
            metadata_fields={"TARGET.0x00401010": {"kind": "STUB"}},
        )
        assert prune_stale_stubs(tmp_path, src_dir, "TARGET", [(0x401000, 32, "valid_fn")]) == 1
        assert not stale.exists()

    def test_prune_reads_the_function_table_once(self, tmp_path: Path, monkeypatch) -> None:
        """Each stale stub used to copy its metadata row; the table is read once."""
        from rebrew.intake import prune_stale_stubs
        from rebrew.metadata import functions as metadata

        src_dir = tmp_path / "src" / "target"
        src_dir.mkdir(parents=True)
        meta_dir = tmp_path / "src"
        for va in (0x401010, 0x401020, 0x401030):
            write_source(
                src_dir / f"fcn_{va:08X}.c",
                f"/* ADDRESS: TARGET 0x{va:08X} */\n\nvoid fcn_{va:08X}(void)\n"
                "{\n    /* reason */\n}\n",
                metadata_fields={f"TARGET.0x{va:08X}": {"kind": "STUB", "blocker": "reason"}},
                metadata_dir=meta_dir,
            )
        loads = 0
        entry_reads = 0
        real_load = metadata.load_metadata
        real_entry = metadata.get_entry

        def counted(directory, *, deepcopy=True):
            nonlocal loads
            loads += 1
            return real_load(directory, deepcopy=deepcopy)

        def counted_entry(*args, **kwargs):
            nonlocal entry_reads
            entry_reads += 1
            return real_entry(*args, **kwargs)

        monkeypatch.setattr(metadata, "load_metadata", counted)
        monkeypatch.setattr(metadata, "get_entry", counted_entry)
        assert (
            prune_stale_stubs(
                tmp_path, src_dir, "TARGET", [(0x401000, 32, "valid_fn")], metadata_dir=meta_dir
            )
            == 3
        )
        assert loads == 1
        assert entry_reads == 0


class TestLinkToolchain:
    """_link_toolchain creates parent directories and is safe to re-run."""

    def test_link_toolchain_creates_parent_and_is_idempotent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.intake import _link_toolchain

        tools_src = tmp_path / "repo_tools" / "msvc" / "6.0-win32"
        tools_src.mkdir(parents=True)
        monkeypatch.setattr("rebrew.intake.REPO_TOOLS", tmp_path / "repo_tools")

        project = tmp_path / "project"
        project.mkdir()

        # First run: should create tools/msvc/6.0-win32 symlink
        linked1 = _link_toolchain(project, "msvc-6.0")
        assert linked1 is not None
        link_path = Path(linked1)
        assert link_path.is_symlink()
        assert link_path.resolve() == tools_src.resolve()

        # Re-running is idempotent: returns same link without error
        linked2 = _link_toolchain(project, "msvc-6.0")
        assert linked2 == linked1

    def test_link_toolchain_symlink_failure_is_logged_not_silent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.intake import _link_toolchain

        tools_src = tmp_path / "repo_tools" / "msvc" / "6.0-win32"
        tools_src.mkdir(parents=True)
        monkeypatch.setattr("rebrew.intake.REPO_TOOLS", tmp_path / "repo_tools")

        project = tmp_path / "project"
        project.mkdir()
        (project / "tools").mkdir()
        (project / "tools" / "msvc").write_text("blocker")

        with caplog.at_level("WARNING", logger="rebrew.intake"):
            assert _link_toolchain(project, "msvc-6.0") is None
        assert "could not link toolchain" in caplog.text


def test_unknown_elf64_uses_explicit_provisional_compatible_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.toolchain_detect import ToolchainInfo

    monkeypatch.setattr(
        "rebrew.toolchain_detect.detect_toolchain", lambda _: ToolchainInfo(family="unknown")
    )
    fixture = Path(__file__).parent / "fixtures" / "intake-unknown-elf64.elf"
    profile, family, _, notes = _suggest_profile(fixture)
    assert profile == "gcc-14.2.0"
    assert family == "unknown"
    assert any("provisional" in note and "not a compiler identification" in note for note in notes)

    from typer.testing import CliRunner

    import rebrew.app.main as main_mod

    # Preview fresh onboarding independently of the repository's configured targets.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda _: FAKE_FUNCS)
    result = CliRunner().invoke(main_mod.app, ["intake", str(fixture), "--dry-run", "--json"])
    assert result.exit_code == 0, result.output
    preview = json.loads(result.output)
    assert (preview["family"], preview["profile"]) == ("unknown", "gcc-14.2.0")
    assert any("provisional" in note for note in preview["notes"])


class TestExistingProjectTargetSelection:
    @pytest.mark.parametrize(
        "selection", [[], ["--target", "SERVER"], ["--target", "missing"], ["--dry-run"]]
    )
    def test_unknown_target_is_refused_before_writes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selection: list[str]
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.config import load_config

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        original = tmp_path / "original"
        original.mkdir()
        binary = original / "server.dll"
        binary.write_bytes(fixture.read_bytes())
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda _: FAKE_FUNCS)
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile", lambda _: ("msvc-6.0", "msvc", "MSVC 6.0", [])
        )
        runner = CliRunner()
        initial = runner.invoke(
            app,
            [
                "init",
                "--target",
                "SERVER",
                "--binary",
                "server.dll",
                "--toolchain",
                "msvc-6.0",
                "--json",
            ],
        )
        assert initial.exit_code == 0, initial.output

        def snapshot() -> dict[Path, bytes | Path | None]:
            return {
                p.relative_to(tmp_path): p.readlink()
                if p.is_symlink()
                else p.read_bytes()
                if p.is_file()
                else None
                for p in tmp_path.rglob("*")
            }

        before = snapshot()
        result = runner.invoke(app, ["intake", "original/server.dll", *selection, "--json"])
        if selection == ["--target", "SERVER"]:
            assert result.exit_code == 0, result.output
            cfg = load_config(tmp_path, target="SERVER")
            assert (cfg.reversed_dir / "fcn_00401000.c").is_file()
            assert json.loads(result.stdout)["target"] == "SERVER"
            assert not (tmp_path / "src" / "server").exists()
        else:
            assert result.exit_code == 2, result.output
            error = json.loads(result.stderr)["error"]
            assert "SERVER" in error["message"]
            assert "rebrew cfg target add" in error["hint"]
            assert snapshot() == before


class TestConfiguredIntakeLayout:
    @pytest.mark.parametrize("field,value", [("reversed_dir", "code/server"), ("module", "ALT")])
    def test_rediscovery_uses_the_configured_source_root_and_module(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.config import load_config, target_module
        from rebrew.metadata.functions import get_entry

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        original = tmp_path / "original"
        original.mkdir()
        (original / "server.dll").write_bytes(fixture.read_bytes())
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda _: FAKE_FUNCS)
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile", lambda _: ("msvc-6.0", "msvc", "MSVC 6.0", [])
        )
        runner = CliRunner()
        initial = runner.invoke(
            app,
            [
                "init",
                "--target",
                "server",
                "--binary",
                "server.dll",
                "--toolchain",
                "msvc-6.0",
                "--json",
            ],
        )
        assert initial.exit_code == 0, initial.output
        edited = runner.invoke(app, ["cfg", "set", f"targets.server.{field}", value, "--json"])
        assert edited.exit_code == 0, edited.output
        config_bytes = (tmp_path / "rebrew-project.toml").read_bytes()
        result = runner.invoke(app, ["intake", "original/server.dll", "--json"])
        assert result.exit_code == 0, result.output
        cfg = load_config(tmp_path)
        source = cfg.reversed_dir / "fcn_00401000.c"
        assert source.is_file()
        entry = get_entry(cfg.metadata_dir, 0x401000, target_module(cfg))
        assert entry["file"] == source.relative_to(cfg.metadata_dir).as_posix()
        assert f"/* ADDRESS: {target_module(cfg)} 0x00401000 */" in source.read_text()
        assert (tmp_path / "rebrew-project.toml").read_bytes() == config_bytes
        if field == "reversed_dir":
            assert not (tmp_path / "src" / "server" / "fcn_00401000.c").exists()

        monkeypatch.setattr(
            "rebrew.intake._enumerate_functions",
            lambda _: [FAKE_FUNCS[1], (0x401040, 16, "fcn.00401040")],
        )
        repeated = runner.invoke(app, ["intake", "original/server.dll", "--json"])
        assert repeated.exit_code == 0, repeated.output
        assert not source.exists()
        assert get_entry(cfg.metadata_dir, 0x401000, target_module(cfg)) == {}
        assert (cfg.reversed_dir / "fcn_00401040.c").is_file()
        assert (tmp_path / "rebrew-project.toml").read_bytes() == config_bytes
