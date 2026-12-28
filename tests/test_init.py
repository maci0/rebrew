"""Tests for the rebrew init command."""

import json
import os
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from typer import Exit

from rebrew.config import DEFAULT_COMPILE_TIMEOUT, DEFAULT_PROJECT_JOBS
from rebrew.init import (
    _AGENTS_MD_TEMPLATE,
    main,
)
from rebrew.init_profiles import (
    COMPILER_DEFAULTS,
    DEFAULT_REBREW_TOML,
    MSVC7_CONSTRAINTS,
    MSVC_CONSTRAINTS,
)
from rebrew.toolchain_detect import ToolchainInfo


@pytest.fixture(scope="module", autouse=True)
def _skip_tmp_fsync() -> Any:
    """Skip fsync on ephemeral tmp_path writes (58 per ``rebrew init``)."""
    import rebrew.utils as utils_mod

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(utils_mod, "fsync_path", lambda _path: None)
        yield


# ---------------------------------------------------------------------------
# COMPILER_DEFAULTS
# ---------------------------------------------------------------------------


class TestCompilerDefaults:
    """Tests for the COMPILER_DEFAULTS constant."""

    def test_every_profile_has_a_usable_format_and_arch(self) -> None:
        """A present-but-empty `format` is what makes a generated project
        file unbuildable, so the value itself is asserted, over every shipped
        profile rather than a sample of four."""
        # Non-vacuity: an emptied table would pass the loop checking
        # nothing; pin the shipped default profile is present.
        assert COMPILER_DEFAULTS, "COMPILER_DEFAULTS is empty"
        assert "msvc-6.0" in COMPILER_DEFAULTS, "shipped default profile missing"
        for name, data in COMPILER_DEFAULTS.items():
            assert data["format"] in ("pe", "elf", "ne", "mz", "omf"), (
                f"{name} format {data['format']!r}"
            )
            # Exact arch spellings the loader accepts; ``startswith("x86_")``
            # alone passes ``x86_bogus``, which ``load_config`` then rejects
            # as an unknown arch (see test_non_string_arch_raises).
            assert data["arch"] in ("x86_32", "x86_64", "x86_16", "mips32", "mips64"), (
                f"{name} arch {data['arch']!r}"
            )


# ---------------------------------------------------------------------------
# Template rendering
# ---------------------------------------------------------------------------


class TestTemplateRendering:
    """Tests for DEFAULT_REBREW_TOML template string."""

    @pytest.mark.parametrize(
        ("kwargs", "expected_name"),
        [
            (
                {
                    "project_name": "myproject",
                    "target_name": "game.exe",
                    "binary_name": "game.exe",
                    "compiler_command": "wine CL.EXE",
                    "compiler_includes": "tools/include",
                    "compiler_libs": "tools/lib",
                    "cflags": "/O2 /Gd",
                    "base_cflags": "/nologo /c /MT",
                },
                "myproject",
            ),
            (
                {
                    "project_name": "test",
                    "target_name": "t",
                    "binary_name": "t.exe",
                    "compiler_command": "cl",
                    "compiler_includes": "inc",
                    "compiler_libs": "lib",
                    "cflags": "/O2",
                    "base_cflags": "",
                },
                "test",
            ),
        ],
    )
    def test_toml_template_renders(self, kwargs: dict[str, str], expected_name: str) -> None:
        """Template renders without KeyError and produces valid TOML."""
        import tomllib

        result = DEFAULT_REBREW_TOML.format(
            module_name="GAME",
            module="GAME",
            compiler_profile="msvc-6.0",
            default_jobs=DEFAULT_PROJECT_JOBS,
            compile_timeout=DEFAULT_COMPILE_TIMEOUT,
            **kwargs,
        )
        parsed = tomllib.loads(result)
        assert parsed["project"]["name"] == expected_name
        assert "[project]" in result
        assert "[compiler]" in result
        assert kwargs["binary_name"] in result

    def test_agents_template_renders(self) -> None:
        """AGENTS.md template renders without KeyError."""
        template = _AGENTS_MD_TEMPLATE.read_text(encoding="utf-8")
        result = template.format(
            project_name="myproject",
            target_name="game.exe",
            module_name="GAME",
            binary_name="game.exe",
            binary_format="pe",
            arch="x86_32",
            compiler_profile="msvc-6.0",
            compiler_command="wine CL.EXE",
            compiler_constraints=MSVC_CONSTRAINTS,
            cflags="/O2 /Gd",
            lang="C89",
            quick_start="rebrew todo --json",
        )
        assert "myproject" in result
        assert "C89" in result


# ---------------------------------------------------------------------------
# Constraint strings
# ---------------------------------------------------------------------------


class TestConstraints:
    """Tests for compiler constraint strings."""

    def test_msvc_agents_md_names_one_language(self, tmp_path: Path) -> None:
        """Every packaged MSVC C compiler rejects ``for (int i = ...)`` (7.0 to 9.0
        compiled), so no MSVC AGENTS.md offers C99; ``/fp:`` and ``/GS-`` start at 8.0."""
        from rebrew.init import _refresh_agents
        from rebrew.init_profiles import profile_defaults

        config = tmp_path / "rebrew-project.toml"
        msvc_profiles = sorted(p for p in profile_defaults() if p.startswith("msvc"))
        # Non-vacuity: with no msvc profile the loop never rendered an
        # AGENTS.md and every assert below was skipped.
        assert msvc_profiles, "no msvc profiles; AGENTS.md language check would be vacuous"
        for profile in msvc_profiles:
            config.write_text(
                f'[compiler]\nprofile = "{profile}"\n[targets."main"]\nbinary = "original/a.exe"\n'
            )
            _refresh_agents(tmp_path, config, json_output=False)
            text = (tmp_path / "AGENTS.md").read_text(encoding="utf-8")
            assert "- **Language**: C89." in text, profile
            assert "C99" not in text, profile
            if profile.startswith(
                ("msvc-7.", "msvc-6.", "msvc-5.", "msvc-4.", "msvc-2.", "msvc-1.")
            ):
                assert "/fp:" not in text and "/GS-" not in text, profile
            else:
                assert "/fp:" in text and "/GS-" in text, profile

    @pytest.mark.parametrize("block", [MSVC_CONSTRAINTS, MSVC7_CONSTRAINTS])
    def test_msvc_blocks_execute_in_the_pinned_image(self, block: str) -> None:
        """The only line naming wine is the pinned-image line that rules it out."""
        execution = (
            "- **Execution**: CL.EXE/LINK.EXE use the pinned toolchain image via the configured "
            "docker, podman or experimental unshare backend; no host wine/wibo fallback"
        )
        assert [line for line in block.splitlines() if "wine" in line] == [execution]


# ---------------------------------------------------------------------------
# main() -- filesystem tests
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def mock_download_wibo(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent tests from hitting GitHub API rate limits."""
    monkeypatch.setattr("rebrew.wibo.download_wibo", lambda *args, **kwargs: "v1.2.3")


class TestBinaryStemTarget:
    """The wizard's target-name default is derived from the binary name."""

    def test_ascii_stem_is_kept(self) -> None:
        from rebrew.init import _binary_stem_target

        assert _binary_stem_target("mini_pe.exe") == "mini_pe"
        assert _binary_stem_target("CAVE.EXE") == "cave"

    def test_accents_keep_their_base_letter(self) -> None:
        from rebrew.init import _binary_stem_target

        assert _binary_stem_target("Café.exe") == "cafe"
        assert _binary_stem_target("Über.exe") == "uber"
        assert _binary_stem_target("straße.exe") == "strasse"

    def test_non_latin_stem_defers_to_the_caller_default(self) -> None:
        from rebrew.init import _binary_stem_target

        assert _binary_stem_target("日本語.exe") is None


class TestInit:
    """Tests for the main() function using tmp_path."""

    def test_target_name_is_normalized_before_scaffolding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The validated NFC spelling names the config, directories and JSON."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="Cafe\u0301",
            binary_name="game.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=True,
            write_completion_scripts=False,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["target"] == "Café"
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'default_target = "Café"' in content
        assert (tmp_path / "src" / "Café").is_dir()
        assert (tmp_path / "bin" / "Café").is_dir()
        assert not (tmp_path / "src" / "Cafe\u0301").exists()

    @pytest.mark.skipif(not hasattr(os, "setxattr"), reason="Extended attributes unavailable")
    def test_principles_does_not_inherit_packaged_xattrs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Package security labels must not follow scaffolds onto shared volumes."""
        source = tmp_path / "packaged-principles.md"
        source.write_text("Project principles\n")
        source.chmod(0o640)
        os.setxattr(source, "user.rebrew_test", b"package-only")
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.setattr("rebrew.init._PRINCIPLES_SRC", source)
        monkeypatch.chdir(project)
        main(
            target_name="server",
            binary_name="server.dll",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        destination = project / "PRINCIPLES.md"
        assert destination.read_bytes() == source.read_bytes()
        assert destination.stat().st_mode & 0o777 == 0o640
        assert "user.rebrew_test" not in os.listxattr(destination)

    def test_help_advertises_toolchain_not_compiler_flag(self) -> None:
        """Shipped --help must name the real --toolchain option.

        The flag was renamed from --compiler; stale epilog examples made
        ``rebrew init --compiler …`` fail with ``No such option``.
        """
        from typer.testing import CliRunner

        from rebrew.init import app

        result = CliRunner().invoke(app, ["--help"])
        assert result.exit_code == 0, result.output
        assert "--toolchain" in result.output
        # --guess-compiler is a different, still-valid flag; strip it before
        # checking that the old --compiler spelling is gone from examples.
        scrubbed = result.output.replace("--guess-compiler", "")
        assert "--compiler" not in scrubbed

    def test_creates_rebrew_toml(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() creates rebrew-project.toml in cwd."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="server.dll",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        toml_path = tmp_path / "rebrew-project.toml"
        assert toml_path.exists()
        content = toml_path.read_text()
        assert "server" in content
        assert "server.dll" in content

    def test_quote_and_backslash_names_write_a_loadable_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Directory and binary names reach the TOML escaped; a quote in the
        target name is refused, since the target becomes a path component
        (``src/<target>/``) that Windows cannot name."""
        import tomllib

        from rebrew.cli import CommandExit
        from rebrew.config import load_config

        for dirname in ('a"b', 'c\\d"'):
            project = tmp_path / dirname
            project.mkdir()
            monkeypatch.chdir(project)
            with pytest.raises(CommandExit) as caught:
                main(
                    target_name='t"q',
                    binary_name='x"y.exe',
                    compiler_profile="msvc-6.0",
                    install_wibo=False,
                    json_output=False,
                    write_completion_scripts=False,
                )
            assert caught.value.exit_code == 2
            assert not (project / "rebrew-project.toml").exists()
            main(
                target_name="main",
                binary_name='x"y.exe',
                compiler_profile="msvc-6.0",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )
            data = tomllib.loads((project / "rebrew-project.toml").read_text(encoding="utf-8"))
            assert data["project"]["name"] == dirname
            assert data["targets"]["main"]["binary"] == 'original/x"y.exe'
        cfg = load_config(tmp_path / 'a"b')
        assert cfg.target_name == "main"
        assert cfg.target_binary == tmp_path / 'a"b' / "original" / 'x"y.exe'
        assert cfg.reversed_dir == tmp_path / 'a"b' / "src" / "main"

    def test_project_root_with_a_backslash_loads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """On POSIX a backslash is an ordinary name character in the root."""
        from rebrew.config import load_config

        project = tmp_path / "c\\d"
        project.mkdir()
        monkeypatch.chdir(project)
        main(
            target_name="main",
            binary_name="game.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        cfg = load_config(project)
        assert cfg.root == project
        assert cfg.reversed_dir == project / "src" / "main"
        assert cfg.shared_dir == project / "src" / "shared"

    def test_target_without_a_module_writes_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A target name that derives no module is refused before any write."""
        monkeypatch.chdir(tmp_path)
        with pytest.raises(Exit):
            main(
                target_name="日本",
                binary_name="game.exe",
                compiler_profile="msvc-6.0",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )
        assert list(tmp_path.iterdir()) == []

    def test_failed_init_reruns_to_completion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A step failing after the scaffold leaves no TOML, so rerunning init
        finishes instead of refusing with "already exists"."""
        master = tmp_path / "master"
        master.mkdir()
        monkeypatch.chdir(tmp_path)
        kwargs: dict[str, Any] = {
            "target_name": "server",
            "binary_name": "server.dll",
            "compiler_profile": "msvc-6.0",
            "install_wibo": False,
            "json_output": False,
            "write_completion_scripts": False,
        }
        with pytest.raises(Exit):
            main(**kwargs, toolchain_dir=master)
        assert (tmp_path / "AGENTS.md").exists()
        assert not (tmp_path / "rebrew-project.toml").exists()

        main(**kwargs)
        assert 'profile = "msvc-6.0"' in (tmp_path / "rebrew-project.toml").read_text()

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() --dry-run previews without touching the disk."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="server.dll",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
            dry_run=True,
        )
        assert not (tmp_path / "rebrew-project.toml").exists()
        assert not (tmp_path / "AGENTS.md").exists()
        assert not (tmp_path / ".gitignore").exists()

    def test_preserves_existing_gitignore(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ignore = tmp_path / ".gitignore"
        ignore.write_bytes(b"/local-only/\r\n")
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="server.dll",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        assert ignore.read_bytes() == b"/local-only/\r\n"

    @pytest.mark.parametrize(
        "compiler_profile",
        [
            pytest.param(
                "msvc-6.0",
                id="msvc-6.0-even-with-vendored-toolchain-layout-on-disk",
            ),
            pytest.param("msvc-7.0", id="msvc-7.0"),
        ],
    )
    def test_docker_backed_toolchain_resolves_available_toolchain(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compiler_profile: str
    ) -> None:
        """Docker-backed profiles write a docker-native config (empty host
        command; the image is the compiler), no stale wine path."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="server.dll",
            compiler_profile=compiler_profile,
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert f'profile = "{compiler_profile}"' in content
        assert 'command = ""' in content
        assert 'runner = ""' in content
        # no host wine invocation in the active [compiler] block
        assert not any(
            line.strip().startswith(("command", "runner")) and "wine" in line
            for line in content.splitlines()
        )

    def test_creates_agents_md(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() creates AGENTS.md."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="prog.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        agents_path = tmp_path / "AGENTS.md"
        assert agents_path.exists()
        content = agents_path.read_text()
        assert "prog.exe" in content
        assert "rebrew test 0x<VA> --json" in content
        assert "rebrew test src/main/<func>.c" not in content
        assert "released Rebrew packages" in content
        assert "explicit tooling-development opt-in" in content
        assert "Use editable project dependencies" not in content

    def test_creates_directories(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() creates original/, src/<target>/, bin/<target>/."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="game",
            binary_name="game.exe",
            compiler_profile="gcc-14.2.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        assert (tmp_path / "original").is_dir()
        assert (tmp_path / "src" / "game").is_dir()
        assert (tmp_path / "bin" / "game").is_dir()

    def test_creates_no_function_list(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """main() creates no functions.txt; discovery writes function_structure.json."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="clang-18.1.8",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        assert not (tmp_path / "src" / "t" / "functions.txt").exists()
        # Sole negative check passes if main() created nothing at all:
        # pin the scaffold init is supposed to create.
        assert (tmp_path / "rebrew-project.toml").exists()
        assert (tmp_path / "src" / "t").is_dir()

    def test_binary_original_prefix_stripped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--binary original/bench.exe must not produce original/original/bench.exe."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="original/bench.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'binary = "original/bench.exe"' in content
        assert "original/original/" not in content

    def test_binary_original_prefix_backslash_stripped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        main(
            target_name="server",
            binary_name="original\\bench.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'binary = "original/bench.exe"' in content

    def test_link_tools_from_creates_symlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--link-tools-from symlinks toolchain/msvc/6.0-win32 to the master directory."""
        master = tmp_path / "master"
        (master / "msvc" / "6.0-win32").mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
            toolchain_dir=master,
        )
        link = tmp_path / "toolchain" / "msvc" / "6.0-win32"
        assert link.is_symlink()
        assert link.resolve() == (master / "msvc" / "6.0-win32").resolve()

    def test_link_tools_from_mirror_only_master(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--link-tools-from must accept a master dir that only has the
        compile-only mirror (no msvc-6.0-win32 master): link toolchain/msvc/6.0-sp6-win32."""
        master = tmp_path / "master"
        # Canonical layout: the actual toolchain nests under source/.
        (master / "msvc" / "6.0-sp6-win32" / "source").mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
            toolchain_dir=master,
        )
        link = tmp_path / "toolchain" / "msvc" / "6.0-sp6-win32"
        assert link.is_symlink()
        assert link.resolve() == (master / "msvc" / "6.0-sp6-win32").resolve()
        # The generated command must reference the linked mirror.
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert "wine toolchain/msvc/6.0-sp6-win32/source/Bin/CL.EXE" in content

    def test_link_tools_from_missing_toolchain_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A master dir without the profile's toolchain is a hard error."""
        master = tmp_path / "master"
        master.mkdir()
        monkeypatch.chdir(tmp_path)
        with pytest.raises(Exit):
            main(
                target_name="t",
                binary_name="t.exe",
                compiler_profile="msvc-6.0",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
                toolchain_dir=master,
            )

    def test_link_tools_from_no_symlink_support_fails_loud(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A filesystem without symlink(2) names the constraint, not a traceback."""
        master = tmp_path / "master"
        (master / "msvc" / "6.0-win32").mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            Path,
            "symlink_to",
            lambda self, target, target_is_directory=False: (_ for _ in ()).throw(
                OSError(95, "Operation not supported")
            ),
        )
        with pytest.raises(Exit) as exc:
            main(
                target_name="t",
                binary_name="t.exe",
                compiler_profile="msvc-6.0",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
                toolchain_dir=master,
            )
        assert exc.value.exit_code != 0
        assert not (tmp_path / "rebrew-project.toml").exists()

    def test_link_tools_from_path_profiles_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """PATH-based profiles (mingw-16.2.0) have nothing to link, no error."""
        master = tmp_path / "master"
        master.mkdir()
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="mingw-16.2.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
            toolchain_dir=master,
        )
        assert not (tmp_path / "tools").exists()

    def test_idempotency_guard(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() refuses only a foreign/unparseable rebrew-project.toml."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text("existing", encoding="utf-8")
        with pytest.raises(Exit):
            main(
                target_name="t",
                binary_name="t.exe",
                compiler_profile="msvc-6.0",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )

    def test_rerun_is_noop_success(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A second init in an initialized directory converges: exit 0, no rewrite."""
        monkeypatch.chdir(tmp_path)
        kwargs: dict[str, Any] = {
            "target_name": "t",
            "binary_name": "t.exe",
            "compiler_profile": "msvc-6.0",
            "install_wibo": False,
            "json_output": False,
            "write_completion_scripts": False,
        }
        main(**kwargs)
        toml_before = (tmp_path / "rebrew-project.toml").read_bytes()
        main(**kwargs)  # rerun must not raise
        assert (tmp_path / "rebrew-project.toml").read_bytes() == toml_before


class TestInitRerun:
    """A rerun converges only when the project already has what was asked."""

    _FIRST = ("--no-wizard", "--target", "server", "--binary", "server.exe")

    @staticmethod
    def _init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.init import app

        monkeypatch.chdir(tmp_path)
        return CliRunner().invoke(app, [*args, "--json"])

    def test_same_request_reports_the_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cli_json import cli_payload

        first = self._init(tmp_path, monkeypatch, *self._FIRST, "--toolchain", "msvc-7.1")
        assert first.exit_code == 0, first.output
        toml_before = (tmp_path / "rebrew-project.toml").read_bytes()
        rerun = self._init(tmp_path, monkeypatch, *self._FIRST, "--toolchain", "msvc-7.1")
        assert rerun.exit_code == 0, rerun.output
        assert cli_payload(rerun) == {
            "already_initialized": True,
            "path": str(tmp_path / "rebrew-project.toml"),
            "target": "server",
            "binary": "original/server.exe",
            "toolchain": "msvc-7.1",
        }
        assert (tmp_path / "rebrew-project.toml").read_bytes() == toml_before

    @pytest.mark.parametrize(
        ("change", "named"),
        [
            (("--target", "client", "--binary", "client.exe"), "target 'client'"),
            (("--target", "server", "--binary", "client.exe"), "binary 'original/client.exe'"),
            (("--target", "server", "--toolchain", "msvc-6.0"), "toolchain 'msvc-6.0'"),
        ],
    )
    def test_different_request_is_refused(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        change: tuple[str, ...],
        named: str,
    ) -> None:
        from cli_json import cli_payload

        first = self._init(tmp_path, monkeypatch, *self._FIRST, "--toolchain", "msvc-7.1")
        assert first.exit_code == 0, first.output
        toml_before = (tmp_path / "rebrew-project.toml").read_bytes()
        args = dict(zip(self._FIRST[1::2], self._FIRST[2::2], strict=True))
        args.update(zip(change[::2], change[1::2], strict=True))
        args.setdefault("--toolchain", "msvc-7.1")
        rerun = self._init(
            tmp_path, monkeypatch, "--no-wizard", *[w for pair in args.items() for w in pair]
        )
        assert rerun.exit_code == 2, rerun.output
        message = cli_payload(rerun)["error"]
        assert "already exists" in message
        assert named in message
        assert (tmp_path / "rebrew-project.toml").read_bytes() == toml_before

    def test_unknown_compiler_profile(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """main() exits with code 1 for unknown compiler profile."""
        monkeypatch.chdir(tmp_path)
        with pytest.raises(Exit):
            main(
                target_name="t",
                binary_name="t.exe",
                compiler_profile="borland",
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )

    def test_msvc7_uses_msvc7_constraints(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """msvc-7.0 profile generates AGENTS.md with the 7.x C89 constraints."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-7.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        agents = (tmp_path / "AGENTS.md").read_text()
        assert "which has no off switch" in agents and "C99" not in agents

    def test_gcc_uses_gcc_constraints(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """gcc profile generates AGENTS.md with ELF constraints."""
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="gcc-14.2.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        agents = (tmp_path / "AGENTS.md").read_text()
        assert "ELF" in agents

    @pytest.mark.parametrize("profile", ["borland-5.0", "borland-5.6"])
    def test_borland_uses_its_c_dialect_and_object_format(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
    ) -> None:
        monkeypatch.chdir(tmp_path)
        main(
            target_name="corsairs",
            binary_name="corsairs.exe",
            compiler_profile=profile,
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        agents = (tmp_path / "AGENTS.md").read_text()
        assert "- **Language**: C89." in agents
        assert "Borland OMF objects" in agents
        assert "Borland flag dialect" in agents
        assert "pinned Borland toolchain image" in agents
        assert "C99" not in agents
        assert "ELF format" not in agents
        assert "no leading underscore on Linux" not in agents


# ---------------------------------------------------------------------------
# Compiler-family mismatch warnings
# ---------------------------------------------------------------------------


class TestFamilyMismatchWarning:
    """init warns when a high-confidence compiler-family detection
    contradicts the chosen profile (Zig/MinGW binary + msvc-6.0)."""

    def _tc(self, family: str, confidence: str = "high", hint: str = "") -> ToolchainInfo:
        return ToolchainInfo(family=family, confidence=confidence, version_hint=hint)

    def test_mismatch_warns(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.init import warn_profile_family_mismatch

        warn_profile_family_mismatch("msvc-6.0", self._tc("zig", hint="Zig/LLVM 20.1"))
        out = capsys.readouterr()
        assert "looks like Zig/LLVM 20.1 (high confidence)" in out.err
        assert "mingw-16.2.0" in out.err  # suggests the counterpart profile
        assert "--toolchain" in out.err
        assert "--compiler" not in out.err

    def test_gcc_on_elf_names_a_linux_profile(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.init import warn_profile_family_mismatch

        info = ToolchainInfo(family="gcc", confidence="high", arch="x86_64", format="elf")
        for profile in ("msvc-6.0", "mingw-16.2.0"):
            warn_profile_family_mismatch(profile, info)
            assert "use --toolchain gcc-14.2.0;" in " ".join(capsys.readouterr().err.split())
        warn_profile_family_mismatch("msvc-6.0", replace(info, arch="arm32"))
        err = capsys.readouterr().err
        assert "looks like GCC" in err
        assert "--toolchain" not in err

    @pytest.mark.parametrize(
        ("family", "hint", "profile"),
        [
            ("gcc", "GCC 12.2.0", "gcc-12.3.0"),
            ("clang", "Clang 16.0.6", "clang-16.0.4"),
            ("clang", "Clang 14.0.0", "clang-18.1.8"),
        ],
    )
    def test_the_advice_is_the_profile_that_a_guess_selects(
        self, capsys: pytest.CaptureFixture[str], family: str, hint: str, profile: str
    ) -> None:
        """Clang on ELF was sent to the MinGW profile, which cannot build an ELF file."""
        from rebrew.init import warn_profile_family_mismatch

        info = replace(self._tc(family, hint=hint), arch="x86_64", format="elf")
        warn_profile_family_mismatch("msvc-6.0", info)
        assert f"use --toolchain {profile};" in " ".join(capsys.readouterr().err.split())
        warn_profile_family_mismatch("msvc-6.0", self._tc("clang"))  # not an ELF file
        assert "--toolchain mingw-16.2.0" in " ".join(capsys.readouterr().err.split())

    def test_matching_family_silent(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.init import warn_profile_family_mismatch

        warn_profile_family_mismatch("mingw-16.2.0", self._tc("mingw"))
        warn_profile_family_mismatch("msvc-6.0", self._tc("msvc"))
        # Exact silence: "looks like" not in err passes if a wrong warning
        # (e.g. a different phrasing) is emitted for a matching family.
        assert capsys.readouterr().err == ""

    def test_low_confidence_silent(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.init import warn_profile_family_mismatch

        warn_profile_family_mismatch("msvc-6.0", self._tc("zig", confidence="low"))
        assert capsys.readouterr().err == ""

    def test_unknown_family_silent(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.init import warn_profile_family_mismatch

        warn_profile_family_mismatch("msvc-6.0", self._tc("unknown"))
        assert capsys.readouterr().err == ""


class TestInitTemplate:
    def test_defaults_match_the_config_loader(self) -> None:
        """The budgets init writes are the ones the loader falls back to.

        A hardcoded literal in the template drifts from the constant the
        loader defaults to, and the drift is invisible: every command works,
        the project just runs at a parallelism and compile timeout nobody
        chose.
        """
        import tomllib

        from rebrew.init_profiles import DEFAULT_REBREW_TOML

        rendered = DEFAULT_REBREW_TOML.format(
            project_name="p",
            target_name="t",
            binary_name="t.dll",
            module="T",
            compiler_profile="msvc-6.0",
            compiler_command="",
            compiler_includes="inc",
            compiler_libs="lib",
            cflags="/O2 /Gd",
            base_cflags="/nologo /c /MT",
            default_jobs=DEFAULT_PROJECT_JOBS,
            compile_timeout=DEFAULT_COMPILE_TIMEOUT,
        )
        parsed = tomllib.loads(rendered)
        assert parsed["project"]["jobs"] == DEFAULT_PROJECT_JOBS
        assert parsed["compiler"]["timeout"] == DEFAULT_COMPILE_TIMEOUT

    def test_every_key_the_loader_knows(self, tmp_path: Path) -> None:
        """No key the template demonstrates, commented or not, is a dead one.

        The template is the first rebrew-project.toml a user ever sees, and its
        commented lines are the ones they uncomment, so a key it shows under a
        table the loader does not read is a misconfiguration they copy
        verbatim: every run then warns, and a rewriter drops the block.
        `[compiler.profiles.*]` shipped exactly that, named in the template
        and rejected by the loader.  Both halves are checked, because the
        commented half is the one a copy-paste reaches.
        """
        import re
        import warnings

        from rebrew.config import ConfigWarning, load_config

        rendered = DEFAULT_REBREW_TOML.format(
            project_name="p",
            target_name="t",
            binary_name="t.dll",
            module="T",
            compiler_profile="msvc-6.0",
            compiler_command="",
            compiler_includes="inc",
            compiler_libs="lib",
            cflags="/O2 /Gd",
            base_cflags="/nologo /c /MT",
            default_jobs=DEFAULT_PROJECT_JOBS,
            compile_timeout=DEFAULT_COMPILE_TIMEOUT,
        )
        # The same substitutions init applies before writing the file, so the
        # loader sees a document a user would get.
        for placeholder, value in (
            ("__COMPILER_RUNNER__", ""),
            ("__TARGET_FORMAT__", "pe"),
            ("__TARGET_ARCH__", "x86_32"),
        ):
            rendered = rendered.replace(placeholder, value)
        # A commented table header or key assignment is TOML a user can turn
        # on by deleting the '#'. Prose comments are left alone: the loader
        # never sees them either way, and a prose line that happens to open
        # with a bracket is not a table.
        uncommented = "\n".join(
            re.sub(r"^#\s*(\[[^\[\]]+\]\s*$|[\w.]+\s*=.*)$", r"\1", line)
            for line in rendered.splitlines()
        )
        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "t.dll").write_bytes(b"MZ")
        for text in (rendered, uncommented):
            (tmp_path / "rebrew-project.toml").write_text(text, encoding="utf-8")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ConfigWarning)
                load_config(tmp_path)
            assert [str(w.message) for w in caught if "unrecognized" in str(w.message)] == []


class TestInitAgentSkills:
    def test_agents_md_has_skills_section(self) -> None:
        from rebrew.init import _AGENTS_MD_TEMPLATE

        template = _AGENTS_MD_TEMPLATE.read_text(encoding="utf-8")
        assert "## Agent Skills" in template

    def test_packaged_skill_files_build_outside_lock(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Cold-fill reads must not run under ``_PACKAGED_SKILL_CACHE_LOCK``.

        The memo used to read every packaged skill file while holding that
        lock. Concurrent lint scaffold checks that share the memo must still
        get a coherent copy with the build outside it.
        """
        import rebrew.init_skills as init_mod

        monkeypatch.setattr(init_mod, "_PACKAGED_SKILL_CACHE", None)
        held_during_read: list[bool] = []
        real_read = Path.read_bytes

        def _read(self: Path) -> bytes:
            if init_mod._PACKAGED_SKILL_CACHE is None:
                held_during_read.append(init_mod._PACKAGED_SKILL_CACHE_LOCK.locked())
            return real_read(self)

        monkeypatch.setattr(Path, "read_bytes", _read)
        files = init_mod._packaged_skill_files()
        assert files
        assert held_during_read
        assert not any(held_during_read)
        # Warm hit still isolates a copy.
        again = init_mod._packaged_skill_files()
        assert again == files
        assert again is not files

    def test_agents_md_lists_every_packaged_skill(self) -> None:
        from rebrew.init import _AGENTS_MD_TEMPLATE
        from rebrew.init_skills import AGENT_SKILLS_SRC as _AGENT_SKILLS_SRC

        template = _AGENTS_MD_TEMPLATE.read_text(encoding="utf-8")
        table = template.split("## Agent Skills", 1)[1]
        skills = sorted(d.name for d in _AGENT_SKILLS_SRC.iterdir() if d.is_dir())
        # Non-vacuity: an empty/strip-moved skills tree would pass the
        # loop checking nothing (and ``split(...)[1]`` would IndexError
        # if the heading vanished, but an empty dir would not).
        assert skills, f"no packaged skills under {_AGENT_SKILLS_SRC}"
        for skill in skills:
            assert f"`{skill}`" in table, f"{skill} ships but the AGENTS.md table omits it"

    def test_copies_agent_skills(self, tmp_path: Path) -> None:
        from rebrew.init import _copy_agent_skills

        _copy_agent_skills(tmp_path, "server.dll")
        skills_dir = tmp_path / ".agents" / "skills"
        assert skills_dir.is_dir()
        subdirs = sorted(d.name for d in skills_dir.iterdir() if d.is_dir())
        from rebrew.init_skills import AGENT_SKILLS_SRC as _AGENT_SKILLS_SRC

        expected = sorted(d.name for d in _AGENT_SKILLS_SRC.iterdir() if d.is_dir())
        # >=5 passes if one skill stops copying but a stray dir appears;
        # the copy must mirror the source tree exactly.
        assert subdirs == expected
        # Non-vacuity: the rglob below checks ``<target>`` substitution in
        # every rendered file; with no files it passed checking nothing.
        # (The subdir loop above is already pinned by ``subdirs == expected``.)
        md_files = list(skills_dir.rglob("*.md"))
        assert md_files, "no skill markdown files were rendered"
        for subdir in skills_dir.iterdir():
            if subdir.is_dir():
                assert (subdir / "SKILL.md").exists(), subdir
        for md_file in md_files:
            content = md_file.read_text(encoding="utf-8")
            assert "<target>" not in content

    def test_copies_idempotent(self, tmp_path: Path) -> None:
        """Re-running init must rewrite the same bytes, not append or duplicate."""
        from rebrew.init import _copy_agent_skills

        _copy_agent_skills(tmp_path, "test")
        skills = tmp_path / ".agents" / "skills"
        first = {
            p.relative_to(skills).as_posix(): p.read_bytes()
            for p in skills.rglob("*")
            if p.is_file()
        }
        assert first, "no skill files were rendered"
        _copy_agent_skills(tmp_path, "test")
        second = {
            p.relative_to(skills).as_posix(): p.read_bytes()
            for p in skills.rglob("*")
            if p.is_file()
        }
        assert second == first

    def test_copies_leaves_untouched_files_alone(self, tmp_path: Path) -> None:
        """A byte-equal re-run must not rewrite the tree: bumping every mtime
        would report a regeneration that did not happen to anything watching
        the scaffold for changes."""
        import os

        from rebrew.init import _copy_agent_skills

        _copy_agent_skills(tmp_path, "test")
        skills = tmp_path / ".agents" / "skills"
        before = {
            p.relative_to(skills).as_posix(): p.stat().st_mtime_ns
            for p in skills.rglob("*")
            if p.is_file()
        }
        assert before, "no skill files were rendered"
        os.utime(next(skills.rglob("SKILL.md")), (0, 0))
        before = {
            p.relative_to(skills).as_posix(): p.stat().st_mtime_ns
            for p in skills.rglob("*")
            if p.is_file()
        }
        _copy_agent_skills(tmp_path, "test")
        after = {
            p.relative_to(skills).as_posix(): p.stat().st_mtime_ns
            for p in skills.rglob("*")
            if p.is_file()
        }
        assert after == before

    def test_skips_traversing_skill_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Hostile overlay keys with ``..`` must not write outside ``.agents/skills``."""
        from rebrew import init as init_mod

        outside = tmp_path / "outside.txt"
        monkeypatch.setattr(
            init_mod,
            "agent_skill_files",
            lambda _target: {"../outside.txt": b"pwned"},
        )
        init_mod._copy_agent_skills(tmp_path, "server.dll")
        assert not outside.exists()
        assert list((tmp_path / ".agents" / "skills").rglob("*")) == []

    def test_user_skill_symlinks_are_not_followed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REBREW_SKILLS_DIR symlinks must not copy host file contents into the project."""
        from rebrew import init as init_mod
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        secret = tmp_path / "secret.txt"
        secret.write_text("top-secret-host-bytes\n", encoding="utf-8")

        overlay = tmp_path / "overlay"
        skill = overlay / "leaky-skill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            "---\nname: leaky-skill\ndescription: test\n---\n# leaky\n",
            encoding="utf-8",
        )
        (skill / "leaked.txt").symlink_to(secret)

        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(overlay))
        files = init_mod.agent_skill_files("server.dll")
        leaked_keys = [k for k in files if "leaked" in k or "secret" in k]
        assert leaked_keys == []
        assert not any(b"top-secret-host-bytes" in data for data in files.values())


def test_iter_skill_tree_files_warns_on_unresolvable_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An entry whose resolve() fails is warned, not silently dropped."""
    import logging

    from rebrew import init_skills as init_mod

    root = tmp_path / "skill"
    root.mkdir()
    (root / "SKILL.md").write_text("# s\n", encoding="utf-8")
    bad = root / "bad.md"
    bad.write_text("# bad\n", encoding="utf-8")
    real_resolve = Path.resolve

    def flaky_resolve(self: Path, *args: object, **kwargs: object) -> Path:
        if self == bad:
            raise OSError("cannot resolve")
        return real_resolve(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "resolve", flaky_resolve)
    with caplog.at_level(logging.WARNING, logger="rebrew.init_skills"):
        found = init_mod._iter_skill_tree_files(root)
    assert bad not in found
    assert (root / "SKILL.md") in found
    assert "skipping unreadable skill file" in caplog.text


class TestInitCompletions:
    """rebrew init --write-completions writes bash/zsh/fish scripts."""

    def test_writes_all_three_scripts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=True,
        )
        bash = tmp_path / "completions" / "rebrew.bash"
        zsh = tmp_path / "completions" / "rebrew.zsh"
        fish = tmp_path / "completions" / "rebrew.fish"
        assert bash.is_file()
        assert zsh.is_file()
        assert fish.is_file()
        bash_text = bash.read_text(encoding="utf-8")
        assert "_rebrew_completion" in bash_text
        assert "_REBREW_COMPLETE" in bash_text
        # Typer's completion entry point parses the instruction shell-last
        # ("complete_bash"); upstream click's "bash_complete" fails there
        # with "Shell complete not supported".
        assert "complete_bash" in bash_text
        assert "bash_complete" not in bash_text
        assert "complete_zsh" in zsh.read_text(encoding="utf-8")
        assert "complete_fish" in fish.read_text(encoding="utf-8")
        assert "#compdef rebrew" in zsh.read_text(encoding="utf-8")
        assert "--command rebrew" in fish.read_text(encoding="utf-8")

    def test_failed_completion_render_leaves_rerunnable_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A completion-render failure must not strand a half-built project.

        rebrew-project.toml is the "already initialized" guard, so a step that
        fails after it is written leaves a directory init can never finish: the
        rerun refuses with "already exists". Completions are written ahead of
        the guard for exactly that reason.
        """
        import rebrew.init as init_mod

        real_write = init_mod._write_completion_scripts

        def boom(project_root: Path) -> list[Path]:
            raise OSError("completion render failed")

        monkeypatch.chdir(tmp_path)
        kwargs: dict[str, Any] = {
            "target_name": "t",
            "binary_name": "t.exe",
            "compiler_profile": "msvc-6.0",
            "install_wibo": False,
            "json_output": False,
            "write_completion_scripts": True,
        }
        monkeypatch.setattr(init_mod, "_write_completion_scripts", boom)
        with pytest.raises(OSError):
            main(**kwargs)
        assert not (tmp_path / "rebrew-project.toml").exists()

        monkeypatch.setattr(init_mod, "_write_completion_scripts", real_write)
        main(**kwargs)
        assert (tmp_path / "rebrew-project.toml").is_file()
        assert (tmp_path / "completions" / "rebrew.bash").is_file()

    def test_no_completions_without_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        assert not (tmp_path / "completions").exists()

    def test_scripts_deterministic(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=True,
        )
        first = (tmp_path / "completions" / "rebrew.bash").read_bytes()
        other = tmp_path / "other"
        other.mkdir()
        from rebrew.init import _write_completion_scripts

        _write_completion_scripts(other)
        assert (other / "completions" / "rebrew.bash").read_bytes() == first
        assert (other / "completions" / "rebrew.zsh").read_bytes() == (
            tmp_path / "completions" / "rebrew.zsh"
        ).read_bytes()

    def test_json_reports_completions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json

        monkeypatch.chdir(tmp_path)
        main(
            target_name="t",
            binary_name="t.exe",
            compiler_profile="msvc-6.0",
            install_wibo=False,
            json_output=True,
            write_completion_scripts=True,
        )
        payload = json.loads(capsys.readouterr().out)
        assert len(payload["completions"]) == 3
        assert all("completions" in p for p in payload["completions"])

    def test_cli_flag_wires_write_completion_scripts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--write-completions through the typer app writes the scripts."""
        from typer.testing import CliRunner

        from rebrew.init import app

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--write-completions"])
        assert result.exit_code == 0
        assert (tmp_path / "completions" / "rebrew.bash").is_file()
        assert (tmp_path / "completions" / "rebrew.zsh").is_file()
        assert (tmp_path / "completions" / "rebrew.fish").is_file()


class TestWizardPromptOrder:
    """Every wizard question is asked before the settings summary, and the
    summary shows the completion choice the user is about to confirm."""

    def _run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], str]:
        from rebrew import init as init_mod

        order: list[str] = []
        printed: list[str] = []

        def ask(prompt: str = "", **kwargs: Any) -> str:
            order.append(prompt)
            if "Completion" in prompt:
                return "y"
            if "Binary path or name" in prompt:
                return "app.exe"
            return str(kwargs.get("default", ""))

        def confirm(prompt: str = "", **kwargs: Any) -> bool:
            order.append(prompt)
            return True

        real_print = init_mod.console.print
        monkeypatch.setattr(init_mod.Confirm, "ask", staticmethod(confirm))
        monkeypatch.setattr(init_mod.Prompt, "ask", staticmethod(ask))

        def capture(*args: Any, **kwargs: Any) -> None:
            with init_mod.console.capture() as shown:
                real_print(*args, **kwargs)
            if "Project settings" in shown.get() or "Shell completions" in shown.get():
                printed.append(shown.get())

        monkeypatch.setattr(init_mod.console, "print", capture)
        monkeypatch.setattr(init_mod, "_wizard_param_explicit", lambda ctx, name: False)
        init_mod._run_wizard(SimpleNamespace(), tmp_path, "main", "program.exe", "msvc-6.0", False)
        return order, "\n".join(printed)

    def test_completions_asked_before_confirmation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        order, summary = self._run(tmp_path, monkeypatch)
        completions = order.index("Write shell completion scripts into completions/?")
        confirm = order.index("Create project with these settings?")
        assert completions < confirm
        assert "completions/ (bash, zsh, fish)" in summary

    def test_completion_declined_says_no(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import init as init_mod

        monkeypatch.setattr(
            init_mod.Confirm,
            "ask",
            staticmethod(lambda prompt="", **kw: "completion" not in prompt),
        )
        monkeypatch.setattr(
            init_mod.Prompt,
            "ask",
            staticmethod(lambda prompt="", **kw: str(kw.get("default", ""))),
        )
        monkeypatch.setattr(init_mod, "_wizard_param_explicit", lambda ctx, name: False)
        result = init_mod._run_wizard(
            SimpleNamespace(), tmp_path, "main", "program.exe", "msvc-6.0", False
        )
        assert result[3] is False

    def test_binary_prompt_defaults_to_the_listed_choice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import init as init_mod

        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "app.exe").write_bytes(b"MZ")
        asked: dict[str, Any] = {}

        def ask(prompt: str = "", **kwargs: Any) -> str:
            asked.update(kwargs)
            return str(kwargs.get("default", ""))

        monkeypatch.setattr(init_mod.Prompt, "ask", staticmethod(ask))
        assert init_mod._prompt_binary(tmp_path, "program.exe") == "app.exe"
        assert asked["default"] == "1"

    def test_binary_prompt_defaults_to_listed_preset(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Enter keeps the preset when it is listed, not silently switch to #1."""
        from rebrew import init as init_mod

        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "app.exe").write_bytes(b"MZ")
        (tmp_path / "original" / "zzz.exe").write_bytes(b"MZ")
        asked: dict[str, Any] = {}

        def ask(prompt: str = "", **kwargs: Any) -> str:
            asked.update(kwargs)
            return str(kwargs.get("default", ""))

        monkeypatch.setattr(init_mod.Prompt, "ask", staticmethod(ask))
        assert init_mod._prompt_binary(tmp_path, "zzz.exe") == "zzz.exe"
        assert asked["default"] == "2"


class TestBinaryFormatDetection:
    """rebrew init auto-detects format/arch from a binary already in
    original/ instead of hardcoding the profile's pe/x86_32 defaults."""

    def test_detects_pe(self) -> None:
        from rebrew.init import _detect_binary_format

        pe = Path(__file__).resolve().parent / "fixtures" / "mini_pe.exe"
        assert _detect_binary_format(pe) == ("pe", "x86_32")

    def test_detects_ne(self) -> None:
        from rebrew.init import _detect_binary_format

        ne = Path(__file__).resolve().parent / "fixtures" / "mini_ne.exe"
        if not ne.exists():
            # build a minimal NE fixture on the fly (MZ stub + NE header)
            data = bytearray(0x140)
            data[0:2] = b"MZ"
            data[0x3C:0x40] = (0x100).to_bytes(4, "little")
            data[0x100:0x102] = b"NE"
            ne.write_bytes(bytes(data))
        assert _detect_binary_format(ne) == ("ne", "x86_16")

    def test_missing_binary_returns_none(self, tmp_path: Path) -> None:
        from rebrew.init import _detect_binary_format

        assert _detect_binary_format(tmp_path / "nope.exe") is None

    def test_init_writes_detected_ne_format(self, tmp_path: Path, monkeypatch) -> None:
        """End-to-end: init on a project with an NE binary writes
        format = "ne" / arch = "x86_16" (skifree16 got pe/x86_32 before)."""

        from typer.testing import CliRunner

        from rebrew.init import app

        original = tmp_path / "original"
        original.mkdir()
        ne = original / "game.exe"
        data = bytearray(0x140)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        ne.write_bytes(bytes(data))

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            app, ["--target", "game", "--binary", "original/game.exe", "--json"]
        )
        assert result.exit_code == 0, result.output
        toml = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'format = "ne"' in toml
        assert 'arch = "x86_16"' in toml
        agents = (tmp_path / "AGENTS.md").read_text(encoding="utf-8")
        assert "(ne, x86_16)" in agents


class TestProfileMismatchWarning:
    """init warns when the detected binary contradicts the chosen profile
    (a 16-bit NE binary with a 32-bit msvc-6.0 profile would fail doctor)."""

    def test_ne_binary_warns_on_msvc_6_0(self, capsys) -> None:
        from rebrew.init import warn_profile_mismatch

        warn_profile_mismatch("msvc-6.0", "ne", "x86_16")
        out = capsys.readouterr().err
        assert "16-bit binary (NE/x86_16)" in out
        # the common profiles by name, the others as a count
        assert "--toolchain msvc-1.52, borland-3.1 or watcom-2.0-win16 for" in " ".join(out.split())
        assert re.search(r"'rebrew toolchain list' names [1-9]\d* more", " ".join(out.split()))
        assert "--toolchain" in out
        assert "--compiler" not in out

    def test_ne_binary_silent_on_msvc152(self, capsys) -> None:
        from rebrew.init import warn_profile_mismatch

        warn_profile_mismatch("msvc-1.52", "ne", "x86_16")
        assert capsys.readouterr().err == ""

    def test_32bit_pe_warns_on_msvc152(self, capsys) -> None:
        from rebrew.init import warn_profile_mismatch

        warn_profile_mismatch("msvc-1.52", "pe", "x86_32")
        out = capsys.readouterr().err
        assert "16-bit compiler" in out

    def test_32bit_pe_silent_on_msvc_6_0(self, capsys) -> None:
        from rebrew.init import warn_profile_mismatch

        warn_profile_mismatch("msvc-6.0", "pe", "x86_32")
        assert capsys.readouterr().err == ""

    def test_init_emits_warning_stderr_not_stdout(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        """--json mode: the mismatch warning goes to stderr so stdout stays
        pure JSON (the main init payload remains machine-parseable)."""
        import json

        from rebrew.init import main

        original = tmp_path / "original"
        original.mkdir()
        ne = original / "game.exe"
        data = bytearray(0x140)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        ne.write_bytes(bytes(data))

        monkeypatch.chdir(tmp_path)
        main(
            target_name="game",
            binary_name="game.exe",
            compiler_profile="msvc-6.0",
            json_output=True,
        )
        out = capsys.readouterr()
        # stdout parses as pure JSON (no warning interleaved)
        payload = json.loads(out.out)
        assert isinstance(payload, dict)
        # stderr carries the mismatch warning
        assert "16-bit binary" in out.err


class TestInitTc16:
    """rebrew init --toolchain borland-3.1 must generate a config that loads
    without an unknown-profile fallback (COMPILER_DEFAULTS covers the new
    profile)."""

    def test_init_borland_3_1_project(self, tmp_path: Path, monkeypatch) -> None:
        import warnings

        from rebrew.config import load_config
        from rebrew.init import main

        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="main.exe",
            compiler_profile="borland-3.1",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'profile = "borland-3.1"' in content
        # docker-backed: no host TCC.EXE command, empty docker-native command
        assert 'command = ""' in content
        assert "TCC.EXE" not in content
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            cfg = load_config(tmp_path, "main")
        assert cfg.compiler_profile == "borland-3.1"
        assert not any("unknown profile" in str(x.message) for x in w)


class TestInitDelphi16:
    """rebrew init --toolchain delphi-1.0 must generate a config that loads
    without an unknown-profile fallback; the profile is advertised in the
    CLI epilog and validated against the registry."""

    def test_init_delphi_1_0_project(self, tmp_path: Path, monkeypatch) -> None:
        import warnings

        from rebrew.config import load_config
        from rebrew.init import main

        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="main.exe",
            compiler_profile="delphi-1.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'profile = "delphi-1.0"' in content
        assert 'format = "ne"' in content
        assert 'arch = "x86_16"' in content
        # docker-only: no host DCC.EXE command
        assert 'command = ""' in content
        assert "DCC.EXE" not in content
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            cfg = load_config(tmp_path, "main")
        assert cfg.compiler_profile == "delphi-1.0"
        assert cfg.binary_format == "ne"
        assert cfg.arch == "x86_16"
        assert not any("unknown profile" in str(x.message) for x in w)

    def test_init_delphi_1_0_agents_md(self, tmp_path: Path, monkeypatch) -> None:
        """The generated AGENTS.md must describe the Pascal/research path,
        not fall through to the GCC constraints (ELF / objdump / C99)."""
        from rebrew.init import main

        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="main.exe",
            compiler_profile="delphi-1.0",
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        agents = (tmp_path / "AGENTS.md").read_text()
        assert "Object Pascal" in agents
        assert "rebrew build delphi" in agents
        assert "rebrew binary ne-compare" in agents
        assert "no host DOSBox fallback" in agents
        assert "ELF format" not in agents


class TestInitGuessCompiler:
    """rebrew init --guess-compiler auto-selects the profile from the
    target binary (diec → PDB → PE metadata → heuristics), preferring the 16-bit profile
    for DOS/NE binaries."""

    def test_guess_borlandc_from_real_exe(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.init import main

        fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
        (tmp_path / "original").mkdir()
        import shutil

        shutil.copy(fixture, tmp_path / "original" / "game.exe")
        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="game.exe",
            guess_compiler=True,
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'profile = "borland-3.1"' in content

    def test_guess_msvc16_ne_binary(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.init import main

        def _fake_detect(path):
            return ToolchainInfo(
                family="msvc",
                version_hint="16-bit MSVC-style NE",
                confidence="high",
                arch="x86_16",
                detected_by="ne",
            )

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "prog.exe").write_bytes(b"MZ")
        monkeypatch.chdir(tmp_path)
        main(
            target_name="main",
            binary_name="prog.exe",
            guess_compiler=True,
            install_wibo=False,
            json_output=False,
            write_completion_scripts=False,
        )
        content = (tmp_path / "rebrew-project.toml").read_text()
        assert 'profile = "msvc-1.52"' in content

    @pytest.mark.parametrize("name", ["ghost.exe", "../orig/ghost.exe"])
    def test_guess_missing_binary_errors(
        self, name: str, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        from rebrew.init import main

        monkeypatch.chdir(tmp_path)
        with pytest.raises(typer.Exit):
            main(
                target_name="main",
                binary_name=name,
                guess_compiler=True,
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )
        folder = "orig" if name.startswith("..") else "original"
        shown = "".join(capsys.readouterr().err.split())
        assert f"{tmp_path}/{folder}/ghost.exe;copyittherefirst" in shown


class TestGuessCompilerFailure:
    """init --guess-compiler on an unrecognizable binary must fail with a
    hint to pass --toolchain explicitly (perf of the onboarding UX)."""

    def test_unknown_family_suggests_explicit_compiler(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        from rebrew.init import main

        def _fake_detect(path):
            return ToolchainInfo(
                family="unknown",
                version_hint="",
                confidence="low",
                arch="",
                detected_by="heuristics",
            )

        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", _fake_detect)
        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "weird.bin").write_bytes(b"\x00" * 64)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(typer.Exit):
            main(
                target_name="main",
                binary_name="weird.bin",
                guess_compiler=True,
                install_wibo=False,
                json_output=False,
                write_completion_scripts=False,
            )
        captured = capsys.readouterr()
        assert "cannot guess" in captured.err
        assert "--toolchain" in captured.err  # the actionable hint


class TestRegistryDerivedProfiles:
    """profile_defaults/profile_families cover every TOOLCHAINS name, so a
    registry toolchain without a hand-written entry is still accepted and
    still gets family-alignment warnings."""

    def test_every_toolchain_has_defaults(self) -> None:
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.init_profiles import profile_defaults

        defaults = profile_defaults()
        missing = [n for n in TOOLCHAINS if n not in defaults]
        assert missing == []
        for name, data in defaults.items():
            for key in ("command", "includes", "libs", "cflags", "format", "arch"):
                assert key in data, f"{name} missing '{key}'"

    def test_every_toolchain_has_family(self) -> None:
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.init_profiles import profile_families

        families = profile_families()
        missing = [n for n in TOOLCHAINS if n not in families]
        assert missing == []
        # hand-table entries keep their families (incl. the newly completed ones)
        assert families["borland-3.1"] == frozenset({"borlandc"})
        assert families["msvc-1.5"] == frozenset({"msvc"})
        assert families["ido-5.3"] == frozenset({"ido"})

    def test_plugin_toolchain_synthesized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An overlay toolchain with no hand entry is accepted by init's
        lookup and flagged on family mismatch."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.init_profiles import profile_defaults, profile_families

        overlay = tmp_path / "overlay"
        overlay.mkdir()
        (overlay / "mytc.toml").write_text(
            '[mytc]\nbinary = "mycc"\nflags_style = "posix"\nobj_ext = ".o"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(overlay))
        monkeypatch.setattr(toolchain_mod, "TOOLCHAINS", toolchain_mod.build_toolchain_registry())
        try:
            assert "mytc" in profile_defaults()
            assert "mytc" in profile_families()
        finally:
            # build_toolchain_registry() publishes both TOOLCHAINS and
            # TOOLCHAIN_ORIGINS, and only TOOLCHAINS is monkeypatched back.
            # Republish from the overlay-free environment so the overlay
            # profile does not leak into every later test in the session.
            monkeypatch.undo()
            toolchain_mod.refresh_toolchain_registry()


# ---------------------------------------------------------------------------
# --refresh-agents: re-render an existing project's AGENTS.md
# ---------------------------------------------------------------------------


class TestRefreshAgents:
    """The generated AGENTS.md follows the packaged template and the project's
    own profile, so a renamed toolchain or a template change reaches projects
    already on disk without hand-editing a generated file."""

    @pytest.mark.parametrize("json_output", [False, True])
    @pytest.mark.parametrize("state", ["fresh", "stale"])
    def test_dry_run_preserves_entire_scaffold(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        json_output: bool,
        state: str,
    ) -> None:
        from rebrew import init as init_mod

        root = self._project(tmp_path, "msvc-5.0")
        monkeypatch.setattr(init_mod, "agent_skill_files", lambda _target: {"old/SKILL.md": b"old"})
        if state == "stale":
            init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=False)
            (root / "AGENTS.md").write_text("stale instructions")
        monkeypatch.setattr(init_mod, "agent_skill_files", lambda _target: {"new/SKILL.md": b"new"})
        monkeypatch.chdir(root)
        capsys.readouterr()

        def snapshot() -> dict[str, tuple[bytes, int]]:
            return {
                str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in root.rglob("*")
                if p.is_file()
            }

        before = snapshot()
        main(refresh_agents=True, dry_run=True, json_output=json_output, wizard=False)
        assert snapshot() == before
        if json_output:
            report = json.loads(capsys.readouterr().out)
            assert report["dry_run"] is True and report["count"] > 0

    def test_uses_default_targets_compiler_override(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-6.0")
        config = root / "rebrew-project.toml"
        config.write_text(
            config.read_text() + '\n[project]\ndefault_target = "other"\n'
            '[targets.other]\nbinary = "original/other.exe"\narch = "x86_16"\nformat = "ne"\n'
            '[targets.other.compiler]\nprofile = "delphi-1.0"\n'
        )
        _refresh_agents(root, config, json_output=False)
        text = (root / "AGENTS.md").read_text()
        assert "`other.exe` (ne, x86_16)" in text
        assert "delphi-1.0" in text
        assert "src/other/" in text

    def test_the_message_names_what_was_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-6.0")
        config = root / "rebrew-project.toml"

        def refresh() -> str:
            capsys.readouterr()
            _refresh_agents(root, config, json_output=False)
            return " ".join(capsys.readouterr().err.split())

        first = refresh()
        assert "scaffold files for profile msvc-6.0: AGENTS.md, " in first
        assert first.endswith(" more")
        assert refresh() == (
            "Nothing to refresh: AGENTS.md, PRINCIPLES.md and .agents/skills/ are current for "
            "profile msvc-6.0"
        )
        (root / "AGENTS.md").write_text("edited")
        assert refresh() == "Refreshed 1 scaffold file for profile msvc-6.0: AGENTS.md"

    def test_module_is_the_one_the_loader_reads(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-6.0")
        config = root / "rebrew-project.toml"
        base = config.read_text()
        config.write_text(base + 'module = " GAME "\n')
        _refresh_agents(root, config, json_output=False)
        assert "/* ADDRESS: GAME 0x10001234 */" in (root / "AGENTS.md").read_text()

        for bad in ('module = "MY GAME"\n', 'marker = "GAME"\n'):
            config.write_text(base + bad)
            with pytest.raises(Exit):
                _refresh_agents(root, config, json_output=False)

    def _project(self, tmp_path: Path, profile: str) -> Path:
        root = tmp_path / "proj"
        root.mkdir()
        (root / "rebrew-project.toml").write_text(
            f'[compiler]\nprofile = "{profile}"\n\n'
            '[targets."main"]\n'
            'binary = "original/a.exe"\n'
            f'format = "pe"\narch = "x86_32"\n',
            encoding="utf-8",
        )
        return root

    def test_docker_only_profile_renders_its_image(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        _refresh_agents(root, root / "rebrew-project.toml", json_output=False)

        text = (root / "AGENTS.md").read_text(encoding="utf-8")
        line = next(ln for ln in text.splitlines() if ln.startswith("- **Compiler**:"))
        assert line == "- **Compiler**: msvc-5.0 (`docker image rebrew/msvc:5.0-win32`)"

    def test_missing_config_fails(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        with pytest.raises(Exit):
            _refresh_agents(tmp_path, tmp_path / "rebrew-project.toml", json_output=False)

    @pytest.mark.parametrize("state, written", [("fresh", 3), ("unchanged", 0), ("stale", 1)])
    def test_refresh_json_reports_writes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        state: str,
        written: int,
    ) -> None:
        from rebrew import init as init_mod

        root = self._project(tmp_path, "msvc-5.0")
        monkeypatch.setattr(
            init_mod, "agent_skill_files", lambda _target: {"sample/SKILL.md": b"# sample\n"}
        )
        if state != "fresh":
            init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        if state == "stale":
            (root / "AGENTS.md").write_text("stale\n")
        capsys.readouterr()
        init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=True)
        assert json.loads(capsys.readouterr().out) == {
            "written": written,
            "removed": 0,
            "kept": [],
            "compiler": "msvc-5.0",
        }

    def test_refresh_json_reports_pruned_and_preserved_skills(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from rebrew import init as init_mod

        root = self._project(tmp_path, "msvc-5.0")
        monkeypatch.setattr(
            init_mod,
            "agent_skill_files",
            lambda _target: {"old/SKILL.md": b"# old\n", "edited/SKILL.md": b"# edited\n"},
        )
        init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        edited = root / ".agents/skills/edited/SKILL.md"
        edited.write_text("# user edited\n")
        monkeypatch.setattr(init_mod, "agent_skill_files", lambda _target: {})
        capsys.readouterr()
        init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=True)
        report = json.loads(capsys.readouterr().out)
        assert report == {
            "written": 0,
            "removed": 1,
            "kept": [".agents/skills/edited/SKILL.md"],
            "compiler": "msvc-5.0",
        }
        assert not (root / ".agents/skills/old/SKILL.md").exists()
        assert edited.read_text() == "# user edited\n"

    def test_unknown_profile_fails(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "not-a-real-profile")
        with pytest.raises(Exit):
            _refresh_agents(root, root / "rebrew-project.toml", json_output=False)

    def test_config_is_not_rewritten(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        toml = root / "rebrew-project.toml"
        before = toml.read_text(encoding="utf-8")
        _refresh_agents(root, toml, json_output=False)
        assert toml.read_text(encoding="utf-8") == before

    def test_refresh_writes_skills_and_principles(self, tmp_path: Path) -> None:
        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        _refresh_agents(root, root / "rebrew-project.toml", json_output=False)

        principles = root / "PRINCIPLES.md"
        assert principles.is_file() and principles.stat().st_size > 0
        assert "format-2 managed metadata" not in principles.read_text(encoding="utf-8")
        skill = root / ".agents" / "skills" / "rebrew-workflow" / "SKILL.md"
        assert skill.is_file()
        assert "<target>" not in skill.read_text(encoding="utf-8")

    def test_check_flags_a_stale_skill(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import typer

        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        _refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        skill = root / ".agents" / "skills" / "rebrew-workflow" / "SKILL.md"
        skill.write_text(skill.read_text(encoding="utf-8") + "\nstale\n", encoding="utf-8")
        with pytest.raises(typer.Exit) as exc:
            _refresh_agents(root, root / "rebrew-project.toml", json_output=False, check=True)
        assert exc.value.exit_code == 1
        # The report must name the one file that drifted, and how.
        report = capsys.readouterr().err
        assert "1 generated file drifted" in report
        assert ".agents/skills/rebrew-workflow/SKILL.md (differs)" in report
        # check never writes.
        assert skill.read_text(encoding="utf-8").endswith("\nstale\n")

    def test_check_flags_a_missing_agents_md(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import typer

        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        _refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        (root / "AGENTS.md").unlink()
        with pytest.raises(typer.Exit) as exc:
            _refresh_agents(root, root / "rebrew-project.toml", json_output=False, check=True)
        assert exc.value.exit_code == 1
        assert "AGENTS.md (missing)" in capsys.readouterr().err
        assert not (root / "AGENTS.md").exists()

    def test_check_is_clean_after_refresh(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The clean report is a claim too: a check that finds nothing says so."""
        import typer

        from rebrew.init import _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        _refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        with pytest.raises(typer.Exit) as exc:
            _refresh_agents(root, root / "rebrew-project.toml", json_output=False, check=True)
        assert exc.value.exit_code == 0
        assert "matches the packaged sources" in capsys.readouterr().err

    def test_project_rules_survive_refresh(self, tmp_path: Path) -> None:
        """Text after the project marker is the project's own and is kept."""
        import typer

        from rebrew.init import AGENTS_PROJECT_MARKER, _refresh_agents

        root = self._project(tmp_path, "msvc-5.0")
        toml = root / "rebrew-project.toml"
        _refresh_agents(root, toml, json_output=False)
        agents = root / "AGENTS.md"
        rules = f"{AGENTS_PROJECT_MARKER}\n\n## Naming\n\nKeep original names.\n"
        agents.write_text("stale header\n\n" + rules, encoding="utf-8")

        _refresh_agents(root, toml, json_output=False)
        text = agents.read_text(encoding="utf-8")
        assert text.endswith("\n\n" + rules)
        assert "stale header" not in text
        with pytest.raises(typer.Exit) as exc:
            _refresh_agents(root, toml, json_output=False, check=True)
        assert exc.value.exit_code == 0


class TestRefreshAgentsPrunesStaleSkills:
    """A skill the packaged tree no longer ships must not survive a refresh.

    Without a record of what rebrew wrote, an upgrade that drops a skill leaves
    the old SKILL.md on disk and still served to the agent, and `--check`
    reports no drift.
    """

    def _project(self, tmp_path: Path) -> Path:
        root = tmp_path / "proj"
        root.mkdir()
        (root / "rebrew-project.toml").write_text(
            '[compiler]\nprofile = "msvc-5.0"\n\n'
            '[targets."main"]\n'
            'binary = "original/a.exe"\n'
            'format = "pe"\narch = "x86_32"\n',
            encoding="utf-8",
        )
        return root

    def _render(
        self, root: Path, skills: dict[str, bytes], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import init as init_mod

        monkeypatch.setattr(init_mod, "agent_skill_files", lambda _target: dict(skills))
        init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=False)

    @pytest.mark.parametrize(
        "linked",
        [
            "AGENTS.md",
            "PRINCIPLES.md",
            ".agents/skills/keep/SKILL.md",
            ".agents/skills/keep",
            ".agents/skills",
        ],
    )
    def test_external_scaffold_destination_refuses_before_any_write(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        linked: str,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        import typer

        root = self._project(tmp_path)
        (root / "AGENTS.md").write_bytes(b"preserve instructions\n")
        (root / "PRINCIPLES.md").write_bytes(b"preserve principles\n")
        skill = root / ".agents/skills/keep/SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_bytes(b"preserve skill\n")
        (root / ".agents/skills/.rebrew-scaffold.json").write_bytes(b"{}")
        destination = root / linked
        outside = tmp_path / "external"
        directory = destination.is_dir()
        destination.rename(outside)
        destination.symlink_to(outside, target_is_directory=directory)
        before = {
            path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_ino)
            for path in tmp_path.rglob("*")
            if path.is_file()
        }
        with pytest.raises(typer.Exit) as caught:
            self._render(root, {"keep/SKILL.md": b"replacement skill\n"}, monkeypatch)
        assert caught.value.exit_code != 0
        message = " ".join(capsys.readouterr().err.split())
        assert linked in message and "outside project" in message
        assert destination.is_symlink()
        assert {
            path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_ino)
            for path in before
        } == before

    def test_in_project_scaffold_link_keeps_existing_write_behavior(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# old\n"}, monkeypatch)
        skill = root / ".agents/skills/keep/SKILL.md"
        target = root / "shared-skill.md"
        skill.rename(target)
        skill.symlink_to(target)
        self._render(root, {"keep/SKILL.md": b"# new\n"}, monkeypatch)
        assert skill.is_symlink()
        assert target.read_bytes() == b"# new\n"

    def test_failed_scaffold_write_leaves_prior_bytes_intact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A crash mid-refresh must not truncate the scaffold it rewrites."""
        import rebrew.init as init_mod
        import rebrew.utils as utils_mod

        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# old\n"}, monkeypatch)
        skill = root / ".agents/skills/keep/SKILL.md"
        agents = root / "AGENTS.md"
        before_skill, before_agents = skill.read_bytes(), agents.read_bytes()
        real_write = utils_mod.atomic_write_bytes

        def flaky(filepath: Path, data: bytes, *args: object, **kwargs: Any) -> None:
            if filepath.name == "SKILL.md":
                raise OSError("simulated crash during scaffold write")
            real_write(filepath, data, *args, **kwargs)

        monkeypatch.setattr(init_mod, "agent_skill_files", lambda _t: {"keep/SKILL.md": b"# new\n"})
        monkeypatch.setattr(init_mod, "atomic_write_bytes", flaky)
        with pytest.raises(OSError, match="simulated crash"):
            init_mod._refresh_agents(root, root / "rebrew-project.toml", json_output=False)
        assert skill.read_bytes() == before_skill
        assert agents.read_bytes() == before_agents
        assert not list(root.rglob("*.tmp"))

    def test_refresh_removes_a_dropped_skill(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(tmp_path)
        self._render(
            root,
            {
                "old-skill/SKILL.md": b"---\nname: old-skill\n---\n# old\n",
                "keep/SKILL.md": b"# k\n",
            },
            monkeypatch,
        )
        assert (root / ".agents/skills/old-skill/SKILL.md").is_file()

        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)

        assert not (root / ".agents/skills/old-skill/SKILL.md").exists()
        assert not (root / ".agents/skills/old-skill").exists()
        assert (root / ".agents/skills/keep/SKILL.md").is_file()

    def test_second_refresh_is_a_no_op(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import typer

        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        first = (root / ".agents/skills/.rebrew-scaffold.json").read_text(encoding="utf-8")

        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert (root / ".agents/skills/.rebrew-scaffold.json").read_text(encoding="utf-8") == first
        with pytest.raises(typer.Exit) as exc:
            from rebrew.init import _refresh_agents

            _refresh_agents(root, root / "rebrew-project.toml", json_output=False, check=True)
        assert exc.value.exit_code == 0

    def test_edited_stale_skill_is_kept_and_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import typer

        from rebrew import init as init_mod

        root = self._project(tmp_path)
        self._render(
            root, {"old-skill/SKILL.md": b"# old\n", "keep/SKILL.md": b"# k\n"}, monkeypatch
        )
        edited = root / ".agents/skills/old-skill/SKILL.md"
        edited.write_text("# old, hand-edited\n", encoding="utf-8")

        with pytest.raises(typer.Exit) as exc:
            init_mod._refresh_agents(
                root, root / "rebrew-project.toml", json_output=False, check=True
            )
        assert exc.value.exit_code == 1

        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert edited.read_text(encoding="utf-8") == "# old, hand-edited\n"

    def test_corrupt_manifest_is_ignored_on_rerun(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A crash mid-manifest-write leaves a torn JSON file. A rerun must
        # treat it as no manifest (leaving every file on disk untouched),
        # not raise, so refresh converges instead of failing forever.
        from rebrew.init import _load_scaffold_manifest

        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        manifest = root / ".agents/skills/.rebrew-scaffold.json"
        manifest.write_text("{torn", encoding="utf-8")

        assert _load_scaffold_manifest(root) == {}

        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert (root / ".agents/skills/keep/SKILL.md").is_file()
        manifest.write_text("{torn", encoding="utf-8")
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert (root / ".agents/skills/keep/SKILL.md").is_file()

    def test_stale_skill_directory_link_cannot_delete_outside_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        root = self._project(tmp_path)
        self._render(root, {"old/SKILL.md": b"# old\n", "keep/SKILL.md": b"# k\n"}, monkeypatch)
        old = root / ".agents/skills/old"
        outside = tmp_path / "saved-skill"
        old.rename(outside)
        old.symlink_to(outside, target_is_directory=True)
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert (outside / "SKILL.md").read_bytes() == b"# old\n"
        assert old.is_symlink()

    def test_manifest_cannot_claim_project_source_as_stale_scaffold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import hashlib

        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        source = root / "src/game.c"
        source.parent.mkdir()
        content = b"int game(void) { return 1; }\n"
        source.write_bytes(content)
        manifest = root / ".agents/skills/.rebrew-scaffold.json"
        payload = json.loads(manifest.read_text(encoding="utf-8"))
        payload["files"]["src/game.c"] = hashlib.sha256(content).hexdigest()
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert source.read_bytes() == content
        assert "src/game.c" in caplog.text
        assert "ignored" in caplog.text.lower()

    def test_manifest_outside_the_project_is_ignored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(tmp_path)
        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        outside = tmp_path / "outside.txt"
        outside.write_text("keep me\n", encoding="utf-8")
        manifest = root / ".agents/skills/.rebrew-scaffold.json"
        payload = json.loads(manifest.read_text(encoding="utf-8"))
        payload["files"]["../outside.txt"] = payload["files"][".agents/skills/keep/SKILL.md"]
        manifest.write_text(json.dumps(payload), encoding="utf-8")

        self._render(root, {"keep/SKILL.md": b"# k\n"}, monkeypatch)
        assert outside.read_text(encoding="utf-8") == "keep me\n"


def test_refresh_address_example_uses_configured_module(tmp_path: Path) -> None:
    from rebrew.init import _refresh_agents

    config = tmp_path / "rebrew-project.toml"
    config.write_text(
        '[targets."server.dll"]\nbinary = "server.dll"\nmodule = "SERVER"\n[compiler]\nprofile = "msvc-6.0"\n'
    )
    _refresh_agents(tmp_path, config, json_output=False)
    text = (tmp_path / "AGENTS.md").read_text()
    assert "/* ADDRESS: SERVER 0x10001234 */" in text
    assert "/* ADDRESS: server.dll " not in text
