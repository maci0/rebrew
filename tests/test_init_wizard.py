"""Tests for the interactive `rebrew init` onboarding wizard."""

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.init import app, main

_FIXTURES = Path(__file__).parent / "fixtures"


def _force_wizard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force the wizard gate on regardless of TTY/json state."""
    monkeypatch.setattr("rebrew.init._wizard_active", lambda *args: True)


def image_present(monkeypatch: pytest.MonkeyPatch, present: bool) -> None:
    """Keep the toolchain-image follow-up hermetic (no docker calls)."""
    monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: present)


def _fail_prompt(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("Prompt.ask must not be called in this run")


def _fail_confirm(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("Confirm.ask must not be called in this run")


def _no_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rebrew.init.Prompt.ask", _fail_prompt)
    monkeypatch.setattr("rebrew.init.Confirm.ask", _fail_confirm)


def _place_mini_pe(path: Path) -> None:
    """Copy the mini PE fixture to original/mini_pe.exe."""
    (path / "original").mkdir(exist_ok=True)
    shutil.copy(_FIXTURES / "mini_pe.exe", path / "original" / "mini_pe.exe")


# ---------------------------------------------------------------------------
# Gating: the wizard never interferes with unattended runs
# ---------------------------------------------------------------------------


class TestWizardPromptStyles:
    """Wizard guidance reads on every background (WCAG 1.4.3).

    A whole sentence prints in the terminal's own ink; a color marks a label.
    """

    def test_wizard_lines_have_no_color(self) -> None:
        source = (
            Path(__file__).parent.parent.joinpath("src/rebrew/init.py").read_text(encoding="utf-8")
        )
        wizard = source.split("def _prompt_target_name(", 1)[1].split(
            "def _toolchain_image_followup(", 1
        )[0]
        for tag in ("[dim]", "[yellow]", "[cyan]", "style="):
            assert tag not in wizard


class TestWizardGating:
    """Non-interactive invocations keep the old, prompt-free flow."""

    def test_default_cli_run_never_prompts(self, tmp_path: Path, monkeypatch) -> None:
        """CliRunner provides no TTY, so the wizard gate stays off: the run
        completes with zero prompts and names the reason on stderr.

        ``_no_prompts`` is the assertion that matters: any Prompt/Confirm.ask
        raises.  The stderr note is the deliberate counterpart: a run that asks
        nothing says why, and how to get the questions back."""
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 0, result.output + result.stderr
        assert "skipping the onboarding wizard" in result.stderr
        assert "stdin is not a terminal" in result.stderr
        assert "Select the target binary" not in result.stderr
        assert (tmp_path / "rebrew-project.toml").is_file()

    def test_no_wizard_flag_disables_even_on_tty(self, tmp_path: Path, monkeypatch) -> None:
        """--no-wizard runs the plain flow even when stdin claims a TTY."""
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        result = CliRunner().invoke(app, ["--no-wizard"])
        assert result.exit_code == 0, result.output + result.stderr
        assert "onboarding wizard" not in result.stderr
        assert (tmp_path / "rebrew-project.toml").is_file()

    def test_global_no_input_disables_even_on_tty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app as umbrella

        monkeypatch.setattr("rebrew.init.stdin_is_tty", lambda: True)
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        image_present(monkeypatch, True)
        result = CliRunner().invoke(umbrella, ["--no-input", "init", "--wizard"])
        assert result.exit_code == 0, result.output
        assert "onboarding wizard" not in result.stderr
        assert (tmp_path / "rebrew-project.toml").is_file()

    def test_json_with_wizard_enabled_stays_pure_json(self, tmp_path: Path, monkeypatch) -> None:
        """--json wins over --wizard: stdout parses as JSON, no prompts."""
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["target"] == "main"
        assert payload["binary"] == "program.exe"
        assert (tmp_path / "rebrew-project.toml").is_file()

    def test_direct_python_call_unaffected(self, tmp_path: Path, monkeypatch, capsys) -> None:
        """ctx=None (the unit-test convention) means every value counts as
        explicit: no prompts even with the gate forced on."""
        _force_wizard(monkeypatch)
        _no_prompts(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        main(
            target_name="demo",
            binary_name="demo.exe",
            compiler_profile="msvc-6.0",
            write_completion_scripts=False,
            json_output=True,
            wizard=True,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["target"] == "demo"
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'default_target = "demo"' in content
        assert 'profile = "msvc-6.0"' in content


# ---------------------------------------------------------------------------
# Wizard flow (driven through CliRunner input=)
# ---------------------------------------------------------------------------


class TestProfileHint:
    """An unknown profile answer names what to type next."""

    def test_prefix_and_near_miss(self) -> None:
        from rebrew.init_profiles import profile_hint

        gcc = profile_hint("gcc")
        assert gcc.startswith("Matching profiles:")
        assert "gcc-14.2.0" in gcc
        assert "msvc-6.0" not in gcc
        near = profile_hint("msvc6")
        assert near.startswith("Closest profiles:")
        assert "msvc-6.0" in near
        family = profile_hint("msvc-6")
        assert family.startswith("Matching profiles:")
        assert "msvc-6.0-sp6" in family
        assert "msvc-9.0" not in family


class TestWizardFlow:
    """Forced-gate end-to-end runs with the mini_pe fixture in original/."""

    def test_auto_pick_applies_suggested_profile(self, tmp_path: Path, monkeypatch) -> None:
        """Choosing the offered binary + accepting the Enter-defaults writes
        the detected profile (msvc-8.0 for mini_pe) and a stem-based target."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        # binary: pick 1, profile: <enter> (suggestion), target: <enter>
        # (binary stem), completions: n, confirm: y  (every question is asked
        # before the settings summary)
        result = CliRunner().invoke(app, [], input="1\n\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'profile = "msvc-8.0"' in content
        assert 'default_target = "mini_pe"' in content
        assert 'binary = "original/mini_pe.exe"' in content
        assert not (tmp_path / "completions").exists()
        assert "msvc-8.0" in result.stderr  # detection summary surfaced
        assert "Copy the binary to" not in result.stderr
        assert "Created original/" not in result.stderr  # it held the binary before the run
        assert "Created src/mini_pe/" in result.stderr
        steps = result.stderr.partition("Next steps")[2]
        assert steps.index("rebrew doctor") < steps.index("rebrew intake original/mini_pe.exe")
        assert steps.index("rebrew intake") < steps.index("rebrew todo")

    def test_explicit_compiler_flag_skips_profile_prompt(self, tmp_path: Path, monkeypatch) -> None:
        """--toolchain counts as explicit: its prompt is skipped and the
        passed profile is kept despite a differing detection suggestion."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--toolchain", "msvc-6.0"], input="1\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'profile = "msvc-6.0"' in content
        assert 'default_target = "mini_pe"' in content

    def test_missing_flagged_binary_names_skipped_detection(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A --binary typo disables detection silently unless the wizard
        names it: the profile prompt must say detection was skipped, not
        present the shipped default as endorsed."""
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        # binary flagged (no prompt); profile <enter>, target <enter>,
        # completions n, confirm y.
        result = CliRunner().invoke(app, ["--binary", "typo.exe"], input="\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert "No such file: original/typo.exe. " in result.stderr
        assert "the compiler is not detected" in " ".join(result.stderr.split())
        assert "detected binary:" not in result.stderr

    def test_typed_profile_overrides_suggestion(self, tmp_path: Path, monkeypatch) -> None:
        """Typing a different known profile wins over the detection
        suggestion (and the suggestion/default difference is shown)."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="1\nmsvc-6.0-sp6\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'profile = "msvc-6.0-sp6"' in content
        assert "suggests" in result.stderr  # suggestion vs default made visible

    def test_unknown_profile_reprompts_then_falls_back(self, tmp_path: Path, monkeypatch) -> None:
        """Garbage profile answers get one reprompt, then the current value."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="1\njunk1\njunk2\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'profile = "msvc-6.0"' in content  # fallback: the current default
        assert "Unknown profile 'junk1'." in result.stderr
        assert "Unknown profile 'junk2'. msvc-6.0 is kept." in result.stderr
        # The reprompt lists profiles the wizard will accept. --help is not
        # reachable without leaving the prompt.
        assert "Known profiles:" in result.stderr
        assert "borland-5.0" in result.stderr
        assert "ido-5.3" not in result.stderr  # it cannot build a PE file
        assert "see --help" not in result.stderr

    def test_invalid_target_name_reprompts_before_confirmation(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A path separator is corrected at the Target name prompt, not after
        the user has answered the remaining setup questions."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="1\n\nbad/name\nvalid_name\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'default_target = "valid_name"' in content
        assert "must not contain a path separator" in result.stderr
        assert "Use a single name without path separators" in result.stderr
        assert (tmp_path / "src" / "valid_name").is_dir()

    def test_manual_binary_entry(self, tmp_path: Path, monkeypatch) -> None:
        """The 'm' choice takes a free-form path/name; missing targets warn
        but keep the entered name verbatim for later staging."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="m\ncustom.exe\n\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'binary = "original/custom.exe"' in content
        assert 'default_target = "custom"' in content
        assert result.stderr.count("custom.exe. The name is kept") == 1
        assert "not found, skipping" not in result.stderr

    def test_bracketed_binary_name_shown_verbatim(self, tmp_path: Path, monkeypatch) -> None:
        """A filename Rich would read as markup is shown as typed, not styled away.

        ``[game] (2024).exe`` in the choice list, the settings summary and
        the next-steps lines: unescaped, Rich swallows ``[game]`` as a style
        tag (and a stray ``[/]`` crashes the summary print).
        """
        (tmp_path / "original").mkdir()
        (tmp_path / "original" / "[game] (2024).exe").write_bytes(b"MZ")
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="1\n\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert "original/[game] (2024).exe" in result.stderr
        assert "rebrew intake 'original/[game] (2024).exe'" in result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'binary = "original/[game] (2024).exe"' in content


class TestWizardUnknownCompiler:
    """The format is read but nothing names the compiler: Enter picks no profile."""

    @staticmethod
    def _start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "original").mkdir()
        shutil.copy(_FIXTURES / "mini_mips32.elf", tmp_path / "original" / "game")
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.setattr("rebrew.init._guess_compiler_profile", lambda *args: None)
        monkeypatch.chdir(tmp_path)

    def test_lists_only_profiles_that_fit(self, tmp_path: Path, monkeypatch) -> None:
        self._start(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, [], input="1\nido-5.3\n\nn\ny\n")
        assert result.exit_code == 0, result.output + result.stderr
        listed = result.stderr.partition("Profiles for elf/mips32:")[2].partition("Run 'rebrew")[0]
        assert "ido-5.3" in listed
        assert "msvc" not in listed and "mwcc-" not in listed
        assert "press Enter" not in result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'profile = "ido-5.3"' in content

    @pytest.mark.parametrize("answers", ["junk1\njunk2\n", "\n\n", "junk1\n\n", ""])
    def test_two_unusable_answers_stop_with_nothing_written(
        self, tmp_path: Path, monkeypatch, answers: str
    ) -> None:
        """Also a closed stdin, which must not ask forever."""
        self._start(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, [], input="1\n" + answers)
        assert result.exit_code == 2, result.output + result.stderr
        flat = " ".join(result.stderr.split())
        assert "Nothing was written." in flat
        assert "rebrew toolchain list" in flat
        assert "msvc" not in flat  # it cannot build an ELF file, whatever was typed
        assert "--binary game --toolchain NAME" in flat
        assert result.stderr.count("Compiler profile") == 2
        assert not (tmp_path / "rebrew-project.toml").exists()
        assert not (tmp_path / "src").exists()

    def test_a_complete_list_is_not_printed_twice(self, tmp_path: Path, monkeypatch) -> None:
        self._start(tmp_path, monkeypatch)
        monkeypatch.setattr("rebrew.init.profiles_for_binary", lambda *args: ["gcc-14.2.0"])
        result = CliRunner().invoke(app, [], input="1\njunk1\njunk2\n")
        assert result.exit_code == 2, result.output + result.stderr
        assert result.stderr.count("gcc-14.2.0") == 1

    def test_known_compiler_that_msvc_cannot_replace(self, tmp_path: Path, monkeypatch) -> None:
        """A suggestion is offered, but two typos still do not become msvc-6.0."""
        self._start(tmp_path, monkeypatch)
        monkeypatch.setattr("rebrew.init._guess_compiler_profile", lambda *args: "ido-7.1")
        result = CliRunner().invoke(app, [], input="1\njunk1\njunk2\n")
        assert result.exit_code == 2, result.output + result.stderr
        assert "press Enter for ido-7.1" in " ".join(result.stderr.split())
        assert not (tmp_path / "rebrew-project.toml").exists()


class TestProfilesForBinary:
    @pytest.mark.parametrize(
        ("binary_format", "arch", "fits", "not_fits"),
        [
            ("pe", "x86_32", "msvc-6.0", "gcc-3.2-rh8"),
            ("pe", "ppc32", "msvc-ppc-14.00.2110", "msvc-6.0"),
            ("elf", "x86_64", "gcc-14.2.0", "mingw-16.2.0"),
            ("elf", "arm32", "devkitarm-16.1.0-1", "gcc-14.2.0"),
            ("ne", "x86_16", "msvc-1.52", "msvc-6.0"),
            ("macho", "ppc32", "gcc-3.1-1041", "mwcc-2.3.3-144"),
        ],
    )
    def test_format_and_arch_decide(
        self, binary_format: str, arch: str, fits: str, not_fits: str
    ) -> None:
        from rebrew.init_profiles import profile_defaults, profiles_for_binary

        names = profiles_for_binary(binary_format, arch)
        assert fits in names
        assert not_fits not in names
        assert not_fits in profile_defaults()

    def test_unknown_arch_fits_nothing_packaged(self) -> None:
        from rebrew.init_profiles import profiles_for_binary

        assert "gcc-14.2.0" not in profiles_for_binary("elf", "ia64")

    def test_long_families_are_cut_with_a_count(self) -> None:
        from rebrew.init_profiles import profile_families_text

        text = profile_families_text([f"gcc-{i}" for i in range(9)] + ["ido-5.3"], limit=3)
        assert text == "  gcc: gcc-0, gcc-1, gcc-2 and 6 more\n  ido: ido-5.3"


class TestWizardConfirmAbort:
    """Declining the summary aborts cleanly with nothing written."""

    def test_recovery_command_quotes_names_with_spaces(self, tmp_path: Path, monkeypatch) -> None:
        """The printed re-run command preserves each answer as one argument."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [], input="m\nmy game.exe\n\nmy target\ny\nn\n")
        assert result.exit_code == 0, result.output + result.stderr
        flat = " ".join(result.stderr.split())
        assert "--target 'my target' --binary 'my game.exe'" in flat
        assert "--toolchain msvc-6.0 --write-completions" in flat
        assert not (tmp_path / "rebrew-project.toml").exists()

    def test_exit_0_and_nothing_written(self, tmp_path: Path, monkeypatch) -> None:
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        monkeypatch.chdir(tmp_path)
        # binary: pick 1, profile/target/completions: <enter>/<enter>/n,
        # then decline the settings summary.
        result = CliRunner().invoke(app, [], input="1\n\n\nn\nn\n")
        assert result.exit_code == 0
        assert "Canceled" in result.stderr
        assert not (tmp_path / "rebrew-project.toml").exists()
        assert not (tmp_path / "src").exists()
        assert not (tmp_path / "completions").exists()


class TestWizardInterrupt:
    """Ctrl+C at a prompt echoes the collected answers, then propagates."""

    def test_interrupt_echoes_answers_collected_so_far(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Interrupting the Target prompt still names the binary and profile
        already chosen, so the printed re-run reproduces those answers."""
        from rebrew.init import Prompt

        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        monkeypatch.chdir(tmp_path)
        answers = iter(["1", "msvc-6.0-sp6"])

        def interrupt_at_target(prompt: str = "", **kwargs: Any) -> Any:
            if "Target name" in prompt:
                raise KeyboardInterrupt
            return next(answers)

        monkeypatch.setattr(Prompt, "ask", staticmethod(interrupt_at_target))
        result = CliRunner().invoke(app, [])
        # The shared interrupt report turns Ctrl+C into exit 130.
        assert result.exit_code == 130, result.output + result.stderr
        assert "Canceled. No files were written." in result.stderr
        assert "--binary mini_pe.exe --toolchain msvc-6.0-sp6" in " ".join(result.stderr.split())
        assert not (tmp_path / "rebrew-project.toml").exists()

    def test_eof_at_prompt_echoes_answers_and_exits_130(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Ctrl+D at a prompt is the same abort as Ctrl+C: recovery line, 130.

        Without the EOF arm Rich's EOFError reached click, which printed a
        bare ``Aborted.`` and exited 1 (the mismatch code) with no next step.
        """
        from rebrew.init import Prompt

        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        monkeypatch.chdir(tmp_path)

        def eof_at_first(prompt: str = "", **kwargs: Any) -> Any:
            raise EOFError

        monkeypatch.setattr(Prompt, "ask", staticmethod(eof_at_first))
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 130, result.output + result.stderr
        assert "Canceled. No files were written." in result.stderr
        assert "--no-wizard" in result.stderr
        assert not (tmp_path / "rebrew-project.toml").exists()


class TestWizardFullyFlagged:
    """A fully-flagged run with the gate forced on produces zero prompts."""

    def test_zero_prompt_calls(self, tmp_path: Path, monkeypatch) -> None:
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        result = CliRunner().invoke(
            app,
            [
                "--target",
                "mytarget",
                "--binary",
                "mini_pe.exe",
                "--toolchain",
                "msvc-6.0",
                "--write-completions",
            ],
        )
        assert result.exit_code == 0, result.output + result.stderr
        content = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        assert 'default_target = "mytarget"' in content
        assert 'profile = "msvc-6.0"' in content
        # wizard-active extras still fire on the forced-on gate
        assert "Toolchain image rebrew/msvc:6.0-win32: built" in result.stderr
        assert "rebrew doctor" in result.stderr
        assert "rebrew intake" in result.stderr


# ---------------------------------------------------------------------------
# Toolchain image status step (wizard-active runs only)
# ---------------------------------------------------------------------------

_FLAGGED = [
    "--target",
    "t",
    "--binary",
    "mini_pe.exe",
    "--toolchain",
    "msvc-6.0",
    "--write-completions",
]


class TestToolchainImageStep:
    """Image state reporting + optional in-wizard build, fully mocked."""

    def test_missing_image_declined_prints_hint(self, tmp_path: Path, monkeypatch) -> None:
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, False)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, _FLAGGED, input="n\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert "is not built" in result.stderr
        assert "rebrew toolchain build msvc-6.0" in result.stderr

    def test_daemon_error_reports_cause(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain import ToolchainError

        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)

        def _raise(tag: str) -> bool:
            raise ToolchainError("docker image inspect timed out [30s]")

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", _raise)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, _FLAGGED)
        assert result.exit_code == 0, result.output + result.stderr
        assert "not reachable" in result.stderr
        assert "timed out [30s]" in result.stderr

    def test_missing_image_accepted_runs_build(self, tmp_path: Path, monkeypatch) -> None:
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, False)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            shutil,
            "which",
            lambda name, *a, **k: "/fake/rebrew" if name == "rebrew" else None,
        )
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
            if cmd[:3] == ["/fake/rebrew", "toolchain", "build"]:
                calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.utils.run_process_group", _fake_run)
        result = CliRunner().invoke(app, _FLAGGED, input="y\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert calls == [["/fake/rebrew", "toolchain", "build", "msvc-6.0"]]

    def test_build_failure_warns_but_completes(self, tmp_path: Path, monkeypatch) -> None:
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, False)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            shutil,
            "which",
            lambda name, *a, **k: "/fake/rebrew" if name == "rebrew" else None,
        )

        def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
            return SimpleNamespace(returncode=1, stdout="", stderr="")

        monkeypatch.setattr("rebrew.utils.run_process_group", _fake_run)
        result = CliRunner().invoke(app, _FLAGGED, input="y\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert "build failed" in result.stderr

    def test_image_backed_native_profile_offers_build(self, tmp_path: Path, monkeypatch) -> None:
        """mingw-16.2.0 is image-backed now; the wizard offers to build its image
        (rebrew/mingw:16.2.0-win32) like any other profile instead of
        reporting nothing to build."""
        _place_mini_pe(tmp_path)
        _force_wizard(monkeypatch)
        image_present(monkeypatch, False)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            shutil,
            "which",
            lambda name, *a, **k: "/fake/rebrew" if name == "rebrew" else None,
        )
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
            if cmd[:3] == ["/fake/rebrew", "toolchain", "build"]:
                calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.utils.run_process_group", _fake_run)
        flags = [*_FLAGGED]
        flags[flags.index("msvc-6.0")] = "mingw-16.2.0"
        result = CliRunner().invoke(app, flags, input="y\n")
        assert result.exit_code == 0, result.output + result.stderr
        assert "nothing to build" not in result.stderr
        assert calls == [["/fake/rebrew", "toolchain", "build", "mingw-16.2.0"]]

    @pytest.mark.parametrize("present", [True, False, None])
    def test_a_run_without_the_wizard_names_the_missing_image(
        self, tmp_path: Path, monkeypatch, present: bool | None
    ) -> None:
        """The build of the image is the first step; docker out of reach counts as missing."""
        from rebrew.compiler.toolchain import ToolchainError

        def _present(tag: str) -> bool:
            if present is None:
                raise ToolchainError("docker image inspect timed out [30s]")
            return present

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", _present)
        monkeypatch.chdir(tmp_path)
        _no_prompts(monkeypatch)
        result = CliRunner().invoke(app, ["--toolchain", "gcc-12.3.0"])
        assert result.exit_code == 0, result.output + result.stderr
        steps = result.stderr[result.stderr.index("Next steps") :]
        named = "rebrew toolchain build gcc-12.3.0" in steps
        assert named is (not present)
        if named:
            assert steps.index("toolchain build") < steps.index("rebrew todo")

    def test_non_wizard_run_has_no_followup(self, tmp_path: Path, monkeypatch) -> None:
        """A run without the wizard has no image question and no doctor or intake step."""
        image_present(monkeypatch, True)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 0, result.output + result.stderr
        assert "toolchain image" not in result.stderr.lower()
        assert "rebrew doctor" not in result.stderr
        assert "rebrew intake" not in result.stderr
