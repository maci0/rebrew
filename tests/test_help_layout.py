"""The layout every ``--help`` page shares, below Typer."""

from __future__ import annotations

import re

import pytest

from rebrew.help_layout import (
    EXIT_CODES_LINE,
    HelpPage,
    HelpRow,
    HelpSection,
    help_color,
    help_width,
    option_row,
    render_help,
    usage_text,
)

_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def _page(epilog: str = "", options: list[HelpRow] | None = None) -> HelpPage:
    rows = options or [option_row(["--json"], text="Output results as JSON.")]
    return HelpPage(
        usage="rebrew demo [options] <file>",
        summary="Check one file.",
        commands=[],
        options=[HelpSection("Options", rows)],
        epilog=epilog,
    )


class TestOptionRow:
    def test_value_default_and_range_become_tags(self) -> None:
        row = option_row(
            ["--jobs", "-j"], meta="INTEGER RANGE", text="Workers", default="8", value_range="x>=1"
        )
        assert row.flags == "-j, --jobs"
        assert (row.text, row.tags) == ("Workers", ("min: 1", "default: 8"))

    def test_default_written_in_the_text_moves_to_a_tag(self) -> None:
        row = option_row(["--limit"], meta="int", text="Rows to print (default: 50).")
        assert (row.meta, row.text, row.tags) == ("<n>", "Rows to print", ("default: 50",))

    def test_a_flag_has_no_placeholder(self) -> None:
        assert option_row(["--force"], secondary=["--no-force"], meta="<bool>").meta == ""

    def test_text_value_is_named_after_its_option(self) -> None:
        assert option_row(["--toolchain"], meta="TEXT").meta == "<toolchain>"


class TestRenderHelp:
    @pytest.mark.parametrize("width", [40, 60, 80, 100])
    def test_no_line_is_wider_than_the_page(self, width: int) -> None:
        rows = [
            option_row(["--binary"], meta="path", text="Reference binary " * 8),
            option_row(["--a-long-option-that-takes-a-line"], text="Value"),
            option_row(["--expected-digest"], meta="TEXT", text="Digest"),
        ]
        epilog = (
            "[bold]Examples:[/bold]\n\n"
            '  rebrew demo src/game/file.c --binary original/game.exe --note "a b" --json\n\n'
            "[dim]Exit codes: 0 success; 1 mismatch.[/dim]"
        )
        text = render_help(_page(epilog, rows), width, color=False)
        assert max(len(line) for line in text.splitlines()) <= width, text

    def test_the_usage_of_an_error_wraps_as_on_the_page(self) -> None:
        usage = "Usage: rebrew build driver [OPTIONS] {mode} [args]..."
        assert usage_text(usage, 80) == usage
        assert usage_text(usage, 40).splitlines() == [
            "Usage: rebrew build driver [OPTIONS]",
            "       {mode} [args]...",
        ]

    def test_a_cut_example_still_pastes(self) -> None:
        command = 'rebrew demo src/game/file.c --binary original/game.exe --note "a b" --json'
        text = render_help(_page(f"[bold]Examples:[/bold]\n\n  {command}"), 40, color=False)
        block = text.partition("Examples\n")[2]
        assert re.sub(r"\s*\\\n\s*", " ", block).strip() == command

    def test_a_long_label_leaves_its_text_most_of_the_page(self) -> None:
        epilog = "[bold]Files:[/bold]\n\n  <output>/coverage-<target>.toml  One text document per target\n"
        page = _page(epilog)
        narrow = render_help(page, 40, color=False).splitlines()
        start = narrow.index("  <output>/coverage-<target>.toml")
        text = [line.strip() for line in narrow[start + 1 :] if line.strip()]
        assert text[:2] == ["One text document per", "target"]
        assert "  <output>/coverage-<target>.toml  One text" in render_help(page, 100, color=False)

    def test_help_text_reads_as_plain_words(self) -> None:
        abbreviated = option_row(["--flags"], text="Compiler flags, e.g. /O2 /Gd.")
        assert abbreviated.text == "Compiler flags, e.g. /O2 /Gd"
        two = option_row(["--dir"], text="Only this directory (e.g. GAME). Requires --all")
        assert two.text.endswith("Requires --all.")
        quoted = option_row(["--clean"], text="Refused with `--module`")
        assert quoted.text == "Refused with --module"

    def test_tags_name_the_requirement_and_group_the_digits(self) -> None:
        row = option_row(["--max"], meta="int", text="Bytes (required)", default="268435456")
        assert row.text == "Bytes"
        assert row.tags == ("required", "default: 268,435,456")
        assert option_row(["--port"], meta="int", default="8000").tags == ("default: 8000",)

    def test_common_exit_codes_are_one_line_and_own_codes_a_list(self) -> None:
        common = render_help(_page(f"[dim]{EXIT_CODES_LINE}.[/dim]"), 200, color=False)
        assert common.splitlines()[-1].startswith("Exit codes: 0 success; 1 mismatch")
        own = render_help(_page("Exit codes: 0 fresh; 1 stale"), 80, color=False)
        assert own.splitlines()[-3:] == ["Exit codes", "  0    fresh", "  1    stale"]

    def test_color_adds_weight_and_gray_but_no_hue(self) -> None:
        plain = render_help(_page(), 80, color=False)
        painted = render_help(_page(), 80, color=True)
        assert "\x1b" not in plain
        assert _ESCAPE.sub("", painted) == plain
        codes = set(re.findall(r"\x1b\[([0-9;]+)m", painted))
        assert codes <= {"0", "1", "38;5;243", "38;2;113;117;129"}, codes


class TestEnvironment:
    @pytest.mark.parametrize(
        ("name", "value"), [("NO_COLOR", ""), ("TERM", "dumb"), ("FORCE_COLOR", "0")]
    )
    def test_plain_requests_win_on_a_terminal(
        self, monkeypatch: pytest.MonkeyPatch, name: str, value: str
    ) -> None:
        for variable in ("NO_COLOR", "FORCE_COLOR"):
            monkeypatch.delenv(variable, raising=False)
        monkeypatch.setenv("TERM", "xterm-256color")
        monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
        assert help_color() is True
        monkeypatch.setenv(name, value)
        assert help_color() is False

    def test_wide_terminals_keep_a_readable_measure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("COLUMNS", "240")
        assert help_width() == 100
        monkeypatch.setenv("COLUMNS", "72")
        assert help_width() == 72
