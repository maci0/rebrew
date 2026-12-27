"""Terminal reports preserve complete values at ordinary terminal widths."""

from __future__ import annotations

import re
import sys
from io import StringIO
from typing import Any

import pytest
from rich.cells import cell_len
from rich.console import Console
from rich.panel import Panel

from rebrew.utils import TerminalTable


def _render(renderable: object, width: int) -> str:
    buffer = StringIO()
    Console(file=buffer, width=width, height=24, color_system=None, highlight=False).print(
        renderable
    )
    output = buffer.getvalue()
    assert all(cell_len(line) <= width for line in output.splitlines())
    return output


class TestTerminalTable:
    @pytest.mark.parametrize("width", [60, 80, 100, 120])
    @pytest.mark.parametrize("panel", [False, True])
    def test_crowded_table_keeps_verdicts_and_numbers(self, width: int, panel: bool) -> None:
        table = TerminalTable(title="Results", caption="Stored verdicts")
        table.add_column("VA", width=12, no_wrap=True)
        table.add_column("Symbol", width=40, no_wrap=True)
        table.add_column("Status", width=16, no_wrap=True)
        table.add_column("Match %", width=8, no_wrap=True, justify="right")
        table.add_column("Bytes", width=12, no_wrap=True, justify="right")
        for name in ("日本語_function", "another_function"):
            table.add_row("0x00401000", name, "NEAR_MATCHING", "99.9%", "123456789B")
        output = _render(Panel(table) if panel else table, width)
        for value in (
            "Results",
            "Stored verdicts",
            "0x00401000",
            "日本語_function",
            "another_function",
            "NEAR_MATCHING",
            "99.9%",
            "123456789B",
        ):
            assert value in output
        assert "…" not in output

    def test_piped_table_is_plain_columns(self) -> None:
        """No rule and no trailing spaces, so a pipe can cut the columns."""
        table = TerminalTable(title="Results")
        table.add_column("Status")
        table.add_column("Count", justify="right")
        table.add_row("EXACT", "123")
        assert _render(table, 80) == "Results\nStatus  Count\nEXACT     123\n"

    def test_terminal_table_rules_its_head(self) -> None:
        table = TerminalTable()
        table.add_column("Status")
        table.add_column("Count")
        table.add_row("EXACT", "123")
        buffer = StringIO()
        Console(file=buffer, width=80, force_terminal=True, no_color=True).print(table)
        lines = re.sub(r"\x1b\[[0-9;]*m", "", buffer.getvalue()).splitlines()
        assert lines == ["Status  Count", "─" * 13, "EXACT     123"]

    def test_title_does_not_wrap_to_the_table(self) -> None:
        table = TerminalTable(title="Compiled library functions by provider")
        table.add_column("A")
        table.add_row("1")
        assert _render(table, 80).splitlines()[0] == "Compiled library functions by provider"

    def test_numbers_align_right_and_addresses_left(self) -> None:
        table = TerminalTable()
        for name in ("Address here", "Bytes here", "Name"):
            table.add_column(name)
        table.add_row("0x00401000", "8 B", "a")
        table.add_row("0x00402000", "1,024 B", "b")
        _, first, second = _render(table, 80).splitlines()
        assert first == "0x00401000           8 B  a"
        assert second == "0x00402000       1,024 B  b"

    def test_narrow_table_moves_text_under_its_row(self) -> None:
        table = TerminalTable()
        table.add_column("VA", no_wrap=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Reason")
        table.add_column("Note")
        table.add_row("0x00401000", "NEAR_MATCHING", "the register order differs in two places", "")
        lines = _render(table, 44).splitlines()
        assert lines[1] == "0x00401000  NEAR_MATCHING"
        assert lines[2:] == ["  the register order differs in two places"]
        assert "Note" not in "\n".join(lines)

    def test_two_moved_columns_keep_their_labels(self) -> None:
        table = TerminalTable()
        table.add_column("VA", no_wrap=True)
        table.add_column("Reason")
        table.add_column("Source")
        table.add_row("0x00401000", "register order differs", "src/game/actor_move.c")
        lines = _render(table, 32).splitlines()
        assert lines[1] == "0x00401000"
        assert lines[2:] == [
            "  Reason  register order differs",
            "  Source  src/game/actor_move.c",
        ]

    def test_empty_table_keeps_headers_and_footer(self) -> None:
        table = TerminalTable(show_footer=True)
        table.add_column("Symbol", width=80, footer="Total")
        table.add_column("Bytes", width=80, footer="123456789B")
        output = _render(table, 60)
        for value in ("Symbol", "Bytes", "Total", "123456789B"):
            assert value in output

    def test_fixed_column_does_not_clip_large_number(self) -> None:
        table = TerminalTable()
        table.add_column("Bytes", width=4, no_wrap=True, overflow="ellipsis")
        table.add_row("123456789B")
        assert "123456789B" in _render(table, 120)

    def test_resize_does_not_mutate_columns(self) -> None:
        table = TerminalTable()
        table.add_column("Symbol", width=45)
        table.add_column("Status", width=25, no_wrap=True)
        table.add_row("function_name", "INTERNAL_ERROR")
        wide = _render(table, 120)
        assert "INTERNAL_ERROR" in _render(table, 60)
        assert _render(table, 120) == wide

    def test_wrapped_unicode_and_markup_keep_all_content(self) -> None:
        table = TerminalTable()
        table.add_column("Name", width=80)
        table.add_column("Status", no_wrap=True)
        table.add_row("[cyan]" + "名" * 45 + "[/cyan]", "SIZE_MISMATCH")
        output = _render(table, 60)
        assert output.count("名") == 45
        assert "[cyan]" not in output
        assert "SIZE_MISMATCH" in output


class TestReports:
    @pytest.mark.parametrize("width", [60, 80, 100, 120])
    def test_error_wraps_message_and_keeps_hint_on_its_own_line(
        self, monkeypatch: pytest.MonkeyPatch, width: int
    ) -> None:
        import typer

        import rebrew.cli as cli

        buffer = StringIO()
        monkeypatch.setattr(
            cli,
            "console",
            Console(file=buffer, width=width, height=24, color_system=None, force_terminal=True),
        )
        hint = "Pass --yes to skip the prompt."
        with pytest.raises(typer.Exit):
            cli.error_exit("Could not load " + "/long-directory" * 12, hint=hint)
        output = buffer.getvalue()
        assert all(cell_len(line) <= width for line in output.splitlines())
        assert output.splitlines()[-1] == f"hint: {hint}"
        assert output.count("/") == 12

    @pytest.mark.parametrize("width", [60, 80, 100, 120])
    def test_verification_keeps_measured_values(
        self, monkeypatch: pytest.MonkeyPatch, width: int
    ) -> None:
        import rebrew.verify.cli as verify

        buffer = StringIO()
        monkeypatch.setattr(
            verify, "console", Console(file=buffer, width=width, height=24, color_system=None)
        )
        verify.render_verify_summary(
            [
                {
                    "va": "0x00401000",
                    "name": "function_name",
                    "size": 123456,
                    "status": "NEAR_MATCHING",
                    "match_percent": 99.99,
                    "delta": 12345,
                    "similarity": 98.7,
                },
            ]
        )
        output = buffer.getvalue()
        assert all(cell_len(line) <= width for line in output.splitlines())
        for value in ("0x00401000", "123,456 B", "NEAR_MATCHING", "99.9%", "12,345 B", "98.7%"):
            assert value in output

    def test_narrow_instruction_diff_prints_an_equal_instruction_once(self) -> None:
        from rebrew.matcher.scoring import print_diff_summary

        same = {"bytes": "8b07", "disasm": "mov eax, dword ptr [rdi]"}
        summary = {
            "summary": {"structural": 1, "exact": 1},
            "target_size": 7,
            "candidate_size": 7,
            "instructions": [
                {"match": "==", "target": same, "candidate": dict(same)},
                {
                    "match": "**",
                    "target": {"bytes": "bae7030000", "disasm": "mov edx, 0x3e7"},
                    "candidate": {"bytes": "bae6030000", "disasm": "mov edx, 0x3e6"},
                },
            ],
        }
        lines: list[str] = []
        print_diff_summary(summary, width=80, write=lines.append)
        assert lines[1:5] == [
            "Match  Side       Bytes       Disassembly",
            "==                8b07        mov eax, dword ptr [rdi]",
            "**     target     bae7030000  mov edx, 0x3e7",
            "       candidate  bae6030000  mov edx, 0x3e6",
        ]
        wide: list[str] = []
        print_diff_summary(summary, width=140, write=wide.append)
        assert "Candidate disassembly" in wide[1]
        assert len(wide) == len(lines) - 1

    @pytest.mark.parametrize("width", [60, 80, 100, 120])
    def test_instruction_diff_stays_within_width(self, width: int) -> None:
        from rebrew.matcher.scoring import print_diff_summary

        lines: list[str] = []
        print_diff_summary(
            {
                "summary": {},
                "instructions": [
                    {
                        "match": "**",
                        "target": {"bytes": "83ec10", "disasm": "sub esp, 0x10"},
                        "candidate": {"bytes": "83ec20", "disasm": "sub esp, 0x20"},
                    },
                ],
            },
            width=width,
            write=lines.append,
        )
        table = "\n".join(lines[1 : lines.index("")])
        assert all(cell_len(line) <= width for line in table.splitlines())
        for value in ("83ec10", "83ec20", "sub esp, 0x10", "sub esp, 0x20", "**"):
            assert value in table


class TestSectionSpacing:
    """A heading or titled table has one blank line above it, unless it comes first."""

    @staticmethod
    def _printed(*prints: Any) -> str:
        from rebrew.utils import make_stdout_console

        stdout = make_stdout_console()
        stdout.file = StringIO()
        for objects in prints:
            stdout.print(*objects)
        return stdout.file.getvalue()

    def test_output_never_opens_with_a_blank_line(self) -> None:
        assert self._printed((), ("\nFirst",)) == "First\n"
        assert self._printed(("[bold]Heading[/bold]",)) == "Heading\n"

    def test_headings_and_titled_tables_take_one_blank_line(self) -> None:
        table = TerminalTable(title="Sections")
        table.add_column("Name")
        table.add_row(".text")
        text = self._printed(
            ("game",), ("[bold]Heading[/bold]",), ("row",), (), (table,), (), ("\nLast",)
        )
        assert text.splitlines() == [
            "game", "", "Heading", "row", "", "Sections", "Name", ".text", "", "Last",
        ]  # fmt: skip

    def test_a_bold_word_in_a_line_is_not_a_heading(self) -> None:
        assert self._printed(("a",), ("[bold]b[/bold] c",)) == "a\nb c\n"

    def test_shared_console_starts_over_with_a_new_stderr(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.utils import _LazyConsole

        monkeypatch.delenv("COLUMNS", raising=False)
        shared = _LazyConsole()
        shared.print("[bold]One[/bold]")
        shared.print("[bold]Two[/bold]")
        assert capsys.readouterr().err == "One\n\nTwo\n"
        monkeypatch.setattr("sys.stderr", StringIO())
        shared.print("[bold]Three[/bold]")
        assert sys.stderr.getvalue() == "Three\n"  # ty: ignore[unresolved-attribute]


class TestHangingText:
    @staticmethod
    def _lines(text: str, width: int) -> list[str]:
        from rich.text import Text

        from rebrew.utils_runtime import hanging_text

        return hanging_text(Text.from_markup(text), width).plain.split("\n")

    @pytest.mark.parametrize(
        ("text", "lines"),
        [
            ("  flags:  -O1 -O2, -fno-builtin", ["  flags:  -O1 -O2,", " " * 10 + "-fno-builtin"]),
            (
                "  note: compiler family not identified",
                ["  note: compiler family", "        not identified"],
            ),
            ("  No match  _f: best score 58", ["  No match  _f: best", "            score 58"]),
            ("  a.md:1: W033: one two three four", ["  a.md:1: W033: one two", "    three four"]),
            ("  a long line without any label", ["  a long line without any", "  label"]),
            ("a paragraph at the left edge wraps", ["a paragraph at the left", "edge wraps"]),
        ],
    )
    def test_item_goes_on_below_its_text(self, text: str, lines: list[str]) -> None:
        assert self._lines(text, 25) == lines

    def test_path_breaks_after_a_slash(self) -> None:
        path = "/demo/proj/.rebrew/source-backups/fcn_00401290.c.orig"
        lines = self._lines(f"Copy: {path}", 30)
        assert lines == ["Copy: /demo/proj/.rebrew/", "source-backups/", "fcn_00401290.c.orig"]

    def test_name_longer_than_a_line_is_not_lost(self) -> None:
        lines = self._lines("  " + "x" * 50, 20)
        assert all(len(line) <= 20 for line in lines)
        assert "".join(line.strip() for line in lines) == "x" * 50

    def test_styles_survive_the_wrap(self) -> None:
        from rich.text import Text

        from rebrew.utils_runtime import hanging_text

        wrapped = hanging_text(Text.from_markup("  note: one two [red]three four[/red]"), 17)
        assert wrapped.plain == "  note: one two\n        three\n        four"
        styled = {wrapped.plain[span.start : span.end].strip() for span in wrapped.spans}
        assert styled == {"three", "four"}
