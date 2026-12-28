"""Terminal reports preserve complete values at ordinary terminal widths."""

from __future__ import annotations

import re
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

    def test_a_moved_middle_column_keeps_its_label(self) -> None:
        table = TerminalTable()
        for head in ("Name", "Users", "Declared in"):
            table.add_column(head)
        table.add_row("g_seed", "fcn_004012c0.c, fcn_004012e0.c", "fcn_004012c0.c")
        assert _render(table, 32).splitlines()[1:] == [
            "g_seed  fcn_004012c0.c",
            "  Users  fcn_004012c0.c,",
            "         fcn_004012e0.c",
        ]

    def test_a_moved_middle_column_of_phrases_needs_no_label(self) -> None:
        table = TerminalTable()
        for head in ("VA", "Reason", "Source"):
            table.add_column(head)
        table.add_row("0x00401000", "14 bytes differ in the first 50 B", "fcn_00401000.c")
        assert _render(table, 34).splitlines()[1:] == [
            "0x00401000  fcn_00401000.c",
            "  14 bytes differ in the first 50",
            "  B",
        ]

    def test_narrow_list_of_fields_has_no_column_names(self) -> None:
        from rebrew.present import field_list

        fields = field_list([("Rich header hash", "0123456789abcdef" * 4), ("Size", "9 B")])
        assert _render(fields, 100).splitlines()[1] == "Size              9 B"
        assert _render(fields, 40).splitlines() == [
            "Rich header hash",
            "  0123456789abcdef0123456789abcdef012345",
            "  6789abcdef0123456789abcdef",
            "Size",
            "  9 B",
        ]

    def test_a_field_with_two_values_has_no_empty_line(self) -> None:
        from rebrew.present import field_list

        notes = ["Detect It Easy not available", ".eh_frame section present"]
        fields = field_list([("Evidence", notes[0]), ("", notes[1])])
        assert _render(fields, 34).splitlines() == ["Evidence", *(f"  {note}" for note in notes)]

    def test_a_stacked_label_is_not_cut_inside_a_word(self) -> None:
        table = TerminalTable()
        table.add_column("Section")
        for head in ("VA", "Size", "Raw size", "Characteristics"):
            table.add_column(head, justify="right")
        table.add_row(".eh_frame", "0x00401000", "29,572 B", "29,696 B", "0x60000060")
        assert _render(table, 40).splitlines()[-1] == "Characteristics  0x60000060"

    def test_a_value_with_a_long_word_stands_below_its_label(self) -> None:
        table = TerminalTable()
        for head in ("VA", "Source", "Characteristics"):
            table.add_column(head)
        names = "IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_READ"
        table.add_row("0x00401000", "src/game/actor_move.c", names)
        table.add_row("0x00402000", "main.c", "0123456789abcdef" * 2)
        assert _render(table, 32).splitlines()[1:] == [
            "0x00401000",
            "  Source",
            "    src/game/actor_move.c",
            "  Characteristics",
            "    IMAGE_SCN_MEM_DISCARDABLE,",
            "    IMAGE_SCN_MEM_READ",
            "0x00402000",
            "  Source           main.c",
            # No line holds this word, so it stays beside its label.
            "  Characteristics  0123456789abc",
            "                   def0123456789",
            "                   abcdef",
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

    def test_instruction_diff_has_the_head_of_every_table_on_a_terminal(self) -> None:
        from rebrew.matcher.scoring import print_diff_summary

        same = {"bytes": "c3", "disasm": "ret"}
        summary = {
            "summary": {"exact": 1},
            "instructions": [{"match": "==", "target": same, "candidate": dict(same)}],
        }
        buffer = StringIO()
        console = Console(
            file=buffer, force_terminal=True, width=100, height=40, color_system="truecolor"
        )
        console.no_color = False
        print_diff_summary(summary, write=lambda line: console.print(line), console=console)
        lines = buffer.getvalue().splitlines()
        assert lines[1].startswith("\x1b[2mTarget bytes")
        assert set(re.sub(r"\x1b\[[0-9;]*m", "", lines[2])) == {"─"}
        assert lines[3].split() == ["c3", "ret", "==", "c3", "ret"]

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

        stdout, written = make_stdout_console(), StringIO()
        stdout.file = written
        for objects in prints:
            stdout.print(*objects)
        return written.getvalue()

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
        stderr = StringIO()
        monkeypatch.setattr("sys.stderr", stderr)
        shared.print("[bold]Three[/bold]")
        assert stderr.getvalue() == "Three\n"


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
            ("  3. one two three four five", ["  3. one two three four", "     five"]),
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


def _screen(monkeypatch: pytest.MonkeyPatch, *modules: Any, color: bool = False) -> StringIO:
    """A terminal of 120 columns as the console of *modules*."""
    buffer = StringIO()
    screen = Console(
        file=buffer,
        width=120,
        force_terminal=True,
        color_system="truecolor" if color else None,
        highlight=False,
    )
    for module in modules:
        monkeypatch.setattr(module, "console", screen)
    return buffer


class TestReportLines:
    @pytest.mark.parametrize(
        ("text", "shown"),
        [
            ("Source file not found: a.c", "source file not found: a.c"),
            ("A SOURCE argument is required", "a SOURCE argument is required"),
            ("VA 0x00401000 is outside", "VA 0x00401000 is outside"),
            ("Docker is not running", "Docker is not running"),
            ("COMPILE_ERROR: a.c:7:8", "COMPILE_ERROR: a.c:7:8"),
            ("--keep must be at least 1", "--keep must be at least 1"),
        ],
    )
    def test_error_starts_in_lower_case_on_a_terminal(
        self, text: str, shown: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import utils

        assert utils.error_text(text) == text
        _screen(monkeypatch, utils)
        assert utils.error_text(text) == shown

    @pytest.mark.parametrize(
        ("target", "compiled", "shown"),
        [
            ("mov edx, 1", "mov edx, 2", "target: mov edx, 1  vs  compiled: mov edx, 2"),
            ("push rbx", "", "target has extra instruction: push rbx"),
            ("", "push r12", "compiled has extra instruction: push r12"),
        ],
    )
    def test_first_mismatch_names_its_category(
        self, target: str, compiled: str, shown: str
    ) -> None:
        from rebrew.compare.near_diag import _print_first_mismatch

        buffer = StringIO()
        first = {
            "offset": 0x401294,
            "category": "structural",
            "target": target,
            "compiled": compiled,
        }
        _print_first_mismatch(Console(file=buffer, width=120), first)
        assert buffer.getvalue() == f"  first mismatch: 0x00401294 (structural)  {shown}\n"

    def test_built_line_has_the_whole_function(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.result import CompareResult
        from rebrew.verify import test as verify_test

        buffer = _screen(monkeypatch, verify_test)
        verify_test._print_compare_result(
            CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=50.0,
                delta=4,
                obj_bytes=b"\x90\xc3",
                reloc_offsets=[],
                full_obj_size=3,
                full_obj_bytes=b"\x90\xc3\xcc",
            ),
            b"\x91\xc3",
        )
        said = buffer.getvalue()
        assert said.startswith("SIZE_MISMATCH: 1 of 2 shared bytes match. Built 1 B longer.\n")
        assert "Target  2 B  91c3\nBuilt   3 B  90c3cc\n" in said
        assert said.endswith("relocations:\n  0x0000  91 → 90\n  0x0002  built only  cc\n")

    def test_the_bytes_of_the_longer_side_are_cut_with_a_mark(self) -> None:
        from rebrew.verify.test import _unshared_row

        assert _unshared_row(b"\x90" * 30, b"\x90" * 2) == (
            f"  0x0002 to 0x001d  target only  {'90' * 16}…"
        )
        assert _unshared_row(b"\x90", b"\x91") == ""

    def test_long_bytes_wrap_under_their_column(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify import test as verify_test

        screen = Console(file=StringIO(), force_terminal=True, width=41, height=40)
        monkeypatch.setattr(verify_test, "console", screen)
        assert verify_test._hex_rows(bytes(range(14)), b"\xc3").splitlines() == [
            "Target  14 B  000102030405060708090a0b0c",
            "              0d",
            "Built    1 B  c3",
        ]
        monkeypatch.setattr(verify_test, "console", Console(file=StringIO(), width=41))
        assert verify_test._hex_rows(bytes(range(14)), b"\xc3").splitlines() == [
            "Target  14 B  000102030405060708090a0b0c0d",
            "Built   1 B  c3",
        ]

    def test_failures_stand_in_one_order(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify import cli

        buffer = _screen(monkeypatch, cli)
        shared = "1 of 48 bytes"
        rows = {
            va: {"va": f"0x{va:08x}", "status": "STUB", "match_percent": 2.0}
            for va in (0x401000, 0x401010, 0x401020)
        }
        reasons = {0x401000: shared, 0x401010: "1 of 50 bytes", 0x401020: shared}
        cli._print_failures(
            [(SourceBinding(va=va, name=f"f_{va:x}"), reasons[va]) for va in reversed(reasons)],
            rows,
        )
        assert re.findall(r"^\s*(0x[0-9a-f]{8})", buffer.getvalue(), re.MULTILINE) == [
            "0x00401000",
            "0x00401010",
            "0x00401020",
        ]

    def test_empty_section_stands_apart_from_a_table(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.binary import describe

        buffer = _screen(monkeypatch, describe)
        after_table = describe._print_section("Callers", ("Name",), [("f",)], after_table=True)
        for title in ("Strings", "Imports"):
            after_table = describe._print_section(title, ("VA",), [], after_table=after_table)
        assert buffer.getvalue().endswith("f\n\nStrings: none\nImports: none\n")

    def test_progress_note_stands_under_its_bar(self) -> None:
        from rebrew.todo import render

        buffer = StringIO()
        render.render_matched_headline(
            1,
            2,
            accounted_bytes=10,
            text_bytes=20,
            out_console=Console(file=buffer, width=120, highlight=False),
        )
        lines = buffer.getvalue().splitlines()
        assert lines[0].startswith("Code account  50.0% of virtual .text")
        assert lines[2].startswith("Matched functions, identified libraries")

    def test_guide_has_no_colors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import skills

        buffer = StringIO()
        screen = Console(file=buffer, width=120, force_terminal=True, color_system="truecolor")
        monkeypatch.setattr(skills, "_get_stdout_console", lambda: screen)
        guide = "# One\n\n## Two\n\nSee [the guide](a.md).\n\n> [!CAUTION]\n> Data.\n"
        skills._print_guide(f"{guide}\n| Signal | Fix |\n|---|---|\n| XX | bind |\n\nEnd.\n")
        assert "Caution:" in buffer.getvalue() and "[!CAUTION]" not in buffer.getvalue()
        codes = set(re.findall(r"\x1b\[([\d;]*)m", buffer.getvalue()))
        assert codes <= {"", "0", "1", "2", "4", "1;4"}, codes
        lines = re.sub(r"\x1b\[[\d;]*m", "", buffer.getvalue()).splitlines()
        table = next(n for n, line in enumerate(lines) if "Signal" in line)
        assert [bool(line) for line in lines[table - 2 : table]] == [True, False]
        assert lines[-2:] == ["", "End."] and lines[-3].split() == ["XX", "bind"]

    def test_address_table_names_both_addresses_and_the_shift(self) -> None:
        from rebrew.present import address_table

        buffer = StringIO()
        rows = [
            {"symbol": "alpha", "expected": "0x1000", "actual": "0x1010"},
            {"symbol": "beta", "expected": 0x2000, "actual": 0x1FF8},
            {"symbol": "gamma", "expected": "0x3000", "actual": None},
        ]
        Console(file=buffer, width=80).print(address_table(rows))
        lines = [line.split() for line in buffer.getvalue().splitlines()]
        assert lines[0] == ["Symbol", "Reference", "Built", "Shift"]
        assert lines[-3:] == [
            ["alpha", "0x00001000", "0x00001010", "+0x10"],
            ["beta", "0x00002000", "0x00001ff8", "-0x8"],
            ["gamma", "0x00003000", "missing", "-"],
        ]
