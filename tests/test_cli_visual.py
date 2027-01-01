"""Terminal layout shared by the progress commands.

These tests call the renderers the commands print with, and check the plain
text: titles stay short, a partial bar is mixed, a full bar has no empty
cells, and a second percentage is labeled as a different quantity.
"""

from __future__ import annotations

from io import StringIO
from typing import Any

import pytest
from rich.console import Console

from rebrew.present import BAR_WIDTH, bar_plain, count_column, filled_cells, ratio_bar


def test_stdout_console_registry_releases_dropped_consoles() -> None:
    # A long-lived host drives --version/listing repeatedly; each call built
    # a console the strong registry pinned forever. Dropped consoles must
    # leave the registry while a held one stays registered (and silenced).
    import gc
    import weakref

    from rebrew.utils import STDOUT_CONSOLES, make_stdout_console, snapshot_stdout_consoles

    refs = []
    # No collection may promote a console, so the youngest generation holds them all.
    gc.disable()
    try:
        for _ in range(8):
            transient = make_stdout_console()
            refs.append(weakref.ref(transient))
            del transient
        gc.collect(0)
    finally:
        gc.enable()
    assert all(ref() is None for ref in refs)
    held = make_stdout_console()
    assert held in STDOUT_CONSOLES
    assert held in snapshot_stdout_consoles()


def test_no_color_disables_stdout_consoles() -> None:
    # --no-color/NO_COLOR strips ANSI from piped stdout (--version, skills
    # show) and stderr; otherwise screen readers get escape codes.
    from rebrew.cli import disable_color
    from rebrew.utils import STDOUT_CONSOLES, make_stdout_console

    out = make_stdout_console()
    assert out in STDOUT_CONSOLES
    disable_color()
    assert out.no_color is True


def test_configure_rich_utils_wraps_once_under_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Help/error hooks call _configure_rich_utils from whichever thread formats
    # first; racing threads must not stack rich_format_error hooks (each would
    # re-enter _write_error for one error).
    import threading

    from thread_util import join_all
    from typer import rich_utils as ru

    import rebrew.cli as cli

    original = ru.rich_format_error
    monkeypatch.setattr(cli, "_rich_utils_configured", False)
    monkeypatch.setattr(ru, "rich_format_error", original, raising=False)
    barrier = threading.Barrier(16, timeout=30)

    def run() -> None:
        barrier.wait()
        cli._configure_rich_utils()

    threads = [threading.Thread(target=run) for _ in range(16)]
    for thread in threads:
        thread.start()
    join_all(threads)
    wrapped = ru.rich_format_error
    assert getattr(wrapped, "_rebrew_hook", False)
    depth = 0
    seen = wrapped
    while getattr(seen, "_rebrew_hook", False):
        depth += 1
        cells = [cell.cell_contents for cell in (seen.__closure__ or ())]
        nested = [cell for cell in cells if getattr(cell, "_rebrew_hook", False)]
        if not nested:
            break
        seen = nested[0]
    assert depth == 1
    monkeypatch.setattr(ru, "rich_format_error", original, raising=False)
    monkeypatch.setattr(cli, "_rich_utils_configured", True)


def test_configure_rich_utils_reentrant_on_configuring_thread() -> None:
    # _configure_rich_utils holds _invocation_lock while publishing the
    # rich_show hook; the hook's context-less branch re-acquires the same
    # lock on that thread. A plain Lock self-deadlocks there.
    import threading

    import rebrew.cli as cli

    done = threading.Event()

    def run() -> None:
        with cli._invocation_lock:
            cli._configure_rich_utils()
        done.set()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert done.wait(timeout=10), "_configure_rich_utils deadlocked on its configuring thread"


def _console(monkeypatch: pytest.MonkeyPatch, module: object) -> StringIO:
    buf = StringIO()
    monkeypatch.setattr(
        module,
        "console",
        Console(
            file=buf, force_terminal=True, width=120, height=40, no_color=True, highlight=False
        ),
    )
    return buf


def _bar_line(text: str, width: int = BAR_WIDTH) -> str:
    for line in text.splitlines():
        blocks = "".join(ch for ch in line if ch in "█░")
        if len(blocks) >= width and set(blocks) <= {"█", "░"}:
            return blocks[:width]
    raise AssertionError("no bar line in:\n" + text)


def test_full_bar_has_no_empty_cells() -> None:
    assert filled_cells(10, 10) == BAR_WIDTH
    assert bar_plain(10, 10) == "█" * BAR_WIDTH


def test_zero_bar_has_no_filled_cells() -> None:
    assert filled_cells(0, 10) == 0
    assert bar_plain(0, 10) == "░" * BAR_WIDTH


def test_large_magnitudes_do_not_overflow_before_division() -> None:
    # width * part overflows to inf for part near float max, which used to
    # make a ~91% bar read as empty (and a >100% bar ambiguous).
    assert filled_cells(1e308, 1.1e308) == 36
    assert filled_cells(5e307, 1e308) == 20
    assert filled_cells(1.7e308, 1.7e308) == BAR_WIDTH


def test_filled_cells_float_exact_share_does_not_truncate() -> None:
    # 100 * (29.0 / 100.0) is 28.999... in float; int() filled 28 cells for
    # an exact 29%. The float lane floors the exact quotient.
    assert filled_cells(29.0, 100.0, width=100) == 29
    assert filled_cells(57.0, 100.0, width=100) == 57


def test_filled_cells_clamps_over_full_ratio() -> None:
    assert filled_cells(20, 10) == BAR_WIDTH
    assert bar_plain(20, 10) == "█" * BAR_WIDTH


def test_filled_cells_rejects_negative_and_zero_whole() -> None:
    assert filled_cells(-5, 10) == 0
    assert filled_cells(5, -10) == 0
    assert filled_cells(5, 0) == 0
    assert bar_plain(5, 0) == "░" * BAR_WIDTH


def test_filled_cells_rejects_non_finite_inputs() -> None:
    inf = float("inf")
    nan = float("nan")
    assert filled_cells(inf, 10) == 0
    assert filled_cells(nan, 10) == 0
    assert filled_cells(5, inf) == 0
    assert filled_cells(5, nan) == 0
    assert filled_cells(inf, inf) == 0


def test_filled_cells_tiny_positive_share_gets_one_cell() -> None:
    assert filled_cells(0.001, 10) == 1
    assert bar_plain(0.001, 10) == "█" + "░" * (BAR_WIDTH - 1)


def test_filled_cells_huge_ints_do_not_overflow() -> None:
    assert filled_cells(10**400, 10**400) == BAR_WIDTH
    assert filled_cells(10**400, 2 * 10**400) == 20
    assert filled_cells(1, 10**400) == 1
    assert filled_cells(10**400, 1) == BAR_WIDTH
    assert filled_cells(True, 10) == 0
    assert filled_cells(1, True) == 0
    assert filled_cells(10**400, 1e308) == BAR_WIDTH
    assert filled_cells(1.0, 10**400) == 1


def test_filled_cells_custom_width() -> None:
    assert filled_cells(1, 2, width=10) == 5
    assert bar_plain(1, 2, width=10) == "█" * 5 + "░" * 5
    assert filled_cells(0, 10, width=10) == 0
    assert bar_plain(0, 10, width=10) == "░" * 10


def test_bar_rejects_invalid_width_without_crashing() -> None:
    # filled_cells maps a bool / non-int / non-positive width to 0 cells;
    # bar_plain and ratio_bar must agree, not crash on width-filled. Invalid
    # widths are cast through Any to keep the out-of-contract call visible.
    bad_widths: list[Any] = [2.5, True]
    assert all(isinstance(width, (float, bool)) for width in bad_widths)
    assert bar_plain(1, 2, width=bad_widths[0]) == ""
    assert bar_plain(1, 2, width=bad_widths[1]) == ""
    assert str(ratio_bar(1, 2, width=bad_widths[0])) == ""


def test_ratio_bar_spans_match_filled_cells() -> None:
    bar = ratio_bar(1, 2, verified=True)
    assert str(bar) == bar_plain(1, 2)
    assert [(s.start, s.end, s.style) for s in bar.spans] == [(0, 20, "green"), (20, 40, "dim")]


def test_ratio_bar_full_and_empty() -> None:
    full = ratio_bar(10, 10, verified=True)
    assert str(full) == "█" * BAR_WIDTH
    assert [(s.start, s.end, s.style) for s in full.spans] == [(0, BAR_WIDTH, "green")]
    empty = ratio_bar(0, 10)
    assert str(empty) == "░" * BAR_WIDTH
    assert [(s.start, s.end, s.style) for s in empty.spans] == [(0, BAR_WIDTH, "dim")]


def test_ratio_bar_is_green_only_for_verified_bytes() -> None:
    """Green means byte-identical, so a share of anything else keeps the text color."""
    assert "green" not in {span.style for span in ratio_bar(1, 2).spans}


def test_count_column_is_fixed_width_right_aligned() -> None:
    from rich.table import Table

    table = Table()
    count_column(table, "Count", width=12)
    cols = list(table.columns)
    assert len(cols) == 1
    col = cols[0]
    assert col.justify == "right"
    assert col.width == 12
    assert col.no_wrap is True
    assert col.overflow == "ellipsis"


def test_status_explains_unverified_data(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.status.render as status_render
    from rebrew.status import StatusReport, render_terminal

    buf = _console(monkeypatch, status_render)
    render_terminal(
        StatusReport(
            target="client.exe",
            data_unchecked=2,
            data_total_bytes=100,
            data_bytes={"drift": 0, "unchecked": 20, "untracked": 80},
        )
    )
    output = buf.getvalue()
    assert "No data bytes are verified yet" in output
    assert "A matching function says nothing about data" in output
    assert "0.0% of .data and .rdata verified" in output


def test_partial_bar_is_mixed() -> None:
    bar = bar_plain(1, 2)
    # Half fill is exact integer division: a floor/ceil drift or a
    # always-mixed ``0 < n < width`` check would still pass 1 or 39 cells.
    assert bar == "█" * (BAR_WIDTH // 2) + "░" * (BAR_WIDTH // 2)
    assert bar.count("█") + bar.count("░") == BAR_WIDTH


def test_status_bars_are_labeled(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.status.render as status_render
    from rebrew.status import StatusReport, render_terminal

    buf = _console(monkeypatch, status_render)
    render_terminal(
        StatusReport(
            target="server.dll",
            binary="/home/tester/server.dll",
            arch="x86_32",
            total_functions=4,
            covered_functions=4,
            status_counts={"EXACT": 2, "RELOC": 2},
            matched_bytes=50,
            total_text_bytes=100,
            data_verified=1,
            data_unchecked=1,
            data_verified_bytes=25,
            data_total_bytes=100,
            data_sections={".data": {"verified": 1, "drift": 0, "unchecked": 1}},
        )
    )
    out = buf.getvalue()
    assert "/home/" not in out.split("╮", 1)[0]
    assert "50.0% of virtual .text" in out
    assert "25.0% of .data and .rdata verified" in out
    text_bar = _bar_line(out)
    assert "█" in text_bar and "░" in text_bar


def test_status_full_text_bar_is_solid(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.status.render as status_render
    from rebrew.status import StatusReport, render_terminal

    buf = _console(monkeypatch, status_render)
    render_terminal(
        StatusReport(
            target="server.dll",
            binary="server.dll",
            total_functions=1,
            covered_functions=1,
            status_counts={"EXACT": 1},
            matched_bytes=80,
            total_text_bytes=80,
        )
    )
    bar = _bar_line(buf.getvalue())
    assert "░" not in bar
    assert bar.count("█") == BAR_WIDTH


def test_data_summary_bar_matches_section(monkeypatch: pytest.MonkeyPatch) -> None:
    from rebrew.data.render import render_summary
    from rebrew.data.scan import GlobalEntry, ScanResult

    buf = StringIO()
    console = Console(
        file=buf, force_terminal=True, width=160, height=40, no_color=True, highlight=False
    )
    scan = ScanResult(
        globals={
            "g_x": GlobalEntry(
                name="g_x", va=0x1000, type_str="int", section=".data", annotated=True
            )
        }
    )
    render_summary(console, scan, {".data": {"va": 0x1000, "size": 256}})
    out = buf.getvalue()
    assert "/home/" not in out
    # floor_pct: 4 of 256 bytes is 1.5625%; progress never rounds up, so
    # the table and bar line both report 1.5%.
    assert "1.5%" in out
    assert "Of the section" in out
    assert "% Coverage" not in out
    assert ".data" in out
    bar = _bar_line(out, 20)
    assert "█" in bar and "░" in bar


def test_data_summary_full_section_bar_is_solid() -> None:
    from io import StringIO

    from rebrew.data.render import render_summary
    from rebrew.data.scan import GlobalEntry, ScanResult

    buf = StringIO()
    console = Console(
        file=buf, force_terminal=True, width=160, height=40, no_color=True, highlight=False
    )
    scan = ScanResult(
        globals={
            "g_x": GlobalEntry(
                name="g_x", va=0x1000, type_str="int", section=".data", annotated=True
            )
        }
    )
    render_summary(console, scan, {".data": {"va": 0x1000, "size": 4}})
    bar = _bar_line(buf.getvalue(), 20)
    assert "░" not in bar
    assert "█" in bar
    assert "100.0%" in buf.getvalue()


def test_todo_headline_bar(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.todo as todo_mod
    from rebrew.todo import render_matched_headline

    buf = _console(monkeypatch, todo_mod)
    render_matched_headline(1, 2)
    out = buf.getvalue()
    assert "1 of 2 functions (50.0%)" in out
    assert "byte-matched" not in out
    bar = _bar_line(out)
    assert "█" in bar and "░" in bar
    assert "/home/" not in out


def test_verify_summary_counts_every_status(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.verify.cli as verify_mod
    from rebrew.verify.cli import render_verify_summary

    buf = _console(monkeypatch, verify_mod)
    render_verify_summary(
        [
            {
                "va": "0x1000",
                "name": "near_fn",
                "size": 20,
                "status": "NEAR_MATCHING",
                "match_percent": 40,
                "delta": 3,
                "similarity": 10,
            },
            {
                "va": "0x2000",
                "name": "exact_fn",
                "size": 8,
                "status": "EXACT",
                "match_percent": 100,
                "delta": 0,
            },
            {
                "va": "0x3000",
                "name": "sized_fn",
                "size": 8,
                "status": "SIZE_MISMATCH",
                "match_percent": 10,
                "delta": 4,
            },
            *[
                {"va": "0x4000", "name": "failed_fn", "size": 8, "status": status}
                for status in ("INTERNAL_ERROR", "INTERNAL_ERROR", "SKIP")
            ],
        ]
    )
    out = buf.getvalue()
    assert "Verification summary" in out
    assert "/home/" not in out
    assert "40.0%" in out
    breakdown = out.rsplit("Functions", 1)[1]
    assert "PROVEN" not in breakdown
    for status, count in {
        "EXACT": 1,
        "RELOC": 0,
        "NEAR_MATCHING": 1,
        "STUB": 0,
        "SIZE_MISMATCH": 1,
        "SKIP": 1,
        "INTERNAL_ERROR": 2,
    }.items():
        row = next(line for line in breakdown.splitlines() if status in line)
        assert row.split()[-1] == str(count)


def test_batch_summary_uses_the_shared_bar(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.verify.test as test_mod
    from rebrew.verify.test import print_batch_status_rows

    buf = _console(monkeypatch, test_mod)
    print_batch_status_rows({"EXACT": 1, "RELOC": 1}, 2)
    out = buf.getvalue()
    assert "50.0%" in out
    bar = _bar_line(out)
    assert "█" in bar and "░" in bar
    assert len(bar) == BAR_WIDTH

    buf2 = _console(monkeypatch, test_mod)
    print_batch_status_rows({"EXACT": 4}, 4)
    solid = _bar_line(buf2.getvalue())
    assert "░" not in solid
    assert solid.count("█") == BAR_WIDTH


def test_bars_and_sizes_stay_whole_on_40_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bar of 40 cells below an indented row ended in a second line of two cells."""
    import rebrew.status.render as status_render
    import rebrew.verify.test as test_mod
    from rebrew.status import StatusReport

    batch = StringIO()
    monkeypatch.setattr(test_mod, "console", Console(file=batch, width=40, height=50))
    test_mod.print_batch_status_rows({"EXACT": 1, "STUB": 3}, 4)
    bars = [line for line in batch.getvalue().splitlines() if "░" in line]
    assert [len(line.strip()) for line in bars] == [38, 38]

    status = StringIO()
    narrow = Console(file=status, width=40, height=50)
    monkeypatch.setattr(status_render, "console", narrow)
    report = StatusReport(
        target="game",
        data_total_bytes=68,
        data_bytes={"drift": 0, "unchecked": 0, "untracked": 68},
    )
    for part in status_render.data_block(report):
        narrow.print(part)
    lines = status.getvalue().splitlines()
    assert "0.0% of .data and .rdata verified" in lines
    assert "0 B / 68 B" in lines
    assert "untracked 68 B" in lines


def test_failures_stand_in_the_order_of_the_legends(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.todo.render as todo_mod
    import rebrew.verify.test as test_mod

    counts = {"COMPILE_ERROR": 1, "ODD": 1, "SIZE_MISMATCH": 3, "EXACT": 5}
    batch = _console(monkeypatch, test_mod)
    test_mod.print_batch_status_rows(counts, 10)
    stats = StringIO()
    todo_mod.render_stats_header(
        counts,
        covered=10,
        total_funcs=10,
        exact=5,
        reloc=0,
        proven=0,
        matching=0,
        stub=0,
        documented=0,
        out_console=Console(file=stats, width=100),
    )
    assert "\n10 of 10 functions have source.\n" in stats.getvalue()
    for text in (batch.getvalue(), stats.getvalue()):
        shown = [line.split()[0] for line in text.splitlines() if line.strip()]
        assert [name for name in shown if name in counts] == [
            "EXACT",
            "SIZE_MISMATCH",
            "COMPILE_ERROR",
            "ODD",
        ]


def test_doctor_title_is_the_target_name(monkeypatch: pytest.MonkeyPatch) -> None:
    import rebrew.doctor as doctor_mod
    from rebrew.doctor import CheckResult, DoctorReport, render_doctor

    buf = _console(monkeypatch, doctor_mod)
    render_doctor(
        DoctorReport(
            target="server.dll",
            checks=[CheckResult(name="Binary", status="pass", message="ok", fix="")],
        )
    )
    out = buf.getvalue()
    assert "server.dll" in out
    assert "/home/" not in out
    assert "Binary" in out
