"""Rich output for the data scanner.

Renders the dispatch tables, the BSS layout report, the global scan, and the
coverage summary.  Presentation only: it reads the scanner's dataclasses and
prints them.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

lazy from rich.console import Console, Group
lazy from rich.panel import Panel
lazy from rich.syntax import Syntax
lazy from rich.text import Text

lazy from rebrew.present import bar_plain, count_column, ratio_bar
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import (
    TerminalTable,
    clamped_nonneg_int,
    floor_pct,
    merged_span_bytes,
    try_parse_int,
    untrusted_literal,
    untrusted_text,
)

if TYPE_CHECKING:
    from rebrew.data.scan import BssReport, DispatchTable, ScanResult


def render_dispatch(console: Console, tables: list[DispatchTable]) -> None:
    """Print a Rich table of detected dispatch tables."""
    if not tables:
        console.print("  [dim]No dispatch tables detected.[/]")
        return

    total_entries = sum(t.num_entries for t in tables)
    total_resolved = sum(t.resolved for t in tables)
    coverage_str = f"({floor_pct(total_resolved, total_entries, 0):.0f}%)" if total_entries else ""
    summary_body = (
        f"[bold]{len(tables)}[/] dispatch tables, "
        f"[bold]{total_entries}[/] total entries, "
        f"[bold]{total_resolved}[/] resolved {coverage_str}"
    )
    if total_entries:
        summary_body += "\n" + bar_plain(total_resolved, total_entries)
    console.print(Panel(summary_body, title="Dispatch Tables"))

    for tbl in tables:
        t = TerminalTable(
            title=(
                f"0x{tbl.va:08x} ({untrusted_text(tbl.section)}) — {tbl.num_entries} entries, "
                f"{floor_pct(tbl.resolved, tbl.num_entries, 0):.0f}% resolved"
            ),
            show_lines=False,
        )
        t.add_column("#", style="dim", width=4)
        t.add_column("Target VA", width=12)
        t.add_column("Name", min_width=30)
        t.add_column("Status", width=10)

        for idx, entry in enumerate(tbl.entries):
            status_color = STATUS_COLORS.get(entry.status, "dim")

            name_str = untrusted_text(entry.name) if entry.name else "[dim]???[/]"
            status_str = (
                f"[{status_color}]{untrusted_text(entry.status)}[/{status_color}]"
                if entry.status
                else "[dim]—[/]"
            )

            t.add_row(
                str(idx),
                f"0x{entry.target_va:08x}",
                name_str,
                status_str,
            )
        console.print(t)
        console.print()


def render_bss(console: Console, report: BssReport) -> None:
    """Print BSS layout verification report."""
    if not report.bss_size:
        console.print("  [dim]No .bss section found in binary.[/]")
        return

    console.print(
        Panel(
            f"BSS at [bold]0x{report.bss_va:08x}[/], size [bold]{report.bss_size:,}[/] bytes\n"
            f"Known globals: [bold]{len(report.known_entries)}[/], "
            f"coverage: [bold]{report.coverage_pct:.1f}%[/] of .bss "
            f"({report.coverage_bytes:,}B of {report.bss_size:,}B)\n"
            f"{bar_plain(report.coverage_bytes, report.bss_size)}\n"
            f"Gaps detected: [bold]{('[red]' + str(len(report.gaps)) + '[/red]') if report.gaps else '[green]0[/green]'}[/]",
            title="[bold]BSS Layout Verification[/]",
            border_style="blue",
        )
    )

    if report.known_entries:
        tbl = TerminalTable(show_header=True, header_style="bold", border_style="dim")
        tbl.add_column("VA", style="cyan", no_wrap=True)
        tbl.add_column("Name")
        tbl.add_column("Size", justify="right")
        tbl.add_column("Source", style="dim")

        for entry in report.known_entries:
            tbl.add_row(
                f"0x{entry.va:08x}",
                untrusted_text(entry.name),
                f"{entry.size_hint}B",
                untrusted_text(entry.source_file),
            )
        console.print(tbl)
        console.print()

    if report.gaps:
        gap_tbl = TerminalTable(
            title="[bold red]BSS Gaps (potential missing globals)[/]",
            show_header=True,
            header_style="bold",
            border_style="red",
        )
        gap_tbl.add_column("Offset", style="cyan", no_wrap=True)
        gap_tbl.add_column("Size", justify="right")
        gap_tbl.add_column("Between")

        for gap in report.gaps:
            gap_tbl.add_row(
                f"0x{gap.offset:08x}",
                f"{gap.size}B",
                f"{untrusted_text(gap.before)} → {untrusted_text(gap.after)}",
            )
        console.print(gap_tbl)
    else:
        console.print("  [green]No gaps detected in BSS layout[/]")


# ---------------------------------------------------------------------------
# Rich output
# ---------------------------------------------------------------------------


def render_globals(
    console: Console,
    scan: ScanResult,
    conflicts_only: bool = False,
    *,
    offset: int = 0,
    limit: int | None = None,
) -> None:
    """Print a Rich table of globals.

    *offset* / *limit* page the sorted rows after conflict filtering. The table
    title still names the unpaged count when a page truncates the list.
    """
    from rebrew.cli import page_truncated, print_truncated_if

    entries = list(scan.globals.values())
    if conflicts_only:
        conflict_names = {c["name"] for c in scan.type_conflicts}
        entries = [e for e in entries if e.name in conflict_names]

    if not entries:
        if conflicts_only:
            # The globals exist; none of them conflict. "No globals found."
            # here would blame an empty scan for a clean result.
            console.print("[dim]No type conflicts found.[/]")
        else:
            console.print(
                "[dim]No globals found. Register globals in dedicated data metadata, "
                "or record the global in rebrew-data.toml, then re-run.[/]"
            )
        return

    ordered = sorted(entries, key=lambda e: (e.va if e.has_address else 0xFFFFFFFF, e.name))
    total = len(ordered)
    paged = ordered[offset:]
    if limit is not None:
        paged = paged[:limit]
    print_truncated_if(page_truncated(total, offset, len(paged)), len(paged), total, offset, limit)

    tbl = TerminalTable(show_header=True, header_style="bold", border_style="dim")
    tbl.add_column("VA", style="cyan", no_wrap=True)
    tbl.add_column("Name")
    tbl.add_column("Type")
    tbl.add_column("Section", style="dim")
    tbl.add_column("Owner", style="dim")
    tbl.add_column("Users", style="dim")
    tbl.add_column("Declarations", style="dim")

    def paths(names: list[str]) -> str:
        shown = ", ".join(untrusted_text(name) for name in names[:3])
        if len(names) > 3:
            shown += f" (+{len(names) - 3})"
        return shown or "—"

    for entry in paged:
        va_str = f"0x{entry.va:08x}" if entry.has_address else "—"
        type_literal = untrusted_literal(entry.type_str)
        type_cell = Syntax(type_literal, "c", theme="ansi_dark").highlight(type_literal)
        type_cell.rstrip()
        type_cell.no_wrap = False
        if entry.conflict:
            type_cell.append(" ! CONFLICT", style="bold red")
        owners = (
            entry.defined_in
            + entry.generated_owners
            + [f"{owner['library']}:{owner['member']}" for owner in entry.library_owners]
        )
        style = "red" if entry.conflict or len(owners) > 1 else ""
        tbl.add_row(
            va_str,
            untrusted_text(entry.name),
            type_cell,
            untrusted_text(entry.section) if entry.section else "—",
            paths(owners)
            if owners
            else (
                "layout span"
                if entry.storage_kind == "span"
                else "compiler literal"
                if entry.storage_kind == "literal"
                else f"view of {untrusted_text(entry.backing)}"
                if entry.backing
                else "—"
            ),
            paths(entry.referenced_in),
            paths(entry.declared_in),
            style=style,
        )

    title = "[bold]Type Conflicts[/]" if conflicts_only else "[bold]Global Data Inventory[/]"
    console.print(Panel(tbl, title=title, border_style="blue"))
    console.print(
        "[dim]Owner is a source definition or library:object with link-map evidence. "
        "Views identify their backing allocation; layout spans have no separate owner. "
        "Import pointers are linker-owned. — means none established. "
        "Users are syntactic references; declarations alone "
        "are not users.[/]"
    )


def section_summary(scan: ScanResult, sections: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Per-section progress: globals, annotated bytes, and the annotated share.

    Use :func:`rebrew.data.layout.estimate_type_size` for each annotated global,
    or four bytes when its type is absent. Annotated bytes are the union of addressed spans,
    clipped when section geometry is known. ``declared_bytes`` sums all size
    estimates. A section without a known size reports 0.0% coverage.
    """
    from rebrew.data.layout import estimate_type_size

    # Fast-path local counters and range lists for the three primary sections
    # so the hot loop avoids dict lookups and counts[i] list indexing.
    data_n = data_a = data_b = 0
    data_r: list[tuple[int, int]] = []
    data_app = data_r.append
    rdata_n = rdata_a = rdata_b = 0
    rdata_r: list[tuple[int, int]] = []
    rdata_app = rdata_r.append
    bss_n = bss_a = bss_b = 0
    bss_r: list[tuple[int, int]] = []
    bss_app = bss_r.append
    sec_buckets: dict[str, tuple[list[int], list[tuple[int, int]], Any]] = {}
    sec_buckets_get = sec_buckets.get
    type_sizes: dict[str, int] = {}
    unpatched_est = (
        getattr(getattr(estimate_type_size, "__wrapped__", estimate_type_size), "__module__", "")
        == "rebrew.data.layout"
    )
    for entry in scan.globals.values():
        # A declaration with no address is not in a section. Counting it as
        # "unknown" invented a fourth section for link stand-ins whose bytes
        # already belong to a named global. A VA that misses every section
        # still lands in unknown.
        annotated = entry.annotated
        va = entry.va
        sec_name = entry.section
        if not annotated and va == 0 and not sec_name:
            continue
        if sec_name == ".data":
            data_n += 1
            if not annotated:
                continue
            data_a += 1
        elif sec_name == ".bss":
            bss_n += 1
            if not annotated:
                continue
            bss_a += 1
        elif sec_name == ".rdata":
            rdata_n += 1
            if not annotated:
                continue
            rdata_a += 1
        else:
            if not sec_name:
                sec_name = "unknown"
            bucket = sec_buckets_get(sec_name)
            if bucket is None:
                counts = [0, 0, 0]
                ranges: list[tuple[int, int]] = []
                bucket = (counts, ranges, ranges.append)
                sec_buckets[sec_name] = bucket
            counts = bucket[0]
            counts[0] += 1
            if not annotated:
                continue
            counts[1] += 1

        tstr = entry.type_str
        if tstr:
            try:
                size_hint = type_sizes[tstr]
            except KeyError:
                size_hint = None
                if (
                    unpatched_est
                    and "[" in tstr
                    and tstr[-1] == "]"
                    and "(" not in tstr
                    and ")" not in tstr
                ):
                    b_idx = tstr.find("[")
                    base = tstr[:b_idx].strip()
                    pos = b_idx
                    n_tstr = len(tstr)
                    count = 1
                    ok = bool(base)
                    while ok and pos < n_tstr:
                        ch = tstr[pos]
                        if ch in (" ", "\t"):
                            pos += 1
                            continue
                        if ch != "[":
                            ok = False
                            break
                        close = tstr.find("]", pos + 1)
                        if close < 0:
                            ok = False
                            break
                        dim_s = tstr[pos + 1 : close].strip()
                        if (
                            not dim_s
                            or dim_s[0] == "0"
                            or len(dim_s) > 9
                            or not (dim_s.isascii() and dim_s.isdigit())
                        ):
                            ok = False
                            break
                        count *= int(dim_s)
                        if count > 0x7FFFFFFF:
                            ok = False
                            break
                        pos = close + 1
                    if ok:
                        try:
                            elem = type_sizes[base]
                        except KeyError:
                            elem = estimate_type_size(base)
                            type_sizes[base] = elem
                        prod = elem * count
                        if prod <= 0x7FFFFFFF:
                            size_hint = prod
                if size_hint is None:
                    size_hint = estimate_type_size(tstr)
                type_sizes[tstr] = size_hint
        else:
            size_hint = 4
        if sec_name == ".data":
            data_b += size_hint
            if size_hint > 0:
                data_app((va, va + size_hint))
        elif sec_name == ".bss":
            bss_b += size_hint
            if size_hint > 0:
                bss_app((va, va + size_hint))
        elif sec_name == ".rdata":
            rdata_b += size_hint
            if size_hint > 0:
                rdata_app((va, va + size_hint))
        else:
            bucket[0][2] += size_hint
            if size_hint > 0:
                bucket[2]((va, va + size_hint))

    if data_n:
        sec_buckets[".data"] = ([data_n, data_a, data_b], data_r, data_app)
    if rdata_n:
        sec_buckets[".rdata"] = ([rdata_n, rdata_a, rdata_b], rdata_r, rdata_app)
    if bss_n:
        sec_buckets[".bss"] = ([bss_n, bss_a, bss_b], bss_r, bss_app)

    out: list[dict[str, Any]] = []
    # The four canonical names lead, in a fixed order; any other section the
    # loader reported (an NE target's SEG0/SEG3, say) follows sorted, so a
    # global in it still reaches the table instead of only the `total`.
    known = (".data", ".rdata", ".bss", "unknown")
    extra = sorted(sec for sec in sec_buckets if sec not in known)
    for sec_name in (*known, *extra):
        bucket = sec_buckets_get(sec_name)
        if bucket is None:
            continue
        counts, ranges, _ = bucket
        sec = sections.get(sec_name)
        # clamped_nonneg_int, not bare int(): int(100.9) truncates a
        # corrupt float size to 100 and int(inf/nan) raises out of the
        # report; a negative extent cannot build a back-facing clip
        # window or print "-NB".
        size = clamped_nonneg_int(sec.get("size", 0)) if sec else 0
        # Coverage measures the union of the annotated spans, clipped to the
        # section: a stale `extern char g[0x8000]` in a 16 KB .data, or two
        # names for one address, would push the raw sum past 100%. The
        # byte count reported beside it is that same union, so the number, the
        # ratio and the bar are one figure rather than three; `declared_bytes`
        # keeps the raw sum of the declared type sizes.
        parsed_va = try_parse_int(sec.get("va", 0)) if sec else None
        sec_va = parsed_va if parsed_va is not None else 0
        n_ranges = len(ranges)
        if n_ranges == 0:
            covered = 0
        elif n_ranges >= 65_536:
            covered = merged_span_bytes(ranges, (sec_va, size) if size else None)
        else:
            if size:
                limit = sec_va + size
                spans: list[tuple[int, int]] = []
                spans_append = spans.append
                for start, end in ranges:
                    cs = max(sec_va, start)
                    ce = min(limit, end)
                    if ce > cs:
                        spans_append((cs, ce))
            else:
                spans = [r for r in ranges if r[1] > r[0]]
            if not spans:
                covered = 0
            else:
                spans.sort()
                current_start, current_end = spans[0]
                total = 0
                for start, end in spans[1:]:
                    if start <= current_end:
                        current_end = max(current_end, end)
                    else:
                        total += current_end - current_start
                        current_start, current_end = start, end
                covered = total + (current_end - current_start)
        out.append(
            {
                "name": sec_name,
                "globals": counts[0],
                "annotated": counts[1],
                "annotated_bytes": covered,
                "declared_bytes": counts[2],
                "section_size": size,
                "coverage_pct": floor_pct(covered, size),
            }
        )
    return out


def render_summary(console: Console, scan: ScanResult, sections: dict[str, dict[str, Any]]) -> None:
    """Print section-level summary."""
    rows = section_summary(scan, sections)

    tbl = TerminalTable(
        show_header=True,
        header_style="bold",
        box=None,
        padding=(0, 1),
        pad_edge=False,
        expand=False,
    )
    tbl.add_column("Section", no_wrap=True)
    count_column(tbl, "Globals", width=8)
    count_column(tbl, "Annotated", width=10)
    count_column(tbl, "Bytes", width=28)
    count_column(tbl, "Annotated %", width=12)

    bars: list[Text] = []
    for row in rows:
        sec_name = row["name"]
        # Same clamp as section_summary: a hand-built or stale negative
        # section_size must not print "-NB" or feed ratio_bar a back-facing whole.
        size = clamped_nonneg_int(row.get("section_size", 0))
        size_str = f"{size:,}B" if size else "—"
        coverage_str = f"{row['coverage_pct']}%" if size else "—"
        tbl.add_row(
            sec_name,
            str(row["globals"]),
            str(row["annotated"]),
            f"{row['annotated_bytes']:,}B / {size_str}",
            coverage_str,
        )
        if size:
            # Each section is its own whole, so the bar is that section's ratio.
            label = Text()
            label.append(f"{sec_name}  {coverage_str} of section", style="dim")
            bars.append(label)
            bars.append(ratio_bar(row["annotated_bytes"], size))

    annotated = sum(1 for g in scan.globals.values() if g.annotated)
    total = len(scan.globals)
    conflicts = len(scan.type_conflicts)

    subtitle = f"{total} globals ({annotated} annotated, {total - annotated} extern-only)"
    if conflicts:
        subtitle += f" — [red]{conflicts} type conflicts[/]"

    console.print(
        Panel(
            Group(tbl, *bars),
            title="[bold]Data Section Summary[/]",
            subtitle=subtitle,
            border_style="green",
        )
    )
