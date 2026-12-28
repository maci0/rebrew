"""utils_runtime.py — lazily loaded heavy runtime classes re-exported by ``rebrew.utils``.

Kept separate from ``rebrew.utils`` so ``import rebrew.utils`` does not eagerly
trigger ``rich.table`` (~31 ms) or ``concurrent.futures`` / ``logging`` (~15 ms)
merely to evaluate class bases.  Imports nothing from ``rebrew``.
"""

import concurrent.futures
import contextvars
import re
from typing import Any, override
lazy from collections.abc import Callable

from rich.cells import cell_len
from rich.segment import Segment
from rich.table import Table
lazy from rich.console import Console, ConsoleOptions, RenderResult
lazy from rich.style import StyleType
lazy from rich.text import Text

#: A prose column narrower than this reads one or two words per line.
_READABLE = 28
_GAP = "  "
#: Cell text that states no value; a column of nothing else is not worth its width.
_NO_VALUE = frozenset({"", "-", "n/a"})
#: A count, size, share, duration or offset.
_NUMBER = re.compile(
    r"[+-]?(?:\d[\d,]*(?:\.\d+)?(?: ?(?:%|B|KB|MB|GB|KiB|MiB|GiB|ms|s))?|0x[0-9a-fA-F]+)"
)


class TerminalTable(Table):
    """The one table style of every report: bold title, gray head, one rule.

    A table that fits prints one line per row. On a narrow terminal the columns
    that state nothing go first; then the widest text columns move under their
    row, with a label unless one last column or one column of phrases moves, so a row keeps its
    address, name, status and numbers side by side. Only a row whose remaining columns still do not fit is stacked
    field by field. A column with a ``ratio`` stays in its row and wraps in the
    width that is left. A table without a head keeps its fixed columns in one line
    and puts the text below. No value is cut at any width.
    """

    def __init__(
        self,
        *,
        title: str | Text | None = None,
        caption: str | Text | None = None,
        show_header: bool = True,
        show_footer: bool = False,
    ) -> None:
        super().__init__(
            title=title, caption=caption, show_header=show_header, show_footer=show_footer
        )

    @override
    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        if not self.columns:
            return
        self._align_numbers()
        everything = list(range(len(self.columns)))
        if self._required(console, options, everything) <= options.max_width:
            yield from self._table(console, options, everything)
            return
        fixed = [index for index in everything if self.columns[index].no_wrap]
        if (
            fixed
            and not self.show_header
            and self._required(console, options, fixed) <= options.max_width
        ):
            yield from self._headless(console, options, fixed)
            return
        kept = [index for index in everything if index == 0 or self._states_a_value(index)]
        moved: list[int] = []
        while (
            self._required(console, options, kept) > options.max_width
            and (index := self._widest_text(console, options, kept)) is not None
        ):
            kept.remove(index)
            moved.append(index)
        if self._required(console, options, kept) > options.max_width:
            yield from self._stacked(console, options)
        else:
            yield from self._table(console, options, kept, sorted(moved))

    def _align_numbers(self) -> None:
        """Right-align a column of numbers; addresses of one length stay under their head."""
        for column in self.columns:
            texts = [_plain_text(cell).strip() for cell in column.cells]
            stated = [text for text in texts if text not in _NO_VALUE]
            if not stated or not all(_NUMBER.fullmatch(text) for text in stated):
                continue
            if not stated[0].startswith("0x") or len({len(text) for text in stated}) > 1:
                column.justify = "right"

    # -- measurement --------------------------------------------------------

    def _cells(self, index: int) -> list[Any]:
        column = self.columns[index]
        cells = list(column.cells)
        if self.show_header:
            cells.append(column.header)
        if self.show_footer:
            cells.append(column.footer)
        return cells

    def _widths(self, console: Console, options: ConsoleOptions, index: int) -> tuple[int, int]:
        """The least width column *index* reads well at, and the width it would like."""
        measured = [console.measure(cell, options=options) for cell in self._cells(index)]
        natural = max((m.maximum for m in measured), default=0)
        if self.columns[index].no_wrap:
            return natural, natural
        if self.columns[index].ratio:
            return min(natural, _READABLE), natural
        longest_word = max((m.minimum for m in measured), default=0)
        return min(natural, max(longest_word, _READABLE)), natural

    def _required(self, console: Console, options: ConsoleOptions, columns: list[int]) -> int:
        # Measured against an unbounded width: a cell must not look narrow
        # because the terminal is.
        wide = options.update(width=10_000)
        least = sum(self._widths(console, wide, index)[0] for index in columns)
        return least + len(_GAP) * (len(columns) - 1)

    def _states_a_value(self, index: int) -> bool:
        return any(_plain_text(cell).strip() not in _NO_VALUE for cell in self.columns[index].cells)

    def _is_prose(self, index: int) -> bool:
        """Whether every value of column *index* is a phrase, not a name, an address or a list."""
        texts = [_plain_text(cell).strip() for cell in self.columns[index].cells]
        return all(re.search(r"[^,] ", text) for text in texts if text not in _NO_VALUE)

    def _widest_text(
        self, console: Console, options: ConsoleOptions, kept: list[int]
    ) -> int | None:
        """The widest column that may leave the row: not its first, not a number."""
        wide = options.update(width=10_000)
        candidates = [
            index
            for index in kept
            if index != kept[0]
            and self.columns[index].justify != "right"
            and not self.columns[index].ratio
        ]
        return max(
            candidates, key=lambda index: self._widths(console, wide, index)[1], default=None
        )

    # -- layouts ------------------------------------------------------------

    def _table(
        self,
        console: Console,
        options: ConsoleOptions,
        kept: list[int],
        moved: list[int] | None = None,
    ) -> RenderResult:
        """One line of *kept* columns per row, its *moved* values labeled beneath it."""
        wide = options.update(width=10_000)
        room = options.max_width - len(_GAP) * (len(kept) - 1)
        natural = {index: self._widths(console, wide, index) for index in kept}
        spare = room - sum(least for least, _ in natural.values())
        widths: dict[int, int] = {}
        for index in kept:
            least, wanted = natural[index]
            widths[index] = least + min(spare, wanted - least)
            spare -= widths[index] - least
        if self.title is not None:
            yield _styled(self.title, "bold")
        if self.show_header:
            yield from self._line(console, options, widths, [c.header for c in self.columns], "dim")
            if console.is_terminal:
                rule = sum(widths.values()) + len(_GAP) * (len(kept) - 1)
                yield Text("─" * rule, style="dim")
        moved = moved or []
        label_width = max(
            (console.measure(self.columns[i].header).maximum for i in moved), default=0
        )
        cells = [list(column.cells) for column in self.columns]
        for row_index, row in enumerate(self.rows):
            yield from self._line(
                console, options, widths, [column[row_index] for column in cells], row.style or ""
            )
            for index in moved:
                value = cells[index][row_index]
                if _plain_text(value).strip() in _NO_VALUE:
                    continue
                if len(moved) == 1 and (index > kept[-1] or self._is_prose(index)):
                    # The head names the columns that stayed; one last value or a sentence
                    # needs no label.
                    yield from _labeled(console, options, None, 0, value)
                    continue
                label = _styled(self.columns[index].header, "dim")
                yield from _labeled(console, options, label, label_width, value)
        if self.show_footer:
            yield from self._line(
                console, options, widths, [c.footer for c in self.columns], "bold"
            )
        if self.caption is not None:
            yield _styled(self.caption, "dim")

    def _line(
        self,
        console: Console,
        options: ConsoleOptions,
        widths: dict[int, int],
        cells: list[Any],
        style: StyleType,
    ) -> RenderResult:
        """Render one row of cells side by side; a wrapped cell adds lines below its own column."""
        blocks = []
        for index, width in widths.items():
            column = self.columns[index]
            cell_options = options.update(
                width=width, justify=column.justify, no_wrap=column.no_wrap, overflow="fold"
            ).update(height=None)
            cell_style = console.get_style(style or column.style or "none")
            blocks.append(
                console.render_lines(cells[index], cell_options, style=cell_style, pad=True)
            )
        for line_index in range(max(len(block) for block in blocks)):
            parts: list[Segment] = []
            for block, width in zip(blocks, widths.values(), strict=True):
                if parts:
                    parts.append(Segment(_GAP))
                parts.extend(
                    block[line_index] if line_index < len(block) else [Segment(" " * width)]
                )
            yield from _rstrip(parts)
            yield Segment.line()

    def _headless(
        self, console: Console, options: ConsoleOptions, fixed: list[int]
    ) -> RenderResult:
        """The *fixed* columns of a row in one line, its other values indented below."""
        if self.title is not None:
            yield _styled(self.title, "bold")
        wide = options.update(width=10_000)
        widths = {index: self._widths(console, wide, index)[1] for index in fixed}
        cells = [list(column.cells) for column in self.columns]
        for row_index, row in enumerate(self.rows):
            values = [column[row_index] for column in cells]
            if any(_plain_text(values[index]).strip() for index in fixed):
                yield from self._line(console, options, widths, values, row.style or "")
            for index, value in enumerate(values):
                if index not in fixed and _plain_text(value).strip() not in _NO_VALUE:
                    yield from _labeled(console, options, None, 0, value)
        if self.caption is not None:
            yield _styled(self.caption, "dim")

    def _stacked(self, console: Console, options: ConsoleOptions) -> RenderResult:
        """Every stated field of a row on its own labeled line."""
        if self.title is not None:
            yield _styled(self.title, "bold")
        columns = self.columns
        labels = [_styled(column.header, "dim") for column in columns]
        sizes = [console.measure(label) for label in labels]
        # A label wraps between its words, inside a third of the width when they fit.
        label_width = min(
            max((size.maximum for size in sizes), default=0),
            max(options.max_width // 3, max((size.minimum for size in sizes), default=0)),
            max(1, options.max_width // 2),
        )
        cells = [list(column.cells) for column in columns]
        for row_index in range(len(self.rows)):
            if row_index:
                yield Segment.line()
            for column, label in zip(cells, labels, strict=True):
                value = column[row_index]
                if _plain_text(value).strip() not in _NO_VALUE:
                    yield from _labeled(console, options, label, label_width, value, indent=0)
        if not self.rows or self.show_footer:
            for column, label in zip(columns, labels, strict=True):
                yield from _labeled(console, options, label, label_width, column.footer, indent=0)
        if self.caption is not None:
            yield _styled(self.caption, "dim")


#: An indented item: its bullet or number and its label, up to the column where its text starts.
_ITEM_RE = re.compile(r" +(?:(?:-|\d+\.) )?(?:\S+(?: \S+){0,2}?(?:: +| {2,}))?")
_MAX_HANG = 24


def hanging_text(text: Text, width: int) -> Text:
    """*text* wrapped to *width*: an indented item goes on below its own text.

    A word that fits on no line breaks after a ``/``, so a path stays readable.
    """
    lines: list[Text] = []
    for line in text.split("\n", allow_blank=True):
        if line.cell_len <= width:
            lines.append(line)
            continue
        item = _ITEM_RE.match(line.plain)
        column = item.end() if item else 0
        # A label that itself holds a colon is a place in a file, `name.c:12: `.
        place = item is not None and ":" in item.group().rstrip(": ")
        if place or column > min(_MAX_HANG, width // 2):
            column = len(line.plain) - len(line.plain.lstrip(" ")) + 2
        head, body = line.divide([column]) if column else (Text(), line)
        for index, part in enumerate(body.divide(_breaks(body.plain, width - column))):
            part.rstrip()
            lines.append((head if not index else Text(" " * column)) + part)
    return Text("\n").join(lines)


def _breaks(plain: str, width: int) -> list[int]:
    """Where to break *plain* so that every line has at most *width* cells."""
    breaks: list[int] = []
    used = 0
    for word in re.finditer(r"\S+\s*|\s+", plain):
        fits = cell_len(word.group().rstrip()) <= width
        pieces = [word] if fits else re.finditer(r"[^/]*/|[^/]+", word.group())
        offset = 0 if fits else word.start()
        for piece in pieces:
            start, shown = offset + piece.start(), piece.group()
            if used and used + cell_len(shown.rstrip()) > width:
                breaks.append(start)
                used = 0
            # One name longer than a line; a wide character takes two cells.
            step = width if shown.isascii() else max(1, width // 2)
            while cell_len(shown.rstrip()) > width:
                start += step
                shown = shown[step:]
                breaks.append(start)
            used += cell_len(shown)
    return breaks


def _plain_text(cell: Any) -> str:
    """The characters a cell prints; a renderable that is no text counts as stated."""
    if isinstance(cell, str):
        return Text.from_markup(cell).plain if "[" in cell else cell
    return cell.plain if isinstance(cell, Text) else "?"


def _styled(cell: Any, style: str) -> Text:
    text = Text.from_markup(cell) if isinstance(cell, str) else cell.copy()
    text.stylize_before(style)
    return text


def _labeled(
    console: Console,
    options: ConsoleOptions,
    label: Text | None,
    label_width: int,
    value: Any,
    *,
    indent: int = 2,
) -> RenderResult:
    """``label  value``, the value wrapped inside its own column.

    Without a label the value stands at the indent. It goes below its label when its longest
    word fits only there.
    """
    lead = indent + (label_width + len(_GAP) if label is not None else 0)
    longest = console.measure(value, options=options.update(width=10_000)).minimum
    if label is not None and options.max_width - lead < longest <= options.max_width - indent - 2:
        yield from _labeled(console, options, None, 0, label, indent=indent)
        yield from _labeled(console, options, None, 0, value, indent=indent + 2)
        return
    body = options.update(
        width=max(1, options.max_width - lead), justify="left", no_wrap=False, overflow="fold"
    ).update(height=None)
    heads = (
        console.render_lines(label, options.update(width=label_width, height=None), pad=True)
        if label is not None
        else []
    )
    lines = console.render_lines(value, body, pad=False)
    for index in range(max(len(heads), len(lines))):
        parts = [Segment(" " * indent)] if indent else []
        if label is not None:
            parts += heads[index] if index < len(heads) else [Segment(" " * label_width)]
            parts.append(Segment(_GAP))
        parts += lines[index] if index < len(lines) else []
        yield from _rstrip(parts)
        yield Segment.line()


def _rstrip(parts: list[Segment]) -> list[Segment]:
    """*parts* without the padding a line would end in."""
    while parts and not parts[-1].text.strip():
        parts.pop()
    if parts and parts[-1].text != (text := parts[-1].text.rstrip()):
        parts[-1] = Segment(text, parts[-1].style, parts[-1].control)
    return parts


class ContextThreadPoolExecutor(concurrent.futures.ThreadPoolExecutor):
    """A thread pool that runs each item in its submitter's context.

    Plain ``ThreadPoolExecutor`` workers start from an empty context, so a
    ``ContextVar`` set by the submitter -- the command-wide binding-conflict
    collectors and strict-bindings flag in :mod:`rebrew.metadata.bindings`,
    the pinned metadata stores, the batch fingerprints -- reads as its
    default in a worker: conflicts a parallel ``verify``/``match`` worker
    meets silently vanish instead of reaching the one command report, and
    a strict-bindings command degrades to lenient in workers alone. Running
    ``copy_context().run(fn, ...)`` per item (one copy per submission, so
    items sharing a mutable collector still share it until they set their
    own value) makes worker and submitter agree. ``map`` goes through
    ``submit``, so only ``submit`` needs the wrap; a caller that already
    submits ``ctx.run`` keeps working (the inner run nests harmlessly).
    """

    @override
    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """Submit *fn* to run in a copy of the caller's context."""
        return super().submit(contextvars.copy_context().run, fn, *args, **kwargs)
