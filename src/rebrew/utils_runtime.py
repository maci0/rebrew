"""utils_runtime.py — lazily loaded heavy runtime classes re-exported by ``rebrew.utils``.

Kept separate from ``rebrew.utils`` so ``import rebrew.utils`` does not eagerly
trigger ``rich.table`` (~31 ms) or ``concurrent.futures`` / ``logging`` (~15 ms)
merely to evaluate class bases.  Imports nothing from ``rebrew``.
"""

import concurrent.futures
import contextvars
from typing import Any, override
lazy from collections.abc import Callable

from rich.table import Table
lazy from rich.console import Console, ConsoleOptions, RenderResult
lazy from rich.text import Text


class TerminalTable(Table):
    """Keep tables intact when they fit; stack labeled fields when they do not.

    Rich otherwise shrinks fixed columns and ellipsizes comparison verdicts,
    addresses and numbers. Measure against the available container width, so
    the same policy also applies inside panels and on resized terminals.
    """

    @override
    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        columns = self.columns
        if not columns:
            return
        cells = [list(column.cells) for column in columns]
        required = (len(columns) - 1 + 2 * self.show_edge) if self.box else 0
        _, right, _, left = self.padding
        clipped = False
        for index, column in enumerate(columns):
            content = [*cells[index]]
            if self.show_header:
                content.append(column.header)
            if self.show_footer:
                content.append(column.footer)
            measurements = [console.measure(cell, options=options) for cell in content]
            minimum = max(
                (m.maximum if column.no_wrap else m.minimum for m in measurements), default=0
            )
            clipped |= any(
                limit is not None and minimum > limit for limit in (column.width, column.max_width)
            )
            required += max(minimum, column.width or 0, column.min_width or 0)
            pad_left, pad_right = (0, right) if self.collapse_padding else (left, right)
            required += (pad_left if self.pad_edge or index else 0) + (
                pad_right if self.pad_edge or index < len(columns) - 1 else 0
            )
        if not clipped and required <= options.max_width:
            yield from super().__rich_console__(console, options)
            return

        stacked = Table(
            title=self.title,
            caption=self.caption,
            title_style=self.title_style,
            caption_style=self.caption_style,
            show_header=False,
            box=None,
            pad_edge=False,
            padding=(0, 1),
            expand=True,
        )
        if self.show_header:
            label_width = max(
                (console.measure(column.header, options=options).maximum for column in columns),
                default=0,
            )
            stacked.add_column(
                style=self.header_style, width=min(label_width, max(1, options.max_width // 3))
            )
        stacked.add_column(overflow="fold", ratio=1)
        records = [(row.style, [values[i] for values in cells]) for i, row in enumerate(self.rows)]
        if not records and self.show_header:
            records.append((None, [""] * len(columns)))
        if self.show_footer:
            records.append((self.footer_style, [column.footer for column in columns]))
        for row_index, (row_style, values) in enumerate(records):
            if row_index:
                stacked.add_row(*([""] * (2 if self.show_header else 1)))
            for column, value in zip(columns, values, strict=True):
                if isinstance(value, str):
                    value = console.render_str(value)
                if isinstance(value, Text):
                    value = value.copy()
                    value.no_wrap = False
                    value.overflow = "fold"
                fields = [column.header, value] if self.show_header else [value]
                stacked.add_row(*fields, style=row_style or column.style)
        yield stacked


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
