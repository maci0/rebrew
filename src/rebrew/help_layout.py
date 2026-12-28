"""One layout for every ``--help`` page, in plain Python.

The root page, the fast leaf path and the hook behind Typer's own help all fill
a :class:`HelpPage` and print :func:`render_help`. Every page therefore has one
label column, one order of sections and three weights: bold for what a reader
types, default ink for prose, gray for metavars, defaults and comments. No hue:
in rebrew's terminal output a color is a verdict or an activity.

A leaf: it imports nothing from rich, Typer or the rest of rebrew at run time,
so a page costs no more than its text.
"""

from __future__ import annotations

import os
import re
import sys
from typing import NamedTuple
lazy from collections.abc import Iterable, Sequence

#: Prose wider than this is hard to read back; wide terminals keep the margin.
MAX_WIDTH = 100
_INDENT = 2
_GAP = 2
#: A label longer than this takes its own line instead of pushing every
#: description on the page to the right.
_LABEL_MAX = 32

GLOBAL_TITLE = "Global options"
#: Appended to every command whose epilog states no codes of its own.
EXIT_CODES_LINE = (
    "Exit codes: 0 success; 1 mismatch or failed check; 2 usage, config or build error; "
    "130 interrupted; 141 output pipe closed"
)
_GLOBAL_ORDER = (
    "--help",
    "--output",
    "--version",
    "--verbose",
    "--quiet",
    "--no-input",
    "--no-color",
)
_SECTION_RANK = {
    "Arguments": 0,
    "Options": 1,
    "Output options": 3,
    "Project options": 4,
    GLOBAL_TITLE: 5,
}


class HelpRow(NamedTuple):
    """One label with its description. *flags* is typed as shown, *meta* is not."""

    flags: str
    meta: str
    text: str
    tags: tuple[str, ...] = ()


class HelpSection(NamedTuple):
    """A titled block of rows."""

    title: str
    rows: list[HelpRow]


class HelpPage(NamedTuple):
    """Everything one page prints, before layout."""

    usage: str
    summary: str
    commands: list[HelpSection]
    options: list[HelpSection]
    epilog: str


_Token = tuple[str, str]  # (word, style): style is "", "bold" or "gray"

_MARKUP_TAG = re.compile(r"(?<!\\)\[/?(?:bold|dim|italic)\]")
_DEFAULT_NOTE = re.compile(r"\s*[(\[]default:? ([^()\[\]]*)[)\]]")
_REQUIRED_NOTE = " (required)"
_SENTENCE_END = re.compile(r"(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)\. ")
_RANGE = re.compile(r"^(?:(-?\d+)<=?)?x(?:([<>])=?(-?\d+))?$")
_EXAMPLE_START = ("rebrew ", "# ", "execute_process(")


def strip_markup(text: str) -> str:
    """Drop the weight tags and code quotes help strings carry and unescape ``\\[``."""
    return _MARKUP_TAG.sub("", text).replace("\\[", "[").replace("`", "")


def help_width() -> int:
    """Columns a page may use: ``COLUMNS``, the terminal, else 80; at most :data:`MAX_WIDTH`."""
    columns = os.environ.get("COLUMNS", "")
    if columns.isascii() and columns.isdigit() and len(columns) <= 5 and 0 < int(columns) <= 10000:
        return min(int(columns), MAX_WIDTH)
    try:
        columns_seen = os.get_terminal_size(sys.stdout.fileno()).columns
    except OSError, ValueError:
        columns_seen = 0
    return min(columns_seen or 80, MAX_WIDTH)


def help_color(*, no_color: bool = False) -> bool:
    """True when a page may carry escapes: a color terminal nobody asked to be plain."""
    if no_color or "NO_COLOR" in os.environ:
        return False
    force = os.environ.get("FORCE_COLOR", "").casefold()
    if force in {"0", "false", "no", "off"}:
        return False
    if force:
        return True
    if os.environ.get("TERM", "").casefold() in {"dumb", "unknown"}:
        return False
    try:
        return sys.stdout.isatty()
    except OSError, ValueError:
        return False


def _gray() -> str:
    """The brand's stub gray, or the nearest step of the 256-color ramp."""
    if os.environ.get("COLORTERM", "").casefold() in {"truecolor", "24bit"}:
        from rebrew.theme import TERMINAL

        digits = TERMINAL["stub"].lstrip("#")
        red, green, blue = (int(digits[i : i + 2], 16) for i in (0, 2, 4))
        return f"\x1b[38;2;{red};{green};{blue}m"
    return "\x1b[38;5;243m"


def _sentence(text: str) -> str:
    """One closing rule: a single sentence takes no period, several do."""
    text = " ".join(text.split())
    if _SENTENCE_END.search(text):
        return text if text.endswith((".", ":", ")")) else f"{text}."
    return text.removesuffix(".")


def describe_range(raw: str | None) -> str:
    """``x>=1`` as ``min: 1`` and ``1<=x<=64`` as ``1 to 64``; no note for "not negative"."""
    match = _RANGE.match(raw or "")
    if match is None:
        return ""
    low, sign, high = match.groups()
    if low is not None and high is not None:
        return f"{int(low):,} to {int(high):,}"
    if high is None or (sign == ">" and high == "0"):
        return ""
    return f"{'min' if sign == '>' else 'max'}: {int(high):,}"


def option_row(
    opts: Sequence[str],
    *,
    secondary: Sequence[str] = (),
    meta: str = "",
    text: str = "",
    default: str = "",
    value_range: str | None = None,
    required: bool = False,
    repeatable: bool = False,
) -> HelpRow:
    """Build the row of one option from its declarations and its raw metavar."""
    shorts = [opt for opt in opts if not opt.startswith("--")]
    longs = [opt for opt in opts if opt.startswith("--")]
    flags = ", ".join((*shorts, *longs)) if shorts else " " * 4 + ", ".join(longs)
    if secondary:
        flags += " / " + ", ".join(secondary)
    return HelpRow(
        flags,
        _metavar(meta, longs[0].removeprefix("--") if longs else ""),
        *_text_and_tags(text, default, value_range, required=required, repeatable=repeatable),
    )


def argument_row(
    name: str, *, text: str = "", default: str = "", required: bool = False
) -> HelpRow:
    """Build the row of one positional argument."""
    return HelpRow(name, "", *_text_and_tags(text, default, None, required=required))


def _metavar(raw: str, option: str) -> str:
    """Name what the value is: ``<path>``, ``<n>``, or the option's own name."""
    if not raw or raw == "<bool>":
        return ""
    kind = raw.strip("<>").casefold()
    if kind in {"int", "int range", "float", "float range"}:
        return "<n>"
    if kind in {"str", "text"}:
        return f"<{option}>"
    return f"<{kind}>"


def _text_and_tags(
    text: str,
    default: str,
    value_range: str | None,
    *,
    required: bool,
    repeatable: bool = False,
) -> tuple[str, tuple[str, ...]]:
    text = strip_markup(text)
    if (note := _DEFAULT_NOTE.search(text)) and not default:
        default = note[1]
        text = text[: note.start()] + text[note.end() :]
    if text.endswith(_REQUIRED_NOTE):
        text, required = text.removesuffix(_REQUIRED_NOTE), True
    if default.isdecimal() and len(default) > 4:
        default = f"{int(default):,}"
    tags = []
    if required:
        tags.append("required")
    if repeatable and "repeat" not in text.casefold():
        tags.append("repeatable")
    if limits := describe_range(value_range):
        tags.append(limits)
    if default:
        tags.append(f"default: {default}")
    return _sentence(text), tuple(tags)


def order_options(sections: dict[str, list[HelpRow]]) -> list[HelpSection]:
    """Sections in the shared order, with the global options in theirs."""
    ranked = sorted(sections.items(), key=lambda item: _SECTION_RANK.get(item[0], 2))
    ordered = []
    for title, rows in ranked:
        if title == GLOBAL_TITLE:
            rows = sorted(rows, key=_global_rank)
        if rows:
            ordered.append(HelpSection(title, rows))
    return ordered


def _global_rank(row: HelpRow) -> int:
    name = row.flags.rsplit(" ", 1)[-1]
    return _GLOBAL_ORDER.index(name) if name in _GLOBAL_ORDER else len(_GLOBAL_ORDER)


def summary_row(name: str, help_text: str) -> HelpRow:
    """Build a command's row on its group's page: the first paragraph of its help."""
    return HelpRow(name, "", _sentence(strip_markup(help_text.strip().split("\n\n", 1)[0])))


# -- layout -----------------------------------------------------------------


def _words(text: str, style: str = "") -> list[_Token]:
    return [(word, style) for word in text.split()]


def _flow(tokens: Sequence[_Token], width: int) -> list[list[_Token]]:
    """Fill lines of *width*; a word longer than a line is cut to fit."""
    lines: list[list[_Token]] = [[]]
    used = 0
    for word, style in tokens:
        if lines[-1] and used + 1 + len(word) > width:
            lines.append([])
            used = 0
        while len(word) > width:
            lines[-1].append((word[:width], style))
            word = word[width:]
            lines.append([])
        used += len(word) + bool(lines[-1])
        lines[-1].append((word, style))
    return lines


def wrap_tokens(tokens: Sequence[_Token], width: int) -> list[list[_Token]]:
    """:func:`_flow`, narrowed a little when the last line would hold one word."""
    lines = _flow(tokens, width)
    if len(lines) > 1 and len(lines[-1]) == 1:
        for narrower in range(width - 1, max(20, width * 3 // 4), -1):
            tried = _flow(tokens, narrower)
            if len(tried) > len(lines):
                break
            if len(tried[-1]) > 1:
                return tried
    return lines


def usage_text(usage: str, width: int) -> str:
    """Click's usage without color, wrapped as on the help page."""
    lines = wrap_tokens(_words(usage.removeprefix("Usage: ")), max(20, width - 7))
    joined = (" ".join(word for word, _ in line) for line in lines)
    return "Usage: " + ("\n" + " " * 7).join(joined)


class _Painter:
    """Writes tokens, with escapes only when the page may carry them."""

    def __init__(self, *, color: bool) -> None:
        self._codes = {"bold": "\x1b[1m", "gray": _gray()} if color else {}
        self.lines: list[str] = []

    def paint(self, text: str, style: str) -> str:
        code = self._codes.get(style)
        return f"{code}{text}\x1b[0m" if code and text else text

    def join(self, tokens: Iterable[_Token]) -> str:
        """Tokens as text; a run of one style is one escape pair."""
        out: list[str] = []
        run: list[str] = []
        run_style = ""
        for word, style in tokens:
            if run and style != run_style:
                out.append(self.paint(" ".join(run), run_style))
                run = []
            run_style = style
            run.append(word)
        if run:
            out.append(self.paint(" ".join(run), run_style))
        return " ".join(out)

    def blank(self) -> None:
        if self.lines and self.lines[-1]:
            self.lines.append("")

    def heading(self, title: str) -> None:
        self.blank()
        self.lines.append(self.paint(title, "bold"))

    def paragraph(self, text: str, width: int, indent: int = 0, style: str = "") -> None:
        for line in wrap_tokens(_words(text, style), max(10, width - indent)):
            self.lines.append(" " * indent + self.join(line))

    def row(self, row: HelpRow, column: int, width: int) -> None:
        label = f"{row.flags} {row.meta}" if row.meta else row.flags
        painted = self.paint(row.flags, "bold")
        if row.meta:
            painted += " " + self.paint(row.meta, "gray")
        tokens = _words(row.text)
        room = max(10, width - _INDENT - column - _GAP)
        for tag in row.tags:
            tokens += [(f"[{tag}]", "gray")] if len(tag) + 2 <= room else _words(f"[{tag}]", "gray")
        lead = " " * _INDENT + painted
        if not tokens:
            self.lines.append(lead)
            return
        body = wrap_tokens(tokens, room)
        if row.meta and _INDENT + len(label) > width:
            self.lines.append(" " * _INDENT + self.paint(row.flags, "bold"))
            self.lines.append(" " * (_INDENT + column + _GAP) + self.paint(row.meta, "gray"))
        elif len(label) > column:
            self.lines.append(lead)
        else:
            self.lines.append(lead + " " * (column - len(label) + _GAP) + self.join(body.pop(0)))
        self.lines += [" " * (_INDENT + column + _GAP) + self.join(line) for line in body]


def _label_len(row: HelpRow) -> int:
    return len(row.flags) + (len(row.meta) + 1 if row.meta else 0)


def label_column(rows: Iterable[HelpRow], width: int) -> int:
    """The widest label that still leaves the descriptions most of the page."""
    limit = min(_LABEL_MAX, max(12, width * 2 // 5))
    return max((n for row in rows if (n := _label_len(row)) <= limit), default=limit)


class _Example(NamedTuple):
    comment: str
    command: str


class _Epilog(NamedTuple):
    notes: list[str]
    examples: list[_Example]
    sections: list[tuple[str, list[HelpRow | str]]]
    exit_codes: list[HelpRow]


_SHELL_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|\S)+""")
_NUMBERED = re.compile(r"^(\d+\.) +(\S.*)$", re.DOTALL)
_LABELED = re.compile(r"^(\S.*?) {2,}(\S.*)$", re.DOTALL)


def _parse_epilog(epilog: str) -> _Epilog:
    """Sort an epilog's blocks into notes, examples, named sections and exit codes."""
    notes: list[str] = []
    examples: list[_Example] = []
    sections: list[tuple[str, list[HelpRow | str]]] = []
    exit_codes: list[HelpRow] = []
    title = ""
    for raw_block in epilog.split("\n\n"):
        block = strip_markup(raw_block)
        text = " ".join(block.split())
        if not text:
            continue
        if text.startswith("Exit codes:"):
            exit_codes = _exit_code_rows(text.removeprefix("Exit codes:"))
            title = ""
        elif raw_block.lstrip().startswith("[bold]") and text.endswith(":"):
            title = text.removesuffix(":")
            if title != "Examples":
                sections.append((title, []))
        elif text.startswith(_EXAMPLE_START) and title in {"Examples", ""}:
            _add_examples(examples, block)
        elif title and title != "Examples" and block.startswith(" "):
            sections[-1][1].extend(_body_rows(block))
        else:
            notes.append(text)
            title = title if title == "Examples" else ""
    return _Epilog(notes, examples, sections, exit_codes)


def _exit_code_rows(text: str) -> list[HelpRow]:
    """``0 success; 1 mismatch`` as one row per code."""
    rows = []
    for item in re.split(r";\s+(?=\d)", text.strip().removesuffix(".")):
        code, _, meaning = item.partition(" ")
        rows.append(HelpRow(code, "", meaning))
    return rows


_COMMON_EXIT_CODES = _exit_code_rows(EXIT_CODES_LINE.removeprefix("Exit codes:"))


def _add_examples(examples: list[_Example], block: str) -> None:
    comment = ""
    for line in block.splitlines():
        text = line.strip()
        if text.startswith("# "):
            comment = text.removeprefix("# ")
            continue
        command, _, inline = text.partition("  # ")
        examples.append(_Example(inline.strip() or comment, command.rstrip()))
        comment = ""


def _body_rows(block: str) -> list[HelpRow | str]:
    """A block under a named heading: ``1. text``, ``label  text``, or prose."""
    text = block.strip()
    if match := _NUMBERED.match(text) or _LABELED.match(text):
        return [HelpRow(match[1], "", _sentence(match[2]))]
    return [" ".join(text.split())]


def _comment_column(examples: list[_Example], width: int) -> int:
    """Where trailing comments start: the widest command whose neighbors all still fit."""
    noted = [(len(item.command), len(item.comment) + 2) for item in examples if item.comment]
    for column in sorted({command for command, _ in noted}, reverse=True):
        room = width - _INDENT - column - _GAP
        if all(note <= room for command, note in noted if command <= column):
            return column
    return 0


def _command_lines(command: str, width: int) -> list[str]:
    """*command*, continued with a backslash when it is too long, so it still pastes."""
    room = max(10, width - _INDENT)
    if len(command) <= room:
        return [command]
    lines = [""]
    for word in _SHELL_WORD.findall(command):
        joined = f"{lines[-1]} {word}" if lines[-1] else word
        if lines[-1].strip() and len(joined) + 2 > room:
            lines[-1] += " \\"
            joined = f"    {word}"
        else:
            lines.pop()
        lines.append(joined)
    return lines


def _print_examples(out: _Painter, examples: list[_Example], width: int) -> None:
    out.heading("Examples")
    column = _comment_column(examples, width)
    apart = False
    for index, example in enumerate(examples):
        note = f"# {example.comment}" if example.comment else ""
        above = bool(note) and len(example.command) > column
        if index and (above or apart):
            out.lines.append("")
        apart = above
        if above:
            out.paragraph(note, width, _INDENT, "gray")
        elif note:
            line = " " * _INDENT + example.command
            line += " " * (column - len(example.command) + _GAP) + out.paint(note, "gray")
            out.lines.append(line)
            continue
        out.lines += [" " * _INDENT + part for part in _command_lines(example.command, width)]


def render_help(page: HelpPage, width: int, *, color: bool) -> str:
    """The page as text, one trailing newline, no line wider than *width*."""
    out = _Painter(color=color)
    epilog = _parse_epilog(page.epilog)
    usage = wrap_tokens(_words(page.usage), max(20, width - 7))
    for index, line in enumerate(usage):
        lead = out.paint("Usage:", "bold") if index == 0 else " " * 6
        out.lines.append(f"{lead} {out.join(line)}")
    for paragraph in (*strip_markup(page.summary).split("\n\n"), *epilog.notes):
        if text := " ".join(paragraph.split()):
            out.blank()
            out.paragraph(text, width)
    listed = [*page.commands, *page.options]
    column = label_column((row for section in listed for row in section.rows), width)
    for section in listed:
        out.heading(section.title)
        for row in section.rows:
            out.row(row, column, width)
    for title, body in epilog.sections:
        out.heading(title)
        rows = [item for item in body if isinstance(item, HelpRow)]
        own = max((_label_len(row) for row in rows), default=0)
        if own > 4:
            own = max(own, column) if own <= width // 2 else column
        for item in body:
            if isinstance(item, HelpRow):
                out.row(item, own, width)
            else:
                out.paragraph(item, width, _INDENT)
    if epilog.examples:
        _print_examples(out, epilog.examples, width)
    if epilog.exit_codes == _COMMON_EXIT_CODES:
        out.blank()
        out.paragraph(EXIT_CODES_LINE, width, style="gray")
    elif epilog.exit_codes:
        out.heading("Exit codes")
        for row in epilog.exit_codes:
            out.row(row, 3, width)
    return "\n".join(out.lines) + "\n"
