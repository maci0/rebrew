"""Same-coordinate structural views for conditional C brace fragments.

This does not evaluate macros. It selects structurally equivalent branches for
AST parsing, and supplies each alternative so inventories retain source facts.
"""

import re
import threading
from dataclasses import dataclass, field
lazy from collections.abc import Iterator

_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*([A-Za-z_][A-Za-z_0-9]*)", re.MULTILINE)
_COND_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*(?:if|ifdef|ifndef)\b", re.MULTILINE)
_BRACE = re.compile(rb"[{}]")
_MASK = bytes(byte if byte in (10, 13) else 32 for byte in range(256))


@dataclass(slots=True)
class _Frame:
    start: int
    depth: int
    branch_start: int
    branches: list[tuple[int, int]] = field(default_factory=list)
    ends: list[int] = field(default_factory=list)
    directives: list[tuple[int, int]] = field(default_factory=list)
    has_else: bool = False
    consistent: bool = True


@dataclass(slots=True)
class ConditionalFragment:
    """A conditional region whose branches end at the same brace depth.

    ``start``/``end`` span the whole region; ``branches`` and ``directives``
    hold half-open ``(start, end)`` byte ranges in the original source.
    """

    start: int
    end: int
    branches: list[tuple[int, int]]
    directives: list[tuple[int, int]]


def conditional_fragments(raw: bytes) -> tuple[list[ConditionalFragment], list[tuple[int, int]]]:
    """Find equal, nonzero brace effects using lexical exclusions."""
    if b"#" not in raw or _COND_DIRECTIVE.search(raw) is None:
        return [], []
    lexical, directives = _lexical_view(raw, "conditional")
    events = [(match.start(), match.end(), match[0]) for match in _BRACE.finditer(lexical)]
    events.extend(directives)
    events.sort()
    stack: list[_Frame] = []
    regions: list[tuple[int, int]] = []
    fragments: list[ConditionalFragment] = []
    depth = 0
    for start, end, kind in events:
        if kind == b"{":
            depth += 1
        elif kind == b"}":
            depth -= 1
        elif kind in {b"if", b"ifdef", b"ifndef"}:
            stack.append(_Frame(start, depth, end, directives=[(start, end)]))
        elif kind in {b"elif", b"else", b"endif"} and stack:
            frame = stack[-1] if kind != b"endif" else stack.pop()
            frame.branches.append((frame.branch_start, start))
            frame.ends.append(depth)
            frame.directives.append((start, end))
            if kind != b"endif":
                frame.branch_start = end
                frame.has_else |= kind == b"else"
                depth = frame.depth
            else:
                regions.append((frame.start, end))
                endings = frame.ends if frame.has_else else [*frame.ends, frame.depth]
                consistent = frame.consistent and len(set(endings)) == 1
                if consistent and endings[0] != frame.depth:
                    fragments.append(
                        ConditionalFragment(frame.start, end, frame.branches, frame.directives)
                    )
                if stack:
                    stack[-1].consistent &= consistent
                depth = frame.ends[0]
    return sorted(fragments, key=lambda group: group.start), sorted(regions)


_LEXICAL_VIEW_LOCAL = threading.local()
_LEXICAL_SCAN_RE = re.compile(rb'["\']|/[/*]')
_LEXICAL_TOKEN_RE = re.compile(
    rb'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def _lexical_view(raw: bytes, caller: str) -> tuple[bytes, tuple[tuple[int, int, bytes], ...]]:
    """Blank comments, literals and directive lines in *raw*.

    Returns the blanked copy and each directive's ``(start, end, keyword)``.
    Callers treat the result as read-only; a 1-slot-per-caller thread-local
    memo shares one sweep when ``conditional_fragments`` and
    ``top_level_blocks`` both inspect the same source bytes.
    """
    # One slot per caller tag: a single shared slot thrashes when two
    # callers alternate between different sources, never hitting.
    cached = _LEXICAL_VIEW_LOCAL.__dict__.get(caller)
    if cached is not None and cached[0] == raw:
        return cached[1], cached[2]
    mask = _MASK
    if _LEXICAL_SCAN_RE.search(raw) is not None:
        lexical = bytearray(_LEXICAL_TOKEN_RE.sub(lambda m: m.group(0).translate(mask), raw))
    else:
        lexical = bytearray(raw)

    directives: list[tuple[int, int, bytes]] = []
    consumed = 0
    raw_len = len(raw)
    find_nl = raw.find
    append_dir = directives.append
    for match in _DIRECTIVE.finditer(lexical):
        m_start = match.start()
        if m_start < consumed:
            continue
        line_start = m_start
        end = find_nl(b"\n", match.end())
        end = raw_len if end < 0 else end + 1
        while end < raw_len and raw[line_start:end].rstrip(b"\r\n").endswith(b"\\"):
            line_start = end
            following = find_nl(b"\n", end)
            end = raw_len if following < 0 else following + 1
        consumed = end
        append_dir((m_start, end, match[1]))
        lexical[m_start:end] = raw[m_start:end].translate(mask)
    result_lex = bytes(lexical)
    result_dirs = tuple(directives)
    _LEXICAL_VIEW_LOCAL.__dict__[caller] = (raw, result_lex, result_dirs)
    return result_lex, result_dirs


def top_level_blocks(raw: bytes) -> list[tuple[int, int]]:
    """Half-open spans of *raw*, each ending after a brace that closes to depth zero.

    Comments, literals and directive lines do not count.
    The spans cover *raw* from the start; text after the last closing brace is
    not a block.
    """
    if b"{" not in raw or b"}" not in raw:
        return []
    lexical, _directives = _lexical_view(raw, "top_level")
    blocks: list[tuple[int, int]] = []
    start = depth = 0
    for match in _BRACE.finditer(lexical):
        if match[0] == b"{":
            depth += 1
        elif depth:
            depth -= 1
            if not depth:
                blocks.append((start, match.end()))
                start = match.end()
    return blocks


def isolate(raw: bytes, start: int, end: int) -> bytes:
    """*raw* with everything outside ``[start, end)`` blanked, newlines kept."""
    return raw[:start].translate(_MASK) + raw[start:end] + raw[end:].translate(_MASK)


def _enclosing_branches(fragments: list[ConditionalFragment]) -> list[dict[int, int]]:
    """For each fragment, the branch each enclosing fragment must select for it to be visible.

    One sweep in start order: fragments nest or are disjoint, so the open ones form a stack.
    """
    needs: list[dict[int, int]] = [{} for _ in fragments]
    open_fragments: list[int] = []
    for index in sorted(range(len(fragments)), key=lambda i: fragments[i].start):
        start = fragments[index].start
        while open_fragments and fragments[open_fragments[-1]].end <= start:
            open_fragments.pop()
        for outer in open_fragments:
            for branch, (branch_start, branch_end) in enumerate(fragments[outer].branches):
                if branch_start <= start < branch_end:
                    needs[index][outer] = branch
                    break
        open_fragments.append(index)
    return needs


def structural_variants(raw: bytes, fragments: list[ConditionalFragment]) -> Iterator[bytes]:
    """Yield a baseline, then variants in which every branch is selected at least once.

    The baseline selects every first branch.  Each other branch needs its own selection plus
    those of the fragments enclosing it; selections that agree share one variant, and an
    unselected fragment keeps its first branch.  Branches end at equal brace depth, so any
    combination parses as balanced C.  Brace-split fragments in separate blocks share
    variants, where one whole-source variant per branch made the scans quadratic.  Every byte
    offset and newline remains a coordinate of *raw*.
    """
    needs = _enclosing_branches(fragments)
    variants: list[dict[int, int]] = []
    for index, group in enumerate(fragments):
        for branch in range(len(group.branches)):
            wanted = {**needs[index], index: branch}
            if all(pick == 0 for pick in wanted.values()):
                continue  # the baseline shows it
            for variant in variants:
                if all(variant.get(fragment, pick) == pick for fragment, pick in wanted.items()):
                    variant.update(wanted)
                    break
            else:
                variants.append(wanted)
    mask = _MASK
    n_fragments = len(fragments)
    for chosen in [{}, *variants]:
        result = bytearray(raw)
        for index in range(n_fragments):
            group = fragments[index]
            pick = chosen.get(index, 0)
            for start, end in group.directives:
                result[start:end] = raw[start:end].translate(mask)
            for alternative, (start, end) in enumerate(group.branches):
                if alternative != pick:
                    result[start:end] = raw[start:end].translate(mask)
        yield bytes(result)
