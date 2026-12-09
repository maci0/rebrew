"""Same-coordinate structural views for conditional C brace fragments.

This does not evaluate macros. It selects structurally equivalent branches for
AST parsing, and supplies each alternative so inventories retain source facts.
"""

import re
import threading
from dataclasses import dataclass, field
lazy from collections.abc import Callable, Iterator
lazy from typing import Any

_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*([A-Za-z_][A-Za-z_0-9]*)", re.M)
_COND_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*(?:if|ifdef|ifndef)\b", re.M)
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


def conditional_fragments(
    raw: bytes, parse: Callable[[bytes], tuple[Any, bytes]]
) -> tuple[list[ConditionalFragment], list[tuple[int, int]]]:
    """Find equal, nonzero brace effects using AST-selected lexical exclusions."""
    if b"#" not in raw or _COND_DIRECTIVE.search(raw) is None:
        return [], []
    # Removing only directive hashes leaves quotes, comments and continuations
    # intact, even when the original grammar swallowed a branch as preproc_arg.
    probe = bytearray(raw)
    for match in _DIRECTIVE.finditer(raw):
        position = raw.index(b"#", match.start(), match.end())
        probe[position] = 32
    tree, _ = parse(bytes(probe))
    lexical, directives = _lexical_view(raw, tree)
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
        elif kind in {b"elif", b"else"} and stack:
            frame = stack[-1]
            frame.branches.append((frame.branch_start, start))
            frame.ends.append(depth)
            frame.directives.append((start, end))
            frame.branch_start = end
            frame.has_else |= kind == b"else"
            depth = frame.depth
        elif kind == b"endif" and stack:
            frame = stack.pop()
            frame.branches.append((frame.branch_start, start))
            frame.ends.append(depth)
            frame.directives.append((start, end))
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


def _blank_query() -> Any:
    """Thread-local native query matching comments, strings, and char literals."""
    query = getattr(_LEXICAL_VIEW_LOCAL, "blank_query", None)
    if query is None:
        import tree_sitter_c
        from tree_sitter import Language, Query

        query = Query(
            Language(tree_sitter_c.language()),
            "[(comment) (string_literal) (char_literal)] @blank",
        )
        _LEXICAL_VIEW_LOCAL.blank_query = query
    return query


def _lexical_view(raw: bytes, tree: Any) -> tuple[bytes, tuple[tuple[int, int, bytes], ...]]:
    """Blank comments, literals and directive lines selected from *tree*.

    Returns the blanked copy and each directive's ``(start, end, keyword)``.
    Callers treat the result as read-only; a 1-slot thread-local memo shares
    one sweep when ``conditional_fragments`` and ``top_level_blocks`` both
    inspect the same parsed file.
    """
    cached = getattr(_LEXICAL_VIEW_LOCAL, "entry", None)
    if cached is not None and cached[0] is tree and cached[1] == raw:
        return cached[2], cached[3]
    lexical = bytearray(raw)
    if _LEXICAL_SCAN_RE.search(raw) is not None:
        from tree_sitter import QueryCursor

        for node in QueryCursor(_blank_query()).captures(tree.root_node).get("blank", ()):
            start_byte = node.start_byte
            end_byte = node.end_byte
            lexical[start_byte:end_byte] = raw[start_byte:end_byte].translate(_MASK)

    directives: list[tuple[int, int, bytes]] = []
    consumed = 0
    for match in _DIRECTIVE.finditer(lexical):
        if match.start() < consumed:
            continue
        end = raw.find(b"\n", match.end())
        end = len(raw) if end < 0 else end + 1
        while raw[match.start() : end].rstrip(b"\r\n").endswith(b"\\") and end < len(raw):
            following = raw.find(b"\n", end)
            end = len(raw) if following < 0 else following + 1
        consumed = end
        directives.append((match.start(), end, match[1]))
        lexical[match.start() : end] = raw[match.start() : end].translate(_MASK)
    result_lex = bytes(lexical)
    result_dirs = tuple(directives)
    _LEXICAL_VIEW_LOCAL.entry = (tree, raw, result_lex, result_dirs)
    return result_lex, result_dirs


def top_level_blocks(raw: bytes, tree: Any) -> list[tuple[int, int]]:
    """Half-open spans of *raw*, each ending after a brace that closes to depth zero.

    Comments, literals and directive lines selected from *tree* do not count.
    The spans cover *raw* from the start; text after the last closing brace is
    not a block.
    """
    lexical, _directives = _lexical_view(raw, tree)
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
    for chosen in [{}, *variants]:
        picks = [chosen.get(index, 0) for index in range(len(fragments))]
        result = bytearray(raw)
        for index, group in enumerate(fragments):
            ranges = [*group.directives]
            ranges.extend(
                span
                for alternative, span in enumerate(group.branches)
                if alternative != picks[index]
            )
            for start, end in ranges:
                result[start:end] = raw[start:end].translate(_MASK)
        yield bytes(result)
