"""Same-coordinate structural views for conditional C brace fragments.

The views do not evaluate macros. They select structurally equivalent branches for
AST parsing, and supply each alternative so inventories retain source facts.
``inactive_spans`` and ``compiled_view`` alone evaluate conditions, over macros their caller names.
"""

import re
import threading
from dataclasses import dataclass, field
lazy from collections.abc import Collection, Iterable, Iterator, Mapping

lazy from rebrew.config import ProjectConfig

_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*([A-Za-z_][A-Za-z_0-9]*)", re.MULTILINE)
_COND_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*(?:if|ifdef|ifndef)\b", re.MULTILINE)
_MACRO_NAME_RE = re.compile(rb"[A-Za-z_]\w*")
_INACTIVE_RELEVANT_DIRECTIVES = frozenset(
    {b"if", b"ifdef", b"ifndef", b"elif", b"else", b"endif", b"define", b"undef"}
)
_COND_WITH_BODY_DIRECTIVES = frozenset({b"if", b"ifdef", b"ifndef", b"elif"})
_BRACE = re.compile(rb"[{}]")
_MASK = bytes(byte if byte in (10, 13) else 32 for byte in range(256))


@dataclass(slots=True)
class _Frame:
    start: int
    depth: int
    branch_start: int
    floor: int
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
    """Find equivalent branches that change or cross their starting brace depth."""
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
            if stack:
                frame = stack[-1]
                frame.floor = min(frame.floor, depth)
        elif kind in {b"if", b"ifdef", b"ifndef"}:
            stack.append(_Frame(start, depth, end, depth, directives=[(start, end)]))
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
                if consistent and (endings[0] != frame.depth or frame.floor < frame.depth):
                    if not frame.has_else:
                        frame.branches.append((start, start))
                    fragments.append(
                        ConditionalFragment(frame.start, end, frame.branches, frame.directives)
                    )
                if stack:
                    stack[-1].consistent &= consistent
                    stack[-1].floor = min(stack[-1].floor, frame.floor)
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


#: A line comment that a backslash carries on: ``_lexical_view`` ends it too early.
_CONTINUED_COMMENT = re.compile(rb"//[^\n]*\\\r?\n")
_CONDITION_COMMENT = re.compile(rb"/\*.*?\*/|//[^\n]*", re.DOTALL)
_CONDITION_TOKEN = re.compile(
    rb"\s*(?:(?P<name>[A-Za-z_]\w*)|(?P<number>(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*))[uUlL]*(?!\w)"
    rb"|(?P<op>&&|\|\||!(?!=)|[()]))"
)


#: Condition values, ordered so that ``&&`` is min, ``||`` is max and ``!`` is 2 - x.
_NO, _UNKNOWN, _YES = range(3)


def _condition_value(
    condition: bytes, defines: Mapping[str, str], undefined: Collection[str]
) -> int:
    """Value of an ``#if`` condition: ``_NO``, ``_YES`` or ``_UNKNOWN``.

    Reads ``defined``, names, integers, ``!``, ``&&``, ``||`` and parentheses;
    any other token leaves the whole condition unknown.
    """
    tokens: list[tuple[str, str]] = []
    condition = condition.strip()
    at = 0
    while at < len(condition):
        match = _CONDITION_TOKEN.match(condition, at)
        if match is None or match.lastgroup is None:
            return _UNKNOWN
        tokens.append((match.lastgroup, match[match.lastgroup].decode("ascii")))
        at = match.end()
    tokens.reverse()

    def take(text: str) -> bool:
        if tokens and tokens[-1][1] == text:
            tokens.pop()
            return True
        return False

    def expect(kind: str, text: str = "") -> str:
        if not tokens or tokens[-1][0] != kind or (text and tokens[-1][1] != text):
            raise ValueError("unsupported condition")
        return tokens.pop()[1]

    def integer(text: str) -> int:
        return _YES if text.strip("0xX") else _NO

    def unary() -> int:
        if take("!"):
            return _YES - unary()
        if take("("):
            value = either()
            expect("op", ")")
            return value
        if take("defined"):
            enclosed = take("(")
            name = expect("name")
            if enclosed:
                expect("op", ")")
            return _YES if name in defines else _NO if name in undefined else _UNKNOWN
        if tokens and tokens[-1][0] == "number":
            return integer(tokens.pop()[1])
        name = expect("name")
        if name in defines:
            literal = _CONDITION_TOKEN.fullmatch(defines[name].encode())
            if literal is None or literal["number"] is None:
                return _UNKNOWN
            return integer(literal["number"].decode("ascii"))
        return _NO if name in undefined else _UNKNOWN

    def both() -> int:
        value = unary()
        while take("&&"):
            value = min(value, unary())
        return value

    def either() -> int:
        value = both()
        while take("||"):
            value = max(value, both())
        return value

    try:
        value = either()
    except ValueError, RecursionError:
        return _UNKNOWN
    return _UNKNOWN if tokens else value


def inactive_spans(
    raw: bytes, defines: Mapping[str, str], undefined: Collection[str]
) -> list[tuple[int, int]]:
    """Half-open spans of *raw* that a compile with *defines* certainly skips.

    *undefined* names macros the compile lacks. A macro in neither, or one that
    *raw* defines or undefines itself, is unknown and keeps its branches.
    Headers are not read. A source with a continued line comment has no spans.
    """
    if _CONTINUED_COMMENT.search(raw) is not None:
        return []
    return _evaluate(raw, defines, undefined)[0]


def compiled_view(
    raw: bytes,
    defines: Mapping[str, str],
    undefined: Collection[str],
    *,
    preserve_unsettled: bool = False,
) -> tuple[bytes, list[int]]:
    """*raw* as a compile with *defines* sees it, at unchanged offsets.

    Skipped branches and the conditional directives are blank, newlines stay. The second value
    holds the start of every condition the names do not settle. With
    *preserve_unsettled*, only directives of closed, settled conditions are blanked,
    and a source with a continued line comment is left unchanged.
    """
    if preserve_unsettled and _CONTINUED_COMMENT.search(raw) is not None:
        return raw, []
    spans, directives, open_ones = _evaluate(raw, defines, undefined)
    if not directives:
        return raw, open_ones
    if preserve_unsettled:
        unsettled = set(open_ones)
        directives = [
            span
            for region in conditional_regions(raw)
            if region[0][0] not in unsettled
            for span in region
        ]
    view = bytearray(raw)
    for start, end in (*spans, *directives):
        view[start:end] = raw[start:end].translate(_MASK)
    return bytes(view), open_ones


def conditional_regions(raw: bytes) -> list[list[tuple[int, int]]]:
    """Directive spans of every closed conditional of *raw*, inner conditionals first."""
    if b"#" not in raw or _COND_DIRECTIVE.search(raw) is None:
        return []
    regions: list[list[tuple[int, int]]] = []
    stack: list[list[tuple[int, int]]] = []
    for start, end, kind in _lexical_view(raw, "conditional")[1]:
        if kind in {b"if", b"ifdef", b"ifndef"}:
            stack.append([(start, end)])
        elif kind in {b"elif", b"else", b"endif"} and stack:
            stack[-1].append((start, end))
            if kind == b"endif":
                regions.append(stack.pop())
    return regions


def _evaluate(
    raw: bytes, defines: Mapping[str, str], undefined: Collection[str]
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[int]]:
    """Skipped spans, conditional directives and starts of unsettled conditions of *raw*."""
    if b"#" not in raw or _COND_DIRECTIVE.search(raw) is None:
        return [], [], []
    _lexical, directives = _lexical_view(raw, "conditional")
    parts: list[tuple[int, int, bytes, bytes]] = []
    changed: set[str] = set()
    for start, end, kind in directives:
        if kind not in _INACTIVE_RELEVANT_DIRECTIVES:
            continue
        if kind in _COND_WITH_BODY_DIRECTIVES:
            rest = (
                _CONDITION_COMMENT.sub(
                    b" ", raw[start:end].replace(b"\\\r\n", b"").replace(b"\\\n", b"")
                )
                .partition(kind)[2]
                .strip()
            )
            parts.append((start, end, kind, rest))
        elif kind in {b"else", b"endif"}:
            parts.append((start, end, kind, b""))
        else:
            # define / undef: fast-path macro name without scanning whole body for comments.
            after = raw[start:end].partition(kind)[2].lstrip(b" \t")
            if after.startswith((b"/", b"\\\r\n", b"\\\n")):
                after = (
                    _CONDITION_COMMENT.sub(
                        b" ", raw[start:end].replace(b"\\\r\n", b"").replace(b"\\\n", b"")
                    )
                    .partition(kind)[2]
                    .lstrip()
                )
            if match := _MACRO_NAME_RE.match(after):
                changed.add(match[0].decode("ascii"))
    defines = {name: value for name, value in defines.items() if name not in changed}
    undefined = {name for name in undefined if name not in changed and name not in defines}
    spans: list[tuple[int, int]] = []
    seen: list[tuple[int, int]] = []
    unsettled: list[int] = []
    # Per open conditional: an enclosing branch is skipped, some earlier branch
    # is certainly taken, where this branch starts if it is skipped, and where
    # the conditional starts.
    stack: list[tuple[bool, bool, int | None, int]] = []
    for start, end, kind, rest in parts:
        if kind in {b"if", b"ifdef", b"ifndef"}:
            skipped = bool(stack) and (stack[-1][0] or stack[-1][2] is not None)
            taken = False
            first = start
        elif kind in {b"elif", b"else", b"endif"} and stack:
            skipped, taken, opened, first = stack.pop()
            if opened is not None and not skipped:
                spans.append((opened, start))
            if kind == b"endif":
                seen.append((start, end))
                continue
        else:
            continue
        seen.append((start, end))
        value = _YES
        if kind == b"ifdef":
            value = _condition_value(b"defined " + rest, defines, undefined)
        elif kind == b"ifndef":
            value = _condition_value(b"!defined " + rest, defines, undefined)
        elif kind != b"else":
            value = _condition_value(rest, defines, undefined)
        if value == _UNKNOWN and not skipped and not taken:
            unsettled.append(first)
        opened = end if taken or value == _NO else None
        stack.append((skipped, taken or value == _YES, opened, first))
    return spans, seen, unsettled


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
    order = sorted(range(len(fragments)), key=lambda i: fragments[i].start)
    # Precompute the baseline view once: all directives blanked and only branch 0 kept.
    baseline = bytearray(raw)
    for index in order:
        group = fragments[index]
        for start, end in group.directives:
            baseline[start:end] = raw[start:end].translate(mask)
        for alternative, (start, end) in enumerate(group.branches):
            if alternative != 0:
                baseline[start:end] = raw[start:end].translate(mask)
    yield bytes(baseline)
    for chosen in variants:
        result = baseline.copy()
        restored: set[int] = set()
        for index in order:
            pick = chosen.get(index, 0)
            enclosed_restored = any(
                outer in restored and chosen.get(outer, 0) == req
                for outer, req in needs[index].items()
            )
            if pick == 0 and not enclosed_restored:
                continue
            group = fragments[index]
            if pick != 0:
                restored.add(index)
                if enclosed_restored:
                    for start, end in group.directives:
                        result[start:end] = raw[start:end].translate(mask)
                    for alternative, (start, end) in enumerate(group.branches):
                        if alternative == pick:
                            result[start:end] = raw[start:end]
                        else:
                            result[start:end] = raw[start:end].translate(mask)
                else:
                    # Only branch 0 was unmasked in baseline; swap branch 0 -> pick.
                    b0_start, b0_end = group.branches[0]
                    result[b0_start:b0_end] = raw[b0_start:b0_end].translate(mask)
                    bp_start, bp_end = group.branches[pick]
                    result[bp_start:bp_end] = raw[bp_start:bp_end]
            else:
                for start, end in group.directives:
                    result[start:end] = raw[start:end].translate(mask)
                for alternative, (start, end) in enumerate(group.branches):
                    if alternative != 0:
                        result[start:end] = raw[start:end].translate(mask)
        yield bytes(result)


_DEFINE_FLAG = re.compile(r"""(?:^|[\s"'])[-/][DU]\s*["']?([A-Za-z_]\w*)""")


def compile_condition(
    cfg: ProjectConfig | None,
    extra_cflags: Iterable[str] = (),
    *,
    known_undefined: Iterable[str] = (),
) -> tuple[dict[str, str], set[str]]:
    """Macros that *cfg*'s target defines and lacks, for :func:`inactive_spans`.

    A macro that compiler flags define or undefine is in neither and so unknown.
    *extra_cflags* adds flag strings of single functions. *known_undefined*
    supplies additional absent macros, subject to the same flag overrides.
    """
    flags = [
        str(getattr(cfg, "base_cflags", "") or ""),
        str(getattr(cfg, "cflags", "") or ""),
        *(getattr(cfg, "cflags_presets", None) or {}).values(),
        *extra_cflags,
    ]
    flagged = {name for text in flags for name in _DEFINE_FLAG.findall(text)}
    defines = {
        name: value if sep else "1"
        for name, sep, value in (d.partition("=") for d in getattr(cfg, "defines", None) or ())
    }
    known = set(getattr(cfg, "all_defines", None) or ()).union(known_undefined)
    undefined = known - set(defines) - flagged
    return {name: value for name, value in defines.items() if name not in flagged}, undefined


def mask_commented_macros(source: str) -> str:
    """Same-length copy of *source* without its continued ``#define``s that hold comments.

    The C grammar ends such a directive at the comment, so the next macro line
    becomes code and can take the enclosing function with it.
    """
    if "#" not in source or "\\" not in source or ("/*" not in source and "//" not in source):
        return source
    raw = source.encode("utf-8", errors="surrogateescape")
    out: bytearray | None = None
    for start, end, kind in _lexical_view(raw, "macros")[1]:
        text = raw[start:end]
        if kind == b"define" and b"\\" in text and (b"/*" in text or b"//" in text):
            out = out or bytearray(raw)
            out[start:end] = text.translate(_MASK)
    return source if out is None else out.decode("utf-8", errors="surrogateescape")
