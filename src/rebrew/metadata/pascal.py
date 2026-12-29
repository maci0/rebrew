"""Lexical source positions for Delphi routine and variable anchors; no ABI or type inference."""

lazy import re

#: Reuse byte patterns across token and identifier scans.
_TOKEN_RE = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*|[^\s]")
_IDENT_RE = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*")
_QUOTE = 0x27  # ord("'")

_CALLING_MODIFIERS = frozenset(
    {b"far", b"near", b"cdecl", b"pascal", b"register", b"stdcall", b"export"}
)
_BODY_OPENERS = frozenset(
    {b"begin", b"asm", b"var", b"const", b"type", b"label", b"procedure", b"function"}
)
_ROUTINE_KEYWORDS = frozenset({b"procedure", b"function", b"constructor", b"destructor"})
_SECTION_END_VAR = frozenset(
    {
        b"type",
        b"const",
        b"label",
        b"uses",
        b"interface",
        b"implementation",
        b"initialization",
        b"finalization",
        b"begin",
        b"asm",
        b"end",
        b"resourcestring",
        b"unit",
        b"program",
        b"library",
    }
)


def _skip_directive(words: list[bytes], pos: int) -> int | None:
    """Return index of closing token of a ``{$...}`` or ``(*$...*)`` directive at *pos*, or None."""
    n = len(words)
    if pos + 1 < n and words[pos] == b"{" and words[pos + 1] == b"$":
        k = pos + 2
        while k < n and words[k] != b"}":
            k += 1
        return k if k < n else None
    if pos + 2 < n and words[pos] == b"(" and words[pos + 1] == b"*" and words[pos + 2] == b"$":
        k = pos + 3
        while k + 1 < n and not (words[k] == b"*" and words[k + 1] == b")"):
            k += 1
        return k + 1 if k + 1 < n else None
    return None


def pascal_syntax(
    source: bytes,
) -> tuple[bytearray, list[tuple[int, int]], dict[int, list[tuple[str, str, str]]]]:
    """Mask strings/comments and index implementation routines and top-level variables.

    Interface and class prototypes are not implementations. Forward/external
    declarations have no source body. Compiler directives remain barriers, so
    a conditional between an address and its declaration cannot silently bind it,
    while directives after a routine heading's semicolon do not hide its body.
    """
    masked = bytearray(source)
    comments: list[tuple[int, int]] = []
    i = 0
    n = len(source)
    while i < n:
        start = i
        if source[i] == _QUOTE:
            i += 1
            while i < n:
                if source[i] == _QUOTE:
                    i += 1
                    if i >= n or source[i] != _QUOTE:
                        break
                i += 1
        elif source[i : i + 1] == b"{" or source[i : i + 2] in (b"(*", b"//"):
            opening = b"{" if source[i : i + 1] == b"{" else source[i : i + 2]
            closing = {b"{": b"}", b"(*": b"*)", b"//": b"\n"}[opening]
            end = source.find(closing, i + len(opening))
            if end < 0 and opening != b"//":
                raise ValueError("unterminated Delphi comment")
            i = len(source) if end < 0 else end + (0 if opening == b"//" else len(closing))
            comments.append((start, i))
            if source[start + len(opening) : start + len(opening) + 1] == b"$":
                continue
        else:
            i += 1
            continue
        for j in range(start, i):
            if masked[j] not in (10, 13):
                masked[j] = 32

    tokens = list(_TOKEN_RE.finditer(masked))
    words = [token[0].lower() for token in tokens]
    num_tokens = len(tokens)
    # One pass: ``words.index`` after ``in`` rescanned the whole token list.
    implementation = -1
    for idx, word in enumerate(words):
        if word == b"implementation":
            implementation = idx
            break
    is_unit = bool(words and words[0] == b"unit")
    declarations: dict[int, list[tuple[str, str, str]]] = {}
    # Tokens are in source order. Advance on every inspected token so line
    # counts stay O(n) rather than recounting from byte 0.
    line_cursor = 0
    line_number = 1

    def _line_at(token_idx: int) -> int:
        nonlocal line_cursor, line_number
        pos = tokens[token_idx].start()
        if pos > line_cursor:
            line_number += source.count(b"\n", line_cursor, pos)
            line_cursor = pos
        return line_number

    # Track top-level ``var``/``threadvar`` sections outside routine bodies so
    # single-variable declarations (``Name: Type;``) can carry DATA anchors.
    in_var_section = False
    var_kw_line = 0
    var_stmt_start = False
    var_paren_depth = 0
    var_record_depth = 0
    # Track routine nesting after ``implementation`` (or in a ``program``).
    # Each accepted routine pushes ``False`` (in header/locals) until its
    # opening ``begin``/``asm`` flips it to ``True`` and its matching ``end``
    # pops the routine frame.
    routine_stack: list[bool] = []
    body_block_depth = 0
    body_record_depth = 0

    idx = 0
    while idx < num_tokens:
        word = words[idx]
        # Skip compiler directives cleanly without losing var/routine state.
        dir_end = _skip_directive(words, idx)
        if dir_end is not None:
            idx = dir_end + 1
            continue

        in_interface = is_unit and (implementation < 0 or idx < implementation)

        if in_var_section:
            if word == b"(":
                var_paren_depth += 1
                idx += 1
                continue
            if word == b")":
                if var_paren_depth > 0:
                    var_paren_depth -= 1
                idx += 1
                continue
            if word in (b"record", b"object") and var_paren_depth == 0:
                var_record_depth += 1
                var_stmt_start = False
                idx += 1
                continue
            if word == b"end" and var_paren_depth == 0 and var_record_depth > 0:
                var_record_depth -= 1
                idx += 1
                continue
            if var_paren_depth == 0 and var_record_depth == 0:
                if word == b";":
                    var_stmt_start = True
                    idx += 1
                    continue
                if word in (b"var", b"threadvar") and var_stmt_start:
                    var_kw_line = _line_at(idx)
                    var_stmt_start = True
                    idx += 1
                    continue
                if word in _SECTION_END_VAR or (word in _ROUTINE_KEYWORDS and var_stmt_start):
                    in_var_section = False
                    # Fall through to handle this section/routine token below.
                else:
                    if (
                        var_stmt_start
                        and _IDENT_RE.fullmatch(tokens[idx][0])
                        and idx + 1 < num_tokens
                        and words[idx + 1] == b":"
                    ):
                        decl_line = _line_at(idx)
                        if decl_line != var_kw_line:
                            declarations.setdefault(decl_line, []).append(
                                (tokens[idx][0].decode("ascii"), "DATA", "")
                            )
                        var_stmt_start = False
                    elif var_stmt_start:
                        var_stmt_start = False
                    idx += 1
                    continue
            else:
                idx += 1
                continue

        # Track routine body block depth when inside an implementation routine.
        if not in_interface and routine_stack:
            if word in (b"record", b"object"):
                body_record_depth += 1
                idx += 1
                continue
            if word == b"end":
                if body_record_depth > 0:
                    body_record_depth -= 1
                elif body_block_depth > 0:
                    body_block_depth -= 1
                    if body_block_depth == 0 and routine_stack[-1]:
                        routine_stack.pop()
                idx += 1
                continue
            if word in (b"begin", b"asm"):
                if body_block_depth == 0 and not routine_stack[-1]:
                    routine_stack[-1] = True
                body_block_depth += 1
                idx += 1
                continue
            if word in (b"try", b"case") and body_record_depth == 0 and body_block_depth > 0:
                body_block_depth += 1
                idx += 1
                continue

        if word in (b"var", b"threadvar") and (in_interface or not routine_stack):
            in_var_section = True
            var_kw_line = _line_at(idx)
            var_stmt_start = True
            var_paren_depth = 0
            var_record_depth = 0
            idx += 1
            continue

        if (
            word == b"program"
            and not is_unit
            and not routine_stack
            and idx + 2 < num_tokens
            and _IDENT_RE.fullmatch(tokens[idx + 1][0])
            and words[idx + 2] == b";"
        ):
            declarations.setdefault(_line_at(idx), []).append(
                (tokens[idx + 1][0].decode("ascii"), "FUNCTION", "")
            )
            idx += 3
            continue

        if word not in _ROUTINE_KEYWORDS:
            idx += 1
            continue

        decl_line = _line_at(idx)
        if in_interface:
            idx += 1
            continue
        j = idx + 1
        name: list[bytes] = []
        if j >= num_tokens or not _IDENT_RE.fullmatch(tokens[j][0]):
            idx += 1
            continue
        name.append(tokens[j][0])
        j += 1
        while j + 1 < num_tokens and words[j] == b"." and _IDENT_RE.fullmatch(tokens[j + 1][0]):
            name.extend((b".", tokens[j + 1][0]))
            j += 2
        depth = 0
        while j < num_tokens:
            if words[j] == b"(":
                depth += 1
            elif words[j] == b")":
                depth -= 1
            elif words[j] == b";" and depth == 0:
                break
            j += 1
        while j + 1 < num_tokens:
            if j + 2 < num_tokens and words[j + 1] in _CALLING_MODIFIERS and words[j + 2] == b";":
                j += 2
            else:
                after_dir = _skip_directive(words, j + 1)
                if after_dir is not None:
                    j = after_dir
                else:
                    break
        if j + 1 >= num_tokens or words[j + 1] not in _BODY_OPENERS:
            idx += 1
            continue
        declarations.setdefault(decl_line, []).append(
            (b"".join(name).decode("ascii"), "FUNCTION", "")
        )
        routine_stack.append(False)
        idx = j + 1
    return masked, comments, declarations
