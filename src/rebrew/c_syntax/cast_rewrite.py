"""cast_rewrite.py - Rewrite raw ``(T *) 0xVA`` casts and declare the globals that replace them.

Shared by ``source symbolize`` (names from base relocations) and ``data pair`` (names
paired across two targets).
"""

from __future__ import annotations

lazy from typing import Any


def rewrite_casts(
    text: str, targets: dict[str, dict[int, str]], skip: set[str]
) -> tuple[str, list[dict[str, Any]]]:
    """Replace each targeted ``(T *) 0xVA`` constant inside its own function's body.

    Returns the new text and one ``{function, value, expression, count}`` row
    per target. A function in *skip* keeps its body.
    """
    if not targets:
        return text, []
    from rebrew.c_syntax.parser import pointer_cast_literals

    counts: dict[tuple[str, int], int] = {
        (function, value): 0 for function, values in targets.items() for value in values
    }
    edits = [
        lit
        for lit in pointer_cast_literals(text)
        if lit.function not in skip and lit.value in targets.get(lit.function, {})
    ]
    if edits:
        raw = text.encode("utf-8", errors="surrogateescape")
        parts: list[bytes] = []
        pos = 0
        for lit in sorted(edits, key=lambda item: item.start):
            if lit.start < pos:
                continue
            expression = targets[lit.function][lit.value]
            parts.append(raw[pos : lit.start])
            parts.append(expression.encode("utf-8", errors="surrogateescape"))
            pos = lit.end
            counts[lit.function, lit.value] += 1
        parts.append(raw[pos:])
        out_text = b"".join(parts).decode("utf-8", errors="surrogateescape")
    else:
        out_text = text
    rows = [
        {
            "function": function,
            "value": f"0x{value:08x}",
            "expression": targets[function][value],
            "count": count,
            "skipped": function in skip,
        }
        for (function, value), count in sorted(counts.items())
    ]
    return out_text, rows


def declare_externs(text: str, names: list[str]) -> tuple[str, list[str]]:
    """Declare missing names as ``extern char NAME[];`` without shifting line numbers.

    Append to the first one-line top-level variable extern, or use a blank
    line before the first function. Raise ValueError if neither site exists.
    MSVC 6.0 can generate different code when source line numbers shift.
    Return the new text and the names declared.
    """
    if not names:
        return text, []
    import bisect

    from rebrew.c_syntax.parser import find_extern_variables, mask_msvc_syntax, parse_c_source
    from rebrew.utils import split_source_lines

    # ``split_source_lines`` (``\n`` only), not ``str.splitlines``: the latter
    # also breaks on U+2028/U+2029/NEL/VT/FF inside a C string literal, so a
    # line index from tree-sitter (``\n`` rows) would splice the new
    # declaration into the wrong line. Matches the lint source read path.
    lines = split_source_lines(text, keepends=True)
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    nodes = tree.root_node.children
    # Declaration row spans once (source order): each extern used to rescan
    # every top-level node for the same row membership.
    decl_spans = [
        (node.start_point.row, node.end_point.row) for node in nodes if node.type == "declaration"
    ]
    decl_starts = [start for start, _ in decl_spans]

    def _row_in_declaration(row: int) -> bool:
        i = bisect.bisect_right(decl_starts, row) - 1
        return i >= 0 and decl_spans[i][0] <= row <= decl_spans[i][1]

    variables = [
        var
        for var in find_extern_variables(text, include_definitions=True)
        if _row_in_declaration(var.line - 1)
    ]
    declared = {var.name for var in variables}
    wanted = [name for name in dict.fromkeys(names) if name not in declared]
    if not wanted:
        return text, []
    extern_lines = {var.line - 1 for var in variables if var.line == var.end_line}
    anchor = next(
        (
            node
            for node in nodes
            if node.type == "declaration"
            and node.start_point.row == node.end_point.row
            and node.start_point.row in extern_lines
            and any(
                child.type == "storage_class_specifier"
                and raw[child.start_byte : child.end_byte] == b"extern"
                for child in node.named_children
            )
            and raw[node.end_byte - 1 : node.end_byte] == b";"
        ),
        None,
    )
    if anchor is None:
        # Only gaps between top-level AST nodes are outside comments and directives.
        first_body = next(
            (node.start_byte for node in nodes if node.type == "function_definition"), len(raw)
        )
        # Node byte spans once: each blank line used to probe every top-level node.
        node_starts = [node.start_byte for node in nodes]
        node_ends = [node.end_byte for node in nodes]
        blank = None
        offset = 0
        for i, line in enumerate(lines):
            end = offset + len(line.encode("utf-8", errors="surrogateescape"))
            if end > first_body:
                break
            if not line.strip():
                j = bisect.bisect_left(node_starts, end) - 1
                if j < 0 or offset >= node_ends[j]:
                    blank = i
                    break
            offset = end
        if blank is None:
            raise ValueError("no one-line top-level extern declaration or empty line to declare in")
        decls = " ".join(f"extern char {name}[];" for name in wanted)
        lines[blank] = decls + (lines[blank] if lines[blank] in ("\n", "\r\n") else "\n")
        return "".join(lines), wanted
    row, column = anchor.end_point
    encoded_line = lines[row].encode("utf-8", errors="surrogateescape")
    decls = "".join(f" extern char {name}[];" for name in wanted)
    lines[row] = (encoded_line[:column] + decls.encode() + encoded_line[column:]).decode(
        "utf-8", errors="surrogateescape"
    )
    return "".join(lines), wanted
