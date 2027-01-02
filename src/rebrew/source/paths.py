"""Preserve source-relative header resolution when moving C definitions."""

import re
lazy import os
lazy from pathlib import Path

lazy from rebrew.c_syntax.parser import parse_c_source as parse_c_source
lazy from rebrew.utils import resolved_path

# Linear-time lexical scanner: matches comments, string/char literals, or real
# quoted `#include "..."` directives. Comments/literals yield group(1) == None
# and are skipped without backtracking.
_INCLUDE_SCAN_RE = re.compile(
    r"//[^\n]*+"
    r"|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/"
    r'|"(?:[^"\\]++|\\.)*+"'
    r"|'(?:[^'\\]++|\\.)*+'"
    r'|#[ \t]*+include[ \t]*+"([^"\r\n]+)"'
)


def rebase_includes(text: str, source_dir: Path, output_dir: Path) -> str:
    """Respell existing quoted headers relative to the destination directory.

    System headers and names not found beside the original source keep their
    spelling and configured include-path lookup. Lexical directive selection
    avoids changing include-like text in comments or string literals.
    """
    if "include" not in text:
        return text
    resolved_output = resolved_path(output_dir)
    if resolved_path(source_dir) == resolved_output:
        return text
    edits: list[tuple[int, int, str]] = []
    rebased_names: dict[str, str | None] = {}
    for match in _INCLUDE_SCAN_RE.finditer(text):
        name = match.group(1)
        if name is None:
            continue
        if name not in rebased_names:
            rebased = None
            if not Path(name).is_absolute():
                target = resolved_path(source_dir / name)
                if target.is_file():
                    rebased = Path(os.path.relpath(target, resolved_output)).as_posix()
            rebased_names[name] = rebased
        if (rebased := rebased_names[name]) is not None:
            edits.append((match.start(1), match.end(1), rebased))
    if not edits:
        return text
    parts: list[str] = []
    pos = 0
    for start, end, replacement in edits:
        if start < pos:
            continue
        parts.append(text[pos:start])
        parts.append(replacement)
        pos = end
    parts.append(text[pos:])
    return "".join(parts)
