"""Preserve source-relative header resolution when moving C definitions."""

import re
lazy import os
lazy import stat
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


def _resolved_header(source_dir: Path, resolved_source: Path, name: str) -> Path | None:
    """Resolve one quoted include, using the resolved directory for a plain filename."""
    relative = Path(name)
    if relative.is_absolute():
        return None
    if os.name == "posix" and relative.name == name and name != "..":
        candidate = resolved_source / name
        try:
            mode = candidate.lstat().st_mode
        except FileNotFoundError, NotADirectoryError:
            return None
        except OSError:
            pass
        else:
            if not stat.S_ISLNK(mode):
                return candidate if stat.S_ISREG(mode) else None
    target = resolved_path(source_dir / name)
    return target if target.is_file() else None


def rebase_includes(text: str, source_dir: Path, output_dir: Path) -> str:
    """Respell existing quoted headers relative to the destination directory.

    System headers and names not found beside the original source keep their
    spelling and configured include-path lookup. Lexical directive selection
    avoids changing include-like text in comments or string literals.
    """
    if "include" not in text:
        return text
    resolved_output = resolved_path(output_dir)
    resolved_source = resolved_path(source_dir)
    if resolved_source == resolved_output:
        return text
    edits: list[tuple[int, int, str]] = []
    rebased_names: dict[str, str | None] = {}
    for match in _INCLUDE_SCAN_RE.finditer(text):
        name = match.group(1)
        if name is None:
            continue
        if name not in rebased_names:
            target = _resolved_header(source_dir, resolved_source, name)
            rebased_names[name] = (
                Path(os.path.relpath(target, resolved_output)).as_posix()
                if target is not None
                else None
            )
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
