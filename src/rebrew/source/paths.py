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


def _rebased_header(
    source_dir: Path, resolved_output: Path, source_prefix: str, relative_prefix: str, name: str
) -> str | None:
    """Resolve one quoted include, using the resolved directory for a plain filename."""
    if source_prefix and "/" not in name and name not in (".", ".."):
        try:
            mode = os.lstat(source_prefix + name).st_mode
        except FileNotFoundError, NotADirectoryError:
            return None
        except OSError:
            pass
        else:
            if not stat.S_ISLNK(mode):
                return relative_prefix + name if stat.S_ISREG(mode) else None
    if Path(name).is_absolute():
        return None
    target = resolved_path(source_dir / name)
    return Path(os.path.relpath(target, resolved_output)).as_posix() if target.is_file() else None


def rebase_includes(text: str, source_dir: Path, output_dir: Path) -> str:
    """Respell existing quoted headers relative to the destination directory.

    System headers and names not found beside the original source keep their
    spelling and configured include-path lookup. Lexical directive selection
    avoids changing include-like text in comments or string literals.
    """
    if "include" not in text or "#" not in text:
        return text
    resolved_output = resolved_path(output_dir)
    resolved_source = resolved_path(source_dir)
    if resolved_source == resolved_output:
        return text
    source_prefix = relative_prefix = ""
    if os.name == "posix":
        source_prefix = os.fspath(resolved_source)
        if not source_prefix.endswith("/"):
            source_prefix += "/"
        relative_dir = os.path.relpath(resolved_source, resolved_output)
        if relative_dir != ".":
            relative_prefix = relative_dir + "/"
    edits: list[tuple[int, int, str]] = []
    rebased_names: dict[str, str | None] = {}
    for match in _INCLUDE_SCAN_RE.finditer(text):
        name = match.group(1)
        if name is None:
            continue
        if name not in rebased_names:
            rebased_names[name] = _rebased_header(
                source_dir, resolved_output, source_prefix, relative_prefix, name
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
