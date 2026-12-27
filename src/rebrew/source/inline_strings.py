"""inline-strings — materialize string-literal globals from the original binary.

Decompiled call sites often reference 1-byte placeholder globals
(``s_<hint>_<ADDR>``, defined in a link-stubs TU) instead of the actual
string.  Each placeholder name encodes the string's original .data address;
this command reads the string bytes from the reference binary at that address
and rewrites the use-site to an inline C literal, so the compiler emits the
real string into .data at the owning translation unit's link position
(placement fix).

Two modes (both default on):

- **inline** — replace token uses outside comments/``__asm`` blocks with
  inline literals (``push offset s_x`` inside naked asm must keep the symbol).
- **define** (skipped by ``--inline-only``) — for the remaining asm-referenced
  tokens, turn the file's ``extern char s_x[];`` into a real definition
  ``char s_x[N] = "<bytes>";`` so the string gets content AND lands in the
  owning TU's .data slot.  Tokens referenced from several files get exactly
  one owner definition (file with the most uses); the rest keep extern.

``--named`` is a separate mode that needs no binary: a file-scope
``char s_name[] = "text";`` whose every use is in its own file is replaced by
its literal at each use, and the definition and every ``extern char s_name[];``
in that file are removed.  MSVC6 emits a TU's string literals as ``??_C@``
COMDATs after the TU's plain ``.data``, so a literal pool that was spelled as
named arrays regains its original placement once inlined.

Usage:
    rebrew source inline-strings                    # inline + define
    rebrew source inline-strings --inline-only      # only the use-site rewrite
    rebrew source inline-strings --named            # same-file named arrays
    rebrew source inline-strings --files src/a.c --files src/b.c
"""

from __future__ import annotations

import contextlib
import threading
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
lazy import re
lazy from bisect import bisect_right
lazy from collections import defaultdict
lazy from pathlib import Path

import typer

from rebrew.cli import (
    EXPECTED_DIGEST_HELP,
    TargetOption,
    console,
    json_print,
    print_report,
    require_config,
)
lazy from rebrew.c_syntax.parser import msvc_asm_spans, parse_c_source
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.data.layout import (
    data_section_info,
    layout_geometry,
)
lazy from rebrew.metadata.data import (
    data_file_index,
    data_rows_for_path,
    load_data_metadata,
    module_visible_to_target,
    set_data_fields_batch,
)
lazy from rebrew.metadata.functions import stored_file_matches
lazy from rebrew.metadata.locking import file_transaction
lazy from rebrew.source.discovery import files_with_ext
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    join_source_lines,
    read_source_text,
    replace_lone_surrogates,
    resolved_path,
    split_source_lines,
    try_parse_int,
    untrusted_text,
)

_EXTERN_CHAR_RE = re.compile(r"^(\s*)extern\s+(?:char|unsigned char)\s+")

_G_EXTERN_RE = re.compile(
    r"^(\s*)extern\s+(?:const\s+)?char\s*\*?\s*([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*;"
)
_G_NAME_RE = re.compile(r"^g_[0-9a-fA-F]{6,}$")
_G_VA_RE = re.compile(r"g_([0-9a-fA-F]+)")

#: Word tokens in a source text (single scan answers every name).
_WORD_TOKEN_RE = re.compile(r"\b\w+\b")

#: Word tokens in raw bytes.
_WORD_TOKEN_BYTES_RE = re.compile(rb"\b\w+\b")
_BYTES_WORD_RE = re.compile(rb"\w+")

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Preview the globals, write nothing\n"
    "  rebrew source inline-strings --dry-run\n\n"
    "  # Only these source files\n"
    "  rebrew source inline-strings --files src/a.c --files src/b.c\n\n"
    "  # Replace uses, add no new globals\n"
    "  rebrew source inline-strings --inline-only\n\n"
    "  # Inline a.c's own char s_x[] pool\n"
    "  rebrew source inline-strings --named --files src/a.c\n"
)

app = typer.Typer(
    help=(
        "Inline string-literal globals from the reference binary: "
        "s_<hint>_<ADDR> placeholders and g_<hex> externs bound to "
        'storage_kind = "literal" data rows.'
    ),
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _build_c_literal_table() -> tuple[str, ...]:
    table: list[str] = []
    for b in range(256):
        if b == 0x5C:
            table.append("\\\\")
        elif b == 0x22:
            table.append('\\"')
        elif b == 0x0A:
            table.append("\\n")
        elif b == 0x0D:
            table.append("\\r")
        elif b == 0x09:
            table.append("\\t")
        elif b == 0x3F or b < 0x20 or b >= 0x7F:
            table.append(f"\\{b:03o}")
        else:
            table.append(chr(b))
    return tuple(table)


_C_LITERAL_TABLE: tuple[str, ...] = _build_c_literal_table()


def c_literal(data: bytes) -> str:
    """A C string literal for *data* (fixed-width octal escapes, no hex-merge risk).

    ``?`` is octal too. MSVC 6 replaces trigraphs in phase 1, before it sees
    the quotes, so a literal ending in ``??/`` becomes a backslash that escapes
    its own closer and the bytes after it compile as code. ``\\077`` is three
    digits, so a following octal digit stays a separate character.
    """
    return '"' + "".join(map(_C_LITERAL_TABLE.__getitem__, data)) + '"'


def _mask_keep_regions(text: str) -> bytearray:
    """Bytearray mask: b'1' = replaceable, b'0' = keep.

    Uses ``tree-sitter-c`` (:func:`protected_spans` and :func:`msvc_asm_spans`)
    to protect comments, string/char literals, and MSVC ``__asm``/``_asm``
    blocks, plus ``extern`` declaration lines.
    """
    from rebrew.c_syntax.parser import protected_spans

    raw = text.encode("utf-8", errors="surrogateescape")
    # Map byte offsets from tree-sitter back to str character offsets when
    # non-ASCII characters are present; ASCII fast path is 1:1.  Only the
    # per-character byte starts are kept (``len(text)+1`` ints, bisected per
    # span) instead of a per-byte table paid on every non-ASCII file.
    is_ascii = len(raw) == len(text)
    char_starts: list[int] = []
    if not is_ascii:
        char_starts = [0] * (len(text) + 1)
        bpos = 0
        for ci, ch in enumerate(text):
            char_starts[ci] = bpos
            bpos += len(ch.encode("utf-8", errors="surrogateescape"))
        char_starts[len(text)] = bpos

    def to_char(byte_offset: int) -> int:
        if is_ascii:
            return byte_offset
        assert char_starts
        index = bisect_right(char_starts, min(byte_offset, len(raw))) - 1
        return max(index, 0)

    # ``msvc_asm_spans(text)`` returns char offsets (its token scan works on
    # the str); convert each char span to a byte span so both sources go
    # through ``to_char`` uniformly, instead of mixing units in one loop.
    asm_byte_spans = (
        [
            (char_starts[start] if char_starts else start, char_starts[end] if char_starts else end)
            for start, end in msvc_asm_spans(text)
        ]
        if "asm" in text
        else []
    )
    mask = bytearray(b"1" * len(text))
    for start, end in (*protected_spans(raw), *asm_byte_spans):
        cs, ce = to_char(start), to_char(end)
        if cs < ce:
            mask[cs:ce] = b"0" * (ce - cs)

    if "extern" in text:
        n = len(text)
        ls = 0
        while ls < n:
            nl = text.find("\n", ls)
            end = nl if nl >= 0 else n
            if text[ls:end].lstrip().startswith("extern"):
                mask[ls:end] = b"0" * (end - ls)
            if nl < 0:
                break
            ls = nl + 1
    return mask


def _string_at(orig: bytes, va: int, data_base: int) -> bytes | None:
    """The NUL-terminated string at *va* in the reference's .data raw, or None."""
    return _string_at_bounded(orig, va, data_base, None)


def _string_at_bounded(orig: bytes, va: int, data_base: int, size: int | None) -> bytes | None:
    """NUL-terminated bytes at *va*, bounded to *size* bytes when given.

    Returns None when the string is not NUL-terminated within *size* bytes
    of *va*.  Escapability is left to :func:`c_literal`, which octal-escapes
    every non-printable byte.
    """
    off = va - data_base
    if off < 0 or off >= len(orig):
        return None
    end = orig.find(b"\x00", off)
    if end < 0:
        return None
    if size is not None and end - off >= size:
        return None
    return orig[off:end]


@dataclass(slots=True)
class GLiteralResult:
    """Outcome of :func:`inline_g_literal_uses` for one file."""

    inlined: dict[str, int] = field(default_factory=dict)  # name -> use sites rewritten
    skipped: dict[str, str] = field(default_factory=dict)  # name -> reason


@dataclass(slots=True)
class NamedInline:
    """The outcome of :func:`inline_named_strings` for one file."""

    inlined: dict[str, int] = field(default_factory=dict)  # name -> use sites rewritten
    skipped: dict[str, str] = field(default_factory=dict)  # name -> reason


def _report_inline_result(path: Path, result: GLiteralResult | NamedInline) -> None:
    """Print per-name inlined counts and skip reasons for one file."""
    for name, n in result.inlined.items():
        console.print(f"  {path}: {untrusted_text(name)} inlined at {counted(n, 'use')}")
    for name, why in result.skipped.items():
        console.print(
            f"  [yellow]warning:[/yellow] {path}: {untrusted_text(name)} skipped: {untrusted_text(why)}"
        )


def _rel_of(metadata_dir: Any, path: Path) -> str:
    """Metadata-root-relative POSIX path for *path* (matches data_rows_for_path)."""
    import os

    dir_path = Path(metadata_dir)
    try:
        return path.resolve().relative_to(dir_path.resolve()).as_posix()
    except Exception:
        return Path(os.path.relpath(path, dir_path)).as_posix()


#: ``{path: (text, encoding)}`` a ``--dry-run`` pass would have written, so the
#: next pass previews what the run does rather than re-reading the old file.
Preview = dict[Path, tuple[str, str]]


def _pass_text(path: Path, preview: Preview | None) -> tuple[str, str]:
    """*path*'s text and encoding as the earlier passes left it."""
    if preview is not None and path in preview:
        return preview[path]
    return read_source_text(path)


def _pass_write(
    path: Path, text: str, encoding: str, dry_run: bool, preview: Preview | None
) -> None:
    """Write *text*, or under *dry_run* keep it for the next pass's *preview*."""
    if not dry_run:
        atomic_write_text(path, text, encoding=encoding)
    elif preview is not None:
        preview[path] = (text, encoding)


def _literal_rows_by_name(
    metadata_dir: Any, cfg: Any
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """Visible ``literal`` data rows keyed by name, loaded once per run.

    A whole-tree pass loads this once and shares one snapshot across
    files instead of reloading the data store per file.
    """
    by_name: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    for (row_module, va), row in load_data_metadata(metadata_dir, deepcopy=False).items():
        name = row.get("name")
        if not isinstance(name, str):
            continue
        if row.get("storage_kind") != "literal":
            continue
        if not module_visible_to_target(row_module, cfg):
            # Another target's row does not describe the selected binary.
            continue
        by_name.setdefault(name, []).append((row_module, va, row))
    return by_name


def inline_g_literal_uses(
    path: Path,
    orig: bytes,
    data_base: int,
    metadata_dir: Any,
    cfg: Any,
    dry_run: bool,
    *,
    cache: dict[tuple[int, int | None], bytes | None] | None = None,
    preview: Preview | None = None,
    literal_rows_by_name: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
) -> GLiteralResult:
    """Inline ``extern char g_x[]`` uses bound to ``storage_kind = "literal"`` rows.

    A name qualifies when the file declares ``extern char NAME[]`` (or
    ``char *NAME``), NAME matches ``g_<hex>``, and exactly one managed data
    row for the selected target has ``name == NAME`` and
    ``storage_kind == "literal"``.  Rows bound to a different file are
    ignored (same scoping idea as ``gen_stubs``); rows in other modules that
    are visible to the target make the lookup ambiguous and are skipped with
    a reason.  Uses are replaced with the C string literal decoded from the
    reference binary at the row VA, bounded to the row size.  The extern
    declaration is removed only when every use was inlined.
    """
    result = GLiteralResult()
    text, encoding = _pass_text(path, preview)
    lines = split_source_lines(text)
    externs: dict[str, list[int]] = {}
    for idx, line in enumerate(lines):
        m = _G_EXTERN_RE.match(line.strip()) if "extern" in line else None
        if m and _G_NAME_RE.match(m.group(2)):
            externs.setdefault(m.group(2), []).append(idx)
    if not externs:
        return result

    if literal_rows_by_name is None:
        literal_rows_by_name = _literal_rows_by_name(metadata_dir, cfg)
    by_name = {name: literal_rows_by_name[name] for name in externs if name in literal_rows_by_name}

    if cache is None:
        cache = {}

    resolved: dict[str, tuple[int, str] | str] = {}
    rel = _rel_of(metadata_dir, path)

    def _same_file(row: dict[str, Any]) -> bool:
        stored = row.get("file")
        return not stored or stored_file_matches(str(stored), rel)

    active = target_module(cfg) if cfg is not None else ""
    for name in externs:
        candidates = by_name.get(name, [])
        # Exactly one visible row must match this file or have no file binding.
        visible = [
            (mod, va, row) for mod, va, row in candidates if module_visible_to_target(mod, cfg)
        ]
        if visible:
            scoped = [(mod, va, row) for mod, va, row in visible if _same_file(row)]
        elif not active:
            scoped = [(mod, va, row) for mod, va, row in candidates if _same_file(row)]
        else:
            scoped = []
        if not scoped:
            continue
        if len(scoped) > 1:
            resolved[name] = "ambiguous data rows across modules"
            continue
        _mod, va, row = scoped[0]
        size = row.get("size")
        # type() rejects bool: isinstance(True, int) would bound a 1-byte read.
        size_int = size if type(size) is int and size > 0 else None
        key = (va, size_int)
        if key not in cache:
            cache[key] = _string_at_bounded(orig, va, data_base, size_int)
        data = cache[key]
        if data is None:
            resolved[name] = (
                "bytes not NUL-terminated within row size"
                if size_int is not None
                else "no NUL-terminated string at row address"
            )
            continue
        resolved[name] = (va, c_literal(data))

    edits: list[tuple[int, int, str]] = []
    name_uses: dict[str, int] = defaultdict(int)
    literals: dict[str, str] = {}
    for name, res in resolved.items():
        if isinstance(res, str):
            result.skipped[name] = res
            continue
        literals[name] = res[1]
    # One word-token scan answers every resolved name, skipping masked bytes
    # (comments, literals, asm).
    if literals:
        mask = _mask_keep_regions(text)
        wanted = set(literals)
        for m in _WORD_TOKEN_RE.finditer(text):
            word = m.group(0)
            if word not in wanted:
                continue
            s, e = m.span()
            if b"0" in mask[s:e]:
                continue
            edits.append((s, e, literals[word]))
            name_uses[word] += 1
    for name, uses in name_uses.items():
        if uses:
            result.inlined[name] = uses

    if edits:
        offsets = [0]
        for ln in lines:
            offsets.append(offsets[-1] + len(ln) + 1)
        for name in list(result.inlined):
            for idx in externs.get(name, []):
                start = offsets[idx]
                end = min(start + len(lines[idx]) + 1, len(text))
                edits.append((start, end, ""))
        edits.sort(reverse=True)
        parts: list[str] = []
        pos = 0
        for s, e, repl in reversed(edits):
            parts.append(text[pos:s])
            parts.append(repl)
            pos = e
        parts.append(text[pos:])
        out = "".join(parts)
        _pass_write(path, out, encoding, dry_run, preview)
    _report_inline_result(path, result)
    return result


def inline_string_uses(
    path: Path,
    orig: bytes,
    data_base: int,
    token_re: re.Pattern[str],
    cache: dict[int, bytes | None],
    dry_run: bool,
    *,
    preview: Preview | None = None,
    token_prefix: str = "",
) -> int:
    """Rewrite *path*'s token uses to inline literals; returns the count.

    A file without *token_prefix* holds no token.
    """
    text, encoding = _pass_text(path, preview)
    if token_prefix not in text:
        return 0
    matches = list(token_re.finditer(text))
    if not matches:
        return 0
    mask = _mask_keep_regions(text)
    out: list[str] = []
    last = 0
    n_changed = 0
    for m in matches:
        s, e = m.span()
        if b"0" in mask[s:e]:
            continue  # comment or asm
        va = int(m.group(1), 16)
        if va not in cache:
            cache[va] = _string_at(orig, va, data_base)
        data = cache[va]
        if data is None:
            continue
        out.append(text[last:s])
        out.append(c_literal(data))
        last = e
        n_changed += 1
    if n_changed:
        out.append(text[last:])
        _pass_write(path, "".join(out), encoding, dry_run, preview)
        console.print(f"  {path}: {counted(n_changed, 'string')} inlined")
    return n_changed


def define_remaining_strings(
    files: list[Path],
    orig: bytes,
    data_base: int,
    token_re: re.Pattern[str],
    dry_run: bool,
    *,
    preview: Preview | None = None,
    token_prefix: str = "",
) -> int:
    """Turn asm-referenced ``extern char s_x[];`` into definitions with content.

    Owner = the file with the most non-extern uses of the token (asm-referenced
    tokens have no inlinable uses left).  Files without *token_prefix* hold no
    token.  Returns the number of definitions.
    """
    pairs = {f: pair for f in files if token_prefix in (pair := _pass_text(f, preview))[0]}
    texts = {f: text for f, (text, _enc) in pairs.items()}
    encodings = {f: enc for f, (_text, enc) in pairs.items()}

    def real_use_lines(text: str) -> list[str]:
        """Lines that count as token uses (no comments, no extern declarations)."""
        return [
            ln
            for ln in split_source_lines(text)
            if not ln.strip().startswith(("//", "*", "/*", "extern"))
        ]

    owner: dict[str, Path] = {}
    use_lines = {f: real_use_lines(text) for f, text in texts.items()}
    # One pass over every file's real-use lines counts token hits per file,
    # instead of one ``\\b{tok}\\b`` regex and full rescan per token
    # (O(tokens × files × lines)).
    tok_counts: dict[str, dict[Path, int]] = defaultdict(lambda: defaultdict(int))
    for f, lines in use_lines.items():
        for ln in lines:
            for tok_m in token_re.finditer(ln):
                tok_counts[tok_m.group(0)][f] += 1
    for tok in sorted(tok_counts):
        counts = tok_counts[tok]
        owner[tok] = max(counts, key=counts.__getitem__)

    done = 0
    for f, text in texts.items():
        lines = split_source_lines(text)
        changed = False
        for i, ln in enumerate(lines):
            m = _EXTERN_CHAR_RE.match(ln)
            tm = token_re.search(ln) if m else None
            if not m or not tm:
                continue
            tok = tm.group(0)
            if tok not in owner or owner[tok] != f:
                continue
            va = int(tm.group(1), 16)
            data = _string_at(orig, va, data_base)
            if data is None:
                continue
            lines[i] = f"{m.group(1)}char {tok}[{len(data) + 1}] = {c_literal(data)};"
            changed = True
            done += 1
        if changed:
            _pass_write(f, join_source_lines(text, lines), encodings[f], dry_run, preview)
    return done


# ---------------------------------------------------------------------------
# --named: same-file char s_x[] = "..." definitions
# ---------------------------------------------------------------------------

#: Tree-sitter nodes whose text is never a token use.
_NON_CODE_NODES = frozenset({"comment", "string_literal", "char_literal", "system_lib_string"})
#: Parents that make an identifier a declared name rather than a use.
_DECLARING_PARENTS = frozenset(
    {
        "declaration",
        "init_declarator",
        "parameter_declaration",
        "preproc_def",
        "preproc_function_def",
    }
)


@dataclass(slots=True)
class _OtherEntry:
    """One cached other-source text, its lazy parse, and stat key."""

    text: str
    parsed: _ParsedSource | None = None
    stat_key: tuple[int, int, int] | None = None


@dataclass(slots=True)
class _ParsedSource:
    """One source's UTF-8 bytes, non-code spans, and identifier nodes by name."""

    data: bytes
    non_code: list[tuple[int, int]] = field(default_factory=list)
    #: ``non_code`` starts, so each occurrence bisects a plain list of ints
    #: instead of calling a Python key function for every probe.
    non_code_starts: list[int] = field(default_factory=list)
    identifiers: dict[str, list[Any]] = field(default_factory=dict)
    occurrence_queries: int = 0
    code_counts: dict[bytes, int] | None = None
    #: Guards the lazy ``code_counts`` build and its query counter, which
    #: concurrent readers of one cached parse would otherwise race.
    _counts_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)


def _parse_source(text: str, prefix: str) -> tuple[Any, _ParsedSource]:
    """Parse *text*; collect non-code spans and identifiers starting with *prefix*."""
    tree, data = parse_c_source(text)
    parsed = _ParsedSource(data)
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _NON_CODE_NODES:
            parsed.non_code.append((int(node.start_byte), int(node.end_byte)))
            continue
        if node.type == "identifier":
            name = data[node.start_byte : node.end_byte].decode("utf-8", "surrogateescape")
            if name.startswith(prefix):
                parsed.identifiers.setdefault(name, []).append(node)
        stack.extend(node.children)
    parsed.non_code.sort()
    parsed.non_code_starts = [span[0] for span in parsed.non_code]
    return tree, parsed


#: Whole-word patterns by name. A name is checked against every other source,
#: so the same escaped pattern was rebuilt once per (name, other) pair.
_WORD_PATTERN_CACHE_MAX = 1024


@lru_cache(maxsize=_WORD_PATTERN_CACHE_MAX)
def _word_pattern(encoded: bytes) -> re.Pattern[bytes]:
    """Bounded whole-word pattern for *encoded*."""
    return re.compile(rb"\b" + re.escape(encoded) + rb"\b")


def _code_occurrences(parsed: _ParsedSource, name: str) -> int:
    """Whole-word occurrences of *name* outside comments and literals."""
    encoded = name.encode("utf-8", errors="surrogateescape")
    if _BYTES_WORD_RE.fullmatch(encoded):
        with parsed._counts_lock:
            parsed.occurrence_queries += 1
            counts = parsed.code_counts
            if counts is None and parsed.occurrence_queries >= 3:
                counts = {}
                for match in _WORD_TOKEN_BYTES_RE.finditer(parsed.data):
                    i = bisect_right(parsed.non_code_starts, match.start()) - 1
                    if i < 0 or match.start() >= parsed.non_code[i][1]:
                        token = match.group()
                        counts[token] = counts.get(token, 0) + 1
                parsed.code_counts = counts
        if counts is not None:
            return counts.get(encoded, 0)
    count = 0
    word = _word_pattern(encoded)
    for m in word.finditer(parsed.data):
        i = bisect_right(parsed.non_code_starts, m.start()) - 1
        if i < 0 or m.start() >= parsed.non_code[i][1]:
            count += 1
    return count


def _in_error(node: Any) -> bool:
    """True when *node* sits under a parse error (``__asm`` blocks parse as ERROR)."""
    parent = node.parent
    while parent is not None:
        if parent.type == "ERROR":
            return True
        parent = parent.parent
    return False


def _storage_classes(decl: Any, data: bytes) -> set[str]:
    return {
        data[c.start_byte : c.end_byte].decode("utf-8", errors="surrogateescape")
        for c in decl.children
        if c.type == "storage_class_specifier"
    }


def _is_plain_char(decl: Any) -> bool:
    """The declaration's type is ``char`` (``const`` allowed; not ``unsigned char``)."""
    type_node = decl.child_by_field_name("type")
    return (
        type_node is not None and type_node.type == "primitive_type" and type_node.text == b"char"
    )


def _array_name(declarator: Any, data: bytes) -> str | None:
    """``name`` for an unsized ``name[]`` declarator, else None."""
    if declarator is None or declarator.type != "array_declarator":
        return None
    if declarator.child_by_field_name("size") is not None:
        return None
    inner = declarator.child_by_field_name("declarator")
    if inner is None or inner.type != "identifier":
        return None
    return data[inner.start_byte : inner.end_byte].decode("utf-8", "surrogateescape")


def _named_definitions(root: Any, data: bytes, prefix: str) -> dict[str, list[tuple[Any, bytes]]]:
    """File-scope ``[static] [const] char <prefix>x[] = "...";`` definitions by name."""
    found: dict[str, list[tuple[Any, bytes]]] = {}
    for decl in root.children:
        if decl.type != "declaration" or not _is_plain_char(decl):
            continue
        if _storage_classes(decl, data) - {"static"}:
            continue
        inits = decl.children_by_field_name("declarator")
        if len(inits) != 1 or inits[0].type != "init_declarator":
            continue
        value = inits[0].child_by_field_name("value")
        name = _array_name(inits[0].child_by_field_name("declarator"), data)
        if value is None or value.type not in ("string_literal", "concatenated_string"):
            continue
        if name is None or not name.startswith(prefix):
            continue
        found.setdefault(name, []).append((decl, data[value.start_byte : value.end_byte]))
    return found


def _extern_declarations(root: Any, data: bytes, names: set[str]) -> dict[str, list[Any]]:
    """Every ``extern`` declaration (any scope) that declares one of *names*."""
    if not names:
        return {}
    found: dict[str, list[Any]] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "declaration" and "extern" in _storage_classes(node, data):
            for declarator in node.children_by_field_name("declarator"):
                inner = declarator
                while inner is not None and inner.type != "identifier":
                    inner = inner.child_by_field_name("declarator")
                if inner is not None:
                    name = data[inner.start_byte : inner.end_byte].decode(
                        "utf-8", "surrogateescape"
                    )
                    if name in names:
                        found.setdefault(name, []).append(node)
            continue
        stack.extend(node.children)
    return found


def _removal_span(data: bytes, start: int, end: int) -> tuple[int, int]:
    """The bytes to delete for a declaration at ``[start, end)``.

    A declaration alone on its line takes the whole line.  When the line
    before it is blank too (or it starts the file), one following blank line
    goes with it, so removing a blank-separated pool leaves one separator.
    """
    line_start = data.rfind(b"\n", 0, start) + 1
    line_end = data.find(b"\n", end)
    line_end = len(data) if line_end < 0 else line_end + 1
    if data[line_start:start].strip() or data[end:line_end].strip():
        return start, end
    prev_start = data.rfind(b"\n", 0, max(line_start - 1, 0)) + 1
    prev_blank = line_start == 0 or not data[prev_start:line_start].strip()
    next_end = data.find(b"\n", line_end)
    next_end = len(data) if next_end < 0 else next_end + 1
    if prev_blank and line_end < len(data) and not data[line_end:next_end].strip():
        line_end = next_end
    return line_start, line_end


class _OtherSourceCache:
    """Lazy, bounded cache of ``others`` texts/parses shared across targets.

    ``_run_named`` inlines many target files against every other source.
    Re-reading each other per (target, name) was O(targets × names × others)
    disk reads.  Texts are cached by path as given (the driver passes one
    consistent spelling per file; bounded by entry count and total chars,
    LRU-evicted) and validated by ``(mtime_ns, size, ino)`` on every look-up
    — one ``stat`` replaces a read+decode, and an edit landing mid-scan
    (mtime/size change) is re-read, as before.  A rewrite between the
    opening stat and the decode is served for that call but never memoized
    under the new identity (catalog inventory fingerprint-then-read rule).
    Parses are built lazily only for a file containing the queried name
    and dropped with their text.  ``_code_counts`` inside a parse already
    answers every name from one token scan.
    """

    _MAX_ENTRIES = 512
    _MAX_CHARS = 32 * 1024 * 1024

    def __init__(self, prefix: str) -> None:
        self._prefix = prefix
        # Insertion order = LRU (oldest first).  One lock guards the dict,
        # the char accounting, and each entry's lazy parse slot: a cache
        # shared across targets is also reachable from concurrent ops
        # handler threads, where the unsynchronized move-to-end/evict
        # interleavings raised KeyError and drifted ``_chars``.
        self._lock = threading.RLock()
        self._entries: dict[Path, _OtherEntry] = {}
        self._chars = 0

    @staticmethod
    def _stat_key(path: Path) -> tuple[int, int, int] | None:
        try:
            st = path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def text(self, path: Path) -> str:
        """Cached text for *path*, re-read when its stat key changed."""
        key = path
        with self._lock:
            before = self._stat_key(path)
            entry = self._entries.get(key)
            if entry is not None and entry.stat_key == before:
                del self._entries[key]
                self._entries[key] = entry
                return entry.text
            if entry is not None:
                self._chars -= len(entry.text)
                del self._entries[key]
        # Decode outside the lock so one large other does not stall every
        # peer path, and so a peer can publish this revision while we read.
        text, _enc = read_source_text(path)
        with self._lock:
            after = self._stat_key(path)
            entry = self._entries.get(key)
            if entry is not None and entry.stat_key == after:
                del self._entries[key]
                self._entries[key] = entry
                return entry.text
            # Fingerprint-then-read: a rewrite between the opening stat and
            # the decode must not publish (stale_bytes, new_stat).  Match
            # catalog inventory caches: serve this call, never memoize the
            # mismatch.
            if before is not None and before == after and len(text) <= self._MAX_CHARS:
                self._entries[key] = _OtherEntry(text, stat_key=after)
                self._chars += len(text)
                while len(self._entries) > self._MAX_ENTRIES or self._chars > self._MAX_CHARS:
                    old_key, old_entry = next(iter(self._entries.items()))
                    if old_key == key:
                        break
                    del self._entries[old_key]
                    self._chars -= len(old_entry.text)
            return text

    def invalidate(self, path: Path) -> None:
        """Drop *path*'s cached text/parse (its file was rewritten)."""
        with self._lock:
            entry = self._entries.pop(path, None)
            if entry is not None:
                self._chars -= len(entry.text)

    def parsed(self, path: Path, text: str) -> _ParsedSource:
        """Parse for *path*/*text*, reusing the cached parse for that text."""
        key = path
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.text == text and entry.parsed is not None:
                return entry.parsed
        parsed = _parse_source(text, self._prefix)[1]
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.text == text:
                if entry.parsed is None:
                    entry.parsed = parsed
                return entry.parsed
        return parsed

    def used_from(self, name: str, others: list[Path], exclude: Path) -> Path | None:
        """First other (in order) with a code occurrence of *name*, else None."""
        for other in others:
            if other == exclude:
                continue
            other_text = self.text(other)
            if name in other_text and _code_occurrences(self.parsed(other, other_text), name):
                return other
        return None


def inline_named_strings(
    path: Path,
    prefix: str,
    others: list[Path],
    dry_run: bool,
    *,
    other_cache: _OtherSourceCache | None = None,
) -> NamedInline:
    """Inline *path*'s own ``char <prefix>x[] = "...";`` definitions at their uses.

    A name is skipped, with the reason recorded, when any file in *others*
    mentions it outside comments and literals, when it has no use, when a use
    sits in ``__asm`` or other code the parser cannot read, or when the file
    redeclares it other than as ``extern char name[];``.  The initializer is
    copied byte-for-byte, so its escapes reach every use unchanged.
    """
    text, encoding = read_source_text(path)
    result = NamedInline()
    if (prefix and prefix not in text) or "char" not in text or '"' not in text:
        return result
    tree, parsed = _parse_source(text, prefix)
    data = parsed.data
    definitions = _named_definitions(tree.root_node, data, prefix)
    if not definitions:
        return result
    externs = _extern_declarations(tree.root_node, data, set(definitions))
    cache = other_cache if other_cache is not None else _OtherSourceCache(prefix)
    edits: list[tuple[int, int, bytes]] = []

    for name in sorted(definitions):
        if len(definitions[name]) > 1:
            result.skipped[name] = "defined more than once"
            continue
        decl, literal = definitions[name][0]
        removals = [decl, *externs.get(name, [])]
        bad_extern = next(
            (
                e
                for e in externs.get(name, [])
                if not _is_plain_char(e)
                or len(e.children_by_field_name("declarator")) != 1
                or _array_name(e.child_by_field_name("declarator"), data) != name
            ),
            None,
        )
        if bad_extern is not None:
            result.skipped[name] = f"line {bad_extern.start_point[0] + 1}: not extern char {name}[]"
            continue
        uses: list[Any] = []
        reason = ""
        for ident in parsed.identifiers.get(name, []):
            if any(r.start_byte <= ident.start_byte < r.end_byte for r in removals):
                continue
            line = ident.start_point[0] + 1
            if _in_error(ident):
                reason = f"line {line}: used in __asm or unparsed code"
                break
            if ident.parent is not None and (
                ident.parent.type.endswith("declarator") or ident.parent.type in _DECLARING_PARENTS
            ):
                reason = f"line {line}: redeclared"
                break
            uses.append(ident)
        if not reason and _code_occurrences(parsed, name) != len(parsed.identifiers.get(name, [])):
            reason = "used where the parser sees no identifier (macro body?)"
        if not reason and (hit := cache.used_from(name, others, exclude=path)) is not None:
            reason = f"used from {hit}"
        if not reason and not uses:
            reason = "no uses"
        if reason:
            result.skipped[name] = reason
            continue
        for node in removals:
            start, end = _removal_span(data, int(node.start_byte), int(node.end_byte))
            edits.append((start, end, b""))
        edits.extend((int(u.start_byte), int(u.end_byte), literal) for u in uses)
        result.inlined[name] = len(uses)

    if edits and not dry_run:
        out = bytearray(data)
        for start, end, repl in sorted(edits, reverse=True):
            out[start:end] = repl
        new_text = bytes(out).decode("utf-8", "surrogateescape")
        atomic_write_text(path, new_text, encoding=encoding, errors="surrogateescape")
    _report_inline_result(path, result)
    return result


def retype_data_rows(
    metadata_dir: Path, path: Path, names: set[str], dry_run: bool, *, data_index: Any = None
) -> list[str]:
    """Mark *path*'s data rows for *names* ``storage_kind = "literal"``.

    The inlined string is now a compiler literal, so the row keeps its VA and
    name but no longer describes a source definition.  Returns ``0xVA`` for
    each row changed (or that would change under *dry_run*).  A row's
    ``link_symbol`` and verdict are left alone: re-run ``rebrew verify --data``
    and record the literal's ``??_C@`` symbol with ``rebrew data set
    --link-symbol`` once the link map shows it.
    """
    if not names:
        return []
    updates = [
        {
            "module": module,
            "va": va,
            "fields": {"storage_kind": "literal"},
            "updated_by": "inline-strings",
        }
        for module, va, entry in data_rows_for_path(metadata_dir, path, index=data_index)
        if entry.get("name") in names and entry.get("storage_kind") != "literal"
    ]
    if updates and not dry_run:
        set_data_fields_batch(metadata_dir, updates)
    return [f"0x{u['va']:x}" for u in updates]


def _run_named(
    cfg: Any,
    targets: list[Path],
    others: list[Path],
    prefix: str,
    dry_run: bool,
    json_output: bool,
) -> None:
    """``--named`` driver: inline per file, retype data rows, report.

    A non-dry run holds the project-configuration lock across the whole
    read-decide-write sequence (the same lock every coordinated source
    edit takes): :func:`inline_named_strings` reads a file, decides from
    the other sources, then atomically replaces it, so a second
    ``inline-strings`` process — or any rebrew writer under the lock —
    landing between a read and its replace would be silently overwritten
    by a rename built from the older bytes.  The lock is reentrant, so the
    data-row write inside the loop nests under it.
    """
    txn = (
        contextlib.nullcontext()
        if dry_run
        else file_transaction(Path(cfg.root).resolve(), "rebrew-project.toml")
    )
    with txn:
        _run_named_locked(cfg, targets, others, prefix, dry_run, json_output)


def _run_named_locked(
    cfg: Any,
    targets: list[Path],
    others: list[Path],
    prefix: str,
    dry_run: bool,
    json_output: bool,
) -> None:
    files: list[dict[str, Any]] = []
    # One cache for every target: each other is read/parsed once, not once
    # per (target, name).  Writes are applied per target below, so a later
    # target must not see stale text for an earlier target it lists as an
    # other: drop that entry's cache slot when its file is rewritten by
    # clearing parses (text() re-reads only after eviction); targets are
    # processed in order and each target's own text is read fresh above.
    cache = _OtherSourceCache(prefix)
    # Dry runs write nothing, so one shared data index serves every target
    # (per-call lookup re-resolves the store dir per file). Non-dry runs
    # write per target via set_data_fields_batch, which would stale a
    # prebuilt index, so they keep the per-call fresh read.
    shared_data_index = None if not dry_run else data_file_index(cfg.metadata_dir, copy=False)
    for f in targets:
        res = inline_named_strings(f, prefix, others, dry_run, other_cache=cache)
        if not dry_run and res.inlined:
            # File was rewritten; next target must re-read it.
            cache.invalidate(f)
        rows = (
            retype_data_rows(
                cfg.metadata_dir, f, set(res.inlined), dry_run, data_index=shared_data_index
            )
            if res.inlined
            else []
        )
        if res.inlined or res.skipped:
            files.append(
                {
                    "file": str(f),
                    "inlined": res.inlined,
                    "skipped": res.skipped,
                    "data_rows": rows,
                }
            )
    names = sum(len(r["inlined"]) for r in files)
    uses = sum(sum(r["inlined"].values()) for r in files)
    rows_total = sum(len(r["data_rows"]) for r in files)
    if json_output:
        json_print({"named": names, "inlined": uses, "data_rows": rows_total, "files": files})
    else:
        console.print(
            f"{'Dry run: ' if dry_run else ''}{counted(names, 'global')} inlined at "
            f"{counted(uses, 'use site')}, {counted(rows_total, 'data row')} marked literal"
        )


def inline_raw_addresses(
    cfg: ProjectConfig, files: list[Path], expected_digest: str | None
) -> dict[str, Any]:
    """Preview single-use raw string casts, or apply exactly the reviewed preview."""
    import hashlib

    import msgspec

    from rebrew.c_syntax.operand_rewrite import raw_string_sites, rewrite_raw_strings
    from rebrew.c_syntax.parser import iter_c_nodes, mask_msvc_syntax, node_text
    from rebrew.config import load_config
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
    from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction
    from rebrew.source.discovery import iter_sources_and_headers
    from rebrew.utils import detect_source_encoding, parse_c_integer_literal
    from rebrew.workspace import read_config, targets_table

    root = cfg.root.resolve()
    source_paths: set[Path] = set()
    roots: set[Path] = set()
    for name in targets_table(read_config(root)):
        target_cfg = cfg if name == cfg.target_name else load_config(root, target=name)
        roots.add(resolved_path(target_cfg.reversed_dir))
        if target_cfg.shared_dir is not None and target_cfg.shared_dir.is_dir():
            roots.add(resolved_path(target_cfg.shared_dir))
        source_paths.update(resolved_path(path) for path in iter_sources_and_headers(target_cfg))
    sources = sorted({resolved_path(p) for p in files})
    if not sources or any(
        path not in source_paths or not path.is_relative_to(root) for path in sources
    ):
        raise ValueError("--raw-addresses requires explicit --files within project source roots")
    watched = sorted((source_paths - set(sources)) | {cfg.target_binary})
    discovery = sorted(roots)
    snapshots = coordinated_inputs(
        cfg.metadata_dir, sources, watched=watched, discovery_roots=discovery
    )

    def _read_verified(path: Path) -> bytes:
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != snapshots[str(path)]:
            raise ValueError(f"source changed during review: {path}")
        return raw

    selected: dict[Path, tuple[str, str, list[tuple[int, int, int]]]] = {}
    wanted: set[int] = set()
    for path in sources:
        raw = _read_verified(path)
        encoding = detect_source_encoding(raw)
        text = raw.decode(encoding)
        sites = raw_string_sites(text)
        selected[path] = (text, encoding, sites)
        wanted.update(va for _, _, va in sites)
    # Count both raw numbers and named placeholders in source and headers.
    uses: dict[int, int] = dict.fromkeys(wanted, 0)
    wanted_tokens: tuple[str, ...] | None = (
        tuple({tok for va in wanted for tok in (f"{va:x}", str(va), f"{va:o}")})
        if 0 < len(wanted) <= 128
        else None
    )
    # One case-insensitive scan per file replaces a full ``text.lower()``
    # copy plus a substring search per token (measured ~6x on a 100KB
    # file at 64 tokens); ``0b`` joins the alternation so the binary
    # prefix test stays case-insensitive as the lowered scan was.
    wanted_re: re.Pattern[str] | None = (
        re.compile("0b|" + "|".join(re.escape(tok) for tok in wanted_tokens), re.IGNORECASE)
        if wanted_tokens
        else None
    )
    for path in sorted(source_paths):
        if path in selected:
            text = selected[path][0]
        else:
            raw = _read_verified(path)
            if not wanted:
                continue
            text = raw.decode(detect_source_encoding(raw), errors="replace")
        if not wanted:
            continue
        if wanted_re is not None and wanted_re.search(text) is None:
            continue
        tree, parsed = parse_c_source(mask_msvc_syntax(text))
        pending = [(node, parsed) for node in iter_c_nodes(tree.root_node)]
        if spans := msvc_asm_spans(text):
            original, original_bytes = parse_c_source(text)
            starts = [start for start, _ in spans]
            for token in iter_c_nodes(original.root_node):
                if token.type not in {"identifier", "number_literal"}:
                    continue
                index = bisect_right(starts, token.start_byte) - 1
                if index >= 0 and token.end_byte <= spans[index][1]:
                    pending.append((token, original_bytes))
        while pending:
            node, node_source = pending.pop()
            if node.type == "preproc_arg":
                body = node_text(node, node_source)
                if wanted_re is not None and wanted_re.search(body) is None:
                    continue
                # The outer parser treats replacement lists as opaque.
                tokens, replacement = parse_c_source("void rebrew_macro(void) {" + body + ";}")
                pending.extend(
                    (token, replacement)
                    for token in iter_c_nodes(tokens.root_node)
                    if token.type in {"identifier", "number_literal"}
                )
                continue
            if node.type == "identifier":
                match = _G_VA_RE.fullmatch(node_text(node, node_source))
                if match is not None:
                    va = int(match[1], 16)
                else:
                    continue
            elif node.type == "number_literal":
                try:
                    va = parse_c_integer_literal(node_text(node, node_source))
                except ValueError:
                    continue
            else:
                continue
            if va in uses:
                uses[va] += 1

    image = load_binary(cfg.target_binary)
    # Missing size defaults to 1 (unknown extent, refuse the VA). A real
    # size of 0 must stay empty: ``row.get("size") or 1`` invented a 1-byte
    # claim and hid strings that start at that VA. Negative/non-integral
    # sizes claim nothing (corrupt row), not a forged one-byte span.
    owned_ranges: list[tuple[int, int]] = []
    for (module, va), row in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        if not module_visible_to_target(module, cfg) or row.get("storage_kind") == "span":
            continue
        parsed = try_parse_int(row.get("size"))
        if parsed is None:
            extent = 1
        elif parsed < 0:
            continue
        else:
            extent = parsed
        owned_ranges.append((va, va + extent))
    owned = sorted(owned_ranges)
    owned_starts = [start for start, _ in owned]
    # Prefix max end: va (with all starts <= va at indices <= i) is owned iff
    # some interval ending past va starts at or before va, i.e. pref[i] > va.
    owned_pref: list[int] = []
    best = -1
    for _, end in owned:
        best = max(best, end)
        owned_pref.append(best)

    def _owned(va: int) -> bool:
        i = bisect_right(owned_starts, va) - 1
        return i >= 0 and owned_pref[i] > va

    literals: dict[int, str] = {}
    for va, count in uses.items():
        if count != 1 or _owned(va):
            continue
        for section in image.sections.values():
            if section.name not in {".data", ".rdata", ".rodata"}:
                continue
            available = section.va + section.raw_size - va
            if section.va <= va and available > 0:
                tail = (
                    extract_bytes_at_va(image, va, min(available, 65536), trim_padding=False) or b""
                )
                literal, terminator, _ = tail.partition(b"\0")
                if (
                    terminator
                    and literal
                    and all(32 <= b < 127 or b in (9, 10, 13) or b >= 0xA0 for b in literal)
                ):
                    literals[va] = c_literal(literal)
                break

    outputs = {
        path: rewrite_raw_strings(text, sites, literals).encode(encoding)
        for path, (text, encoding, sites) in selected.items()
        if any(va in literals for _, _, va in sites)
    }
    items = [
        {
            "file": replace_lone_surrogates(path.relative_to(root).as_posix()),
            "va": f"0x{va:x}",
            "literal": literals[va],
        }
        for path, (_, _, sites) in selected.items()
        for _, _, va in sites
        if va in literals
    ]
    # Snapshot keys are absolute disk paths: a non-UTF-8 filename arrives as
    # surrogateescape code points msgspec refuses. The digest covers a
    # sanitized copy; the originals still key every lookup below.
    safe_snapshots = {replace_lone_surrogates(key): value for key, value in snapshots.items()}
    digest = hashlib.sha256(
        msgspec.json.encode([safe_snapshots, items], order="sorted")
    ).hexdigest()
    if expected_digest is not None:
        if expected_digest != digest:
            raise ValueError("raw string review inputs changed; review a new preview")
        with coordinated_transaction(
            cfg.metadata_dir,
            sources,
            expected_inputs=snapshots,
            stage=list(outputs),
            watched=watched,
            discovery_roots=discovery,
        ) as staging:
            for path, content in outputs.items():
                staging.publish(path, content)
    return {
        "items": items,
        "total": len(items),
        "input_digest": digest,
        "dry_run": expected_digest is None,
    }


@app.callback(invoke_without_command=True)
def main(
    files: list[Path] | None = typer.Option(None, "--files", help="Restrict to these files"),
    source_dir: Path | None = typer.Option(
        None, "--source-dir", help="Directory of reversed sources (default: config reversed_dir)"
    ),
    binary: Path | None = typer.Option(
        None, "--binary", help="Reference binary (default: config target_binary)"
    ),
    token_prefix: str = typer.Option(
        "s_", "--token-prefix", help="Placeholder token prefix (s_<hint>_<ADDR>)"
    ),
    inline_only: bool = typer.Option(
        False,
        "--inline-only",
        help="Replace string uses without materializing new global definitions",
    ),
    named: bool = typer.Option(
        False,
        "--named",
        help='Inline each file\'s own char <prefix>x[] = "..." definitions instead (no binary)',
    ),
    raw_addresses: bool = typer.Option(
        False, "--raw-addresses", help="Preview unique raw address casts as string literals"
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Inline string-literal globals from the reference binary into the sources."""
    from rebrew.cli import error_exit

    cfg = require_config(target=target, json_mode=json_output)
    if expected_digest is not None and not raw_addresses:
        error_exit("--expected-digest requires --raw-addresses", json_mode=json_output)
    if raw_addresses:
        if (
            named
            or inline_only
            or source_dir is not None
            or binary is not None
            or (dry_run and expected_digest)
        ):
            error_exit(
                "--raw-addresses uses the selected target and explicit --files",
                json_mode=json_output,
            )
        try:
            report = inline_raw_addresses(cfg, files or [], expected_digest)
        except (OSError, ValueError) as exc:
            error_exit(str(exc), json_mode=json_output)
        print_report(report, json_output=json_output)
        return
    if named and inline_only:
        error_exit("--named and --inline-only are separate modes", json_mode=json_output)

    src_dir = source_dir if source_dir is not None else cfg.reversed_dir
    # Shared sources carry string tokens too; an explicit --source-dir scans
    # only that directory.  ``--named`` also needs every header in those
    # trees, so keep each walk and filter .c / .h from it instead of walking
    # again for headers.
    dir_trees: dict[Path, list[Path]] = {}
    shared_dir: Path | None = None
    if named:
        from rebrew.source.discovery import scan_files as scan_tree

        dirs: list[Path] = []
        if src_dir.is_dir():
            dirs.append(src_dir)
        if source_dir is None:
            shared_dir = getattr(cfg, "shared_dir", None)
            if shared_dir is not None:
                try:
                    is_same = resolved_path(shared_dir) == resolved_path(src_dir)
                except OSError:
                    is_same = False
                if not is_same and shared_dir.is_dir():
                    dirs.append(shared_dir)
        for directory in dirs:
            dir_trees[directory] = scan_tree(directory)
        scanned: list[Path] = []
        seen: set[Path] = set()
        for directory, tree in dir_trees.items():
            for path in files_with_ext(directory, {".c"}, scanned=tree):
                key = resolved_path(path)
                if key not in seen:
                    seen.add(key)
                    scanned.append(path)
    elif source_dir is None:
        from rebrew.data.layout import scan_files

        shared_dir = getattr(cfg, "shared_dir", None)
        scanned = scan_files(src_dir, shared_dir)
    else:
        # files_with_ext folds suffix case/NFD; rglob("*.c") misses GAME.C
        # on case-sensitive filesystems.
        scanned = files_with_ext(src_dir, {".c"})
    targets = scanned
    if files:
        # By path, as --raw-addresses selects: a base name also matches the
        # same file name in another directory of the target or shared tree.
        # resolved_path memoizes on lstat identity; Path.resolve() re-walks
        # every component per file.

        wanted = {resolved_path(p) for p in files}
        # Resolve each scanned file once: re-resolving in the filter and again
        # for the unmatched set cost two extra filesystem walks per file.
        resolved_targets = [(f, resolved_path(f)) for f in targets]
        targets = [f for f, resolved in resolved_targets if resolved in wanted]
        unmatched = wanted - {resolved for _, resolved in resolved_targets}
        if unmatched:
            names = ", ".join(sorted(str(p) for p in unmatched))
            error_exit(f"--files names no scanned source: {names}", json_mode=json_output)
    if not targets:
        error_exit(f"no .c sources found under {src_dir}", json_mode=json_output)

    if named:
        # Every source and header in the scanned trees can reference a name,
        # whatever --files selects for rewriting.
        others = list(scanned)
        for directory, tree in dir_trees.items():
            others.extend(files_with_ext(directory, {".h"}, scanned=tree))
        _run_named(cfg, targets, others, token_prefix, dry_run, json_output)
        return

    bin_path = binary if binary is not None else cfg.target_binary
    if not bin_path.exists():
        error_exit(f"reference binary not found: {bin_path}", json_mode=json_output)

    try:
        orig, section_base, binary_raw_size, _byte_order = data_section_info(bin_path)
        if binary_raw_size is None:
            raise ValueError("no .data section in the reference binary")
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    # The selected target's layout package wins when its .data raw size
    # matches the selected binary; existence alone can describe another
    # target. Otherwise the base is the binary section that supplied orig.
    data_base: int | None = None
    try:
        layout_base, layout_raw_end, _section_end = layout_geometry(
            cfg.root / "rebrew-project.toml", cfg.target_name
        )
        if binary_raw_size is None or layout_raw_end - layout_base == binary_raw_size:
            data_base = layout_base
    except OSError, ValueError:
        data_base = None
    if data_base is None:
        data_base = section_base
    if data_base is None:
        error_exit(
            f"neither a layout package nor a .data section was found for {bin_path}",
            json_mode=json_output,
        )
    # A pattern that starts with its literal lets the scan skip to each prefix.
    literal = re.escape(token_prefix)
    token_re = re.compile(rf"{literal}(?<=\b{literal})[A-Za-z0-9_]+_([0-9a-fA-F]{{6,8}})\b")

    # Non-dry runs hold the project lock across every token/g-literal/
    # define pass (same lock ``_run_named`` takes): each pass reads a
    # file, decides, then replaces it whole, so a second inline-strings
    # process — or any rebrew writer under the lock — landing between a
    # read and its replace would be silently overwritten by a rewrite
    # built from the older bytes.
    txn = (
        contextlib.nullcontext()
        if dry_run
        else file_transaction(Path(cfg.root).resolve(), "rebrew-project.toml")
    )
    with txn:
        cache: dict[int, bytes | None] = {}
        # Under --dry-run each pass previews on the text the one before would write.
        preview: Preview = {}
        total = 0
        for f in targets:
            total += inline_string_uses(
                f,
                orig,
                data_base,
                token_re,
                cache,
                dry_run,
                preview=preview,
                token_prefix=token_prefix,
            )

        g_cache: dict[tuple[int, int | None], bytes | None] = {}
        g_inlined: dict[str, int] = {}
        g_skipped: dict[str, str] = {}
        # One data-store snapshot for the whole pass, shared across target files.
        metadata_dir = cfg.metadata_dir
        g_rows = _literal_rows_by_name(metadata_dir, cfg)
        for f in targets:
            res = inline_g_literal_uses(
                f,
                orig,
                data_base,
                metadata_dir,
                cfg,
                dry_run,
                cache=g_cache,
                preview=preview,
                literal_rows_by_name=g_rows,
            )
            g_inlined.update(res.inlined)
            g_skipped.update(res.skipped)
        total += sum(g_inlined.values())

        defined = 0
        if not inline_only:
            defined = define_remaining_strings(
                targets,
                orig,
                data_base,
                token_re,
                dry_run,
                preview=preview,
                token_prefix=token_prefix,
            )

    if json_output:
        payload: dict[str, Any] = {
            "inlined": total,
            "defined": defined,
            "files": len(targets),
        }
        if g_inlined:
            payload["g_inlined"] = g_inlined
        if g_skipped:
            payload["skipped"] = g_skipped
        json_print(payload)
    else:
        console.print(
            f"{'Dry run: would inline' if dry_run else 'Inlined'} {counted(total, 'use')} and "
            f"{'define' if dry_run else 'defined'} {counted(defined, 'string')}"
            if total or defined
            else "No string to inline"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
