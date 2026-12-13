"""merge.py - Merge single-function C files into one multi-function file.

Combines multiple source files into a single compilation unit, deduplicating
preamble lines and sorting function definitions by virtual address.

With ``--shared``, twin files (same body, different target modules — the
per-target copies ``source import-related`` makes) collapse into one
stacked block per body (one ``/* ADDRESS: <module> <va> */`` anchor per
target, ADR-022): the migration path from N copies to one shared file.  Bodies
that differ between targets are refused, never averaged.

The command reads each function row, copies that C definition and its
file-scope objects into the output, and retargets every row that names an
input.  ``--dry-run`` writes nothing.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
lazy import hashlib
lazy import json
lazy import logging
lazy from collections.abc import Callable
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    CONFLICTING_EXTERNS_KIND,
    EXPECTED_DIGEST_HELP,
    TargetOption,
    confirm_abort,
    console,
    error_exit,
    json_print,
    refusal_kind,
    require_config,
)
lazy from rebrew.c_syntax.parser import parse_c_source, prototype_type_key
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.anchors import add_address_anchor, parse_address_anchors
lazy from rebrew.metadata.bindings import (
    FUNCTION_KINDS,
)
lazy from rebrew.metadata.data import load_data_metadata, record_data_rows
lazy from rebrew.metadata.functions import (
    identity_file,
    load_metadata,
    record_function_rows,
    stored_file_matches,
    validate_identity_file,
)
lazy from rebrew.source.discovery import (
    fold_suffix,
    iter_sources,
    source_exts,
)
lazy from rebrew.source.layout import decode_span
lazy from rebrew.source.paths import rebase_includes
lazy from rebrew.source.split import (
    SourceSpan,
    row_labels,
    shared_preamble,
    source_layout,
    span_extent,
)
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    file_bytes_equal,
    preset_module_key,
    read_source_text,
    rel_display_path,
    resolved_path,
    sha256_file,
    source_newline,
    split_source_lines,
    strip_comment_blocks,
    truncate_text,
)

app = typer.Typer(
    help="Merge single-function C files into one multi-function file.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Merge two files\n"
        "  rebrew source merge src/game/func1.c src/game/func2.c --output merged.c\n\n"
        "  # Merge entire directory\n"
        "  rebrew source merge src/game/ --output all_funcs.c\n\n"
        "  # Merge and delete originals\n"
        "  rebrew source merge src/game/ --output merged.c --delete\n\n"
        "  # Hoist declarations to the top\n"
        "  rebrew source merge src/game/ --output merged.c --consolidate\n\n"
        "[dim]Shared preambles (includes, typedefs) are deduplicated. Optional address anchors follow their declarations. Definitions are selected through canonical metadata.[/dim]"
    ),
)

# ---------------------------------------------------------------------------
# --consolidate: hoist/deduplicate declarations in a merged TU
# ---------------------------------------------------------------------------

_INCLUDE_RE = re.compile(r"^\s*#\s*include\s+")
_EXTERN_RE = re.compile(r"^\s*extern\s+")
# A bare prototype (`int f(void);`) is the same declaration kind as `extern`;
# the merged TU cannot carry two spellings of one symbol, so both feed one
# conflict check.
_DECL_RE = re.compile(r"^\s*(?:extern\s+)?(?:[A-Za-z_]\w*[\s\*]+)+[A-Za-z_]\w*\s*\([^;{]*\)\s*;")
_TYPEDEF_RE = re.compile(r"^\s*typedef\s+")
_PRAGMA_INTRINSIC_RE = re.compile(r"^\s*#\s*pragma\s+intrinsic\s*\(")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/")
_LINE_COMMENT_RE = re.compile(r"//.*")
_ARG_NAME_RE = re.compile(r"\b[a-z_]\w*(?=\s*[,)])")
_INTRINSIC_ARGS_RE = re.compile(r"intrinsic\s*\(([^)]+)\)")
_EXTERN_PREFIX_RE = re.compile(r"^\s*extern\s+")
_WS_RUN_RE = re.compile(r"\s+")
_NEWLINE_RE = re.compile(r"\r\n|\r|\n")


def _extern_key(decl: str) -> str:
    """Whitespace and ``extern`` insensitive form, for identity comparison."""
    d = _BLOCK_COMMENT_RE.sub("", decl.strip().rstrip(";").strip())
    d = _EXTERN_PREFIX_RE.sub("", d)
    return _WS_RUN_RE.sub(" ", d).strip()


@lru_cache(maxsize=2048)
def _extract_extern_name(decl: str) -> str | None:
    """The symbol name from an extern declaration via tree-sitter-c."""
    from rebrew.c_syntax.parser import find_declarator_identifier, mask_msvc_syntax

    text = decl.strip()
    if not text:
        return None
    if not text.endswith(";"):
        text += ";"
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    for child in tree.root_node.named_children:
        if child.type == "declaration":
            declarator = child.child_by_field_name("declarator")
            if declarator is not None:
                name = find_declarator_identifier(declarator, raw)
                if name:
                    return name
    return None


def _extern_specificity(decl: str) -> int:
    """Higher = more specific/better declaration when conflicts exist."""
    score = 0
    for pat in ("void*", "void *", "char*", "char *", "short*", "short *"):
        if pat in decl:
            score += 2
    if "unsigned" in decl:
        score += 1
    score += len(_ARG_NAME_RE.findall(decl)) * 3
    if "..." in decl:
        score += 5
    if "struct" in decl:
        score += 2
    if "const" in decl:
        score += 1
    return score


@dataclass(slots=True)
class ExternReport:
    """Outcome of :func:`_resolve_externs`: kept decls plus dropped/conflicting evidence."""

    resolved: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    conflicts: dict[str, list[str]] = field(default_factory=dict)


def _resolve_externs(externs: list[str]) -> ExternReport:
    """Deduplicate externs, keeping the most specific declaration per symbol.

    Unparseable lines are dropped (reported in ``dropped``); distinct
    spellings for one symbol resolve by specificity (reported in
    ``conflicts``).  Callers warn on both so a lost ``extern`` never merges
    silently.
    """
    by_name: dict[str, list[str]] = {}
    order: list[str] = []
    dropped: list[str] = []
    for ext in externs:
        name = _extract_extern_name(ext)
        if name is None:
            dropped.append(ext)
            continue
        bucket = by_name.get(name)
        if bucket is None:
            order.append(name)
            by_name[name] = [ext]
        else:
            bucket.append(ext)
    out: list[str] = []
    conflicts: dict[str, list[str]] = {}
    for name in order:
        unique = list(dict.fromkeys(by_name[name]))
        if len(unique) == 1:
            out.append(unique[0])
            continue
        keys = {_extern_key(decl) for decl in unique}
        if len(keys) > 1:
            conflicts[name] = unique
        out.append(max(unique, key=_extern_specificity))
    return ExternReport(resolved=out, dropped=dropped, conflicts=conflicts)


def _pragma_funcs(pragmas: list[str]) -> set[str]:
    funcs: set[str] = set()
    for p in pragmas:
        m = _INTRINSIC_ARGS_RE.search(p)
        if m:
            funcs.update(f.strip() for f in m.group(1).split(",") if f.strip())
    return funcs


def _ends_declaration(line: str) -> bool:
    """True if *line*'s code portion (comments stripped) ends a ``;``-terminated declaration."""
    code = _BLOCK_COMMENT_RE.sub("", line)
    code = _LINE_COMMENT_RE.sub("", code)
    return code.rstrip().endswith(";")


def consolidate_declarations(text: str, *, syntax: Any = None) -> tuple[str, ExternReport]:
    """Hoist unique includes/externs/typedefs/intrinsics to the top of *text*.

    Each merged function block carries its own declarations, which conflict
    when compiled as a single TU.  The pass moves unique declarations to a
    header, resolves conflicting extern signatures by specificity, merges
    ``#pragma intrinsic`` lists, and strips the moved lines from the bodies.
    Also drops the legacy ``#include "rebrew_types.h"`` (the file no longer
    exists).  Returns ``(merged_text, extern_report)`` so callers can warn on
    dropped or conflicting externs instead of losing them silently.
    """
    lines = split_source_lines(text, keepends=True)
    includes: list[str] = []
    externs: list[str] = []
    typedefs: list[str] = []
    pragmas: list[str] = []
    from rebrew.c_syntax.parser import parse_c_structure
    from rebrew.source.layout import mask_for_parse

    parsed, _, _ = parse_c_structure(mask_for_parse(text.encode("utf-8", "surrogateescape")))
    file_scope = {node.start_point.row for node in parsed.root_node.named_children}

    address_bound_lines = {
        a.definition_line - 1
        for a in parse_address_anchors(text, syntax=syntax)
        if a.kind == "DATA"
    }
    lines_to_remove: set[int] = set()

    i = 0
    while i < len(lines):
        if i not in file_scope:
            i += 1
            continue
        stripped = lines[i].strip()
        if stripped == '#include "rebrew_types.h"':
            lines_to_remove.add(i)
        elif _INCLUDE_RE.match(stripped):
            includes.append(stripped)
            lines_to_remove.add(i)
        elif _EXTERN_RE.match(stripped):
            # Keep declaration-bound data addresses attached to their declaration.
            if i in address_bound_lines:
                i += 1
                continue
            # An extern can span lines (`extern int f(int a,` / `int b);`);
            # consume through the semicolon so the next declaration does not
            # glue onto it.
            chunk = [lines[i]]
            j = i
            while not _ends_declaration(chunk[-1]):
                j += 1
                if j >= len(lines) or lines[j].lstrip().startswith("#"):
                    break
                chunk.append(lines[j])
            if _ends_declaration(chunk[-1]):
                externs.append(" ".join(part.strip() for part in chunk))
                lines_to_remove.update(range(i, j + 1))
                i = j
            else:
                externs.append(stripped)
                lines_to_remove.add(i)
        elif _TYPEDEF_RE.match(stripped):
            # Hoist multi-line typedefs (``typedef struct {...} X_t;``) whole,
            # through balanced braces and the closing semicolon; else leave them.
            chunk = [lines[i]]
            j = i
            depth = stripped.count("{") - stripped.count("}")
            while depth > 0 or not _ends_declaration(chunk[-1]):
                j += 1
                if j >= len(lines):
                    break
                chunk.append(lines[j])
                s2 = lines[j].strip()
                depth += s2.count("{") - s2.count("}")
            if depth == 0 and _ends_declaration(chunk[-1]):
                typedefs.append("".join(chunk).strip())
                lines_to_remove.update(range(i, j + 1))
                i = j
        elif _PRAGMA_INTRINSIC_RE.match(stripped):
            pragmas.append(stripped)
            lines_to_remove.add(i)
        i += 1

    header: list[str] = []
    uniq_includes = list(dict.fromkeys(includes))
    if uniq_includes:
        header += [inc + "\n" for inc in uniq_includes] + ["\n"]
    if typedefs:
        header += [td + "\n" for td in dict.fromkeys(typedefs)] + ["\n"]
    funcs = _pragma_funcs(pragmas)
    if funcs:
        header.append("#pragma intrinsic(" + ", ".join(sorted(funcs)) + ")\n\n")
    report = _resolve_externs(externs)
    if report.resolved:
        header += [(ext if ext.endswith(";") else ext + ";") + "\n" for ext in report.resolved]
        header.append("\n")

    body_lines: list[str] = []
    prev_blank = False
    for i, line in enumerate(lines):
        if i in lines_to_remove:
            continue
        stripped = line.strip()
        if not stripped:
            if prev_blank:
                continue
            prev_blank = True
        else:
            prev_blank = False
        body_lines.append(line)
    while body_lines and not body_lines[0].strip():
        body_lines.pop(0)

    out = "".join(header) + "".join(body_lines)
    if not out.endswith("\n"):
        out += "\n"
    return out, report


def merge_preambles(preambles: list[str]) -> str:
    """Merge preambles with include-line dedup and collapsed blank lines.

    Comment blocks (e.g. Ghidra decompilation references) are stripped before
    merging: they are per-function noise, and a naive union of multiple
    preambles leaves the ``/* */`` nesting malformed so the merged file does
    not compile (C2143 on orphaned comment lines).

    Deduplicate includes, externs, complete one-line typedefs and intrinsics.
    Multiline typedef openings must stay: identical opening lines can begin
    different declarations. The compiler arbitrates conflicting declarations.
    Line-level deduplication uses ``_extern_key`` so declarations that differ
    only in whitespace or the ``extern`` keyword collapse; distinct spellings
    are preserved and reported through ``extern_conflicts``.
    """
    seen_decl: set[str] = set()
    merged_lines: list[str] = []

    for preamble in preambles:
        for line in split_source_lines(strip_comment_blocks(preamble)):
            if not line.strip():
                if merged_lines and merged_lines[-1]:
                    merged_lines.append("")
                continue
            is_decl = (
                _INCLUDE_RE.match(line)
                or _EXTERN_RE.match(line)
                or (
                    _TYPEDEF_RE.match(line)
                    and line.rstrip().endswith(";")
                    and line.count("{") == line.count("}")
                )
                or _PRAGMA_INTRINSIC_RE.match(line)
            )
            if is_decl:
                key = _extern_key(line) if _DECL_RE.match(line) else line
                if key in seen_decl:
                    continue
                seen_decl.add(key)
            merged_lines.append(line)

    while merged_lines and not merged_lines[-1]:
        merged_lines.pop()

    if not merged_lines:
        return ""
    return "\n".join(merged_lines) + "\n\n"


def _collect_input_files(
    paths: list[str], cfg: ProjectConfig, exclude: Path | None = None
) -> list[Path]:
    """Resolve input arguments into unique source-file paths.

    *exclude* (the merge output) is skipped when a directory argument finds it:
    a directory that already contains a previous merge output would otherwise
    feed it back in as an input, so ``--force`` re-runs failed with a
    duplicate-VA error. A file named explicitly is kept even when it is the
    output: that is an in-place merge of other files into it.
    """
    expected_exts = set(source_exts(cfg)) or {".c"}
    lowered_exts = {fold_suffix(e) for e in expected_exts}
    resolved_exclude = resolved_path(exclude) if exclude is not None else None
    files: list[Path] = []
    seen: set[Path] = set()

    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for src in iter_sources(p, cfg):
                if resolved_exclude is not None and resolved_path(src) == resolved_exclude:
                    continue
                if src not in seen:
                    seen.add(src)
                    files.append(src)
            continue

        if not p.is_file():
            continue
        # iter_sources matches case-insensitively (FOO.C counts as .c).
        if fold_suffix(p.suffix) not in lowered_exts:
            continue
        if p not in seen:
            seen.add(p)
            files.append(p)

    return files


# --- Definition merge --------------------------------------------------------
# The output keeps each C definition and the file-scope objects defined beside
# it. Rows whose file names an input move to the output. File-level naked,
# struct, and callers fences are dropped: the result has a second function.

_NO_VA = 2**63


def _norm_c(text: str) -> str:
    # LF-only is the common case: the two CR scans copied the whole text
    # before anything was trimmed (measured ~25% of this helper).
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    start = 0
    while start < len(lines) and not lines[start]:
        start += 1
    end = len(lines)
    while end > start and not lines[end - 1]:
        end -= 1
    return "\n".join(lines[start:end])


@dataclass(slots=True)
class _Piece:
    """One definition copied into the merged file."""

    name: str
    text: str
    norm: str
    rows: list[tuple[str, int, str]]
    va: int
    static: bool
    providers: set[str] = field(default_factory=set)


@dataclass(slots=True)
class _InputLayout:
    """Preamble and definitions from one migrated input, in source order."""

    rel: str
    preamble: str
    va: int
    stores: list[_Piece]
    functions: list[_Piece]
    #: Data rows naming this file that no object in it defines (an extern
    #: declaration, a compiler literal). They move to the output with the code
    #: using them; they never anchored a definition.
    carried: list[tuple[str, int, str]]


def _definition_problem(span: SourceSpan, filename: str, *, function: bool) -> str | None:
    """Refuse a conditional, unparsed, or unnamed definition before any write."""
    broken = span.inside_pp or not span.name or (function and not span.proto)
    if not broken:
        return None
    label = span.name or ("a function" if function else "an object")
    return f"{label} in {filename} is inside a preprocessor conditional or did not parse"


def _index_rows_by_label(
    candidates: list[tuple[str, int, dict[str, Any]]],
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    by_label: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    for row in candidates:
        for label in row_labels(row[2]):
            by_label.setdefault(label, []).append(row)
    return by_label


def _take_rows(
    name: str,
    candidates: list[tuple[str, int, dict[str, Any]]],
    claimed: dict[tuple[str, int], str],
    seen: set[tuple[str, int]],
    *,
    noun: str,
    by_label: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
) -> tuple[list[tuple[str, int, str]], list[str]]:
    """Rows whose symbol or name is *name*.  One row cannot name two definitions."""
    rows: list[tuple[str, int, str]] = []
    problems: list[str] = []
    matched = by_label.get(name, ()) if by_label is not None else candidates
    for module, va, entry in matched:
        if by_label is None and name not in row_labels(entry):
            continue
        key = (module, va)
        previous = claimed.get(key)
        if previous is not None and previous != name:
            problems.append(f"{noun} {module}.0x{va:08x} matches {previous} and {name}")
            continue
        claimed[key] = name
        seen.add(key)
        rows.append((module, va, str(entry.get("file") or "")))
    return rows, problems


def _make_piece(
    span: SourceSpan,
    raw: bytes,
    spans: list[SourceSpan],
    rows: list[tuple[str, int, str]],
) -> _Piece:
    """Definition text for *span*, with a file-level fence removed."""
    start, end = span_extent(raw, span, spans)
    body = raw[start:end].decode("utf-8", errors="surrogateescape")
    return _Piece(
        name=span.name,
        text=body,
        norm=_norm_c(raw[span.start : span.end].decode("utf-8", errors="surrogateescape")),
        rows=rows,
        va=min((row_va for _module, row_va, _old in rows), default=_NO_VA),
        static=span.static,
    )


def _append_definition(
    span: SourceSpan,
    raw: bytes,
    spans: list[SourceSpan],
    candidates: list[tuple[str, int, dict[str, Any]]],
    claimed: dict[tuple[str, int], str],
    seen: set[tuple[str, int]],
    filename: str,
    pieces: list[_Piece],
    problems: list[str],
    *,
    function: bool,
    by_label: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
) -> None:
    """Copy one definition, with its row when the store has one.

    A non-static function needs a row; a static helper does not. A file-scope
    object takes a matching data row, which moves with it.
    """
    problem = _definition_problem(span, filename, function=function)
    if problem is not None:
        problems.append(problem)
        return
    rows, claim_problems = _take_rows(
        span.name,
        candidates,
        claimed,
        seen,
        noun="Row" if function else "Data row",
        by_label=by_label,
    )
    problems.extend(claim_problems)
    if function and not span.static and not rows:
        problems.append(f"{span.name} in {filename} has no function row")
    pieces.append(_make_piece(span, raw, spans, rows))


def _rows_for_rel(
    entries: dict[tuple[str, int], dict[str, Any]], rel: str, *, functions_only: bool = False
) -> list[tuple[str, int, dict[str, Any]]]:
    return [
        (module, va, entry)
        for (module, va), entry in entries.items()
        if (not functions_only or str(entry.get("kind") or "FUNCTION") in FUNCTION_KINDS)
        and stored_file_matches(str(entry.get("file") or ""), rel)
    ]


def _stored_file_key(stored: str) -> str:
    """Normalized identity key matching :func:`stored_file_matches`."""
    left = stored.replace(chr(92), "/") if chr(92) in stored else stored
    return left if left.isascii() else unicodedata.normalize("NFC", left)


def _rows_index(
    entries: dict[tuple[str, int], dict[str, Any]], *, functions_only: bool = False
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """Rows grouped by normalized file: one pass over the entries.

    :func:`_layout_one` asked for the rows of each input file (and of the
    prior output) by scanning the whole metadata dict every time, so a
    merge of N files against M rows cost O(N x M).  Grouping once makes
    each lookup O(rows in that file).
    """
    index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    for (module, va), entry in entries.items():
        if functions_only and str(entry.get("kind") or "FUNCTION") not in FUNCTION_KINDS:
            continue
        key = _stored_file_key(str(entry.get("file") or ""))
        if key:
            index.setdefault(key, []).append((module, va, entry))
    return index


def _layout_one(
    file_path: Path,
    raw: bytes,
    spans: list[SourceSpan],
    meta: Any,
    entries: dict[tuple[str, int], dict[str, Any]],
    data_entries: dict[tuple[str, int], dict[str, Any]],
    claimed: dict[tuple[str, int], str],
    claimed_data: dict[tuple[str, int], str],
    output_dir: Path,
    prior_output: str,
    *,
    function_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
    data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
) -> tuple[_InputLayout, list[str]]:
    """Preamble, storage, and functions from one migrated input."""
    rel = identity_file(file_path, meta)
    functions = [span for span in spans if span.kind == "function"]
    stores = [span for span in spans if span.kind == "storage"]
    rel_key = _stored_file_key(rel)
    prior_key = _stored_file_key(prior_output)
    file_rows = (
        list(function_index.get(rel_key, ()))
        if function_index is not None
        else _rows_for_rel(entries, rel, functions_only=True)
    )
    file_data = (
        list(data_index.get(rel_key, ()))
        if data_index is not None
        else _rows_for_rel(data_entries, rel)
    )
    # A force rerun may retain its old inputs after rows moved to the output.
    names = {span.name for span in functions}
    data_names = {name for span in stores for name in span.names}
    prior_rows = (
        function_index.get(prior_key, ())
        if function_index is not None
        else _rows_for_rel(entries, prior_output, functions_only=True)
    )
    # Dedup by (module, va): the index holds one row per key, so the key set
    # replaces an O(rows^2) ``row not in file_rows`` scan (dict equality per
    # comparison) on a large prior output.
    if prior_rows:
        _seen_rows = {(row[0], row[1]) for row in file_rows}
        file_rows.extend(
            row
            for row in prior_rows
            if (row[0], row[1]) not in _seen_rows and row_labels(row[2]) & names
        )
    prior_data = (
        data_index.get(prior_key, ())
        if data_index is not None
        else _rows_for_rel(data_entries, prior_output)
    )
    if prior_data:
        _seen_data = {(row[0], row[1]) for row in file_data}
        file_data.extend(
            row
            for row in prior_data
            if (row[0], row[1]) not in _seen_data and row_labels(row[2]) & data_names
        )

    # The output is composed from spans only: unclassified text would vanish from it.
    problems: list[str] = [
        f"{file_path.name}:{raw.count(b'\n', 0, span.start) + 1}: top-level "
        f"`{truncate_text(' '.join(decode_span(raw, span.start, span.end).split()), 80)}` is neither a "
        "definition nor a declaration, and the merged file would drop it"
        for span in spans
        if span.kind == "unclassified"
    ]
    func_rows_by_label = _index_rows_by_label(file_rows) if len(functions) > 1 else None
    func_pieces: list[_Piece] = []
    seen_funcs: set[tuple[str, int]] = set()
    for span in functions:
        _append_definition(
            span,
            raw,
            spans,
            file_rows,
            claimed,
            seen_funcs,
            file_path.name,
            func_pieces,
            problems,
            function=True,
            by_label=func_rows_by_label,
        )
    problems.extend(
        f"Row {module}.0x{va:08x} names {entry.get('file') or rel} "
        f"and no C definition in {file_path.name} matches"
        for module, va, entry in file_rows
        if (module, va) not in seen_funcs
    )
    data_rows_by_label = _index_rows_by_label(file_data) if len(stores) > 1 else None
    store_pieces: list[_Piece] = []
    seen_data: set[tuple[str, int]] = set()
    for span in stores:
        _append_definition(
            span,
            raw,
            spans,
            file_data,
            claimed_data,
            seen_data,
            file_path.name,
            store_pieces,
            problems,
            function=False,
            by_label=data_rows_by_label,
        )
    carried = [
        (module, va, str(entry.get("file") or rel))
        for module, va, entry in file_data
        if (module, va) not in seen_data
    ]
    layout = _InputLayout(
        rel=rel,
        preamble=rebase_includes(shared_preamble(raw, spans, []), file_path.parent, output_dir),
        va=min((piece.va for piece in func_pieces), default=_NO_VA),
        stores=store_pieces,
        functions=func_pieces,
        carried=carried,
    )
    return layout, problems


def _note_encoding(enc: str, current: str, legacy: set[str]) -> str:
    if enc in ("utf-8", "utf-8-sig"):
        return current
    legacy.add(enc)
    return enc


def _read_layouts(
    meta: Any,
    input_files: list[Path],
    entries: dict[tuple[str, int], dict[str, Any]],
    data_entries: dict[tuple[str, int], dict[str, Any]],
    output_dir: Path,
    json_output: bool,
    prior_output: str,
    readings: dict[Path, tuple[str, str]] | None = None,
    guarded_masks: dict[Path, str] | None = None,
) -> tuple[list[_InputLayout], list[str], str, str]:
    """Read every input.  The last non-UTF-8 source encoding wins."""
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.bindings import source_bindings

    layouts: list[_InputLayout] = []
    problems: list[str] = []
    claimed: dict[tuple[str, int], str] = {}
    claimed_data: dict[tuple[str, int], str] = {}
    legacy_encodings: set[str] = set()
    out_encoding = "utf-8"
    input_eol = "\n"
    # One grouping pass serves every input's row lookup below.
    function_index = _rows_index(entries, functions_only=True)
    data_index = _rows_index(data_entries)
    for file_path in input_files:
        try:
            text, enc = (
                readings[resolved_path(file_path)]
                if readings is not None
                else read_source_text(file_path)
            )
        except OSError as exc:
            error_exit(f"Failed to read {file_path}: {exc}", json_mode=json_output)
        out_encoding = _note_encoding(enc, out_encoding, legacy_encodings)
        input_eol = source_newline(text)
        try:
            validation_text = text
            if prior_output:
                syntax = address_comments_for_file(file_path)
                # --force explicitly reuses inputs whose rows moved to this output.
                anchors = parse_address_anchors(text, syntax=syntax)
                blank_lines: list[int] = []
                for anchor in anchors:
                    store = data_entries if anchor.kind == "DATA" else entries
                    row = store.get((anchor.module, anchor.va))
                    if (
                        row
                        and stored_file_matches(str(row.get("file") or ""), prior_output)
                        and anchor.name in row_labels(row)
                    ):
                        blank_lines.append(anchor.line - 1)
                if blank_lines:
                    validation_lines = split_source_lines(text, keepends=True)
                    for idx in blank_lines:
                        validation_lines[idx] = "\n"
                    validation_text = "".join(validation_lines)
            source_bindings(
                validation_text,
                file_path,
                None,
                None,
                meta,
                function_entries=entries,
                data_entries=data_entries,
            )
            raw, spans = source_layout(
                guarded_masks[resolved_path(file_path)] if guarded_masks is not None else text
            )
        except (ImportError, ValueError) as exc:
            error_exit(
                f"{exc}. Nothing was written.",
                json_mode=json_output,
                kind=refusal_kind(exc),
            )
        layout, layout_problems = _layout_one(
            file_path,
            raw,
            spans,
            meta,
            entries,
            data_entries,
            claimed,
            claimed_data,
            output_dir,
            prior_output,
            function_index=function_index,
            data_index=data_index,
        )
        layouts.append(layout)
        problems.extend(layout_problems)
    if len(legacy_encodings) > 1:
        problems.append(
            f"input files use conflicting source encodings ({', '.join(sorted(legacy_encodings))})"
        )
    return layouts, problems, out_encoding, input_eol


def _union_rows(prior: _Piece, piece: _Piece) -> None:
    prior.providers.update(piece.providers)
    seen_keys = {row[:2] for row in prior.rows}
    for row in piece.rows:
        if row[:2] not in seen_keys:
            prior.rows.append(row)
            seen_keys.add(row[:2])


def _register_piece(seen: dict[str, _Piece], ordered: list[_Piece], piece: _Piece) -> _Piece | None:
    prior = seen.get(piece.name)
    if prior is None:
        seen[piece.name] = piece
        ordered.append(piece)
    return prior


def _accept_storage(
    seen: dict[str, _Piece],
    ordered: list[_Piece],
    piece: _Piece,
    *,
    json_output: bool,
) -> None:
    prior = _register_piece(seen, ordered, piece)
    if prior is None:
        return
    if prior.static or piece.static:
        error_exit(
            f"Cannot merge independent file-local definitions of {piece.name}. Nothing was written.",
            json_mode=json_output,
            kind="usage",
        )
    if prior.norm != piece.norm:
        error_exit(
            f"{piece.name} differs between inputs. Nothing was written.",
            json_mode=json_output,
            kind="usage",
        )
    _union_rows(prior, piece)


def _accept_function(
    seen: dict[str, _Piece],
    ordered: list[_Piece],
    piece: _Piece,
    *,
    shared: bool,
    json_output: bool,
) -> None:
    prior = _register_piece(seen, ordered, piece)
    if prior is None:
        return
    if shared and prior.norm == piece.norm:
        _union_rows(prior, piece)
        return
    msg = (
        f"Refusing shared merge: {piece.name} differs between inputs. Nothing was written."
        if shared
        else f"{piece.name} is defined in more than one input. Nothing was written."
    )
    error_exit(msg, json_mode=json_output, kind="usage")


def _require_merged_functions(
    func_out: list[_Piece], *, shared: bool, target_module_name: str, json_output: bool
) -> None:
    if not any(piece.rows for piece in func_out):
        error_exit(
            "No function row matches the input files. Nothing was written.",
            json_mode=json_output,
            kind="usage",
        )
    if len(func_out) < 2 and not shared:
        error_exit(
            f"Need at least two functions for target '{target_module_name}'",
            json_mode=json_output,
            kind="usage",
        )
    if shared and not func_out:
        error_exit("No functions found in input files", json_mode=json_output, kind="usage")


def _target_va(
    layout: _InputLayout,
    target_module_name: str,
    *,
    target_key: str | None = None,
    module_key: Callable[[str], str] | None = None,
) -> int:
    """Lowest function VA of *layout* under *target_module_name*, else under any module."""
    fold = module_key or preset_module_key
    key = target_key if target_key is not None else fold(target_module_name)
    own = [
        va for piece in layout.functions for module, va, _old in piece.rows if fold(module) == key
    ]
    return min(own, default=layout.va)


def _assemble_pieces(
    layouts: list[_InputLayout],
    *,
    shared: bool,
    target_module_name: str,
    json_output: bool,
    providers: dict[str, set[str]] | None = None,
) -> tuple[list[_Piece], list[_Piece]]:
    """Storage first, then functions.  Files are ordered by their lowest function VA.

    The VA is the active target's own: a shared body also carries rows for other
    targets, and a client VA below the server image would sort it ahead of code
    that precedes it in the linked order.
    """
    _mod_key = preset_module_key
    target_key = _mod_key(target_module_name)
    for layout in layouts:
        original = (
            providers[layout.rel]
            if providers is not None
            else {
                _mod_key(module) for piece in layout.functions for module, _va, _file in piece.rows
            }
        )
        for piece in [*layout.functions, *layout.stores]:
            piece.providers = set(original)
    layouts.sort(
        key=lambda item: (
            _target_va(item, target_module_name, target_key=target_key, module_key=_mod_key),
            item.rel,
        )
    )
    store_out: list[_Piece] = []
    seen_store: dict[str, _Piece] = {}
    for layout in layouts:
        for piece in layout.stores:
            _accept_storage(seen_store, store_out, piece, json_output=json_output)
    func_out: list[_Piece] = []
    seen_func: dict[str, _Piece] = {}
    for layout in layouts:
        for piece in layout.functions:
            _accept_function(seen_func, func_out, piece, shared=shared, json_output=json_output)
    _require_merged_functions(
        func_out, shared=shared, target_module_name=target_module_name, json_output=json_output
    )
    expected = set().union(*(piece.providers for piece in [*store_out, *func_out]))
    if providers is not None and set().union(*providers.values()) != expected:
        error_exit(
            "Merging would lose an input's target participation. "
            "Preserve storage/support-only inputs separately. Nothing was written.",
            json_mode=json_output,
            kind="usage",
        )
    for piece in [*store_out, *func_out] if providers is not None else []:
        extra = expected - piece.providers
        if extra:
            error_exit(
                f"Merging {piece.name} would change target participation: "
                f"new provider in {', '.join(sorted(extra))}. "
                "Review target guards before merging. Nothing was written.",
                json_mode=json_output,
                kind="usage",
            )
    last: dict[str, tuple[int, str]] = {}
    for piece in func_out:
        for module, va, _row in piece.rows:
            key = _mod_key(module)
            prior = last.get(key)
            if prior is not None and va < prior[0]:
                error_exit(
                    f"Merged definition order contradicts {module} native order: "
                    f"{piece.name} ({va:#x}) follows {prior[1]} ({prior[0]:#x}). "
                    "Review an interleaved source organization plan. Nothing was written.",
                    json_mode=json_output,
                    kind="usage",
                )
            last[key] = (va, piece.name)
    return store_out, func_out


def _compose_definitions(
    layouts: list[_InputLayout],
    store_out: list[_Piece],
    func_out: list[_Piece],
    *,
    input_eol: str,
    syntax: Any = None,
) -> str:
    parts: list[str] = []
    preamble = merge_preambles([layout.preamble for layout in layouts])
    if preamble.strip():
        parts.append(preamble.strip("\r\n"))
    for piece in [*store_out, *func_out]:
        text = piece.text
        for module, va, _ in piece.rows:
            text = add_address_anchor(text, module, va, piece.name, syntax=syntax)
        if text.strip():
            parts.append(text.strip("\r\n"))
    merged_text = "\n\n".join(parts) + "\n"
    if input_eol == "\r\n":
        merged_text = _NEWLINE_RE.sub(input_eol, merged_text)
    return merged_text


def _warn_externs(report: ExternReport) -> None:
    for dropped in report.dropped:
        console.print(f"[yellow]merge: dropped unparseable extern {dropped!r}[/yellow]")
    resolved_by_name: dict[str, str] = {}
    for decl in report.resolved:
        decl_name = _extract_extern_name(decl)
        if decl_name is not None:
            resolved_by_name.setdefault(decl_name, decl)
    for name, variants in report.conflicts.items():
        kept = resolved_by_name.get(name, "")
        console.print(
            f"[yellow]merge: conflicting externs for {name}: "
            f"kept {kept!r} over {[variant for variant in variants if variant != kept]!r}[/yellow]"
        )


def _merge_payload(
    *,
    output_path: Path,
    func_out: list[_Piece],
    input_files: list[Path],
    cfg: Any,
    dry_run: bool,
    delete: bool,
    consolidate: bool,
    extern_report: ExternReport | None,
) -> dict[str, Any]:
    function_rows = [row for piece in func_out for row in piece.rows]
    return {
        "output": str(output_path),
        "count": len(func_out),
        "input_count": len(input_files),
        "dry_run": dry_run,
        "deleted": bool(delete and not dry_run),
        "consolidated": consolidate,
        "inputs": [rel_display_path(path, cfg.reversed_dir) for path in input_files],
        "vas": [f"0x{va:08x}" for va in sorted({va for _module, va, _old in function_rows})],
        "extern_dropped": extern_report.dropped if extern_report else [],
        "extern_conflicts": dict(extern_report.conflicts) if extern_report else {},
        "retargeted": [f"{module}.0x{va:08x}" for module, va, _old in function_rows],
    }


def _collect_file_scope_prototypes(text: str) -> list[tuple[str, str]]:
    """File-scope prototype declarations in *text*, without bodies.

    Uses the C parser's declaration nodes so a call site, a cast and a
    function definition never read as a conflicting prototype, and so an
    unparseable line is skipped instead of misread.  Only declarations
    whose text names a plain function prototype are returned; object
    declarations (``extern int g_value;``) go through the extern rules in
    :func:`_resolve_externs` instead, since a prototype type key is None
    for them.  Each entry carries its type key so the conflict scan does
    not re-parse the same declaration a second time.
    """
    from rebrew.utils import strip_body

    try:
        # Call sites, casts, definitions and object declarations are not
        # declarations; an unparseable line is skipped, not misread. Parse the
        # original text (tree-sitter handles MSVC calling conventions): masking
        # would blank __cdecl and the report would not match the source.
        tree, _source = parse_c_source(text)
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "merge: prototype conflict scan skipped — merged source did not parse: %s",
            exc,
        )
        return []
    prototypes: list[tuple[str, str]] = []
    for child in tree.root_node.children:
        if child.type != "declaration":
            continue
        decl = strip_body(
            _source[child.start_byte : child.end_byte].decode("utf-8", errors="replace")
        ).strip()
        key = prototype_type_key(decl) if decl else None
        if key is not None:
            prototypes.append((decl if decl.endswith(";") else decl + ";", key))
    return prototypes


def _prototype_conflicts(text: str) -> dict[str, list[str]]:
    """Conflicting file-scope prototype spellings in merged *text*, by symbol.

    Two declarations conflict when they name one symbol with different
    prototype type keys (return type, convention, or parameter types).
    Identical spellings and parameter-name-only differences are not
    conflicts.  Declarations are reported verbatim, in merged order, so the
    caller can name them without rewriting the output.
    """
    from rebrew.c_syntax.parser import prototype_name_span

    by_name: dict[str, list[tuple[str, str]]] = {}
    seen_decl: set[str] = set()
    for decl, key in _collect_file_scope_prototypes(text):
        if decl in seen_decl:
            continue
        seen_decl.add(decl)
        span = prototype_name_span(decl)
        if span is None:
            continue
        by_name.setdefault(span[0], []).append((key, decl))
    conflicts: dict[str, list[str]] = {}
    for name, variants in by_name.items():
        if len(variants) < 2:
            continue
        keys = {key for key, _decl in variants}
        if len(keys) > 1:
            conflicts[name] = [decl for _key, decl in variants]
    return conflicts


def _refuse_prototype_conflicts(conflicts: dict[str, list[str]], *, json_output: bool) -> None:
    """Refuse a plain merge whose output carries incompatible prototypes.

    The plain path neither hoists nor deduplicates declarations, so two
    spellings for one symbol reach the compiler verbatim and the output
    cannot compile.  The caller names each conflicting symbol and its
    variants; nothing is written.
    """
    detail = "; ".join(f"{name}: {' vs '.join(variants)}" for name, variants in conflicts.items())
    error_exit(
        f"Cannot merge: conflicting extern/prototype declarations for {detail}. "
        "Nothing was written. Fix the declarations or merge with --consolidate.",
        json_mode=json_output,
        kind=CONFLICTING_EXTERNS_KIND,
        hint="Fix one declaration per symbol, then rerun the dry run.",
    )


def _stop_before_write(
    *,
    dry_run: bool,
    force: bool,
    delete: bool,
    json_output: bool,
    output_path: Path,
    input_files: list[Path],
    func_out: list[_Piece],
    payload: dict[str, Any],
) -> bool:
    """Confirm a retarget, or print a dry run and return True."""
    if not dry_run and not force:
        if json_output:
            error_exit(
                "Merge retargets rows onto the output file. "
                "Pass --force to apply it in --json mode, or use --dry-run to preview.",
                json_mode=True,
                kind="confirmation_required",
                hint="Pass --force to skip the prompt.",
            )
        extra = f" and delete {len(input_files)} input file(s)" if delete else ""
        confirm_abort(f"Merge will retarget rows onto {output_path.name}{extra}. Continue?")
    if not dry_run:
        return False
    if json_output:
        json_print(payload)
        return True
    console.print(
        f"Would merge [bold]{len(func_out)}[/] functions from {len(input_files)} files "
        f"into {output_path.name}"
    )
    return True


def _rollback_output(output_path: Path, previous: bytes | None) -> str:
    """Restore *output_path* to *previous* and say whether it landed.

    A rollback failure must not mask the original error, so OSError is
    logged and returned instead of raised.  The empty string means the
    previous bytes are back; anything else is the reason they are not,
    which the caller puts in the failure it reports.
    """

    try:
        if previous is None:
            output_path.unlink(missing_ok=True)
        else:
            # Restore atomically so a concurrent reader never sees a half-written
            # merge output and a crash cannot truncate the previous file.
            atomic_write_bytes(output_path, previous)
    except OSError as exc:
        logging.getLogger(__name__).warning(
            "merge: could not restore %s after failure: %s", output_path, exc
        )
        return f"{output_path}: {exc}"
    return ""


def _retarget_rows(
    meta: Any,
    rows: list[tuple[str, int, str]],
    *,
    new_file: str | None,
    writer: Callable[[Any, list[dict[str, Any]]], None],
) -> None:
    """Point *rows* at *new_file*, or back at the file each row had."""
    payload = [
        {
            "module": module,
            "va": va,
            "identity": {"file": new_file if new_file is not None else old},
        }
        for module, va, old in rows
        if new_file is not None or old
    ]
    if not payload:
        return
    writer(meta, payload)


def _undo_retarget(
    meta: Any,
    function_rows: list[tuple[str, int, str]],
    data_rows: list[tuple[str, int, str]],
    *,
    functions_done: bool,
    data_done: bool,
    exc: Exception,
    json_output: bool,
    output_note: str,
) -> None:
    output_state = (
        "The output was restored."
        if not output_note
        else f"The output was not restored ({output_note})."
    )
    try:
        if data_done:
            _retarget_rows(meta, data_rows, new_file=None, writer=record_data_rows)
        if functions_done:
            _retarget_rows(meta, function_rows, new_file=None, writer=record_function_rows)
    except Exception as undo_exc:
        error_exit(
            f"Merge did not finish ({exc}). {output_state} "
            f"The row retarget could not be undone ({undo_exc}).",
            json_mode=json_output,
        )
    error_exit(
        f"Merge did not finish ({exc}). {output_state}",
        json_mode=json_output,
    )


def _commit_definitions(
    *,
    meta: Any,
    new_file: str,
    output_path: Path,
    merged_text: str,
    out_encoding: str,
    function_rows: list[tuple[str, int, str]],
    data_rows: list[tuple[str, int, str]],
    json_output: bool,
    publisher: Callable[[Path, bytes], None] | None = None,
) -> None:
    try:
        previous = output_path.read_bytes()
    except FileNotFoundError:
        previous = None
    functions_done = False
    data_done = False
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if publisher is None:
            atomic_write_text(output_path, merged_text, encoding=out_encoding)
        else:
            publisher(output_path, merged_text.encode(out_encoding))
        if function_rows:
            _retarget_rows(meta, function_rows, new_file=new_file, writer=record_function_rows)
            functions_done = True
        if data_rows:
            _retarget_rows(meta, data_rows, new_file=new_file, writer=record_data_rows)
            data_done = True
    except UnicodeEncodeError as exc:
        output_note = _rollback_output(output_path, previous) if publisher is None else ""
        offending = exc.object[exc.start : exc.end]
        restored = (
            ""
            if publisher is not None or not output_note
            else f" The output was not restored ({output_note})."
        )
        error_exit(
            f"merged source cannot be encoded as {out_encoding} "
            f"(offending text {offending!r}); convert the inputs to a common "
            f"encoding first.{restored}",
            json_mode=json_output,
            kind="usage",
        )
    except Exception as exc:
        if publisher is not None:
            # A custom publisher (the coordinated stage) owns rollback of the
            # output and journaled metadata; undoing here would double-restore
            # under a lock the transaction no longer holds. Surface the failure.
            error_exit(f"Merge could not publish or retarget: {exc}", json_mode=json_output)
        output_note = _rollback_output(output_path, previous)
        _undo_retarget(
            meta,
            function_rows,
            data_rows,
            functions_done=functions_done,
            data_done=data_done,
            exc=exc,
            json_output=json_output,
            output_note=output_note,
        )


def _delete_inputs(
    input_files: list[Path], output_path: Path, *, json_output: bool = False
) -> None:
    """Delete merged inputs; a failed unlink is a visible error, not success.

    Every input is attempted even when one fails, so a transient failure on
    one file does not strand the rest.  Failures are collected and reported
    via :func:`error_exit` naming each undeleted path, because the
    merge output and metadata already point at it — silently claiming
    ``Deleted original input files`` while the input still exists would
    leave duplicate definitions the next scan discovers.
    """

    failures: list[str] = []
    for file_path in input_files:
        if resolved_path(file_path) == resolved_path(output_path):
            continue
        try:
            file_path.unlink(missing_ok=True)
        except OSError as exc:
            failures.append(f"{file_path}: {exc}")
            logging.getLogger(__name__).warning(
                "merge: could not delete input %s: %s", file_path, exc
            )
    if failures:
        error_exit(
            "merge succeeded but --delete could not remove "
            f"{len(failures)} input file(s): {'; '.join(failures)}",
            json_mode=json_output,
        )


def _report_merge(
    *,
    json_output: bool,
    payload: dict[str, Any],
    func_out: list[_Piece],
    input_files: list[Path],
    output_path: Path,
    delete: bool,
) -> None:
    if json_output:
        json_print(payload)
        return
    console.print(
        f"Merged [bold]{len(func_out)}[/] functions from {len(input_files)} files "
        f"into {output_path.name}"
    )
    if delete:
        console.print("Deleted original input files after merge")
        return
    console.print(
        "[dim]Rows now name the output. Re-run with --delete to remove the input copies.[/dim]"
    )


def _destination(cfg: Any, output_path: Path, json_output: bool) -> tuple[Any, str]:
    meta = getattr(cfg, "metadata_dir", None)
    if meta is None:
        error_exit("No metadata directory configured", json_mode=json_output)
    try:
        new_file = validate_identity_file(identity_file(output_path, meta))
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output, kind="usage")
    return meta, new_file


def _validate_accepted_include(name: str) -> None:
    """Reject absolute, drive-qualified or traversing accepted include names."""
    if not name or name != name.strip() or name.startswith(("/", "\\")) or ":" in name:
        raise ValueError(
            f"invalid --accept-include name {name!r}: use a bare header "
            "name or relative include path"
        )
    parts = name.replace("\\", "/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(
            f"invalid --accept-include name {name!r}: use a bare header "
            "name or relative include path"
        )


def _merge_include_inputs(
    cfg: Any,
    input_files: list[Path],
    accepted_includes: tuple[str, ...] = (),
) -> tuple[
    list[Path],
    list[Any],
    dict[str, str],
    list[tuple[str, str, tuple[str, ...]]],
    list[tuple[str, tuple[str, ...]]],
    list[dict[str, str | list[str]]],
]:
    """Pin every resolved include and per-directory compiler override across targets."""
    from rebrew.metadata.coordinated import path_identity_digest
    from rebrew.source.contracts import contract_contexts
    from rebrew.source.organization import organization_configs

    config_path = cfg.root / "rebrew-project.toml"
    config_present = config_path.is_file()
    before = (
        config_path.read_bytes() if config_present else None,
        path_identity_digest(config_path),
    )
    configurations = organization_configs(cfg)
    if config_path.is_file() != config_present or (
        before[0] is not None and not file_bytes_equal(config_path, before[0])
    ):
        raise ValueError("project config changed while loading targets")
    if path_identity_digest(config_path) != before[1]:
        raise ValueError("project config changed while loading targets")
    matching = [c for c in configurations if c.target_name == cfg.target_name]
    if cfg.target_name and not matching:
        raise ValueError("selected target disappeared; reload before review")
    if matching and matching[0].as_dict() != cfg.as_dict():
        raise ValueError("target configuration is stale; reload before review")
    selected = {resolved_path(path) for path in input_files}
    watched: set[Path] = set()
    observed_inputs: dict[str, str] = {}
    shadows: list[tuple[str, str, tuple[str, ...]]] = []
    probes: list[tuple[str, tuple[str, ...]]] = []
    tolerated: list[dict[str, str | list[str]]] = []
    accepted = set(accepted_includes)
    for context in configurations:
        observed: dict[Path, bytes] = {}
        lexical: list[tuple[Path, Path]] = []
        identities: dict[Path, dict[str, Any]] = {}
        closure, unknown = contract_contexts(
            context,
            selected_sources=selected,
            observed_contents=observed,
            lexical_includes=lexical,
            observed_identities=identities,
            include_shadows=shadows,
            include_probes=probes,
        )
        for item in unknown:
            missing = list(item.get("missing", []))
            # Tolerate only a pure missing-header item: no changed evidence,
            # no other keys, and every missing name explicitly accepted.
            if (
                set(item) == {"context", "reason", "missing"}
                and item.get("reason") == "include closure is incomplete or changed"
                and missing
                and set(missing) <= accepted
            ):
                tolerated.append(
                    {
                        "target": str(context.target_name),
                        "context": str(item["context"]),
                        "missing": sorted(set(missing)),
                    }
                )
                continue
            raise ValueError(
                f"{context.target_name}: include closure is incomplete or changed for "
                f"{item['context']}: {', '.join(item.get('missing', []))}"
            )
        watched.update(
            resolved for path in closure if (resolved := resolved_path(path)) not in selected
        )
        verified: set[Path] = set()
        for path, resolved in lexical:
            if identities[path]["links"]:
                raise ValueError(f"{path}: symlinked include search context requires manual review")
            identity = json.dumps(identities[path], sort_keys=True)
            # observed holds the bytes scan_include_closure read; re-read from
            # disk only when none were captured (unexpected path), keeping the
            # change-detection guard.
            captured = observed.get(resolved)
            # No captured bytes for a lexical path is itself a change.
            # ``resolved`` is the pair's own resolved spelling; no re-resolve.
            if captured is None or path_identity_digest(path) != identity:
                raise ValueError(f"{path}: include changed while loading closure")
            verified.add(resolved)
            watched.add(path.absolute())
            key = "path-identity:" + str(path.absolute())
            if key in observed_inputs and observed_inputs[key] != identity:
                raise ValueError(f"{path}: include identity differs across target contexts")
            observed_inputs[key] = identity
        for path, content in observed.items():
            # Lexical entries were verified above against captured bytes;
            # non-lexical entries (selected sources) keep the byte check.
            if path not in verified and not file_bytes_equal(path, content):
                raise ValueError(f"{path}: include changed while loading closure")
            key = str(resolved_path(path))
            digest = hashlib.sha256(content).hexdigest()
            if key in observed_inputs and observed_inputs[key] != digest:
                raise ValueError(f"{path}: include differs across target contexts")
            observed_inputs[key] = digest
        for _, _, roots in shadows:
            watched.update(Path(root).absolute() for root in roots)
        for _, roots in probes:
            watched.update(Path(root).absolute() for root in roots)
        root_parent = resolved_path(context.root).parent
        for source in selected:
            for parent in (source.parent, *source.parents):
                if parent == root_parent:
                    break
                watched.add(parent / "rebrew-libraries.toml")
    return (
        sorted(watched),
        configurations,
        observed_inputs,
        sorted(set(shadows)),
        sorted(set(probes)),
        tolerated,
    )


def _merge_definitions(
    *,
    cfg: Any,
    input_files: list[Path],
    output_path: Path,
    dry_run: bool,
    force: bool,
    delete: bool,
    consolidate: bool,
    shared: bool,
    json_output: bool,
    expected_digest: str | None = None,
    guarded_interleave: bool = False,
    accepted_includes: tuple[str, ...] = (),
) -> None:
    """Merge pure-C files from their rows.  ``error_exit`` does not return."""
    meta, new_file = _destination(cfg, output_path, json_output)
    transaction_inputs = None
    transaction_paths = [*input_files, output_path]
    source_texts = {}
    watched: list[Path] = []
    observed_inputs: dict[str, str] = {}
    shadows: list[tuple[str, str, tuple[str, ...]]] = []
    probes: list[tuple[str, tuple[str, ...]]] = []
    tolerated: list[dict[str, str | list[str]]] = []
    configurations: list[Any] = []
    readings: dict[Path, tuple[str, str]] | None = None
    if getattr(cfg, "root", None) is not None:
        from rebrew.metadata.coordinated import coordinated_inputs, path_identity_digest

        try:
            config_path = cfg.root / "rebrew-project.toml"
            config_present = config_path.is_file()
            config_before = (
                config_path.read_bytes() if config_present else None,
                path_identity_digest(config_path),
            )
            (
                watched,
                configurations,
                observed_inputs,
                shadows,
                probes,
                tolerated,
            ) = _merge_include_inputs(cfg, input_files, accepted_includes)
            transaction_inputs = coordinated_inputs(
                Path(meta), transaction_paths, watched=watched, discovery_roots=[cfg.reversed_dir]
            )
            if any(transaction_inputs.get(k) != v for k, v in observed_inputs.items()):
                raise ValueError("includes changed while planning merge")
            if (
                config_path.is_file() != config_present
                or (
                    config_before[0] is not None
                    and not file_bytes_equal(config_path, config_before[0])
                )
                or path_identity_digest(config_path) != config_before[1]
            ):
                raise ValueError("project config changed while planning merge")
            readings = {resolved_path(path): read_source_text(path) for path in input_files}
            for path, (text, encoding) in readings.items():
                if (
                    hashlib.sha256(text.encode(encoding)).hexdigest()
                    != transaction_inputs[str(path)]
                ):
                    raise ValueError(f"{path} changed or cannot round-trip; review a new preview")
            source_texts = {
                identity_file(path, meta): readings[resolved_path(path)][0] for path in input_files
            }
        except (OSError, ValueError) as exc:
            error_exit(
                str(exc),
                json_mode=json_output,
                kind=refusal_kind(exc),
            )
    guarded_masks = None
    guarded_parameters: set[str] = set()
    guarded_preamble = ""
    guarded_require_gd = False
    review: dict[str, Any] = {}
    wrappers: dict[Path, tuple[str, str]] = {}
    if guarded_interleave:
        if transaction_inputs is None or readings is None or not delete or consolidate or shared:
            error_exit(
                "guarded interleave requires a project, --delete and no --consolidate or --shared",
                json_mode=json_output,
                kind="usage",
            )
        if not dry_run and expected_digest is None:
            error_exit(
                "guarded interleave apply requires --expected-digest",
                json_mode=json_output,
                kind="usage",
            )
        from rebrew.source.guarded_merge import prepare_guarded_inputs
        from rebrew.source.organization import review_organization

        try:
            review = review_organization(
                configurations,
                [resolved_path(path) for path in input_files],
                destination=resolved_path(output_path),
                shared=shared,
            )
            if review["problems"] or review["unknown"]:
                raise ValueError(
                    "guarded interleave requires complete, conflict-free organization review"
                )
            guarded_masks, wrappers, guarded_parameters, guarded_preamble, guarded_require_gd = (
                prepare_guarded_inputs(readings)
            )
        except (OSError, ValueError) as exc:
            error_exit(
                str(exc),
                json_mode=json_output,
                kind=refusal_kind(exc),
            )
    entries = load_metadata(meta, deepcopy=False, slim=True)
    data_entries = load_data_metadata(meta, deepcopy=False)
    layouts, problems, out_encoding, input_eol = _read_layouts(
        meta,
        input_files,
        entries,
        data_entries,
        output_path.parent,
        json_output,
        new_file if force and output_path.exists() else "",
        readings,
        guarded_masks,
    )
    if problems:
        error_exit(f"{problems[0]}. Nothing was written.", json_mode=json_output, kind="usage")
    syntax = getattr(cfg, "address_comments", None)
    providers: dict[str, set[str]] | None = None
    layout_resolved: dict[str, Path] = {}
    if getattr(cfg, "root", None) is not None:
        from rebrew.source.discovery import iter_sources, scan_files
        from rebrew.source.selection import collect_target_sources

        providers = {layout.rel: set() for layout in layouts}
        layout_resolved = {layout.rel: resolved_path(Path(meta) / layout.rel) for layout in layouts}
        # One walk feeds every target's provider selection; per-target collect
        # would re-walk the shared tree once per target.
        _prov_scanned: dict[str, Any] = {}

        def _prov_scan(dir_path: Any) -> Any:
            key = str(dir_path)
            hit = _prov_scanned.get(key)
            if hit is None:
                hit = scan_files(dir_path)
                _prov_scanned[key] = hit
            return hit

        for context in configurations:
            _rev = _prov_scan(context.reversed_dir)
            _shared = (
                _prov_scan(context.shared_dir) if getattr(context, "shared_dir", None) else None
            )
            _discovered = iter_sources(
                context.reversed_dir, context, scanned=_rev, shared_scanned=_shared
            )
            selected, _foreign = collect_target_sources(
                context, context.module, sources=_discovered
            )
            selected_paths = {resolved_path(path) for path in selected}
            for layout in layouts:
                if layout_resolved[layout.rel] in selected_paths:
                    providers[layout.rel].add(str(context.target_name or context.module))
    if guarded_interleave:
        from rebrew.source.guarded_merge import interleave_guarded, validate_guarded_flags

        try:
            assert providers is not None
            wrapped = interleave_guarded(
                layouts,
                {layout.rel: wrappers[layout_resolved[layout.rel]] for layout in layouts},
                providers,
                shared=shared,
            )
            store_out: list[_Piece] = []
            func_out = [piece for piece, _guard in wrapped]
            validate_guarded_flags(
                {piece.name for piece in func_out} | guarded_parameters,
                configurations,
                review,
                require_gd=guarded_require_gd,
            )
            parts = [guarded_preamble] if guarded_preamble else []
            active = ("", "")
            for piece, guard in wrapped:
                if guard != active:
                    if active[1]:
                        parts.append(active[1])
                    if guard[0]:
                        parts.append(guard[0])
                    active = guard
                text = piece.text
                for module, va, _old in piece.rows:
                    text = add_address_anchor(text, module, va, piece.name, syntax=syntax)
                parts.append(text if text.endswith(("\n", "\r")) else text + input_eol)
            if active[1]:
                parts.append(active[1])
            merged_text = "".join(parts)
        except (OSError, ValueError) as exc:
            error_exit(
                str(exc),
                json_mode=json_output,
                kind=refusal_kind(exc),
            )
    else:
        store_out, func_out = _assemble_pieces(
            layouts,
            shared=shared,
            target_module_name=str(cfg.module),
            json_output=json_output,
            providers=providers,
        )
        merged_text = _compose_definitions(
            layouts, store_out, func_out, input_eol=input_eol, syntax=syntax
        )
    extern_report: ExternReport | None = None
    if consolidate:
        merged_text, extern_report = consolidate_declarations(merged_text, syntax=syntax)
        _warn_externs(extern_report)
    else:
        # Report only: a plain merge keeps declarations verbatim. Conflicts go
        # into the dry-run payload; apply below refuses an uncompilable output.
        extern_report = ExternReport(conflicts=_prototype_conflicts(merged_text))
        _warn_externs(extern_report)
    payload = _merge_payload(
        output_path=output_path,
        func_out=func_out,
        input_files=input_files,
        cfg=cfg,
        dry_run=dry_run,
        delete=delete,
        consolidate=consolidate,
        extern_report=extern_report,
    )
    if guarded_interleave:
        payload["merged_source"] = merged_text
        payload["guarded_interleave"] = True
    definitions: tuple[Any, ...] = ()
    files: tuple[Any, ...] = ()

    def _refuse_error(exc: BaseException) -> None:
        error_exit(str(exc), json_mode=json_output, kind=refusal_kind(exc))

    def _includes_unchanged(*, check_contexts: bool = False) -> bool:
        (
            cur_watched,
            cur_contexts,
            cur_observed,
            cur_shadows,
            cur_probes,
            cur_tolerated,
        ) = _merge_include_inputs(cfg, input_files, accepted_includes)
        return (
            cur_watched == watched
            and cur_observed == observed_inputs
            and cur_shadows == shadows
            and cur_probes == probes
            and cur_tolerated == tolerated
            and (
                not check_contexts
                or [c.as_dict() for c in cur_contexts] == [c.as_dict() for c in configurations]
            )
        )

    if transaction_inputs is not None:
        from rebrew.metadata.coordinated import coordinated_inputs
        from rebrew.metadata.source_provenance import plan_source_rehome

        try:
            if not _includes_unchanged() or (
                coordinated_inputs(
                    Path(meta),
                    transaction_paths,
                    watched=watched,
                    discovery_roots=[cfg.reversed_dir],
                )
                != transaction_inputs
            ):
                raise ValueError("merge inputs changed during planning")
            definitions, files = plan_source_rehome(Path(meta), source_texts, new_file, merged_text)
            digest = hashlib.sha256(
                json.dumps(
                    {
                        "inputs": transaction_inputs,
                        "output": str(resolved_path(output_path)),
                        "merged": hashlib.sha256(merged_text.encode(out_encoding)).hexdigest(),
                        "delete": delete,
                        "shared": shared,
                        "consolidate": consolidate,
                        "target": str(cfg.module),
                        "guarded_interleave": guarded_interleave,
                        "accepted_unresolved_includes": sorted(set(accepted_includes)),
                    },
                    sort_keys=True,
                ).encode(encoding="utf-8")
            ).hexdigest()
            payload["input_digest"] = digest
            payload["accepted_unresolved_includes"] = sorted(set(accepted_includes))
            payload["tolerated_unresolved_includes"] = tolerated
            if expected_digest is not None and expected_digest != digest:
                raise ValueError("merge inputs changed; review a new preview")
        except (OSError, ValueError) as exc:
            _refuse_error(exc)
    elif expected_digest is not None:
        error_exit(
            "digest-guarded merge requires a project configuration",
            json_mode=json_output,
            kind="usage",
        )
    if not dry_run and not consolidate and extern_report is not None and extern_report.conflicts:
        _refuse_prototype_conflicts(extern_report.conflicts, json_output=json_output)
    if _stop_before_write(
        dry_run=dry_run,
        force=force,
        delete=delete,
        json_output=json_output,
        output_path=output_path,
        input_files=input_files,
        func_out=func_out,
        payload=payload,
    ):
        return
    function_rows = [row for piece in func_out for row in piece.rows]
    data_rows = [row for piece in store_out for row in piece.rows] + [
        row for layout in layouts for row in layout.carried
    ]
    commit_kwargs: dict[str, Any] = {
        "meta": meta,
        "new_file": new_file,
        "output_path": output_path,
        "merged_text": merged_text,
        "out_encoding": out_encoding,
        "function_rows": function_rows,
        "data_rows": data_rows,
        "json_output": json_output,
    }
    if transaction_inputs is None:
        _commit_definitions(**commit_kwargs)
        if delete:
            _delete_inputs(input_files, output_path, json_output=json_output)
    else:
        from rebrew.metadata.coordinated import coordinated_transaction
        from rebrew.metadata.source_provenance import replace_source_metadata
        from rebrew.metadata.storage import metadata_store

        stage = transaction_paths if delete else [output_path]
        try:

            def validate_resolution() -> None:
                if not _includes_unchanged(check_contexts=True):
                    raise ValueError("include resolution changed; review a new merge preview")

            def validate_after_publication() -> None:
                from rebrew.compiler.cache import shadow_unchanged, unresolved_still_missing
                from rebrew.metadata.coordinated import path_identity_digest
                from rebrew.metadata.storage import managed_metadata_filenames

                if not shadow_unchanged(shadows) or not unresolved_still_missing(probes):
                    raise ValueError("include resolution changed during merge")
                for path in [*sorted(watched), cfg.root / "rebrew-project.toml"]:
                    absolute = path.absolute()
                    if path_identity_digest(path) != transaction_inputs.get(
                        "path-identity:" + str(absolute)
                    ):
                        raise ValueError(f"{path}: include path changed during merge")
                    resolved = resolved_path(path)
                    digest = (
                        metadata_store(resolved).digest()
                        if resolved.name in managed_metadata_filenames()
                        else sha256_file(resolved)
                        if resolved.is_file()
                        else None
                    )
                    if digest != transaction_inputs.get(str(resolved)):
                        raise ValueError(f"{path}: include content changed during merge")

            with coordinated_transaction(
                Path(meta),
                transaction_paths,
                stage=stage,
                expected_inputs=transaction_inputs,
                watched=watched,
                discovery_roots=[cfg.reversed_dir],
                validate=validate_resolution,
                validate_after=validate_after_publication,
            ) as staged:
                _commit_definitions(**commit_kwargs, publisher=staged.publish)
                store = metadata_store(Path(meta) / "rebrew-functions.toml")
                replace_source_metadata(
                    Path(meta), definitions, files, expected_hash=store.digest()
                )
        except (OSError, ValueError) as exc:
            _refuse_error(exc)
    _report_merge(
        json_output=json_output,
        payload=payload,
        func_out=func_out,
        input_files=input_files,
        output_path=output_path,
        delete=delete,
    )


@app.callback(invoke_without_command=True)
def main(
    sources: list[str] = typer.Argument(..., help="Input source files (or directories)"),
    output: str = typer.Option(
        ..., "--output", "-o", help="Output merged source file", metavar="<path>"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite existing output and skip merge/delete confirmation prompts",
    ),
    delete: bool = typer.Option(
        False, "--delete", help="Delete input files after successful merge"
    ),
    consolidate: bool = typer.Option(
        False,
        "--consolidate",
        help="Hoist unique includes/externs/typedefs/intrinsics to the top of the merged TU. Without it, a conflicting extern/prototype pair is reported in extern_conflicts and a non-dry-run apply is refused, since the plain output would not compile",
    ),
    shared: bool = typer.Option(
        False,
        "--shared",
        help="Combine identical bodies across targets into one definition with stacked "
        "ADDRESS anchors; retarget all input metadata rows. Different bodies are refused",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    guarded_interleave: bool = typer.Option(
        False,
        "--guarded-interleave",
        help="Review bounded simple guards and interleave by all-target native order",
    ),
    accept_unresolved_includes: list[str] = typer.Option(
        [],
        "--accept-include",
        help="Accept a reviewed unresolved include header name reported by the "
        "include closure check. Repeatable. Bare header names or relative "
        "include paths only; no absolute paths and no .. traversal. Accepted "
        "names are sorted into the reviewed input digest and reported in the "
        "JSON payload. Without this option unresolved includes still refuse.",
    ),
    target: str | None = TargetOption,
) -> None:
    """Merge multiple single-function files into one multi-function file."""
    if not sources:
        error_exit("Merge requires at least two source files", json_mode=json_output, kind="usage")

    cfg = require_config(target=target, json_mode=json_output)
    # Direct main() calls in tests leave typer OptionInfo sentinels for every
    # option; coerce so a sentinel never enables the shared path by truthiness.
    shared = shared is True
    try:
        raw_names = accept_unresolved_includes or []
        if isinstance(raw_names, str):
            raw_names = [raw_names]
        try:
            raw_names = list(raw_names)
        except TypeError:
            raw_names = []
        for name in raw_names:
            _validate_accepted_include(name)
        accepted = tuple(sorted({name.replace("\\", "/") for name in raw_names}))
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output is True, kind="usage")
    output_path = Path(output)
    input_files = _collect_input_files(sources, cfg, exclude=output_path)
    if len(input_files) < 2:
        error_exit("Merge requires at least two source files", json_mode=json_output, kind="usage")

    if output_path.exists() and not force:
        error_exit(
            f"Output file already exists: {output_path}", json_mode=json_output, kind="usage"
        )

    _merge_definitions(
        cfg=cfg,
        input_files=input_files,
        output_path=output_path,
        dry_run=dry_run is True,
        force=force is True,
        delete=delete is True,
        consolidate=consolidate is True,
        shared=shared,
        json_output=json_output is True,
        expected_digest=expected_digest if isinstance(expected_digest, str) else None,
        guarded_interleave=guarded_interleave is True,
        accepted_includes=accepted,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
