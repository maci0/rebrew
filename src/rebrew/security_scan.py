"""security_scan.py - Rule-based security scanner over reversed C sources.

Matches unsafe C library calls on the tree-sitter AST: the callee identifier
and the argument nodes come from the ``call_expression``, never from a regex
over the raw text.  Six rules cover unbounded string copies, non-literal
format strings, command execution, unchecked memory copies, predictable
randomness, and variable-sized stack allocation; each rule carries its CWE,
severity, and confidence so a report can be triaged by risk.

The scan needs no project: a directory argument selects any C source tree,
and the project's reversed source directory is the default.  A finding is a
review indicator, not proof of an exploitable bug: the same call can be safe
in context.

Usage:
    rebrew source security [DIR] [--min-severity high|medium|low]
    rebrew source security --offset 20 --limit 10 --json
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any, Literal
lazy import re
lazy from collections.abc import Sequence
lazy from functools import partial
lazy from operator import itemgetter
lazy from pathlib import Path

import typer
lazy import tree_sitter as ts

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
)
from rebrew.errors import RebrewError
lazy from rebrew.c_syntax.parser import (
    find_function_name_in_node,
    get_ts_parser,
    node_text,
    parse_c_source,
)
lazy from rebrew.source.discovery import is_folded_suffix, iter_sources
lazy from rebrew.utils import (
    TerminalTable,
    plural,
    rel_display_path,
    split_source_lines,
    truncate_text,
    untrusted_ident,
    untrusted_text,
)

log = logging.getLogger(__name__)


class SecurityScanUnavailable(RebrewError, RuntimeError):
    """The scanner cannot run at all, so its zero findings mean nothing.

    Carries the shared :class:`~rebrew.errors.RebrewError` base so a
    consumer's documented ``except RebrewError`` handler catches a missing
    parser like any other rebrew failure.
    """


Level = Literal["high", "medium", "low"]

CheckKind = Literal["always", "string-literal", "integer-literal", "value-source"]

# Check kinds: how a matched call is decided to be a finding.
_CHECK_ALWAYS: CheckKind = "always"
_CHECK_STRING_LITERAL: CheckKind = "string-literal"
_CHECK_INTEGER_LITERAL: CheckKind = "integer-literal"
_CHECK_VALUE_SOURCE: CheckKind = "value-source"

#: Every check kind, so :func:`_matches` can name the one it does not know
#: rather than silently scanning it as an integer-literal check.
_CHECK_KINDS: frozenset[str] = frozenset(
    {_CHECK_ALWAYS, _CHECK_STRING_LITERAL, _CHECK_INTEGER_LITERAL, _CHECK_VALUE_SOURCE}
)

#: tree-sitter node types treated as a literal string argument.
_STRING_LITERAL_TYPES = frozenset({"string_literal", "concatenated_string"})

#: tree-sitter node type for an integer literal argument.
_INTEGER_LITERAL_TYPE = "number_literal"

#: Longest source line kept in a finding's snippet, after trimming.
_SNIPPET_MAX_CHARS = 200

#: Severity levels, most severe first; drives ``--min-severity`` filtering and
#: the ``by_severity`` summary keys.
SEVERITY_ORDER: tuple[str, ...] = ("high", "medium", "low")
_SEVERITY_RANK: dict[str, int] = {name: rank for rank, name in enumerate(SEVERITY_ORDER)}

_SEVERITY_COLORS: dict[str, str] = {"high": "red", "medium": "yellow", "low": "cyan"}


@dataclass(frozen=True)
class RuleFunction:
    """One callee a rule matches.

    *arg_index* is the argument a literal check inspects (``None`` for rules
    that inspect the call as a whole).
    """

    name: str
    arg_index: int | None = None


@dataclass(frozen=True)
class SecurityRule:
    """A named detection: CWE, severity, confidence, and the callees it matches."""

    rule: str
    cwe: str
    severity: Level
    confidence: Level
    description: str
    check: CheckKind
    functions: tuple[RuleFunction, ...]


#: Unbounded string copy: the destination write has no length limit.
_UNBOUNDED_COPY = SecurityRule(
    rule="unbounded-copy",
    cwe="CWE-120",
    severity="high",
    confidence="high",
    description="unbounded string copy",
    check=_CHECK_ALWAYS,
    functions=(
        RuleFunction("strcpy"),
        RuleFunction("strcat"),
        RuleFunction("sprintf"),
        RuleFunction("vsprintf"),
        RuleFunction("gets"),
        RuleFunction("lstrcpyA"),
        RuleFunction("lstrcpyW"),
        RuleFunction("lstrcatA"),
        RuleFunction("lstrcatW"),
        RuleFunction("wcscpy"),
        RuleFunction("wcscat"),
    ),
)

#: Format string: the format argument is not a string literal.  The argument
#: index differs per callee (printf 0, fprintf/sprintf 1, snprintf 2).
_FORMAT_STRING = SecurityRule(
    rule="format-string",
    cwe="CWE-134",
    severity="medium",
    confidence="medium",
    description="format argument is not a string literal",
    check=_CHECK_STRING_LITERAL,
    functions=(
        RuleFunction("printf", 0),
        RuleFunction("fprintf", 1),
        RuleFunction("sprintf", 1),
        RuleFunction("snprintf", 2),
        RuleFunction("vprintf", 0),
        RuleFunction("vfprintf", 1),
        RuleFunction("vsnprintf", 2),
    ),
)

#: Command execution: the call spawns a shell or a process.  The Win32
#: family is listed in full: ``CreateProcessAsUser*`` and
#: ``CreateProcessWithLogonW`` spawn under another token/logon, and
#: ``ShellExecuteEx*`` is the struct-taking sibling of ``ShellExecute*``;
#: the MSVC underscore forms (``_wsystem``, ``_popen``, ``_wpopen``, ``_wexec*``,
#: ``_spawn*``, every ``l``/``v`` x ``e``/``p``/``pe`` form) and the POSIX
#: ``exec*`` family replace the current image.  Gaps here are false
#: negatives, not precision: the reversed target is the Win32/CRT
#: surface these names cover.
_COMMAND_EXEC = SecurityRule(
    rule="command-exec",
    cwe="CWE-78",
    severity="medium",
    confidence="medium",
    description="spawns a shell command",
    check=_CHECK_ALWAYS,
    functions=(
        RuleFunction("system"),
        RuleFunction("_wsystem"),
        RuleFunction("popen"),
        RuleFunction("_popen"),
        RuleFunction("_wpopen"),
        RuleFunction("WinExec"),
        RuleFunction("ShellExecuteA"),
        RuleFunction("ShellExecuteW"),
        RuleFunction("ShellExecuteExA"),
        RuleFunction("ShellExecuteExW"),
        RuleFunction("CreateProcessA"),
        RuleFunction("CreateProcessW"),
        RuleFunction("CreateProcessAsUserA"),
        RuleFunction("CreateProcessAsUserW"),
        RuleFunction("CreateProcessWithLogonW"),
        RuleFunction("execl"),
        RuleFunction("execle"),
        RuleFunction("execlp"),
        RuleFunction("execlpe"),
        RuleFunction("execv"),
        RuleFunction("execve"),
        RuleFunction("execvp"),
        RuleFunction("execvpe"),
        RuleFunction("spawnl"),
        RuleFunction("spawnle"),
        RuleFunction("spawnlp"),
        RuleFunction("spawnlpe"),
        RuleFunction("spawnv"),
        RuleFunction("spawnve"),
        RuleFunction("spawnvp"),
        RuleFunction("spawnvpe"),
        RuleFunction("_execl"),
        RuleFunction("_execle"),
        RuleFunction("_execlp"),
        RuleFunction("_execlpe"),
        RuleFunction("_execv"),
        RuleFunction("_execve"),
        RuleFunction("_execvp"),
        RuleFunction("_execvpe"),
        RuleFunction("_spawnl"),
        RuleFunction("_spawnle"),
        RuleFunction("_spawnlp"),
        RuleFunction("_spawnlpe"),
        RuleFunction("_spawnv"),
        RuleFunction("_spawnve"),
        RuleFunction("_spawnvp"),
        RuleFunction("_spawnvpe"),
        RuleFunction("_wexecl"),
        RuleFunction("_wexecle"),
        RuleFunction("_wexeclp"),
        RuleFunction("_wexeclpe"),
        RuleFunction("_wexecv"),
        RuleFunction("_wexecve"),
        RuleFunction("_wexecvp"),
        RuleFunction("_wexecvpe"),
        RuleFunction("_wspawnl"),
        RuleFunction("_wspawnle"),
        RuleFunction("_wspawnlp"),
        RuleFunction("_wspawnlpe"),
        RuleFunction("_wspawnv"),
        RuleFunction("_wspawnve"),
        RuleFunction("_wspawnvp"),
        RuleFunction("_wspawnvpe"),
    ),
)

#: Unchecked memory copy: the size argument is not an integer literal.
_UNCHECKED_MEMCPY = SecurityRule(
    rule="unchecked-memcpy",
    cwe="CWE-787",
    severity="low",
    confidence="low",
    description="size argument is not an integer literal",
    check=_CHECK_INTEGER_LITERAL,
    functions=(
        RuleFunction("memcpy", 2),
        RuleFunction("memmove", 2),
        RuleFunction("RtlCopyMemory", 2),
        RuleFunction("CopyMemory", 2),
    ),
)

#: Insecure random: a predictable generator feeds a value.
_INSECURE_RANDOM = SecurityRule(
    rule="insecure-random",
    cwe="CWE-338",
    severity="low",
    confidence="low",
    description="predictable value source",
    check=_CHECK_VALUE_SOURCE,
    functions=(
        RuleFunction("rand"),
        RuleFunction("srand"),
        RuleFunction("random"),
        RuleFunction("srandom"),
    ),
)

#: Stack allocation: a non-literal size drives the frame growth.
_STACK_ALLOC = SecurityRule(
    rule="stack-alloc",
    cwe="CWE-770",
    severity="low",
    confidence="low",
    description="stack allocation with a non-literal size",
    check=_CHECK_INTEGER_LITERAL,
    functions=(
        RuleFunction("alloca", 0),
        RuleFunction("_alloca", 0),
    ),
)

_RULES: tuple[SecurityRule, ...] = (
    _UNBOUNDED_COPY,
    _FORMAT_STRING,
    _COMMAND_EXEC,
    _UNCHECKED_MEMCPY,
    _INSECURE_RANDOM,
    _STACK_ALLOC,
)


def _build_rule_index() -> dict[str, tuple[tuple[SecurityRule, RuleFunction, bool], ...]]:
    """Map each callee name to the ``(rule, function, needs_args)`` entries matching it.

    A callee can belong to more than one rule (``sprintf`` is both an
    unbounded copy and a possible format string), so every entry is kept.
    """
    index: dict[str, list[tuple[SecurityRule, RuleFunction, bool]]] = {}
    for rule in _RULES:
        needs_args = rule.check in (_CHECK_STRING_LITERAL, _CHECK_INTEGER_LITERAL)
        for entry in rule.functions:
            index.setdefault(entry.name, []).append((rule, entry, needs_args))
    return {name: tuple(entries) for name, entries in index.items()}


_RULE_INDEX: dict[str, tuple[tuple[SecurityRule, RuleFunction, bool], ...]] = _build_rule_index()

_candidate_callee_re: re.Pattern[str] | None = None
_candidate_callee_lock = threading.Lock()


def _get_candidate_callee_re() -> re.Pattern[str]:
    """Compiled word-boundary regex matching any callee name in :data:`_RULE_INDEX`."""
    global _candidate_callee_re
    if _candidate_callee_re is not None:
        return _candidate_callee_re
    with _candidate_callee_lock:
        if _candidate_callee_re is None:
            pattern = r"\b(?:" + "|".join(re.escape(name) for name in sorted(_RULE_INDEX)) + r")\b"
            _candidate_callee_re = re.compile(pattern)
        return _candidate_callee_re


# ---------------------------------------------------------------------------
# AST scan
# ---------------------------------------------------------------------------

_CALL_QUERY_SOURCE = """
(call_expression
  function: (identifier) @callee
  arguments: (argument_list) @args) @call
"""

_call_query: ts.Query | None = None
_call_query_lock = threading.Lock()


def _get_call_query(language: ts.Language) -> ts.Query:
    """Compile the call-expression query once per process.

    Every access takes :data:`_call_query_lock`: an unlocked fast-path read
    races a concurrent first compile under free-threaded Python (3.15 can
    run with the GIL disabled), and the lock is uncontended after init.
    """
    global _call_query
    with _call_query_lock:
        if _call_query is None:
            _call_query = ts.Query(language, _CALL_QUERY_SOURCE)
        return _call_query


def _enclosing_function(call: ts.Node, source_bytes: bytes) -> str:
    """Name of the function definition containing *call*, or ``""``."""
    node = call.parent
    while node is not None:
        if node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            if declarator is None:
                return ""
            return find_function_name_in_node(declarator, source_bytes) or ""
        node = node.parent
    return ""


def _is_value_source(call: ts.Node) -> bool:
    """True when the call's result is consumed rather than discarded.

    ``srand(1);`` is a statement (a seed); ``x = rand();`` and
    ``if (rand())`` consume the result.
    """
    parent = call.parent
    return parent is not None and parent.type != "expression_statement"


def _matches(
    rule: SecurityRule, entry: RuleFunction, call: ts.Node, args: Sequence[ts.Node]
) -> bool:
    """True when a matched call of *entry* satisfies *rule*'s check."""
    if rule.check == _CHECK_ALWAYS:
        return True
    if rule.check == _CHECK_VALUE_SOURCE:
        return _is_value_source(call)
    argument = None
    if entry.arg_index is not None and entry.arg_index < len(args):
        argument = args[entry.arg_index]
    if rule.check == _CHECK_STRING_LITERAL:
        return argument is None or argument.type not in _STRING_LITERAL_TYPES
    if rule.check == _CHECK_INTEGER_LITERAL:
        return argument is None or argument.type != _INTEGER_LITERAL_TYPE
    raise ValueError(
        f"unknown check kind {rule.check!r} (expected one of {', '.join(sorted(_CHECK_KINDS))})"
    )


def _scan_source_unsorted(
    text: str,
    *,
    file: str,
    strict: bool = False,
    language: ts.Language | None = None,
) -> list[dict[str, Any]]:
    """Scan one C source *text*; findings are unsorted (caller sorts).

    Empty input returns an empty list. When the parser is unavailable,
    *strict* raises :class:`SecurityScanUnavailable`; otherwise the
    function returns an empty list.

    One ``QueryCursor`` per scan, created here: a cursor carries mutable
    state (byte/point ranges, match limit) that persists across
    ``matches()`` calls, so a cursor shared across files — or across the
    threaded ops server's concurrent requests — would let one scan's
    ranges hide another scan's calls. *language* is the matching
    tree-sitter language when the caller already resolved the parser
    (:func:`scan_paths`); when omitted it is resolved here
    (single-file :func:`scan_source`).
    """
    if not text.strip():
        return []
    if language is None:
        parsed = get_ts_parser()
        if parsed is None:
            if strict:
                raise SecurityScanUnavailable("tree-sitter C parser is unavailable")
            return []
        _, language = parsed
    # Fast lexical prefilter: every rule matches a call_expression whose
    # function is an identifier in _RULE_INDEX. Unless C backslash-newline
    # splicing could split an identifier across lines, a file containing none
    # of those names cannot produce any AST match.
    if (
        "\\\n" not in text
        and "\\\r" not in text
        and _get_candidate_callee_re().search(text) is None
    ):
        return []
    try:
        tree, source_bytes = parse_c_source(text)
    except ImportError as exc:
        if strict:
            raise SecurityScanUnavailable("tree-sitter C parser is unavailable") from exc
        return []

    # ``split_source_lines``, not ``str.splitlines``: a row here is a
    # tree-sitter 0-based line number, which counts "\n" only.  A NEL in a
    # legacy source would add a line the parser never saw and shift every
    # snippet after it onto the wrong source line. Deferred until the first
    # real finding so a clean file pays only for the call query.
    lines: list[str] | None = None
    cursor = ts.QueryCursor(_get_call_query(language))
    findings: list[dict[str, Any]] = []
    rule_index_get = _RULE_INDEX.get
    for _pattern_index, captures in cursor.matches(tree.root_node):
        # The query always captures all three names; index the lists
        # directly instead of a helper call per capture per call site.
        call_list = captures.get("call")
        callee_list = captures.get("callee")
        args_list = captures.get("args")
        if not call_list or not callee_list or not args_list:
            continue
        call = call_list[0]
        callee_node = callee_list[0]
        args_node = args_list[0]
        callee = node_text(callee_node, source_bytes)
        entries = rule_index_get(callee)
        if not entries:
            continue
        # Args, enclosing-function walk, and snippet are control-plane work:
        # skip them when every indexed rule rejects the call (e.g. literal
        # ``printf("%s", …)``), and compute each once when the first rule hits.
        args: Sequence[ts.Node] | None = None
        row = call.start_point[0]
        function: str | None = None
        snippet: str | None = None
        for rule, entry, need_args in entries:
            if need_args and args is None:
                args = args_node.named_children
            if not _matches(rule, entry, call, args if args is not None else ()):
                continue
            if lines is None:
                lines = split_source_lines(text)
            if function is None:
                function = _enclosing_function(call, source_bytes)
                snippet = (
                    truncate_text(lines[row].strip(), _SNIPPET_MAX_CHARS)
                    if 0 <= row < len(lines)
                    else ""
                )
            findings.append(
                {
                    "rule": rule.rule,
                    "cwe": rule.cwe,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "file": file,
                    "line": row + 1,
                    "function": function,
                    "snippet": snippet,
                    "message": f"{callee}(): {rule.description}",
                }
            )
    return findings


def scan_source(text: str, *, file: str, strict: bool = False) -> list[dict[str, Any]]:
    """Scan one C source *text* and return findings attributed to *file*.

    Findings are sorted by line then rule. A partially parsed source can
    still yield findings. Empty input returns an empty list. When the parser
    is unavailable, *strict* raises :class:`SecurityScanUnavailable`;
    otherwise the function returns an empty list.
    """
    findings = _scan_source_unsorted(text, file=file, strict=strict)
    findings.sort(key=itemgetter("line", "rule"))
    return findings


def scan_paths(
    paths: Sequence[Path], *, strict: bool = False, root: Path | None = None
) -> list[dict[str, Any]]:
    """Scan every path and return all findings sorted by file, line, then rule.

    An unreadable path is skipped unless strict is set, in which case it raises.
    *root* names the scanned tree in the persistent fact cache (default: the
    first path's directory).
    """
    from rebrew.fact_cache import FactCache
    from rebrew.utils import read_source_text

    # Every file would come back with no findings, so a report built from this
    # run reads as clean.  Fail before scanning rather than after.
    parsed = get_ts_parser()
    if parsed is None:
        raise SecurityScanUnavailable("tree-sitter C parser is unavailable")
    _, language = parsed

    findings: list[dict[str, Any]] = []
    if not paths:
        return findings
    with FactCache(root or paths[0].parent, "security", __file__) as facts:
        for path in paths:
            try:
                # Detected encoding: a CP1252 callee name / comment must not be
                # U+FFFD-replaced before the pattern match runs.
                text, _ = read_source_text(path)
            except OSError as exc:
                if strict:
                    raise
                # An unscanned file contributes no findings, so a report that
                # omits it reads as clean.  Name the file so the gap is visible.
                log.warning("not scanned (unreadable): %s: %s", path, exc)
                continue
            found = facts.get(
                text.encode("utf-8", errors="surrogateescape"),
                partial(_scan_source_unsorted, text, file="", strict=strict, language=language),
            )
            for finding in found:
                finding["file"] = str(path)
            # Sort once across all files; per-file sorts would be thrown away here.
            findings.extend(found)
    findings.sort(key=itemgetter("file", "line", "rule"))
    return findings


def _source_files(directory: Path, *, recursive: bool) -> list[Path]:
    """``.c`` files under *directory* (recursive uses the project discovery rules)."""
    if not directory.is_dir():
        return []
    if recursive:
        return iter_sources(directory)
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and is_folded_suffix(path, ".c") and not path.is_symlink()
    )


def security_scan(directory: Path, *, recursive: bool = True) -> dict[str, Any]:
    """Scan every C source under *directory* and summarise the findings.

    Returns ``{"root", "files_scanned", "findings", "count", "by_severity"}``
    with findings sorted by file, line, then rule.  No findings is a valid
    result: every ``by_severity`` key is present with a zero default.  Raises
    :class:`SecurityScanUnavailable` when no rule can run, so an empty result
    is never mistaken for a clean tree.
    """
    paths = _source_files(directory, recursive=recursive)
    findings = scan_paths(paths, root=directory)
    by_severity: dict[str, int] = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        by_severity[str(finding["severity"])] += 1
    return {
        "root": str(directory),
        "files_scanned": len(paths),
        "findings": findings,
        "count": len(findings),
        "by_severity": by_severity,
    }


def filter_by_severity(result: dict[str, Any], min_severity: str) -> dict[str, Any]:
    """Drop findings below *min_severity* and recompute the summary counts."""
    limit = _SEVERITY_RANK[min_severity]
    findings = [
        finding
        for finding in result["findings"]
        if _SEVERITY_RANK[str(finding["severity"])] <= limit
    ]
    by_severity: dict[str, int] = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        by_severity[str(finding["severity"])] += 1
    return {**result, "findings": findings, "count": len(findings), "by_severity": by_severity}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Scan C sources for unsafe API use (unbounded copies, format strings, command execution).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source security  # Scan the project's reversed sources\n\n"
        "  rebrew source security src/other  # Scan an arbitrary C source tree\n\n"
        "  rebrew source security --min-severity high  # Only high-severity findings\n\n"
        "  rebrew source security --offset 20 --limit 10 --json\n\n"
        "  rebrew source security --json\n\n"
        "[bold]Rules (id, CWE, severity):[/bold]\n\n"
        "  unbounded-copy  strcpy/strcat/sprintf/gets/... (CWE-120, high)\n\n"
        "  format-string  non-literal printf-family format (CWE-134, medium)\n\n"
        "  command-exec  system/popen/WinExec/... (CWE-78, medium)\n\n"
        "  unchecked-memcpy  non-literal memcpy/memmove size (CWE-787, low)\n\n"
        "  insecure-random  rand/random used as a value (CWE-338, low)\n\n"
        "  stack-alloc  alloca with a non-literal size (CWE-770, low)\n\n"
        "[dim]A finding is a review indicator: the call can be safe in context.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    directory: Path | None = typer.Argument(
        None, help="C source tree (default: the project's reversed sources)"
    ),
    min_severity: str = typer.Option(
        "low", "--min-severity", help="Minimum severity to report (high, medium, or low)"
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum findings to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many findings before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Scan C sources for unsafe API use and report findings by severity."""
    selected = select_output_fields(
        fields,
        ("rule", "cwe", "severity", "confidence", "file", "line", "function", "snippet", "message"),
        json_mode=json_output,
    )
    if min_severity not in SEVERITY_ORDER:
        error_exit(
            f"invalid --min-severity {min_severity!r}; expected one of: {', '.join(SEVERITY_ORDER)}",
            json_mode=json_output,
            kind="usage",
        )
    if directory is None:
        cfg = require_config(target=target, json_mode=json_output)
        directory = cfg.reversed_dir
    if not directory.is_dir():
        error_exit(
            f"source directory not found: {directory}", json_mode=json_output, code=EXIT_ERROR
        )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    try:
        result = filter_by_severity(security_scan(directory), min_severity)
    except SecurityScanUnavailable as exc:
        error_exit(f"security scan did not run: {exc}", json_mode=json_output, code=EXIT_ERROR)

    findings = result["findings"]
    total = result["count"]
    paged = findings[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        page = [{key: row[key] for key in selected} for row in paged] if selected else paged
        json_print(
            {
                **result,
                "findings": page,
                "items": page,
                "total": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
        return

    if total == 0:
        console.print(f"No security findings in {untrusted_text(directory)}.")
        return
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    by_severity = result["by_severity"]
    console.print(
        f"[bold]{total:,}[/] {plural(total, 'finding')} across "
        f"[bold]{result['files_scanned']:,}[/] {plural(result['files_scanned'], 'file')} "
        f"(high: {by_severity['high']}, medium: {by_severity['medium']}, "
        f"low: {by_severity['low']}):"
    )
    root = Path(str(result["root"]))
    table = TerminalTable()
    table.add_column("Severity", style="bold", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("CWE", no_wrap=True)
    table.add_column("File and line", no_wrap=True)
    table.add_column("Function", no_wrap=True)
    table.add_column("Snippet", overflow="fold")
    for finding in paged:
        severity = str(finding["severity"])
        file_display = rel_display_path(Path(str(finding["file"])), root)
        table.add_row(
            f"[{_SEVERITY_COLORS[severity]}]{severity}[/]",
            str(finding["rule"]),
            str(finding["cwe"]),
            untrusted_text(f"{file_display}:{finding['line']}"),
            untrusted_ident(finding["function"]),
            untrusted_text(finding["snippet"]),
        )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
