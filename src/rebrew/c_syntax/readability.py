"""Evidenced readability findings on changed C source lines (library).

The CLI presentation lives in ``rebrew.source.readability_cli``; this module
only computes the report so library callers never import a command.
"""

from __future__ import annotations

lazy import bisect
lazy import re
lazy from collections import Counter
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.c_syntax.parser import pointer_cast_literals
lazy from rebrew.c_syntax.symbolize import missing_relocations
lazy from rebrew.config import ProjectConfig
lazy from rebrew.source.contracts import audit_contracts
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import git_text, resolved_path

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
#: ``diff --git a/<path> b/<path>`` header; path may contain spaces (backtracking).
_DIFF_GIT_RE = re.compile(r"^diff --git a/(.*) b/(.*)$", re.MULTILINE)
#: Cap pathspecs per ``git diff`` so a large dirty tree stays under ARG_MAX.
_DIFF_PATH_CHUNK = 256


def _added_lines_by_path(patch: str) -> dict[str, set[int]]:
    """Map each ``b/`` path in a unified diff to its added line numbers."""
    by_path: dict[str, set[int]] = {}
    if not patch:
        return by_path
    # Split on headers without a lookbehind: the first chunk may already start
    # with ``diff --git``, and later chunks lose that prefix from the split.
    parts = patch.split("\ndiff --git ")
    for index, part in enumerate(parts):
        block = part if index == 0 else f"diff --git {part}"
        header, _, body = block.partition("\n")
        match = _DIFF_GIT_RE.match(header)
        if match is None:
            continue
        name = match.group(2)
        lines = by_path.setdefault(name, set())
        for start, count in _HUNK_RE.findall(body):
            first = int(start)
            lines.update(range(first, first + int(count or "1")))
    return by_path


def changed_lines(root: Path, base: str) -> dict[Path, set[int] | None]:
    """Map changed source files to added line numbers, or all lines for new files."""
    if resolved_path(Path(git_text(root, "rev-parse", "--show-toplevel").strip())) != root:
        raise ValueError("readability checks require the project at its Git worktree root")
    revision = git_text(
        root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"
    ).strip()
    changed = set(
        git_text(root, "diff", "--name-only", "--no-renames", "-z", revision, "--").split("\0")
    )
    untracked = set(git_text(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0"))
    result: dict[Path, set[int] | None] = {}
    tracked: list[str] = []
    for name in sorted(changed | untracked):
        if not name:
            continue
        path = root / name
        if not is_folded_suffix(path, ".c") or not path.is_file() or resolved_path(path) != path:
            continue
        if name in untracked:
            result[path] = None
            continue
        tracked.append(name)
    # One ``git diff`` per chunk of tracked files: a process per file was an
    # N+1 on the dirty tree (each spawn re-reads the index and packs).
    added: dict[str, set[int]] = {}
    for start in range(0, len(tracked), _DIFF_PATH_CHUNK):
        chunk = tracked[start : start + _DIFF_PATH_CHUNK]
        patch = git_text(
            root,
            "diff",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=0",
            revision,
            "--",
            *chunk,
        )
        added.update(_added_lines_by_path(patch))
    for name in tracked:
        if name in added:
            lines = added[name]
        else:
            # Quoted or unusual ``diff --git`` headers can miss the batch map;
            # fall back once so those paths keep the prior per-file behavior.
            patch = git_text(
                root,
                "diff",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                revision,
                "--",
                name,
            )
            lines = set()
            for hunk_start, count in _HUNK_RE.findall(patch):
                first = int(hunk_start)
                lines.update(range(first, first + int(count or "1")))
        if lines:
            result[root / name] = lines
    return result


def findings(
    configs: list[ProjectConfig],
    lines: dict[Path, set[int] | None],
    *,
    image_headers: bool,
) -> dict[str, Any]:
    """Report contract findings that hold on every changed line, in every target.

    *lines* maps each changed file to its changed line numbers, or ``None``
    to select every line (see :func:`changed_lines`). A duplicate
    declaration is reported only when the same (line, name, header) appears
    in every selecting target's :func:`audit_contracts` report. A raw
    address is reported only when it occurs once in its function and every
    selecting target's relocation report maps it to the same spelling; a
    disagreement suppresses the finding, because the report cannot name one
    expression. Files or targets whose selected lines cannot be audited are
    listed under ``unavailable`` with the reason, not silently dropped.

    Returns ``{"items": [...], "total": len(items), "unavailable": [...],
    "pairs": N, "complete": bool}``. ``pairs`` counts the file and target pairs
    under review and ``complete`` is false when any evidence is unavailable, so
    ``total == 0`` with ``complete == False`` is not a clean result.
    Each item carries
    ``kind`` (``duplicate-declaration`` or ``raw-address``), ``file``, and
    ``line``, plus ``name``/``header`` for a duplicate or
    ``value``/``expression`` for a raw address. *configs* must be non-empty;
    the first config's root resolves relative ``file`` paths.
    """
    assert configs, "findings requires at least one config (its root resolves file paths)"
    reports = (
        {
            cfg.target_name: audit_contracts(
                cfg, selected_sources=set(lines), use_image_headers=image_headers
            )
            for cfg in configs
        }
        if lines
        else {}
    )
    # Context sets once per target: each changed file used to scan the full
    # unknown list linearly.
    unknown_contexts = {
        name: {item["context"] for item in report["unknown"]} for name, report in reports.items()
    }
    # Source units as sets once per target: the membership test below used
    # to scan the full source_units list per changed file and target.
    source_unit_sets = {name: set(report["source_units"]) for name, report in reports.items()}
    # Duplicate rows by source once: each changed file used to scan the full
    # header_duplicates list for ``row["source"] == file``.
    duplicates_by_source: dict[str, dict[str, list[tuple[Any, ...]]]] = {}
    for name, report in reports.items():
        by_source: dict[str, list[tuple[Any, ...]]] = {}
        for row in report["header_duplicates"]:
            by_source.setdefault(row["source"], []).append(
                (row["line"], row["name"], row["header"])
            )
        duplicates_by_source[name] = by_source
    root = resolved_path(configs[0].root)
    items = []
    unavailable = []
    # One map+PE load per build for the whole dirty set: each file used to
    # re-read the same link map and both images inside missing_relocations.
    image_cache: dict[tuple[str, str, bool], Any] = {}
    pairs = 0
    for path, selected in lines.items():
        file = str(path)
        targets = [cfg for cfg in configs if file in source_unit_sets[cfg.target_name]]
        pairs += max(1, len(targets))
        if not targets:
            unavailable.append(
                {
                    "file": path.relative_to(root).as_posix(),
                    "reason": "no target selects the source",
                }
            )
            continue
        relative = path.relative_to(root).as_posix()
        duplicates = [
            {
                triple
                for triple in duplicates_by_source[cfg.target_name].get(file, ())
                if selected is None or triple[0] in selected
            }
            for cfg in targets
        ]
        for line, name, header in sorted(set.intersection(*duplicates)):
            items.append(
                {
                    "file": relative,
                    "line": line,
                    "kind": "duplicate-declaration",
                    "name": name,
                    "header": header,
                }
            )
        raw = path.read_bytes()
        sites = pointer_cast_literals(raw.decode("utf-8", errors="surrogateescape"))
        casts = []
        if sites:
            counts = Counter((site.function, site.value) for site in sites)
            # One newline-offset scan serves every site; per-site prefix recounts
            # cost O(file x sites).
            newline_offsets: list[int] = []
            _pos = raw.find(b"\n")
            while _pos >= 0:
                newline_offsets.append(_pos)
                _pos = raw.find(b"\n", _pos + 1)
            bisect_left = bisect.bisect_left
            for site in sites:
                line = bisect_left(newline_offsets, site.start) + 1
                if counts[site.function, site.value] == 1 and (
                    selected is None or line in selected
                ):
                    casts.append((site, line))
        for cfg in targets:
            if file in unknown_contexts[cfg.target_name]:
                unavailable.append(
                    {
                        "file": relative,
                        "target": cfg.target_name,
                        "reason": "declaration context is incomplete",
                    }
                )
        if not casts:
            continue
        evidence = []
        for cfg in targets:
            built = cfg.raw_link
            if built is None or not built.is_file() or not built.with_suffix(".map").is_file():
                unavailable.append(
                    {
                        "file": relative,
                        "target": cfg.target_name,
                        "reason": "raw link or map is missing",
                    }
                )
                continue
            try:
                report = missing_relocations(
                    cfg,
                    path,
                    built,
                    built.with_suffix(".map"),
                    unique=True,
                    image_cache=image_cache,
                )
            except (OSError, ValueError, NotImplementedError) as exc:
                unavailable.append(
                    {"file": relative, "target": cfg.target_name, "reason": str(exc)}
                )
                continue
            evidence.append(report.targets)
        if len(evidence) != len(targets):
            continue
        for site, line in casts:
            expressions = {mapping.get(site.function, {}).get(site.value) for mapping in evidence}
            if None not in expressions and len(expressions) == 1:
                items.append(
                    {
                        "file": relative,
                        "line": line,
                        "kind": "raw-address",
                        "value": f"0x{site.value:x}",
                        "expression": next(iter(expressions)),
                    }
                )
    return {
        "items": items,
        "total": len(items),
        "unavailable": unavailable,
        "pairs": pairs,
        "complete": not unavailable,
    }
