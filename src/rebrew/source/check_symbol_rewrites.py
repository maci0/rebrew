"""Check that new source-level symbol uses survive preprocessing and compilation."""

from __future__ import annotations

lazy import json
lazy import subprocess
lazy import sys
lazy import tempfile
lazy from collections import Counter, defaultdict
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    TargetOption,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
)
lazy from rebrew.c_syntax.parser import (
    find_function_name_in_node,
    iter_c_nodes,
    mask_msvc_syntax,
    node_text,
    parse_c_source,
)
lazy from rebrew.compiler.compile import compile_to_obj, preprocess_source
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.formats.binary_loader import lief
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.metadata.data import load_data_metadata
lazy from rebrew.metadata.functions import identity_file, load_metadata
lazy from rebrew.source.discovery import fold_suffix as _fold_suffix
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import (
    argv_operand,
    console,
    counted,
    git_text,
    read_source_text,
    resolved_path,
    run_process_group,
    safe_shlex_split,
    split_source_lines,
    truncate_text,
)
lazy from rebrew.workspace import read_config, targets_table

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class _AuditCompileError(ValueError):
    """Compilation rejected the source before its relocations could be checked."""


def _name(symbol: str) -> str:
    """Normalize a conventional x86 C or import-library COFF symbol."""
    return symbol.removeprefix("__imp_").removeprefix("_").removeprefix("@").split("@", 1)[0]


def _identifier_counts(text: str) -> dict[str, Counter[str]]:
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    result: dict[str, Counter[str]] = {}
    for node in iter_c_nodes(tree.root_node):
        if node.type != "function_definition":
            continue
        signature = node.child_by_field_name("declarator")
        body = node.child_by_field_name("body")
        if signature is None or body is None:
            raise ValueError("incomplete function definition")
        function = find_function_name_in_node(signature, raw)
        if not function or function in result or body.has_error:
            raise ValueError("ambiguous or incomplete function definition")
        result[function] = Counter(
            node_text(token, raw) for token in iter_c_nodes(body) if token.type == "identifier"
        )
    return result


def _coff_references(path: Path) -> dict[str, tuple[Counter[str], Counter[str]]]:
    loaded = load_coff(path.read_bytes())
    if loaded is None:
        raise ValueError(f"could not read COFF object {path}")
    obj, symbols, names = loaded
    by_section: dict[int, list[tuple[int, str]]] = defaultdict(list)
    relocation_names = {}
    index = 0
    for symbol, name in zip(symbols, names, strict=True):
        relocation_names[index] = name
        index += 1 + len(symbol.auxiliary_symbols)
        if symbol.is_function and symbol.section_idx > 0 and name:
            by_section[symbol.section_idx].append((symbol.value, _name(name)))
    external_class = lief.COFF.Symbol.STORAGE_CLASS.EXTERNAL
    result = {}
    for index, section in enumerate(obj.sections, 1):
        starts = sorted(by_section[index])
        if not starts:
            continue
        relocations = sorted(section.relocations, key=lambda r: r.address)
        rel_idx = 0
        n_relocs = len(relocations)
        for (start, function), (end, _) in zip(
            starts, [*starts[1:], (section.size, "")], strict=False
        ):
            if function in result:
                raise ValueError(f"ambiguous COFF function {function}")
            external: Counter[str] = Counter()
            private: Counter[str] = Counter()
            while rel_idx < n_relocs and relocations[rel_idx].address < start:
                rel_idx += 1
            scan = rel_idx
            while scan < n_relocs and relocations[scan].address < end:
                reloc = relocations[scan]
                scan += 1
                relocated = reloc.symbol
                target_name = relocation_names.get(reloc.symbol_idx)
                if relocated is None or not target_name:
                    raise ValueError(f"unresolved COFF relocation in {function}")
                counts = external if relocated.storage_class == external_class else private
                counts[_name(target_name)] += 1
            rel_idx = scan
            result[function] = external, private
    return result


def check_reference_counts(added: int, before: int, external: int, private: int) -> str | None:
    """Explain when added source uses lack an equal gain in external references."""
    if private:
        return "new use resolves to a private COFF symbol"
    if external - before < added:
        return f"{added} added uses gained only {external - before} external relocations"
    return None


def _build_view(
    cfg: ProjectConfig, path: Path, work: Path, rows: dict[str, dict[str, Any]]
) -> tuple[
    dict[str, Counter[str]], dict[str, Counter[str]], dict[str, tuple[Counter[str], Counter[str]]]
]:
    module = target_module(cfg) or ""
    contexts = {
        resolve_compile_overrides_cached(
            cfg, path.parent, row.get("toolchain"), row.get("cflags"), module
        )
        for row in rows.values()
    } or {resolve_compile_overrides_cached(cfg, path.parent, None, None, module)}
    if len(contexts) != 1:
        raise ValueError("file has multiple compiler contexts")
    toolchain, flags = contexts.pop()
    lines: list[int] = []
    expanded = preprocess_source(cfg, path, flags, toolchain=toolchain, source_lines=lines)
    active = set(lines)
    text, _ = read_source_text(path)
    raw = "".join(
        line if number in active else "\n"
        for number, line in enumerate(split_source_lines(text, keepends=True), 1)
    )
    work.mkdir()
    obj, detail = compile_to_obj(
        cfg, path, safe_shlex_split(flags), work, obj_name="rewrite.obj", toolchain=toolchain
    )
    if not obj:
        raise _AuditCompileError(f"compilation failed: {detail}")
    return _identifier_counts(expanded), _identifier_counts(raw), _coff_references(Path(obj))


def _native_bindings(cfg: ProjectConfig, path: Path) -> dict[str, list[dict[str, Any]]]:
    run = run_process_group(
        [
            # -P: the project cwd must not shadow the installed package.
            sys.executable,
            "-P",
            "-m",
            "rebrew.app.main",
            "test",
            "--target",
            cfg.target_name,
            "--no-promote",
            "--json",
            argv_operand(path),
        ],
        cwd=cfg.root,
        timeout=600,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if run.returncode not in (0, 1):
        raise ValueError(
            f"native comparison exited {run.returncode}: {truncate_text(run.stderr.strip(), 300)}"
        )
    payload = json.loads(run.stdout)
    if not isinstance(payload, dict):
        raise ValueError("native comparison returned no result rows")
    rows = payload.get("results")
    if rows is None:
        rows = [payload]
    if not isinstance(rows, list) or not rows:
        raise ValueError("native comparison returned no result rows")
    bindings: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("native comparison returned a malformed result row")
        key = _name(row.get("symbol") or "")
        if not key:
            raise ValueError("native comparison result row has no symbol")
        if key in bindings:
            # Collapsing duplicates silently drops a case: fewer bindings
            # than result lines must not read as complete evidence.
            raise ValueError(f"native comparison returned duplicate rows for {key}")
        bindings[key] = row.get("relocation_bindings") or []
    return bindings


def _rows(cfg: ProjectConfig) -> dict[str, dict[str, dict[str, Any]]]:
    module = target_module(cfg)
    out: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for (row_module, _), row in load_metadata(cfg.metadata_dir, deepcopy=False, slim=True).items():
        if row_module == module and (file := row.get("file")) and (name := row.get("name")):
            out[file][name] = row
    return out


def _audit_file(
    current: ProjectConfig,
    base: ProjectConfig,
    relative: Path,
    work: Path,
    names: set[str],
    current_rows: dict[str, dict[str, Any]],
    base_rows: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    def row(state: str, detail: str, function: str = "", symbol: str = "") -> dict[str, str]:
        return {
            "file": relative.as_posix(),
            "target": current.target_name,
            "function": function,
            "symbol": symbol,
            "state": state,
            "detail": detail,
        }

    path, old_path = current.root / relative, base.root / relative
    if not path.is_file():
        return [row("unvalidated", "source is absent from the current tree")]
    file_key = identity_file(path, current.metadata_dir)
    old_key = identity_file(old_path, base.metadata_dir)
    bound = current_rows.get(file_key, {})
    if old_path.is_file():
        try:
            old, raw_old, old_objects = _build_view(
                base, old_path, work / "old", base_rows.get(old_key, {})
            )
        except ValueError as exc:
            return [row("unvalidated", f"baseline: {exc}")]
    else:
        old, raw_old, old_objects = {}, {}, {}
    try:
        new, raw_new, new_objects = _build_view(current, path, work / "new", bound)
    except _AuditCompileError as exc:
        return [row("failed", str(exc))]
    except ValueError as exc:
        return [row("unvalidated", str(exc))]
    results = []
    native = None
    for function in sorted(new.keys() | raw_new.keys()):
        expanded = new.get(function, Counter()) - old.get(function, Counter())
        unexpanded = raw_new.get(function, Counter()) - raw_old.get(function, Counter())
        for symbol in sorted((expanded.keys() | unexpanded.keys()) - {function}):
            if symbol not in names and not (
                symbol.startswith("g_") and len(symbol) > 2 and _HEX_DIGITS.issuperset(symbol[2:])
            ):
                continue
            if expanded[symbol] < unexpanded[symbol]:
                results.append(
                    row(
                        "unvalidated", "a new use disappears during preprocessing", function, symbol
                    )
                )
                continue
            if function not in new_objects:
                results.append(
                    row("unvalidated", "no matching function in the COFF object", function, symbol)
                )
                continue
            external, private = new_objects[function]
            old_external, _ = old_objects.get(function, (Counter(), Counter()))
            failure = check_reference_counts(
                expanded[symbol], old_external[symbol], external[symbol], private[symbol]
            )
            if failure is not None:
                results.append(row("failed", failure, function, symbol))
                continue
            if function not in bound:
                results.append(
                    row("unvalidated", "no native binding in this target", function, symbol)
                )
                continue
            if native is None:
                try:
                    native = _native_bindings(current, path)
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    return [*results, row("unvalidated", f"native comparison: {exc}")]
            object_name = _name(bound[function].get("symbol") or function)
            states = {
                binding.get("status")
                for binding in native.get(object_name, [])
                if _name(binding.get("symbol") or "") == symbol
            }
            if "CONFLICT" in states:
                results.append(
                    row("failed", "relocation conflicts with the native operand", function, symbol)
                )
            elif states == {"VALIDATED"}:
                results.append(
                    row(
                        "validated",
                        "external relocation agrees with native evidence",
                        function,
                        symbol,
                    )
                )
            else:
                results.append(
                    row("unvalidated", "no complete native relocation evidence", function, symbol)
                )
    return results


def _string_suffix_folded(name: str, *suffixes: str) -> bool:
    """True when *name*'s basename suffix folds to one of *suffixes*."""
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    dot = base.rfind(".")
    return dot >= 0 and _fold_suffix(base[dot:]) in suffixes


def main(
    base: str = typer.Option("HEAD", "--base", help="Git revision to compile and compare"),
    files: list[Path] | None = typer.Option(None, "--file", help="C source to check (repeatable)"),
    allow_unvalidated: bool = typer.Option(
        False,
        "--allow-unvalidated",
        help="Exit successfully with review items if there are no failures",
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum findings to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many findings before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Check new symbol uses against an actual base and current compile for each target."""
    selected = select_output_fields(
        fields, ("file", "state", "detail", "symbol", "target"), json_mode=json_output
    )
    project = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    root = project.root
    try:
        if Path(git_text(root, "rev-parse", "--show-toplevel").strip()).resolve() != root.resolve():
            raise ValueError("symbol rewrite checks require the project at the Git worktree root")
        try:
            revision = git_text(
                root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"
            ).strip()
        except ValueError as exc:
            raise ValueError(f"no commit {base} in {root}: {exc}; pass --base REVISION") from exc
        changed = set(git_text(root, "diff", "--name-only", "-z", revision, "--").split("\0"))
        changed.update(
            git_text(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0")
        )
        paths = sorted(
            {path.resolve().relative_to(root) for path in files}
            if files
            else {Path(name) for name in changed if _string_suffix_folded(name, ".c")}
        )
        items = [
            {
                "file": name,
                "state": "unvalidated",
                "detail": "header changed; review its translation units",
            }
            for name in sorted(changed)
            if _string_suffix_folded(name, ".h", ".inc")
        ]
        if any(
            not is_folded_suffix(path, ".c") or not (root / path).resolve().is_relative_to(root)
            for path in paths
        ):
            raise ValueError("select project-local .c files")
        names = {
            row["name"]
            for contents in (
                load_metadata(project.metadata_dir, deepcopy=False, slim=True),
                load_data_metadata(project.metadata_dir, deepcopy=False),
            )
            for row in contents.values()
            if row.get("name")
        }
        targets = [project.target_name] if target else sorted(targets_table(read_config(root)))
        seen = set()
        if paths:
            scratch = root / ".rebrew"
            scratch.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="rewrite-", dir=scratch) as directory:
                work = Path(directory)
                base_root = work / "base"
                git_text(root, "worktree", "add", "--detach", "--quiet", str(base_root), revision)
                try:
                    for index, target_name in enumerate(targets):
                        cfg = load_config(root, target=target_name)
                        own, _ = collect_target_sources(cfg, target_module(cfg) or "")
                        owned = {resolved_path(path) for path in own}
                        selected = [path for path in paths if resolved_path(root / path) in owned]
                        if not selected:
                            continue
                        seen.update(selected)
                        try:
                            previous = load_config(base_root, target=target_name)
                        except ValueError as exc:
                            items.extend(
                                {
                                    "file": path.as_posix(),
                                    "target": target_name,
                                    "state": "unvalidated",
                                    "detail": f"baseline configuration: {exc}",
                                }
                                for path in selected
                            )
                            continue
                        current_rows, base_rows = _rows(cfg), _rows(previous)
                        for number, relative in enumerate(selected):
                            unit = work / f"{index}-{number}"
                            unit.mkdir()
                            items.extend(
                                _audit_file(
                                    cfg, previous, relative, unit, names, current_rows, base_rows
                                )
                            )
                finally:
                    git_text(root, "worktree", "remove", "--force", str(base_root))
        items.extend(
            {
                "file": path.as_posix(),
                "state": "unvalidated",
                "detail": "no selected target compiles this file",
            }
            for path in paths
            if path not in seen
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    # --offset/--limit page the listing only; exit status still covers every finding.
    total = len(items)
    paged = items[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        json_print(
            {
                "items": (
                    [{key: row[key] for key in selected if key in row} for row in paged]
                    if selected
                    else paged
                ),
                "total": total,
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
    else:
        print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
        for item in paged:
            parts = (item["state"], item["file"], item.get("symbol"), item["detail"])
            console.print(" ".join(str(part) for part in parts if part), markup=False)
        console.print(counted(total, "finding"))
    if any(
        item["state"] == "failed" or (item["state"] == "unvalidated" and not allow_unvalidated)
        for item in items
    ):
        raise typer.Exit(EXIT_MISMATCH)
