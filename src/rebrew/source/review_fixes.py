"""Review external C fixes and apply only after native verification."""

from __future__ import annotations

lazy import hashlib
lazy import json
lazy import os
lazy import subprocess
lazy import tempfile
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy import yaml

from rebrew.cli import EXPECTED_DIGEST_HELP
lazy from rebrew.c_syntax.parser import find_function_name_in_node, iter_c_nodes
lazy from rebrew.cli import console, error_exit, json_print, require_config
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.metadata.coordinated import coordinated_inputs
lazy from rebrew.source.c_rename import ParsedSource
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.source.rewrite_gate import (
    apply_verified_rewrite,
    reviewed_link_check,
    rewrite_diff,
)
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import counted, process_env_snapshot, run_process_group
lazy from rebrew.workspace.config import read_config, targets_table

app = typer.Typer(
    help="Review external fixes and require native verification to apply them.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source review-fixes fixes.yaml --dry-run --json",
)


def _source_path(root: Path, name: str, directory: Path | None = None) -> Path:
    path = (directory or root) / name
    resolved = path.resolve()
    if (
        not resolved.is_relative_to(root)
        or resolved != path
        or not is_folded_suffix(resolved, ".c")
        or not resolved.is_file()
    ):
        raise ValueError(f"expected an existing project-local C source: {name}")
    return resolved


def _tidy(root: Path, raw: bytes) -> dict[Path, tuple[bytes, bytes]]:
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid Clang-Tidy export: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("Diagnostics"), list):
        raise ValueError("Clang-Tidy export requires a Diagnostics list")
    edits: dict[Path, set[tuple[int, int, bytes]]] = {}
    for diagnostic in document["Diagnostics"]:
        if not isinstance(diagnostic, dict):
            raise ValueError("invalid Clang-Tidy diagnostic")
        notes = diagnostic.get("Notes", [])
        build_directory = diagnostic.get("BuildDirectory", "")
        if not isinstance(notes, list) or not isinstance(build_directory, str):
            raise ValueError("invalid Clang-Tidy Notes or BuildDirectory")
        # Clang-Tidy selects the first fix, with the main diagnostic first.
        messages = [diagnostic.get("DiagnosticMessage"), *notes]
        replacements: list[Any] = next(
            (
                item["Replacements"]
                for item in messages
                if isinstance(item, dict) and item.get("Replacements")
            ),
            [],
        )
        if not isinstance(replacements, list):
            raise ValueError("invalid Clang-Tidy Replacements list")
        directory = root / build_directory
        for item in replacements:
            try:
                path = _source_path(root, item["FilePath"], directory)
                offset, length = item["Offset"], item["Length"]
                replacement = item["ReplacementText"]
                if type(offset) is not int or type(length) is not int or min(offset, length) < 0:
                    raise ValueError("offset and length must be nonnegative integers")
                if not isinstance(replacement, str):
                    raise ValueError("replacement text must be a string")
            except (KeyError, TypeError) as exc:
                raise ValueError("invalid Clang-Tidy replacement") from exc
            edits.setdefault(path, set()).add(
                (offset, length, replacement.encode("utf-8", errors="surrogateescape"))
            )
    changes = {}
    for path, file_edits in sorted(edits.items()):
        original = path.read_bytes()
        parts: list[bytes] = []
        pos = 0
        prev_start = -1
        n_orig = len(original)
        for start, length, text in sorted(file_edits):
            if start < 0 or start == prev_start or start < pos or start + length > n_orig:
                raise ValueError(f"{path}: overlapping or out-of-range Clang-Tidy replacements")
            parts.append(original[pos:start])
            parts.append(text)
            prev_start = start
            pos = start + length
        parts.append(original[pos:])
        result = b"".join(parts)
        if original != result:
            changes[path] = original, result
    return changes


def _patch(root: Path, raw: bytes, strip: int) -> dict[Path, tuple[bytes, bytes]]:
    if not raw.strip():
        return {}
    # Let Git interpret paths and hunks. Its only writable work directory is temporary.
    with tempfile.TemporaryDirectory(prefix="rebrew-fixes-") as directory:
        stage = Path(directory).resolve()
        env = {
            key: val for key, val in process_env_snapshot().items() if not key.startswith("GIT_")
        }
        env["GIT_CEILING_DIRECTORIES"] = str(stage.parent)

        def git_apply(*args: str) -> bytes:
            result = run_process_group(
                ["git", "apply", f"-p{strip}", "--whitespace=nowarn", *args, "-"],
                cwd=stage,
                env=env,
                input=raw,
                capture_output=True,
                timeout=60,
            )
            if result.returncode:
                raise ValueError(
                    result.stderr.decode("utf-8", errors="replace").strip()
                    or "Git rejected the patch"
                )
            if not isinstance(result.stdout, bytes):
                raise ValueError("Git returned no patch data")
            return result.stdout

        if git_apply("--summary").strip():
            raise ValueError(
                "patch must only modify existing sources without changing paths or modes"
            )
        originals: dict[Path, bytes] = {}
        for entry in git_apply("--numstat", "-z").split(b"\0"):
            if not entry:
                continue
            added, removed, path_bytes = entry.split(b"\t", 2)
            if added == b"-" or removed == b"-":
                raise ValueError("binary patches are unsupported")
            path = _source_path(root, os.fsdecode(path_bytes))
            originals[path] = path.read_bytes()
            temp = stage / path.relative_to(root)
            temp.parent.mkdir(parents=True, exist_ok=True)
            temp.write_bytes(originals[path])
        git_apply()
        if {path for path in stage.rglob("*") if path.is_file() or path.is_symlink()} != {
            stage / path.relative_to(root) for path in originals
        }:
            raise ValueError("patch changed the set of files")
        return {
            path: (before, after)
            for path, before in sorted(originals.items())
            if before != (after := (stage / path.relative_to(root)).read_bytes())
        }


def _body_view(raw: bytes) -> tuple[list[tuple[str, bytes]], list[bytes], list[bytes]]:
    # Legacy cp1252/Shift-JIS bytes survive via surrogateescape round-trip;
    # a bare strict UTF-8 decode crashes on the first non-ASCII byte.
    parsed = ParsedSource.parse(raw.decode("utf-8", errors="surrogateescape"))
    if parsed.tree.root_node.has_error:
        raise ValueError("source contains a C syntax error")
    bodies = []
    outside = []
    static_data = []
    last = 0
    for node in iter_c_nodes(parsed.tree.root_node):
        ntype = node.type
        if ntype == "function_definition":
            body = node.child_by_field_name("body")
            declarator = node.child_by_field_name("declarator")
            name = (
                find_function_name_in_node(declarator, parsed.data)
                if declarator is not None
                else None
            )
            if body is None or not name or body.start_byte < last:
                raise ValueError("function bodies could not be isolated")
            outside.append(raw[last : body.start_byte])
            bodies.append((name, raw[body.start_byte : body.end_byte]))
            last = body.end_byte
        elif ntype == "string_literal":
            static_data.append(raw[node.start_byte : node.end_byte])
        elif ntype == "declaration":
            if any(
                child.type == "storage_class_specifier" and child.text == b"static"
                for child in node.named_children
            ):
                static_data.append(raw[node.start_byte : node.end_byte])
        elif ntype.startswith("preproc_"):
            # Line continuations belong to the directive before its controlled body.
            # Split on ``\n`` only: ``bytes.splitlines`` also breaks on
            # VT/FF/NEL bytes that can sit inside a directive comment.
            for line in raw[node.start_byte : node.end_byte].split(b"\n"):
                line = line.removesuffix(b"\r")
                static_data.append(line)
                if not line.endswith(b"\\"):
                    break
    return bodies, [*outside, raw[last:]], static_data


def _scope(
    configs: list[ProjectConfig], changes: dict[Path, tuple[bytes, bytes]]
) -> set[tuple[Path, str, str]]:
    functions = {}
    for path, (before, after) in changes.items():
        old, old_outside, old_data = _body_view(before)
        new, new_outside, new_data = _body_view(after)
        if old_outside != new_outside or old_data != new_data:
            raise ValueError(
                f"{path}: fixes must stay inside C function bodies and preserve source directives and static data"
            )
        functions[path] = {
            name
            for (name, old_body), (_, new_body) in zip(old, new, strict=True)
            if old_body != new_body
        }
    required: set[tuple[Path, str, str]] = set()
    for cfg in configs:
        roots = [cfg.reversed_dir]
        if cfg.shared_dir is not None:
            roots.append(cfg.shared_dir)
        resolved_roots = [root.resolve() for root in roots]
        sources = [
            path for path in changes if any(path.is_relative_to(root) for root in resolved_roots)
        ]
        if not sources:
            continue
        selected, _ = collect_target_sources(cfg, target_module(cfg), sources=sources)
        for source in set(selected).intersection(sources):
            required.update((source, cfg.target_name, name) for name in functions[source])
    if set(changes) != {path for path, _, _ in required}:
        raise ValueError("every modified C source needs a selected target and a changed function")
    return required


@app.callback(invoke_without_command=True)
def main(
    proposal: Path = typer.Argument(..., help="Clang-Tidy YAML or a unified patch"),
    strip: int = typer.Option(
        1, "--strip", min=0, help="Strip this many path components from a patch"
    ),
    link_check: Path | None = typer.Option(
        None, "--link-check", help="Run a project linked-image check during apply"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP, rich_help_panel="Output options"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Import a review proposal without running its external tool."""
    project = require_config(json_mode=json_output)
    root = project.root.resolve()
    try:
        proposal = proposal.resolve()
        raw = proposal.read_bytes()
        changes = (
            _tidy(root, raw)
            if is_folded_suffix(proposal, ".yaml", ".yml")
            else _patch(root, raw, strip)
        )
        configs = [
            load_config(root, target=name) for name in sorted(targets_table(read_config(root)))
        ]
        required = _scope(configs or [project], changes) if changes else set()
        linked = reviewed_link_check(root, link_check, True)
        files = [
            {
                "file": path.relative_to(root).as_posix(),
                "diff": rewrite_diff(
                    path,
                    root,
                    old.decode("utf-8", errors="surrogateescape"),
                    new.decode("utf-8", errors="surrogateescape"),
                ),
            }
            for path, (old, new) in sorted(changes.items())
        ]
        scope = sorted(
            (path.relative_to(root).as_posix(), target, function)
            for path, target, function in required
        )
        snapshot = coordinated_inputs(project.metadata_dir, sorted(changes), watched=[proposal])
        if snapshot[str(proposal)] != hashlib.sha256(raw).hexdigest() or any(
            snapshot[str(path)] != hashlib.sha256(before).hexdigest()
            for path, (before, _) in changes.items()
        ):
            raise ValueError("fix inputs changed while planning")
        plan = {
            "inputs": snapshot,
            "files": files,
            "scope": scope,
            "link_check": [str(linked[0]), linked[1]] if linked else None,
        }
        digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode("utf-8")).hexdigest()
        apply = expected_digest is not None and not dry_run
        if apply:
            if digest != expected_digest:
                raise ValueError("reviewed fix inputs changed")
            if changes:

                def validate() -> None:
                    if (
                        coordinated_inputs(
                            project.metadata_dir, sorted(changes), watched=[proposal]
                        )
                        != snapshot
                    ):
                        raise ValueError("reviewed fix inputs changed before publication")

                apply_verified_rewrite(
                    root,
                    project.metadata_dir,
                    changes,
                    sorted(changes),
                    required_functions=required,
                    link_check=linked,
                    watch={proposal},
                    validate=validate,
                )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(
            {
                "items": files,
                "total": len(files),
                "input_digest": digest,
                "applied": apply and bool(files),
                "scope": scope,
            }
        )
    else:
        for item in files:
            console.print(item["diff"], markup=False, highlight=False)
        console.print(counted(len(files), "file"))
        console.print(f"Input digest: {digest}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
