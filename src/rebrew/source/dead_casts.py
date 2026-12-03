"""Review C casts under each configured Clang translation context."""

from __future__ import annotations

from dataclasses import dataclass
lazy import hashlib
lazy import itertools
lazy import json
lazy import shutil
lazy import subprocess
lazy import tempfile
lazy from contextlib import nullcontext
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    EXPECTED_DIGEST_HELP,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.compiler.compile import effective_compile_flags
lazy from rebrew.compiler.image_headers import ImageHeaders
lazy from rebrew.compiler.overrides import resolve_compile_overrides
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.metadata.functions import identity_file, load_metadata
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import atomic_write_bytes
lazy from rebrew.workspace import read_config, targets_table

app = typer.Typer(
    help="Review redundant C casts across configured targets.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source drop-dead-casts src/unit.c --dry-run --json",
)


@dataclass(frozen=True)
class Cast:
    """One plain source cast and the end of its type prefix."""

    start: int
    end: int
    operand: int
    removable: bool


def _type(node: dict[str, Any]) -> str:
    declared = node.get("type", {})
    return str(declared.get("desugaredQualType") or declared.get("qualType") or "")


def _removable(node: dict[str, Any], child: dict[str, Any]) -> bool:
    source, target = _type(child), _type(node)
    if not source or not target or target == "void" or "(" in source or "(" in target:
        return False
    kind = node.get("castKind")
    if kind == "NoOp":
        return source == target and "float" not in source and "double" not in source
    if kind in {
        "IntegralCast",
        "IntegralToBoolean",
        "FloatingCast",
        "FloatingToIntegral",
        "IntegralToFloating",
    }:
        return "*" not in source and "*" not in target
    return (
        kind == "BitCast"
        and source.endswith(" *")
        and target.endswith(" *")
        and "void *" in {source, target}
        and source.count("*") == target.count("*") == 1
    )


def _casts(ast: dict[str, Any], path: Path, raw: bytes) -> dict[tuple[int, int], Cast]:
    current_file = ""
    casts: dict[tuple[int, int], Cast] = {}

    def offset(location: dict[str, Any]) -> int | None:
        nonlocal current_file
        if "spellingLoc" in location or "expansionLoc" in location:
            for key in ("spellingLoc", "expansionLoc"):
                offset(location.get(key, {}))
            return None
        current_file = location.get("file", current_file)
        if current_file == str(path) and "includedFrom" not in location:
            return location.get("offset")
        return None

    def walk(node: dict[str, Any]) -> tuple[int | None, int | None]:
        start = end = None
        for key, value in node.items():
            if key == "loc":
                offset(value)
            elif key == "range":
                start = offset(value.get("begin", {}))
                location = value.get("end", {})
                last = offset(location)
                if last is not None:
                    end = last + location.get("tokLen", 0)
        children = node.get("inner", [])
        ranges = [walk(child) for child in children]
        if node.get("kind") == "CStyleCastExpr" and start is not None and end is not None:
            operand = ranges[0][0] if ranges else None
            removable = (
                operand is not None
                and 0 <= start < operand < end <= len(raw)
                and raw[start : start + 1] == b"("
                and b"/*" not in raw[start:operand]
                and b"//" not in raw[start:operand]
                and _removable(node, children[0])
            )
            casts[start, end] = Cast(start, end, operand or start, removable)
        return start, end

    walk(ast)
    return casts


_AST_LOCATIONS = {
    "id",
    "range",
    "loc",
    "typeAliasDeclId",
    "previousDecl",
    "parentDeclContextId",
    "referencedMemberDecl",
    "ownedTagDeclId",
}


def _semantic(value: Any) -> Any:
    """Keep typed AST operations while ignoring locations, declaration IDs and parentheses."""
    if isinstance(value, list):
        return [_semantic(item) for item in value]
    if not isinstance(value, dict):
        return value
    kind = value.get("kind")
    children = value.get("inner", [])
    if kind == "ParenExpr" and len(children) == 1:
        return _semantic(children[0])
    if kind in {"ImplicitCastExpr", "CStyleCastExpr"} and len(children) == 1:
        child = children[0]
        if value.get("castKind") == "NoOp" and _type(value) == _type(child):
            return _semantic(child)
        if kind == "ImplicitCastExpr" or _removable(value, child):
            return ("conversion", value.get("castKind"), _type(value), _semantic(child))
    return {
        key: _type(value) if key == "type" else _semantic(item)
        for key, item in value.items()
        if key not in _AST_LOCATIONS and key != "isPartOfExplicitCast"
    }


def _clang_ast(
    clang: str, root: Path, path: Path, flags: tuple[str, ...], overlay: Path | None = None
) -> dict[str, Any]:
    argv = [clang, "-fsyntax-only", "-Xclang", "-ast-dump=json", *flags]
    if overlay is not None:
        argv.extend(("-ivfsoverlay", str(overlay)))
    result = subprocess.run(
        [*argv, str(path)],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=90,
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip().splitlines()
        raise ValueError(detail[0] if detail else f"Clang failed for {path}")
    ast = json.loads(result.stdout)
    if not isinstance(ast, dict):
        raise ValueError(f"Clang returned no AST for {path}")
    return ast


def _shared_edits(observations: list[dict[tuple[int, int], Cast]]) -> list[Cast]:
    spans = set().union(*observations)
    edits = []
    for span in sorted(spans):
        present = [rows[span] for rows in observations if span in rows]
        if all(cast.removable and cast == present[0] for cast in present):
            edits.append(present[0])
    return edits


def _rewrite(raw: bytes, edits: list[Cast]) -> bytes:
    for cast in reversed(edits):
        prefix = raw[cast.start : cast.operand]
        spacing = bytes(char for char in prefix if char in (10, 13))
        if not spacing and cast.start and not raw[cast.start - 1 : cast.start].isspace():
            spacing = b" "
        raw = raw[: cast.start] + spacing + raw[cast.operand :]
    return raw


def _sdk_overlay(sdk: Path) -> Path:
    """Give Clang the case-insensitive header lookup of the original Windows SDK."""
    path = sdk.with_suffix(".vfs.json")
    if not path.exists():

        def directory(root: Path, name: str) -> dict[str, Any]:
            return {
                "type": "directory",
                "name": name,
                "contents": [
                    directory(child, child.name)
                    if child.is_dir()
                    else {
                        "type": "file",
                        "name": child.name,
                        "external-contents": str(child),
                    }
                    for child in sorted(root.iterdir())
                ],
            }

        path.write_text(
            json.dumps(
                {
                    "version": 0,
                    "case-sensitive": False,
                    "use-external-names": False,
                    "roots": [directory(sdk, str(sdk))],
                }
            ),
            encoding="utf-8",
        )
    return path


def _clang_flags(cfg: ProjectConfig, path: Path, cflags: str, sdk: Path | None) -> tuple[str, ...]:
    args = effective_compile_flags(cfg, None, cflags, path.parent)
    if cfg.binary_format != "pe" or cfg.arch not in {"x86_32", "x86_64"}:
        raise ValueError(f"{cfg.target_name}: cast review needs a Windows x86 compiler context")
    arch = "i686" if cfg.arch == "x86_32" else "x86_64"
    flags = [
        f"--target={arch}-pc-windows-msvc",
        "-fms-extensions",
        "-fms-compatibility",
        "-std=c89",
    ]
    if cfg.compiler_includes != Path():
        flags.extend(("-I", str(cfg.compiler_includes)))
    tokens = iter(args)
    for token in tokens:
        for prefix in ("FI", "I", "D", "U"):
            if not token.startswith(("/" + prefix, "-" + prefix)):
                continue
            value = token[1 + len(prefix) :] or next(tokens, "")
            if not value:
                raise ValueError(f"{cfg.target_name}: missing value for {token}")
            flags.extend(("-include" if prefix == "FI" else "-" + prefix, value))
            break
        else:
            if token in {"/J", "-J"}:
                flags.append("-funsigned-char")
    flags.extend(("-I", str(cfg.reversed_dir)))
    if sdk is not None:
        flags.extend(("-ivfsoverlay", str(_sdk_overlay(sdk)), "-isystem", str(sdk)))
    return tuple(flags)


def _plan(
    clang: str,
    root: Path,
    source: Path,
    configs: list[ProjectConfig],
    sdk_headers: ImageHeaders | None,
) -> tuple[bytes, bytes, list[Cast]]:
    raw = source.read_bytes()
    contexts = set()
    for cfg in configs:
        module = target_module(cfg)
        roots = [cfg.reversed_dir, *([cfg.shared_dir] if cfg.shared_dir is not None else [])]
        selected = [source] if any(source.is_relative_to(path.resolve()) for path in roots) else []
        files, _ = collect_target_sources(cfg, module, sources=selected)
        if source not in {file.resolve() for file in files}:
            continue
        rel = identity_file(source, cfg.metadata_dir)
        rows = [
            row
            for (owner, _), row in load_metadata(cfg.metadata_dir, deepcopy=False).items()
            if owner == module and row.get("file") == rel
        ]
        overrides = {
            resolve_compile_overrides(
                cfg, source.parent, row.get("toolchain"), row.get("cflags"), module
            )
            for row in rows
        } or {resolve_compile_overrides(cfg, source.parent, None, None, module)}
        for toolchain, cflags in overrides:
            profile = toolchain or cfg.compiler_profile
            if not profile.startswith(("msvc-", "mingw-", "clang-")):
                raise ValueError(f"{cfg.target_name}: unsupported Clang comparison for {toolchain}")
            sdk = sdk_headers.get(profile) if sdk_headers is not None else None
            contexts.add(_clang_flags(cfg, source, cflags, sdk))
    if not contexts:
        raise ValueError(f"no configured target selects {source}")
    original = {flags: _clang_ast(clang, root, source, flags) for flags in sorted(contexts)}
    edits = _shared_edits([_casts(ast, source, raw) for ast in original.values()])
    # The outer cast's prefix can reach into an inner cast through parentheses.
    if any(left.operand > right.start for left, right in itertools.pairwise(edits)):
        raise ValueError(f"{source}: overlapping cast prefixes need review")
    if edits:
        with tempfile.TemporaryDirectory(prefix="rebrew-casts-") as temp:
            staging = Path(temp)
            contents = staging / "candidate.c"
            overlay = staging / "overlay.json"
            overlay.write_text(
                json.dumps(
                    {
                        "version": 0,
                        "use-external-names": False,
                        "roots": [
                            {
                                "type": "file",
                                "name": str(source),
                                "external-contents": str(contents),
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            baseline = {flags: _semantic(ast) for flags, ast in original.items()}

            def unchanged(selected: list[Cast]) -> bool:
                contents.write_bytes(_rewrite(raw, selected))
                try:
                    return all(
                        typed == _semantic(_clang_ast(clang, root, source, flags, overlay))
                        for flags, typed in baseline.items()
                    )
                except ValueError:
                    return False

            if not unchanged(edits):
                accepted: list[Cast] = []
                for edit in edits:
                    if unchanged([*accepted, edit]):
                        accepted.append(edit)
                edits = accepted
    return raw, _rewrite(raw, edits), edits


@app.callback(invoke_without_command=True)
def main(
    source: Path = typer.Argument(..., help="Project-local C translation unit"),
    check: bool = typer.Option(False, "--check", help="Exit 1 when redundant casts are found"),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Read SDK headers from the local compiler images"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Remove casts whose conversions are unchanged in every selected C context."""
    project = require_config(json_mode=json_output)
    try:
        source = source.resolve()
        if not source.is_relative_to(project.root.resolve()) or source.suffix.lower() != ".c":
            raise ValueError("select a project-local .c file")
        clang = shutil.which("clang")
        if not clang:
            raise ValueError("Clang is required to review redundant casts")
        configs = [
            load_config(project.root, target=name)
            for name in targets_table(read_config(project.root))
        ]
        if not configs:
            configs = [project]
        with ImageHeaders() if image_headers else nullcontext() as headers:
            raw, candidate, edits = _plan(clang, project.root, source, configs, headers)
            ids = json.dumps(headers.image_ids(), sort_keys=True).encode() if headers else b""
            digest = hashlib.sha256(raw + b"\0" + candidate + b"\0" + ids).hexdigest()
            if expected_digest is not None and not (dry_run or check):
                if expected_digest != digest or source.read_bytes() != raw:
                    raise ValueError("cast review input or candidate changed")
                if headers is not None:
                    headers.verify()
                if edits:
                    atomic_write_bytes(source, candidate, mode=source.stat().st_mode & 0o777)
        items = [
            {"line": raw.count(b"\n", 0, cast.start) + 1, "offset": cast.start} for cast in edits
        ]
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print({"items": items, "total": len(items), "input_digest": digest})
    else:
        console.print(f"{source}: {len(items)} redundant casts. Input digest {digest}")
    if check and items:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)
