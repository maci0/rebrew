"""Verify and roll back a group of C source edits."""

from __future__ import annotations

lazy import json
lazy import os
lazy import subprocess
lazy import sys
lazy from collections.abc import Callable, Mapping
lazy from difflib import unified_diff
lazy from pathlib import Path
lazy from typing import Any

from rebrew.errors import RebrewError
lazy from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction
lazy from rebrew.utils import (
    argv_operand,
    file_bytes_equal,
    run_process_group,
    sha256_file,
    split_source_lines,
    truncate_text,
    try_parse_int,
)


class RewriteRejected(RebrewError, ValueError):
    """A failed verification whose published edits were rolled back."""


def reviewed_link_check(root: Path, path: Path | None, verify: bool) -> tuple[Path, str] | None:
    """Resolve an explicitly selected project executable and pin its bytes."""
    if path is None:
        return None
    if not verify:
        raise ValueError("--link-check requires --verify")
    script = (root / path).resolve()
    # Windows has no execute bit: os.access(..., X_OK) is always False there.
    # Gate on existence only; the run below surfaces a non-executable name.
    executable = os.name == "nt" or os.access(script, os.X_OK)
    if not script.is_relative_to(root.resolve()) or not script.is_file() or not executable:
        raise ValueError("--link-check requires an executable file inside the project")
    return script, sha256_file(script)


def rewrite_diff(path: Path, root: Path, before: str, after: str) -> str:
    """Render stable, project-relative unified diffs for review."""
    relative = path.relative_to(root).as_posix()
    lines = unified_diff(
        split_source_lines(before, keepends=True),
        split_source_lines(after, keepends=True),
        fromfile=f"a/{relative}",
        tofile=f"b/{relative}",
    )
    return "".join(
        line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in lines
    )


_MISSING_COMPARISON_STATUSES = frozenset(
    {"SKIPPED", "NOT_RUN", "EXTRACT_ERROR", "COMPILE_ERROR", "ERROR"}
)


def _measure(root: Path, sources: list[Path]) -> dict[tuple[Path, str, int], dict[str, Any]]:
    measurements = {}
    for source in sources:
        result = run_process_group(
            [
                # -P: the project cwd must not shadow the installed package.
                sys.executable,
                "-P",
                "-m",
                "rebrew.app.main",
                "test",
                argv_operand(source),
                "--no-promote",
                "--source-targets",
                "--object-evidence",
                "--json",
            ],
            cwd=root,
            capture_output=True,
            timeout=600,
        )
        if result.returncode not in (0, 1):
            raise ValueError(f"{source}: native verification failed (exit {result.returncode})")
        saw_comparison = False
        try:
            targets = json.loads(result.stdout)["targets"]
            if not isinstance(targets, dict):
                raise ValueError("target receipts are not an object")
            for target, report in targets.items():
                if not isinstance(report, dict):
                    raise ValueError("target receipt is not an object")
                if "skipped" in report:
                    # A skipped target measured nothing: baseline==candidate
                    # there would pass vacuously, so the run decides nothing
                    # for it. Refuse rather than let other targets' rows
                    # stand in for it (cf. saw_comparison below).
                    raise ValueError(f"target {target} skipped: {report['skipped']}")
                rows = report.get("results", [report])
                if not isinstance(rows, list) or not rows:
                    # Fewer result lines than cases: this target measured
                    # nothing. Other targets' rows must not stand in.
                    raise ValueError(f"target {target} returned no comparison results")
                for row in rows:
                    if row["status"] in _MISSING_COMPARISON_STATUSES or not isinstance(
                        row.get("object_evidence"), dict
                    ):
                        raise ValueError("missing comparison")
                    parsed_va = try_parse_int(row["va"], base=16)
                    if parsed_va is None or parsed_va < 0:
                        raise ValueError("missing comparison")
                    identity = source, target, parsed_va
                    if identity in measurements:
                        raise ValueError("duplicate comparison")
                    measurements[identity] = {
                        "symbol": row["symbol"],
                        "status": row["status"],
                        "size": row["size"],
                        "obj_size": row["obj_size"],
                        "match_count": row["match_count"],
                        "total": row["total"],
                        "reloc_count": row["reloc_count"],
                        "mismatches": row["mismatches"],
                        "object_evidence": row["object_evidence"],
                        "relocation_bindings": row.get("relocation_bindings"),
                    }
                    saw_comparison = True
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"{source}: invalid or incomplete native verification receipt"
            ) from exc
        # Track while ingesting: rescanning every prior source's measurements
        # after each unit was O(sources × functions).
        if not saw_comparison:
            raise ValueError(f"{source}: native verification returned no function comparisons")
    return measurements


def apply_verified_rewrite(
    root: Path,
    metadata_dir: Path,
    changes: Mapping[Path, tuple[bytes | None, bytes]],
    units: list[Path],
    *,
    validate: Callable[[], None] | None = None,
    link_check: tuple[Path, str] | None = None,
    required_functions: set[tuple[Path, str, str]] | None = None,
    watch: set[Path] | None = None,
) -> None:
    """Publish reviewed bytes only when all baseline object measurements agree."""
    if not units:
        raise ValueError("native verification requires affected translation units")
    paths = sorted(changes)
    watched = sorted((set(units) | (watch or set())) - changes.keys())
    if link_check is not None:
        watched.append(link_check[0])
    expected = coordinated_inputs(metadata_dir, paths, watched=watched)
    unchanged_inputs = coordinated_inputs(metadata_dir, [], watched=watched)

    def validate_after() -> None:
        if coordinated_inputs(metadata_dir, [], watched=watched) != unchanged_inputs:
            raise ValueError("read-only inputs changed during native verification")

    def measure() -> dict[tuple[Path, str, int], dict[str, Any]]:
        try:
            return _measure(root, units)
        except subprocess.TimeoutExpired as exc:
            raise ValueError("native verification timed out") from exc

    baseline = measure()
    if required_functions:
        from rebrew.source.c_rename import c_name_from_symbol

        measured = {
            (source, target, c_name_from_symbol(measurement["symbol"]))
            for (source, target, _va), measurement in baseline.items()
        }
        if missing := required_functions - measured:
            path, target, function = min(missing)
            raise ValueError(f"{path}: no native comparison for {target} function {function}")
    published = False
    try:
        with coordinated_transaction(
            metadata_dir,
            paths,
            expected_inputs=expected,
            watched=watched,
            validate=validate,
            validate_after=validate_after,
        ) as stage:
            for path in paths:
                before, after = changes[path]
                original = stage.get(path)
                if original is None:
                    if before is not None:
                        raise ValueError(f"{path}: source changed before verification")
                elif before is None or not file_bytes_equal(original, before):
                    raise ValueError(f"{path}: source changed before verification")
                stage.publish(path, after)
            published = True
            candidate = measure()
            if not all(stage.is_unchanged_publication(path) for path in paths):
                raise ValueError("source changed during native verification")
            if baseline.keys() != candidate.keys():
                raise ValueError("native verification target or function scope changed")
            for key, measurement in baseline.items():
                if candidate[key] != measurement:
                    path, target, va = key
                    raise ValueError(f"{path}: native verification changed for {target} 0x{va:x}")
            if link_check is not None:
                script, digest = link_check
                if sha256_file(script) != digest:
                    raise ValueError("linked-image check changed after preview")
                try:
                    result = run_process_group(
                        [str(script)],
                        cwd=root,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=900,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise ValueError("linked-image check timed out") from exc
                if result.returncode:
                    detail = (result.stderr or result.stdout).strip().splitlines()
                    suffix = f": {truncate_text(detail[-1], 300)}" if detail else ""
                    raise ValueError(
                        f"linked-image check failed (exit {result.returncode}){suffix}"
                    )
                if not all(stage.is_unchanged_publication(path) for path in paths):
                    raise ValueError("source changed during the linked-image check")
    except (OSError, ValueError) as exc:
        if published:
            restored = ", ".join(path.relative_to(root.resolve()).as_posix() for path in paths)
            raise RewriteRejected(f"{exc}. Restored {restored}") from exc
        raise
