"""Audit Rebrew project configurations, toolchains, inventories, and sources.

Scan the immediate children of the supplied root for rebrew-project.toml.
The rebrew repository itself is skipped.
"""

from __future__ import annotations

import sys
from pathlib import Path
lazy import argparse
lazy import logging
lazy import os
lazy import tomllib
lazy import warnings
lazy from collections import Counter
lazy from typing import Any, override

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

lazy from rebrew.catalog.loaders import load_function_structure
lazy from rebrew.compiler.compile import resolve_cl_command
lazy from rebrew.compiler.toolchain import TOOLCHAINS
lazy from rebrew.config import (
    FUNCTION_STRUCTURE_JSON,
    REBREW_PROJECTS_ROOT_ENV,
    ConfigError,
    env_dir_path,
    load_config,
)
lazy from rebrew.metadata.bindings import read_source_bindings
lazy from rebrew.metadata.data import load_data_metadata
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.workspace.status import KNOWN_STATUSES


def _default_root() -> Path:
    """Default projects root from REBREW_PROJECTS_ROOT or the repo parent.

    A whitespace-only value is "unset": ``Path(" ")`` would otherwise audit
    a directory named after a space, silently.  Read per call, not at import,
    so the audit sees the environment it runs under.
    """
    env = os.environ.get(REBREW_PROJECTS_ROOT_ENV, "").strip()
    if not env:
        return Path(__file__).resolve().parents[2]
    try:
        root = env_dir_path(REBREW_PROJECTS_ROOT_ENV, env)
    except ConfigError as exc:
        raise SystemExit(f"audit_projects: {exc}") from exc
    assert root is not None  # a non-empty value never resolves to None
    return root


def check_functions_txt(ft: Path) -> list[str]:
    """Validate the discovery inventory (function_structure.json).

    Uses the same loader rebrew itself uses — corrupt files warn, and an
    empty inventory counts as a problem.
    """

    out: list[str] = []
    try:
        funcs = load_function_structure(ft)
    except ValueError as exc:
        return [f"corrupt inventory: {exc}"]
    except OSError as exc:
        return [f"cannot read: {exc}"]
    if not funcs:
        out.append("no functions parsed from a non-empty file")
    return out


def check_metadata(
    meta: Path, entries: dict[tuple[str, int], dict[str, Any]] | None = None
) -> list[str]:
    """Validate function-store rows; reuse *entries* when the caller already loaded them."""
    issues = []
    try:
        loaded = entries if entries is not None else load_metadata(meta.parent)
    except Exception as e:  # toml syntax / schema
        return [f"load_metadata failed: {e}"]
    for key, v in loaded.items():
        status = v.get("status")
        if status is not None and status not in KNOWN_STATUSES:
            issues.append(f"{key}: unknown status {status!r}")
        for field, typ in (("size", int), ("va", int)):
            if field in v and not isinstance(v[field], typ):
                issues.append(f"{key}.{field}: {type(v[field]).__name__}")
    return issues


def check_data_metadata(
    meta: Path, entries: dict[tuple[str, int], dict[str, Any]] | None = None
) -> list[str]:
    """Validate the data store loads; reuse *entries* when already loaded."""
    if entries is not None:
        return []
    try:
        load_data_metadata(meta.parent)
    except Exception as e:
        return [f"load_data_metadata failed: {e}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=None,
        help="Projects root to audit (default: REBREW_PROJECTS_ROOT or the repo parent)",
    )
    root = parser.parse_args(argv).root or _default_root()
    total_issues: Counter[str] = Counter()
    logger = logging.getLogger("rebrew")
    logger.setLevel(logging.WARNING)
    buf: list[str] = []

    class _Buf(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            buf.append(f"log: {record.getMessage()}")

    handler = _Buf()
    logger.addHandler(handler)
    try:
        tomls = sorted(root.glob("*/rebrew-project.toml"))
        print(f"Auditing {len(tomls)} projects\n")
        for toml in tomls:
            proj = toml.parent
            if proj.name == "rebrew":
                continue
            issues: list[str] = []
            try:
                raw = tomllib.loads(toml.read_text(encoding="utf-8"))
            except Exception as e:
                print(f"== {proj.name}: TOML PARSE FAILED: {e}")
                total_issues["toml_parse"] += 1
                continue
            targets = list(raw.get("targets", {}).keys())
            if not targets:
                issues.append("no [targets] section")

            for t in targets:
                buf.clear()
                with warnings.catch_warnings(record=True) as wlist:
                    warnings.simplefilter("always")
                    try:
                        cfg = load_config(proj, target=t)
                    except Exception as e:
                        issues.append(f"[{t}] config load failed: {e}")
                        continue
                for w in wlist:
                    if issubclass(w.category, UserWarning):
                        issues.append(f"[{t}] config warn: {w.message}")
                issues.extend(buf)
                # Toolchain resolution
                try:
                    cmd = resolve_cl_command(cfg)
                    if not Path(cmd[-1]).exists():
                        issues.append(f"[{t}] CL not found: {cmd[-1]}")
                except Exception as e:
                    issues.append(f"[{t}] resolve_cl_command: {e}")
                inc = getattr(cfg, "compiler_includes", Path())
                if inc and not inc.exists():
                    issues.append(f"[{t}] includes missing: {inc}")
                # function inventory
                inv = Path(cfg.reversed_dir) / FUNCTION_STRUCTURE_JSON
                if inv.exists():
                    for b in check_functions_txt(inv):
                        issues.append(f"[{t}] inventory: {b}")
                # Metadata: load each store once, then reuse for status checks
                # and every source binding (avoids per-file metadata reloads).
                meta_root = cfg.metadata_dir
                fn_meta = meta_root / "rebrew-functions.toml"
                data_meta = meta_root / "rebrew-data.toml"
                function_entries: dict[tuple[str, int], dict[str, Any]] | None = None
                data_entries: dict[tuple[str, int], dict[str, Any]] | None = None
                preload_ok = True
                if fn_meta.exists() or data_meta.exists():
                    try:
                        function_entries = load_metadata(meta_root, deepcopy=False)
                        data_entries = load_data_metadata(meta_root, deepcopy=False)
                    except Exception as e:
                        preload_ok = False
                        issues.append(f"[{t}] metadata load failed: {e}")
                if fn_meta.exists() and preload_ok:
                    for b in check_metadata(fn_meta, entries=function_entries):
                        issues.append(f"[{t}] metadata: {b}")
                if data_meta.exists() and preload_ok:
                    for b in check_data_metadata(data_meta, entries=data_entries):
                        issues.append(f"[{t}] data-metadata: {b}")
                # Annotations parseability (canonical source walk, shared store).
                rdir = cfg.reversed_dir
                if rdir.exists():
                    sources = iter_sources(cfg)
                    bad_files = 0
                    total_files = len(sources)
                    project_root = getattr(cfg, "root", None) or proj
                    for c in sources:
                        try:
                            read_source_bindings(
                                c,
                                target_name=cfg.module or None,
                                metadata_dir=meta_root,
                                project_root=project_root,
                                function_entries=function_entries if preload_ok else None,
                                data_entries=data_entries if preload_ok else None,
                            )
                        except Exception as e:
                            bad_files += 1
                            if bad_files <= 2:
                                issues.append(f"[{t}] annotation parse fail: {c.name}: {e}")
                    if bad_files:
                        issues.append(f"[{t}] {bad_files}/{total_files} sources fail to parse")
                # Compiler profile sanity
                prof = getattr(cfg, "compiler_profile", "")
                if prof not in TOOLCHAINS:
                    issues.append(f"[{t}] unknown profile {prof!r}")

            status = "OK " if not issues else "ISSUES"
            for _iss in issues:
                total_issues["issues"] += 1
            print(f"{status} {proj.name} ({len(targets)} targets)")
            for iss in issues:
                print(f"     - {iss}")
    finally:
        logger.removeHandler(handler)
    print(f"\nTotal issue lines: {total_issues['issues']}")
    return 0 if not total_issues["issues"] and not total_issues["toml_parse"] else 1


if __name__ == "__main__":
    sys.exit(main())

__all__ = ["main"]
