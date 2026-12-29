"""Compare committed function evidence with the current store and verifier.

The child verify is bounded by the caller's timeout (default
``VERIFY_TIMEOUT_SECONDS``, 3600 seconds). On expiry, ``_measure`` raises
``ValueError`` naming the timeout; no verdict is written. Checkpointing a cold
cache under a slow runner (for example Wine) therefore fails clearly instead
of returning an empty verdict.
"""

from __future__ import annotations

lazy import hashlib
lazy import json
lazy import subprocess
lazy import sys
lazy import tomllib
lazy from pathlib import Path
lazy from typing import Any

lazy import rtoml

lazy from rebrew.config import METADATA_FILENAME, ProjectConfig, load_config, target_module
lazy from rebrew.data.ownership import cached_parse_link_map
lazy from rebrew.formats.binary_loader import load_binary, section_at_va
lazy from rebrew.metadata.document import (
    FUNCTION_FORMAT_VERSION,
    parse_metadata_doc,
    parse_metadata_key,
)
lazy from rebrew.metadata.functions import FUNCTION_IDENTITY_FIELDS, load_metadata
lazy from rebrew.object_evidence import native_span
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import git_text, run_process_group, split_source_lines

_RANK = {
    status: rank
    for rank, status in enumerate(
        ("STUB", "SIZE_MISMATCH", "NEAR_MATCHING", "PROVEN", "RELOC", "EXACT"), 1
    )
}

type Key = tuple[str, int]
type Rows = dict[Key, dict[str, Any]]


def _child_failure_detail(stderr: str) -> str:
    """The child's own failure message, without its stderr noise.

    The child runs with ``--json``, so its failure is the last stderr line: a
    ``{"error": {...}}`` envelope whose message names the cause. Embedding the
    whole stderr tail instead would bury that message under warnings and a
    nested JSON document. Non-JSON tails (a crash before the envelope) fall
    back to the last non-empty line.
    """
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    for line in reversed(lines):
        try:
            parsed: Any = json.loads(line)
        except ValueError, RecursionError:
            continue
        error = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            return str(error["message"])
        break
    return lines[-1] if lines else "no diagnostics"


def _base_rows(root: Path, directory: Path, revision: str) -> Rows:
    main = directory.relative_to(root) / METADATA_FILENAME
    dropins = main.with_suffix(".d")
    listing = git_text(
        root,
        "ls-tree",
        "-rz",
        "--end-of-options",
        revision,
        "--",
        main.as_posix(),
        dropins.as_posix(),
    )
    rows: Rows = {}
    for entry in listing.split("\0"):
        if not entry:
            continue
        info, path = entry.split("\t", 1)
        member = Path(path)
        if member != main and (member.parent != dropins or not is_folded_suffix(member, ".toml")):
            continue
        mode, _, sha = info.split()
        if mode not in {"100644", "100755"}:
            raise ValueError(f"{path}: expected a regular metadata file at {revision}")
        # git_text decodes utf-8 (not utf-8-sig), so a committed BOM survives
        # as U+FEFF and tomllib rejects it; the file readers strip it.
        blob_text = git_text(root, "cat-file", "blob", "--end-of-options", sha).lstrip("\ufeff")
        try:
            try:
                raw_doc = rtoml.loads(blob_text)
            except rtoml.TomlParsingError, RecursionError, OverflowError, ValueError:
                raw_doc = tomllib.loads(blob_text)
        except (RecursionError, OverflowError) as exc:
            raise ValueError(f"{path}: metadata document too deeply nested at {revision}") from exc
        parsed = parse_metadata_doc(
            raw_doc,
            source=path,
            version=FUNCTION_FORMAT_VERSION,
        )
        if rows.keys() & parsed.keys():
            raise ValueError(f"{path}: duplicate function identities at {revision}")
        rows.update(parsed)
    return rows


def _exceptions(path: Path | None) -> dict[Key, str]:
    result: dict[Key, str] = {}
    if path is None:
        return result
    try:
        # utf-8-sig: a BOM-prefixed exceptions file (editor default on
        # Windows) must not glue U+FEFF onto the first MODULE identity.
        lines = split_source_lines(path.read_text(encoding="utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path}: exceptions file is not valid UTF-8: {exc}") from exc
    for number, line in enumerate(lines, 1):
        fields = line.partition("#")[0].split(maxsplit=2)
        if not fields:
            continue
        key = parse_metadata_key(f"{fields[0]}.{fields[1]}") if len(fields) == 3 else None
        if key is None or not key[0] or key in result:
            raise ValueError(f"{path}:{number}: expected a unique MODULE 0xVA reason")
        result[key] = fields[2].strip()
    return result


VERIFY_TIMEOUT_SECONDS = 3600


def _measure_prebuilt(
    cfg: ProjectConfig, target: str, providers: list[Any], current: Rows, measured: Rows
) -> None:
    """Accept a reviewed prebuilt row only with a current full raw-link match."""
    if not providers:
        return
    # Most header inventories have no stored native receipts. Avoid loading
    # an image or a map unless this target has an eligible provider row.
    prebuilt = [
        row
        for row in providers
        if isinstance(row, dict)
        and row.get("provider") == "prebuilt"
        and all(isinstance(row.get(key), str) and row[key] for key in ("va", "library", "member"))
    ]
    if not prebuilt:
        return
    scope = cfg if target == cfg.target_name else load_config(root=cfg.root, target=target)
    module = target_module(scope)
    image = scope.raw_link
    if image is None:
        return
    link_map = image.with_suffix(".map")
    candidates = []
    for provider in prebuilt:
        key = parse_metadata_key(f"{module}.{provider.get('va', '')}")
        entry = current.get(key, {}) if key is not None and key not in measured else {}
        receipt = entry.get("native_identity")
        if (
            key is not None
            and entry.get("kind") == "LIBRARY"
            and entry.get("status")
            and isinstance(receipt, dict)
            and type(receipt.get("size")) is int
            and receipt["size"] > 0
            and receipt["size"] == entry.get("size")
            and receipt.get("symbol") == entry.get("symbol")
            and receipt.get("claim")
            == {k: entry[k] for k in FUNCTION_IDENTITY_FIELDS if k in entry}
            and provider.get("map") == str(link_map)
        ):
            candidates.append((key, receipt, provider))
    if not candidates:
        return
    try:
        reference = load_binary(scope.target_binary)
        rebuilt = load_binary(image)
        rows, _ = cached_parse_link_map(link_map, image=image)
    except OSError, ValueError:
        return
    binary_hash = hashlib.sha256(reference.data).hexdigest()
    symbols: dict[str, set[tuple[int, str, str]]] = {}
    for row in rows:
        if row.is_function:
            symbols.setdefault(row.name, set()).add((row.va, row.library, row.member))
    for key, receipt, provider in candidates:
        va = key[1]
        if receipt.get("binary_hash") != binary_hash or symbols.get(receipt["symbol"]) != {
            (va, provider.get("library"), provider.get("member"))
        }:
            continue
        section = section_at_va(rebuilt, va)
        if section is None or not section.is_code_section:
            continue
        try:
            size = receipt["size"]
            if native_span(reference, va, size) == native_span(rebuilt, va, size):
                measured[key] = {"status": "EXACT"}
        except ValueError:
            continue


def _measure(cfg: ProjectConfig, jobs: int | None, timeout: int, current: Rows) -> Rows:
    """Run the child verify; a timeout is a named refusal, not an empty verdict."""
    # -P keeps the project cwd off sys.path so a rebrew/ tree inside the
    # project cannot shadow the installed rebrew.app.main (code exec).
    command = [
        sys.executable,
        "-P",
        "-m",
        "rebrew.app.main",
        "verify",
        "--all-targets",
        "--no-promote",
        "--json",
    ]
    if jobs is not None:
        command.extend(["--jobs", str(jobs)])
    try:
        proc = run_process_group(
            command,
            cwd=cfg.root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(
            f"verification timed out after {timeout} seconds; no verdict was measured"
        ) from exc
    if proc.returncode not in (0, 1):
        detail = _child_failure_detail(proc.stderr.decode("utf-8", errors="replace"))
        raise ValueError(f"verification failed (exit {proc.returncode}): {detail}")
    measured: Rows = {}
    try:
        targets = json.loads(proc.stdout)["targets"]
        if not isinstance(targets, dict) or targets.keys() != set(cfg.all_targets):
            raise ValueError("target inventory differs")
        for report in targets.values():
            if not report["functions_checked"] or not isinstance(report["results"], list):
                raise ValueError("missing function verification results")
            for row in report["results"]:
                key = parse_metadata_key(f"{row['module']}.{row['va']}")
                if key is None or not key[0] or not isinstance(row["status"], str):
                    raise ValueError("invalid function verdict")
                if key not in measured or _RANK.get(row["status"], 0) < _RANK.get(
                    measured[key]["status"], 0
                ):
                    measured[key] = row
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(f"incomplete checkpoint verification: {exc}") from exc
    for target, report in targets.items():
        providers = report.get("libraries")
        if isinstance(providers, list):
            _measure_prebuilt(cfg, target, providers, current, measured)
    return measured


def _findings(
    old: Rows, current: Rows, measured: Rows, exceptions: dict[Key, str]
) -> list[dict[str, Any]]:
    items = []
    for key in sorted(old.keys() | current.keys()):
        before, now, verdict = old.get(key, {}), current.get(key, {}), measured.get(key, {})
        previous, status = before.get("status") or "", now.get("status") or ""
        actual = verdict.get("status")
        unbound = bool(before.get("file")) and not now.get("file")
        changes = []
        if _RANK.get(status, 0) < _RANK.get(previous, 0) or (previous and not status) or unbound:
            changes.append(
                ("fall", previous, (status or "none") + (" (unbound)" if unbound else ""))
            )
        if actual is not None and _RANK.get(status, 0) > _RANK.get(actual, 0):
            changes.append(("overclaim", status, actual))
        # The comparator calls a placeholder STUB, so any better byte verdict
        # means the row still names a written body a placeholder.
        if status == "STUB" and actual is not None and _RANK.get(actual, 0) > _RANK["STUB"]:
            changes.append(("stub", status, actual))
        for kind, first, second in changes:
            items.append(
                {
                    "kind": kind,
                    "module": key[0],
                    "va": f"0x{key[1]:08x}",
                    "name": now.get("name") or before.get("name") or "?",
                    "old": first or "none",
                    "new": second,
                    "exception": exceptions.get(key),
                }
            )
    return items


def check_checkpoint(
    cfg: ProjectConfig,
    base: str,
    exceptions: Path | None,
    jobs: int | None,
    timeout: int = VERIFY_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Check stored verdicts against a Git revision and current measurements."""
    root = cfg.root.resolve()
    revision = git_text(
        root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"
    ).strip()
    git_root = Path(git_text(root, "rev-parse", "--show-toplevel").strip()).resolve()
    reviewed = _exceptions(exceptions)
    old = _base_rows(git_root, Path(cfg.metadata_dir).resolve(), revision)
    current = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    measured = _measure(cfg, jobs, timeout, current)
    items = _findings(old, current, measured, reviewed)
    unmeasured = [
        {
            "module": module,
            "va": f"0x{va:08x}",
            "name": row.get("name") or "?",
            "status": row["status"],
        }
        for (module, va), row in sorted(current.items())
        if row.get("status") and (module, va) not in measured
    ]
    return {
        "base": revision,
        "items": items,
        "total": len(items),
        "failed": sum(item["exception"] is None for item in items),
        "unmeasured": len(unmeasured),
        "unmeasured_items": unmeasured,
    }
