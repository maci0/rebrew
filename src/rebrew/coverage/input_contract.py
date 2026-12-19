"""Versioned, closed readset for a retained coverage calculation.

Origin labels describe the server-verified custody of each input; this codec
cannot authenticate that custody. The dispatch caller must verify it before
constructing the envelope.
"""

from __future__ import annotations

import re
lazy import hashlib
lazy import io
lazy import os
lazy import stat
lazy import unicodedata
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew.catalog.loaders import load_function_structure
lazy from rebrew.config import inventory_path_for, load_config
lazy from rebrew.metadata.functions import canonical_status
lazy from rebrew.utils import portable_path_parts
lazy from rebrew.workspace.status import MATCHED_STATUSES

_SHA = re.compile(r"[0-9a-f]{64}\Z")
_GENERATION = re.compile(r"[0-9a-f]{32}\Z")
#: Fast path for common safe ASCII portable paths (1..32 segments, no
#: empty/dot/dotdot segments, no trailing space or dot, no control/forbidden
#: Win32 characters, and no reserved DOS device stems). Anything outside this
#: strict subset falls through to :func:`portable_path_parts`.
_FAST_PORTABLE_PATH = re.compile(
    r"(?a)(?:(?!(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|/|\Z))"
    r"[A-Za-z0-9._+-]*[A-Za-z0-9_+-])"
    r"(?:/(?:(?!(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|/|\Z))"
    r"[A-Za-z0-9._+-]*[A-Za-z0-9_+-])){0,31}\Z"
)
_ORIGINS = frozenset({"source", "analysis", "verification"})
_FIELDS = frozenset(
    {
        "version",
        "source_revision",
        "generation",
        "binary_sha256",
        "target",
        "readset",
        "analysis_manifest",
        "verification_digest",
    }
)
_ENTRY_FIELDS = frozenset({"path", "present", "origin", "digest", "size"})

#: Qualified byte-verdict statuses a retained verification record may carry.
_QUALIFIED_STATUSES = frozenset({"EXACT", "RELOC", "SIZE_MISMATCH", "NEAR_MATCHING", "STUB"})
_MAX_I64 = (1 << 63) - 1
_SMALL_HASH_READ_LIMIT = 65_536


class CoverageInputError(RebrewError, ValueError):
    """The declared coverage input is malformed or differs from its readset."""


def confined_snapshot_config(cfg: Any, root: Path) -> None:
    """Refuse config paths outside the retained snapshot."""
    # Library files are found by an unbounded ancestor walk, so any ancestor
    # ``rebrew-libraries.toml`` breaks self-containment. Project-root and
    # metadata walk-ups stop at the nearest project file, so an ancestor
    # project file or ``.rebrew`` beyond it (e.g. a stray ``/tmp/.rebrew``)
    # is unreachable and must not refuse every snapshot.
    for parent in root.parents:
        if (parent / "rebrew-libraries.toml").exists():
            raise CoverageInputError("retained snapshot has project metadata outside its root")
    for parent in (root, *root.parents):
        if (parent / "rebrew-project.toml").is_file():
            break
        if parent != root and (parent / ".rebrew").exists():
            raise CoverageInputError("retained snapshot has project metadata outside its root")
    paths = [
        cfg.target_binary,
        cfg.reversed_dir,
        cfg.shared_dir,
        cfg.bin_dir,
        cfg.output_dir,
        cfg.raw_link,
        cfg.compiler_includes,
        cfg.compiler_libs,
        inventory_path_for(cfg.reversed_dir, cfg),
        *cfg.crt_sources.values(),
        *(value for value in cfg.external_libs.values() if "/" in value or "\\" in value),
    ]
    for candidate in paths:
        if candidate is None or candidate == Path():
            continue
        path = Path(candidate)
        # A backslash inside a component is a POSIX file name the snapshot cannot
        # carry portably; on Windows it is the separator and never appears there.
        if any("\\" in part for part in path.parts if part != path.anchor):
            raise CoverageInputError("retained project configuration contains an unsupported path")
        if not path.is_absolute():
            path = root / path
        if not path.resolve().is_relative_to(root):
            raise CoverageInputError("retained project configuration escapes the snapshot")
    if not cfg.metadata_dir.resolve().is_relative_to(root):
        raise CoverageInputError("retained project metadata escapes the snapshot")


def _path(value: Any) -> str:
    if type(value) is not str:
        raise CoverageInputError("invalid coverage input path")
    if len(value) <= 1024 and _FAST_PORTABLE_PATH.fullmatch(value) is not None:
        return value
    parts = portable_path_parts(value)
    if (
        not parts
        or len(parts) > 32
        # ASCII paths are already NFC; skip the normalize on the common case.
        or (not value.isascii() and unicodedata.normalize("NFC", value) != value)
    ):
        raise CoverageInputError("invalid coverage input path")
    try:
        if len(value.encode("utf-8")) > 1024:
            raise CoverageInputError("invalid coverage input path")
    except UnicodeEncodeError:
        raise CoverageInputError("invalid coverage input path") from None
    return value


def canonical_coverage_input(value: Any) -> bytes:
    """Validate and encode v1 as sorted compact UTF-8 JSON, without a newline."""
    if type(value) is not dict or value.keys() != _FIELDS:
        raise CoverageInputError("invalid coverage input fields")
    if type(value["version"]) is not int or value["version"] != 1:
        raise CoverageInputError("unsupported coverage input version")
    sha_match = _SHA.fullmatch
    for key in ("source_revision", "binary_sha256", "analysis_manifest", "verification_digest"):
        val = value[key]
        if type(val) is not str or sha_match(val) is None:
            raise CoverageInputError(f"invalid {key}")
    generation = value["generation"]
    if type(generation) is not str or _GENERATION.fullmatch(generation) is None:
        raise CoverageInputError("invalid generation")
    # NFC like ``_path`` and the verification ids: an NFD ``target`` (macOS
    # spelling) would yield a second digest that never matches the reader's.
    # Reject a lone surrogate here, not as generic invalid text in the encode below.
    target = value["target"]
    if type(target) is not str or not target:
        raise CoverageInputError("invalid target")
    if not target.isascii() and (
        unicodedata.normalize("NFC", target) != target
        or any(0xD800 <= ord(ch) <= 0xDFFF for ch in target)
    ):
        raise CoverageInputError("invalid target")
    entries = value["readset"]
    if type(entries) is not list or not entries or len(entries) > 4096:
        raise CoverageInputError("invalid coverage readset")
    entry_fields = _ENTRY_FIELDS
    origins = _ORIGINS
    max_i64 = _MAX_I64
    fast_path = _FAST_PORTABLE_PATH.fullmatch
    # UTF-8 preserves Unicode scalar code-point order, so str compare matches
    # UTF-8 byte order once _path has rejected lone surrogates.
    previous = ""
    for entry in entries:
        if type(entry) is not dict or entry.keys() != entry_fields:
            raise CoverageInputError("invalid coverage readset entry")
        raw_name = entry["path"]
        if type(raw_name) is str and len(raw_name) <= 1024 and fast_path(raw_name) is not None:
            name = raw_name
        else:
            name = _path(raw_name)
        if name <= previous:
            raise CoverageInputError("coverage readset must be sorted and unique")
        previous = name
        present = entry["present"]
        origin = entry["origin"]
        if type(present) is not bool or type(origin) is not str or origin not in origins:
            raise CoverageInputError("invalid coverage input custody")
        size = entry["size"]
        if type(size) is not int or not 0 <= size <= max_i64:
            raise CoverageInputError("invalid coverage input size")
        digest = entry["digest"]
        if present:
            if type(digest) is not str or sha_match(digest) is None:
                raise CoverageInputError("invalid coverage input digest")
        elif digest or size != 0:
            raise CoverageInputError("absent input must have empty digest and zero size")
    try:
        return msgspec.json.encode(value, order="sorted")
    except UnicodeEncodeError:
        raise CoverageInputError("invalid coverage input text") from None


def coverage_input_digest(value: Any) -> str:
    """SHA-256 of the canonical coverage input envelope."""
    return hashlib.sha256(canonical_coverage_input(value)).hexdigest()


def _lstat_confined(root: Path, name: str) -> os.stat_result | None:
    """``lstat`` ``name`` under ``root``, refusing any symlink component."""
    parts = portable_path_parts(name)
    if not parts:
        raise CoverageInputError("coverage input contains a symlink")
    path = root
    info: os.stat_result | None = None
    for part in parts:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(info.st_mode):
            raise CoverageInputError("coverage input contains a symlink")
    return info


def _lstat_confined_cached(
    root_str: str,
    name: str,
    verified_dirs: set[str],
    *,
    sep: str,
) -> tuple[os.stat_result | None, str]:
    """``lstat`` an already-validated portable ``name`` under ``root_str``.

    Caches confirmed non-symlink directory prefixes within a single readset
    walk so verifying thousands of files in shared directories avoids repeated
    parent ``lstat`` syscalls and ``Path`` allocations while still ``lstat``ing
    every leaf file directly.
    """
    is_posix = sep == "/"
    full_path = f"{root_str}/{name}" if is_posix else f"{root_str}{sep}{name.replace('/', sep)}"
    parent, has_parent, _leaf = name.rpartition("/")
    if has_parent and parent not in verified_dirs:
        parts = parent.split("/")
        cur_rel = ""
        cur_fs = root_str
        for part in parts:
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
            cur_fs = f"{cur_fs}{sep}{part}"
            if cur_rel in verified_dirs:
                continue
            try:
                pinfo = os.lstat(cur_fs)
            except FileNotFoundError:
                return None, full_path
            if stat.S_ISLNK(pinfo.st_mode):
                raise CoverageInputError("coverage input contains a symlink")
            if stat.S_ISDIR(pinfo.st_mode):
                verified_dirs.add(cur_rel)
    try:
        info = os.lstat(full_path)
    except FileNotFoundError:
        return None, full_path
    if stat.S_ISLNK(info.st_mode):
        raise CoverageInputError("coverage input contains a symlink")
    return info, full_path


def _hash_file_direct(path: str, size: int) -> str:
    """Compute SHA-256 of regular file *path* without redundant stat or LRU churn."""
    with io.FileIO(path, "rb") as stream:
        if size <= _SMALL_HASH_READ_LIMIT:
            chunk = stream.read(_SMALL_HASH_READ_LIMIT + 1)
            if len(chunk) <= _SMALL_HASH_READ_LIMIT:
                return hashlib.sha256(chunk).hexdigest()
            hasher = hashlib.sha256(chunk)
            while more := stream.read(_SMALL_HASH_READ_LIMIT):
                hasher.update(more)
            return hasher.hexdigest()
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _verify_coverage_readset_validated(
    root: Path,
    value: dict[str, Any],
    required_paths: set[str],
    entries: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Verify readset presence, types, sizes, and digests for an already-validated envelope."""
    if entries is None:
        entries = {entry["path"]: entry for entry in value["readset"]}
    if entries.keys() != required_paths:
        raise CoverageInputError("coverage readset does not match reader inputs")
    root_str = os.fspath(root)
    sep = os.sep
    if root_str.endswith(sep) and len(root_str) > 1:
        root_str = root_str.rstrip(sep)
    verified_dirs: set[str] = set()
    isreg = stat.S_ISREG
    for name, entry in entries.items():
        info, full_path = _lstat_confined_cached(root_str, name, verified_dirs, sep=sep)
        if info is None:
            if entry["present"]:
                raise CoverageInputError("coverage input is missing")
            continue
        if not entry["present"]:
            raise CoverageInputError("absent coverage input exists")
        if not isreg(info.st_mode) or info.st_size != entry["size"]:
            raise CoverageInputError("coverage input size or type changed")
        if _hash_file_direct(full_path, info.st_size) != entry["digest"]:
            raise CoverageInputError("coverage input digest changed")


def verify_coverage_readset(root: Path, value: Any, required_paths: set[str]) -> None:
    """Check exact path membership, presence, content and private-root confinement.

    ``required_paths`` must come from the coverage reader's current config and
    transitive input discovery, never from the caller's envelope.
    """
    canonical_coverage_input(value)
    resolved_root = root.resolve(strict=True)
    _verify_coverage_readset_validated(resolved_root, value, required_paths)


def rebrew_coverage_paths(root: Path, target: str) -> set[str]:
    """Discover Rebrew's current coverage inputs inside a confined snapshot."""
    paths, _cfg = _coverage_discovery(root, target)
    return paths


def _coverage_discovery(
    root: Path, target: str, *, root_resolved: bool = False
) -> tuple[set[str], Any]:
    """`rebrew_coverage_paths` plus the config it loaded, so a caller that also
    needs the config (``validate_coverage_execution``) does not parse
    ``rebrew-project.toml`` and walk the tree a second time for one check."""
    from rebrew.coverage.project import coverage_inputs

    if not root_resolved:
        root = root.resolve(strict=True)
    cfg = load_config(root, target=target)
    confined_snapshot_config(cfg, root)
    # ownership_inputs opens compile_commands.json before reporting its source paths.
    if cfg.raw_link is not None:
        commands_path = cfg.raw_link.parent / "compile_commands.json"
        if not commands_path.resolve().is_relative_to(root):
            raise CoverageInputError("compile commands escape the snapshot")
        if commands_path.is_file():
            try:
                raw = commands_path.read_bytes()
                if len(raw) > 1024 * 1024:
                    raise CoverageInputError("compile commands exceed the input bound")
                # ownership_inputs reads it with read_json_text, which accepts a BOM.
                commands = msgspec.json.decode(raw.removeprefix(b"\xef\xbb\xbf"))
                if type(commands) is not list:
                    raise CoverageInputError("invalid compile commands")
                # Hundreds of units share one build directory; resolve it once.
                dir_inside: dict[str, bool] = {}
                for command in commands:
                    if type(command) is not dict or any(
                        type(command.get(key)) is not str
                        or not command[key]
                        or "\\" in command[key]
                        or "\x00" in command[key]
                        for key in ("directory", "file")
                    ):
                        raise CoverageInputError("invalid compile command path")
                    directory = Path(command["directory"])
                    if not directory.is_absolute():
                        raise CoverageInputError("compile directory escapes the snapshot")
                    inside = dir_inside.get(command["directory"])
                    if inside is None:
                        inside = directory.resolve().is_relative_to(root)
                        dir_inside[command["directory"]] = inside
                    if not inside:
                        raise CoverageInputError("compile directory escapes the snapshot")
                    source = Path(command["file"])
                    if not source.is_absolute():
                        source = directory / source
                    if not source.resolve().is_relative_to(root):
                        raise CoverageInputError("compile source escapes the snapshot")
            except (OSError, ValueError) as exc:
                raise CoverageInputError("invalid compile commands") from exc
    paths: set[str] = set()
    sep = os.sep
    is_posix = sep == "/"
    root_str = os.fspath(root)
    root_prefix = root_str if root_str.endswith(sep) else root_str + sep
    prefix_len = len(root_prefix)
    fast_path = _FAST_PORTABLE_PATH.fullmatch
    for item in coverage_inputs(cfg):
        raw_item = os.fspath(item[0])
        if (
            is_posix
            and raw_item.startswith(root_prefix)
            and "/../" not in raw_item
            and "/./" not in raw_item
            and not raw_item.endswith(("/..", "/."))
        ):
            name = raw_item[prefix_len:]
            if len(name) <= 1024 and fast_path(name) is not None:
                paths.add(name)
                continue
            _path(name)
            paths.add(name)
            continue
        path = Path(item[0])
        if not path.is_absolute():
            raise CoverageInputError("coverage reader returned a relative path")
        try:
            relative = path.relative_to(root)
        except ValueError:
            if path.exists() or path.is_symlink():
                raise CoverageInputError("coverage reader depends on external data") from None
            continue
        name = relative.as_posix()
        _path(name)
        paths.add(name)
    return paths, cfg


def plan_coverage_readset(root: Path, target: str) -> list[dict[str, Any]]:
    """Describe the staged paths discovered by Rebrew, without assigning custody."""
    resolved_root = root.resolve(strict=True)
    discovered, _cfg = _coverage_discovery(resolved_root, target, root_resolved=True)
    root_str = os.fspath(resolved_root)
    sep = os.sep
    if root_str.endswith(sep) and len(root_str) > 1:
        root_str = root_str.rstrip(sep)
    verified_dirs: set[str] = set()
    isreg = stat.S_ISREG
    result: list[dict[str, Any]] = []
    # Every path passed _path() (no lone surrogates), so str order == UTF-8 byte order.
    for name in sorted(discovered):
        info, full_path = _lstat_confined_cached(root_str, name, verified_dirs, sep=sep)
        if info is None:
            result.append({"path": name, "present": False, "digest": "", "size": 0})
            continue
        if not isreg(info.st_mode):
            raise CoverageInputError("coverage input is not a regular file")
        result.append(
            {
                "path": name,
                "present": True,
                "digest": _hash_file_direct(full_path, info.st_size),
                "size": info.st_size,
            }
        )
    return result


_RECORD_FIELDS = frozenset(
    {
        "verification_id",
        "source",
        "source_sha256",
        "va",
        "size",
        "status",
        "match_count",
        "total",
        "obj_size",
        "reloc_count",
        "result_digest",
    }
)


def canonical_verification_records(records: Any) -> bytes:
    """Encode trusted backend projections of current verified function results.

    Custody and published-source identity are verified by the dispatch caller.
    """
    if type(records) is not list or len(records) > 4096:
        raise CoverageInputError("invalid verification record set")
    previous: tuple[int, int, str, str] | None = None
    seen_va: set[int] = set()
    canonical: list[dict[str, Any]] = []
    record_fields = _RECORD_FIELDS
    qualified = _QUALIFIED_STATUSES
    matched_statuses = MATCHED_STATUSES
    sha_match = _SHA.fullmatch
    fast_path = _FAST_PORTABLE_PATH.fullmatch
    max_i64 = _MAX_I64
    for row in records:
        if type(row) is not dict or row.keys() != record_fields:
            raise CoverageInputError("invalid verification record fields")
        raw_source = row["source"]
        if (
            type(raw_source) is str
            and len(raw_source) <= 1024
            and fast_path(raw_source) is not None
        ):
            source = raw_source
        else:
            source = _path(raw_source)
        ident = row["verification_id"]
        if type(ident) is not str or not ident:
            raise CoverageInputError("invalid verification identity")
        if not ident.isascii():
            if unicodedata.normalize("NFC", ident) != ident:
                raise CoverageInputError("invalid verification identity")
            try:
                ident.encode("utf-8")
            except UnicodeEncodeError:
                raise CoverageInputError("invalid verification identity") from None
        src_sha = row["source_sha256"]
        res_sha = row["result_digest"]
        if (
            type(src_sha) is not str
            or sha_match(src_sha) is None
            or type(res_sha) is not str
            or sha_match(res_sha) is None
        ):
            raise CoverageInputError("invalid verification digest")
        va = row["va"]
        size = row["size"]
        if (
            type(va) is not int
            or not 0 <= va <= max_i64
            or type(size) is not int
            or not 0 < size <= max_i64
        ):
            raise CoverageInputError("invalid verification extent")
        raw_status = row["status"]
        if type(raw_status) is not str:
            raise CoverageInputError("verification status is not yet qualified")
        if raw_status in qualified:
            status = raw_status
        else:
            # A worker's verdict may arrive in either case or as the NEAR_MATCH
            # alias; digest the canonical form the trust chain compares.
            status = canonical_status(raw_status)
            if status not in qualified:
                raise CoverageInputError("verification status is not yet qualified")
            row = {**row, "status": status}
        reloc_count = row["reloc_count"]
        if type(reloc_count) is not int or not 0 <= reloc_count <= max_i64:
            raise CoverageInputError("invalid verification reloc count")
        if status != "RELOC" and reloc_count != 0:
            raise CoverageInputError("verification relocations are not yet qualified")
        if status == "RELOC" and reloc_count == 0:
            raise CoverageInputError("RELOC verification requires relocations")
        matches = row["match_count"]
        total = row["total"]
        obj_size = row["obj_size"]
        if (
            type(matches) is not int
            or not 0 <= matches <= max_i64
            or type(total) is not int
            or not 0 <= total <= max_i64
            or type(obj_size) is not int
            or not 0 <= obj_size <= max_i64
        ):
            raise CoverageInputError("invalid verification count")
        if (
            total != max(size, obj_size)
            or matches > min(size, obj_size)
            or (status in matched_statuses and (obj_size != size or matches != size))
            or (status == "SIZE_MISMATCH" and obj_size == size)
            or (status == "NEAR_MATCHING" and (obj_size != size or matches == size))
            or (status == "STUB" and matches == size)
        ):
            raise CoverageInputError("verification counts do not match the result")
        if va in seen_va:
            raise CoverageInputError("ambiguous verification address")
        seen_va.add(va)
        # Both source and ident are validated scalar strings (no surrogates),
        # so str tuple order matches UTF-8 byte order.
        key = (va, size, source, ident)
        if previous is not None and key <= previous:
            raise CoverageInputError("verification records must be sorted and unique")
        previous = key
        canonical.append(row)
    return msgspec.json.encode(canonical, order="sorted")


def verification_records_digest(records: Any) -> str:
    """SHA-256 of the canonical verification-records list."""
    return hashlib.sha256(canonical_verification_records(records)).hexdigest()


def validate_coverage_execution(
    root: Path, target: str, binary_sha256: str, envelope: Any, expected_digest: str, records: Any
) -> None:
    """Recheck a backend-authenticated plan against a separately staged execution."""
    if type(expected_digest) is not str or _SHA.fullmatch(expected_digest) is None:
        raise CoverageInputError("invalid coverage input digest")
    if coverage_input_digest(envelope) != expected_digest:
        raise CoverageInputError("coverage input digest changed")
    if envelope["target"] != target or envelope["binary_sha256"] != binary_sha256:
        raise CoverageInputError("coverage input target or binary changed")
    if verification_records_digest(records) != envelope["verification_digest"]:
        raise CoverageInputError("coverage verification set changed")
    entries = {entry["path"]: entry for entry in envelope["readset"]}
    for record in records:
        source = entries.get(record["source"])
        if (
            source is None
            or not source["present"]
            or source["origin"] != "source"
            or source["digest"] != record["source_sha256"]
        ):
            raise CoverageInputError("verified function source differs from the retained source")
    resolved_root = root.resolve(strict=True)
    required_paths, cfg = _coverage_discovery(resolved_root, target, root_resolved=True)
    _verify_coverage_readset_validated(resolved_root, envelope, required_paths, entries=entries)
    inventory = inventory_path_for(cfg.reversed_dir, cfg).resolve()
    try:
        name = inventory.relative_to(resolved_root).as_posix()
    except ValueError:
        raise CoverageInputError("coverage inventory escapes the snapshot") from None
    entry = entries.get(name)
    if entry is None or not entry["present"] or entry["origin"] != "analysis":
        raise CoverageInputError("coverage inventory lacks analysis custody")
    try:
        functions = load_function_structure(inventory)
    except (OSError, ValueError, TypeError) as exc:
        raise CoverageInputError("coverage inventory is unreadable") from exc
    extents: dict[int, int] = {}
    for function in functions:
        if function.va < 0 or function.size < 0 or function.va in extents:
            raise CoverageInputError("coverage inventory has ambiguous function extents")
        extents[function.va] = function.size
    for record in records:
        if extents.get(record["va"]) != record["size"]:
            raise CoverageInputError("verified function disagrees with analysis inventory")
