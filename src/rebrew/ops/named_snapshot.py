"""Named decompilation over a complete, content-addressed source snapshot."""

from __future__ import annotations

import contextlib
import re
from typing import TYPE_CHECKING, Any
lazy import hashlib
lazy import json
lazy import unicodedata
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from stat import S_ISREG

lazy from rebrew.config import load_config
lazy from rebrew.metadata.replication import STATE_PATH
lazy from rebrew.metadata.sqlite import DATABASE_FILENAME, metadata_database_documents
lazy from rebrew.metadata.storage import managed_metadata_filenames
lazy from rebrew.ops.core import (
    ANALYSIS_REPORT_PATH,
    MAX_READSET_BYTES,
    MAX_READSET_FILE_BYTES,
    MAX_READSET_FILES,
    invalid_request,
    ops_binding,
)
lazy from rebrew.ops.staging import (
    binary_file,
    confined_snapshot_config,
    retained_target_snapshot,
)
lazy from rebrew.utils import portable_path_parts, sha256_file

if TYPE_CHECKING:
    from collections.abc import Callable

    from rebrew.config import ProjectConfig
    from rebrew.ops import DecompileSnapshotRequest, SecuritySnapshotRequest, WorkerConfig


class _CaptureRefusal(ValueError):
    """A retained analysis capture rule refused the request.

    The message names the rule and, where one applies, the path; never file content.
    """


_REGISTRY_FILE = "rebrew-functions.toml"

_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_HEX32_RE = re.compile(r"[0-9a-f]{32}")

_MANIFEST_KEYS = frozenset({"complete", "exclusions", "files", "origin", "version"})
_MANIFEST_ITEM_KEYS = frozenset({"digest", "path", "size"})
_FORBIDDEN_MANIFEST_PARTS = frozenset({".git", ".hg", ".jj", ".gitattributes"})
_CAPTURE_V3_META_KEYS = frozenset({"files", "documents"})
_CAPTURE_V3_FILE_KEYS = frozenset({"path", "sha256"})
_CAPTURE_V2_META_KEYS = frozenset({"backend", "path", "documents", "migration_input_digest"})
_CAPTURE_DOC_KEYS = frozenset({"path", "logical_sha256"})
_CAPTURE_REQUIRED_KEYS = frozenset({"version", "binary_sha256", "target", "entries"})
_CAPTURE_ALLOWED_KEYS = frozenset(
    {
        "version",
        "binary_sha256",
        "target",
        "inventory_path",
        "report_path",
        "metadata",
        "entries",
    }
)
_CAPTURE_ENTRY_REQUIRED_KEYS = frozenset({"path", "kind", "size", "digest"})
_HASH_CHUNK_BYTES = 65536


def _valid_path(path: str) -> bool:
    parts = portable_path_parts(path)
    if not parts or len(parts) > 32:
        return False
    # ASCII paths are valid UTF-8, byte-length == char-length, and already NFC.
    if path.isascii():
        return len(path) <= 1024
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= 1024 and unicodedata.normalize("NFC", path) == path


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys while decoding a retained snapshot request."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate manifest key")
    return out


def _validate_manifest(req: Any) -> None:
    try:
        source_manifest = req.source_manifest
        if type(source_manifest) is not str:
            raise ValueError("manifest must be a string")
        encoded = source_manifest.encode("utf-8")
        if len(encoded) > 2 * 1024 * 1024:
            raise ValueError("manifest too large")
        manifest = json.loads(source_manifest, object_pairs_hook=unique_json_object)
        if (
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            != source_manifest
        ):
            raise ValueError("noncanonical manifest")
        if hashlib.sha256(encoded).hexdigest() != req.source_snapshot_sha256:
            raise ValueError("manifest digest differs")
        if (
            type(manifest) is not dict
            or manifest.keys() != _MANIFEST_KEYS
            or manifest["complete"] is not True
            or manifest["exclusions"] != []
            or manifest["origin"] not in ("files", "tree")
            or type(manifest["version"]) is not int
            or manifest["version"] != 1
            or type(manifest["files"]) is not list
            or len(manifest["files"]) != len(req.files)
            or not 1 <= len(req.files) <= 1024
        ):
            raise ValueError("invalid complete manifest")
        previous = ""
        total = 0
        has_config = False
        sha_fullmatch = _SHA256_HEX_RE.fullmatch
        for item, entry in zip(manifest["files"], req.files, strict=True):
            entry_path = entry.path
            entry_digest = entry.digest
            entry_size = entry.size
            if (
                not isinstance(item, dict)
                or type(item) is not dict
                or item.keys() != _MANIFEST_ITEM_KEYS
                or type(item["path"]) is not str
                or type(item["digest"]) is not str
                or type(item["size"]) is not int
                or item["path"] != entry_path
                or item["digest"] != entry_digest
                or item["size"] != entry_size
                or not sha_fullmatch(entry_digest)
                or not 0 <= entry_size <= 1024 * 1024
                or not _valid_path(entry_path)
                or entry_path <= previous
                or (
                    (entry_path.startswith(".") or "/." in entry_path)
                    and any(
                        part in _FORBIDDEN_MANIFEST_PARTS or part.startswith(".relumea-")
                        for part in entry_path.split("/")
                    )
                )
                or bool(entry.key) == bool(entry.url)
            ):
                raise ValueError("invalid manifest entry")
            if entry_path == "rebrew-project.toml":
                has_config = True
            previous = entry_path
            total += entry_size
        if total > 32 * 1024 * 1024 or not has_config:
            raise ValueError("invalid manifest bounds or missing project config")
    except KeyError, TypeError, ValueError, RecursionError:
        raise invalid_request("invalid retained source manifest") from None


def _capture_metadata(value: Any, version: int) -> dict[str, Any]:
    """The canonical SQLite descriptor of a version 2 or 3 capture.

    Version 3 names the store in ``files``; version 2 in ``backend`` and ``path``.
    """
    sha_fullmatch = _SHA256_HEX_RE.fullmatch
    if version == 3:
        files = value.get("files") if type(value) is dict else None
        if (
            type(value) is not dict
            or value.keys() != _CAPTURE_V3_META_KEYS
            or type(files) is not list
            or len(files) != 1
            or type(files[0]) is not dict
            or files[0].keys() != _CAPTURE_V3_FILE_KEYS
            or files[0]["path"] != DATABASE_FILENAME
            or type(files[0]["sha256"]) is not str
            or not sha_fullmatch(files[0]["sha256"])
        ):
            raise _CaptureRefusal("invalid capture metadata")
        canonical: dict[str, Any] = {"files": [dict(files[0])]}
    elif (
        type(value) is not dict
        or value.keys() != _CAPTURE_V2_META_KEYS
        or value["backend"] != "sqlite"
        or value["path"] != DATABASE_FILENAME
        or type(value["migration_input_digest"]) is not str
        or not sha_fullmatch(value["migration_input_digest"])
    ):
        raise _CaptureRefusal("invalid capture metadata")
    else:
        canonical = {"backend": "sqlite", "path": DATABASE_FILENAME}
    max_files = ops_binding("MAX_READSET_FILES", MAX_READSET_FILES)
    if type(value["documents"]) is not list or not 1 <= len(value["documents"]) <= max_files:
        raise _CaptureRefusal("invalid capture metadata")
    managed_names = managed_metadata_filenames()
    documents = []
    previous = b""
    for item in value["documents"]:
        if (
            type(item) is not dict
            or item.keys() != _CAPTURE_DOC_KEYS
            or type(item["path"]) is not str
            or type(item["logical_sha256"]) is not str
        ):
            raise _CaptureRefusal("invalid capture metadata document")
        doc_path = item["path"]
        doc_sha = item["logical_sha256"]
        if not _valid_path(doc_path):
            raise _CaptureRefusal("invalid capture metadata document")
        doc_path_bytes = doc_path.encode("utf-8")
        if (
            doc_path_bytes <= previous
            or (doc_path.rsplit("/", 1)[-1] not in managed_names and doc_path != STATE_PATH)
            or not sha_fullmatch(doc_sha)
        ):
            raise _CaptureRefusal("invalid capture metadata document")
        previous = doc_path_bytes
        documents.append({"path": doc_path, "logical_sha256": doc_sha})
    canonical["documents"] = documents
    if version == 2:
        canonical["migration_input_digest"] = value["migration_input_digest"]
    return canonical


def _verify_file_size_and_digest(source: Path, expected_size: int, expected_digest: str) -> bool:
    hasher = hashlib.sha256()
    read_total = 0
    with source.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            read_total += len(chunk)
            if read_total > expected_size:
                return False
            hasher.update(chunk)
    return read_total == expected_size and hasher.hexdigest() == expected_digest


def _capture_files(config: Any, req: Any) -> tuple[list[Any], str, int]:
    try:
        analysis_manifest = req.analysis_manifest
        if type(analysis_manifest) is not str:
            raise _CaptureRefusal("capture must be a string")
        # The request bound (``ops.MAX_REQUEST_BYTES``) bounds the manifest text.
        raw = analysis_manifest.encode("utf-8")
        if hashlib.sha256(raw).hexdigest() != req.analysis_manifest_sha256:
            raise _CaptureRefusal("capture digest differs")
        capture = json.loads(analysis_manifest, object_pairs_hook=unique_json_object)
        max_files = ops_binding("MAX_READSET_FILES", MAX_READSET_FILES)
        max_file_bytes = ops_binding("MAX_READSET_FILE_BYTES", MAX_READSET_FILE_BYTES)
        max_bytes = ops_binding("MAX_READSET_BYTES", MAX_READSET_BYTES)
        # Version 1 keeps its registry as TOML; versions 2 and 3 keep every metadata
        # document in the captured SQLite store its ``metadata`` descriptor lists.
        if (
            type(capture) is not dict
            or not capture.keys() >= _CAPTURE_REQUIRED_KEYS
            or not _CAPTURE_ALLOWED_KEYS.issuperset(capture)
            or type(capture["version"]) is not int
            or capture["version"] not in (1, 2, 3)
            or ("metadata" in capture) != (capture["version"] != 1)
            or capture["binary_sha256"] != req.sha256
            or capture["target"] != req.rebrew_target
            or type(capture["entries"]) is not list
            # One stub per discovered function: the bound rebrew's own capture
            # (``ops.capture_fresh_analysis``) and the backend store use.
            or not 1 <= len(capture["entries"]) <= max_files
            or not _HEX32_RE.fullmatch(req.generation)
        ):
            raise _CaptureRefusal("invalid capture")
        ordered: list[dict[str, Any]] = []
        refs = iter(req.analysis_files)
        selected: dict[str, Any] = {}
        reserved: dict[str, dict[str, Any]] = {}
        reserved_ancestors: set[str] = set()
        total = 0
        previous = ""
        binary_path = ""
        binary_size = 0
        baseline_config = False
        sha_fullmatch = _SHA256_HEX_RE.fullmatch
        for item in capture["entries"]:
            if type(item) is not dict or not item.keys() >= _CAPTURE_ENTRY_REQUIRED_KEYS:
                raise _CaptureRefusal("invalid capture entry")
            path = item["path"]
            kind = item["kind"]
            size = item["size"]
            digest = item["digest"]
            role = item.get("role", "")
            key = item.get("object_key", "")
            if (
                type(path) is not str
                or type(kind) is not str
                or type(size) is not int
                or type(digest) is not str
                or type(role) is not str
                or type(key) is not str
                or not _valid_path(path)
                or path <= previous
                or size < 0
            ):
                raise _CaptureRefusal("invalid capture path")
            previous = path
            row: dict[str, Any] = {"path": path, "kind": kind}
            if role:
                row["role"] = role
            row["size"] = size
            row["digest"] = digest
            if key:
                row["object_key"] = key
            if row != item:
                raise _CaptureRefusal("invalid capture fields")
            ordered.append(row)
            reserved[path] = item
            slash = path.rfind("/")
            while slash > 0:
                ancestor = path[:slash]
                if ancestor in reserved_ancestors:
                    break
                reserved_ancestors.add(ancestor)
                slash = path.rfind("/", 0, slash)
            if kind == "absent":
                if role or key or size or digest:
                    raise _CaptureRefusal("invalid absent capture")
            elif kind == "binary":
                if binary_path or role or key or size <= 0 or digest != req.sha256:
                    raise _CaptureRefusal("invalid binary capture")
                binary_path, binary_size = path, size
            elif kind == "file":
                if (
                    role not in ("source", "analysis")
                    or not key
                    or size > max_file_bytes
                    or not sha_fullmatch(digest)
                ):
                    raise _CaptureRefusal("invalid file capture")
                entry = next(refs)
                if (
                    entry.path != path
                    or entry.digest != digest
                    or entry.size != size
                    or bool(entry.key) == bool(entry.url)
                    or (entry.key and entry.key != key)
                ):
                    raise _CaptureRefusal(f"capture object differs {path}")
                total += size
                if role == "analysis":
                    if path == "rebrew-project.toml":
                        baseline_config = True
                    else:
                        selected[path] = entry
            else:
                raise _CaptureRefusal("invalid capture kind")
        if (
            next(refs, None) is not None
            or not binary_path
            or not baseline_config
            or total > max_bytes
        ):
            raise _CaptureRefusal("invalid capture bounds")
        for field in ("inventory_path", "report_path"):
            if field not in capture:
                continue
            path = capture[field]
            if type(path) is not str or not _valid_path(path):
                raise _CaptureRefusal("invalid selected capture path")
            if field == "report_path" and path != ops_binding(
                "ANALYSIS_REPORT_PATH", ANALYSIS_REPORT_PATH
            ):
                raise _CaptureRefusal("invalid captured report path")
            item = reserved.get(path)
            if item is None or item["kind"] != "file" or item.get("role") != "analysis":
                raise _CaptureRefusal("selected capture path is not an analysis file")
        canonical = {
            "version": capture["version"],
            "binary_sha256": req.sha256,
            "target": req.rebrew_target,
        }
        for field in ("inventory_path", "report_path"):
            if field in capture:
                canonical[field] = capture[field]
        documents: dict[str, str] = {}
        attested_store = None
        if capture["version"] != 1:
            canonical["metadata"] = _capture_metadata(capture["metadata"], capture["version"])
            documents = {
                item["path"]: item["logical_sha256"] for item in canonical["metadata"]["documents"]
            }
            database = reserved.get(DATABASE_FILENAME)
            if (
                database is None
                or database["kind"] != "file"
                or database.get("role") != "analysis"
                or any(
                    item["sha256"] != database["digest"]
                    for item in canonical["metadata"].get("files", ())
                )
            ):
                raise _CaptureRefusal("capture metadata store is not an analysis file")
        canonical["entries"] = ordered
        if json.dumps(canonical, ensure_ascii=False, separators=(",", ":")) != analysis_manifest:
            raise _CaptureRefusal("noncanonical capture")
        inventory_path = capture.get("inventory_path")
        registry = DATABASE_FILENAME if documents else _REGISTRY_FILE
        for entry in req.files:
            entry_path = entry.path
            if entry_path in reserved_ancestors:
                raise _CaptureRefusal(f"overlapping capture paths {entry_path}")
            slash = entry_path.rfind("/")
            while slash > 0:
                if entry_path[:slash] in reserved:
                    raise _CaptureRefusal(f"overlapping capture paths {entry_path}")
                slash = entry_path.rfind("/", 0, slash)
            prior = reserved.get(entry_path)
            if (
                prior
                and entry_path in (binary_path, inventory_path)
                and (entry.digest, entry.size) == (prior["digest"], prior["size"])
            ):
                # A published copy of the captured binary or inventory (the backend's
                # identicalToCapture rule): the captured entry is the one staged.
                continue
            if entry_path in documents:
                # Nothing reads a TOML copy beside the SQLite store, attested or not.
                raise invalid_request(
                    f"source {entry_path} cannot replace the analysis capture's SQLite metadata"
                )
            # A source may carry only the registry an applied proposal attested: the TOML
            # registry over version 1, the SQLite store over later versions.
            if entry_path in (DATABASE_FILENAME, _REGISTRY_FILE) and not (
                entry_path == registry
                and req.attested_registry_digest
                and entry.digest == req.attested_registry_digest
            ):
                raise _CaptureRefusal(f"protected capture path {entry_path}")
            if prior and not (
                prior["kind"] == "file"
                and (
                    (
                        entry_path in ("rebrew-project.toml", registry)
                        and prior.get("role") == "analysis"
                    )
                    or (
                        entry_path not in ("rebrew-project.toml", registry)
                        and prior.get("role") == "source"
                    )
                )
            ):
                raise _CaptureRefusal(f"protected capture path {entry_path}")
            if entry_path == DATABASE_FILENAME:
                attested_store = entry
            selected[entry_path] = entry
        get_binary_file = ops_binding("binary_file", binary_file)
        for entry in req.analysis_files:
            with get_binary_file(config, entry.key, entry.url, entry.digest, "key") as source:
                if not _verify_file_size_and_digest(source, entry.size, entry.digest):
                    raise _CaptureRefusal(f"capture content differs {entry.path}")
                if (
                    documents
                    and entry.path == DATABASE_FILENAME
                    and metadata_database_documents(source) != documents
                ):
                    raise _CaptureRefusal("capture metadata differs from its store")
        if attested_store is not None:
            # The attested store replaces the captured one whole; it must still be a
            # closed, valid store holding the function registry.
            with get_binary_file(
                config, attested_store.key, attested_store.url, attested_store.digest, "key"
            ) as source:
                if _REGISTRY_FILE not in metadata_database_documents(source):
                    raise _CaptureRefusal("attested metadata store has no function registry")
        return [selected[p] for p in sorted(selected)], binary_path, binary_size
    except _CaptureRefusal as exc:
        raise invalid_request(f"invalid retained analysis capture: {exc}") from None
    except KeyError, TypeError, ValueError, RecursionError, StopIteration:
        raise invalid_request("invalid retained analysis capture") from None


@contextlib.contextmanager
def retained_snapshot(
    config: WorkerConfig, req: DecompileSnapshotRequest | SecuritySnapshotRequest
) -> Generator[tuple[Path, ProjectConfig, set[Path], Callable[[], None]]]:
    """Stage a retained analysis capture and yield its root, config, and file set.

    Validates the manifest and the captured binary against the snapshot
    config, and yields a ``verify_files`` callable that re-checks every
    captured file for symlink or substitution drift.
    """
    _validate_manifest(req)
    try:
        revision_size = len(req.source_revision.encode("utf-8"))
    except UnicodeError:
        raise invalid_request("invalid retained snapshot request") from None
    if (
        not req.source_revision
        or revision_size > 256
        or any(ord(c) < 32 or ord(c) == 127 for c in req.source_revision)
        or bool(req.binary_key) == bool(req.binary_url)
    ):
        raise invalid_request("invalid retained snapshot request")
    scratch = config.scratch_dir()
    if scratch.is_symlink() or (scratch.exists() and not scratch.is_dir()):
        raise invalid_request("invalid worker scratch directory")
    merged, binary_path, binary_size = _capture_files(config, req)
    snapshot = ops_binding("retained_target_snapshot", retained_target_snapshot)
    with snapshot(
        config, merged, req.rebrew_target, req.sha256, req.binary_key, req.binary_url
    ) as root:
        cfg = load_config(root, target=req.rebrew_target)
        ops_binding("confined_snapshot_config", confined_snapshot_config)(cfg, root)
        if (
            cfg.target_binary.resolve() != root / binary_path
            or cfg.target_binary.stat().st_size != binary_size
        ):
            raise invalid_request("retained binary differs from analysis capture")
        verify_entries = tuple((root / entry.path, entry.size, entry.digest) for entry in merged)
        retained: set[Path] = {path for path, _, _ in verify_entries}
        parent_set: set[Path] = set()
        for path, _, _ in verify_entries:
            parent = path.parent
            while parent != root and parent not in parent_set:
                parent_set.add(parent)
                parent = parent.parent
        parent_dirs = tuple(parent_set)

        def verify_files() -> None:
            for parent_dir in parent_dirs:
                if parent_dir.is_symlink():
                    raise invalid_request("retained source changed during operation")
            for path, expected_size, expected_digest in verify_entries:
                try:
                    st = path.lstat()
                except OSError:
                    raise invalid_request("retained source changed during operation") from None
                if (
                    not S_ISREG(st.st_mode)
                    or st.st_size != expected_size
                    or sha256_file(path, _st=st) != expected_digest
                ):
                    raise invalid_request("retained source changed during operation")

        verify_files()
        assert isinstance(root, Path)
        yield root, cfg, retained, verify_files
        verify_files()
