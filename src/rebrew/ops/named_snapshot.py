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

lazy from rebrew.metadata.sqlite import DATABASE_FILENAME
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


def _valid_path(path: str) -> bool:
    from rebrew.utils import portable_path_parts

    parts = portable_path_parts(path)
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    # ASCII paths are already NFC; skip normalize on the common probe.
    return (
        bool(parts)
        and len(encoded) <= 1024
        and len(parts) <= 32
        and (path.isascii() or unicodedata.normalize("NFC", path) == path)
    )


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys while decoding a retained snapshot request."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate manifest key")
        out[key] = value
    return out


def _validate_manifest(req: Any) -> None:

    try:
        if type(req.source_manifest) is not str:
            raise ValueError("manifest must be a string")
        encoded = req.source_manifest.encode("utf-8")
        if len(encoded) > 2 * 1024 * 1024:
            raise ValueError("manifest too large")
        manifest = json.loads(req.source_manifest, object_pairs_hook=unique_json_object)
        if (
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
            != encoded
        ):
            raise ValueError("noncanonical manifest")
        if hashlib.sha256(encoded).hexdigest() != req.source_snapshot_sha256:
            raise ValueError("manifest digest differs")
        if (
            type(manifest) is not dict
            or set(manifest) != {"complete", "exclusions", "files", "origin", "version"}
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
        for item, entry in zip(manifest["files"], req.files, strict=True):
            if (
                not isinstance(item, dict)
                or type(item) is not dict
                or set(item) != {"digest", "path", "size"}
                or type(item["path"]) is not str
                or type(item["digest"]) is not str
                or type(item["size"]) is not int
                or (item["path"], item["digest"], item["size"])
                != (entry.path, entry.digest, entry.size)
                or not _SHA256_HEX_RE.fullmatch(entry.digest)
                or not 0 <= entry.size <= 1024 * 1024
                or not _valid_path(entry.path)
                or entry.path <= previous
                or any(
                    part in (".git", ".hg", ".jj", ".gitattributes") or part.startswith(".relumea-")
                    for part in entry.path.split("/")
                )
                or bool(entry.key) == bool(entry.url)
            ):
                raise ValueError("invalid manifest entry")
            previous = entry.path
            total += entry.size
        if total > 32 * 1024 * 1024 or not any(
            entry.path == "rebrew-project.toml" for entry in req.files
        ):
            raise ValueError("invalid manifest bounds or missing project config")
    except KeyError, TypeError, ValueError, RecursionError:
        raise invalid_request("invalid retained source manifest") from None


def _capture_metadata(value: Any, version: int) -> dict[str, Any]:
    """The canonical SQLite descriptor of a version 2 or 3 capture.

    Version 3 names the store in ``files``; version 2 in ``backend`` and ``path``.
    """
    from rebrew.metadata.replication import STATE_PATH
    from rebrew.metadata.storage import managed_metadata_filenames

    if version == 3:
        files = value.get("files") if type(value) is dict else None
        if (
            type(value) is not dict
            or set(value) != {"files", "documents"}
            or type(files) is not list
            or len(files) != 1
            or type(files[0]) is not dict
            or set(files[0]) != {"path", "sha256"}
            or files[0]["path"] != DATABASE_FILENAME
            or type(files[0]["sha256"]) is not str
            or not _SHA256_HEX_RE.fullmatch(files[0]["sha256"])
        ):
            raise _CaptureRefusal("invalid capture metadata")
        canonical: dict[str, Any] = {"files": [dict(files[0])]}
    elif (
        type(value) is not dict
        or set(value) != {"backend", "path", "documents", "migration_input_digest"}
        or value["backend"] != "sqlite"
        or value["path"] != DATABASE_FILENAME
        or type(value["migration_input_digest"]) is not str
        or not _SHA256_HEX_RE.fullmatch(value["migration_input_digest"])
    ):
        raise _CaptureRefusal("invalid capture metadata")
    else:
        canonical = {"backend": "sqlite", "path": DATABASE_FILENAME}
    if type(value["documents"]) is not list or not 1 <= len(value["documents"]) <= ops_binding(
        "MAX_READSET_FILES", MAX_READSET_FILES
    ):
        raise _CaptureRefusal("invalid capture metadata")
    documents = []
    previous = b""
    for item in value["documents"]:
        if (
            type(item) is not dict
            or set(item) != {"path", "logical_sha256"}
            or type(item["path"]) is not str
            or type(item["logical_sha256"]) is not str
            or not _valid_path(item["path"])
            or item["path"].encode("utf-8") <= previous
            or (
                item["path"].rsplit("/", 1)[-1] not in managed_metadata_filenames()
                and item["path"] != STATE_PATH
            )
            or not _SHA256_HEX_RE.fullmatch(item["logical_sha256"])
        ):
            raise _CaptureRefusal("invalid capture metadata document")
        previous = item["path"].encode("utf-8")
        documents.append({"path": item["path"], "logical_sha256": item["logical_sha256"]})
    canonical["documents"] = documents
    if version == 2:
        canonical["migration_input_digest"] = value["migration_input_digest"]
    return canonical


def _capture_files(config: Any, req: Any) -> tuple[list[Any], str, int]:
    from rebrew.metadata.sqlite import metadata_database_documents

    try:
        if type(req.analysis_manifest) is not str:
            raise _CaptureRefusal("capture must be a string")
        # The request bound (``ops.MAX_REQUEST_BYTES``) bounds the manifest text.
        raw = req.analysis_manifest.encode("utf-8")
        if hashlib.sha256(raw).hexdigest() != req.analysis_manifest_sha256:
            raise _CaptureRefusal("capture digest differs")
        capture = json.loads(req.analysis_manifest, object_pairs_hook=unique_json_object)
        # Version 1 keeps its registry as TOML; versions 2 and 3 keep every metadata
        # document in the captured SQLite store its ``metadata`` descriptor lists.
        if (
            type(capture) is not dict
            or not {"version", "binary_sha256", "target", "entries"} <= set(capture)
            or set(capture)
            - {
                "version",
                "binary_sha256",
                "target",
                "inventory_path",
                "report_path",
                "metadata",
                "entries",
            }
            or type(capture["version"]) is not int
            or capture["version"] not in (1, 2, 3)
            or ("metadata" in capture) != (capture["version"] != 1)
            or capture["binary_sha256"] != req.sha256
            or capture["target"] != req.rebrew_target
            or type(capture["entries"]) is not list
            # One stub per discovered function: the bound rebrew's own capture
            # (``ops.capture_fresh_analysis``) and the backend store use.
            or not 1
            <= len(capture["entries"])
            <= ops_binding("MAX_READSET_FILES", MAX_READSET_FILES)
            or not _HEX32_RE.fullmatch(req.generation)
        ):
            raise _CaptureRefusal("invalid capture")
        ordered: list[dict[str, Any]] = []
        refs = iter(req.analysis_files)
        selected: dict[str, Any] = {}
        reserved: dict[str, dict[str, Any]] = {}
        total = 0
        previous = ""
        binary_path = ""
        binary_size = 0
        baseline_config = False
        for item in capture["entries"]:
            if type(item) is not dict or not {"path", "kind", "size", "digest"} <= item.keys():
                raise _CaptureRefusal("invalid capture entry")
            path, kind, size, digest = (item[k] for k in ("path", "kind", "size", "digest"))
            role, key = item.get("role", ""), item.get("object_key", "")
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
            row.update(size=size, digest=digest)
            if key:
                row["object_key"] = key
            if row != item:
                raise _CaptureRefusal("invalid capture fields")
            ordered.append(row)
            reserved[path] = item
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
                    or size > ops_binding("MAX_READSET_FILE_BYTES", MAX_READSET_FILE_BYTES)
                    or not _SHA256_HEX_RE.fullmatch(digest)
                ):
                    raise _CaptureRefusal("invalid file capture")
                entry = next(refs)
                if (
                    (entry.path, entry.digest, entry.size) != (path, digest, size)
                    or bool(entry.key) == bool(entry.url)
                    or (entry.key and entry.key != key)
                ):
                    raise _CaptureRefusal(f"capture object differs {path}")
                total += size
                if role == "analysis" and path != "rebrew-project.toml":
                    selected[path] = entry
                if role == "analysis" and path == "rebrew-project.toml":
                    baseline_config = True
            else:
                raise _CaptureRefusal("invalid capture kind")
        if (
            next(refs, None) is not None
            or not binary_path
            or not baseline_config
            or total > ops_binding("MAX_READSET_BYTES", MAX_READSET_BYTES)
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
        if json.dumps(canonical, ensure_ascii=False, separators=(",", ":")).encode("utf-8") != raw:
            raise _CaptureRefusal("noncanonical capture")
        for entry in req.files:
            for path in reserved:
                if entry.path.startswith(path + "/") or path.startswith(entry.path + "/"):
                    raise _CaptureRefusal(f"overlapping capture paths {entry.path}")
            prior = reserved.get(entry.path)
            if (
                prior
                and entry.path in (binary_path, capture.get("inventory_path"))
                and (entry.digest, entry.size) == (prior["digest"], prior["size"])
            ):
                # A published copy of the captured binary or inventory (the backend's
                # identicalToCapture rule): the captured entry is the one staged.
                continue
            if entry.path in documents:
                # Nothing reads a TOML copy beside the SQLite store, attested or not.
                raise invalid_request(
                    f"source {entry.path} cannot replace the analysis capture's SQLite metadata"
                )
            # A source may carry only the registry an applied proposal attested: the TOML
            # registry over version 1, the SQLite store over later versions.
            registry = DATABASE_FILENAME if documents else _REGISTRY_FILE
            if entry.path in (DATABASE_FILENAME, _REGISTRY_FILE) and not (
                entry.path == registry
                and req.attested_registry_digest
                and entry.digest == req.attested_registry_digest
            ):
                raise _CaptureRefusal(f"protected capture path {entry.path}")
            if prior and not (
                prior["kind"] == "file"
                and (
                    (
                        entry.path in ("rebrew-project.toml", registry)
                        and prior.get("role") == "analysis"
                    )
                    or (
                        entry.path not in ("rebrew-project.toml", registry)
                        and prior.get("role") == "source"
                    )
                )
            ):
                raise _CaptureRefusal(f"protected capture path {entry.path}")
            if entry.path == DATABASE_FILENAME:
                attested_store = entry
            selected[entry.path] = entry
        for entry in req.analysis_files:
            with ops_binding("binary_file", binary_file)(
                config, entry.key, entry.url, entry.digest, "key"
            ) as source:
                with source.open("rb") as handle:
                    data = handle.read(entry.size + 1)
                if len(data) != entry.size or hashlib.sha256(data).hexdigest() != entry.digest:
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
            with ops_binding("binary_file", binary_file)(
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
    from rebrew.config import load_config
    from rebrew.utils import sha256_file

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
        retained: set[Path] = {root / entry.path for entry in merged}

        def verify_files() -> None:
            for entry in merged:
                path = root / entry.path
                parents = [
                    root.joinpath(*path.relative_to(root).parts[:i])
                    for i in range(1, len(path.relative_to(root).parts) + 1)
                ]
                if (
                    any(part.is_symlink() for part in parents)
                    or not path.is_file()
                    or path.stat().st_size != entry.size
                    or sha256_file(path) != entry.digest
                ):
                    raise invalid_request("retained source changed during operation")

        verify_files()
        assert isinstance(root, Path)
        yield root, cfg, retained, verify_files
        verify_files()
