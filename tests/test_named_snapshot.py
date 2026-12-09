"""The named worker reads only source and analysis objects bound by both manifests."""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from decompiler_engine import offer_decompilers
from test_analysis_capture_inventory import _copied_intake, _session_intake
from test_ops import (
    BINARY,
    ENTRY_VA,
    KEY,
    SHA256,
    _analyse_request,
    _free_port,
    _store,
    _worker_dirs,
)

import rebrew.ops
from rebrew.metadata.sqlite import DATABASE_FILENAME
from rebrew.ops import OPS, WorkerConfig, dispatch
from rebrew.ops.named_snapshot import unique_json_object

Intake = tuple[Path, dict[str, Any]]


def test_unique_json_object_rejects_duplicate_keys() -> None:
    assert json.loads('{"name":1}', object_pairs_hook=unique_json_object) == {"name": 1}
    with pytest.raises(ValueError, match="duplicate manifest key"):
        json.loads('{"name":1,"name":2}', object_pairs_hook=unique_json_object)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture(autouse=True)
def _kuna_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests name kuna and fake or require it; the engine offers it."""
    offer_decompilers(monkeypatch, "kuna")


@pytest.fixture(scope="module")
def intake(tmp_path_factory: pytest.TempPathFactory) -> Intake:
    """The session's one real intake of the fixture binary as target ``mini``, and its report.

    Never written: readers copy the tree.
    """
    return _session_intake(tmp_path_factory)


@pytest.fixture(scope="module")
def sample(
    tmp_path_factory: pytest.TempPathFactory, intake: Intake
) -> tuple[WorkerConfig, dict[str, Any]]:
    """A request over a fresh capture, whose function registry is in its SQLite artifact."""
    return _sample(tmp_path_factory.mktemp("named-snapshot"), intake)


@pytest.fixture(scope="module")
def toml_sample(
    tmp_path_factory: pytest.TempPathFactory, intake: Intake
) -> tuple[WorkerConfig, dict[str, Any]]:
    """A request over a capture whose function registry is ``rebrew-functions.toml``.

    Skipping the SQLite import reproduces the TOML capture an earlier worker recorded.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("rebrew.ops.fresh_sqlite_metadata", lambda *_args: {})
        return _sample(tmp_path_factory.mktemp("named-snapshot-toml"), intake, legacy=True)


def _sample(
    directory: Path, intake: Intake, *, legacy: bool = False
) -> tuple[WorkerConfig, dict[str, Any]]:
    """The decompile request over a fresh capture, as the backend forwards it.

    Every intake the analysis runs is a copy of the *intake* tree. *legacy*
    writes the version 1 manifest of a TOML capture.
    """
    from ops_in_process import install_in_process_rebrew

    filestore, workspace = _worker_dirs(directory)
    config = WorkerConfig(filestore.resolve(), workspace.resolve())
    with pytest.MonkeyPatch.context() as patch:
        install_in_process_rebrew(patch)
        patch.setattr(rebrew.ops, "run_intake", _copied_intake(*intake))
        if legacy:
            request = rebrew.ops.parse_request(rebrew.ops.AnalyseRequest, _analyse_request())
            result = rebrew.ops.analyse(config, request)
        else:
            status, body = dispatch(
                config, "rebrew.analyse", json.dumps(_analyse_request()).encode()
            )
            assert status == 200, body
            result = json.loads(body)
    capture = result["analysis_capture"]
    analysis_entries = []
    analysis_files = []
    source_files = []
    for item in capture["entries"]:
        row = {k: item[k] for k in ("path", "kind")}
        if item.get("role"):
            row["role"] = item["role"]
        row.update(size=item["size"], digest=item["digest"])
        if item["kind"] == "file":
            data = base64.b64decode(item["data"])
            digest, key = _store(filestore, data)
            row["object_key"] = key
            ref = {"path": item["path"], "digest": digest, "size": len(data), "key": key}
            analysis_files.append(ref)
            if item["role"] == "source" or item["path"] == "rebrew-project.toml":
                source_files.append(ref)
        analysis_entries.append(row)
    source = b"typedef struct command_s { char gap[16]; char named; } command_s;\n"
    digest, key = _store(filestore, source)
    source_files.append(
        {"path": "src/mini/named.c", "digest": digest, "size": len(source), "key": key}
    )
    source_files.sort(key=lambda row: row["path"])
    source_document = {
        "complete": True,
        "exclusions": [],
        "files": [{k: f[k] for k in ("digest", "path", "size")} for f in source_files],
        "origin": "files",
        "version": 1,
    }
    source_manifest = _json(source_document)
    assert capture["version"] == 3
    # The field order of the backend's stored manifest (store.AnalysisCapture).
    analysis_manifest = _json(
        {
            "version": 1 if legacy else 3,
            "binary_sha256": SHA256,
            "target": capture["target"],
            **{key: capture[key] for key in ("inventory_path", "report_path") if key in capture},
            **({} if legacy else {"metadata": capture["metadata"]}),
            "entries": analysis_entries,
        }
    )
    request = {
        "project_dir": result["project"],
        "sha256": SHA256,
        "va": ENTRY_VA,
        "backend": "kuna",
        "rebrew_target": capture["target"],
        "source_revision": "source-head",
        "source_snapshot_sha256": _digest(source_manifest),
        "source_manifest": source_manifest,
        "files": source_files,
        "generation": "a" * 32,
        "analysis_manifest_sha256": _digest(analysis_manifest),
        "analysis_manifest": analysis_manifest,
        "analysis_files": analysis_files,
        "binary_key": KEY,
    }
    return config, request


def _call(config: WorkerConfig, request: dict) -> tuple[int, dict]:
    status, raw = dispatch(config, "rebrew.decompile_snapshot", json.dumps(request).encode())
    return status, json.loads(raw)


def test_named_decompile_uses_only_snapshot(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, request = sample
    live = Path(request["project_dir"]) / "src" / "mini" / "named.c"
    live.parent.mkdir(parents=True, exist_ok=True)
    live.write_text("typedef struct unrelated { char x; } unrelated;\n")

    def decompile(
        _backend: str, binary: Path, _va: int, root: Path, **_kw: object
    ) -> tuple[str, str]:
        assert root != Path(request["project_dir"])
        assert binary.resolve().is_relative_to(root)
        return "int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", decompile)
    status, result = _call(config, request)
    assert status == 200, result
    assert "a0->named = 1;" in result["code"]
    assert result["source_snapshot_sha256"] == request["source_snapshot_sha256"]
    assert result["analysis_manifest_sha256"] == request["analysis_manifest_sha256"]
    assert result["generation"] == request["generation"]


def test_named_decompile_does_not_read_project_dir(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The snapshot is the whole input; a project recorded outside this worker is fine."""
    config, original = sample
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation",
        lambda *_args, **_kw: ("int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"),
    )
    request = {**original, "project_dir": str(tmp_path / "elsewhere" / "project")}
    status, result = _call(config, request)
    assert status == 200, result


def _with_entries(original: dict[str, Any], count: int) -> dict[str, Any]:
    """The request whose capture lists *count* entries, padded with absent stubs."""
    request = copy.deepcopy(original)
    capture = json.loads(request["analysis_manifest"])
    pad = count - len(capture["entries"])
    capture["entries"] += [
        {"path": f"src/mini/fcn_{index:08x}.c", "kind": "absent", "size": 0, "digest": ""}
        for index in range(pad)
    ]
    capture["entries"].sort(key=lambda row: row["path"])
    request["analysis_manifest"] = _json(capture)
    request["analysis_manifest_sha256"] = _digest(request["analysis_manifest"])
    return request


@pytest.mark.parametrize(("count", "status"), [(1100, 200), (32768, 200), (32769, 400)])
def test_capture_entries_follow_the_readset_bound(
    sample: tuple[WorkerConfig, dict],
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    status: int,
) -> None:
    """Intake writes one stub per function and captures up to 32768 entries.

    The named snapshot ops refused more than 1024 entries (or 2 MiB of
    manifest), so a binary of about a thousand functions could not be read.
    """
    config, original = sample
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation",
        lambda *_args, **_kw: ("int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"),
    )
    result_status, result = _call(config, _with_entries(original, count))
    assert result_status == status, result
    if status == 400:
        assert result["detail"] == "invalid retained analysis capture: invalid capture"


def _with_source_files(
    config: WorkerConfig, original: dict[str, Any], files: dict[str, bytes]
) -> dict[str, Any]:
    """The request whose source snapshot carries *files*, replacing entries at the same paths."""
    assert config.filestore is not None
    request = copy.deepcopy(original)
    request["files"] = [row for row in request["files"] if row["path"] not in files]
    for path, data in files.items():
        digest, key = _store(config.filestore, data)
        request["files"].append({"path": path, "digest": digest, "size": len(data), "key": key})
    request["files"].sort(key=lambda row: row["path"])
    document = {
        "complete": True,
        "exclusions": [],
        "files": [{k: f[k] for k in ("digest", "path", "size")} for f in request["files"]],
        "origin": "files",
        "version": 1,
    }
    request["source_manifest"] = _json(document)
    request["source_snapshot_sha256"] = _digest(request["source_manifest"])
    return request


def _request_with_source_registry(
    config: WorkerConfig, original: dict[str, Any], data: bytes
) -> tuple[dict[str, Any], str]:
    """The request whose source snapshot carries its own ``rebrew-functions.toml`` of *data*."""
    capture = {e["path"]: e for e in json.loads(original["analysis_manifest"])["entries"]}
    captured = capture["rebrew-functions.toml"]
    assert captured["kind"] == "file" and captured["role"] == "analysis"
    assert DATABASE_FILENAME not in capture
    request = _with_source_files(config, original, {"rebrew-functions.toml": data})
    return request, hashlib.sha256(data).hexdigest()


def test_source_registry_is_accepted_only_with_its_attested_digest(
    toml_sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, original = toml_sample
    decompiled: list[str] = []

    def decompile(*_args: object, **_kw: object) -> tuple[str, str]:
        decompiled.append("ran")
        return "int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", decompile)
    snapshot, digest = _request_with_source_registry(config, original, b"format = 3\n")
    status, result = _call(config, snapshot)
    assert status == 400, result
    assert decompiled == []
    status, result = _call(config, {**snapshot, "attested_registry_digest": "0" * 64})
    assert status == 400, result
    assert decompiled == []
    status, result = _call(config, {**snapshot, "attested_registry_digest": digest})
    assert status == 200, result
    assert decompiled == ["ran"]
    changed, _ = _request_with_source_registry(config, original, b"format = 3\n# edited\n")
    status, result = _call(config, {**changed, "attested_registry_digest": digest})
    assert status == 400, result


def test_source_metadata_database_cannot_replace_captured_registry(
    sample: tuple[WorkerConfig, dict[str, Any]],
    toml_sample: tuple[WorkerConfig, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A source SQLite store and a config selecting it would bypass the captured TOML registry."""
    sqlite_config, sqlite_request = sample
    config, original = toml_sample
    assert sqlite_config.filestore is not None
    stored = {row["path"]: row for row in sqlite_request["analysis_files"]}
    files = {
        path: (sqlite_config.filestore / stored[path]["key"]).read_bytes()
        for path in (DATABASE_FILENAME, "rebrew-project.toml")
    }
    assert b'backend = "sqlite"' in files["rebrew-project.toml"]

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    status, result = _call(config, _with_source_files(config, original, files))
    assert status == 400, result


@pytest.mark.parametrize("path", ["rebrew-functions.toml", "rebrew-data.toml"])
def test_sqlite_capture_refuses_source_metadata_documents(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """Nothing reads a source copy of a document the capture keeps in its SQLite store."""
    config, original = sample
    documents = json.loads(original["analysis_manifest"])["metadata"]["documents"]
    assert path in {item["path"] for item in documents}

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    data = b"format = 3\n"
    request = _with_source_files(config, original, {path: data})
    attested = {**request, "attested_registry_digest": hashlib.sha256(data).hexdigest()}
    status, result = _call(config, attested)
    assert status == 400, result
    assert result["detail"] == (
        f"source {path} cannot replace the analysis capture's SQLite metadata"
    )


def _edited_store(config: WorkerConfig, original: dict[str, Any], statement: str) -> bytes:
    """The captured SQLite store after *statement* ran on a private copy of it."""
    import sqlite3
    import tempfile

    assert config.filestore is not None
    (row,) = [r for r in original["analysis_files"] if r["path"] == DATABASE_FILENAME]
    with tempfile.TemporaryDirectory(dir=config.filestore.parent) as temp:
        store = Path(temp) / DATABASE_FILENAME
        store.write_bytes((config.filestore / row["key"]).read_bytes())
        with contextlib.closing(sqlite3.connect(store)) as connection, connection:
            connection.execute(statement)
        return store.read_bytes()


def test_sqlite_capture_accepts_only_the_attested_store(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An applied proposal publishes the SQLite store; the source copy then replaces the capture's."""
    config, original = sample
    published = _edited_store(
        config,
        original,
        "UPDATE metadata_documents SET content = content || '# reviewed\n', "
        "revision = revision + 1 WHERE path = 'rebrew-functions.toml'",
    )
    staged: list[bytes] = []

    def decompile(
        _backend: str, _binary: Path, _va: int, root: Path, **_kw: object
    ) -> tuple[str, str]:
        staged.append((root / DATABASE_FILENAME).read_bytes())
        return "int a0;\n", "kuna"

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", decompile)
    request = _with_source_files(config, original, {DATABASE_FILENAME: published})
    digest = hashlib.sha256(published).hexdigest()
    for attested in ("", "0" * 64):
        status, result = _call(config, {**request, "attested_registry_digest": attested})
        assert status == 400 and result["detail"] == (
            f"invalid retained analysis capture: protected capture path {DATABASE_FILENAME}"
        )
    assert staged == []
    status, result = _call(config, {**request, "attested_registry_digest": digest})
    assert status == 200, result
    assert staged == [published]
    empty = _edited_store(
        config, original, "DELETE FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
    )
    request = _with_source_files(config, original, {DATABASE_FILENAME: empty})
    status, result = _call(
        config, {**request, "attested_registry_digest": hashlib.sha256(empty).hexdigest()}
    )
    assert status == 400 and result["detail"] == (
        "invalid retained analysis capture: attested metadata store has no function registry"
    )
    assert staged == [published]


def _with_published_copy(
    config: WorkerConfig, original: dict[str, Any], path: str, data: bytes
) -> dict[str, Any]:
    """The request whose published tree carries *data* at the captured *path*.

    The published row names an object the filestore does not hold, so a request
    that reads it instead of the captured entry fails to stage.
    """
    request = _with_source_files(config, original, {path: data})
    (row,) = [r for r in request["files"] if r["path"] == path]
    row["key"] = "binaries/" + "0" * 64
    assert config.filestore is not None
    assert not (config.filestore / row["key"]).exists()
    return request


@pytest.mark.parametrize("op", ["rebrew.decompile_snapshot", "rebrew.security_scan_snapshot"])
def test_published_copy_of_captured_inventory_or_binary_is_accepted(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch, op: str
) -> None:
    """A published tree may carry a byte-identical copy of the inventory or the binary.

    Production security scans failed when a reconstruction target carried these copies.
    """
    config, original = sample
    assert config.filestore is not None
    capture = json.loads(original["analysis_manifest"])
    inventory = capture["inventory_path"]
    (binary,) = [e["path"] for e in capture["entries"] if e["kind"] == "binary"]
    (stored,) = [r for r in original["analysis_files"] if r["path"] == inventory]
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation", lambda *_args, **_kw: ("int f(void);", "kuna")
    )
    request = copy.deepcopy(original)
    if op == "rebrew.security_scan_snapshot":
        request.pop("va")
        request.pop("backend")
        request["min_severity"] = "low"
    for path, data in (
        (inventory, (config.filestore / stored["key"]).read_bytes()),
        (binary, BINARY.read_bytes()),
    ):
        request = _with_published_copy(config, request, path, data)
    status, raw = dispatch(config, op, json.dumps(request).encode())
    assert status == 200, raw


@pytest.mark.parametrize("copy_of", ["changed inventory", "report"])
def test_published_copy_at_other_captured_analysis_path_is_refused(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch, copy_of: str
) -> None:
    config, original = sample
    assert config.filestore is not None
    capture = json.loads(original["analysis_manifest"])
    path = capture["inventory_path" if copy_of == "changed inventory" else "report_path"]
    (stored,) = [r for r in original["analysis_files"] if r["path"] == path]
    data = (config.filestore / stored["key"]).read_bytes()
    if copy_of == "changed inventory":
        data += b"\n"

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    status, result = _call(config, _with_source_files(config, original, {path: data}))
    assert status == 400, result
    assert result["detail"] == f"invalid retained analysis capture: protected capture path {path}"


def _with_capture(original: dict[str, Any], capture: dict[str, Any]) -> dict[str, Any]:
    manifest = _json(capture)
    return {
        **original,
        "analysis_manifest": manifest,
        "analysis_manifest_sha256": _digest(manifest),
    }


def test_sqlite_capture_descriptor_must_match_its_store(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, original = sample

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    capture = json.loads(original["analysis_manifest"])
    altered = copy.deepcopy(capture)
    altered["metadata"]["documents"][0]["logical_sha256"] = "0" * 64
    legacy = {key: value for key, value in capture.items() if key != "metadata"}
    unversioned = copy.deepcopy(capture)
    unversioned["version"] = 1
    reordered = {"metadata": capture["metadata"], **legacy}
    other_store = copy.deepcopy(capture)
    other_store["metadata"]["files"][0]["sha256"] = "0" * 64
    for document, reason in (
        (altered, "capture metadata differs from its store"),
        ({**legacy, "version": 2}, "invalid capture"),
        ({**legacy, "version": 3}, "invalid capture"),
        (unversioned, "invalid capture"),
        (reordered, "noncanonical capture"),
        (other_store, "capture metadata store is not an analysis file"),
    ):
        status, result = _call(config, _with_capture(original, document))
        assert status == 400, result
        assert result["detail"] == f"invalid retained analysis capture: {reason}"


def test_stored_version_2_capture_remains_readable(
    sample: tuple[WorkerConfig, dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A capture the backend stored before version 3 names its store by backend and path."""
    config, original = sample
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation", lambda *_args, **_kw: ("int f(void);", "kuna")
    )
    capture = json.loads(original["analysis_manifest"])
    stored = {key: value for key, value in capture.items() if key not in {"metadata", "entries"}}
    stored["version"] = 2
    stored["metadata"] = {
        "backend": "sqlite",
        "path": DATABASE_FILENAME,
        "documents": capture["metadata"]["documents"],
        "migration_input_digest": "1" * 64,
    }
    stored["entries"] = capture["entries"]
    status, result = _call(config, _with_capture(original, stored))
    assert status == 200, result
    tampered = copy.deepcopy(stored)
    tampered["metadata"]["backend"] = "toml"
    status, result = _call(config, _with_capture(original, tampered))
    assert status == 400, result


def test_named_decompile_reads_a_store_over_one_mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, intake: Intake
) -> None:
    """Capture files keep the shared readset bounds the backend retains them under."""
    from rebrew.config import load_config
    from rebrew.metadata.functions import record_function_rows

    tree, report = intake
    seeded = tmp_path / "intake"
    shutil.copytree(tree, seeded, ignore=shutil.ignore_patterns(".rebrew"))
    # Mostly three-byte UTF-8 text: the store passes 1 MiB in fewer characters,
    # which the TOML writers and parsers walk one at a time.
    record_function_rows(
        load_config(seeded, target="mini").metadata_dir,
        [
            {
                "module": "MINI",
                "va": 0x500000 + index * 16,
                "identity": {"name": f"synthetic_function_{index:05d}"},
                "fields": {
                    "size": 16,
                    "blocker": f"合成関数 {index:05d}：引数型と制御フローを復元する。" * 1050,
                },
            }
            for index in range(16)
        ],
        updated_by="intake",
    )
    config, request = _sample(tmp_path / "worker", (seeded, report))
    (database,) = [row for row in request["analysis_files"] if row["path"] == DATABASE_FILENAME]
    assert 1024 * 1024 < database["size"] <= rebrew.ops.MAX_READSET_FILE_BYTES
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation",
        lambda *_args, **_kw: ("int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"),
    )
    status, result = _call(config, request)
    assert status == 200, result


def test_legacy_capture_without_selected_paths_remains_readable(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, original = sample
    request = copy.deepcopy(original)
    capture = json.loads(request["analysis_manifest"])
    capture.pop("inventory_path", None)
    capture.pop("report_path", None)
    request["analysis_manifest"] = _json(capture)
    request["analysis_manifest_sha256"] = _digest(request["analysis_manifest"])
    monkeypatch.setattr(
        "rebrew.decompiler.fetch_decompilation",
        lambda *_args, **_kw: ("int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"),
    )
    status, result = _call(config, request)
    assert status == 200, result


@pytest.mark.skipif(shutil.which("kuna") is None, reason="requires the optional Kuna executable")
def test_real_decompiler_from_snapshot(sample: tuple[WorkerConfig, dict]) -> None:
    config, request = sample
    status, result = _call(config, request)
    assert status == 200, result
    assert result["code"] and result["backend"] == "kuna"
    assert result["source_snapshot_sha256"] == request["source_snapshot_sha256"]


def test_kuna_cast_index_names_preserve_access_type() -> None:
    from rebrew.c_syntax.name_decomp import apply_known_names

    definitions = {"command_s": "typedef struct command_s { char gap[16]; int named; } command_s;"}
    text = "unsigned int named_sample(void *a0)\n{\n  return ((unsigned int *)a0)[4];\n}\n"
    result = apply_known_names(text, definitions, pointer_width=8)
    assert "command_s *a0" in result.code
    assert "unsigned int *" in result.code and "a0->named" in result.code
    assert apply_known_names(text, definitions, pointer_width=2).code == text
    assert (
        apply_known_names(
            text.replace("unsigned int *)", "unsigned long *)"), definitions, pointer_width=8
        ).applied
        == []
    )
    extra_use = text.replace("return ", "a0 = a0 + 1; return ")
    assert apply_known_names(extra_use, definitions, pointer_width=8).code == extra_use
    address = text.replace("return ((", "return &((")
    assert (
        "(unsigned int *)&a0->named"
        in apply_known_names(address, definitions, pointer_width=8).code
    )


@pytest.mark.skipif(shutil.which("kuna") is None, reason="requires the optional Kuna executable")
def test_real_kuna_elf_applies_retained_name(tmp_path: Path) -> None:
    from rebrew.c_syntax.name_decomp import apply_known_names
    from rebrew.decompiler import fetch_decompilation

    source = tmp_path / "input.c"
    binary = tmp_path / "input"
    source.write_text(
        "__attribute__((noinline)) int named_sample(int *p) { return p[4]; }\n"
        "void _start(void) { volatile int x = named_sample((void *)0); (void)x; for (;;) {} }\n"
    )
    subprocess.run(
        [
            "cc",
            "-nostdlib",
            "-static",
            "-O0",
            "-fno-pie",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
            str(binary),
            str(source),
        ],
        check=True,
    )
    symbols = subprocess.check_output(["nm", "-n", str(binary)], text=True)
    va = next(
        int(line.split()[0], 16) for line in symbols.splitlines() if line.endswith(" named_sample")
    )
    code, backend = fetch_decompilation("kuna", binary, va, tmp_path)
    assert backend == "kuna" and code
    definitions = {"command_s": "typedef struct command_s { char gap[16]; int named; } command_s;"}
    result = apply_known_names(code, definitions, pointer_width=8)
    assert "a0->named" in result.code, (code, result.code)


@pytest.mark.skipif(shutil.which("kuna") is None, reason="requires the optional Kuna executable")
def test_exec_and_http_transport(sample: tuple[WorkerConfig, dict]) -> None:
    config, request = sample
    argv = [sys.executable, "-m", "rebrew.app.main", "ops"]
    worker_args = ["--filestore", str(config.filestore), "--workspace", str(config.workspace)]
    body = json.dumps(request).encode()
    result = subprocess.run(
        [*argv, "call", *worker_args, "rebrew.decompile_snapshot"],
        input=body,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout
    exec_reply = json.loads(result.stdout)
    assert exec_reply["source_snapshot_sha256"] == request["source_snapshot_sha256"]
    assert exec_reply["analysis_manifest_sha256"] == request["analysis_manifest_sha256"]
    # Same decompiler result over exec as in-process (test_real_decompiler_*):
    # a bare truthy ``code`` passes for a blank stub body.
    assert exec_reply["code"].strip()
    assert exec_reply["backend"] == "kuna"
    port = _free_port()
    token = secrets.token_hex(16)
    process = subprocess.Popen(
        [*argv, "serve", *worker_args, "--port", str(port), "--allowed-hosts", f"127.0.0.1:{port}"],
        env={**os.environ, "REBREW_OPS_TOKEN": token},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            if process.poll() is not None:
                pytest.fail(f"ops serve exited early with {process.returncode}")
            if time.monotonic() >= deadline:
                pytest.fail("ops serve did not start listening within 30s")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
        try:
            connection.request(
                "POST",
                "/rebrew.decompile_snapshot",
                body,
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
            assert response.status == 200, payload
            assert payload["analysis_manifest_sha256"] == request["analysis_manifest_sha256"]
            assert payload["source_snapshot_sha256"] == request["source_snapshot_sha256"]
            assert payload["code"].strip()
            assert payload["backend"] == "kuna"
            assert payload["code"] == exec_reply["code"]
        finally:
            connection.close()
    finally:
        process.terminate()
        process.wait(timeout=30)


def test_refuses_source_changed_during_decompilation(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, request = sample

    def change_source(
        _backend: str, _binary: Path, _va: int, root: Path, **_kw: object
    ) -> tuple[str, str]:
        (root / "src/mini/named.c").write_text("changed")
        return "int a0;\n*(char *)(a0 + 0x10) = 1;\n", "kuna"

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", change_source)
    status, result = _call(config, request)
    assert status == 400, result


def test_refuses_symlink_introduced_during_decompilation(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, request = sample

    def change_source(
        _backend: str, _binary: Path, _va: int, root: Path, **_kw: object
    ) -> tuple[str, str]:
        source = root / "src/mini/named.c"
        source.unlink()
        source.symlink_to(root / "rebrew-project.toml")
        return "int f(void) { return 0; }", "kuna"

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", change_source)
    status, result = _call(config, request)
    assert status == 400, result


def test_refuses_duplicate_request_key(sample: tuple[WorkerConfig, dict]) -> None:
    config, req = sample
    body = json.dumps(req).encode()
    body = body[:-1] + b',"backend":"kuna"}'
    status, _ = dispatch(config, "rebrew.decompile_snapshot", body)
    assert status == 400


def test_refuses_incomplete_source_manifest(sample: tuple[WorkerConfig, dict]) -> None:
    config, original = sample
    req = copy.deepcopy(original)
    manifest = json.loads(req["source_manifest"])
    manifest["complete"] = False
    req["source_manifest"] = _json(manifest)
    req["source_snapshot_sha256"] = _digest(req["source_manifest"])
    status, _ = _call(config, req)
    assert status == 400


@pytest.mark.parametrize(
    "field,value",
    [
        ("inventory_path", "missing.json"),
        ("report_path", "src/mini/function_structure.json"),
        ("unknown", "value"),
    ],
)
def test_refuses_unqualified_selected_capture_path(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch, field: str, value: str
) -> None:
    config, original = sample
    req = copy.deepcopy(original)
    capture = json.loads(req["analysis_manifest"])
    capture[field] = value
    req["analysis_manifest"] = _json(capture)
    req["analysis_manifest_sha256"] = _digest(req["analysis_manifest"])

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    status, _ = _call(config, req)
    assert status == 400


@pytest.mark.parametrize(
    "mutation",
    [
        "source_hash",
        "capture_hash",
        "generation",
        "source_file",
        "capture_file",
        "binary",
        "unknown",
    ],
)
def test_refuses_changed_inputs_before_decompiling(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    config, original = sample
    req = copy.deepcopy(original)
    if mutation == "source_hash":
        req["source_snapshot_sha256"] = "0" * 64
    elif mutation == "capture_hash":
        req["analysis_manifest_sha256"] = "0" * 64
    elif mutation == "generation":
        req["generation"] = "other"
    elif mutation == "source_file":
        req["files"][0]["size"] += 1
    elif mutation == "capture_file":
        req["analysis_files"][0]["digest"] = "0" * 64
    elif mutation == "binary":
        req["sha256"] = "0" * 64
    else:
        req["unexpected"] = True

    def forbidden(*_args: object, **_kw: object) -> tuple[str, str]:
        raise AssertionError("decompiler must not run")

    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", forbidden)
    status, result = _call(config, req)
    assert status == 400, result


def test_old_worker_refuses_new_operation(
    sample: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, req = sample
    monkeypatch.delitem(OPS, "rebrew.decompile_snapshot")
    status, _ = _call(config, req)
    assert status == 404
