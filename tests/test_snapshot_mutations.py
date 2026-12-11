"""Retained source operations keep the original snapshot and live tree isolated."""

import base64
import contextlib
import hashlib
import http.server
import json
import os
import threading
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Generator

import pytest
from ops_in_process import install_in_process_rebrew
from recompile_stub import serve_recompile
from source_util import write_source

from rebrew import ops
from rebrew.metadata.data import set_data_fields_batch
from rebrew.ops import snapshot_mutations as ops_snapshot

pytestmark = pytest.mark.usefixtures("compiling_ops_in_process")


@pytest.fixture(autouse=True)
def _in_process_rebrew(monkeypatch: pytest.MonkeyPatch) -> None:
    install_in_process_rebrew(monkeypatch)


_VARIANT_RESULT = {
    "source": "src/add.c",
    "symbol": "_add",
    "mode": "ga",
    "generations": 1,
    "pop_size": 1,
    "best_score": 1.0,
    "exact": True,
    "elapsed_sec": 0.0,
    "stagnant_gens": 0,
    "restarts": 0,
    "seed": 1,
}
_DECOMPME_PREVIEW = {
    "dry_run": True,
    "compiler": "msvc6.0",
    "platform": "win32",
    "flags": "/O2",
    "context": "",
    "context_sha256": hashlib.sha256(b"").hexdigest(),
    "source_file": "src/add.c",
    "va": "0x00401000",
    "target_obj_bytes": 11,
}


def test_retained_proposals_and_candidate(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
    filestore, workspace = tmp_path / "objects", tmp_path / "workspace"
    filestore.mkdir()
    workspace.mkdir()
    binary = (Path(__file__).parent / "fixtures" / "mini_pe.exe").read_bytes()
    binary_sha = hashlib.sha256(binary).hexdigest()

    def store(data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        key = f"objects/{digest}"
        path = filestore / key
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        return digest, key

    _, binary_key = store(binary)
    project = b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\nformat="pe"\narch="x86_32"\nreversed_dir="src"\n'
    source = b"/* ADDRESS: mini 0x00401000 */\nint add(int a, int b) { return a-b; }\n"
    fixture = tmp_path / "source-fixture"
    (fixture / "src").mkdir(parents=True)
    write_source(
        fixture / "src/add.c",
        source.decode(),
        metadata_dir=fixture,
        metadata_fields={"mini.0x00401000": {"kind": "FUNCTION", "size": 11}},
    )
    metadata = (fixture / "rebrew-functions.toml").read_bytes()
    set_data_fields_batch(
        fixture, [{"module": "mini", "va": 0x401000, "fields": {"name": "g_old", "size": 4}}]
    )
    data_metadata = (fixture / "rebrew-data.toml").read_bytes()
    files = []
    for name, data in (
        ("rebrew-project.toml", project),
        ("src/add.c", source),
        ("src/function_structure.json", b'{"functions": []}'),
        ("rebrew-functions.toml", metadata),
        ("rebrew-data.toml", data_metadata),
    ):
        digest, key = store(data)
        files.append({"path": name, "digest": digest, "size": len(data), "key": key})
    source_key = files[1]["key"]
    assert isinstance(source_key, str)
    live = workspace / "live"
    live.mkdir()
    (live / "sentinel").write_text("unchanged")
    seen = []

    def run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
        assert root != live and "--target=mini" in args
        seen.append(root)
        if args[:2] == ["source", "rename"]:
            (root / "src/add.c").write_text("int renamed;\n")
            return {
                "kind": "function",
                "old_name": "add",
                "new_name": "renamed",
                "files": [],
                "rows": [],
                "move": None,
                "notes": [],
                "files_updated": 1,
                "dry_run": False,
            }
        if args[:2] == ["export", "decompme"]:
            assert "--dry-run" in args
            assert (root / "src/add.c").read_text() == "int candidate;\n"
            return dict(_DECOMPME_PREVIEW)
        if args[:2] == ["match", "run"]:
            output = Path(
                next(arg.removeprefix("--output=") for arg in args if arg.startswith("--output="))
            )
            assert output.parent == root and output.is_dir()
            best = output / "best.c"
            best.write_text("int best;\n")
            return {
                **_VARIANT_RESULT,
                "best_source_path": str(best),
                "source": str(root / "src/add.c"),
            }
        return {}

    real_run = ops.run_rebrew
    real_refusal = ops.remote_header_refusal
    monkeypatch.setattr(ops, "run_rebrew", run)
    monkeypatch.setattr(ops, "remote_header_refusal", lambda *args: None)
    config = ops.WorkerConfig(filestore.resolve(), workspace.resolve())
    request = {
        "files": files,
        "rebrew_target": "mini",
        "sha256": binary_sha,
        "binary_key": binary_key,
        "operation": "rename",
        "kind": "function",
        "old_name": "add",
        "new_name": "renamed",
    }
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    proposal = json.loads(body)
    changed = next(item for item in proposal["files"] if item["path"] == "src/add.c")
    assert base64.b64decode(changed["content"]) == b"int renamed;\n"
    assert (filestore / source_key).read_bytes() == source
    assert (live / "sentinel").read_text() == "unchanged"
    candidate = "int candidate;\n"
    request.update(
        operation="decompme",
        context_mode="none",
        va=0x401000,
        size=11,
        source="src/add.c",
        candidate=candidate,
        candidate_sha256=hashlib.sha256(candidate.encode()).hexdigest(),
        dry_run=True,
    )
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    assert json.loads(body) == {
        "result": _DECOMPME_PREVIEW,
        "remote_compile": {"count": 0, "billed_undelivered": 0, "unsettled": 0, "wait_ms": 0},
    }
    request.pop("context_mode")
    request.update(operation="variants", generations=1, population=1)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    variant = json.loads(body)["result"]
    assert variant["best_source"] == "int best;\n"
    assert variant["best_source_sha256"] == hashlib.sha256(b"int best;\n").hexdigest()
    assert variant["source"] == "src/add.c" and "best_source_path" not in variant
    stale = b"int stale;\n"
    digest, key = store(stale)
    request["files"] = [
        *files,
        {"path": "output/ga_runs/best.c", "digest": digest, "size": len(stale), "key": key},
    ]
    status, _ = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 400
    request["files"] = files
    request["operation"] = "decompme"
    request["context_mode"] = "none"
    request["candidate_sha256"] = "0" * 64
    status, _ = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 400
    request["candidate_sha256"] = hashlib.sha256(candidate.encode()).hexdigest()
    request["source"] = "../outside.c"
    status, _ = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 400
    request["source"] = "src/add.c"

    def mutate_other(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
        (root / "src/function_structure.json").write_text("tampered")
        return {}

    monkeypatch.setattr(ops, "run_rebrew", mutate_other)
    status, _ = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 400
    assert all(not root.exists() for root in seen)
    monkeypatch.setattr(ops, "run_rebrew", real_run)
    request.pop("context_mode")
    request.update(
        operation="rename", kind="function", old_name="add", new_name="plus", dry_run=True
    )
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    preview = json.loads(body)["files"]
    assert str(workspace) not in json.dumps(json.loads(body)["result"])
    assert {item["path"]: item["digest"] for item in preview} == {
        item["path"]: item["digest"] for item in files
    }
    assert (filestore / source_key).read_bytes() == source
    request["dry_run"] = False
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    proposal = json.loads(body)
    assert str(workspace) not in json.dumps(proposal["result"])
    assert any(b"plus" in base64.b64decode(item["content"]) for item in proposal["files"])
    assert (filestore / source_key).read_bytes() == source
    annotated = "/* ADDRESS: mini 0x00401000 */\nint add(int a, int b) { return a+b; }\n"
    request.update(
        operation="decompme",
        context_mode="none",
        dry_run=True,
        source="src/add.c",
        candidate=annotated,
        candidate_sha256=hashlib.sha256(annotated.encode()).hexdigest(),
    )
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    assert json.loads(body)["result"]["dry_run"] is True
    assert str(workspace) not in json.dumps(json.loads(body)["result"])
    request.pop("context_mode")
    request.update(operation="data-set", va=0x401000, size=0, kind="", name="g_new", dry_run=True)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    preview = json.loads(body)["files"]
    assert {item["path"]: item["digest"] for item in preview} == {
        item["path"]: item["digest"] for item in files
    }
    request["dry_run"] = False
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    proposal = json.loads(body)["files"]
    entry = next(item for item in proposal if item["path"] == "rebrew-data.toml")
    assert b"g_new" in base64.b64decode(entry["content"])
    # A recompile older than include bundles cannot take the candidate's
    # project header, so a variant search over it is refused before it runs.
    monkeypatch.setattr(ops, "remote_header_refusal", real_refusal)
    posted = serve_recompile(monkeypatch, features=None)
    header = b"#define ONE 1\n"
    digest, key = store(header)
    with_header = '#include "local.h"\nint add(int a, int b) { return ONE; }\n'
    request.update(
        files=[*files, {"path": "src/local.h", "digest": digest, "size": len(header), "key": key}],
        operation="variants",
        size=11,
        generations=1,
        population=1,
        candidate=with_header,
        candidate_sha256=hashlib.sha256(with_header.encode()).hexdigest(),
    )
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    refusal = json.loads(body)
    assert (status, refusal["error"]) == (422, "remote-compile-headers"), body
    assert "does not accept include bundles" in refusal["detail"]
    assert posted == []


def _renamed_candidate_request(
    tmp_path: Path, operation: str
) -> tuple[ops.WorkerConfig, dict[str, Any]]:
    """A retained project whose registry names 0x401000 `fcn_00401000`, with a candidate anchored as `add`."""
    filestore, workspace = tmp_path / "objects", tmp_path / "workspace"
    (filestore / "objects").mkdir(parents=True)
    workspace.mkdir()
    binary = (Path(__file__).parent / "fixtures" / "mini_pe.exe").read_bytes()
    files = []
    for name, data in (
        ("original/mini", binary),
        (
            "rebrew-project.toml",
            b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\n'
            b'format="pe"\narch="x86_32"\nreversed_dir="src"\n',
        ),
        (
            "src/notepad/fcn_00401000.c",
            b"/* ADDRESS: MINI 0x00401000 */\nvoid fcn_00401000(void) {}\n",
        ),
        ("src/function_structure.json", b'{"functions": []}'),
        (
            "rebrew-functions.toml",
            b'format = 3\n\n["MINI.0x00401000"]\nfile = "src/notepad/fcn_00401000.c"\n'
            b'symbol = "_fcn_00401000"\nname = "fcn_00401000"\nkind = "FUNCTION"\nsize = 11\n',
        ),
    ):
        digest = hashlib.sha256(data).hexdigest()
        (filestore / "objects" / digest).write_bytes(data)
        files.append(
            {"path": name, "digest": digest, "size": len(data), "key": f"objects/{digest}"}
        )
    candidate = (
        "/* ADDRESS: MINI 0x00401000 */\nint __stdcall add(int a, int b) { return a + b; }\n"
    )
    request = {
        "files": files[1:],
        "rebrew_target": "mini",
        "sha256": files[0]["digest"],
        "binary_key": files[0]["key"],
        "operation": operation,
        "source": "src/notepad/fcn_00401000.c",
        "va": 0x401000,
        "size": 11,
        "dry_run": True,
        "candidate": candidate,
        "candidate_sha256": hashlib.sha256(candidate.encode()).hexdigest(),
    }
    return ops.WorkerConfig(filestore.resolve(), workspace.resolve()), request


@pytest.mark.parametrize(
    ("fields", "detail"),
    [
        ({}, "requires context_mode"),
        ({"context_mode": "other"}, "requires context_mode"),
        ({"context_mode": "project", "dry_run": False}, "requires a 64-digit context_sha256"),
        ({"context_mode": "none", "context_sha256": None}, "only to project-context uploads"),
    ],
)
def test_retained_decompme_requires_a_valid_context_choice(
    tmp_path: Path, fields: dict[str, Any], detail: str
) -> None:
    config, request = _renamed_candidate_request(tmp_path, "decompme")
    request.update(fields)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    reply = json.loads(body)
    assert (status, reply.get("error")) == (400, "invalid-request"), body
    assert detail in reply["detail"]


@pytest.mark.parametrize("mode", ["none", "project"])
def test_retained_decompme_upload_matches_the_context_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    config, request = _renamed_candidate_request(tmp_path, "decompme")
    assert config.filestore is not None
    header = b"typedef struct SharedWidth { int width; } SharedWidth;\n"
    digest = hashlib.sha256(header).hexdigest()
    key = f"objects/{digest}"
    (config.filestore / key).write_bytes(header)
    request["files"].append(
        {"path": "src/library_shared.h", "size": len(header), "digest": digest, "key": key}
    )
    request["context_mode"] = mode

    received: list[dict[str, bytes]] = []
    registry_reads: list[str] = []

    class ScratchServer(http.server.BaseHTTPRequestHandler):
        def reply(self, value: object) -> None:
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            registry_reads.append(self.path)
            self.reply({"compilers": {"msvc6.0": {}}})

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            parts = BytesParser(policy=policy.default).parsebytes(
                f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode() + raw
            )
            fields = {}
            for part in parts.iter_parts():
                payload = part.get_payload(decode=True)
                assert isinstance(payload, bytes)
                fields[str(part.get_param("name", header="content-disposition"))] = payload
            received.append(fields)
            self.reply({"slug": "preview", "claim_token": "claim"})

        @override
        def log_message(self, format: str, *args: Any) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), ScratchServer) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            monkeypatch.setenv("REBREW_DECOMPME_API", f"http://127.0.0.1:{server.server_port}")
            status, body = ops.dispatch(
                config, "rebrew.retained_source_operation", json.dumps(request).encode()
            )
            assert status == 200, body
            preview = json.loads(body)["result"]
            assert "context_bytes" not in preview
            context = preview["context"]
            assert preview["context_sha256"] == hashlib.sha256(context.encode()).hexdigest()
            if mode == "project":
                assert header.decode().strip() in context
            else:
                assert context == ""
            assert received == registry_reads == []

            request["dry_run"] = False
            if mode == "project":
                request["context_sha256"] = "0" * 64
                status, body = ops.dispatch(
                    config, "rebrew.retained_source_operation", json.dumps(request).encode()
                )
                assert status == 409, body
                assert json.loads(body) == {
                    "error": "decompme-context-changed",
                    "status": 409,
                    "detail": "the context changed since the preview; preview again",
                    "remote_compile": {
                        "count": 0,
                        "billed_undelivered": 0,
                        "unsettled": 0,
                        "wait_ms": 0,
                    },
                }
                assert received == registry_reads == []
                request["context_sha256"] = preview["context_sha256"]
            status, body = ops.dispatch(
                config, "rebrew.retained_source_operation", json.dumps(request).encode()
            )
            assert status == 200, body
            [uploaded] = received
            assert uploaded["context"] == context.encode("utf-8")
            assert uploaded["source_code"] == request["candidate"].encode()
            assert uploaded["target_obj"]
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize("custom_syntax", [False, True])
def test_a_retained_decompme_export_uses_the_builtin_address_pattern(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, custom_syntax: bool
) -> None:
    monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
    config, request = _renamed_candidate_request(tmp_path, "decompme")
    request["context_mode"] = "none"
    assert config.filestore is not None
    if custom_syntax:
        for entry in request["files"]:
            data = (config.filestore / entry["key"]).read_bytes()
            if entry["path"] == "rebrew-project.toml":
                data += (
                    b"\n[project.address_comments]\n"
                    b"regex = 'NATIVE (?P<module>\\S+)@(?P<va>0x[0-9a-fA-F]+)'\n"
                    b"template = '/* NATIVE $module@$va */'\n"
                )
            elif entry["path"] == request["source"]:
                data = data.replace(b"ADDRESS: MINI ", b"NATIVE MINI@")
            else:
                continue
            digest = hashlib.sha256(data).hexdigest()
            entry.update(key=f"objects/{digest}", digest=digest, size=len(data))
            (config.filestore / entry["key"]).write_bytes(data)
        request["candidate"] = request["candidate"].replace("ADDRESS: MINI ", "NATIVE MINI@")
        request["candidate_sha256"] = hashlib.sha256(request["candidate"].encode()).hexdigest()
    stored = {e["key"]: (config.filestore / e["key"]).read_bytes() for e in request["files"]}
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    reply = json.loads(body)
    if custom_syntax:
        assert (status, reply["error"]) == (400, "invalid-request"), body
        assert "address_comments.regex" in reply["detail"]
    else:
        assert status == 200, body
        assert reply["result"]["dry_run"] is True
    assert {
        e["key"]: (config.filestore / e["key"]).read_bytes() for e in request["files"]
    } == stored


def _without_wall_clock(reply: dict[str, Any]) -> dict[str, Any]:
    """A ``rebrew.retained_source_operation`` reply without its wall-clock members.

    They are the variant search's ``result.elapsed_sec`` and ``remote_compile.wait_ms``
    (``rebrew.ops.replies``); the search runs in a child command, whose clock a test cannot pin.
    """
    out = dict(reply)
    for member, key in (("result", "elapsed_sec"), ("remote_compile", "wait_ms")):
        if isinstance(out.get(member), dict):
            out[member] = {name: value for name, value in out[member].items() if name != key}
    return out


@contextlib.contextmanager
def _scratch_service(monkeypatch: pytest.MonkeyPatch) -> Generator[list[str]]:
    """A decomp.me double at the HTTP boundary; yields the slugs it issued, one per upload."""
    issued: list[str] = []
    # Handler threads mint slugs from ``len(issued)``; without a lock two
    # concurrent uploads can read the same length and issue duplicate slugs.
    issued_lock = threading.Lock()

    class ScratchServer(http.server.BaseHTTPRequestHandler):
        def reply(self, value: object) -> None:
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self.reply({"compilers": {"msvc6.0": {}}})

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            with issued_lock:
                issued.append(f"slug{len(issued) + 1}")
                slug = issued[-1]
            self.reply({"slug": slug, "claim_token": f"claim{slug.removeprefix('slug')}"})

        @override
        def log_message(self, format: str, *args: Any) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), ScratchServer) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        monkeypatch.setenv("REBREW_DECOMPME_API", f"http://127.0.0.1:{server.server_port}")
        try:
            yield issued
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_a_decompme_upload_leaves_every_retained_operation_on_the_worker_as_it_was(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One tenant's upload writes nothing the worker's next retained operation trips over,
    and keeps no worker-wide ledger that answers another tenant's upload."""
    config, upload = _renamed_candidate_request(tmp_path / "a", "decompme")
    upload.update(context_mode="none", dry_run=False)
    upload["attribution"] = {"org": "org-a", "project": "a", "user": "user-a", "job": "job-a"}
    kinds = sorted(ops_snapshot.OPERATIONS)
    # The second tenant's snapshot: its own requests, staged in the same worker and filestore
    # (the fixture's files, so the same object keys).
    other = {kind: _renamed_candidate_request(tmp_path / f"b-{kind}", kind)[1] for kind in kinds}
    other["decompme"]["context_mode"] = "none"

    def answers() -> dict[str, tuple[int, Any]]:
        out = {}
        for kind in kinds:
            status, body = ops.dispatch(
                config, "rebrew.retained_source_operation", json.dumps(other[kind]).encode()
            )
            out[kind] = (status, _without_wall_clock(json.loads(body)))
        return out

    with _scratch_service(monkeypatch) as issued:
        before = answers()
        status, body = ops.dispatch(
            config, "rebrew.retained_source_operation", json.dumps(upload).encode()
        )
        assert status == 200, body
        assert json.loads(body)["result"]["slug"] == "slug1"
        assert answers() == before
        # The second tenant's own upload of the same snapshot is its own scratch.
        status, body = ops.dispatch(
            config,
            "rebrew.retained_source_operation",
            json.dumps({**other["decompme"], "dry_run": False}).encode(),
        )
        assert status == 200, body
        assert json.loads(body)["result"]["slug"] == "slug2"
        assert issued == ["slug1", "slug2"]
    assert config.workspace is not None
    assert not (config.workspace / ".rebrew").exists()


@pytest.mark.supervised
def test_a_supervised_decompme_upload_goes_to_the_workers_decompme_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The op's supervised child, and the ``rebrew export decompme`` it starts, upload where the
    worker's ``REBREW_DECOMPME_API`` points, never to the public decomp.me it defaults to.

    The test session itself points ``REBREW_DECOMPME_API`` at a closed loopback port
    (``tests/pytest_ansi_env.py``), so a test without its own double reaches no real host.
    """
    from rebrew.config import DECOMPME_API_ENV

    assert os.environ[DECOMPME_API_ENV].startswith("http://127.0.0.1:")
    config, upload = _renamed_candidate_request(tmp_path, "decompme")
    upload.update(context_mode="none", dry_run=False)
    with _scratch_service(monkeypatch) as issued:
        status, body = ops.dispatch(
            config, "rebrew.retained_source_operation", json.dumps(upload).encode()
        )
    assert status == 200, body
    assert json.loads(body)["result"]["slug"] == "slug1"
    assert issued == ["slug1"]


@pytest.mark.parametrize(
    "path", [".rebrew/decompme-uploads.json", "src/notepad/.rebrew/extern-names.json"]
)
def test_a_retained_manifest_may_not_carry_engine_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """A snapshot's ``.rebrew/`` is engine state: a manifest naming a file in it is refused,
    so a shipped ledger cannot answer an upload that never happened."""
    config, request = _renamed_candidate_request(tmp_path, "decompme")
    request.update(context_mode="none", dry_run=False)
    assert config.filestore is not None
    ledger = json.dumps(
        {"0" * 64: {"slug": "forged", "claim_token": "forged", "api": "x", "at": "0"}}
    ).encode()
    digest = hashlib.sha256(ledger).hexdigest()
    (config.filestore / "objects" / digest).write_bytes(ledger)
    request["files"].append(
        {"path": path, "digest": digest, "size": len(ledger), "key": f"objects/{digest}"}
    )
    with _scratch_service(monkeypatch) as issued:
        status, body = ops.dispatch(
            config, "rebrew.retained_source_operation", json.dumps(request).encode()
        )
    reply = json.loads(body)
    assert (status, reply["error"], reply["detail"]) == (
        400,
        "invalid-request",
        "retained source manifest names engine state",
    )
    assert issued == []


@pytest.mark.parametrize("order", ["file-first", "dir-first"])
def test_a_manifest_naming_a_file_and_a_path_below_it_is_an_invalid_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, order: str
) -> None:
    """`a` and `a/b` cannot both be staged: the caller's manifest, not an engine fault."""
    config, request = _renamed_candidate_request(tmp_path, "decompme")
    request.update(context_mode="none", dry_run=False)
    assert config.filestore is not None
    data = b"int x;\n"
    digest = hashlib.sha256(data).hexdigest()
    (config.filestore / "objects" / digest).write_bytes(data)
    entries = [
        {"path": path, "digest": digest, "size": len(data), "key": f"objects/{digest}"}
        for path in ("extra", "extra/inner.c")
    ]
    request["files"].extend(entries if order == "file-first" else entries[::-1])
    with _scratch_service(monkeypatch) as issued:
        status, body = ops.dispatch(
            config, "rebrew.retained_source_operation", json.dumps(request).encode()
        )
    reply = json.loads(body)
    assert (status, reply["error"]) == (400, "invalid-request"), reply
    assert "extra" in reply["detail"]
    assert issued == []


def test_a_proposal_returns_no_engine_state(tmp_path: Path, monkeypatch: Any) -> None:
    """What a retained command writes under ``.rebrew/`` (a source backup) stays with the engine."""
    from rebrew.ops.handlers_analysis import run_rebrew_child

    config, request = _renamed_candidate_request(tmp_path, "data-set")
    request["dry_run"] = False

    def run(args: Any, root: Path, timeout: int, **kwargs: Any) -> Any:
        result = run_rebrew_child(
            args,
            root,
            timeout,
            outcome_exit=kwargs.get("outcome_exit", False),
            skipped_file=tmp_path / "skipped.json",
            environment=kwargs.get("environment"),
        )
        backups = root / ".rebrew" / "source-backups"
        backups.mkdir(parents=True, exist_ok=True)
        (backups / "fcn_00401000.c").write_text("int fcn_00401000(void);\n", encoding="utf-8")
        return result

    monkeypatch.setattr(ops, "run_rebrew", run)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    paths = [entry["path"] for entry in json.loads(body)["files"]]
    assert paths and [path for path in paths if ".rebrew" in Path(path).parts] == []


def test_a_variant_search_on_a_locally_compiling_worker_is_refused(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Variants compiles the retained snapshot, so it takes the gate every retained compile takes."""
    monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
    config, request = _renamed_candidate_request(tmp_path, "variants")
    request.update(generations=1, population=1)
    ran: list[Any] = []
    monkeypatch.setattr(ops, "run_rebrew", lambda args, *a, **k: ran.append(args) or {})
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    reply = json.loads(body)
    assert status != 200, body
    assert "private recompile service" in reply["detail"]
    assert ran == []


def test_a_variant_search_of_a_renamed_candidate_scans_and_keeps_the_renamed_registry(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from rebrew.compare.coff_reloc import build_name_to_va
    from rebrew.config import load_config

    monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
    config, request = _renamed_candidate_request(tmp_path, "variants")
    request.update(generations=1, population=1)
    seen = []

    def run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(build_name_to_va(load_config(root, target="mini")))
        return dict(_VARIANT_RESULT)

    monkeypatch.setattr(ops, "run_rebrew", run)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    assert seen[0]["_add@8"] == 0x401000

    def promote(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
        from rebrew.metadata.functions import update_source_status

        update_source_status(root, "EXACT", "MINI", 0x401000, force=True)
        return {}

    monkeypatch.setattr(ops, "run_rebrew", promote)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert (status, json.loads(body)["detail"]) == (400, "retained source changed during execution")


@pytest.mark.parametrize(
    ("operation", "detail"),
    [
        ("rename", "is not a valid C identifier"),
        ("split", "at least two function definitions to split"),
        ("merge", "at least two source files"),
    ],
)
def test_a_retained_refactor_refusal_is_an_invalid_request(
    tmp_path: Path, operation: str, detail: str
) -> None:
    config, request = _renamed_candidate_request(tmp_path, operation)
    source = request["source"]
    request.pop("va")
    if operation == "rename":
        request.update(kind="function", old_name="fcn_00401000", new_name="not a name")
    elif operation == "merge":
        request.update(sources=[source, source], output="src/merged.c")
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    refusal = json.loads(body)
    assert (status, refusal["error"]) == (400, "invalid-request"), body
    assert detail in refusal["detail"]


#: Two functions with rows, for a split of one file or a merge of its halves.
_BOTH = (
    "/* ADDRESS: mini 0x00401000 */\nint add(int a, int b) { return a + b; }\n\n"
    "/* ADDRESS: mini 0x00401010 */\nint sub(int a, int b) { return a - b; }\n"
)


def _retained_refactor(tmp_path: Path, operation: str) -> tuple[ops.WorkerConfig, dict[str, Any]]:
    """A retained project and a request for a real `rebrew source split` or `merge` child."""
    filestore, workspace = tmp_path / "objects", tmp_path / "workspace"
    (filestore / "objects").mkdir(parents=True)
    workspace.mkdir()

    def store(path: str, data: bytes) -> dict[str, Any]:
        digest = hashlib.sha256(data).hexdigest()
        (filestore / "objects" / digest).write_bytes(data)
        return {"path": path, "digest": digest, "size": len(data), "key": f"objects/{digest}"}

    binary = (Path(__file__).parent / "fixtures" / "mini_pe.exe").read_bytes()
    binary_entry = store("original/mini", binary)
    fixture = tmp_path / "fixture"
    (fixture / "src").mkdir(parents=True)
    rows = {
        "mini.0x00401000": {"kind": "FUNCTION", "size": 11},
        "mini.0x00401010": {"kind": "FUNCTION", "size": 11},
    }
    if operation == "split":
        write_source(fixture / "src/both.c", _BOTH, metadata_dir=fixture, metadata_fields=rows)
        sources = ["src/both.c"]
    else:
        first, second = _BOTH.split("\n\n")
        add, sub = ({key: value} for key, value in rows.items())
        write_source(fixture / "src/a.c", first + "\n", metadata_dir=fixture, metadata_fields=add)
        write_source(fixture / "src/b.c", second, metadata_dir=fixture, metadata_fields=sub)
        sources = ["src/a.c", "src/b.c"]
    project = (
        b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\n'
        b'format="pe"\narch="x86_32"\nreversed_dir="src"\n'
    )
    files = [
        store("rebrew-project.toml", project),
        store("src/function_structure.json", b'{"functions": []}'),
        store("rebrew-functions.toml", (fixture / "rebrew-functions.toml").read_bytes()),
        *(store(path, (fixture / path).read_bytes()) for path in sources),
    ]
    request: dict[str, Any] = {
        "files": files,
        "rebrew_target": "mini",
        "sha256": binary_entry["digest"],
        "binary_key": binary_entry["key"],
        "operation": operation,
        "dry_run": False,
    }
    if operation == "split":
        request.update(source="src/both.c", va=0x401000)
    else:
        request.update(source="src/a.c", sources=sources, output="src/ab.c")
    return ops.WorkerConfig(filestore.resolve(), workspace.resolve()), request


@pytest.mark.parametrize("operation", ["split", "merge"])
def test_a_retained_split_or_merge_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
    config, request = _retained_refactor(tmp_path, operation)
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    reply = json.loads(body)
    assert reply["result"]["dry_run"] is False
    assert "rebrew-functions.toml" in {entry["path"] for entry in reply["files"]}


def test_a_retained_split_rerun_on_its_own_result_reports_already_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client repeating a split its snapshot already holds gets ``already_split``."""
    monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
    config, request = _retained_refactor(tmp_path, "split")
    status, body = ops.dispatch(
        config, "rebrew.retained_source_operation", json.dumps(request).encode()
    )
    assert status == 200, body
    first = json.loads(body)
    assert "already_split" not in first["result"]
    files = []
    for entry in first["files"]:
        digest = entry["digest"]
        (tmp_path / "objects" / "objects" / digest).write_bytes(base64.b64decode(entry["content"]))
        files.append(
            {
                "path": entry["path"],
                "digest": digest,
                "size": entry["size"],
                "key": f"objects/{digest}",
            }
        )
    status, body = ops.dispatch(
        config,
        "rebrew.retained_source_operation",
        json.dumps({**request, "files": files}).encode(),
    )
    assert status == 200, body
    rerun = json.loads(body)["result"]
    assert (rerun["already_split"], rerun["count"], rerun["dry_run"]) == (True, 1, False)
    assert rerun["files"][0]["retargeted"] == []
    # A mistyped address on the same snapshot is not a replay of that split.
    status, body = ops.dispatch(
        config,
        "rebrew.retained_source_operation",
        json.dumps({**request, "files": files, "va": 0x401001}).encode(),
    )
    assert status == 400, body
    assert "No function row for VA 0x00401001" in json.loads(body)["detail"]
