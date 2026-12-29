"""Security scan against the source and analysis receipts, never the live project."""

from __future__ import annotations

import copy
import http.client
import json
import secrets
import threading
from pathlib import Path

import pytest
from test_named_snapshot import _digest, _json
from test_named_snapshot import intake as intake
from test_named_snapshot import sample as sample
from test_ops import _store
from typer.testing import CliRunner

from rebrew.app.main import app as umbrella
from rebrew.ops import OPS, OpsServer, WorkerConfig, dispatch


@pytest.fixture
def scan_request(sample: tuple[WorkerConfig, dict]) -> tuple[WorkerConfig, dict]:
    config, original = sample
    req = copy.deepcopy(original)
    req.pop("va")
    req.pop("backend")
    req["min_severity"] = "low"
    source = b"void vulnerable(char *dst, const char *src) { strcpy(dst, src); }\n"
    assert config.filestore is not None
    digest, key = _store(config.filestore, source)
    req["files"].append(
        {"path": "src/mini/vulnerable.c", "digest": digest, "size": len(source), "key": key}
    )
    req["files"].sort(key=lambda row: row["path"])
    doc = {
        "complete": True,
        "exclusions": [],
        "files": [{k: f[k] for k in ("digest", "path", "size")} for f in req["files"]],
        "origin": "files",
        "version": 1,
    }
    req["source_manifest"] = _json(doc)
    req["source_snapshot_sha256"] = _digest(req["source_manifest"])
    return config, req


def _call(config: WorkerConfig, req: dict) -> tuple[int, dict]:
    status, raw = dispatch(config, "rebrew.security_scan_snapshot", json.dumps(req).encode())
    return status, json.loads(raw)


def test_real_scan_uses_snapshot_and_relative_paths(
    scan_request: tuple[WorkerConfig, dict],
) -> None:
    config, req = scan_request
    live = Path(req["project_dir"]) / "src/mini/live-poison.c"
    live.parent.mkdir(parents=True, exist_ok=True)
    live.write_text("void poison(char *s) { gets(s); }\n")
    status, reply = _call(config, req)
    assert status == 200, reply
    result = reply["result"]
    assert result["root"] == "src/mini"
    # One gets() finding; ``count == len > 0`` also passes a duplicate or
    # spurious rule that still left the membership check true.
    assert result["count"] == len(result["findings"]) == 1, result
    assert result["findings"][0]["rule"] == "unbounded-copy"
    assert result["findings"][0]["file"] == "src/mini/vulnerable.c"
    assert all(
        not f["file"].startswith("/") and "live-poison" not in f["file"] for f in result["findings"]
    )
    assert all(
        reply[k] == req[k]
        for k in (
            "source_revision",
            "source_snapshot_sha256",
            "generation",
            "analysis_manifest_sha256",
        )
    )
    assert req["project_dir"] not in json.dumps(reply)


def test_severity_filter_and_refusal(scan_request: tuple[WorkerConfig, dict]) -> None:
    config, req = scan_request
    req["min_severity"] = "high"
    status, reply = _call(config, req)
    assert status == 200, reply
    result = reply["result"]
    # strcpy → one high unbounded-copy; a truthy findings list also passes
    # an extra medium finding that slipped the severity filter.
    assert result["count"] == len(result["findings"]) == 1, result
    assert result["findings"][0]["severity"] == "high"
    assert result["findings"][0]["rule"] == "unbounded-copy"
    req["min_severity"] = "unknown"
    status, _ = _call(config, req)
    assert status == 400


def test_exec_and_http_transport(scan_request: tuple[WorkerConfig, dict]) -> None:
    """The op answers alike through ``ops call`` and a served socket, both in this process.

    The worker process behind either transport is ``test_ops``'s to test.
    """
    config, req = scan_request
    worker_args = ["--filestore", str(config.filestore), "--workspace", str(config.workspace)]
    body = json.dumps(req).encode()
    result = CliRunner().invoke(
        umbrella, ["ops", "call", *worker_args, "rebrew.security_scan_snapshot"], input=body
    )
    assert result.exit_code == 0, result.stdout
    exec_reply = json.loads(result.stdout)
    exec_result = exec_reply["result"]
    # Pin the exact finding: a spurious rule or wrong file still satisfies count>0.
    assert exec_result["count"] == len(exec_result["findings"]) == 1, exec_result
    assert exec_result["findings"][0]["rule"] == "unbounded-copy"
    assert exec_result["findings"][0]["file"] == "src/mini/vulnerable.c"
    assert exec_reply["source_snapshot_sha256"] == req["source_snapshot_sha256"]
    token = secrets.token_hex(16)
    server = OpsServer(("127.0.0.1", 0), config, token, 1)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=120)
        try:
            connection.request(
                "POST",
                "/rebrew.security_scan_snapshot",
                body,
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
            assert response.status == 200, payload
            # Same finding over HTTP as over exec transport (see above).
            assert payload["result"]["count"] == len(payload["result"]["findings"]) == 1, payload
            assert payload["result"]["findings"][0]["rule"] == "unbounded-copy"
            assert payload["result"]["findings"][0]["file"] == "src/mini/vulnerable.c"
            assert payload["source_snapshot_sha256"] == req["source_snapshot_sha256"]
        finally:
            connection.close()
    finally:
        server.shutdown()
        thread.join(timeout=30)
        server.server_close()
    assert not thread.is_alive()


@pytest.mark.parametrize(
    "field", ["source_snapshot_sha256", "analysis_manifest_sha256", "generation"]
)
def test_refuses_mismatched_receipts(scan_request: tuple[WorkerConfig, dict], field: str) -> None:
    config, req = scan_request
    req[field] = "0" * 64
    status, _ = _call(config, req)
    assert status == 400


def test_refuses_changed_source_during_scan(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.security_scan as scanner

    config, req = scan_request
    original = scanner.scan_paths

    def mutate(paths: list[Path], *, strict: bool = False) -> list[dict]:
        findings = original(paths, strict=strict)
        next(path for path in paths if path.name == "vulnerable.c").write_text("changed")
        return findings

    monkeypatch.setattr(scanner, "scan_paths", mutate)
    status, _ = _call(config, req)
    assert status == 400


def test_refuses_unreadable_source(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.utils as utils

    config, req = scan_request
    original = utils.read_source_text

    def unreadable(path: Path) -> tuple[str, str]:
        if path.name == "vulnerable.c":
            raise OSError("unreadable")
        return original(path)

    monkeypatch.setattr(utils, "read_source_text", unreadable)
    status, _ = _call(config, req)
    assert status == 400


def test_refuses_missing_parser_before_scan(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.security_scan as scanner

    config, req = scan_request
    monkeypatch.setattr(scanner, "get_ts_parser", lambda: None)
    status, reply = _call(config, req)
    # A missing parser is a server-side engine failure, not a caller
    # refusal: 400 here would blame the request for a missing backend, and
    # a clean 200 with zero findings would read as a clean scan.
    assert status == 500, reply
    assert reply["error"] == "engine-error", reply
    assert "tree-sitter C parser is unavailable" in reply["detail"], reply


def test_refuses_parser_import_failure_during_scan(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.security_scan as scanner

    config, req = scan_request

    def unavailable(_text: str):
        raise ImportError("parser missing")

    monkeypatch.setattr(scanner, "parse_c_source", unavailable)
    status, reply = _call(config, req)
    # As with the missing parser: a 500 engine error naming the parser,
    # never a 400 blaming the snapshot or a 200 with no findings.
    assert status == 500, reply
    assert reply["error"] == "engine-error", reply
    assert "tree-sitter C parser is unavailable" in reply["detail"], reply


def test_refuses_unscanned_retained_file(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.source.discovery as sources

    config, req = scan_request
    monkeypatch.setattr(sources, "iter_sources", lambda *_args: [])
    status, _ = _call(config, req)
    assert status == 400


def test_refuses_analysis_only_source_in_scan_tree(scan_request: tuple[WorkerConfig, dict]) -> None:
    config, req = scan_request
    data = b"void internal(char *p) { gets(p); }\n"
    assert config.filestore is not None
    digest, key = _store(config.filestore, data)
    path = "src/mini/internal-analysis.c"
    capture = json.loads(req["analysis_manifest"])
    capture["entries"].append(
        {
            "path": path,
            "kind": "file",
            "role": "analysis",
            "size": len(data),
            "digest": digest,
            "object_key": key,
        }
    )
    capture["entries"].sort(key=lambda row: row["path"])
    req["analysis_files"].append({"path": path, "digest": digest, "size": len(data), "key": key})
    req["analysis_files"].sort(key=lambda row: row["path"])
    req["analysis_manifest"] = _json(capture)
    req["analysis_manifest_sha256"] = _digest(req["analysis_manifest"])
    status, _ = _call(config, req)
    assert status == 400


def test_old_worker_refuses_new_op(
    scan_request: tuple[WorkerConfig, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, req = scan_request
    monkeypatch.delitem(OPS, "rebrew.security_scan_snapshot")
    status, _ = _call(config, req)
    assert status == 404
