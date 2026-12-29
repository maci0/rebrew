"""Checkpoint CLI against committed and live metadata."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from bin_util import make_pe
from typer.testing import CliRunner

from rebrew.config import ProjectConfig
from rebrew.metadata_cli import app
from rebrew.verify import checkpoint


@pytest.fixture
def checkpoint_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "rebrew-functions.d"
    store.mkdir()
    (tmp_path / "rebrew-functions.toml").write_text("format = 3\n", encoding="utf-8")
    fragment = store / "rows.toml"
    fragment.write_text(
        'format = 3\n["A.0x401000"]\nstatus = "EXACT"\nfile = "src/a.c"\n',
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.com",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.com",
    }
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "baseline"]):
        subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
    fragment.write_text(
        'format = 3\n["A.0x401000"]\nstatus = "RELOC"\nfile = "src/a.c"\n'
        '["B.0x401000"]\nstatus = "STUB"\nfile = "src/b.c"\n',
        encoding="utf-8",
    )
    cfg = SimpleNamespace(root=tmp_path, metadata_dir=tmp_path, all_targets=["a", "b"])
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **_: cfg)
    return tmp_path


class TestCheckpoint:
    @pytest.mark.parametrize(
        ("measured", "obj_size"), [("NEAR_MATCHING", 16), ("SIZE_MISMATCH", 15)]
    )
    def test_reports_falls_overclaims_and_reviewed_exceptions(
        self,
        checkpoint_project: Path,
        monkeypatch: pytest.MonkeyPatch,
        measured: str,
        obj_size: int,
    ) -> None:
        def measure(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            assert "--all-targets" in command and "--no-promote" in command
            assert command[1:3] == ["-P", "-m"]  # project cwd cannot shadow the package
            assert kwargs["cwd"] == checkpoint_project
            reports = {
                "a": {
                    "functions_checked": True,
                    "results": [{"module": "A", "va": "0x401000", "status": "NEAR_MATCHING"}],
                },
                "b": {
                    "functions_checked": True,
                    "results": [
                        {
                            "module": "B",
                            "va": "0x401000",
                            "status": measured,
                            "size": 16,
                            "obj_size": obj_size,
                        }
                    ],
                },
            }
            return subprocess.CompletedProcess(
                command, 1, json.dumps({"targets": reports}).encode(), b""
            )

        monkeypatch.setattr(checkpoint, "run_process_group", measure)
        exceptions = checkpoint_project / "exceptions"
        exceptions.write_text("B 0x401000 shaping stub\n", encoding="utf-8")
        result = CliRunner().invoke(app, ["checkpoint", "--exceptions", str(exceptions), "--json"])
        assert result.exit_code == 1
        report = json.loads(result.stdout)
        assert (report["total"], report["failed"], report["unmeasured"]) == (3, 2, 0)
        assert [(item["kind"], item["exception"]) for item in report["items"]] == [
            ("fall", None),
            ("overclaim", None),
            ("stub", "shaping stub"),
        ]
        assert report["items"][-1]["new"] == measured

    def test_a_measured_placeholder_is_no_finding(
        self, checkpoint_project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reports = {
            target: {
                "functions_checked": True,
                "results": [{"module": module, "va": "0x401000", "status": status, "size": 16}],
            }
            for target, module, status in (("a", "A", "RELOC"), ("b", "B", "STUB"))
        }
        monkeypatch.setattr(
            checkpoint,
            "run_process_group",
            lambda command, **_: subprocess.CompletedProcess(
                command, 1, json.dumps({"targets": reports}).encode(), b""
            ),
        )
        result = CliRunner().invoke(app, ["checkpoint", "--json"])
        assert [item["kind"] for item in json.loads(result.stdout)["items"]] == ["fall"]

    def test_incomplete_target_report_is_an_error(
        self, checkpoint_project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            checkpoint,
            "run_process_group",
            lambda *args, **kwargs: subprocess.CompletedProcess([], 0, b'{"targets":{}}', b""),
        )
        result = CliRunner().invoke(app, ["checkpoint", "--json"])
        assert result.exit_code == 2
        assert "target inventory differs" in result.stderr

    def test_committed_bom_blob_loads(self, tmp_path: Path) -> None:
        """A committed BOM blob parses; git_text utf-8 keeps U+FEFF for tomllib."""
        store = tmp_path / "rebrew-functions.d"
        store.mkdir()
        (tmp_path / "rebrew-functions.toml").write_text("format = 3\n", encoding="utf-8")
        fragment = store / "rows.toml"
        fragment.write_bytes(
            b'\xef\xbb\xbfformat = 3\n["A.0x401000"]\nstatus = "EXACT"\nfile = "a.c"\n'
        )
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.com",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.com",
        }
        for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "baseline"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        rows = checkpoint._base_rows(tmp_path, tmp_path, "HEAD")
        assert rows[("A", 0x401000)]["status"] == "EXACT"

    def test_non_utf8_exceptions_file_is_a_value_error(self, tmp_path: Path) -> None:
        path = tmp_path / "exc.txt"
        path.write_bytes(b"SERVER 0x1000 caf" + bytes([0xE9]) + b"\n")
        try:
            checkpoint._exceptions(path)
        except ValueError as exc:
            assert "UTF-8" in str(exc)
        else:
            raise AssertionError("expected ValueError")

    def test_bom_exceptions_file_keys_first_module_cleanly(self, tmp_path: Path) -> None:
        path = tmp_path / "exc.txt"
        path.write_bytes(b"\xef\xbb\xbfSERVER 0x1000 reason\n")
        assert checkpoint._exceptions(path) == {("SERVER", 0x1000): "reason"}


class TestCheckpointUnmeasuredFailsClosed:
    def test_unmeasured_rows_are_a_mismatch_not_a_pass(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unmeasured stored row was counted but exited 0. Fail closed."""
        import rebrew.metadata_cli as cli
        import rebrew.verify.checkpoint as cp

        monkeypatch.setattr(cli, "require_config", lambda **_k: SimpleNamespace(), raising=False)
        monkeypatch.setattr(
            cp,
            "check_checkpoint",
            lambda *_a, **_k: {
                "base": "HEAD",
                "items": [],
                "total": 1,
                "failed": 0,
                "unmeasured": 1,
                "unmeasured_items": [
                    {"module": "A", "va": "0x00401000", "name": "startup", "status": "RELOC"}
                ],
            },
        )
        result = CliRunner().invoke(app, ["checkpoint", "--json"])
        assert result.exit_code == 1, result.output
        payload = json.loads(result.stdout)
        assert payload["failed"] == 0
        assert payload["unmeasured"] == 1
        assert payload["unmeasured_items"][0]["name"] == "startup"
        text = CliRunner().invoke(app, ["checkpoint"])
        assert text.exit_code == 1
        assert "Unmeasured A 0x00401000 startup (RELOC)" in text.output


class TestReviewedPrebuiltCheckpoint:
    @pytest.mark.parametrize(
        "problem",
        [
            None,
            "wrong-va",
            "wrong-member",
            "different-bytes",
            "wrong-receipt",
            "changed-claim",
            "no-receipt",
        ],
    )
    def test_checks_actual_prebuilt_provider_and_full_extent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str | None
    ) -> None:
        va = 0x401000
        native = tmp_path / "native.exe"
        linked = tmp_path / "built.exe"
        original = make_pe(b"\x90\x90\xc3")
        native.write_bytes(original)
        linked.write_bytes(make_pe(b"\x90\x91\xc3") if problem == "different-bytes" else original)
        map_path = linked.with_suffix(".map")
        mapped = va + 1 if problem == "wrong-va" else va
        member = "other.obj" if problem == "wrong-member" else "crt0.obj"
        map_path.write_text(f"0001:00000000 __startup {mapped:08x} f LIBC:{member}\n")
        cfg = ProjectConfig(
            root=tmp_path,
            target_name="a",
            module="A",
            all_targets=["a"],
            target_binary=native,
            raw_link=linked,
        )
        claim = {"kind": "LIBRARY", "name": "_startup", "symbol": "__startup", "file": "lib.h"}
        digest = hashlib.sha256(original).hexdigest()
        row = {**claim, "size": 3, "status": "RELOC"}
        if problem != "no-receipt":
            row["native_identity"] = {
                "claim": claim if problem != "changed-claim" else {**claim, "file": "older.h"},
                "symbol": "__startup",
                "size": 3,
                "binary_hash": digest if problem != "wrong-receipt" else "0" * 64,
            }
        providers = [
            {
                "va": f"0x{va:x}",
                "provider": "prebuilt",
                "library": "LIBC",
                "member": "crt0.obj",
                "map": str(map_path),
            }
        ]
        rows = {
            "functions_checked": True,
            "results": [{"module": "A", "va": "0x402000", "status": "RELOC"}],
            "libraries": providers,
        }
        monkeypatch.setattr(
            checkpoint,
            "run_process_group",
            lambda command, **_: subprocess.CompletedProcess(
                command, 0, json.dumps({"targets": {"a": rows}}).encode(), b""
            ),
        )
        measured = checkpoint._measure(cfg, None, 100, {("A", va): row})
        assert measured["A", 0x402000]["status"] == "RELOC"
        assert measured.get(("A", va)) == ({"status": "EXACT"} if problem is None else None)


class TestChildFailureDetail:
    """The verify child's JSON envelope message surfaces without its stderr noise."""

    @pytest.mark.parametrize(("args", "limit"), [([], 3600), (["--timeout", "7"], 7)])
    def test_cli_timeout_bounds_the_child_and_names_the_limit(
        self, monkeypatch: pytest.MonkeyPatch, args: list[str], limit: int
    ) -> None:
        """--timeout reaches the child verify; expiry is a named error, not an empty verdict."""
        seen: list[object] = []

        def _timeout(*_a: object, **kwargs: object) -> None:
            seen.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(cmd=["verify"], timeout=limit)

        monkeypatch.setattr(checkpoint, "run_process_group", _timeout)
        monkeypatch.setattr(checkpoint, "git_text", lambda *_a: ".")
        monkeypatch.setattr(checkpoint, "_base_rows", lambda *_a: {})
        monkeypatch.setattr(checkpoint, "load_metadata", lambda *_a, **_k: {})
        cfg = SimpleNamespace(root=Path("."), metadata_dir=Path("."))
        monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **_: cfg)
        result = CliRunner().invoke(app, ["checkpoint", *args, "--json"])
        assert result.exit_code == 2, result.output
        assert seen == [limit]
        message = json.loads(result.stderr)["error"]["message"]
        assert f"timed out after {limit} seconds" in message

    def test_timeout_below_one_is_rejected(self) -> None:
        result = CliRunner().invoke(app, ["checkpoint", "--timeout", "0"])
        assert result.exit_code == 2

    def test_extracts_envelope_message(self) -> None:
        stderr = (
            "warning: target binary not found\n"
            "Scanning src\n"
            '{"error":{"kind":"failure","message":"dummy.bin not found","hint":""}}\n'
        )
        assert checkpoint._child_failure_detail(stderr) == "dummy.bin not found"

    def test_falls_back_to_last_line_without_envelope(self) -> None:
        assert checkpoint._child_failure_detail("warn\nValueError: boom\n") == "ValueError: boom"
        assert checkpoint._child_failure_detail("") == "no diagnostics"
