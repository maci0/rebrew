"""Tests for rebrew.binary.extract CLI paths (list/show) with mocked pipeline."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from cli_json import cli_payload
from rich.console import Console
from typer.testing import CliRunner

import rebrew.binary.extract as extract_mod

runner = CliRunner()


def _patch(
    monkeypatch: pytest.MonkeyPatch, candidates: list[tuple[int, int, str]]
) -> SimpleNamespace:
    cfg = SimpleNamespace(bin_dir=Path("/tmp/bin"), target_binary=Path("/tmp/x.dll"))
    monkeypatch.setattr(
        extract_mod,
        "_setup_candidates",
        lambda target, json_output, exe, min_size, max_size, **kw: (
            cfg,
            candidates,
            Path("/tmp/x.dll"),
        ),
    )
    return cfg


class TestExtractCli:
    def test_list_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, [(0x1000, 64, "f")])
        r = runner.invoke(extract_mod.app, ["list", "--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        assert payload["count"] == 1
        assert payload["offset"] == 0
        assert payload["limit"] is None
        assert payload["truncated"] is False
        assert payload["candidates"][0]["va"] == "0x00001000"

    def test_list_json_paginates(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(
            monkeypatch,
            [(0x1000, 16, "a"), (0x2000, 32, "b"), (0x3000, 48, "c")],
        )
        r = runner.invoke(extract_mod.app, ["list", "--json", "--offset", "1", "--limit", "1"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        assert payload["count"] == 3
        assert payload["offset"] == 1
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert payload["candidates"] == [{"va": "0x00002000", "size": 32, "name": "b"}]

    def test_show_size_override_injects_candidate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, [(0x2000, 32, "existing")])
        seen: dict[str, object] = {}
        monkeypatch.setattr(extract_mod, "load_binary", lambda p: SimpleNamespace())

        def fake_cmd_extract(binary_info, candidates, va, bin_dir, cfg=None, json_output=False):
            seen["candidates"] = candidates
            seen["va"] = va

        monkeypatch.setattr(extract_mod, "cmd_extract", fake_cmd_extract)
        r = runner.invoke(extract_mod.app, ["show", "0x1000", "--size", "16"])
        assert r.exit_code == 0
        # --size injects a synthetic entry at the requested VA.
        assert seen["va"] == 0x1000
        assert seen["candidates"][0] == (0x1000, 16, "0x00001000")

    def test_show_json_passthrough(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, [])
        monkeypatch.setattr(extract_mod, "load_binary", lambda p: SimpleNamespace())
        seen: dict[str, object] = {}

        def fake_cmd_extract(*a: object, **k: object) -> None:
            seen["va"] = a[2]
            seen["json_output"] = k.get("json_output")

        monkeypatch.setattr(extract_mod, "cmd_extract", fake_cmd_extract)
        r = runner.invoke(extract_mod.app, ["show", "0x1000", "--json"])
        assert r.exit_code == 0
        # --json must reach cmd_extract as json_output=True at the right VA.
        assert seen["va"] == 0x1000
        assert seen["json_output"] is True


_INFO = SimpleNamespace()


class TestCmdExtract:
    def test_success_writes_bin(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda _info, va, size: b"\x55\xc3")
        seen: list[tuple[int, bytes]] = []
        monkeypatch.setattr(
            extract_mod, "disasm_bytes", lambda code, va, cfg=None: seen.append((va, code)) or "asm"
        )
        extract_mod.cmd_extract(_INFO, [(0x1000, 4, "f")], 0x1000, tmp_path)
        # The file must hold the bytes at the VA, not just exist.
        assert (tmp_path / "func_0x00001000.bin").read_bytes() == b"\x55\xc3"
        assert seen == [(0x1000, b"\x55\xc3")]

    def test_empty_extraction_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import typer

        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda *a, **k: b"")
        with pytest.raises(typer.Exit) as exc:
            extract_mod.cmd_extract(_INFO, [(0x1000, 4, "f")], 0x1000, tmp_path)
        assert exc.value.exit_code == 2
        assert exc.value.message == "Failed to extract bytes at VA 0x00001000"  # type: ignore[attr-defined]
        assert not (tmp_path / "func_0x00001000.bin").exists()

    def test_va_not_found_errors(self, tmp_path: Path) -> None:
        import typer

        import rebrew.binary.extract as extract_mod

        with pytest.raises(typer.Exit) as exc:
            extract_mod.cmd_extract(_INFO, [(0x2000, 4, "f")], 0x1000, tmp_path)
        assert exc.value.exit_code == 2
        assert exc.value.message == "VA 0x00001000 not found in candidate list"  # type: ignore[attr-defined]

    def test_disasm_failure_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import typer

        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda *a, **k: b"\x55")
        monkeypatch.setattr(
            extract_mod,
            "disasm_bytes",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no capstone")),
        )
        with pytest.raises(typer.Exit) as exc:
            extract_mod.cmd_extract(_INFO, [(0x1000, 4, "f")], 0x1000, tmp_path)
        assert exc.value.exit_code == 2
        assert exc.value.message == "no capstone"  # type: ignore[attr-defined]
        assert not (tmp_path / "func_0x00001000.bin").exists()

    def test_json_success(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: object
    ) -> None:
        import json

        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda *a, **k: b"\x55")
        monkeypatch.setattr(extract_mod, "disasm_bytes", lambda *a, **k: "push ebp")
        extract_mod.cmd_extract(_INFO, [(0x1000, 4, "f")], 0x1000, tmp_path, json_output=True)
        # json_print writes to stdout; capture via capsys.
        out, _err = capsys.readouterr()
        payload = json.loads(out)
        assert payload["status"] == "OK"
        assert payload["va"] == "0x00001000"


class TestCmdBatch:
    @pytest.mark.parametrize("count,start", [(-1, 0), (1, -1)])
    def test_negative_batch_bounds_do_not_create_artifacts(
        self, tmp_path: Path, count: int, start: int
    ) -> None:
        import rebrew.binary.extract as extract_mod

        output = tmp_path / "bins"
        with pytest.raises(typer.Exit) as caught:
            extract_mod.cmd_batch(
                _INFO, [(0x1000, 4, "f")], count=count, start=start, bin_dir=output
            )
        assert caught.value.exit_code == 2
        assert not output.exists()

    def test_batch_json_items(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: object
    ) -> None:
        import json

        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(
            extract_mod,
            "extract_bytes_at_va",
            lambda info, va, size: b"\x55" if va == 0x1000 else b"",
        )
        monkeypatch.setattr(extract_mod, "disasm_bytes", lambda *a, **k: "push ebp")
        candidates = [(0x1000, 4, "f1"), (0x2000, 4, "f2")]
        with pytest.raises(typer.Exit) as caught:
            extract_mod.cmd_batch(
                _INFO, candidates, count=2, start=0, bin_dir=tmp_path, json_output=True
            )
        assert caught.value.exit_code == 1
        out, _err = capsys.readouterr()
        payload = json.loads(out)
        statuses = {i["va"]: i["status"] for i in payload["results"]}
        assert statuses["0x00001000"] == "OK"
        assert statuses["0x00002000"] == "ERROR"

    def test_batch_writes_bins(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.extract as extract_mod

        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda *a, **k: b"\x55")
        monkeypatch.setattr(extract_mod, "disasm_bytes", lambda *a, **k: "push ebp")
        extract_mod.cmd_batch(_INFO, [(0x1000, 4, "f")], count=1, start=0, bin_dir=tmp_path)
        # Each candidate's own bytes land under its own VA-named file.
        assert (tmp_path / "func_0x00001000.bin").read_bytes() == b"\x55"

    def test_batch_start_offset(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.extract as extract_mod

        seen: list[int] = []
        monkeypatch.setattr(
            extract_mod,
            "extract_bytes_at_va",
            lambda info, va, size: seen.append(va) or b"\x55",
        )
        monkeypatch.setattr(extract_mod, "disasm_bytes", lambda *a, **k: "nop")
        candidates = [(0x1000, 4, "a"), (0x2000, 4, "b"), (0x3000, 4, "c")]
        extract_mod.cmd_batch(_INFO, candidates, count=2, start=1, bin_dir=tmp_path)
        assert seen == [0x2000, 0x3000]  # start offset skips the first


class TestExplicitExtraction:
    @pytest.mark.parametrize("flag", ["--min-size", "--max-size"])
    def test_show_rejects_batch_only_filters_before_setup(
        self, monkeypatch: pytest.MonkeyPatch, flag: str
    ) -> None:
        def _unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("a removed filter reached extraction setup")

        monkeypatch.setattr(extract_mod, "_setup_candidates", _unexpected)
        result = runner.invoke(extract_mod.app, ["show", "0x1000", flag, "10"])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    @pytest.mark.parametrize("size", [4, 60000])
    def test_explicit_va_ignores_batch_size_and_reversed_filters(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int
    ) -> None:
        cfg = SimpleNamespace(
            bin_dir=tmp_path / "bins",
            target_binary=tmp_path / "x.dll",
            reversed_dir=tmp_path / "src",
        )
        monkeypatch.setattr(extract_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            extract_mod, "load_functions", lambda cfg: [{"va": 0x1000, "size": size, "name": "f"}]
        )

        def _unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("explicit extraction consulted the reversed-function exclusion scan")

        monkeypatch.setattr(extract_mod, "detect_reversed_vas", _unexpected)
        monkeypatch.setattr(extract_mod, "load_binary", lambda path: SimpleNamespace())
        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", lambda *a: b"\x90" * size)
        monkeypatch.setattr(extract_mod, "disasm_bytes", lambda *a, **kw: "nop")
        result = runner.invoke(extract_mod.app, ["show", "0x1000", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["size"] == size
        assert (cfg.bin_dir / "func_0x00001000.bin").read_bytes() == b"\x90" * size

    @pytest.mark.parametrize("override", [None, 42])
    def test_dry_run_previews_before_loading_binary_or_creating_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, override: int | None
    ) -> None:
        cfg = SimpleNamespace(
            bin_dir=tmp_path / "bins",
            target_binary=tmp_path / "x.dll",
            reversed_dir=tmp_path / "src",
        )
        monkeypatch.setattr(extract_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            extract_mod, "load_functions", lambda cfg: [{"va": 0x1000, "size": 4, "name": "f"}]
        )

        def _unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("dry-run loaded, extracted, or disassembled binary bytes")

        monkeypatch.setattr(extract_mod, "load_binary", _unexpected)
        monkeypatch.setattr(extract_mod, "extract_bytes_at_va", _unexpected)
        monkeypatch.setattr(extract_mod, "disasm_bytes", _unexpected)
        args = ["show", "0x1000", "--dry-run", "--json"]
        if override is not None:
            args.extend(["--size", str(override)])
        result = runner.invoke(extract_mod.app, args)
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["status"] == "DRY_RUN"
        assert data["dry_run"] is True
        assert data["size"] == (override if override is not None else 4)
        assert data["bin_path"] == str(cfg.bin_dir / "func_0x00001000.bin")
        assert not cfg.bin_dir.exists()


@pytest.mark.parametrize(
    ("terminal", "shown"),
    [
        (False, "  0x00401260:  f30f1efa              endbr64"),
        (True, "  0x00401260:  f30f1efa\n    endbr64"),
    ],
)
def test_only_a_narrow_terminal_breaks_the_listing(
    monkeypatch: pytest.MonkeyPatch, terminal: bool, shown: str
) -> None:
    console = Console(width=40, height=20, force_terminal=terminal)
    monkeypatch.setattr(extract_mod, "console", console)
    assert extract_mod._shown("  00401260  f30f1efa              endbr64 ") == shown
