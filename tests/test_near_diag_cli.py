"""CLI tests for ``rebrew diagnose near``: main() with stubbed compile/extract."""

from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

from rebrew.compare.near_diag import app

_CODE = bytes.fromhex("558bec83ec08b801000000c9c3")


def _cfg(tmp_path: Path) -> SimpleNamespace:
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True, exist_ok=True)
    return SimpleNamespace(
        root=tmp_path,
        target_name="SERVER",
        target_binary=tmp_path / "fake.dll",
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
        capstone_arch="CS_ARCH_X86",
        capstone_mode="CS_MODE_32",
    )


def _setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    compile_error: str | None = None,
    symbol_found: bool = True,
) -> SimpleNamespace:
    cfg = _cfg(tmp_path)
    monkeypatch.setattr("rebrew.compare.near_diag.require_config", lambda **kw: cfg)
    monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: _CODE)
    obj = tmp_path / "out.obj"
    obj.write_bytes(b"x")

    def _compile(cfg: Any, src: Any, cflags: Any, workdir: Any, **kwargs: Any) -> tuple[Any, Any]:
        if compile_error is not None:
            return None, compile_error
        return obj, None

    monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _compile)

    def _symbols(obj_path: Any, symbol: Any) -> tuple[Any, Any, Any]:
        if symbol_found:
            return _CODE, {}, []
        return None, {}, []

    monkeypatch.setattr("rebrew.matcher.parsers.parse_obj_symbol_and_relocs", _symbols)
    return cfg


def _write_src(cfg: SimpleNamespace, text: str) -> Path:
    path: Path = cfg.reversed_dir / "f.c"
    fields = (
        {key: {"size": 12, **value} for key, value in text.metadata_fields.items()}
        if isinstance(text, SourceFixture)
        else None
    )
    write_source(path, text, metadata_dir=cfg.metadata_dir, metadata_fields=fields)
    return path


class TestNearDiagCli:
    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(app, ["--json", str(cfg.reversed_dir / "f.c")])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert "verdict" in data
        assert "categories" in data

    def test_explain_defs_traces_compared_loads_to_return_and_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("angr")
        cfg = _setup(tmp_path, monkeypatch)
        original = bytes.fromhex("8b4c24040fbf4104890580204000c3")
        compiled = bytes.fromhex("8b4c24040fb74104890580204000c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a: original)
        monkeypatch.setattr(
            "rebrew.matcher.parsers.parse_obj_symbol_and_relocs", lambda *a: (compiled, {}, [])
        )
        path = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION", "size": len(original)}},
            ),
        )
        runner = CliRunner()
        baseline = cli_payload(runner.invoke(app, ["--json", str(path)]))
        result = runner.invoke(app, ["--explain-defs", "--json", str(path)])
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        trace = report.pop("reaching_definitions")
        assert report == baseline
        for side, load in (("target", "movsx"), ("compiled", "movzx")):
            row = trace[side]
            assert row["offset"] == 4 and row["instruction"].startswith(load)
            assert [origin["offset"] for origin in row["origins"]] == [0]
            assert [(effect["kind"], effect["offset"]) for effect in row["effects"]] == [
                ("memory write", 8),
                ("eax at return", 14),
            ]

    @pytest.mark.parametrize("flag", ["--all", "--fix-blocker", "--catalog"])
    def test_explain_defs_only_reads_one_function(self, flag: str) -> None:
        result = CliRunner().invoke(app, ["--json", "--explain-defs", flag])
        assert result.exit_code != 0
        assert "--explain-defs" in cli_payload(result)["error"]

    def test_va_size_flags(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(
            app, ["--json", "--va", "0x2000", "--size", "16", str(cfg.reversed_dir / "f.c")]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["va"] == "0x00002000"

    def test_no_annotations_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        p = _write_src(cfg, "int f(void) { return 0; }\n")
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code != 0
        assert "No annotations found" in result.output

    def test_missing_va_size_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        # VA present but no SIZE annotation (write directly to bypass the
        # _write_src SIZE helper).
        p = cfg.reversed_dir / "f.c"
        write_source(
            p,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code != 0
        assert "Cannot determine target VA/size" in result.output

    def test_extract_failure_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: None)
        p = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code != 0
        assert "Failed to extract target bytes" in result.output

    def test_compile_error_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch, compile_error="cl crashed")
        p = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code != 0
        assert "cl crashed" in result.output

    def test_symbol_missing_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch, symbol_found=False)
        p = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code != 0
        assert "not found in compiled .obj" in result.output

    def test_terminal_table(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        p = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        result = CliRunner().invoke(app, [str(p)])
        assert result.exit_code == 0
        assert "Differences at 0x00001000" in result.output


class TestVAPositionalResolution:
    """A hex VA positional must resolve to its source file AND select the
    matching annotation in a multi-function file (was: annos[0])."""

    def test_va_positional_selects_matching_annotation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        p = cfg.reversed_dir / "multi.c"
        write_source(
            p,
            "/* ADDRESS: SERVER 0x1000 */\n\nint f1(void) { return 0; }\n/* ADDRESS: SERVER 0x2000 */\n\nint f2(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "FUNCTION", "size": 12},
                "SERVER.0x2000": {"kind": "FUNCTION", "size": 12},
            },
        )
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, src: str(p))
        result = CliRunner().invoke(app, ["--json", "0x2000"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["va"] == "0x00002000"

    def test_symbol_positional_resolves_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        p = _write_src(
            cfg,
            SourceFixture(
                "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
                {"SERVER.0x1000": {"kind": "FUNCTION"}},
            ),
        )
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, src: str(p))
        result = CliRunner().invoke(app, ["--json", "some_symbol"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["va"] == "0x00001000"


class TestVANoMatchErrors:
    """Requesting a VA the resolved file does not cover must error, not
    silently diagnose annos[0] with the wrong function's flags."""

    def test_va_not_in_file_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _setup(tmp_path, monkeypatch)
        p = cfg.reversed_dir / "multi.c"
        write_source(
            p,
            "/* ADDRESS: SERVER 0x1000 */\n\nint f1(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 12}},
        )
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, src: str(p))
        result = CliRunner().invoke(app, ["--json", "0x9999"])
        assert result.exit_code != 0
        assert "No annotation for VA 0x00009999" in result.output
