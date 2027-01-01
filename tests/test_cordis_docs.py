"""Execute Cordis tutorial transcripts and the guide's runnable recipes."""

import re
import sys
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from rebrew.app.plugin import (
    CLI_SERVICE,
    CONSOLE_SERVICE,
    CliComponent,
    Context,
    Panel,
    activate,
)
from rebrew.utils import console


@cache
def _fence_re(language: str) -> re.Pattern[str]:
    """Compiled fenced-block matcher for one language; recipes re-scan the same pages."""
    return re.compile(rf"^```{language}\n(.*?)^```$", re.MULTILINE | re.DOTALL)


@cache
def _doc_text(path: Path) -> str:
    """Documentation page body; python and text fence scans share one read."""
    return path.read_text(encoding="utf-8")


@cache
def _blocks(path: Path, language: str) -> list[str]:
    """Read the fenced examples of one language from a documentation page."""
    return _fence_re(language).findall(_doc_text(path))


class TestCordisTutorial:
    def test_example_matches_transcript(self, capsys: pytest.CaptureFixture[str]) -> None:
        path = Path(__file__).resolve().parents[1] / "docs" / "contributing" / "CORDIS_TUTORIAL.md"
        examples = _blocks(path, "python")
        transcripts = _blocks(path, "text")
        assert examples and len(examples) == len(transcripts)
        for example, transcript in zip(examples, transcripts, strict=True):
            exec(compile(example, str(path), "exec"), {"__name__": "__main__"})  # ruff: ignore[exec] -- exec compiles the documented recipe under test
            captured = capsys.readouterr()
            assert captured.out == transcript
            assert captured.err == ""

    def test_cli_recipe_mounts_and_unmounts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        path = Path(__file__).resolve().parents[1] / "docs" / "contributing" / "CORDIS.md"
        module = ModuleType("rebrew_hello")
        exec(compile(_blocks(path, "python")[0], str(path), "exec"), module.__dict__)  # ruff: ignore[exec] -- exec compiles the documented recipe under test
        monkeypatch.setitem(sys.modules, module.__name__, module)
        app = typer.Typer()

        @app.callback()
        def _root() -> None:
            pass

        host = Context()
        host.provide(CLI_SERVICE, app)
        host.provide(CONSOLE_SERVICE, console)
        component = CliComponent(
            name="hello", module=module.__name__, attr="main", help="Greet", panel=Panel.PLUGINS
        )
        try:
            scope = activate([component], host)
            result = CliRunner().invoke(app, ["hello", "--name", "Ada"])
            assert result.exit_code == 0
            assert "Hello, Ada!" in result.output
            scope.close()
            assert app.registered_commands == []
        finally:
            host.dispose()

    def test_resource_recipe_withdraws_binding_and_removes_directory(self) -> None:
        path = Path(__file__).resolve().parents[1] / "docs" / "contributing" / "CORDIS.md"
        namespace: dict[str, Any] = {"__name__": "__main__"}
        exec(compile(_blocks(path, "python")[1], str(path), "exec"), namespace)  # ruff: ignore[exec] -- exec compiles the documented recipe under test
        directory = namespace["path"]
        host = namespace["host"]
        assert isinstance(directory, Path) and not directory.exists()
        assert isinstance(host, Context) and host.disposed and not host.has("report_dir")
