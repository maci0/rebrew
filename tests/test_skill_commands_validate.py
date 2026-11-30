"""Validate command and flag references in packaged skills, guides and templates.

The validator resolves routes and reads their in-process help from
``route_help.composed_route_help``. ``test_cli_contract.py`` checks the same
help pages.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _REPO_ROOT / "tools" / "validate_skill_commands.py"


def _script_available() -> bool:
    return _SCRIPT.is_file()


@pytest.mark.skipif(not _script_available(), reason="validate_skill_commands.py not found")
class TestValidateSkillCommands:
    @pytest.fixture(scope="session")
    @staticmethod
    def _validate_once(tmp_path_factory: pytest.TempPathFactory) -> bool:
        """Cache one validation run per session.

        Check that the real ``_run_help`` returns the same text as the composed
        help table for a representative route.
        """
        from route_help import composed_route_help

        spec = importlib.util.spec_from_file_location("validate_skill_commands", _SCRIPT)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        pages = composed_route_help(tmp_path_factory)
        run_help = mod._run_help

        def rendered_help(subcommand: str) -> tuple[bool, str]:
            if subcommand not in pages:
                rendered: tuple[bool, str] = run_help(subcommand)
                return rendered
            exit_code, output = pages[subcommand]
            return exit_code == 0, mod._ANSI_RE.sub("", output)

        probe = min(route for route in pages if route)
        assert run_help(probe) == rendered_help(probe), probe
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(mod, "_run_help", rendered_help)
            return bool(mod.validate(quiet=False, docs=True))

    def test_script_is_importable(self) -> None:
        """The script must be importable (no syntax errors)."""
        spec = importlib.util.spec_from_file_location("validate_skill_commands", _SCRIPT)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        assert hasattr(mod, "validate")

    def test_validate_function_returns_bool(self, _validate_once: bool) -> None:
        """Current documentation and skill commands must resolve against the CLI."""
        assert isinstance(_validate_once, bool)
        assert _validate_once is True

    def test_no_unknown_subcommands(self, _validate_once: bool) -> None:
        """Every referenced command and flag resolves against the composed CLI."""
        assert _validate_once is True

    def test_main_exit_code_mapping(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """main() maps validate() True/False to exit 0/1 (no probes)."""
        spec = importlib.util.spec_from_file_location("validate_skill_commands", _SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        import sys

        for result, code in ((True, 0), (False, 1)):
            monkeypatch.setattr(mod, "validate", lambda quiet=False, docs=False, _r=result: _r)
            monkeypatch.setattr(sys, "argv", ["validate_skill_commands.py", "--quiet"])
            with pytest.raises(SystemExit) as exc:
                mod.main()
            assert exc.value.code == code
