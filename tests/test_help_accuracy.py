"""Help strings that must describe what their command actually does."""

from __future__ import annotations

import pytest
from typer._click.core import Command, Context
from typer.core import TyperGroup, TyperOption
from typer_command_cache import cached_command

import rebrew.app.main as main_mod

#: One cloned umbrella tree for every lookup here: ``cached_command`` already
#: pays one build plus a shallow copy per call (~0.5 ms), and ``_command``
#: runs once per test (7 tests, 3 of them parametrized over 3 routes), so the
#: per-call clone was pure rebuild-of-the-walk. Read-only ``.params``/``.help``
#: walks never mutate the tree, so one clone serves all of them.
_UMBRELLA: Command = cached_command(main_mod.app)


def _command(path: list[str]) -> Command:
    cmd: Command = _UMBRELLA
    for name in path:
        assert isinstance(cmd, TyperGroup), path
        sub = cmd.get_command(Context(cmd), name)
        assert sub is not None, path
        cmd = sub
    return cmd


def _option_help(path: list[str], flag: str) -> str:
    for param in _command(path).params:
        if flag in getattr(param, "opts", ()):
            help_text: str | None = getattr(param, "help", None)
            return help_text or ""
    raise AssertionError(f"{' '.join(path)} has no {flag}")


class TestHelpAccuracy:
    def test_score_built_claims_no_default(self) -> None:
        """`binary score --built` is required, so its help names no default."""
        cmd = _command(["binary", "score"])
        built = next(
            p
            for p in cmd.params
            if isinstance(p, TyperOption) and "--built" in getattr(p, "opts", ())
        )
        assert built.required
        assert "default" not in (built.help or "")

    @pytest.mark.parametrize("path", [["sync", "pull"], ["binsync", "pull"], ["binsync", "import"]])
    def test_create_missing_names_catalog_known_functions(self, path: list[str]) -> None:
        """The importer stubs only VAs the catalog knows and no source binds."""
        text = _option_help(path, "--create-missing")
        assert "catalog-known" in text
        assert "not in the project catalog" not in text

    def test_toolchain_pull_names_the_runtime_knob(self) -> None:
        """`pull` runs `container_runtime()`, which REBREW_CONTAINER_RUNTIME selects."""
        text = _command(["toolchain", "pull"]).help or ""
        assert "REBREW_CONTAINER_RUNTIME" in text
        assert "docker image" not in text

    def test_source_fix_names_the_file_it_writes(self) -> None:
        """`source fix raw.c` writes raw.c.fixed.c (the suffix is appended)."""
        cmd = _command(["source", "fix"])
        text = (cmd.epilog or "") + _option_help(["source", "fix"], "--output")
        assert "raw.c.fixed.c" in text
        assert "raw.fixed.c" not in text

    def test_imports_mark_example_has_no_json(self) -> None:
        """`imports mark` refuses --json, so its example must not pass it."""
        text = _command(["binary", "imports", "mark"]).epilog or ""
        assert "rebrew binary imports mark --dry-run" in text
        assert "--json" not in text
