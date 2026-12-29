"""Unit tests for tools/check_layering.py."""

import ast
import weakref
from pathlib import Path
from typing import Any
lazy from collections.abc import Iterator

import pytest
from package_scan import package_scan

from tools import check_layering as cl


def _from_import(source: str) -> ast.ImportFrom:
    node = ast.parse(source).body[0]
    assert isinstance(node, ast.ImportFrom)
    return node


class TestRebrewTargets:
    def test_absolute_module_import(self) -> None:
        node = _from_import("from rebrew.formats.pe_image import PeImport")
        assert cl._rebrew_targets(
            "rebrew.verify.cli", False, node, {"rebrew.formats.pe_image", "rebrew.verify.cli"}
        ) == {"rebrew.formats.pe_image"}

    def test_dotted_absolute_import_resolves_to_package(self) -> None:
        node = _from_import("from rebrew.catalog.loaders import cached_function_list")
        assert cl._rebrew_targets(
            "rebrew.verify.cli", False, node, {"rebrew.catalog", "rebrew.verify.cli"}
        ) == {"rebrew.catalog"}

    def test_relative_import_of_sibling(self) -> None:
        node = _from_import("from .core import Score")
        known = {"rebrew.matcher.core", "rebrew.matcher.compiler"}
        assert cl._rebrew_targets("rebrew.matcher.compiler", False, node, known) == {
            "rebrew.matcher.core"
        }

    def test_relative_import_inside_package_keeps_own_package(self) -> None:
        node = _from_import("from .grid import covered_bytes")
        known = {"rebrew.catalog.grid", "rebrew.catalog"}
        assert cl._rebrew_targets("rebrew.catalog", True, node, known) == {"rebrew.catalog.grid"}

    def test_bare_relative_import(self) -> None:
        node = _from_import("from . import serial")
        known = {"rebrew.binsync", "rebrew.binsync.state"}
        assert cl._rebrew_targets("rebrew.binsync.state", False, node, known) == {"rebrew.binsync"}

    def test_third_party_import_ignored(self) -> None:
        node = _from_import("from pathlib import Path")
        assert cl._rebrew_targets("rebrew.utils", False, node, {"rebrew.utils"}) == set()


class TestCheckLayering:
    def _write(self, root: Path, rel: str, content: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_clean_package_passes(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "utils.py", "import os\n")
        self._write(pkg, "cli.py", "from rebrew.utils import console\n")
        self._write(pkg, "verify.py", "from rebrew.cli import error_exit\n")
        self._write(pkg, "app/builtins.py", "BUILTIN_COMPONENTS = []\n")
        self._write(pkg, "app/main.py", "from rebrew.app.builtins import BUILTIN_COMPONENTS\n")
        self._write(pkg, "init.py", "def register():\n    from rebrew.cli import error_exit\n")
        assert cl.check_layering(str(pkg)) == []

    def test_leaf_module_import_is_reported(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "config.py", "class ProjectConfig:\n    pass\n")
        self._write(pkg, "utils.py", "from rebrew.config import ProjectConfig\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.rule, v.target) for v in violations] == [
            ("rebrew.utils", "leaf module", "rebrew.config")
        ]

    def test_composition_import_is_reported(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/dashboard.py", "def render() -> None:\n    pass\n")
        self._write(pkg, "status.py", "from rebrew.coverage.dashboard import render\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.rule, v.target) for v in violations] == [
            ("rebrew.status", "composition-layer import", "rebrew.coverage.dashboard")
        ]

    @pytest.mark.parametrize(
        ("source", "violates"),
        [
            ("def build():\n    from rebrew.app.main import app\n", False),
            ("if TYPE_CHECKING:\n    from rebrew.app.main import app\n", False),
            ("try:\n    from rebrew.app.main import app\nexcept ImportError:\n    pass\n", True),
        ],
        ids=["deferred", "type-checking", "try-at-module-scope"],
    )
    def test_composition_import_scope(self, tmp_path: Path, source: str, violates: bool) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "app/main.py", "app = None\n")
        self._write(pkg, "schema_cmd.py", source)
        rules = [v.rule for v in cl.check_layering(str(pkg))]
        assert rules == (["composition-layer import"] if violates else [])

    def test_composition_layer_may_import_itself(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "app/plugin.py", "def render() -> None:\n    pass\n")
        self._write(pkg, "app/main.py", "from rebrew.app.plugin import render\n")
        assert cl.check_layering(str(pkg)) == []

    def test_main_module_is_an_entry_leaf(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "app/main.py", "def main() -> None:\n    pass\n")
        self._write(pkg, "__main__.py", "from rebrew.app.main import main\n")
        self._write(pkg, "doctor/__init__.py", "def main_entry() -> None:\n    pass\n")
        self._write(pkg, "doctor/__main__.py", "from rebrew.doctor import main_entry\n")
        assert cl.check_layering(str(pkg)) == []

    def test_relative_import_resolves_inside_package(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "commands/__init__.py", "from .cli import command\n")
        self._write(pkg, "coverage/dashboard.py", "def render() -> None:\n    pass\n")
        self._write(pkg, "commands/cli.py", "from rebrew.coverage.dashboard import render\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.target) for v in violations] == [
            ("rebrew.commands.cli", "rebrew.coverage.dashboard")
        ]


class TestPackageExternals:
    """The allowlist gate: a subpackage may leave only through its AGENTS.md list."""

    def _write(self, root: Path, rel: str, content: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _workspace_pkg(self, tmp_path: Path) -> Path:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "errors.py", "class RebrewError(Exception):\n    pass\n")
        self._write(pkg, "utils.py", "console = None\n")
        self._write(pkg, "cli.py", "console = None\n")
        self._write(pkg, "config.py", "def load_config() -> None:\n    pass\n")
        self._write(pkg, "workspace/__init__.py", "from .config import find_root\n")
        return pkg

    def test_declared_external_passes(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from rebrew.errors import RebrewError\n")
        assert cl.check_layering(str(pkg)) == []

    def test_undeclared_external_is_reported(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from rebrew.cli import console\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.rule, v.target) for v in violations] == [
            ("rebrew.workspace.config", "undeclared package external", "rebrew.cli")
        ]

    def test_lazy_import_is_checked_too(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(
            pkg,
            "workspace/config.py",
            "def find_root() -> None:\n    from rebrew.cli import console\n",
        )
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.target) for v in violations] == [
            ("rebrew.workspace.config", "rebrew.cli")
        ]

    def test_own_submodule_import_is_allowed(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/status.py", "KNOWN_STATUSES: frozenset[str] = frozenset()\n")
        self._write(
            pkg, "workspace/config.py", "from rebrew.workspace.status import KNOWN_STATUSES\n"
        )
        assert cl.check_layering(str(pkg)) == []

    def test_package_root_import_is_allowed(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "__init__.py", '__version__ = "0"\n')
        self._write(pkg, "workspace/config.py", "from rebrew import __version__\n")
        assert cl.check_layering(str(pkg)) == []

    def test_from_rebrew_import_submodule_is_checked(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from rebrew import cli\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.rule, v.target) for v in violations] == [
            ("rebrew.workspace.config", "undeclared package external", "rebrew.cli")
        ]

    def test_from_rebrew_import_star_resolves_package(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from rebrew.workspace import *\n")
        assert cl.check_layering(str(pkg)) == []

    def test_relative_from_dot_import_submodule_is_checked(self, tmp_path: Path) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from .. import cli\n")
        violations = cl.check_layering(str(pkg))
        assert [(v.module, v.rule, v.target) for v in violations] == [
            ("rebrew.workspace.config", "undeclared package external", "rebrew.cli")
        ]

    def test_real_tree_matches_the_allowlist(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        assert package_scan(tmp_path_factory).layering == []

    def test_nested_import_check_skips_literal_elements(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(
            pkg,
            "workspace/config.py",
            f"values = {list(range(512))!r}\n"
            "try:\n    pass\nexcept* ValueError:\n"
            "    match values:\n        case []:\n            from rebrew.cli import console\n",
        )
        visits = 0
        children = ast.iter_child_nodes

        def count(node: ast.AST) -> Iterator[ast.AST]:
            nonlocal visits
            visits += isinstance(node, ast.Constant)
            return children(node)

        monkeypatch.setattr(ast, "iter_child_nodes", count)
        assert [(v.target, v.line) for v in cl.check_layering(str(pkg))] == [("rebrew.cli", 7)]
        assert visits < 10

    def test_parses_each_module_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        pkg = self._workspace_pkg(tmp_path)
        self._write(pkg, "workspace/config.py", "from rebrew.errors import RebrewError\n")
        self._write(
            pkg,
            "cmd.py",
            "import typer\napp = typer.Typer()\ndef main_entry() -> None:\n    pass\n",
        )
        self._write(pkg, "lib.py", "from rebrew.errors import RebrewError\n")
        py_files = list(pkg.rglob("*.py"))

        parse_calls = 0
        peak_live = 0
        orig_parse = ast.parse
        live: weakref.WeakSet[ast.AST] = weakref.WeakSet()

        def count_parse(*args: Any, **kwargs: Any) -> Any:
            nonlocal parse_calls, peak_live
            parse_calls += 1
            tree = orig_parse(*args, **kwargs)
            live.add(tree)
            peak_live = max(peak_live, len(live))
            return tree

        monkeypatch.setattr(ast, "parse", count_parse)
        assert cl.check_layering(str(pkg)) == []
        assert parse_calls == len(py_files)
        assert peak_live <= 2, "finished modules should release their syntax trees"


class TestLibraryDoesNotImportCommand:
    """A module with no Typer app of its own may not import one that has."""

    _COMMAND = (
        "import typer\napp = typer.Typer()\ndef main_entry() -> None:\n    pass\n"
        "def resolve() -> int:\n    return 1\n"
    )
    _LIBRARY = "def resolve() -> int:\n    return 1\n"

    @staticmethod
    def _write(root: Path, rel: str, content: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_library_importing_a_command_is_reported(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/build_db.py", self._COMMAND)
        self._write(pkg, "coverage/db.py", self._LIBRARY)
        self._write(pkg, "coverage/toml.py", "from rebrew.coverage.build_db import resolve\n")
        assert [(v.module, v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("rebrew.coverage.toml", "library imports a command", "rebrew.coverage.build_db")
        ]

    def test_library_may_import_a_library(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/build_db.py", self._COMMAND)
        self._write(pkg, "coverage/db.py", self._LIBRARY)
        self._write(pkg, "coverage/toml.py", "from rebrew.coverage.db import resolve\n")
        assert cl.check_layering(str(pkg)) == []

    def test_a_command_may_import_another_command(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/build_db.py", self._COMMAND)
        self._write(
            pkg,
            "rebrew_cli.py",
            "import typer\napp = typer.Typer()\nfrom rebrew.coverage.build_db import resolve\n"
            "def main_entry() -> None:\n    pass\n",
        )
        assert cl.check_layering(str(pkg)) == []

    def test_lazy_library_import_of_a_command_is_reported(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/build_db.py", self._COMMAND)
        self._write(
            pkg,
            "match_run.py",
            "def run() -> int:\n    from rebrew.coverage.build_db import resolve\n    return resolve()\n",
        )
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("library imports a command", "rebrew.coverage.build_db")
        ]

    def test_type_checking_re_export_of_a_command_is_allowed(self, tmp_path: Path) -> None:
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "coverage/build_db.py", self._COMMAND)
        self._write(
            pkg,
            "errors.py",
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n    from rebrew.coverage.build_db import BuildDbError as BuildDbError\n",
        )
        assert cl.check_layering(str(pkg)) == []

    @pytest.mark.parametrize(
        "source",
        [
            "for _ in range(1):\n    from rebrew.cmd import resolve\n",
            "while False:\n    from rebrew.cmd import resolve\n",
            "match 1:\n    case _:\n        from rebrew.cmd import resolve\n",
            "try:\n    from rebrew.cmd import resolve\nexcept* ImportError:\n    pass\n",
            "async def f() -> None:\n    from rebrew.cmd import resolve\n",
        ],
        ids=["for", "while", "match", "try-star", "async-def"],
    )
    def test_import_hidden_in_a_module_scope_suite_is_reported(
        self, tmp_path: Path, source: str
    ) -> None:
        """Loops, ``match``, ``try*``, and ``async def`` bodies run the same
        code a plain function body does; the walker must not drop scope
        (and with it every rule) at their suites."""
        pkg = tmp_path / "src" / "rebrew"
        self._write(pkg, "cmd.py", self._COMMAND)
        self._write(pkg, "lib.py", source)
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("library imports a command", "rebrew.cmd")
        ]

    def test_no_library_imports_a_command(self) -> None:
        """The ratchet is empty, and stays empty.

        The last two edges (``match_ga`` and ``match_run`` reaching into the
        ``near-diag`` command for the analysis) were removed by moving that
        analysis into ``rebrew.compare.near_analysis``.  Re-adding a line here is a
        regression, not a new exemption, so pin the empty set.
        """
        assert not cl.DEFERRED_LIBRARY_COMMAND_EDGES


class TestStringLoads:
    """A literal ``import_module("rebrew.…")`` load is an edge like any import."""

    @staticmethod
    def _write(root: Path, rel: str, content: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    @classmethod
    def _pkg(cls, tmp_path: Path, files: dict[str, str]) -> Path:
        pkg = tmp_path / "src" / "rebrew"
        for rel, content in files.items():
            cls._write(pkg, rel, content)
        return pkg

    def test_function_body_load_to_command_is_flagged(self, tmp_path: Path) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "cmd.py": "import typer\napp = typer.Typer()\n\n\ndef main_entry() -> None:\n    pass\n",
                "lib.py": 'import importlib\n\n\ndef f() -> object:\n    return importlib.import_module("rebrew.cmd")\n',
            },
        )
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("library imports a command", "rebrew.cmd")
        ]

    def test_module_scope_load_by_leaf_is_flagged(self, tmp_path: Path) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "utils.py": 'import importlib\n\nx = importlib.import_module("rebrew.coverage.dashboard")\n',
                "coverage/dashboard.py": "x = 1\n",
            },
        )
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("leaf module", "rebrew.coverage.dashboard")
        ]

    def test_undeclared_external_load_is_flagged(self, tmp_path: Path) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "errors.py": "class E(Exception):\n    pass\n",
                "utils.py": "x = 1\n",
                "cli.py": "console = None\n",
                "workspace/__init__.py": "",
                "workspace/config.py": (
                    "import importlib\n\n\ndef f() -> object:\n"
                    '    return importlib.import_module("rebrew.cli")\n'
                ),
            },
        )
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("undeclared package external", "rebrew.cli")
        ]

    @pytest.mark.parametrize(
        "source",
        [
            # Decorators, defaults, and bases run when the definition executes.
            (
                "import importlib\n\n\ndef deco(f: object) -> object:\n    return f\n\n\n"
                '@deco(importlib.import_module("rebrew.cli"))\ndef g() -> None:\n    pass\n'
            ),
            (
                "import importlib\n\n\n"
                'def g(x: object = importlib.import_module("rebrew.cli")) -> None:\n    pass\n'
            ),
            ('import importlib\n\n\nclass C(importlib.import_module("rebrew.cli")):\n    pass\n'),
            # A comprehension's outermost iterable runs eagerly; its element does not.
            'import importlib\n\n\nvals = [x for x in importlib.import_module("rebrew.cli")]\n',
            # A lambda's defaults run when the lambda is created; its body does not.
            'import importlib\n\n\nf = lambda x=importlib.import_module("rebrew.cli"): x\n',
        ],
        ids=["decorator", "default", "base", "comprehension-iterable", "lambda-default"],
    )
    def test_module_scope_header_load_is_flagged(self, tmp_path: Path, source: str) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "errors.py": "class E(Exception):\n    pass\n",
                "utils.py": "x = 1\n",
                "cli.py": "console = None\n",
                "workspace/__init__.py": "",
                "workspace/config.py": source,
            },
        )
        assert [(v.rule, v.target) for v in cl.check_layering(str(pkg))] == [
            ("undeclared package external", "rebrew.cli")
        ]

    @pytest.mark.parametrize(
        "source",
        [
            'import importlib\n\n\nvals = [importlib.import_module("rebrew.cli") for x in range(1)]\n',
            'import importlib\n\n\nf = lambda: importlib.import_module("rebrew.cli")\n',
        ],
        ids=["comprehension-element", "lambda-body"],
    )
    def test_deferred_module_scope_load_is_not_flagged(self, tmp_path: Path, source: str) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "errors.py": "class E(Exception):\n    pass\n",
                "utils.py": "x = 1\n",
                "cli.py": "console = None\n",
                "workspace/__init__.py": "",
                "workspace/config.py": source,
            },
        )
        assert cl.check_layering(str(pkg)) == []

    def test_non_rebrew_and_dynamic_loads_are_ignored(self, tmp_path: Path) -> None:
        pkg = self._pkg(
            tmp_path,
            {
                "utils.py": (
                    "import importlib\n\n"
                    'x = importlib.import_module("m2c")\n'
                    'y = importlib.import_module(f"rebrew.{x}")\n'
                ),
            },
        )
        assert cl.check_layering(str(pkg)) == []


class TestPackageExternalsStayDocumented:
    """The allowlist is transcribed from each package's AGENTS.md; keep them in step."""

    @staticmethod
    def _externals_paragraph(package: str) -> str:
        agents = Path("src/rebrew") / package / "AGENTS.md"
        text = agents.read_text(encoding="utf-8")
        start = text.index("Externals (the only")
        end = text.find("\n\n", start)
        return text[start:] if end < 0 else text[start:end]

    def test_every_allowed_name_is_documented(self) -> None:
        undocumented: list[str] = []
        for package, allowed in cl.PACKAGE_EXTERNALS.items():
            paragraph = self._externals_paragraph(package)
            undocumented += [
                f"{package}:{name}" for name in sorted(allowed) if f"`{name}`" not in paragraph
            ]
        assert undocumented == []

    def test_every_package_is_covered(self) -> None:
        packages = {p.name for p in Path("src/rebrew").iterdir() if (p / "AGENTS.md").exists()}
        assert packages == set(cl.PACKAGE_EXTERNALS)
