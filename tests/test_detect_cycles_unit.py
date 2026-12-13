"""Unit tests for tools/detect_cycles.py helpers."""

import ast
lazy from pathlib import Path

import pytest

from tools import detect_cycles as dc


def _parse(src: str) -> list[ast.stmt]:
    return ast.parse(src).body


class TestModuleLevelImports:
    def test_filters_function_imports(self) -> None:
        stmts = _parse(
            "import os\ndef f():\n    import json\n    from rebrew.x import y\nimport sys\n"
        )
        found = dc._module_level_imports(stmts)
        names: list[str] = []
        for node in found:
            if isinstance(node, ast.Import):
                names.extend(a.name for a in node.names)
            elif node.module is not None:
                names.append(node.module)
        assert "os" in names
        assert "sys" in names
        assert "json" not in names  # function-scope import skipped

    def test_skips_type_checking_guard(self) -> None:
        stmts = _parse(
            "from __future__ import annotations\n"
            "if TYPE_CHECKING:\n"
            "    from rebrew.catalog import FunctionEntry\n"
        )
        found = dc._module_level_imports(stmts)
        modules = [n.module for n in found if isinstance(n, ast.ImportFrom) and n.module]
        assert "__future__" in modules
        assert "rebrew.catalog" not in modules  # TYPE_CHECKING guard skipped

    def test_try_imports_included(self) -> None:
        stmts = _parse("try:\n    import angr\nexcept ImportError:\n    angr = None\n")
        found = dc._module_level_imports(stmts)
        assert any(isinstance(n, ast.Import) and n.names[0].name == "angr" for n in found)

    @pytest.mark.parametrize(
        "source",
        [
            "for _ in range(1):\n    import rebrew.b\n",
            "while False:\n    import rebrew.b\n",
            "match 1:\n    case _:\n        import rebrew.b\n",
            "with x():\n    import rebrew.b\n",
            "try:\n    import rebrew.b\nexcept* ImportError:\n    pass\n",
        ],
        ids=["for", "while", "match", "with", "try-star"],
    )
    def test_module_scope_suite_imports_included(self, source: str) -> None:
        stmts = _parse(source)
        found = dc._module_level_imports(stmts)
        assert any(isinstance(n, ast.Import) and n.names[0].name == "rebrew.b" for n in found)


class TestGetImports:
    def test_prefix_filtered(self, tmp_path: Path) -> None:
        f = tmp_path / "m.py"
        f.write_text(
            "import os\nimport rebrew.alpha\nfrom rebrew.beta import x\nfrom typing import Any\n",
            encoding="utf-8",
        )
        assert dc._get_imports(str(f), "rebrew") == ["rebrew.alpha", "rebrew.beta"]

    def test_bad_syntax_returns_empty(self, tmp_path: Path) -> None:
        f = tmp_path / "bad.py"
        f.write_text("def broken(:\n", encoding="utf-8")
        assert dc._get_imports(str(f), "rebrew") == []


class TestDetectCycles:
    def _write(self, root: Path, rel: str, content: str) -> None:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_detects_cycle(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        pkg = tmp_path / "src" / "rebrew" / "x"
        self._write(pkg, "a.py", "import rebrew.x.b\n")
        self._write(pkg, "b.py", "import rebrew.x.a\n")
        cycles = dc.detect_cycles("src/rebrew")
        assert any({"rebrew.x.a", "rebrew.x.b"} <= set(c) for c in cycles)

    def test_detects_cycle_with_absolute_root(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(pkg, "x/a.py", "import rebrew.x.b\n")
        self._write(pkg, "x/b.py", "import rebrew.x.a\n")
        cycles = dc.detect_cycles(str(pkg))
        assert [set(c) for c in cycles] == [{"rebrew.x.a", "rebrew.x.b"}]

    def test_detects_package_initializer_cycle(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(pkg, "__init__.py", "import rebrew.child\n")
        self._write(pkg, "child/__init__.py", "import rebrew.child.module\n")
        self._write(pkg, "child/module.py", "import rebrew\n")
        cycles = dc.detect_cycles(str(pkg))
        assert [set(c) for c in cycles] == [{"rebrew", "rebrew.child", "rebrew.child.module"}]

    def test_detects_cycle_with_non_src_relative_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        pkg = tmp_path / "packages" / "rebrew"
        self._write(pkg, "a.py", "import rebrew.b\n")
        self._write(pkg, "b.py", "import rebrew.a\n")
        cycles = dc.detect_cycles("packages/rebrew")
        assert [set(c) for c in cycles] == [{"rebrew.a", "rebrew.b"}]

    def test_detects_relative_import_cycle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        pkg = tmp_path / "src" / "rebrew" / "x"
        self._write(pkg, "a.py", "from .b import thing\n")
        self._write(pkg, "b.py", "from .a import thing\n")
        cycles = dc.detect_cycles("src/rebrew")
        assert [set(c) for c in cycles] == [{"rebrew.x.a", "rebrew.x.b"}]

    def test_detects_from_rebrew_import_cycle(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(pkg, "a.py", "from rebrew import b\n")
        self._write(pkg, "b.py", "from rebrew import a\n")
        cycles = dc.detect_cycles(str(pkg))
        assert [set(c) for c in cycles] == [{"rebrew.a", "rebrew.b"}]

    def test_detects_relative_from_dot_import_cycle(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew" / "x"
        self._write(pkg, "__init__.py", "")
        self._write(pkg, "a.py", "from . import b\n")
        self._write(pkg, "b.py", "from . import a\n")
        cycles = dc.detect_cycles(str(tmp_path / "rebrew"))
        assert [set(c) for c in cycles] == [{"rebrew.x.a", "rebrew.x.b"}]

    def test_detects_self_import_cycle(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(pkg, "a.py", "import rebrew.a\n")
        cycles = dc.detect_cycles(str(pkg))
        assert cycles == [["rebrew.a"]]

    def test_detects_cycle_through_parent_package_init(self, tmp_path: Path) -> None:
        # ``from rebrew.child import thing`` loads ``rebrew.child`` first, so
        # a cycle through the child initializer is a real import cycle.
        pkg = tmp_path / "rebrew"
        self._write(pkg, "__init__.py", "from rebrew.child import thing\n")
        self._write(pkg, "child/__init__.py", "from rebrew import sibling\n")
        self._write(pkg, "sibling.py", "import rebrew.child\n")
        cycles = dc.detect_cycles(str(pkg))
        assert [set(c) for c in cycles] == [{"rebrew.child", "rebrew.sibling"}]

    def test_detects_module_scope_string_load_cycle(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(pkg, "a.py", 'import importlib\nimportlib.import_module("rebrew.b")\n')
        self._write(pkg, "b.py", "import rebrew.a\n")
        cycles = dc.detect_cycles(str(pkg))
        assert [set(c) for c in cycles] == [{"rebrew.a", "rebrew.b"}]

    def test_function_body_string_load_is_not_a_cycle_edge(self, tmp_path: Path) -> None:
        pkg = tmp_path / "rebrew"
        self._write(
            pkg,
            "a.py",
            'import importlib\n\n\ndef f() -> object:\n    return importlib.import_module("rebrew.b")\n',
        )
        self._write(pkg, "b.py", "import rebrew.a\n")
        assert dc.detect_cycles(str(pkg)) == []

    def test_clean_package_no_cycles(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        pkg = tmp_path / "src" / "rebrew" / "x"
        self._write(pkg, "a.py", "import rebrew.x.b\n")
        self._write(pkg, "b.py", "import os\n")
        assert dc.detect_cycles("src/rebrew") == []
