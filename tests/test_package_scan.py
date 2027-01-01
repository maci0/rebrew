"""The shared package scan reads each source once and reports what its tools report."""

from __future__ import annotations

import ast
import json
import subprocess
from typing import Any
lazy from pathlib import Path

from package_scan import Import, Literal, load_scan, scan_package
lazy import pytest

from tools.check_layering import check_layering
from tools.detect_cycles import detect_cycles
from tools.public_surface import public_surface

_FILES = {
    "__init__.py": "",
    "__main__.py": "from rebrew.a import public\n",
    "a.py": "from rebrew import b\nLIMIT = 3\n\ndef public(n: int = LIMIT) -> int:\n"
    "    import json\n    return n\n",
    "b.py": "from rebrew.a import public\n\nclass Oops(ValueError, x.Y):\n"
    "    def get(self):\n        put(updated_by='tag')\n"
    "        return writable_temp_dir('pre_'), {'updated_by': 'row'}\n",
    "utils.py": "from rebrew.cli import x\n",
    "cli.py": "x = 1\n",
}


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(["git", "-C", str(repo), *identity, *args], check=True)


def test_scan_parses_each_source_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = tmp_path / "src" / "rebrew"
    package.mkdir(parents=True)
    for name, text in _FILES.items():
        (package / name).write_text(text, encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "src")
    _git(tmp_path, "commit", "-qm", "init")
    _git(tmp_path, "tag", "v1")
    (package / "a.py").write_text(
        _FILES["a.py"].replace("LIMIT = 3", "LIMIT = 4"), encoding="utf-8"
    )

    parsed: list[str] = []
    real_parse = ast.parse

    def _count(source: Any, *args: Any, **kwargs: Any) -> ast.AST:
        parsed.append(source)
        tree: ast.AST = real_parse(source, *args, **kwargs)
        return tree

    monkeypatch.chdir(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(ast, "parse", _count)
        value = scan_package(package, tmp_path)
    # The tagged tree differs in one file, so it adds one parse.
    assert sorted(parsed) == sorted([(package / n).read_text() for n in _FILES] + [_FILES["a.py"]])

    scan = load_scan(package, json.loads(json.dumps(value)))
    assert scan.layering == [str(violation) for violation in check_layering(str(package))] != []
    assert scan.cycles == detect_cycles(str(package)) == [["rebrew.a", "rebrew.b"]]
    assert scan.surface == public_surface(package)
    assert scan.surface["a"]["public"][1] == "n: int=4"
    assert scan.tagged_surface is not None
    assert scan.tagged_surface["a"]["public"][1] == "n: int=3"

    assert scan.files.keys() == {package / name for name in _FILES}
    assert scan.files[package / "a.py"].imports == [
        Import(5, None, None, ["json"]),
        Import(1, 0, "rebrew", ["b"]),
    ]
    facts = scan.files[package / "b.py"]
    assert facts.classes == [("Oops", ["ValueError"])]
    assert set(facts.literals) == {
        Literal("put", "updated_by", "tag"),
        Literal("writable_temp_dir", "0", "pre_"),
        Literal("{}", "updated_by", "row"),
    }


def test_scan_without_a_tag_has_no_tagged_surface(tmp_path: Path) -> None:
    package = tmp_path / "src" / "rebrew"
    package.mkdir(parents=True)
    (package / "a.py").write_text("X = 1\n", encoding="utf-8")
    _git(tmp_path, "init", "-q")
    assert scan_package(package, tmp_path)["tagged_surface"] is None
