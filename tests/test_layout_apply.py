"""Applying one unit of a layout plan: new sources, comparison and the write."""

from __future__ import annotations

import subprocess
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from layout_util import Linked, Symbol, coff, link
from source_util import write_store_fixture
from test_layout_compare import TWO, UNITS, load, plan, source

import rebrew.layout.apply as apply_module
from rebrew.layout.apply import Applier
from rebrew.layout.project import Native
from rebrew.metadata.coordinated import coordinated_inputs
lazy from rebrew.config import ProjectConfig

NAMES = [
    f"_get_one_{kind}{i}" for kind, n in (("data", 2), ("zero", 3), ("common", 3)) for i in range(n)
]
#: The unit one.c has two files: the first reader stands alone.
ALONE = NAMES[0]
STORES = ("rebrew-functions.toml", "rebrew-data.toml")


def text(names: list[str]) -> str:
    """C source of readers, with the variables of the unit."""
    parts = [f"extern int {name.removeprefix('_get_')};\n" for name in names]
    for name in names:
        variable = name.removeprefix("_get_")
        parts.append(f"\nint get_{variable}(void)\n{{\n\treturn {variable};\n}}\n")
    return "".join(parts)


@dataclass
class Project:
    """A project with one target, linked by the model, and a compiler that returns *built*."""

    root: Path
    applier: Applier
    built: dict[str, bytes] = field(default_factory=dict)

    def rows(self, store: str) -> dict[str, Any]:
        return tomllib.loads((self.root / store).read_text(encoding="utf-8"))

    def compare(self) -> dict[str, Any]:
        folder = self.root / "built"
        folder.mkdir(exist_ok=True)
        return self.applier.compare(self.applier.change("one.c"), folder, 1)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Project:
    one = source("one")
    native = link({"one.c.obj": one, "two.c.obj": TWO})
    functions = [
        replace(row, file="src/a.c" if row.symbol == ALONE else f"src/{row.file}")
        for row in native.functions
    ]
    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text(text([ALONE]), encoding="utf-8")
    (tmp_path / "src/one.c").write_text(text(NAMES[1:]), encoding="utf-8")
    lines = ["format = 3"]
    for row in functions:
        lines += [f'["M.0x{row.va:x}"]', f'name = "{row.name}"', f'symbol = "{row.symbol}"']
        lines += [f'file = "{row.file}"', 'kind = "FUNCTION"', 'status = "RELOC"']
    write_store_fixture(tmp_path / "rebrew-functions.toml", "\n".join(lines) + "\n")
    data = ["format = 2"]
    for variable in native.variables:
        data += [f'["M.0x{variable.va:x}"]', f'name = "{variable.name}"', "size = 4"]
        data += ['file = "src/a.c"'] * (variable.name == "one_data0")
    write_store_fixture(tmp_path / "rebrew-data.toml", "\n".join(data) + "\n")
    cfg = cast(
        "ProjectConfig",
        SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            module="M",
            target_name="T",
            defines=[],
            all_defines=set(),
            address_comments=None,
        ),
    )
    parts = {
        "src/a.c.obj": coff([load("_one_data0")], [Symbol(ALONE, 1, function=True)]),
        "src/one.c.obj": one,
        "src/two.c.obj": TWO,
    }
    solved = plan(Linked(native.image, functions, native.variables), parts, UNITS)
    monkeypatch.setattr(apply_module, "include_folders", lambda *_: [tmp_path / "src"])
    image = Native(native.image, functions, native.variables, opt_ref=False)
    result = Project(tmp_path, Applier(solved, {"T": cfg}, {"T": image}), {"src/one.c": one})

    def compile_text(_cfg: object, _text: str, path: str, folder: Path) -> Path:
        if path not in result.built:
            raise ValueError(f"{path}: error C2065")
        built = folder / f"{Path(path).name}.obj"
        built.write_bytes(result.built[path])
        return built

    monkeypatch.setattr(apply_module, "compile_text", compile_text)
    return result


class TestChange:
    def test_the_files_of_a_unit_become_one(self, project: Project) -> None:
        change = project.applier.change("one.c")
        assert change.path == "src/one.c"
        assert change.files["src/a.c"] is None
        assert [(name, file) for name, file, _places in change.moved] == [(ALONE[1:], "src/a.c")]
        merged = change.files["src/one.c"] or ""
        places = [merged.index(f"int {name[1:]}(void)") for name in NAMES]
        assert places == sorted(places)

    def test_a_unit_that_is_in_order_has_no_change(self, project: Project) -> None:
        assert project.applier.change("two.c").files == {}

    def test_an_unknown_unit_is_refused(self, project: Project) -> None:
        with pytest.raises(ValueError, match="no unit three.c"):
            project.applier.change("three.c")

    def test_a_file_that_others_include_stays(self, project: Project) -> None:
        (project.root / "src/other.c").write_text('#include "a.c"\n', encoding="utf-8")
        change = project.applier.change("one.c")
        assert "src/a.c" not in change.files
        note = next(note for note in change.notes if note.kind == "include")
        assert (note.name, "src/other.c" in note.text) == ("src/a.c", True)

    def test_a_file_that_stays_loses_the_moved_addresses(self, project: Project) -> None:
        (project.root / "src/other.c").write_text('#include "a.c"\n', encoding="utf-8")
        file = project.root / "src/a.c"
        plain = text([ALONE]) + "\nint stays(void)\n{\n\treturn 0;\n}\n"
        marked = plain.replace("int get_", "/* ADDRESS: M 0x401000 */\nint get_")
        marked = marked.replace("int stays", "/* ADDRESS: M 0x402000 */\nint stays")
        file.write_text(marked, encoding="utf-8")
        change = project.applier.change("one.c")
        assert change.files["src/a.c"] == marked.replace("/* ADDRESS: M 0x401000 */\n", "")
        # Only its includers compile it: there is no object for it here.
        assert project.compare()["failed"] == []

    def test_a_file_with_other_functions_keeps_them(self, project: Project) -> None:
        more = text([ALONE]) + "\nint stays(void)\n{\n\treturn 0;\n}\n"
        (project.root / "src/a.c").write_text(more, encoding="utf-8")
        project.applier._functions["src/a.c"]["stays"] = frozenset({"T"})
        kept = project.applier.change("one.c").files["src/a.c"] or ""
        assert "int stays(void)" in kept
        assert ALONE[1:] not in kept

    @pytest.mark.parametrize("other", ["", "int two_data0 = 7;\n"])
    def test_a_data_file_keeps_the_variables_of_other_units(
        self, project: Project, other: str
    ) -> None:
        file = project.root / "src/values.c"
        file.write_text(f"int one_data0 = 5;\n{other}", encoding="utf-8")
        store = project.root / "rebrew-data.toml"
        rows = store.read_text(encoding="utf-8").replace("src/a.c", "src/values.c")
        write_store_fixture(store, rows)
        change = project.applier.change("one.c")
        assert "int one_data0 = 5;" in (change.files["src/one.c"] or "")
        assert change.files["src/values.c"] == (other or None)


class TestCompare:
    def test_equal_code_loses_nothing(self, project: Project) -> None:
        result = project.compare()
        assert (result["compared"], result["equal"]) == (len(NAMES), len(NAMES))
        assert (result["lost"], result["failed"]) == ([], [])

    def test_changed_code_is_lost(self, project: Project) -> None:
        # Another opcode in the first reader.
        project.built["src/one.c"] = project.built["src/one.c"].replace(b"\xa1", b"\xa3", 1)
        lost = project.compare()["lost"]
        assert [(row["name"], row["was"]) for row in lost] == [(ALONE[1:], "src/a.c")]

    def test_a_compile_error_is_reported(self, project: Project) -> None:
        project.built.clear()
        result = project.compare()
        assert [row["error"] for row in result["failed"]] == ["src/one.c: error C2065"]
        assert len(result["lost"]) == len(NAMES)


class TestWrite:
    def test_files_and_rows_move_together(self, project: Project) -> None:
        change = project.applier.change("one.c")
        assert project.applier.write(change) == {"function_rows": 1, "data_rows": 1}
        assert not (project.root / "src/a.c").exists()
        assert (project.root / "src/one.c").read_text(encoding="utf-8") == change.files["src/one.c"]
        functions = project.rows("rebrew-functions.toml")
        assert {row["file"] for key, row in functions.items() if key != "format"} == {
            "src/one.c",
            "src/two.c",
        }
        moved = next(
            row for row in functions.values() if isinstance(row, dict) and "moved_from" in row
        )
        assert (moved["name"], moved["moved_from"]) == (ALONE[1:], "src/a.c")
        files = [
            row.get("file")
            for row in project.rows("rebrew-data.toml").values()
            if isinstance(row, dict)
        ]
        assert set(files) == {None, "src/one.c"}

    def test_the_sources_come_back_when_a_row_cannot_move(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        change = project.applier.change("one.c")
        names = ("src/a.c", "src/one.c", "rebrew-functions.toml", "rebrew-data.toml")
        before = {name: (project.root / name).read_bytes() for name in names}

        def refuse(*_args: object, **_options: object) -> None:
            raise ValueError("no row")

        monkeypatch.setattr(apply_module, "plan_rehoming", refuse)
        with pytest.raises(ValueError, match="no row"):
            project.applier.write(change)
        assert {name: (project.root / name).read_bytes() for name in names} == before

    def test_a_source_edited_in_the_meantime_stays(self, project: Project) -> None:
        change = project.applier.change("one.c")
        (project.root / "src/a.c").write_text("/* edited */\n", encoding="utf-8")
        with pytest.raises(ValueError, match="inputs changed"):
            project.applier.write(change)
        assert (project.root / "src/a.c").read_text(encoding="utf-8") == "/* edited */\n"

    def test_no_row_moves_when_the_last_store_refuses(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*_args: object, **_kwargs: object) -> int:
            raise ValueError("no")

        before = {store: project.rows(store) for store in STORES}
        monkeypatch.setattr("rebrew.metadata.data.set_data_fields_batch", refuse)
        with pytest.raises(ValueError, match="no"):
            project.applier.write(project.applier.change("one.c"))
        assert {store: project.rows(store) for store in STORES} == before
        assert (project.root / "src/a.c").is_file()

    def test_a_new_file_goes_away_again(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        change = project.applier.change("one.c")
        change.path = "src/new/unit.c"
        change.files = {"src/new/unit.c": "int x;\n"}
        change.inputs = coordinated_inputs(project.root, [project.root / change.path])
        with pytest.raises(ValueError, match="does not define"):
            project.applier.write(change)
        assert not (project.root / "src/new/unit.c").exists()

    def test_build_lists_that_name_a_removed_file(self, project: Project) -> None:
        (project.root / "CMakeLists.txt").write_text("add_library(x src/a.c)\n", encoding="utf-8")
        change = project.applier.change("one.c")
        assert project.applier.mentions(change) == []
        for command in (["init", "-q"], ["add", "CMakeLists.txt", "src"]):
            subprocess.run(["git", *command], cwd=project.root, check=True, timeout=30)
        assert project.applier.mentions(change) == ["CMakeLists.txt"]
