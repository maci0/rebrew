"""Applying one unit of a layout plan: new sources, comparison and the write."""

from __future__ import annotations

import re
import subprocess
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
lazy from collections.abc import Sequence

import pytest
from layout_util import DATA, Linked, Section, Symbol, coff, link
from source_util import write_store_fixture
from test_layout_compare import TWO, UNITS, load, plan, source

import rebrew.layout.apply as apply_module
from rebrew.layout.apply import Applier, Change, Outcome
from rebrew.layout.project import LinkInputs, Native
lazy from rebrew.config import ProjectConfig

NAMES = [
    f"_get_one_{kind}{i}" for kind, n in (("data", 2), ("zero", 3), ("common", 3)) for i in range(n)
]
#: The unit one.c has two files: the first reader stands alone.
ALONE = NAMES[0]
OTHER = "_get_two_data0"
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

    def read_again(self) -> None:
        """Take sources the test wrote into account."""
        old = self.applier
        self.applier = Applier(old.plan, old.configs, old.natives)

    def data_rows(self) -> list[dict[str, Any]]:
        rows = self.rows("rebrew-data.toml").values()
        return [row for row in rows if isinstance(row, dict)]

    def run(self, *units: str, jobs: int = 1) -> list[Outcome]:
        folder = self.root / "built"
        folder.mkdir(exist_ok=True)
        return self.applier.run(units or ["one.c"], folder, jobs)

    def write(self) -> dict[str, int]:
        self.applier.accept(self.applier.change("one.c"))
        return self.applier.write()


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Project:
    return build(tmp_path, monkeypatch, {ALONE: "src/a.c"}, {"one_data0": "src/a.c"})


@pytest.fixture
def pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Project:
    """Both units have two files, and one more file defines a variable of each."""
    rows = dict.fromkeys(("one_data0", "two_data0"), "src/values.c")
    result = build(tmp_path, monkeypatch, {ALONE: "src/a.c", OTHER: "src/b.c"}, rows)
    values = "int one_data0 = 5;\nint two_data0 = 7;\n"
    (tmp_path / "src/values.c").write_text(values, encoding="utf-8")
    return result


def build(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    split: dict[str, str],
    rows: dict[str, str],
    more: dict[str, bytes] | None = None,
) -> Project:
    """A project of two units.

    *split* gives functions a file of their own, *rows* gives the data rows of variables a file,
    *more* are other objects of the link.
    """
    one = source("one")
    native = link({"one.c.obj": one, "two.c.obj": TWO})
    functions = [
        replace(row, file=split.get(row.symbol, f"src/{row.file}")) for row in native.functions
    ]
    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    (tmp_path / "src").mkdir()
    for file in sorted({row.file for row in functions}):
        names = [row.symbol for row in functions if row.file == file]
        (tmp_path / file).write_text(text(names), encoding="utf-8")
    lines = ["format = 3"]
    for row in functions:
        lines += [f'["M.0x{row.va:x}"]', f'name = "{row.name}"', f'symbol = "{row.symbol}"']
        lines += [f'file = "{row.file}"', 'kind = "FUNCTION"', 'status = "RELOC"']
    write_store_fixture(tmp_path / "rebrew-functions.toml", "\n".join(lines) + "\n")
    data = ["format = 2"]
    for variable in native.variables:
        data += [f'["M.0x{variable.va:x}"]', f'name = "{variable.name}"', "size = 4"]
        if variable.name in rows:
            data.append(f'file = "{rows[variable.name]}"')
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
        **{
            f"{file}.obj": coff(
                [load(symbol.removeprefix("_get"))], [Symbol(symbol, 1, function=True)]
            )
            for symbol, file in split.items()
        },
        "src/one.c.obj": one,
        "src/two.c.obj": TWO,
        **(more or {}),
    }
    solved = plan(Linked(native.image, functions, native.variables), parts, UNITS)
    monkeypatch.setattr(apply_module, "include_folders", lambda *_: [tmp_path / "src"])
    image = Native(native.image, functions, native.variables, opt_ref=False)
    values = coff([Section(".data", bytes(4), DATA)], [Symbol("_value", 1)])
    built = {"src/one.c": one, "src/two.c": TWO, "src/values.c": values}
    result = Project(tmp_path, Applier(solved, {"T": cfg}, {"T": image}), built)

    def compile_text(
        _cfg: object, _text: str, path: str, folder: Path, include: Sequence[Path] = ()
    ) -> Path:
        assert bool(include) != path.startswith("src/")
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
        project.read_again()
        change = project.applier.change("one.c")
        assert "src/a.c" not in change.files
        note = next(note for note in change.notes if note.kind == "include")
        assert (note.name, "src/other.c" in note.text) == ("src/a.c", True)

    def included(self, project: Project, body: str, *, stays: bool = False) -> str:
        """Text of one.c after it takes a file it included for another target."""
        one = project.root / "src/one.c"
        code = f'#ifdef GOLD\n#include "a.c"\n#endif\n{one.read_text(encoding="utf-8")}'
        one.write_text(code, encoding="utf-8")
        (project.root / "src/a.c").write_text(f"{text([ALONE])}{body}", encoding="utf-8")
        old = project.applier
        rows = project.root / "rebrew-functions.toml"
        gold = '\n["G.0x5000"]\nname = "get_one_data1"\nsymbol = "_get_one_data1"\n'
        gold += 'file = "src/one.c"\nkind = "FUNCTION"\n'
        write_store_fixture(rows, rows.read_text(encoding="utf-8") + gold)
        change = Applier(old.plan, self.with_gold(old), old.natives).change("one.c")
        assert ("src/a.c" not in change.files) == stays
        return change.files["src/one.c"] or ""

    def test_the_last_row_of_an_included_file(self, project: Project) -> None:
        # Without a row, build lists would take the file for a helper of every target.
        merged = self.included(project, "/* the end */\n")
        assert "#include" not in merged
        assert merged.count("int get_one_data0(void)") == 2
        assert re.search(r"/\* the end \*/\s+#endif", merged)

    def test_an_inlined_file_keeps_its_line_numbers(self, project: Project) -> None:
        merged = self.included(project, "int line = __LINE__;\n")
        assert f"int line = {len(text([ALONE]).splitlines()) + 1};" in merged

    def test_a_row_without_a_definition_for_its_target_goes_along(self, project: Project) -> None:
        # The row of one_data0 names the file, which defines it for another target only.
        merged = self.included(project, "#ifdef GOLD\nint one_data0 = 5;\n#endif\n")
        assert '#include "a.c"' not in merged

    @pytest.mark.parametrize(
        "body",
        [
            "char* name = __FILE__;\n",
            "#define HERE __LINE__ __FILE__\n",
            "#line 400\nint line = __LINE__;\n",
            'char* name = "__LINE__";\n',
        ],
    )
    def test_an_included_file_that_knows_its_name_stays(self, project: Project, body: str) -> None:
        assert '#include "a.c"' in self.included(project, body, stays=True)

    def test_a_moved_function_leaves_its_prototype(self, project: Project) -> None:
        user = "\nint stays(void)\n{\n\treturn get_one_data0();\n}\n"
        (project.root / "src/a.c").write_text(text([ALONE]) + user, encoding="utf-8")
        project.applier._functions["src/a.c"]["stays"] = frozenset({"T"})
        kept = project.applier.change("one.c").files["src/a.c"] or ""
        assert "int get_one_data0(void);\n" in kept
        assert "return one_data0;" not in kept

    def test_a_file_that_stays_loses_the_moved_addresses(self, project: Project) -> None:
        (project.root / "src/other.c").write_text('#include "a.c"\n', encoding="utf-8")
        project.read_again()
        file = project.root / "src/a.c"
        plain = text([ALONE]) + "\nint stays(void)\n{\n\treturn 0;\n}\n"
        marked = plain.replace("int get_", "/* ADDRESS: M 0x401000 */\nint get_")
        marked = marked.replace("int stays", "/* ADDRESS: M 0x402000 */\nint stays")
        file.write_text(marked, encoding="utf-8")
        change = project.applier.change("one.c")
        assert change.files["src/a.c"] == marked.replace("/* ADDRESS: M 0x401000 */\n", "")
        # Only its includers compile it: there is no object for it here.
        assert project.run()[0].failed == []

    def test_a_file_with_other_functions_keeps_them(self, project: Project) -> None:
        more = text([ALONE]) + "\nint stays(void)\n{\n\treturn 0;\n}\n"
        (project.root / "src/a.c").write_text(more, encoding="utf-8")
        project.applier._functions["src/a.c"]["stays"] = frozenset({"T"})
        kept = project.applier.change("one.c").files["src/a.c"] or ""
        assert "int stays(void)" in kept
        assert ALONE[1:] not in kept

    @pytest.mark.parametrize("other", ["", "int two_data0 = 7;\n"])
    def test_a_data_file_keeps_the_variables_of_other_units(
        self, pair: Project, other: str
    ) -> None:
        (pair.root / "src/values.c").write_text(f"int one_data0 = 5;\n{other}", encoding="utf-8")
        change = pair.applier.change("one.c")
        assert "int one_data0 = 5;" in (change.files["src/one.c"] or "")
        assert change.files["src/values.c"] == (other or None)

    def test_a_data_file_without_a_definition_goes(self, pair: Project) -> None:
        source = "typedef int NUMBER;\n#define ONE 1\nint f(NUMBER);\nint one_data0 = 5;\n"
        (pair.root / "src/values.c").write_text(source, encoding="utf-8")
        assert pair.applier.change("one.c").files["src/values.c"] is None

    @pytest.mark.parametrize(
        ("pragma", "stays"), [("intrinsic(abs)", False), ('comment(lib, "needed.lib")', True)]
    )
    def test_a_pragma_for_the_linker_keeps_its_file(
        self, pair: Project, pragma: str, stays: bool
    ) -> None:
        source = f"#pragma {pragma}\nint one_data0 = 5;\n"
        (pair.root / "src/values.c").write_text(source, encoding="utf-8")
        assert (pair.applier.change("one.c").files["src/values.c"] is not None) == stays

    def test_a_variable_of_a_library_gets_no_definition(self, pair: Project) -> None:
        applier = pair.applier
        assert applier._from_library("_one_data0") == set()
        applier._libraries.clear()
        applier._externals["T"] = [
            (file, replace(names, defined=names.defined - {"_one_data0"}))
            for file, names in applier._linked("T")
        ]
        change = applier.change("one.c")
        assert "int one_data0 = 5;" not in (change.files["src/one.c"] or "")
        assert "src/values.c" not in change.files

    def test_a_declaration_of_several_variables_is_refused(self, pair: Project) -> None:
        source = "int one_data0 = 5, two_data0 = 7;\n"
        (pair.root / "src/values.c").write_text(source, encoding="utf-8")
        with pytest.raises(ValueError, match=r"values\.c: .* one_data0, two_data0"):
            pair.applier.change("one.c")

    def test_a_file_that_changed_since_it_was_read_is_refused(self, project: Project) -> None:
        project.applier.reader.items("src/a.c")
        with (project.root / "src/a.c").open("a", encoding="utf-8") as stream:
            stream.write("int more;\n")
        with pytest.raises(ValueError, match=r"src/a\.c changed after it was read"):
            project.applier.change("one.c")

    def test_a_file_declares_what_it_still_uses(self, pair: Project) -> None:
        # The header has the declaration for another target only.
        header = "#ifdef GOLD\nextern int one_data0;\n#endif\n"
        (pair.root / "src/values.h").write_text(header, encoding="utf-8")
        text = '#include "values.h"\n\nint one_data0 = 5;\nint* two_data0 = &one_data0;\n'
        (pair.root / "src/values.c").write_text(text, encoding="utf-8")
        old = pair.applier
        gold = SimpleNamespace(**{**vars(old.configs["T"]), "module": "G", "defines": ["GOLD"]})
        configs = {**old.configs, "G": cast("ProjectConfig", gold)}
        change = Applier(old.plan, configs, old.natives).change("one.c")
        assert change.files["src/values.c"] == text.replace(
            "int one_data0 = 5;\n", "extern int one_data0;\n"
        )

    def with_server(self, pair: Project, text: str) -> Applier:
        """The project with a second target that has all variables of values.c and no plan."""
        (pair.root / "src/values.c").write_text(text, encoding="utf-8")
        store = pair.root / "rebrew-data.toml"
        rows = store.read_text(encoding="utf-8")
        for address, name in ((0x5000, "one_data0"), (0x5004, "server_table")):
            rows += f'\n["G.0x{address:x}"]\nname = "{name}"\nsize = 4\nfile = "src/values.c"\n'
        write_store_fixture(store, rows)
        old = pair.applier
        gold = SimpleNamespace(**{**vars(old.configs["T"]), "module": "G", "defines": ["GOLD"]})
        configs = {**old.configs, "G": cast("ProjectConfig", gold)}
        return Applier(old.plan, configs, old.natives)

    def test_a_target_without_a_plan_keeps_its_definitions(self, pair: Project) -> None:
        applier = self.with_server(pair, "/* First. */\nint one_data0 = 5;\nint two_data0 = 7;\n")
        change = applier.change("one.c")
        assert "int one_data0 = 5;" in (change.files["src/one.c"] or "")
        assert change.files["src/values.c"] == (
            "/* First. */\n\n#if defined(GOLD)\nint one_data0 = 5;\n#endif\nint two_data0 = 7;\n"
        )
        assert [(task.path, task.target) for task in applier._tasks(change)] == [
            ("src/one.c", "T"),
            ("src/values.c", "T"),
            ("src/values.c", "G"),
        ]
        applier.accept(change)
        places = {key: file for key, file in applier._data_files.items() if key[0] == "G"}
        assert set(places.values()) == {"src/values.c"}

    def test_a_unit_whose_file_has_variables_only(self, pair: Project) -> None:
        # one.c does not have a function yet, but a variable of the server.
        rows = pair.root / "rebrew-functions.toml"
        text = rows.read_text(encoding="utf-8").replace("src/one.c", "src/a.c")
        write_store_fixture(rows, text)
        files = {name: (pair.root / f"src/{name}.c") for name in ("a", "one")}
        files["a"].write_text(files["one"].read_text(encoding="utf-8"), encoding="utf-8")
        files["one"].write_text("int server_table = 3;\n", encoding="utf-8")
        old = pair.applier
        old.plan.functions["one.c"] = [
            (symbol, "src/a.c") for symbol, _file in old.plan.functions["one.c"]
        ]
        pair.read_again()
        pair.applier._by_name.clear()  # no build list names it either
        with pytest.raises(ValueError, match=r"src/one\.c is there, but no row names it"):
            pair.applier.change("one.c")
        store = pair.root / "rebrew-data.toml"
        data = store.read_text(encoding="utf-8")
        data += '\n["G.0x5004"]\nname = "server_table"\nsize = 4\nfile = "src/one.c"\n'
        write_store_fixture(store, data)
        change = Applier(old.plan, self.with_gold(old), old.natives).change("one.c")
        assert "int server_table = 3;" in (change.files["src/one.c"] or "")

    @staticmethod
    def with_gold(old: Applier) -> dict[str, ProjectConfig]:
        gold = SimpleNamespace(**{**vars(old.configs["T"]), "module": "G", "defines": ["GOLD"]})
        return {**old.configs, "G": cast("ProjectConfig", gold)}

    def test_one_table_with_two_names(self, pair: Project) -> None:
        table = "#ifdef GOLD\nint server_table[1] = {\n#else\nint one_data0 = {\n#endif\n\t5};\n"
        user = "int* two_data0 = &one_data0;\n"
        change = self.with_server(pair, f"{table}{user}").change("one.c")
        assert change.files["src/values.c"] == (
            f"#if defined(GOLD)\n{table}#else\nextern int one_data0;\n#endif\n{user}"
        )


class TestRun:
    def test_equal_code_loses_nothing(self, project: Project) -> None:
        [result] = project.run()
        assert (result.compared, result.equal, result.applied) == (len(NAMES), len(NAMES), True)
        assert (result.lost, result.failed) == ([], [])

    def test_changed_code_is_lost(self, project: Project) -> None:
        # Another opcode in the first reader.
        project.built["src/one.c"] = project.built["src/one.c"].replace(b"\xa1", b"\xa3", 1)
        [result] = project.run()
        assert [(row["name"], row["was"]) for row in result.lost] == [(ALONE[1:], "src/a.c")]
        assert not result.applied

    def test_code_that_names_another_variable_is_lost(self, project: Project) -> None:
        project.built["src/one.c"] = source("one", swap=("_one_data0", "_one_data1"))
        [result] = project.run()
        assert [row["name"] for row in result.lost] == ["get_one_data0"]

    @pytest.mark.parametrize("before", [False, True])
    def test_another_variable_in_a_target_without_a_plan(
        self, project: Project, before: bool
    ) -> None:
        for store in STORES:
            rows = (project.root / store).read_text(encoding="utf-8")
            head, _, rest = rows.partition("\n")
            write_store_fixture(project.root / store, f"{rows}\n{rest.replace('"M.', '"G.')}")
        old = project.applier
        natives = {**old.natives, "G": old.natives["T"]}
        project.applier = Applier(old.plan, TestChange.with_gold(old), natives)
        swap = ("_one_data0", "_one_data1")
        project.built["src/one.c"] = source("one", swap=swap)
        wrong = coff([load(swap[1])], [Symbol(ALONE, 1, function=True)])
        project.built["src/a.c"] = (
            wrong if before else coff([load(swap[0])], [Symbol(ALONE, 1, function=True)])
        )
        [result] = project.run()
        lost = [(row["target"], row["name"]) for row in result.lost]
        assert lost == [("T", ALONE[1:])] + [("G", ALONE[1:])] * (not before)

    def test_a_data_file_must_still_compile(self, pair: Project) -> None:
        del pair.built["src/values.c"]
        [result] = pair.run("one.c")
        assert [row["file"] for row in result.failed] == ["src/values.c"]
        assert not result.applied

    def states(self, pair: Project, monkeypatch: pytest.MonkeyPatch, bad: str) -> list[str]:
        """Texts of values.c the compiler sees when it refuses the text *bad*."""
        compiled, seen = apply_module.compile_text, []

        def compile_text(cfg: ProjectConfig, text: str, path: str, folder: Path, _: object) -> Path:
            if path == "src/values.c":
                seen.append(text)
                if text == bad:
                    raise ValueError("error C2065")
            return compiled(cfg, text, path, folder)

        monkeypatch.setattr(apply_module, "compile_text", compile_text)
        more = "int one_data0 = 5;\nint two_data0 = 7;\nint more;\n"
        (pair.root / "src/values.c").write_text(more, encoding="utf-8")
        return seen

    def test_a_data_file_compiles_in_its_last_state(
        self, pair: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = self.states(pair, monkeypatch, "")
        assert [outcome.applied for outcome in pair.run("one.c", "two.c")] == [True, True]
        assert seen == ["int more;\n"]

    def test_a_bad_last_state_names_its_unit(
        self, pair: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = self.states(pair, monkeypatch, "int more;\n")
        one, two = pair.run("one.c", "two.c")
        assert (one.applied, two.applied) == (True, False)
        assert [row["file"] for row in two.failed] == ["src/values.c"]
        assert seen == ["int more;\n", "int two_data0 = 7;\nint more;\n"]
        assert pair.applier.reader.texts["src/values.c"] == seen[1].encode()

    def test_a_compile_error_is_reported(self, project: Project) -> None:
        project.built.clear()
        [result] = project.run()
        assert [row["error"] for row in result.failed] == ["src/one.c: error C2065"]
        assert len(result.lost) == len(NAMES)

    @pytest.mark.parametrize("jobs", [1, 2])
    def test_units_follow_each_other(self, pair: Project, jobs: int) -> None:
        assert [outcome.applied for outcome in pair.run("one.c", "two.c", jobs=jobs)] == [
            True,
            True,
        ]
        texts = pair.applier.reader.texts
        gone = {path for path, content in texts.items() if content is None}
        assert gone == {"src/a.c", "src/b.c", "src/values.c"}
        assert b"int one_data0 = 5;" in (texts["src/one.c"] or b"")
        assert b"int two_data0 = 7;" in (texts["src/two.c"] or b"")
        assert pair.applier.write() == {"function_rows": 2, "data_rows": 2}

    def test_a_unit_with_a_loss_is_left_out(self, pair: Project) -> None:
        pair.built["src/one.c"] = pair.built["src/one.c"].replace(b"\xa1", b"\xa3", 1)
        assert [outcome.applied for outcome in pair.run("one.c", "two.c")] == [False, True]
        texts = pair.applier.reader.texts
        assert texts.keys() == {"src/b.c", "src/two.c", "src/values.c"}
        assert texts["src/values.c"] == b"int one_data0 = 5;\n"
        assert pair.applier.write() == {"function_rows": 1, "data_rows": 1}
        assert (pair.root / "src/a.c").is_file()

    def test_a_later_unit_takes_a_variable_from_an_earlier_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = build(
            tmp_path, monkeypatch, {ALONE: "src/a.c", OTHER: "src/b.c"}, {"two_data0": "src/a.c"}
        )
        with (tmp_path / "src/a.c").open("a", encoding="utf-8") as stream:
            stream.write("int two_data0 = 7;\n")
        first, second = project.run("one.c", "two.c")
        assert "int two_data0 = 7;" in (first.change.files["src/one.c"] or "")
        assert second.change.variables == [("two_data0", "src/one.c")]
        texts = project.applier.reader.texts
        assert b"int two_data0" not in (texts["src/one.c"] or b"")
        assert b"int two_data0 = 7;" in (texts["src/two.c"] or b"")
        project.applier.write()
        files = [row.get("file") for row in project.data_rows()]
        assert set(files) == {None, "src/two.c"}


class TestSymbols:
    """What the linker would say about the accepted units."""

    def test_a_second_definition_rejects_the_later_unit(self, pair: Project) -> None:
        for file in ("one", "two"):
            pair.built[f"src/{file}.c"] = source(file, more=["_helper"])
        first, second = pair.run("one.c", "two.c")
        assert (first.applied, second.applied) == (True, False)
        files = ["src/one.c", "src/two.c"]
        assert second.symbols == [
            {"target": "T", "name": "_helper", "problem": "doubled", "files": files}
        ]
        assert "src/b.c" not in pair.applier.reader.texts

    def test_a_lost_definition_rejects_its_unit(self, pair: Project) -> None:
        # one_data1 comes from one.c only.
        pair.built["src/one.c"] = source("one", defines=False)
        first, second = pair.run("one.c", "two.c")
        assert (first.applied, second.applied) == (False, True)
        assert {(row["problem"], row["name"]) for row in first.symbols} >= {
            ("missing", "_one_data1")
        }

    def test_a_target_without_a_plan_is_linked_too(
        self, pair: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        old = pair.applier
        configs = TestChange.with_gold(old)
        configs["G"].raw_link = pair.root / "build/g.exe"
        assert Applier(old.plan, configs, old.natives).unlinked() == ["G"]
        folder = pair.root / "build/CMakeFiles/g.dir"
        objects = {
            "src/values.c.obj": source("one"),
            "src/user.c.obj": source("one", defines=False),
        }
        for name, code in objects.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_bytes(code)
        paths = [folder / name for name in objects]
        monkeypatch.setattr(apply_module, "link_inputs", lambda _image: LinkInputs(paths))
        applier = Applier(old.plan, configs, old.natives)
        assert applier.unlinked() == []
        assert applier._data_targets("src/values.c") >= {"G"}
        applier.accept(Change("src/one.c", {"src/values.c": None}, [], []))
        rows = [row for row in applier._new_symbol_errors() if row["target"] == "G"]
        assert ("_one_data0", "missing") in {(row["name"], row["problem"]) for row in rows}

    def test_a_generated_file_may_repeat_a_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = {"stubs/rest.c.obj": coff([Section(".data", bytes(4), DATA)], [Symbol("_rest", 1)])}
        project = build(
            tmp_path, monkeypatch, {ALONE: "src/a.c"}, {"one_data0": "src/a.c"}, more=stub
        )
        project.built["src/one.c"] = source("one", more=["_rest"])
        [result] = project.run()
        assert result.applied
        assert project.applier.replaced == {"T": {"stubs/rest.c": 1}}

    def test_a_generated_file_compiles_with_the_project_folders(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = coff([Section(".data", bytes(4), DATA)], [Symbol("_rest", 1)])
        project = build(
            tmp_path, monkeypatch, {ALONE: "src/a.c"}, {}, more={"stubs/rest.c.obj": stub}
        )
        (tmp_path / "stubs").mkdir()
        (tmp_path / "stubs/rest.c").write_text("int rest;\n", encoding="utf-8")
        project.built["stubs/rest.c"] = stub
        project.read_again()
        change = Change("src/one.c", {"stubs/rest.c": "int rest;\n"}, [], [])
        [task] = project.applier._tasks(change)
        assert (task.path, task.target) == ("stubs/rest.c", "T")
        # The compiler of the test takes such a file with more folders only.
        assert isinstance(project.applier._compile(task, tmp_path), Path)

    def test_a_file_a_build_list_names_is_compiled_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The client links values.c, but only the server has a row in it.
        values = coff([Section(".data", bytes(4), DATA)], [Symbol("_table", 1)])
        project = build(
            tmp_path, monkeypatch, {ALONE: "src/a.c"}, {}, more={"src/values.c.obj": values}
        )
        (tmp_path / "src/values.c").write_text("int table = 0;\n", encoding="utf-8")
        store = tmp_path / "rebrew-data.toml"
        row = '\n["G.0x5000"]\nname = "table"\nsize = 4\nfile = "src/values.c"\n'
        write_store_fixture(store, store.read_text(encoding="utf-8") + row)
        old = project.applier
        applier = Applier(old.plan, TestChange.with_gold(old), old.natives)
        assert applier._data_targets("src/values.c") == {"G", "T"}
        gone = Change("src/one.c", {"src/values.c": None, "src/one.c": ""}, [], [])
        assert ("src/one.c", "T") in {(task.path, task.target) for task in applier._tasks(gone)}
        applier.accept(gone)
        assert applier._data_targets("src/one.c") >= {"T"}


class TestWrite:
    def test_rows_that_changed_since_they_were_read_stay(self, project: Project) -> None:
        store = project.root / "rebrew-functions.toml"
        with store.open("a", encoding="utf-8") as stream:
            stream.write('\n["M.0x1"]\nname = "x"\n')
        kept = store.read_bytes()
        with pytest.raises(ValueError, match="changed"):
            project.write()
        assert store.read_bytes() == kept
        assert (project.root / "src/a.c").is_file()

    def test_files_and_rows_move_together(self, project: Project) -> None:
        change = project.applier.change("one.c")
        assert project.write() == {"function_rows": 1, "data_rows": 1}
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
        files = [row.get("file") for row in project.data_rows()]
        assert set(files) == {None, "src/one.c"}

    def test_the_sources_come_back_when_a_row_cannot_move(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        names = ("src/a.c", "src/one.c", "rebrew-functions.toml", "rebrew-data.toml")
        before = {name: (project.root / name).read_bytes() for name in names}

        def refuse(*_args: object, **_options: object) -> None:
            raise ValueError("no row")

        monkeypatch.setattr(apply_module, "plan_rehoming", refuse)
        with pytest.raises(ValueError, match="no row"):
            project.write()
        assert {name: (project.root / name).read_bytes() for name in names} == before

    def test_a_source_edited_in_the_meantime_stays(self, project: Project) -> None:
        project.applier.accept(project.applier.change("one.c"))
        (project.root / "src/a.c").write_text("/* edited */\n", encoding="utf-8")
        with pytest.raises(ValueError, match="inputs changed"):
            project.applier.write()
        assert (project.root / "src/a.c").read_text(encoding="utf-8") == "/* edited */\n"

    def test_no_row_moves_when_the_last_store_refuses(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*_args: object, **_kwargs: object) -> int:
            raise ValueError("no")

        before = {store: project.rows(store) for store in STORES}
        monkeypatch.setattr("rebrew.metadata.data.set_data_fields_batch", refuse)
        with pytest.raises(ValueError, match="no"):
            project.write()
        assert {store: project.rows(store) for store in STORES} == before
        assert (project.root / "src/a.c").is_file()

    def test_a_new_file_goes_away_again(
        self, project: Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        applier = project.applier
        monkeypatch.setattr(applier, "unit_path", lambda _unit: "src/new/unit.c")

        def refuse(*_args: object, **_options: object) -> None:
            raise ValueError("no row")

        monkeypatch.setattr(apply_module, "plan_rehoming", refuse)
        with pytest.raises(ValueError, match="no row"):
            project.write()
        assert not (project.root / "src/new/unit.c").exists()

    def test_build_lists_that_name_a_removed_file(self, project: Project) -> None:
        (project.root / "CMakeLists.txt").write_text("add_library(x src/a.c)\n", encoding="utf-8")
        project.applier.accept(project.applier.change("one.c"))
        assert project.applier.mentions() == []
        for command in (["init", "-q"], ["add", "CMakeLists.txt", "src"]):
            subprocess.run(["git", *command], cwd=project.root, check=True, timeout=30)
        assert project.applier.mentions() == ["CMakeLists.txt"]
        project.applier.reader.texts["src/my file.c"] = None
        for text, found in (("src/b.c src/my file.c", []), ('"src/my file.c"', ["CMakeLists.txt"])):
            (project.root / "CMakeLists.txt").write_text(f"add_library(x {text})\n", "utf-8")
            assert project.applier.mentions() == found

    def test_the_search_for_many_removed_files(self, project: Project) -> None:
        # Their names together are longer than one argument may be.
        for number in range(3000):
            project.applier.reader.texts[f"src/{'x' * 60}{number}.c"] = None
        (project.root / "list.cmake").write_text(f"set(A ../src/{'x' * 60}7.c)\n", encoding="utf-8")
        (project.root / "other.cmake").write_text("set(A src/y.c)\n", encoding="utf-8")
        for command in (["init", "-q"], ["add", "list.cmake", "other.cmake"]):
            subprocess.run(["git", *command], cwd=project.root, check=True, timeout=30)
        assert project.applier.mentions() == ["list.cmake"]
        (project.root / "list.cmake").write_text("", encoding="utf-8")
        (project.root / "other.cmake").write_text("", encoding="utf-8")
        assert project.applier.mentions() == []
