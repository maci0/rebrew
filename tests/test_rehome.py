"""`rebrew source rehome`: retarget function and data rows at the file that now defines them."""

import shutil
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_store_fixture
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.source.rehoming import rehome_functions

FIXTURES = Path(__file__).parent / "fixtures"


def _cfg(tmp_path: Path) -> SimpleNamespace:
    (tmp_path / "src").mkdir(exist_ok=True)
    write_store_fixture(
        tmp_path / "rebrew-functions.toml",
        'format = 3\n["SERVER.0x1000"]\nname = "f"\nsymbol = "_f"\nfile = "src/a.c"\nkind = "FUNCTION"\n',
        encoding="utf-8",
    )
    return SimpleNamespace(
        root=tmp_path,
        metadata_dir=tmp_path,
        module="SERVER",
        target_name="SERVER",
        defines=["SERVER"],
        all_defines={"CLIENT", "SERVER"},
    )


def test_positional_rehome_rerun_is_a_noop(tmp_path: Path) -> None:
    """Positional form: re-running the same spec leaves the store byte-identical."""
    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "b.c").write_text(
        "int g(void);\nint f(void)\n{\n\treturn g();\n}\n", encoding="utf-8"
    )
    rehome_functions(cfg, ["0x1000=src/b.c"])
    meta = tmp_path / "rebrew-functions.toml"
    after_first = meta.read_bytes()
    rehome_functions(cfg, ["0x1000=src/b.c"])
    assert meta.read_bytes() == after_first


def test_a_condition_inside_the_header_hides_no_definition(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "b.c").write_text(
        "int f(\n#if defined(CLIENT)\n\tshort a,\n#else\n\tint a,\n#endif\n\tint b\n)\n"
        "{\n\treturn a + b;\n}\n",
        encoding="utf-8",
    )
    assert rehome_functions(cfg, ["0x1000=src/b.c"])[0]["file"] == "src/b.c"
    with pytest.raises(ValueError, match="does not define g"):
        rehome_functions(cfg, ["0x1000=src/b.c:g"])


def test_points_row_at_defining_file(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "b.c").write_text(
        "int g(void);\nint f(void)\n{\n\treturn g();\n}\n", encoding="utf-8"
    )
    rows = rehome_functions(cfg, ["0x1000=src/b.c"], dry_run=True)
    assert rows[0]["old_file"] == "src/a.c" and rows[0]["file"].endswith("b.c")
    meta = tmp_path / "rebrew-functions.toml"
    assert 'file = "src/a.c"' in meta.read_text(encoding="utf-8")
    rehome_functions(cfg, ["0x1000=src/b.c"])
    row = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
    assert row["file"] == rows[0]["file"]
    assert row["updated_by"] == "rehome"
    # The origin stamp a replayed bulk rehome from the old file checks.
    assert row["moved_from"] == "src/a.c"


@pytest.mark.parametrize("documented_destination", [False, True])
def test_positional_rehome_moves_only_selected_assembly_evidence(
    tmp_path: Path, documented_destination: bool
) -> None:
    from rebrew.metadata.source_provenance import document_assembly, load_source_provenance

    cfg = _cfg(tmp_path)
    old = tmp_path / "src/a.c"
    new = tmp_path / "src/b.c"
    f_body = "int f(void) { return 1; }\n"
    old.write_text(f_body + "int g(void) { return 2; }\n")
    new.write_text(f_body + "int h(void) { return 3; }\n")
    for file, symbol, module in (
        (old, "f", "SERVER"),
        (old, "f", "GOLD"),
        (old, "g", "SERVER"),
    ):
        document_assembly(tmp_path, file, symbol, module, "Reviewed assembly")
    if documented_destination:
        document_assembly(tmp_path, new, "h", "SERVER", "Reviewed assembly")
    before = {
        (record.file, record.symbol, record.module): record.source_hash
        for record in load_source_provenance(tmp_path)
    }
    rehome_functions(cfg, ["0x1000=src/b.c"])
    before[("src/b.c", "f", "SERVER")] = before.pop(("src/a.c", "f", "SERVER"))
    assert {
        (record.file, record.symbol, record.module): record.source_hash
        for record in load_source_provenance(tmp_path)
    } == before


def test_rehome_refuses_before_writing_when_evidence_cannot_follow(tmp_path: Path) -> None:
    """A row is not moved away from evidence that would stay filed under the old path."""
    from rebrew.metadata.source_provenance import document_assembly, load_source_provenance

    cfg = _cfg(tmp_path)
    old = tmp_path / "src/a.c"
    new = tmp_path / "src/b.c"
    old.write_text("int f(void) { return 1; }\n")
    document_assembly(tmp_path, old, "f", "SERVER", "Reviewed assembly")
    new.write_text("int f(void) { return 2; }\n")
    document_assembly(tmp_path, new, "f", "SERVER", "Reviewed assembly")
    meta = tmp_path / "rebrew-functions.toml"
    rows_before = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]["file"]
    evidence_before = sorted(
        (r.file, r.symbol, r.module, r.source_hash) for r in load_source_provenance(tmp_path)
    )
    with pytest.raises(ValueError, match="src/b.c"):
        rehome_functions(cfg, ["0x1000=src/b.c"])
    assert tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]["file"] == rows_before
    assert (
        sorted(
            (r.file, r.symbol, r.module, r.source_hash) for r in load_source_provenance(tmp_path)
        )
        == evidence_before
    )


def test_rejects_file_without_definition(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "c.c").write_text(
        "int f(void);\nint h(void)\n{\n\treturn f();\n}\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="does not define f"):
        rehome_functions(cfg, ["0x1000=src/c.c"])


def test_binds_row_to_named_definition(tmp_path: Path) -> None:
    """``PATH:NAME`` joins an existing definition: file, name and decorated symbol change."""
    cfg = _cfg(tmp_path)
    meta = tmp_path / "rebrew-functions.toml"
    write_store_fixture(
        meta,
        'format = 3\n["SERVER.0x1000"]\nname = "fcn_00001000"\nsymbol = "_fcn_00001000@8"\nfile = "src/a.c"\nkind = "FUNCTION"\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "shared.c").write_text(
        "int __stdcall gm_Shared(int a, int b)\n{\n\treturn a + b;\n}\n", encoding="utf-8"
    )
    rows = rehome_functions(cfg, ["0x1000=src/shared.c:gm_Shared"])
    assert rows[0]["old_name"] == "fcn_00001000"
    row = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
    assert (row["name"], row["symbol"]) == ("gm_Shared", "_gm_Shared@8")
    assert row["file"].endswith("shared.c")
    with pytest.raises(ValueError, match="does not define gm_Other"):
        rehome_functions(cfg, ["0x1000=src/shared.c:gm_Other"])


def test_rejects_unknown_row(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "b.c").write_text("int f(void)\n{\n\treturn 0;\n}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no function row"):
        rehome_functions(cfg, ["0x2000=src/b.c"])


@pytest.mark.parametrize("existing_owner", [False, True], ids=["batch", "existing"])
def test_rehome_refuses_a_second_claim_to_one_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing_owner: bool
) -> None:
    from rebrew.metadata.functions import record_function_identity

    cfg = _cfg(tmp_path)
    (tmp_path / "src" / "b.c").write_text("int g(void) { return 0; }\n", encoding="utf-8")
    record_function_identity(
        tmp_path,
        module="SERVER",
        va=0x2000,
        file="src/b.c" if existing_owner else "src/c.c",
        name="g",
        symbol="_g",
        kind="FUNCTION",
    )
    metadata = tmp_path / "rebrew-functions.toml"
    before = metadata.read_bytes()
    monkeypatch.setattr("rebrew.source.rehome.require_config", lambda **kwargs: cfg)
    specs = ["0x1000=src/b.c:g"]
    if not existing_owner:
        specs.append("0x2000=src/b.c")
    result = CliRunner().invoke(app, ["source", "rehome", *specs, "--json"])
    assert result.exit_code == 2, result.output
    assert "already belongs to SERVER." in result.output
    assert metadata.read_bytes() == before


@pytest.mark.parametrize("whole_file", [False, True], ids=["address", "whole-file"])
def test_library_rehome_uses_the_project_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, whole_file: bool
) -> None:
    from rebrew.metadata.bindings import function_rows_for_file
    from rebrew.metadata.functions import load_metadata, record_function_identity

    metadata = tmp_path / "src"
    metadata.mkdir()
    cfg = SimpleNamespace(
        root=tmp_path, metadata_dir=metadata, module="SERVER", target_name="SERVER"
    )
    old, new = "src/library_old.h", "src/library_new.h"
    (tmp_path / new).write_text("/* Linker provider */\n", encoding="utf-8")
    record_function_identity(
        metadata, module="SERVER", va=0x1000, file=old, name="f", symbol="_f", kind="LIBRARY"
    )
    monkeypatch.setattr("rebrew.source.rehome.require_config", lambda **kwargs: cfg)
    args = ["--from", old, "--to", new] if whole_file else [f"0x1000={new}"]
    result = CliRunner().invoke(app, ["source", "rehome", *args, "--json"])
    assert result.exit_code == 0, result.output
    records = load_metadata(metadata)
    assert records[("SERVER", 0x1000)]["file"] == new
    assert function_rows_for_file(tmp_path / new, metadata, records, project_root=tmp_path)


_PROJECT_TOML = """\
[project]
name = "rehome"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
source_ext = ".c"
module = "SERVER"

[compiler]
profile = "mingw-16.2.0"
command = "i686-w64-mingw32-gcc"
cflags = "-O2"
"""

_FUNCTIONS_TOML = 'format = 3\n["SERVER.0x1000"]\nname = "f"\nsymbol = "_f"\nfile = "src/a/x.c"\nkind = "FUNCTION"\nstatus = "EXACT"\n\n["CLIENT.0x5000"]\nname = "f"\nsymbol = "_f"\nfile = "src/a/x.c"\nkind = "FUNCTION"\n\n["SERVER.0x2000"]\nname = "other"\nsymbol = "_other"\nfile = "src/a/z.c"\nkind = "FUNCTION"\n'

_DATA_TOML = 'format = 2\n["SERVER.0x3000"]\nname = "g_count"\nfile = "src/a/x.c"\n\n["SERVER.0x4000"]\nname = "g_other"\nfile = "src/a/z.c"\n'


class TestRetargetFile:
    """`rebrew source rehome --from OLD --to NEW` after a file moved."""

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Path:
        root = tmp_path / "project"
        (root / "original").mkdir(parents=True)
        (root / "src" / "b").mkdir(parents=True)
        shutil.copy(FIXTURES / "mini_pe.exe", root / "original" / "mini_pe.exe")
        (root / "rebrew-project.toml").write_text(_PROJECT_TOML, encoding="utf-8")
        write_store_fixture(root / "rebrew-functions.toml", _FUNCTIONS_TOML, encoding="utf-8")
        write_store_fixture(root / "rebrew-data.toml", _DATA_TOML, encoding="utf-8")
        (root / "src" / "b" / "y.c").write_text(body, encoding="utf-8")
        monkeypatch.chdir(root)
        return root

    def _rehome(self, *args: str) -> Any:
        return CliRunner().invoke(app, ["source", "rehome", *args])

    def _stores(self, root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
        return (
            tomllib.loads((root / "rebrew-functions.toml").read_text(encoding="utf-8")),
            tomllib.loads((root / "rebrew-data.toml").read_text(encoding="utf-8")),
        )

    def test_moves_every_row_naming_the_old_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(
            tmp_path, monkeypatch, "int g_count;\nint f(void)\n{\n\treturn 0;\n}\n"
        )
        result = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert [(r["module"], r["va"], r["file"]) for r in payload["rows"]] == [
            ("CLIENT", "0x5000", "src/b/y.c"),
            ("SERVER", "0x1000", "src/b/y.c"),
        ]
        assert [(r["va"], r["name"]) for r in payload["data"]] == [("0x3000", "g_count")]
        functions, data = self._stores(root)
        for key in ("SERVER.0x1000", "CLIENT.0x5000"):
            assert functions[key]["file"] == "src/b/y.c"
            assert functions[key]["updated_by"] == "rehome"
        assert functions["SERVER.0x1000"]["status"] == "EXACT"
        assert functions["SERVER.0x2000"]["file"] == "src/a/z.c"
        assert data["SERVER.0x3000"]["file"] == "src/b/y.c"
        assert data["SERVER.0x3000"]["updated_by"] == "rehome"
        assert data["SERVER.0x4000"]["file"] == "src/a/z.c"

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = self._project(tmp_path, monkeypatch, "int f(void)\n{\n\treturn 0;\n}\n")
        result = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert len(payload["rows"]) == 2 and len(payload["data"]) == 1
        text = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--dry-run").output
        assert text.startswith("Dry run: would update 3 rows\n")
        assert (root / "rebrew-functions.toml").read_text(encoding="utf-8") == _FUNCTIONS_TOML
        assert (root / "rebrew-data.toml").read_text(encoding="utf-8") == _DATA_TOML

    def test_moves_library_rows_between_library_headers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(tmp_path, monkeypatch, "")
        write_store_fixture(
            root / "rebrew-functions.toml",
            'format = 3\n["SERVER.0x1000"]\nname = "strlen"\nsymbol = "_strlen"\n'
            'file = "src/library_msvc.h"\nkind = "LIBRARY"\n',
            encoding="utf-8",
        )
        (root / "src" / "library_msvc.h").write_text("/* MSVC */\n", encoding="utf-8")
        (root / "src" / "library_libcmt.h").write_text("/* LIBCMT */\n", encoding="utf-8")
        result = self._rehome(
            "--from", "src/library_msvc.h", "--to", "src/library_libcmt.h", "--json"
        )
        assert result.exit_code == 0, result.output
        functions, _data = self._stores(root)
        assert functions["SERVER.0x1000"]["file"] == "src/library_libcmt.h"

    def test_refuses_a_destination_missing_a_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = self._project(tmp_path, monkeypatch, "int h(void)\n{\n\treturn 0;\n}\n")
        result = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--json")
        assert result.exit_code != 0
        assert "does not define f" in result.output
        assert (root / "rebrew-functions.toml").read_text(encoding="utf-8") == _FUNCTIONS_TOML
        assert (root / "rebrew-data.toml").read_text(encoding="utf-8") == _DATA_TOML

    def test_rerun_converges_but_a_typo_onto_moved_rows_still_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The ``moved_from`` stamp tells a replay from a mistype: the same
        ``--from`` converges without writing, a typo'd one still refuses."""
        root = self._project(
            tmp_path, monkeypatch, "int g_count;\nint f(void)\n{\n\treturn 0;\n}\n"
        )
        first = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--json")
        assert first.exit_code == 0, first.output
        assert cli_payload(first)["changed"] is True
        stores = (
            (root / "rebrew-functions.toml").read_bytes(),
            (root / "rebrew-data.toml").read_bytes(),
        )
        functions, data = self._stores(root)
        for key in ("SERVER.0x1000", "CLIENT.0x5000"):
            assert functions[key]["moved_from"] == "src/a/x.c"
            assert functions[key]["file"] == "src/b/y.c"
        assert data["SERVER.0x3000"]["moved_from"] == "src/a/x.c"
        assert data["SERVER.0x3000"]["file"] == "src/b/y.c"

        rerun = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--json")
        assert rerun.exit_code == 0, rerun.output
        payload = cli_payload(rerun)
        assert payload["changed"] is False
        assert {(r["module"], r["va"]) for r in payload["rows"]} == {
            ("SERVER", "0x1000"),
            ("CLIENT", "0x5000"),
        }
        assert all(r["old_file"] == "src/a/x.c" and r["changed"] is False for r in payload["rows"])
        assert payload["data"][0]["va"] == "0x3000" and payload["data"][0]["changed"] is False

        typo = self._rehome("--from", "src/a/typo.c", "--to", "src/b/y.c", "--json")
        assert typo.exit_code == 2, typo.output
        assert "no function or data row names src/a/typo.c" in typo.output
        assert stores == (
            (root / "rebrew-functions.toml").read_bytes(),
            (root / "rebrew-data.toml").read_bytes(),
        )

    def test_partial_rerun_moves_only_the_store_left_behind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Crash between the function and data writes: the rerun finishes the data move."""
        root = self._project(
            tmp_path, monkeypatch, "int g_count;\nint f(void)\n{\n\treturn 0;\n}\n"
        )
        # Simulate the crash: functions already at the destination, data behind.
        write_store_fixture(
            root / "rebrew-functions.toml",
            _FUNCTIONS_TOML.replace('file = "src/a/x.c"', 'file = "src/b/y.c"'),
            encoding="utf-8",
        )
        result = self._rehome("--from", "src/a/x.c", "--to", "src/b/y.c", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["rows"] == [] and payload["changed"] is True
        assert [(r["va"], r["name"]) for r in payload["data"]] == [("0x3000", "g_count")]
        functions, data = self._stores(root)
        assert data["SERVER.0x3000"]["file"] == "src/b/y.c"
        assert functions["SERVER.0x1000"]["file"] == "src/b/y.c"

    def test_refuses_a_missing_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._project(tmp_path, monkeypatch, "")
        result = self._rehome("--from", "src/a/x.c", "--to", "src/b/nope.c", "--json")
        assert result.exit_code != 0
        assert "src/b/nope.c is not a file" in result.output

    def test_refuses_a_path_no_row_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._project(tmp_path, monkeypatch, "int f(void)\n{\n\treturn 0;\n}\n")
        result = self._rehome("--from", "src/a/w.c", "--to", "src/b/y.c", "--json")
        assert result.exit_code != 0
        assert "no function or data row names src/a/w.c" in result.output

    @pytest.mark.parametrize(
        "args",
        [
            ["--from", "src/a/x.c"],
            ["--to", "src/b/y.c"],
            ["0x1000=src/b/y.c", "--from", "src/a/x.c", "--to", "src/b/y.c"],
            [],
        ],
    )
    def test_refuses_mixed_or_partial_forms(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> None:
        root = self._project(tmp_path, monkeypatch, "int f(void)\n{\n\treturn 0;\n}\n")
        result = self._rehome(*args, "--json")
        assert result.exit_code != 0
        assert (root / "rebrew-functions.toml").read_text(encoding="utf-8") == _FUNCTIONS_TOML


def test_library_row_moves_to_a_library_header(tmp_path: Path) -> None:
    """A library header declares no bodies; a LIBRARY row may still move to it."""
    cfg = _cfg(tmp_path)
    meta = tmp_path / "rebrew-functions.toml"
    write_store_fixture(
        meta,
        'format = 3\n["SERVER.0x1000"]\nname = "strlen"\nsymbol = "_strlen"\n'
        'file = "src/library_msvc.h"\nkind = "LIBRARY"\n'
        '\n["SERVER.0x2000"]\nname = "f"\nsymbol = "_f"\nfile = "src/a.c"\nkind = "FUNCTION"\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "library_libcmt.h").write_text("/* LIBCMT */\n", encoding="utf-8")
    rehome_functions(cfg, ["0x1000=src/library_libcmt.h"])
    row = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
    assert row["file"] == "src/library_libcmt.h"
    with pytest.raises(ValueError, match="does not define f"):
        rehome_functions(cfg, ["0x2000=src/library_libcmt.h"])


def test_rehome_files_every_moved_definition_s_evidence_in_one_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each spec's old path hands its assembly evidence to the new one; one locked write."""
    from rebrew.metadata import source_provenance
    from rebrew.metadata.source_provenance import document_assembly, load_source_provenance

    cfg = _cfg(tmp_path)
    write_store_fixture(
        tmp_path / "rebrew-functions.toml",
        "format = 3\n"
        + "".join(
            f'["SERVER.0x{va:x}"]\nname = "{name}"\nsymbol = "_{name}"\nfile = "src/{name}_old.c"\n'
            'kind = "FUNCTION"\n'
            for va, name in ((0x1000, "f"), (0x2000, "g"), (0x3000, "h"))
        ),
        encoding="utf-8",
    )
    for name in ("f", "g", "h"):
        (tmp_path / "src" / f"{name}_old.c").write_text(f"int {name}(void)\n{{\n\treturn 1;\n}}\n")
    for name in ("f", "h"):
        document_assembly(
            tmp_path, tmp_path / "src" / f"{name}_old.c", name, "SERVER", "Reviewed assembly"
        )
    for name in ("f", "g", "h"):
        (tmp_path / "src" / f"{name}_old.c").rename(tmp_path / "src" / f"{name}.c")
    real = source_provenance.metadata_write_lock
    locks: list[str] = []

    def counted(directory: Path, name: str) -> Any:
        locks.append(name)
        return real(directory, name)

    monkeypatch.setattr(source_provenance, "metadata_write_lock", counted)
    rows = rehome_functions(cfg, ["0x1000=src/f.c", "0x2000=src/g.c", "0x3000=src/h.c"])
    assert [row["file"] for row in rows] == ["src/f.c", "src/g.c", "src/h.c"]
    assert locks == ["rebrew-functions.toml"]
    assert {(r.file, r.symbol) for r in load_source_provenance(tmp_path)} == {
        ("src/f.c", "f"),
        ("src/h.c", "h"),
    }
    stored = tomllib.loads((tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8"))
    assert [stored[f"SERVER.0x{va:x}"]["file"] for va in (0x1000, 0x2000, 0x3000)] == [
        "src/f.c",
        "src/g.c",
        "src/h.c",
    ]
