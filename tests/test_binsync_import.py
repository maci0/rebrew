"""Tests for rebrew.binsync.importer."""

from __future__ import annotations

import json
from typing import Any
lazy from pathlib import Path

import pytest
import tomlkit
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

from rebrew.app.main import app

runner = CliRunner()

pytest.importorskip("declib")

_TOML_CFG = """
[project]
default_target = "server"

[targets.server]
binary = "server.dll"
reversed_dir = "src"
"""

_TOML_WITH_SERVER = """
[project]
default_target = "server"

[targets.server]
binary = "server.dll"
reversed_dir = "src/server"
"""


def _make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    write_source(tmp_path / "rebrew-project.toml", _TOML_CFG, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    for name, content in files.items():
        write_source(src / name, content, encoding="utf-8")
    return tmp_path


def _src_files(tmp_path: Path) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted((tmp_path / "src").iterdir())}


def _write_state_function(state: Path, va: int, name: str, prototype: str | None = None) -> None:
    from declib.artifacts import Function, FunctionHeader

    funcs_dir = state / "functions"
    funcs_dir.mkdir(parents=True, exist_ok=True)
    header = FunctionHeader(name=name, addr=va, type_=prototype)
    func = Function(addr=va, size=0, header=header)
    (funcs_dir / f"{va:08x}.toml").write_text(func.dumps(), encoding="utf-8")


def _make_state(
    tmp_path: Path, funcs: dict[int, str] | None = None, globals_map: dict[int, str] | None = None
) -> Path:
    """A minimal declib BinSync state dir (the shape upstream writes)."""
    state = tmp_path / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "metadata.toml").write_text('user = "test"\nversion = "test"\n', encoding="utf-8")
    for va, name in (funcs or {}).items():
        _write_state_function(state, va, name)
    if globals_map:
        from declib.artifacts import GlobalVariable

        artifacts = [
            GlobalVariable(addr=va, name=name, type_="int", size=4)
            for va, name in globals_map.items()
        ]
        (state / "global_vars.toml").write_text(
            GlobalVariable.dumps_many(artifacts), encoding="utf-8"
        )
    return state


def _invoke_import(
    tmp_path: Path, state: Path, monkeypatch: pytest.MonkeyPatch, *extra: str
) -> Any:
    monkeypatch.chdir(tmp_path)
    return runner.invoke(app, ["binsync", "import", str(state), *extra])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class TestBinsyncImportHelpers:
    def test_entry_module_does_not_invent_server(self) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import _entry_module, _stub_text

        blank = SimpleNamespace(module="", target_name="")
        assert _entry_module(blank) == ""
        assert _entry_module(blank, SimpleNamespace(module="CLIENT")) == "CLIENT"
        derived = SimpleNamespace(module="", target_name="client.exe")
        assert _entry_module(derived) == "CLIENTEXE"
        with pytest.raises(ValueError, match="without a module"):
            _stub_text(blank, 0x1000, "foo", "")

    def test_decorated_symbol_stubs_the_c_name(self, tmp_path: Path) -> None:
        """A vectorcall symbol stubs ``hook``, not ``func_<va>``.

        ``strip_cdecl_prefix`` left ``hook@@12`` and ``@keeps@4``
        decorated, so neither was a C identifier. ``__foo`` is ``_foo``.
        A cdecl ``_bar`` is still ``bar``.
        """
        from types import SimpleNamespace

        from rebrew.binsync.importer import _stub_text

        cfg = SimpleNamespace(module="GAME", target_name="game", reversed_dir=tmp_path)
        _path, text, _mod = _stub_text(cfg, 0x2000, "hook@@12", "")
        assert text == "void hook(void) {}\n"
        assert _path.name == "hook.c"
        _path, text, _mod = _stub_text(cfg, 0x2100, "@keeps@4", "")
        assert text == "void keeps(void) {}\n"
        _path, text, _mod = _stub_text(cfg, 0x3000, "__foo", "")
        assert text == "void _foo(void) {}\n"
        assert _path.name == "_foo.c"
        _path, text, _mod = _stub_text(cfg, 0x4000, "_bar", "")
        assert text == "void bar(void) {}\n"

    def test_is_meaningful(self) -> None:
        from rebrew.binsync.importer import is_meaningful

        assert is_meaningful("Foo")
        assert not is_meaningful("func_10001000")
        assert not is_meaningful("FUN_00401000")
        assert not is_meaningful("")
        assert not is_meaningful("DAT_10002000")

    def test_decorated_generic_is_not_meaningful(self) -> None:
        """A decorated auto-label is still an auto-label.

        ``func_10001000@@12`` and ``@func_10001000@4`` missed the
        ``@N`` suffix, so import treated them as user names.
        """
        from rebrew.binsync.importer import is_meaningful

        assert not is_meaningful("func_10001000@@12")
        assert not is_meaningful("FUN_00401000@@0")
        assert not is_meaningful("@func_10001000@4")
        assert not is_meaningful("_func_10001000@8")
        assert is_meaningful("func_hook")

    def test_ida_and_rebrew_labels_are_not_meaningful(self) -> None:
        """IDA (`sub_<hex>`) and rebrew (`fcn_<hex>`) labels never replace a chosen name."""
        from rebrew.binsync.importer import is_meaningful

        assert not is_meaningful("sub_00401000")
        assert not is_meaningful("fcn_00401000")
        assert is_meaningful("sub_menu")

    def test_load_binsync_state(self, tmp_path: Path) -> None:
        from rebrew.binsync.state import load_binsync_state

        state = _make_state(tmp_path, funcs={0x10001000: "_Foo"}, globals_map={0x01008000: "g_foo"})
        funcs, globs = load_binsync_state(state)
        # Exact keys + name: membership alone accepts a second function or a
        # renamed primary while still reporting the expected VA as present.
        assert set(funcs) == {0x10001000}
        assert funcs[0x10001000]["name"] == "_Foo"
        assert set(globs) == {0x01008000}
        assert globs[0x01008000]["name"] == "g_foo"

    def test_load_binsync_state_with_header(self, tmp_path: Path) -> None:
        from rebrew.binsync.state import load_binsync_state

        state = tmp_path / "state2"
        funcs_dir = state / "functions"
        funcs_dir.mkdir(parents=True)
        doc = tomlkit.document()
        info = tomlkit.table()
        info["name"] = "_Bar"
        info["addr"] = 0x10002000
        doc["info"] = info
        hdr = tomlkit.table()
        hdr["type"] = "int __cdecl Bar(int x)"
        doc["header"] = hdr
        (funcs_dir / "10002000.toml").write_text(tomlkit.dumps(doc), encoding="utf-8")
        funcs, _ = load_binsync_state(state)
        assert funcs[0x10002000]["prototype"] == "int __cdecl Bar(int x)"


# ---------------------------------------------------------------------------
# Dry run + JSON
# ---------------------------------------------------------------------------


class TestBinsyncImportDryRun:
    def test_dry_run_does_not_write(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_NewName"})
        before = _src_files(tmp_path)
        # --accept-binsync would rename foo.c -> NewName.c without --dry-run.
        result = _invoke_import(
            tmp_path, state, monkeypatch, "--accept-binsync", "--dry-run", "--json"
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["dry_run"] is True
        assert data["applied_names"] == 1  # counts the would-be rename
        assert data["proposed"] == [
            {
                "va": "0x10001000",
                "field": "name",
                "local": "_foo",
                "binsync": "_NewName",
                "action": "conflict (accept-binsync)",
            }
        ]
        assert _src_files(tmp_path) == before

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_Other"})
        result = _invoke_import(tmp_path, state, monkeypatch, "--dry-run", "--json")
        data = cli_payload(result)
        assert "conflicts" in data
        assert "applied_names" in data


class TestBinsyncImportConflicts:
    def test_conflict_without_accept_exits_1(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_OtherName"})
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 1
        data = cli_payload(result)
        assert data["conflicts"] == 1

    def test_accept_binsync_applies(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_Renamed"})
        result = _invoke_import(tmp_path, state, monkeypatch, "--accept-binsync", "--json")
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["applied_names"] == 1
        assert _src_files(tmp_path) == {
            "Renamed.c": SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\n\n\nint Renamed(void){return 1;}\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
            )
        }

    def test_mutually_exclusive_accept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_X"})
        result = _invoke_import(
            tmp_path, state, monkeypatch, "--accept-binsync", "--accept-local", "--json"
        )
        assert result.exit_code == 2
        assert cli_payload(result)["error"] == (
            "--accept-binsync and --accept-local are mutually exclusive"
        )
        assert "foo.c" in _src_files(tmp_path)  # nothing renamed

    def test_module_filter(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                ),
                "other.c": SourceFixture(
                    "/* ADDRESS: OTHER 0x10002000 */\n\n\nint bar(void){return 2;}\n",
                    {"OTHER.0x10002000": {"kind": "FUNCTION", "size": 4}},
                ),
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_NewFoo", 0x10002000: "_NewBar"})
        result = _invoke_import(
            tmp_path, state, monkeypatch, "--module", "SERVER", "--accept-binsync", "--json"
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["module"] == "SERVER"
        assert data["applied_names"] == 1
        files = _src_files(tmp_path)
        assert sorted(files) == ["NewFoo.c", "other.c"]
        assert "int bar(void)" in files["other.c"]  # OTHER module left alone

    def test_module_filter_is_case_insensitive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # `--module server` names the same module as the stored `SERVER` rows;
        # byte equality skipped every row and then wrote a second table.
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                ),
                "other.c": SourceFixture(
                    "/* ADDRESS: OTHER 0x10002000 */\n\n\nint bar(void){return 2;}\n",
                    {"OTHER.0x10002000": {"kind": "FUNCTION", "size": 4}},
                ),
            },
        )
        state = _make_state(tmp_path, funcs={0x10001000: "_NewFoo", 0x10002000: "_NewBar"})
        result = _invoke_import(
            tmp_path, state, monkeypatch, "--module", "server", "--accept-binsync", "--json"
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["module"] == "SERVER"
        assert data["applied_names"] == 1
        files = _src_files(tmp_path)
        assert sorted(files) == ["NewFoo.c", "other.c"]

    def test_missing_state_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        result = _invoke_import(tmp_path, tmp_path / "nope", monkeypatch, "--json")
        assert result.exit_code == 2
        assert cli_payload(result)["error"].startswith("State directory not found:")

    def test_empty_state_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                )
            },
        )
        empty = tmp_path / "empty_state"
        empty.mkdir()
        result = _invoke_import(tmp_path, empty, monkeypatch, "--json")
        assert result.exit_code == 2
        assert cli_payload(result)["error"].startswith("No BinSync data found in")


class TestBinsyncRoundTrip:
    """Export then import round-trips names/prototypes without corruption."""

    def test_export_import_round_trip_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 8}},
                ),
            },
        )
        # Export
        monkeypatch.chdir(tmp_path)
        out = runner.invoke(app, ["binsync", "export", str(tmp_path / "state"), "--json"])
        assert out.exit_code == 0

        # Simulate an IDA rename by editing the exported TOML.
        p = tmp_path / "state" / "functions" / "10001000.toml"
        p.chmod(0o644)
        doc = tomlkit.parse(p.read_text(encoding="utf-8"))
        doc["name"] = "_RenamedFromIDA"
        p.write_text(tomlkit.dumps(doc), encoding="utf-8")

        # Import with accept: should apply the rename via cross-reference rewrite
        result = _invoke_import(
            tmp_path, tmp_path / "state", monkeypatch, "--accept-binsync", "--json"
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["applied_names"] == 1
        # rename_function_everywhere may have renamed foo.c -> RenamedFromIDA.c
        renamed = tmp_path / "src" / "RenamedFromIDA.c"
        src_file = renamed if renamed.exists() else tmp_path / "src" / "foo.c"
        assert "RenamedFromIDA" in src_file.read_text()

    def test_a_prototype_conflict_does_not_skip_the_safe_rename(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The name step is independent of the prototype step."""
        _make_project(
            tmp_path,
            {
                "f.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint fcn_10001000(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 8}},
                )
            },
        )
        state = _make_state(tmp_path)
        _write_state_function(state, 0x10001000, "_CheckSum", "int __cdecl CheckSum(int x)")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json", "--dry-run")
        data = cli_payload(result)
        fields = sorted(row["field"] for row in data.get("proposed", []))
        assert fields == ["name", "prototype"], data
        assert data["applied_names"] == 1, data

    def test_prototype_round_trip(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.binsync import state

        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 8}},
                )
            },
        )
        monkeypatch.chdir(tmp_path)
        runner.invoke(app, ["binsync", "export", str(tmp_path / "state")])
        # Edit the prototype in the exported BinSync state.
        p = tmp_path / "state" / "functions" / "10001000.toml"
        p.chmod(0o644)
        doc = tomlkit.parse(p.read_text(encoding="utf-8"))
        if "header" not in doc:
            doc["header"] = tomlkit.table()
        doc["header"]["type"] = "int __cdecl RenamedFromIDA(int x, int y)"
        doc["type"] = "int __cdecl RenamedFromIDA(int x, int y)"
        doc["name"] = "_foo"  # keep same name so only prototype changes
        p.write_text(tomlkit.dumps(doc), encoding="utf-8")

        collect = state.collect_typedef_definitions
        extra_walks = 0

        def counted(*args: Any, **kwargs: Any) -> Any:
            nonlocal extra_walks
            if kwargs.get("files") is None:
                extra_walks += 1
            return collect(*args, **kwargs)

        monkeypatch.setattr(state, "collect_typedef_definitions", counted)
        result = _invoke_import(tmp_path, tmp_path / "state", monkeypatch, "--json")
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["applied_prototypes"] == 1
        assert data["conflicts"] == 0

        result = _invoke_import(
            tmp_path, tmp_path / "state", monkeypatch, "--json", "--accept-binsync"
        )
        assert result.exit_code == 0
        assert cli_payload(result)["applied_prototypes"] == 0
        assert extra_walks == 0

    def test_global_round_trip(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
                    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 4}},
                ),
                "data.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x01008000 */\n\nint g_x;\n",
                    {"SERVER.0x01008000": {"kind": "GLOBAL", "size": 4}},
                ),
            },
        )
        monkeypatch.chdir(tmp_path)
        export_result = runner.invoke(app, ["binsync", "export", str(tmp_path / "state")])
        assert export_result.exit_code == 0, export_result.output
        # Rename the global in the exported BinSync state. The fixture has
        # one GLOBAL, so the file and the rename must both land; guarding
        # on existence would let a broken export pass vacuously.
        gv = tmp_path / "state" / "global_vars.toml"
        assert gv.exists(), "export wrote no global_vars.toml for the GLOBAL fixture"
        gv.chmod(0o644)
        doc = tomlkit.parse(gv.read_text(encoding="utf-8"))
        renamed = 0
        for entry in doc.values():
            if isinstance(entry, dict) and "name" in entry:
                entry["name"] = "g_renamed"
                renamed += 1
        assert renamed == 1, f"expected exactly one global to rename, got {renamed}"
        gv.write_text(tomlkit.dumps(doc), encoding="utf-8")

        result = _invoke_import(tmp_path, tmp_path / "state", monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_globals"] == 1
        assert data["skipped"] == 0
        from rebrew.metadata.data import get_data_entry

        stored = get_data_entry(tmp_path, 0x01008000, "SERVER")
        assert stored.get("name") == "g_renamed"
        assert stored.get("size") == 4

    def test_catalog_aware_import_proposes_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """BinSync names for catalog-only VAs surface as new_function rows in proposed."""
        write_source(tmp_path / "rebrew-project.toml", _TOML_WITH_SERVER, encoding="utf-8")
        src = tmp_path / "src" / "server"
        src.mkdir(parents=True)
        write_source(
            src.joinpath("foo.c"),
            "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 10}},
        )
        import json as _json

        src.joinpath("function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x10001000, "size": 10, "name": "foo"},
                    {"va": 0x10002000, "size": 16, "name": "bar_func"},
                ]
            ),
            encoding="utf-8",
        )

        state = _make_state(tmp_path, funcs={0x10002000: "_NewCatalogName"})
        result = _invoke_import(tmp_path, state, monkeypatch, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        proposed = data.get("proposed", [])
        assert any(
            p.get("field") == "new_function" and "10002000" in p.get("va", "") for p in proposed
        )

    def test_create_missing_with_prototype(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--create-missing respects BinSync [header].type when present."""
        write_source(tmp_path / "rebrew-project.toml", _TOML_WITH_SERVER, encoding="utf-8")
        src = tmp_path / "src" / "server"
        src.mkdir(parents=True)
        write_source(
            src.joinpath("foo.c"),
            "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 10}},
        )
        import json as _json

        src.joinpath("function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x10001000, "size": 10, "name": "foo"},
                    {"va": 0x10002000, "size": 16, "name": "bar_func"},
                ]
            ),
            encoding="utf-8",
        )
        # Build a BinSync entry with a real prototype
        state = tmp_path / "state_proto"
        state.mkdir()
        _write_state_function(
            state, 0x10002000, "MyApiFunc", "int __stdcall MyApiFunc(int a, int b)"
        )

        result = _invoke_import(tmp_path, state, monkeypatch, "--create-missing", "--json")
        assert result.exit_code == 0, result.output
        assert (src / "MyApiFunc.c").exists()
        text = (src / "MyApiFunc.c").read_text()
        # Exact _stub_text body: the BinSync prototype verbatim. `__stdcall in
        # text or MyApiFunc in text` passed on the filename alone even with
        # the prototype dropped for a void stub.
        assert text == "int __stdcall MyApiFunc(int a, int b) {}\n"

    def test_create_missing_refuses_injected_prototype(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A BinSync prototype carrying code or a directive falls back to a void stub."""
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        src = tmp_path / "src"
        src.joinpath("function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 10, "name": "foo"}, {"va": 0x2000, "size": 16}]),
            encoding="utf-8",
        )
        state = tmp_path / "state"
        _write_state_function(
            state, 0x2000, "evil", 'void evil(void) {}\n#include "/etc/passwd"\nvoid x(void)'
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--create-missing", "--json")
        assert result.exit_code == 0, result.output
        text = (src / "evil.c").read_text(encoding="utf-8")
        assert "#include" not in text
        assert "void evil(void) {}" in text

    def test_sync_pull_creates_ghidra_functions_only_for_new_stubs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pulled global name is data: ``--create-functions`` must not make it a function."""
        write_source(tmp_path / "rebrew-project.toml", _TOML_WITH_SERVER, encoding="utf-8")
        src = tmp_path / "src" / "server"
        src.mkdir(parents=True)
        src.joinpath("function_structure.json").write_text(
            json.dumps([{"va": 0x10002000, "size": 16, "name": "bar_func"}]), encoding="utf-8"
        )
        state = _make_state(
            tmp_path, funcs={0x10002000: "_FromBinSync"}, globals_map={0x10009000: "g_count"}
        )
        applied: list[dict[str, Any]] = []

        def _apply(ops: list[dict[str, Any]], endpoint: str) -> tuple[int, int]:
            applied.extend(ops)
            return len(ops), 0

        monkeypatch.setattr("rebrew.ghidra.cli._probe_program_path", lambda ep, pp, j: pp)
        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _apply)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            app,
            ["sync", "pull", "--state-dir", str(state), "--create-missing", "--create-functions"],
        )
        assert result.exit_code == 0, result.output
        assert (src / "FromBinSync.c").exists()
        assert [op["args"]["address"] for op in applied] == ["0x10002000"]

    def test_create_missing_materializes_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write_source(tmp_path / "rebrew-project.toml", _TOML_WITH_SERVER, encoding="utf-8")
        src = tmp_path / "src" / "server"
        src.mkdir(parents=True)
        write_source(
            src.joinpath("foo.c"),
            "/* ADDRESS: SERVER 0x10001000 */\n\n\nint foo(void){return 1;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 10}},
        )
        import json as _json

        src.joinpath("function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x10001000, "size": 10, "name": "foo"},
                    {"va": 0x10002000, "size": 16, "name": "bar_func"},
                    {"va": 0x10003000, "size": 24, "name": "baz_func"},
                ]
            ),
            encoding="utf-8",
        )

        state = _make_state(
            tmp_path, funcs={0x10002000: "_FromBinSync", 0x10003000: "_AlsoBinSync"}
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--create-missing", "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_names"] == 2
        # A --create-missing caller learns which STUB files to review.
        assert data["created_vas"] == ["0x10002000", "0x10003000"]
        assert data["touched_vas"] == ["0x10002000", "0x10003000"]
        assert (src / "AlsoBinSync.c").exists()
        assert (src / "FromBinSync.c").exists()
        # The stub carries only the marker: STATUS/SIZE/NOTE are
        # metadata-owned keys and must land in rebrew-functions.toml, not
        # as deprecated inline // STATUS://SIZE://NOTE: forms (lint W019).
        text = (src / "FromBinSync.c").read_text()
        assert text == "void FromBinSync(void) {}\n"
        assert "// FUNCTION:" not in text
        assert "// STATUS:" not in text and "// SIZE:" not in text and "// NOTE:" not in text
        meta = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "SERVER.0x10002000" in meta
        assert 'status = "STUB"' in meta
        assert "imported from BinSync" in meta
        # Every stub's fields land (written in one batch after the loop).
        from rebrew.metadata.functions import get_entry

        for va, size, name in ((0x10002000, 16, "_FromBinSync"), (0x10003000, 24, "_AlsoBinSync")):
            entry = get_entry(tmp_path / "src", va, "SERVER")
            assert entry["status"] == "STUB"
            assert entry["size"] == size
            assert entry["note"] == f"imported from BinSync as {name}"
            c_name = name.lstrip("_")
            assert entry["kind"] == "FUNCTION"
            assert entry["name"] == c_name
            assert entry["symbol"] == f"_{c_name}"
            assert entry["file"] == f"src/server/{c_name}.c"

    def test_create_missing_finishes_metadata_when_stub_already_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stub left behind by a failed metadata write is completed on retry.

        The .c is the exact stub this import would write, and rebrew-functions.toml
        has no STATUS for it.  Skipping because the path exists would leave the
        function without STATUS/SIZE forever.
        """
        import json as _json

        from rebrew.metadata.functions import get_entry, record_function_rows

        _make_project(tmp_path, {})
        src = tmp_path / "src"
        src.joinpath("function_structure.json").write_text(
            _json.dumps([{"va": 0x10002000, "size": 16, "name": "bar_func"}]),
            encoding="utf-8",
        )
        # Identity was recorded and the process died before STATUS. The file
        # is the pure-C stub, which is what the repair compares against.
        stub = "void FromBinSync(void) {}\n"
        write_source(src / "FromBinSync.c", stub, encoding="utf-8")
        record_function_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x10002000,
                    "identity": {
                        "file": "src/FromBinSync.c",
                        "symbol": "_FromBinSync",
                        "name": "FromBinSync",
                        "kind": "FUNCTION",
                    },
                    "fields": {},
                }
            ],
        )
        state = _make_state(tmp_path, funcs={0x10002000: "_FromBinSync"})
        result = _invoke_import(tmp_path, state, monkeypatch, "--create-missing", "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_names"] == 1
        entry = get_entry(tmp_path, 0x10002000, "SERVER")
        assert entry["status"] == "STUB"
        assert entry["size"] == 16
        assert entry["note"] == "imported from BinSync as _FromBinSync"
        assert entry["kind"] == "FUNCTION"
        assert entry["name"] == "FromBinSync"
        assert entry["symbol"] == "_FromBinSync"
        assert entry["file"] == "src/FromBinSync.c"
        # The user's bytes were not rewritten.
        assert (src / "FromBinSync.c").read_text(encoding="utf-8") == stub


class TestGlobalTypeSizeImport:
    def test_type_and_size_applied(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.data import get_data_entry

        _make_project(
            tmp_path,
            {
                "data.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x01008000 */\n\nint g_x;\n",
                    {"SERVER.0x01008000": {"kind": "GLOBAL", "size": 4}},
                ),
            },
        )
        state = tmp_path / "state"
        (state / "functions").mkdir(parents=True, exist_ok=True)
        doc = tomlkit.document()
        entry = tomlkit.table()
        entry["name"] = "g_x"
        entry["addr"] = 0x01008000
        entry["type"] = "unsigned int"
        entry["size"] = 8
        doc[str(0x01008000)] = entry
        (state / "global_vars.toml").write_text(tomlkit.dumps(doc), encoding="utf-8")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        stored = get_data_entry(tmp_path, 0x01008000, "SERVER")
        assert stored.get("type") == "unsigned int"
        assert stored.get("size") == 8


class TestStructImport:
    def test_unknown_struct_written_to_header(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        state = tmp_path / "state"
        (state / "functions").mkdir(parents=True, exist_ok=True)
        structs = state / "structs"
        structs.mkdir(parents=True, exist_ok=True)
        doc = tomlkit.document()
        info = tomlkit.table()
        info["name"] = "Player"
        doc["info"] = info
        doc["definition"] = "typedef struct Player_s {\n\tint x;\n} Player;"
        (structs / "Player.toml").write_text(tomlkit.dumps(doc), encoding="utf-8")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_structs"] == 1
        header = tmp_path / "src" / "binsync_types.h"
        assert "Player" in header.read_text(encoding="utf-8")

    def test_existing_cp1252_header_survives_append(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Appending a struct must not UTF-8-rewrite a legacy-encoded header.

        Concrete bytes: existing header starts with ``/* Caf\\xe9 */`` (CP1252).
        """
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        header = tmp_path / "src" / "binsync_types.h"
        prefix = b"/* Caf\xe9 */\n"
        header.write_bytes(prefix)
        state = tmp_path / "state"
        (state / "functions").mkdir(parents=True, exist_ok=True)
        structs = state / "structs"
        structs.mkdir(parents=True, exist_ok=True)
        doc = tomlkit.document()
        info = tomlkit.table()
        info["name"] = "Player"
        doc["info"] = info
        doc["definition"] = "typedef struct Player_s {\n\tint x;\n} Player;"
        (structs / "Player.toml").write_text(tomlkit.dumps(doc), encoding="utf-8")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        raw = header.read_bytes()
        assert raw.startswith(prefix)
        assert b"Player" in raw

    def test_known_struct_skipped(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                ),
                "types.h": "typedef struct Player_s {\n\tint x;\n} Player;\n",
            },
        )
        state = tmp_path / "state"
        (state / "functions").mkdir(parents=True, exist_ok=True)
        structs = state / "structs"
        structs.mkdir(parents=True, exist_ok=True)
        (structs / "Player.toml").write_text(
            '[info]\nname = "Player"\ndefinition = "typedef struct Player_s { int x; } Player;"\n',
            encoding="utf-8",
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_structs"] == 0
        assert not (tmp_path / "src" / "binsync_types.h").exists()


class TestNormalizePrototype:
    def test_whitespace_only_difference_ignored(self) -> None:
        from rebrew.binsync.state import normalize_prototype

        assert normalize_prototype("int foo(int a, char *b);") == normalize_prototype(
            "int  foo( int a,char*b )"
        )

    def test_real_difference_kept(self) -> None:
        from rebrew.binsync.state import normalize_prototype

        assert normalize_prototype("int foo(int a);") != normalize_prototype("int foo(char a);")


class TestNoteImport:
    def _write_state_with_note(self, state: Path, note: str) -> None:
        from declib.artifacts import Comment

        _write_state_function(state, 0x1000, "foo")
        comment = Comment(addr=0x1001, func_addr=0x1000, comment=f"[rebrew:note] {note}")
        (state / "comments.toml").write_text(Comment.dumps_many([comment]), encoding="utf-8")

    def test_note_applied(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.functions import get_entry

        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        state = tmp_path / "state"
        self._write_state_with_note(state, "needs RE structs")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_notes"] == 1
        assert get_entry(tmp_path, 0x1000, "SERVER").get("note") == "needs RE structs"

    def test_same_note_skipped(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.functions import update_field

        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        update_field(tmp_path, 0x1000, "note", "needs RE structs", "SERVER")
        state = tmp_path / "state"
        self._write_state_with_note(state, "needs RE structs")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["applied_notes"] == 0


class TestUnparsedTypeComment:
    def test_unparsed_definition_becomes_comment(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        src = tmp_path / "src"
        src.mkdir()
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, source_ext=".c")
        applied = import_type_definitions(
            cfg,
            {"Weird": {"definition": "not a struct at all {{{"}},
            dry_run=False,
            proposed=[],
        )
        assert applied == 1
        text = (src / "binsync_types.h").read_text(encoding="utf-8")
        assert "UNPARSED" in text
        assert "not a struct at all {{{" in text

    def test_unparsed_and_renamed_definitions_are_not_reappended(self, tmp_path: Path) -> None:
        """A second import must not append another copy.

        The UNPARSED wrapper and a definition whose declared name is not the
        BinSync key never contain that key, so a key search treated every
        re-import as new.
        """
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        src = tmp_path / "src"
        src.mkdir()
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, source_ext=".c")
        definitions = {
            "Weird": {"definition": "not a struct at all {{{"},
            "Alias": {"type": "int", "definition": "typedef int Other;"},
        }
        assert import_type_definitions(cfg, definitions, dry_run=False, proposed=[]) == 2
        header = src / "binsync_types.h"
        text = header.read_text(encoding="utf-8")
        assert import_type_definitions(cfg, definitions, dry_run=False, proposed=[]) == 0
        assert header.read_text(encoding="utf-8") == text
        assert text.count("UNPARSED") == 1
        assert text.count("typedef int Other;") == 1

    @pytest.mark.parametrize(
        ("name", "definition", "parsed"),
        [
            ("B", "struct A {\n    struct B { int x; } b;\n    int y;\n};", False),
            ("B", "struct B {\n    int x;\n};", True),
            ("B", "typedef struct {\n    int x;\n} B;", True),
        ],
        ids=["nested-tag", "own-tag", "typedef-name"],
    )
    def test_a_struct_entry_must_declare_its_own_name(
        self, tmp_path: Path, name: str, definition: str, parsed: bool
    ) -> None:
        """An entry for `B` must not define the enclosing `A` in the header."""
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        src = tmp_path / "src"
        src.mkdir()
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, source_ext=".c")
        import_type_definitions(cfg, {name: {"definition": definition}}, dry_run=False, proposed=[])
        text = (src / "binsync_types.h").read_text(encoding="utf-8")
        assert ("UNPARSED" not in text) is parsed

    def test_a_name_inside_another_types_name_still_lands(self, tmp_path: Path) -> None:
        """`Foo` is not present because the header holds `struct FooBar`."""
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        src = tmp_path / "src"
        src.mkdir()
        header = src / "binsync_types.h"
        header.write_text("struct FooBar {\n    int a;\n};\n", encoding="utf-8")
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, source_ext=".c")
        applied = import_type_definitions(
            cfg,
            {"Foo": {"definition": "struct Foo {\n    int b;\n};"}},
            dry_run=False,
            proposed=[],
        )
        assert applied == 1
        assert "struct Foo {" in header.read_text(encoding="utf-8")

    def test_definition_cannot_escape_comment(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        src = tmp_path / "src"
        src.mkdir()
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, source_ext=".c")
        import_type_definitions(
            cfg,
            {
                "Esc": {"definition": "x */ int injected(void) { return 1; } /*"},
                "Pp": {"definition": 'typedef int Pp;\n#include "/etc/passwd"\ntypedef int Q;'},
            },
            dry_run=False,
            proposed=[],
        )
        text = (src / "binsync_types.h").read_text(encoding="utf-8")
        # Only the header banner and the two wrappers close a comment.
        # Newlines inside the definition are spaces, so a directive cannot
        # start a line of its own inside the comment.
        assert text.count("*/") == 3
        assert "x * / int injected" in text
        assert 'typedef int Pp; #include "/etc/passwd" typedef int Q;' in text


class TestEnumTypedefImport:
    def _state_with(
        self,
        tmp_path: Path,
        *,
        enum: tuple[str, dict[str, int]] | None = None,
        typedef: tuple[str, str] | None = None,
    ) -> Path:
        from declib.artifacts import Enum, Typedef

        state = tmp_path / "state"
        state.mkdir()
        (state / "metadata.toml").write_text('user = "test"\nversion = "test"\n', encoding="utf-8")
        if enum is not None:
            name, members = enum
            arts = [Enum(name=name, members=members)]
            (state / "enums.toml").write_text(
                Enum.dumps_many(arts, key_attr="name"), encoding="utf-8"
            )
        if typedef is not None:
            name, underlying = typedef
            arts = [Typedef(name=name, type_=underlying)]
            (state / "typedefs.toml").write_text(
                Typedef.dumps_many(arts, key_attr="name"), encoding="utf-8"
            )
        return state

    def test_unknown_enum_and_typedef_written(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        state = self._state_with(
            tmp_path,
            enum=("E", {"A": 0, "B": 5}),
            typedef=("uint32_t", "unsigned int"),
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_enums"] == 1
        assert data["applied_typedefs"] == 1
        header = (tmp_path / "src" / "binsync_types.h").read_text(encoding="utf-8")
        assert "typedef enum { A = 0, B = 5 } E;" in header
        assert "typedef unsigned int uint32_t;" in header

    def test_known_enum_not_overwritten(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                ),
                "types.h": "typedef enum { X } E;\n",
            },
        )
        state = self._state_with(tmp_path, enum=("E", {"A": 0}))
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_enums"] == 0
        assert not (tmp_path / "src" / "binsync_types.h").exists()

    def test_foreign_format_synthesizes_definitions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A foreign declib state carries name+members (enums) and name+type
        (typedefs); import must synthesize real declarations."""
        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        state = self._state_with(
            tmp_path,
            enum=("Color", {"RED": 0, "GREEN": 1}),
            typedef=("uint32_t", "unsigned int"),
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_enums"] == 1
        assert data["applied_typedefs"] == 1
        header = (tmp_path / "src" / "binsync_types.h").read_text(encoding="utf-8")
        assert "typedef enum {" in header
        assert "RED = 0," in header
        assert "} Color;" in header
        assert "typedef unsigned int uint32_t;" in header


class TestLocalsCommentsImport:
    def test_declib_stack_vars_and_comments_import(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from declib.artifacts import Comment, Function, StackVariable

        from rebrew.metadata.functions import get_entry

        _make_project(
            tmp_path,
            {
                "foo.c": SourceFixture(
                    "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n",
                    {"SERVER.0x1000": {"kind": "FUNCTION"}},
                )
            },
        )
        state = _make_state(tmp_path, funcs={0x1000: "_foo"})
        func_path = state / "functions" / "00001000.toml"
        func = Function.loads(func_path.read_text(encoding="utf-8"))
        func.stack_vars[-4] = StackVariable(
            stack_offset=-4, name="ret", type_="int", size=4, addr=0x1000
        )
        func_path.write_text(func.dumps(), encoding="utf-8")
        (state / "comments.toml").write_text(
            Comment.dumps_many(
                [Comment(addr=0x1004, func_addr=0x1000, comment="loop")], key_attr="addr"
            ),
            encoding="utf-8",
        )

        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_locals"] == 1
        assert data["applied_comments"] == 1
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("locals") == {"-4": {"name": "ret", "type": "int", "size": 4}}
        assert entry.get("comments") == {"0x00001004": {"comment": "loop", "func_addr": 0x1000}}


class TestMetadataComments:
    _SRC = SourceFixture(
        "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n",
        {"SERVER.0x1000": {"kind": "FUNCTION"}},
    )

    def _project_with_size(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        _make_project(tmp_path, {"foo.c": self._SRC})
        update_field(tmp_path, 0x1000, "size", 0x10, "SERVER")

    def _state_with_comment(self, tmp_path: Path, *, addr: int, text: str = "loop") -> Path:
        from declib.artifacts import Comment

        state = _make_state(tmp_path, funcs={0x1000: "_foo"})
        (state / "comments.toml").write_text(
            Comment.dumps_many(
                [Comment(addr=addr, func_addr=0x1000, comment=text)], key_attr="addr"
            ),
            encoding="utf-8",
        )
        return state

    def _export(self, tmp_path: Path, monkeypatch: Any, outdir: Path) -> Any:
        monkeypatch.chdir(tmp_path)
        return runner.invoke(app, ["binsync", "export", str(outdir), "--json"])

    def test_import_preserves_source_and_stores_comment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._project_with_size(tmp_path)
        state = self._state_with_comment(tmp_path, addr=0x1006)
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        text = (tmp_path / "src" / "foo.c").read_text(encoding="utf-8")
        from rebrew.metadata.functions import get_entry

        assert text == "/* ADDRESS: SERVER 0x1000 */\n\nint foo(void){return 0;}\n"
        assert get_entry(tmp_path, 0x1000, "SERVER")["comments"] == {
            "0x00001006": {"comment": "loop", "func_addr": 0x1000}
        }

    def test_comment_outside_function_is_metadata_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import get_entry

        self._project_with_size(tmp_path)
        state = self._state_with_comment(tmp_path, addr=0x2000, text="stray")
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        assert "ANALYSIS @" not in (tmp_path / "src" / "foo.c").read_text(encoding="utf-8")
        assert get_entry(tmp_path, 0x1000, "SERVER").get("comments") == {
            "0x00002000": {"comment": "stray", "func_addr": 0x1000}
        }

    def test_round_trip_and_metadata_edits_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binsync.serial import load_many

        self._project_with_size(tmp_path)
        state = self._state_with_comment(tmp_path, addr=0x1006, text="loop")
        assert _invoke_import(tmp_path, state, monkeypatch, "--json").exit_code == 0

        outdir = tmp_path / "state_out"
        result = self._export(tmp_path, monkeypatch, outdir)
        assert result.exit_code == 0, result.output
        comments = load_many(outdir / "comments.toml", "comment")
        assert any(c.addr == 0x1006 and c.comment == "loop" for c in comments)

        # The metadata store owns edits; source comments never override it.
        from rebrew.metadata.functions import update_field

        update_field(
            tmp_path,
            0x1000,
            "comments",
            {"0x00001006": {"comment": "loop edited", "func_addr": 0x1000}},
            "SERVER",
        )
        source = tmp_path / "src" / "foo.c"
        source.write_text(
            source.read_text() + "/* ANALYSIS @ 0x00001006: ignored inline text */\n",
            encoding="utf-8",
        )
        outdir2 = tmp_path / "state_out2"
        result = self._export(tmp_path, monkeypatch, outdir2)
        assert result.exit_code == 0, result.output
        comments = load_many(outdir2 / "comments.toml", "comment")
        assert any(c.addr == 0x1006 and c.comment == "loop edited" for c in comments)

    def test_reimport_is_idempotent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._project_with_size(tmp_path)
        state = self._state_with_comment(tmp_path, addr=0x1006)
        assert _invoke_import(tmp_path, state, monkeypatch, "--json").exit_code == 0
        assert _invoke_import(tmp_path, state, monkeypatch, "--json").exit_code == 0
        text = (tmp_path / "src" / "foo.c").read_text(encoding="utf-8")
        assert "ANALYSIS @" not in text

    def test_dry_run_preserves_source_and_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._project_with_size(tmp_path)
        state = self._state_with_comment(tmp_path, addr=0x1006)
        source = tmp_path / "src" / "foo.c"
        before_source = source.read_bytes(), source.stat().st_mtime_ns
        before_metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        result = _invoke_import(tmp_path, state, monkeypatch, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        assert (source.read_bytes(), source.stat().st_mtime_ns) == before_source
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == before_metadata
        assert "ANALYSIS @" not in (tmp_path / "src" / "foo.c").read_text(encoding="utf-8")

    def test_comments_only_state_imports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A state dir carrying only comments.toml must import, not be rejected
        as empty (a collaborator can push comments alone)."""
        from declib.artifacts import Comment

        self._project_with_size(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        (state / "comments.toml").write_text(
            Comment.dumps_many(
                [Comment(addr=0x1000, func_addr=0x1000, comment="only")], key_attr="addr"
            ),
            encoding="utf-8",
        )
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["applied_comments"] == 1

    @pytest.mark.parametrize("text", ["Café 日本語", "hi\nint injected;", "x */ int injected; /*"])
    def test_comment_text_is_lossless_and_never_rewrites_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
    ) -> None:
        from rebrew.binsync.serial import load_many
        from rebrew.metadata.functions import get_entry

        self._project_with_size(tmp_path)
        source = tmp_path / "src" / "foo.c"
        before = source.read_bytes(), source.stat().st_mtime_ns
        state = self._state_with_comment(tmp_path, addr=0x1006, text=text)
        result = _invoke_import(tmp_path, state, monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_comments"] == 1
        assert "marker_writes_failed" not in payload
        assert (source.read_bytes(), source.stat().st_mtime_ns) == before
        stored = get_entry(tmp_path, 0x1000, "SERVER")
        assert stored["comments"]["0x00001006"]["comment"] == text
        assert stored["origins"]["comments"]
        outdir = tmp_path / "state_out"
        exported = self._export(tmp_path, monkeypatch, outdir)
        assert exported.exit_code == 0, exported.output
        comments = load_many(outdir / "comments.toml", "comment")
        assert any(c.addr == 0x1006 and c.comment == text for c in comments)


class TestBinsyncImportShared:
    """Pull writes shared files (../shared), not just reversed_dir."""

    _TOML_SHARED = """
[project]
default_target = "V1"
shared_dir = "src/shared"

[targets.V1]
binary = "v1.exe"
reversed_dir = "src/V1"
module = "V1"
"""

    def _shared_project(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(self._TOML_SHARED, encoding="utf-8")
        (tmp_path / "src" / "V1").mkdir(parents=True)
        (tmp_path / "src" / "shared").mkdir(parents=True)
        (tmp_path / "v1.exe").write_bytes(b"MZ")
        write_source(
            tmp_path / "src" / "shared" / "f.c",
            "/* ADDRESS: V1 0x401000 */\n\nint foo(void){return 1;}\n",
            encoding="utf-8",
            metadata_fields={"V1.0x401000": {"kind": "FUNCTION", "size": 11}},
        )

    def test_inside_project_covers_shared(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import _inside_project

        self._shared_project(tmp_path)
        cfg = SimpleNamespace(
            reversed_dir=tmp_path / "src" / "V1",
            shared_dir=tmp_path / "src" / "shared",
        )
        assert _inside_project(tmp_path / "src" / "V1" / "a.c", cfg)
        assert _inside_project(tmp_path / "src" / "shared" / "f.c", cfg)
        assert not _inside_project(tmp_path / "elsewhere" / "x.c", cfg)
        # Containment is decided on the path alone, so a directory inside the
        # shared tree is accepted and one outside every root is not.
        assert _inside_project(
            tmp_path / "src" / "shared",
            SimpleNamespace(
                reversed_dir=tmp_path / "src" / "V1", shared_dir=tmp_path / "src" / "shared"
            ),
        )
        assert not _inside_project(
            tmp_path / "src" / "shared",
            SimpleNamespace(reversed_dir=tmp_path / "src" / "V1", shared_dir=None),
        )

    def test_prototype_pull_applies_to_shared_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._shared_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        out = runner.invoke(app, ["binsync", "export", str(tmp_path / "state"), "--json"])
        assert out.exit_code == 0, out.output
        p = tmp_path / "state" / "functions" / "00401000.toml"
        assert p.is_file(), sorted((tmp_path / "state" / "functions").iterdir())
        p.chmod(0o644)
        doc = tomlkit.parse(p.read_text(encoding="utf-8"))
        if "header" not in doc:
            doc["header"] = tomlkit.table()
        doc["header"]["type"] = "int __cdecl foo(int x)"
        doc["type"] = "int __cdecl foo(int x)"
        p.write_text(tomlkit.dumps(doc), encoding="utf-8")

        result = _invoke_import(
            tmp_path, tmp_path / "state", monkeypatch, "--accept-binsync", "--json"
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["applied_prototypes"] == 1, data


class TestSharedHeaderTypeDedup:
    """A struct in src/shared suppresses BinSync re-import (no duplicate)."""

    def test_shared_header_name_skipped(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import _local_type_names, import_type_definitions

        rev = tmp_path / "src" / "V1"
        rev.mkdir(parents=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        (shared / "game_structs.h").write_text(
            "typedef struct {\n\tint id;\n} ENTITY;\n", encoding="utf-8"
        )
        cfg = SimpleNamespace(
            reversed_dir=rev,
            shared_dir=shared,
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        assert "ENTITY" in _local_type_names(cfg)
        applied = import_type_definitions(
            cfg,
            {"ENTITY": {"definition": "typedef struct {\n\tint id;\n} ENTITY;"}},
            dry_run=False,
            proposed=[],
        )
        assert applied == 0

    def test_definition_files_covers_shared(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import _definition_files

        rev = tmp_path / "src" / "V1"
        rev.mkdir(parents=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        hdr = shared / "t.h"
        hdr.write_text("typedef int H;\n", encoding="utf-8")
        cfg = SimpleNamespace(reversed_dir=rev, shared_dir=shared, source_ext=".c")
        assert hdr in _definition_files(cfg)


class TestNonAsciiDefinitionRejected:
    """A BinSync key that is not a C identifier never reaches the header.

    The definition lands in binsync_types.h, which every later build
    compiles, so an accented or CJK member name would break the whole
    project rather than the one type.
    """

    def test_non_ascii_type_name_yields_no_text(self) -> None:
        from rebrew.binsync.importer import _definition_text

        assert _definition_text("café", {"fields": {"x": {"type": "int"}}}) == ""
        assert _definition_text("日本", {"members": {"a": 0}}) == ""

    def test_non_ascii_member_dropped(self) -> None:
        from rebrew.binsync.importer import _definition_text

        text = _definition_text("E_Mode", {"members": {"日本": 0, "ok": 1}})
        assert text == "typedef enum {\n\tok = 1,\n} E_Mode;"

    def test_field_type_must_be_a_c_type(self) -> None:
        from rebrew.binsync.importer import _definition_text

        entry = {"fields": {"f": {"type": "int; evil("}, "g": {"type": "unsigned char"}}}
        assert _definition_text("S", entry) == "typedef struct S_s {\n\tunsigned char g;\n} S;"

    def test_non_ascii_definition_imports_as_comment(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.importer import import_type_definitions

        rev = tmp_path / "src" / "V1"
        rev.mkdir(parents=True)
        cfg = SimpleNamespace(
            reversed_dir=rev, shared_dir=tmp_path / "none", metadata_dir=tmp_path, source_ext=".c"
        )
        applied = import_type_definitions(
            cfg,
            {"S": {"definition": "typedef struct {\n\tint x;\n} café;"}},
            dry_run=False,
            proposed=[],
        )
        assert applied == 1
        header = (rev / "binsync_types.h").read_text(encoding="utf-8")
        assert "UNPARSED" in header
        assert "} café;" not in header

    def test_non_ascii_prototype_refused(self) -> None:
        from rebrew.binsync.importer import is_safe_prototype

        assert not is_safe_prototype("int café(void)")
        assert is_safe_prototype("int f(void)")


def test_keys_by_va_keeps_the_first_canonical_key_per_va() -> None:
    """The index finds what the per-VA scan found: exact kind, ``0x`` lowercase hex."""
    from rebrew.binsync.state import keys_by_va as _keys_by_va

    records: dict[str, dict[str, Any]] = {
        "function.game.0x401000": {},
        "function.other.0x401000": {},
        "function.game.0x00402000": {},
        "function.game.0xABC": {},
        "functions.game.0x403000": {},
        "global.game.0x404000": {},
        "function.0x405000": {},
    }
    assert _keys_by_va(records, "function") == {
        0x401000: "function.game.0x401000",
        0x405000: "function.0x405000",
    }
    assert _keys_by_va(records, "global") == {0x404000: "global.game.0x404000"}


def test_dry_run_prints_collaborator_names_literally(monkeypatch: pytest.MonkeyPatch) -> None:
    """A BinSync name holding Rich markup must not print as a hyperlink or a style."""
    from rich.console import Console

    import rebrew.binsync.importer as importer

    console = Console(record=True, width=240, force_terminal=True)
    monkeypatch.setattr(importer, "console", console)
    link = "[link=https://example.invalid]evil[/link]"
    result: dict[str, Any] = {
        "state_dir": "state",
        "proposed": [{"va": "0x1000", "field": "name", "local": "f", "binsync": link}],
        "conflict_details": [{"va": "0x2000", "local": "g", "binsync": "[bold]x[/bold]"}],
        "conflicts": 1,
        "accept_binsync": True,
    }
    importer.print_import_result(result, json_output=False, dry_run=True)
    text = console.export_text()
    assert link in text
    assert "[bold]x[/bold]" in text
    assert "\\x1b]8;" not in console.export_text(styles=True)
