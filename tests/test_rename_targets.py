"""``rebrew source rename`` on a three-target project sharing one source tree.

Targets SERVER, GOLDTL and GOLD scan the same ``src``. ``spiel.c`` is built
into all three; ``GOLDTL.citizen.c`` is a GOLDTL-only twin. Every test drives
the umbrella CLI and asserts the written sources, the stores, or the JSON
change list.
"""

from __future__ import annotations

import functools
import shutil
import tomllib
from typing import TYPE_CHECKING, Any, cast
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from hash_seeds import outputs_under_hash_seeds
from source_util import SourceFixture, write_source
from tree_snapshot import snapshot as _snapshot
from typer_command_cache import cached_command, fresh_runner

if TYPE_CHECKING:
    from click.core import Command

_PROJECT = """\
[project]
name = "p"
default_target = "server.dll"

[compiler]
profile = "msvc-6.0"
command = "CL.EXE"

[targets."server.dll"]
binary = "server.dll"
module = "SERVER"
reversed_dir = "src"

[targets."tl.exe"]
binary = "tl.exe"
module = "GOLDTL"
reversed_dir = "src"

[targets."gold.exe"]
binary = "gold.exe"
module = "GOLD"
reversed_dir = "src"
"""


@pytest.mark.parametrize("nested_store", [False, True], ids=["project-root", "nested-store"])
def test_rename_file_uses_the_function_row_path_namespace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nested_store: bool
) -> None:
    from rebrew.app.main import app
    from rebrew.config import load_config
    from rebrew.metadata.bindings import read_source_bindings
    from rebrew.metadata.functions import get_entry, record_function_identity

    source_dir = tmp_path / "src"
    source_dir.mkdir()
    metadata = source_dir if nested_store else tmp_path
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "GAME"\nshared_dir = ""\n'
        '[targets.GAME]\nbinary = "reference.exe"\nreversed_dir = "src"\nmodule = "GAME"\n',
        encoding="utf-8",
    )
    old = source_dir / "old.c"
    old.write_text("int old(void) { return 1; }\n", encoding="utf-8")
    record_function_identity(
        metadata,
        module="GAME",
        va=0x401000,
        file=old.relative_to(metadata).as_posix(),
        name="old",
        symbol="_old",
        kind="FUNCTION",
    )
    assert load_config(tmp_path).metadata_dir == metadata
    monkeypatch.chdir(tmp_path)
    result = fresh_runner().invoke(
        cached_command(app), ["source", "rename", "--json", "GAME.0x401000", "new_name"]
    )
    assert result.exit_code == 0, result.output
    new = source_dir / "new_name.c"
    assert not old.exists()
    assert get_entry(metadata, 0x401000, "GAME")["file"] == new.relative_to(metadata).as_posix()
    assert [row.name for row in read_source_bindings(new, "GAME", metadata_dir=metadata)] == [
        "new_name"
    ]


_GAME_H = """\
#ifndef GAME_H
#define GAME_H
typedef struct OfficeSlot {
    int type;
    int entityId;
} OfficeSlot;
typedef struct PlayerSlot {
    int entityId;
    char name[16];
} PlayerSlot;
extern char* g_entity_type_table;
extern int g_rowless;
void gm_InitEntitySlots(void);
int gm_ClientOnly(int a);
void gm_RowLess(void);
void lb_SendLobbyConfig(int player);
#endif
"""

_SPIEL_C = """\
#include "../game.h"
int g_rowless;
void gm_InitEntitySlots(void)
{
    g_entity_type_table = 0; /* g_entity_type_table is reset here */
    g_rowless = sizeof(OfficeSlot);
}
int gm_ClientOnly(int a)
{
    return a + 1;
}
void gm_RowLess(void)
{
    gm_InitEntitySlots();
}
"""

_LOBBY_C = """\
#include "../game.h"
struct Packet { int lb_SendLobbyConfig; };
void lb_SendLobbyConfig(int player)
{
    struct Packet p;
    p.lb_SendLobbyConfig = player;
    log_msg("lb_SendLobbyConfig(): sent");
    /* lb_SendLobbyConfig answers lb_ExPlayerReady */
}
"""

_SERVER_C = """\
#include "game.h"
void srv_Tick(OfficeSlot* slot, PlayerSlot* player)
{
    gm_InitEntitySlots();
    lb_SendLobbyConfig(1);
    slot->entityId = player->entityId;
    ((OfficeSlot*) g_entity_type_table)[2].entityId = 0;
}
"""

_COMMAND_C = """\
#include "game.h"
void cm_ExCreateCitizen(void)
{
}
void cm_Dispatch(void)
{
    cm_ExCreateCitizen();
}
"""

_TL_CITIZEN_C = """\
void cm_ExCreateCitizen(void)
{
}
void tl_Use(void)
{
    cm_ExCreateCitizen();
    gm_InitEntitySlots();
}
"""

_BSS_C = "char* g_entity_type_table;\n"

_FUNCTIONS: list[tuple[str, int, str, str]] = [
    ("SERVER", 0x10001000, "src/game/spiel.c", "gm_InitEntitySlots"),
    ("GOLDTL", 0x00401000, "src/game/spiel.c", "gm_InitEntitySlots"),
    ("GOLD", 0x00501000, "src/game/spiel.c", "gm_InitEntitySlots"),
    ("GOLDTL", 0x00401100, "src/game/spiel.c", "gm_ClientOnly"),
    ("SERVER", 0x10002000, "src/command/lobby.c", "lb_SendLobbyConfig"),
    ("SERVER", 0x10003000, "src/server.c", "srv_Tick"),
    ("SERVER", 0x10004000, "src/command.c", "cm_ExCreateCitizen"),
    ("SERVER", 0x10004100, "src/command.c", "cm_Dispatch"),
    ("GOLDTL", 0x00402000, "src/GOLDTL.citizen.c", "cm_ExCreateCitizen"),
    ("GOLDTL", 0x00402100, "src/GOLDTL.citizen.c", "tl_Use"),
]

_DATA = 'format = 2\n["SERVER.0x100a8c30"]\nfile = "src/bss.c"\nkind = "DATA"\nname = "g_entity_type_table"\ntype = "char*"\nsize = 4\nsection = ".bss"\n\n["GOLDTL.0x00868050"]\nfile = "src/game.h"\nkind = "GLOBAL"\nname = "g_entity_type_table"\ntype = "char*"\nsize = 4\nstorage_kind = "alias"\n\n["GOLD.0x007e3f30"]\nfile = "src/game.h"\nkind = "GLOBAL"\nname = "g_entity_type_table"\ntype = "char*"\nsize = 4\nstorage_kind = "alias"\n\n["SERVER.0x100a9000"]\nfile = "src/bss.c"\nkind = "DATA"\nname = "g_office_slots"\ntype = "OfficeSlot[12]"\nsize = 96\nsection = ".bss"\n'


def _project(tmp_path: Path) -> Path:
    """A private copy of the fixture project at ``tmp_path / "proj"``.

    The copy leaves out the regenerable ``.rebrew`` cache: its sidecars
    fingerprint the template's absolute paths.
    """
    root = tmp_path / "proj"
    shutil.copytree(
        _template(tmp_path.parent),
        root,
        copy_function=shutil.copy,
        ignore=shutil.ignore_patterns(".rebrew"),
    )
    return root


@functools.cache
def _template(basetemp: Path) -> Path:
    """The fixture project, built once per pytest base temporary directory."""
    from rebrew.metadata.functions import save_metadata

    root = basetemp / "rename-template" / "proj"
    src = root / "src"
    for rel, text in {
        "game.h": _GAME_H,
        "game/spiel.c": _SPIEL_C,
        "command/lobby.c": _LOBBY_C,
        "server.c": _SERVER_C,
        "command.c": _COMMAND_C,
        "GOLDTL.citizen.c": _TL_CITIZEN_C,
        "bss.c": _BSS_C,
    }.items():
        path = src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        write_source(path, text, encoding="utf-8")
    write_source(root / "rebrew-project.toml", _PROJECT, encoding="utf-8")
    for binary in ("server.dll", "tl.exe", "gold.exe"):
        (root / binary).write_bytes(b"MZ")
    save_metadata(
        root,
        {
            (module, va): {
                "file": file,
                "name": name,
                "symbol": f"_{name}",
                "kind": "FUNCTION",
                "locals": {"0x8": {"name": "slot", "type": "OfficeSlot*", "size": 4}}
                if name == "srv_Tick"
                else {},
            }
            for module, va, file, name in _FUNCTIONS
        },
    )
    write_source(root / "rebrew-data.toml", _DATA, encoding="utf-8")
    return root


def _umbrella() -> Command:
    """A private umbrella tree per invoke: shared trees gain injected globals.

    ``cached_command`` clones the cached build per call, so the clone is
    private to this invoke without rebuilding the 262-node tree.
    """

    from rebrew.app.main import app

    return cast("Command", cached_command(app))


def _run(root: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
    from click.testing import CliRunner

    monkeypatch.chdir(root)
    return CliRunner().invoke(_umbrella(), ["source", "rename", *args])


def _text(root: Path, rel: str) -> str:
    return (root / "src" / rel).read_text(encoding="utf-8")


def _functions(root: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = tomllib.loads(
        (root / "rebrew-functions.toml").read_text(encoding="utf-8")
    )
    return loaded


def _data(root: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = tomllib.loads((root / "rebrew-data.toml").read_text(encoding="utf-8"))
    return loaded


def _row(rows: dict[str, Any], module: str, va: int) -> dict[str, Any]:
    for key, value in rows.items():
        mod, _, va_text = key.rpartition(".")
        if mod == module and va_text.startswith("0x") and int(va_text, 16) == va:
            found: dict[str, Any] = value
            return found
    raise KeyError(f"{module}.0x{va:x}")


def _response(root: Path, target: str, text: str) -> Path:
    path = root / "layout" / target / "game.rsp"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    return path


class TestRenameAnnotations:
    def test_one_file_carries_every_target_identity(self, tmp_path: Path) -> None:
        """A shared source is parsed once, not once per module."""
        from rebrew.config import load_config
        from rebrew.source.rename_ops import _rename_annotations

        root = _project(tmp_path)
        cfg = load_config(root)
        annotations = _rename_annotations(cfg, root / "src" / "game" / "spiel.c")
        assert {(a.module, a.va) for a in annotations} == {
            ("SERVER", 0x10001000),
            ("GOLDTL", 0x00401000),
            ("GOLDTL", 0x00401100),
            ("GOLD", 0x00501000),
        }


class TestLinkerReferences:
    def test_shared_rename_updates_each_bound_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        paths = [
            _response(
                root,
                target,
                '/INCLUDE:"_gm_InitEntitySlots"\r\n/INCLUDE:_gm_InitEntitySlotsExtra\r\n',
            )
            for target in ("server.dll", "tl.exe", "gold.exe")
        ]
        untouched = _response(root, "other.exe", "/INCLUDE:_gm_InitEntitySlots\n")
        result = _run(root, monkeypatch, "gm_InitEntitySlots", "gm_KillAllSpieler", "--all-modules")
        assert result.exit_code == 0, result.output
        for path in paths:
            assert (
                path.read_bytes()
                == b'/INCLUDE:"_gm_KillAllSpieler"\r\n/INCLUDE:_gm_InitEntitySlotsExtra\r\n'
            )
        assert untouched.read_text() == "/INCLUDE:_gm_InitEntitySlots\n"

    def test_independent_twin_keeps_its_linker_anchor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        server = _response(root, "server.dll", "/INCLUDE:_cm_ExCreateCitizen\n")
        tl = _response(root, "tl.exe", "/INCLUDE:_cm_ExCreateCitizen\n")
        result = _run(root, monkeypatch, "SERVER.0x10004000", "cm_ExAllocCharacter")
        assert result.exit_code == 0, result.output
        assert server.read_text() == "/INCLUDE:_cm_ExAllocCharacter\n"
        assert tl.read_text() == "/INCLUDE:_cm_ExCreateCitizen\n"

    def test_preview_lists_linker_edits_without_writing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        _response(root, "server.dll", "/INCLUDE:_lb_SendLobbyConfig\n")
        before = _snapshot(root)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready", "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        files = cli_payload(result)["files"]
        assert any(row["file"] == "layout/server.dll/game.rsp" for row in files)
        assert _snapshot(root) == before

    @pytest.mark.parametrize(
        ("native", "new"),
        [
            ("_lb_SendLobbyConfig@4", "_lb_Ready@4"),
            ("@lb_SendLobbyConfig@4", "@lb_Ready@4"),
            ("lb_SendLobbyConfig@@4", "lb_Ready@@4"),
        ],
    )
    def test_preserves_decoration_exports_and_unrelated_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native: str, new: str
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        record_function_identity(
            root,
            module="SERVER",
            va=0x10002000,
            file="src/command/lobby.c",
            kind="FUNCTION",
            name="lb_SendLobbyConfig",
            symbol=native,
        )
        before = (
            f'/include:"{native}"\r\n'
            f"/ALTERNATENAME:{native}={native}\r\n"
            f"/EXPORT:Public={native},@2,NONAME\r\n"
            f"/EXPORT:{native},DATA\r\n"
            f"/OUT:C:/INCLUDE:{native}\r\n"
            f"/INCLUDE:{native}Extra\r\n"
        )
        rsp = _response(root, "server.dll", before)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready")
        assert result.exit_code == 0, result.output
        assert (
            rsp.read_bytes()
            == (
                f'/include:"{new}"\r\n'
                f"/ALTERNATENAME:{new}={new}\r\n"
                f"/EXPORT:Public={new},@2,NONAME\r\n"
                f"/EXPORT:{native}={new},DATA\r\n"
                f"/OUT:C:/INCLUDE:{native}\r\n"
                f"/INCLUDE:{native}Extra\r\n"
            ).encode()
        )

    def test_data_rename_updates_its_native_linker_anchor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        rsp = _response(root, "server.dll", "/INCLUDE:_g_entity_type_table\n")
        result = _run(
            root, monkeypatch, "g_entity_type_table", "lpEntityTypes", "--data", "--all-modules"
        )
        assert result.exit_code == 0, result.output
        assert rsp.read_text() == "/INCLUDE:_lpEntityTypes\n"

    def test_escaped_linker_file_refuses_before_any_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        rsp = _response(root, "server.dll", "")
        outside = tmp_path / "external.rsp"
        outside.write_text("/INCLUDE:_lb_SendLobbyConfig\n")
        rsp.unlink()
        rsp.symlink_to(outside)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready")
        assert result.exit_code == 2, result.output
        assert "escapes the project" in result.output
        assert _snapshot(root) == before
        assert outside.read_text() == "/INCLUDE:_lb_SendLobbyConfig\n"

    def test_reference_binding_repairs_only_linker_references(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        rsp = _response(root, "server.dll", "/INCLUDE:_fcn_old\n")
        before_sources = {p: p.read_bytes() for p in (root / "src").rglob("*") if p.is_file()}
        before_rows = (root / "rebrew-functions.toml").read_bytes()
        result = _run(root, monkeypatch, "fcn_old", "SERVER.0x10002000")
        assert result.exit_code == 0, result.output
        assert rsp.read_text() == "/INCLUDE:_lb_SendLobbyConfig\n"
        assert (root / "rebrew-functions.toml").read_bytes() == before_rows
        assert all(p.read_bytes() == body for p, body in before_sources.items())

    def test_linker_write_failure_rolls_back_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.coordinated import CoordinatedStage

        root = _project(tmp_path)
        rsp = _response(root, "server.dll", "/INCLUDE:_lb_SendLobbyConfig\n")
        before = _snapshot(root)
        publish = CoordinatedStage.publish

        def fail_response(
            self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
        ) -> None:
            if path == rsp:
                raise OSError("blocked linker write")
            publish(self, path, content, mode=mode)

        monkeypatch.setattr(CoordinatedStage, "publish", fail_response)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready")
        assert result.exit_code == 2, result.output
        assert {
            p: raw for p, raw in _snapshot(root).items() if p.suffix != ".lock" or p in before
        } == before


class TestCounterpartNameReuse:
    def test_shared_definition_allows_a_counterpart_owned_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # One source file serves two targets, each with its own guarded body.
        # The server row keeps the name textually; the client body may take it
        # once the caller says the counterpart is reviewed.
        from rebrew.metadata.functions import record_function_rows

        root = _project(tmp_path)
        write_source(
            root / "src/game/mixed.c",
            "void srv_Only(void)\n{\n}\nvoid tl_Other(void)\n{\n}\n",
            encoding="utf-8",
        )
        record_function_rows(
            root,
            [
                {
                    "module": "SERVER",
                    "va": 0x10005000,
                    "identity": {
                        "file": "src/game/mixed.c",
                        "name": "srv_Only",
                        "symbol": "_srv_Only",
                        "kind": "FUNCTION",
                    },
                },
                {
                    "module": "GOLDTL",
                    "va": 0x00403000,
                    "identity": {
                        "file": "src/game/mixed.c",
                        "name": "tl_Other",
                        "symbol": "_tl_Other",
                        "kind": "FUNCTION",
                    },
                },
            ],
            updated_by="match",
        )
        refused = _run(root, monkeypatch, "GOLDTL.0x00403000", "srv_Only")
        assert refused.exit_code != 0
        assert "already used" in refused.output
        allowed = _run(root, monkeypatch, "GOLDTL.0x00403000", "srv_Only", "--shared-definition")
        assert allowed.exit_code == 0, allowed.output
        rows = _functions(root)
        assert _row(rows, "GOLDTL", 0x403000)["name"] == "srv_Only"
        assert _row(rows, "SERVER", 0x10005000)["name"] == "srv_Only"


class TestFunctionIdentity:
    def test_shared_definition_preserves_independent_twin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        record_function_identity(
            root,
            module="GOLD",
            va=0x502000,
            file="src/GOLDTL.citizen.c",
            name="cm_ExCreateCitizen",
            symbol="_cm_ExCreateCitizen",
            kind="FUNCTION",
        )
        anchors = {
            target: _response(root, target, "/INCLUDE:_cm_ExCreateCitizen\n")
            for target in ("server.dll", "tl.exe", "gold.exe")
        }
        before = _snapshot(root)
        args = ("GOLDTL.0x00402000", "d3_AllocObjAnim", "--shared-definition", "--json")
        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        plan = cli_payload(preview)
        assert {r["module"] for r in plan["rows"]} == {"GOLDTL", "GOLD"}
        assert any("SERVER.0x10004000" in note for note in plan["notes"])
        assert _snapshot(root) == before

        result = _run(root, monkeypatch, *args)
        assert result.exit_code == 0, result.output
        assert "void d3_AllocObjAnim(void)" in _text(root, "GOLDTL.citizen.c")
        assert "d3_AllocObjAnim();" in _text(root, "GOLDTL.citizen.c")
        assert _text(root, "command.c") == _COMMAND_C
        rows = _functions(root)
        for module, va in (("GOLDTL", 0x402000), ("GOLD", 0x502000)):
            assert _row(rows, module, va)["name"] == "d3_AllocObjAnim"
        assert _row(rows, "SERVER", 0x10004000)["name"] == "cm_ExCreateCitizen"
        assert anchors["server.dll"].read_text() == "/INCLUDE:_cm_ExCreateCitizen\n"
        for target in ("tl.exe", "gold.exe"):
            assert anchors[target].read_text() == "/INCLUDE:_d3_AllocObjAnim\n"

    @pytest.mark.parametrize("bound_server", [False, True])
    def test_shared_definition_keeps_same_file_counterpart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bound_server: bool
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        write_source(
            root / "rebrew-project.toml",
            _PROJECT.replace('module = "SERVER"', 'module = "SERVER"\ndefines = ["REBREW_SERVER"]'),
            encoding="utf-8",
        )
        mixed = root / "src/game/mixed.c"
        text = (
            "#ifdef REBREW_SERVER\n"
            "int office(void) { return 1; }\n"
            "int server_call(void) { return office(); }\n"
            "#else\n"
            "/* ADDRESS: GOLDTL 0x00403000 */\n"
            "int office(void) { return 2; }\n"
            "int client_call(void) { return office(); }\n"
            "#endif\n"
        )
        write_source(mixed, text, encoding="utf-8")
        for module, va in [("GOLDTL", 0x403000), ("GOLD", 0x503000)] + (
            [("SERVER", 0x10005000)] if bound_server else []
        ):
            record_function_identity(
                root,
                module=module,
                va=va,
                file="src/game/mixed.c",
                name="office",
                symbol="_office",
                kind="FUNCTION",
            )
        header = root / "src/office.h"
        write_source(header, "int office(void);\n", encoding="utf-8")
        args = ("GOLDTL.0x00403000", "archived", "--shared-definition", "--json")
        anchor = "/* ADDRESS: GOLDTL 0x00403000 */\n"
        wrong_anchor = text.replace(anchor, "").replace(
            "int office(void)", anchor + "int office(void)", 1
        )
        write_source(mixed, wrong_anchor, encoding="utf-8")
        refused = _run(root, monkeypatch, *args, "--dry-run")
        assert refused.exit_code != 0
        assert "address anchors disagree with target definitions" in refused.output
        write_source(mixed, text, encoding="utf-8")
        refused = _run(root, monkeypatch, *args, "--dry-run")
        assert refused.exit_code != 0
        assert "ambiguous reference to conditional function definitions" in refused.output
        header_text = "#ifndef REBREW_SERVER\nint office(void);\n#endif\n"
        write_source(header, header_text, encoding="utf-8")

        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        plan = cli_payload(preview)
        assert {r["module"] for r in plan["rows"]} == {"GOLDTL", "GOLD"}
        assert {f["file"]: [edit["line"] for edit in f["edits"]] for f in plan["files"]} == {
            "src/game/mixed.c": [6, 7],
            "src/office.h": [2],
        }
        assert mixed.read_text() == text
        wholesale = _run(
            root, monkeypatch, "office", "archived", "--all-modules", "--dry-run", "--json"
        )
        assert wholesale.exit_code == 0, wholesale.output
        assert {
            f["file"]: [edit["line"] for edit in f["edits"]]
            for f in cli_payload(wholesale)["files"]
        } == {"src/game/mixed.c": [2, 3, 6, 7], "src/office.h": [2]}

        applied = _run(root, monkeypatch, *args, "--expected-digest", plan["input_digest"])
        assert applied.exit_code == 0, applied.output
        before, sep, client = text.partition("#else")
        assert mixed.read_text() == before + sep + client.replace("office", "archived")
        assert header.read_text() == header_text.replace("office", "archived")
        retry = _run(root, monkeypatch, *args, "--dry-run")
        assert retry.exit_code == 0, retry.output
        assert cli_payload(retry)["rows"] == []

    @pytest.mark.parametrize("extra", ["--all-modules", "--data", "--type", "--field"])
    def test_shared_definition_rejects_other_scopes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: str
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(
            root,
            monkeypatch,
            "GOLDTL.0x00402000",
            "new_name",
            "--shared-definition",
            extra,
        )
        assert result.exit_code != 0
        assert "--shared-definition" in result.output
        assert _snapshot(root) == before

    def test_selected_identity_rewrites_definition_declarations_and_callers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_ExPlayerReadyStatus")
        assert result.exit_code == 0, result.output
        lobby = _text(root, "command/lobby.c")
        assert "void lb_ExPlayerReadyStatus(int player)" in lobby
        # A member of the same spelling, a string and a comment are not the function.
        assert "struct Packet { int lb_SendLobbyConfig; };" in lobby
        assert "p.lb_SendLobbyConfig = player;" in lobby
        assert '"lb_SendLobbyConfig(): sent"' in lobby
        assert "/* lb_SendLobbyConfig answers" in lobby
        assert "void lb_ExPlayerReadyStatus(int player);" in _text(root, "game.h")
        assert "lb_ExPlayerReadyStatus(1);" in _text(root, "server.c")
        row = _row(_functions(root), "SERVER", 0x10002000)
        assert (row["name"], row["symbol"]) == ("lb_ExPlayerReadyStatus", "_lb_ExPlayerReadyStatus")

    def test_comments_are_rewritten_only_on_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready", "--comments")
        assert result.exit_code == 0, result.output
        lobby = _text(root, "command/lobby.c")
        assert "/* lb_Ready answers lb_ExPlayerReady */" in lobby
        assert '"lb_SendLobbyConfig(): sent"' in lobby

    def test_dry_run_lists_every_edit_and_row_without_writing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(
            root, monkeypatch, "lb_SendLobbyConfig", "lb_ExPlayerReadyStatus", "--dry-run", "--json"
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        edits = {(f["file"], e["line"], e["column"]) for f in payload["files"] for e in f["edits"]}
        assert edits == {
            ("src/command/lobby.c", 3, 6),
            ("src/game.h", 16, 6),
            ("src/server.c", 5, 5),
        }
        assert payload["rows"] == [
            {
                "store": "function",
                "module": "SERVER",
                "va": "0x10002000",
                "old": {"name": "lb_SendLobbyConfig", "symbol": "_lb_SendLobbyConfig"},
                "new": {"name": "lb_ExPlayerReadyStatus", "symbol": "_lb_ExPlayerReadyStatus"},
            }
        ]
        assert payload["dry_run"] is True
        assert _snapshot(root) == before

    def test_shared_definition_needs_all_modules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "gm_InitEntitySlots", "gm_KillAllSpieler")
        assert result.exit_code != 0
        assert "GOLDTL.0x00401000" in result.output
        assert "GOLD.0x00501000" in result.output
        assert "src/game/spiel.c" in result.output
        assert "--all-modules" in result.output
        assert _snapshot(root) == before

        result = _run(root, monkeypatch, "gm_InitEntitySlots", "gm_KillAllSpieler", "--all-modules")
        assert result.exit_code == 0, result.output
        rows = _functions(root)
        for module, va in (("SERVER", 0x10001000), ("GOLDTL", 0x401000), ("GOLD", 0x501000)):
            assert _row(rows, module, va)["name"] == "gm_KillAllSpieler"
        # The GOLDTL-only caller links the shared definition, so it follows.
        assert "gm_KillAllSpieler();" in _text(root, "GOLDTL.citizen.c")
        assert "gm_KillAllSpieler();" in _text(root, "server.c")

    def test_module_identity_renames_one_twin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "GOLDTL.0x00402000", "d3_AllocObjAnim")
        assert result.exit_code == 0, result.output
        tl = _text(root, "GOLDTL.citizen.c")
        assert "void d3_AllocObjAnim(void)" in tl
        assert "d3_AllocObjAnim();" in tl
        # The server's definition and its callers keep their name.
        assert _text(root, "command.c") == _COMMAND_C
        rows = _functions(root)
        assert _row(rows, "GOLDTL", 0x402000)["name"] == "d3_AllocObjAnim"
        assert _row(rows, "SERVER", 0x10004000)["name"] == "cm_ExCreateCitizen"

    def test_default_target_renames_its_twin_and_reports_the_other(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "cm_ExCreateCitizen", "cm_ExAllocCharacter", "--json")
        assert result.exit_code == 0, result.output
        assert "void cm_ExAllocCharacter(void)" in _text(root, "command.c")
        assert _text(root, "GOLDTL.citizen.c") == _TL_CITIZEN_C
        notes = cli_payload(result)["notes"]
        assert any("GOLDTL.0x00402000" in note for note in notes)

    def test_all_modules_renames_every_twin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(
            root, monkeypatch, "cm_ExCreateCitizen", "cm_ExAllocCharacter", "--all-modules"
        )
        assert result.exit_code == 0, result.output
        assert "cm_ExCreateCitizen" not in _text(root, "command.c")
        assert "cm_ExCreateCitizen" not in _text(root, "GOLDTL.citizen.c")
        rows = _functions(root)
        assert _row(rows, "GOLDTL", 0x402000)["name"] == "cm_ExAllocCharacter"
        assert _row(rows, "SERVER", 0x10004000)["name"] == "cm_ExAllocCharacter"

    def test_common_header_between_twins_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        header = root / "src" / "game.h"
        header.write_text(
            _GAME_H.replace("#endif", "void cm_ExCreateCitizen(void);\n#endif"), encoding="utf-8"
        )
        before = _snapshot(root)
        result = _run(root, monkeypatch, "cm_ExCreateCitizen", "cm_ExAllocCharacter")
        assert result.exit_code != 0
        assert "ambiguous" in result.output
        assert "game.h" in result.output
        assert _snapshot(root) == before

    def test_new_name_already_in_code_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "gm_RowLess")
        assert result.exit_code != 0
        assert "duplicate symbol" in result.output
        assert _snapshot(root) == before

    def test_header_marker_library_row_is_renamed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A library row named only by its header marker gets the new symbol line and row."""
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        write_source(
            root / "src" / "library_crt.h",
            "\n// __crtLoadWinAPI\n\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10009000": {
                    "kind": "LIBRARY",
                    "size": 137,
                    "name": "_crtLoadWinAPI",
                    "symbol": "__crtLoadWinAPI",
                }
            },
        )
        rows = load_metadata(root)
        rows[("SERVER", 0x10009000)] = {
            "file": "src/library_crt.h",
            "name": "crtLoadWinAPI",
            "symbol": "__crtLoadWinAPI",
            "kind": "LIBRARY",
        }
        save_metadata(root, rows)
        result = _run(root, monkeypatch, "SERVER.0x10009000", "__crtMessageBoxA", "--json")
        assert result.exit_code == 0, result.output
        assert _text(root, "library_crt.h") == "\n// __crtLoadWinAPI\n\n"

        row = _row(_functions(root), "SERVER", 0x10009000)
        assert (row["name"], row["symbol"]) == ("__crtMessageBoxA", "___crtMessageBoxA")

    def test_header_marker_rename_refuses_an_escaped_header(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        outside = tmp_path / "external.h"
        original = SourceFixture(
            "\n// __crtLoadWinAPI\n",
            {
                "SERVER.0x10009000": {
                    "kind": "LIBRARY",
                    "name": "_crtLoadWinAPI",
                    "symbol": "__crtLoadWinAPI",
                }
            },
        )
        write_source(
            outside,
            original,
            metadata_fields={
                "SERVER.0x10009000": {
                    "kind": "LIBRARY",
                    "name": "_crtLoadWinAPI",
                    "symbol": "__crtLoadWinAPI",
                }
            },
        )
        (root / "src" / "library_crt.h").symlink_to(outside)
        rows = load_metadata(root)
        rows[("SERVER", 0x10009000)] = {
            "file": "src/library_crt.h",
            "name": "crtLoadWinAPI",
            "symbol": "__crtLoadWinAPI",
            "kind": "LIBRARY",
        }
        save_metadata(root, rows)
        result = _run(root, monkeypatch, "SERVER.0x10009000", "__crtMessageBoxA")
        assert result.exit_code == 0, result.output
        assert outside.read_text() == original
        assert _row(_functions(root), "SERVER", 0x10009000)["name"] == "__crtMessageBoxA"

    @pytest.mark.parametrize(
        ("line", "new", "symbol"),
        [
            (
                "(static, no archive symbol)",
                "?_CallSETranslator@@YAHXZ",
                "?_CallSETranslator@@YAHXZ",
            ),
            ("__cinit (crt0dat.obj, static)", "_cinit", "__cinit"),
            ("", "_toupper_lk", "__toupper_lk"),
        ],
    )
    def test_header_marker_prose_line_takes_a_name_or_symbol(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: str, new: str, symbol: str
    ) -> None:
        """A prose or empty name line under a library marker becomes the new symbol."""
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        write_source(
            root / "src" / "library_crt.h",
            f"\n// {line}\n\n\n// _next\n",
            encoding="utf-8",
            metadata_fields={
                "GOLDTL.0x00650be4": {"kind": "LIBRARY", "name": f"{line}", "symbol": f"{line}"},
                "GOLDTL.0x00650c9a": {"kind": "LIBRARY", "name": "next", "symbol": "_next"},
            },
        )
        rows = load_metadata(root)
        rows[("GOLDTL", 0x00650BE4)] = {
            "file": "src/library_crt.h",
            "name": line,
            "symbol": line,
            "kind": "LIBRARY",
        }
        save_metadata(root, rows)
        result = _run(root, monkeypatch, "GOLDTL.0x00650be4", new, "-t", "tl.exe")
        assert result.exit_code == 0, result.output
        assert _text(root, "library_crt.h") == f"\n// {line}\n\n\n// _next\n"
        row = _row(_functions(root), "GOLDTL", 0x00650BE4)
        assert (row["name"], row["symbol"]) == (new, symbol if line else new)

    @pytest.mark.parametrize(("module", "refused"), [("GOLDTL", False), ("SERVER", True)])
    def test_row_name_collision_counts_only_the_renamed_module(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: str, refused: bool
    ) -> None:
        """A library row of another image may carry the new name: that image links alone."""
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        (root / "src" / "library_crt.h").write_text(
            "/* __crtMessageBoxA: LIBCMT */\n", encoding="utf-8"
        )
        rows = load_metadata(root)
        rows[(module, 0x00657000)] = {
            "file": "src/library_crt.h",
            "name": "__crtMessageBoxA",
            "symbol": "___crtMessageBoxA",
            "kind": "LIBRARY",
        }
        save_metadata(root, rows)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "__crtMessageBoxA")
        if refused:
            assert result.exit_code != 0
            assert "duplicate symbol" in result.output
            assert _snapshot(root) == before
        else:
            assert result.exit_code == 0, result.output
            after = _functions(root)
            assert _row(after, "SERVER", 0x10002000)["name"] == "__crtMessageBoxA"
            assert _row(after, "GOLDTL", 0x00657000)["symbol"] == "___crtMessageBoxA"


class TestSourceLevelSymbol:
    def test_rowless_function_is_renamed_in_every_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "gm_RowLess", "gm_KillAll", "--json")
        assert result.exit_code == 0, result.output
        assert "void gm_KillAll(void)\n" in _text(root, "game/spiel.c")
        assert "void gm_KillAll(void);" in _text(root, "game.h")
        assert cli_payload(result)["rows"] == []

    def test_rowless_in_target_updates_the_other_modules_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "gm_ClientOnly", "gm_GetGebaeudeHauptraum")
        assert result.exit_code == 0, result.output
        assert "int gm_GetGebaeudeHauptraum(int a)" in _text(root, "game/spiel.c")
        row = _row(_functions(root), "GOLDTL", 0x401100)
        assert (row["name"], row["symbol"]) == (
            "gm_GetGebaeudeHauptraum",
            "_gm_GetGebaeudeHauptraum",
        )

    def test_unknown_name_is_not_found(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "nope_nothing", "x_new")
        assert result.exit_code != 0
        assert "Could not find function" in result.output


class TestDataRename:
    def test_shared_global_needs_all_modules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "g_entity_type_table", "lpGebaeudePROT", "--data")
        assert result.exit_code != 0
        assert "GOLDTL.0x00868050" in result.output
        assert _snapshot(root) == before

        result = _run(
            root, monkeypatch, "g_entity_type_table", "lpGebaeudePROT", "--data", "--all-modules"
        )
        assert result.exit_code == 0, result.output
        assert _text(root, "bss.c") == "char* lpGebaeudePROT;\n"
        assert "extern char* lpGebaeudePROT;" in _text(root, "game.h")
        spiel = _text(root, "game/spiel.c")
        assert "lpGebaeudePROT = 0; /* g_entity_type_table is reset here */" in spiel
        assert "(OfficeSlot*) lpGebaeudePROT)" in _text(root, "server.c")
        data = _data(root)
        for module, va in (("SERVER", 0x100A8C30), ("GOLDTL", 0x868050), ("GOLD", 0x7E3F30)):
            assert _row(data, module, va)["name"] == "lpGebaeudePROT"
            assert _row(data, module, va)["updated_by"] == "rename"

    def test_module_identity_selects_the_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(
            root,
            monkeypatch,
            "GOLD.0x007e3f30",
            "lpGebaeudePROT",
            "--data",
            "--dry-run",
            "--json",
        )
        assert result.exit_code != 0
        payload = cli_payload(result)
        assert "SERVER.0x100a8c30" in payload["error"]

    def test_rowless_global_is_renamed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "g_rowless", "gm_RowlessCount", "--data")
        assert result.exit_code == 0, result.output
        spiel = _text(root, "game/spiel.c")
        assert "int gm_RowlessCount;" in spiel
        assert "gm_RowlessCount = sizeof(OfficeSlot);" in spiel
        assert "extern int gm_RowlessCount;" in _text(root, "game.h")


class TestTypeRename:
    def test_type_rename_rewrites_uses_and_row_types(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "OfficeSlot", "OFFICE_SLOT", "--type")
        assert result.exit_code == 0, result.output
        header = _text(root, "game.h")
        assert "typedef struct OFFICE_SLOT {" in header
        assert "} OFFICE_SLOT;" in header
        assert "sizeof(OFFICE_SLOT)" in _text(root, "game/spiel.c")
        server = _text(root, "server.c")
        assert "void srv_Tick(OFFICE_SLOT* slot, PlayerSlot* player)" in server
        assert "((OFFICE_SLOT*) g_entity_type_table)" in server
        assert _row(_data(root), "SERVER", 0x100A9000)["type"] == "OFFICE_SLOT[12]"
        locals_ = _row(_functions(root), "SERVER", 0x10003000)["locals"]
        assert locals_["0x8"]["type"] == "OFFICE_SLOT*"

    def test_type_rename_onto_existing_type_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "OfficeSlot", "PlayerSlot", "--type")
        assert result.exit_code != 0
        assert "already used" in result.output
        assert _snapshot(root) == before

    def test_unknown_type_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "gm_RowLess", "GM", "--type")
        assert result.exit_code != 0
        assert "no struct, union, enum or typedef" in result.output


class TestFieldRename:
    def test_field_rename_resolves_an_access_2000_parentheses_deep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Resolving the owning struct recursed once per parenthesis and raised RecursionError."""
        root = _project(tmp_path)
        access = "(" * 2000 + "slot" + ")" * 2000
        (root / "src" / "deep.c").write_text(
            f'#include "game.h"\nvoid deep(OfficeSlot* slot)\n{{\n    {access}->entityId = 0;\n}}\n',
            encoding="utf-8",
        )
        result = _run(root, monkeypatch, "OfficeSlot.entityId", "mplayerid", "--field")
        assert result.exit_code == 0, result.output
        assert f"{access}->mplayerid = 0;" in _text(root, "deep.c")

    def test_field_rename_resolves_the_owning_struct(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "OfficeSlot.entityId", "mplayerid", "--field")
        assert result.exit_code == 0, result.output
        header = _text(root, "game.h")
        assert "    int mplayerid;\n} OfficeSlot;" in header
        # PlayerSlot keeps its own member of the same name.
        assert "    int entityId;\n    char name[16];" in header
        server = _text(root, "server.c")
        assert "slot->mplayerid = player->entityId;" in server
        assert "((OfficeSlot*) g_entity_type_table)[2].mplayerid = 0;" in server

    def test_unresolved_access_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        (root / "src" / "unknown.c").write_text(
            "int f(void) { return lookup()->entityId; }\n", encoding="utf-8"
        )
        before = _snapshot(root)
        result = _run(root, monkeypatch, "OfficeSlot.entityId", "mplayerid", "--field")
        assert result.exit_code != 0
        assert "unknown.c:1" in result.output
        assert _snapshot(root) == before

    def test_existing_member_name_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        result = _run(root, monkeypatch, "OfficeSlot.entityId", "type", "--field")
        assert result.exit_code != 0
        assert "already has a member type" in result.output


class TestMsvcSyntax:
    @pytest.mark.parametrize(
        "source",
        [
            "__asm {\n\0\n\0\n}",
            "__asm {\r\n\0\r\n\0\r\n}",
            "__declspec(\né\n) int __cdecl f(void) { return 0; }\n",
        ],
    )
    def test_mask_preserves_multiline_tokens_and_unicode_bytes(self, source: str) -> None:
        from rebrew.c_syntax.parser import mask_msvc_syntax

        raw = source.encode("utf-8", "surrogateescape")
        masked = mask_msvc_syntax(source).encode("utf-8", "surrogateescape")
        assert len(masked) == len(raw)
        assert all(after in (before, 0x20) for before, after in zip(raw, masked, strict=True))
        assert [i for i, byte in enumerate(raw) if byte in (10, 13)] == [
            i for i, byte in enumerate(masked) if byte in (10, 13)
        ]

    def test_mask_keeps_offsets_and_parses_msvc_definitions(self) -> None:
        from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source

        source = (
            "Bank* __cdecl load(Bank* bank)\n{\n\t__asm {\n\t\tmov edi, bank // keep\n\t}\n"
            "\treturn bank;\n}\n"
        )
        masked = mask_msvc_syntax(source)
        assert len(masked.encode()) == len(source.encode())
        assert "// keep" in masked
        assert "mov" not in masked and "__cdecl" not in masked
        tree, _data = parse_c_source(masked)
        assert [n.type for n in tree.root_node.children] == ["function_definition"]

    def test_asm_operand_and_pointer_returning_cdecl_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        (root / "src" / "bss.c").write_text(
            "char* __cdecl g_lookup(void);\nchar* g_entity_type_table;\n", encoding="utf-8"
        )
        (root / "src" / "asm.c").write_text(
            "char* __cdecl g_lookup(void)\n{\n\t__asm {\n\t\tmov eax, g_entity_type_table\n\t}\n}\n",
            encoding="utf-8",
        )
        result = _run(
            root, monkeypatch, "g_entity_type_table", "lpGebaeudePROT", "--data", "--all-modules"
        )
        assert result.exit_code == 0, result.output
        assert "mov eax, lpGebaeudePROT" in _text(root, "asm.c")

    def test_field_resolution_through_msvc_and_initializers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        (root / "src" / "slots.c").write_text(
            '#include "game.h"\n'
            "#define SPARE g_spare.entityId\n"
            "extern PlayerSlot g_spare;\n"
            "OfficeSlot g_first = { .type = 1, .entityId = 2 };\n"
            "int __cdecl slot_id(OfficeSlot* slot)\n{\n"
            "\t__asm { mov eax, slot }\n"
            "\treturn slot->entityId + offsetof(OfficeSlot, entityId) + SPARE;\n}\n",
            encoding="utf-8",
        )
        result = _run(root, monkeypatch, "OfficeSlot.entityId", "mplayerid", "--field")
        assert result.exit_code == 0, result.output
        slots = _text(root, "slots.c")
        assert "#define SPARE g_spare.entityId" in slots
        assert "{ .type = 1, .mplayerid = 2 }" in slots
        assert "slot->mplayerid + offsetof(OfficeSlot, mplayerid) + SPARE" in slots


class TestStaticAndRollback:
    def test_static_definition_renames_only_its_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        (root / "src" / "a.c").write_text(
            "static int helper(void) { return 1; }\nint a(void) { return helper(); }\n",
            encoding="utf-8",
        )
        (root / "src" / "b.c").write_text(
            "static int helper(void) { return 2; }\nint b(void) { return helper(); }\n",
            encoding="utf-8",
        )
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            root,
            {
                ("SERVER", 0x10005000): {
                    "file": "src/a.c",
                    "name": "helper",
                    "symbol": "_helper",
                    "kind": "FUNCTION",
                }
            },
        )
        result = _run(root, monkeypatch, "SERVER.0x10005000", "a_helper")
        assert result.exit_code == 0, result.output
        assert "return a_helper();" in _text(root, "a.c")
        assert "helper" in _text(root, "b.c") and "a_helper" not in _text(root, "b.c")

    def test_failed_write_restores_sources_and_keeps_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.coordinated import CoordinatedStage

        root = _project(tmp_path)
        before = _snapshot(root)
        publish = CoordinatedStage.publish

        def write(
            self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
        ) -> None:
            if path.name == "server.c" and b"lb_ExPlayerReadyStatus" in content:
                raise PermissionError(13, "read-only")
            publish(self, path, content, mode=mode)

        monkeypatch.setattr(CoordinatedStage, "publish", write)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_ExPlayerReadyStatus")
        assert result.exit_code != 0
        assert "transaction failed" in result.output
        assert {
            p: raw for p, raw in _snapshot(root).items() if p.suffix != ".lock" or p in before
        } == before


class TestSelectedFunctionAliases:
    def test_reference_binding_rejects_a_disabled_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        destination = root / "src" / "command" / "lobby.c"
        destination.write_text("#if 0\n" + destination.read_text() + "#endif\n")
        (root / "src" / "caller.c").write_text("void use(void) { fcn_pending(1); }\n")
        before = _snapshot(root)
        result = _run(root, monkeypatch, "fcn_pending", "SERVER.0x10002000", "--dry-run")
        assert result.exit_code == 2, result.output
        assert "one external function definition" in result.output
        assert _snapshot(root) == before

    @pytest.mark.parametrize(
        ("prefix", "suffix", "allowed"),
        [
            ("#if 0\n", "#endif\n", True),
            ("#if 0\n#if UNKNOWN\n", "#endif\n#endif\n", True),
            ("#if UNKNOWN\n#elif 0\n", "#endif\n", True),
            ("#if UNKNOWN\n", "#endif\n", False),
            ("#if 0\n#else\n", "#endif\n", False),
            ("#if 0\n#elif 1\n", "#endif\n", False),
        ],
        ids=["disabled", "nested-disabled", "disabled-elif", "unknown", "live-else", "live-elif"],
    )
    def test_reference_binding_ignores_only_proven_disabled_destination_copies(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        prefix: str,
        suffix: str,
        allowed: bool,
    ) -> None:
        root = _project(tmp_path)
        copy = root / "src" / "copy.c"
        copy.write_text(prefix + "void lb_SendLobbyConfig(int player) {}\n" + suffix)
        caller = root / "src" / "caller.c"
        caller.write_text("void fcn_pending(int);\nvoid use(void) { fcn_pending(1); }\n")
        before = _snapshot(root)
        rows = (root / "rebrew-functions.toml").read_bytes()
        preview = _run(root, monkeypatch, "fcn_pending", "SERVER.0x10002000", "--dry-run", "--json")
        assert _snapshot(root) == before
        if not allowed:
            assert preview.exit_code == 2, preview.output
            assert "one external function definition" in preview.output
            return
        assert preview.exit_code == 0, preview.output
        result = _run(root, monkeypatch, "fcn_pending", "SERVER.0x10002000")
        assert result.exit_code == 0, result.output
        assert caller.read_text() == (
            "void lb_SendLobbyConfig(int);\nvoid use(void) { lb_SendLobbyConfig(1); }\n"
        )
        assert copy.read_text() == prefix + "void lb_SendLobbyConfig(int player) {}\n" + suffix
        assert (root / "rebrew-functions.toml").read_bytes() == rows

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_source_can_catch_up_with_its_already_renamed_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool
    ) -> None:
        """Restored legacy C can still bind the same identity's canonical name."""
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        source = root / "src" / "command" / "lobby.c"
        source.write_text(source.read_text())
        rows = load_metadata(root)
        rows[("SERVER", 0x10002000)].update(name="lb_Ready", symbol="_lb_Ready")
        save_metadata(root, rows)
        before = _snapshot(root)
        args = ["lb_SendLobbyConfig", "lb_Ready", "--json"]
        if dry_run:
            args.append("--dry-run")
        result = _run(root, monkeypatch, *args)
        assert result.exit_code == 0, result.output
        assert _row(_functions(root), "SERVER", 0x10002000)["name"] == "lb_Ready"
        if dry_run:
            assert _snapshot(root) == before
        else:
            assert "void lb_Ready(int player)" in source.read_text()
            assert "lb_Ready(1);" in _text(root, "server.c")

    @pytest.mark.parametrize("store", ["function", "data"])
    def test_already_renamed_row_does_not_hide_a_different_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store: str
    ) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        source = root / "src" / "command" / "lobby.c"
        source.write_text(source.read_text())
        rows = load_metadata(root)
        rows[("SERVER", 0x10002000)].update(name="lb_Ready", symbol="_lb_Ready")
        if store == "function":
            rows[("SERVER", 0x10006000)] = {"name": "lb_Ready", "symbol": "_lb_Ready"}
        else:
            set_data_field(root, 0x10002000, "name", "lb_Ready", "SERVER")
        save_metadata(root, rows)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "lb_SendLobbyConfig", "lb_Ready", "--json")
        assert result.exit_code == 2, result.output
        assert "duplicate symbol" in result.output
        assert _snapshot(root) == before

    @pytest.mark.parametrize("selector", ["SERVER.0x10002000", "lb_SendLobbyConfig"])
    @pytest.mark.parametrize("dry_run", [False, True])
    def test_library_alias_of_selected_definition_is_not_a_collision(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selector: str, dry_run: bool
    ) -> None:
        """A header identification and compiled body describe one native function."""
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = _project(tmp_path)
        (root / "src" / "library_crt.h").write_text("// library alias inventory\n")
        rows = load_metadata(root)
        rows[("SERVER", 0x10002000)]["kind"] = "LIBRARY"
        save_metadata(root, rows)
        before = _snapshot(root)
        args = [selector, "lb_Ready", "--json"]
        if dry_run:
            args.append("--dry-run")
        result = _run(root, monkeypatch, *args)
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert any(r["new"].get("name") == "lb_Ready" for r in payload["rows"])
        if dry_run:
            assert _snapshot(root) == before
        else:
            assert "void lb_Ready(int player)" in _text(root, "command/lobby.c")
            assert "lb_Ready(1);" in _text(root, "server.c")
            row = _row(_functions(root), "SERVER", 0x10002000)
            assert (row["name"], row["symbol"], row["kind"]) == (
                "lb_Ready",
                "_lb_Ready",
                "LIBRARY",
            )

    def test_explicit_identity_still_rejects_another_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        before = _snapshot(root)
        result = _run(root, monkeypatch, "SERVER.0x10002000", "gm_InitEntitySlots", "--json")
        assert result.exit_code == 2, result.output
        assert "duplicate symbol" in result.output
        assert _snapshot(root) == before


class TestReviewedReferenceOwnership:
    @pytest.mark.parametrize("changed", ["definition", "source", "metadata"])
    def test_shared_definition_digest_guards_without_reference_selections(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: str
    ) -> None:
        root = _project(tmp_path)
        args = ("GOLDTL.0x00401100", "gm_RenamedClientOnly", "--shared-definition", "--json")
        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        digest = cli_payload(preview)["input_digest"]
        if changed == "metadata":
            from rebrew.metadata.functions import update_field

            update_field(root, 0x401100, "note", "concurrent edit", module="GOLDTL")
        else:
            source = root / ("src/game/spiel.c" if changed == "definition" else "src/server.c")
            source.write_text(source.read_text() + "/* concurrent edit */\n")
        before = _snapshot(root)
        applied = _run(root, monkeypatch, *args, "--expected-digest", digest)
        assert applied.exit_code == 2 and "changed" in applied.output
        assert _snapshot(root) == before

    def test_same_name_file_move_accepts_digest_without_reference_owner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        body = "int solo(int a)\n{\n    return a;\n}\n"
        caller = "int solo(int a);\nint use(void) { return solo(1); }\n"
        write_source(root / "src/solo.c", body, encoding="utf-8")
        write_source(root / "src/use.c", caller, encoding="utf-8")
        for module, va in (("GOLDTL", 0x406000), ("GOLD", 0x506000)):
            record_function_identity(
                root,
                module=module,
                va=va,
                file="src/solo.c",
                name="solo",
                symbol="_solo",
                kind="FUNCTION",
            )
        args = (
            "GOLDTL.0x00406000",
            "solo",
            "--shared-definition",
            "--file",
            "placed.c",
            "--json",
        )
        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        payload = cli_payload(preview)
        assert len(payload["input_digest"]) == 64
        assert payload["input_hashes"]
        assert payload["move"][1].endswith("placed.c")
        assert {row["module"] for row in payload["rows"]} == {"GOLD", "GOLDTL"}
        assert {row["new"]["file"] for row in payload["rows"]} == {"src/placed.c"}
        assert {row["new"]["name"] for row in payload["rows"]} == {"solo"}
        applied = _run(root, monkeypatch, *args, "--expected-digest", payload["input_digest"])
        assert applied.exit_code == 0, applied.output
        assert not (root / "src/solo.c").exists()
        assert (root / "src/placed.c").read_text(encoding="utf-8") == body
        assert (root / "src/use.c").read_text(encoding="utf-8") == caller
        rows = _functions(root)
        assert _row(rows, "GOLDTL", 0x406000)["file"] == "src/placed.c"
        assert _row(rows, "GOLD", 0x506000)["file"] == "src/placed.c"
        assert _row(rows, "GOLDTL", 0x406000)["symbol"] == "_solo"
        assert _row(rows, "GOLD", 0x506000)["symbol"] == "_solo"

    @pytest.mark.parametrize("failure", ["none", "no-inventory", "active", "stale-inventory"])
    def test_pending_owner_requires_reviewed_retired_inventory_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
    ) -> None:
        import json

        from rebrew.metadata.binding_history import change_source_binding
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        shared = root / "src/shared.c"
        shared.write_text(
            "void cm_ExCreateCitizen(void);\nvoid use_shared(void) { cm_ExCreateCitizen(); }\n"
        )
        candidate = root / "src/retired.c"
        candidate.write_text("void retired(void) {}\n")
        for module, va in (("GOLDTL", 0x404000), ("GOLD", 0x504000)):
            record_function_identity(
                root,
                module=module,
                va=va,
                file="src/shared.c",
                name="use_shared",
                symbol="_use_shared",
                kind="FUNCTION",
            )
        record_function_identity(
            root,
            module="GOLD",
            va=0x505000,
            file="src/retired.c",
            name="retired",
            symbol="_retired",
            kind="FUNCTION",
        )
        if failure != "active":
            change_source_binding(root, "GOLD", 0x505000, reason="reviewed retirement")
        inventory = root / "src/function_structure.json"
        inventory.write_text(json.dumps([{"va": 0x505000, "size": 10, "name": "retired"}]))
        if failure == "no-inventory":
            inventory.write_text("[]")
        args = (
            "GOLDTL.0x00402000",
            "ProcessActiveContexts",
            "--shared-definition",
            "--reference-owner",
            "src/shared.c=GOLDTL.0x00402000",
            "--pending-owner",
            "src/shared.c=GOLD.0x00505000",
            "--json",
        )
        before = _snapshot(root)
        preview = _run(root, monkeypatch, *args, "--dry-run")
        if failure in {"active", "no-inventory"}:
            assert preview.exit_code == 2, preview.output
            assert _snapshot(root) == before
            return
        assert preview.exit_code == 0, preview.output
        report = cli_payload(preview)
        assert report["pending_owners"] == [{"file": "src/shared.c", "identity": "GOLD.0x00505000"}]
        assert "prospective" in " ".join(report["notes"])
        if failure == "stale-inventory":
            inventory.write_text("[]")
        applied = _run(root, monkeypatch, *args, "--expected-digest", report["input_digest"])
        if failure == "stale-inventory":
            assert applied.exit_code == 2
            assert "cm_ExCreateCitizen" in shared.read_text()
        else:
            assert applied.exit_code == 0, applied.output
            assert "ProcessActiveContexts" in shared.read_text()

    def test_preserved_reference_requires_digest_and_reports_no_owner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        header = root / "src/common.h"
        header.write_text("void cm_ExCreateCitizen(void);\n")
        args = (
            "GOLDTL.0x00402000",
            "ProcessActiveContexts",
            "--shared-definition",
            "--preserve-reference",
            "src/common.h",
            "--json",
        )
        before = _snapshot(root)
        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        report = cli_payload(preview)
        assert report["preserved_references"] == ["src/common.h"]
        assert report["reference_owners"] == []
        assert _run(root, monkeypatch, *args).exit_code == 2
        assert _snapshot(root) == before
        applied = _run(root, monkeypatch, *args, "--expected-digest", report["input_digest"])
        assert applied.exit_code == 0, applied.output
        assert header.read_text() == "void cm_ExCreateCitizen(void);\n"

    @pytest.mark.parametrize(
        "option",
        [
            "/INCLUDE:_cm_ExCreateCitizen",
            "/EXPORT:Public=_cm_ExCreateCitizen",
            "/ALTERNATENAME:Alias=_cm_ExCreateCitizen",
        ],
    )
    def test_ambiguous_native_linker_symbol_is_not_guessed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        option: str,
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        root = _project(tmp_path)
        record_function_identity(
            root,
            module="GOLDTL",
            va=0x403000,
            file="src/command.c",
            name="cm_ExCreateCitizen",
            symbol="_cm_ExCreateCitizen",
            kind="FUNCTION",
        )
        (root / "src/common.h").write_text("void cm_ExCreateCitizen(void);\n")
        _response(root, "tl.exe", option + "\n")
        before = _snapshot(root)
        result = _run(
            root,
            monkeypatch,
            "GOLDTL.0x00402000",
            "ProcessActiveContexts",
            "--shared-definition",
            "--reference-owner",
            "src/common.h=SERVER.0x10004000",
            "--dry-run",
            "--json",
        )
        assert result.exit_code == 2 and "ambiguous linker reference" in result.output
        assert _snapshot(root) == before

    @pytest.mark.parametrize(
        "owner",
        ["src/common.h=bad", "src/common.h=SERVER.0x10003000", "src/missing.h=SERVER.0x10004000"],
    )
    def test_invalid_owner_has_no_side_effects(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        owner: str,
    ) -> None:
        root = _project(tmp_path)
        (root / "src/common.h").write_text("void cm_ExCreateCitizen(void);\n")
        before = _snapshot(root)
        result = _run(
            root,
            monkeypatch,
            "GOLDTL.0x00402000",
            "ProcessActiveContexts",
            "--shared-definition",
            "--reference-owner",
            owner,
            "--dry-run",
            "--json",
        )
        assert result.exit_code == 2, result.output
        assert _snapshot(root) == before

    @pytest.mark.parametrize("stale", ["none", "header", "other-binary"])
    def test_preview_digest_guards_retained_common_header(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        stale: str,
    ) -> None:
        root = _project(tmp_path)
        header = root / "src/common.h"
        header.write_text("void cm_ExCreateCitizen(void);\n")
        args = (
            "GOLDTL.0x00402000",
            "ProcessActiveContexts",
            "--shared-definition",
            "--reference-owner",
            "src/common.h=SERVER.0x10004000",
            "--json",
        )
        before = _snapshot(root)
        preview = _run(root, monkeypatch, *args, "--dry-run")
        assert preview.exit_code == 0, preview.output
        report = cli_payload(preview)
        assert report["reference_owners"] == [
            {"file": "src/common.h", "owner": "SERVER.0x10004000"}
        ]
        assert _snapshot(root) == before
        unguarded = _run(root, monkeypatch, *args)
        assert unguarded.exit_code == 2 and _snapshot(root) == before
        if stale != "none":
            changed = header if stale == "header" else root / "gold.exe"
            changed.write_bytes(changed.read_bytes() + b"/* concurrent edit */\n")
        current = _snapshot(root)
        applied = _run(root, monkeypatch, *args, "--expected-digest", report["input_digest"])
        if stale != "none":
            assert applied.exit_code == 2 and "changed" in applied.output
            assert _snapshot(root) == current
        else:
            assert applied.exit_code == 0, applied.output
            assert "ProcessActiveContexts" in _text(root, "GOLDTL.citizen.c")
            assert header.read_text() == "void cm_ExCreateCitizen(void);\n"
            assert _text(root, "command.c") == _COMMAND_C


def test_plan_input_hashes_come_in_one_order_in_every_process(tmp_path: Path) -> None:
    """A rename plan's input_hashes listed the context inputs in a set's order, which differs per process."""
    script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "from cli_json import cli_payload\n"
        "from click.testing import CliRunner\n"
        "from test_rename_targets import _project, _umbrella\n"
        "base = Path(sys.stdin.read()) / os.environ['PYTHONHASHSEED']\n"
        "base = base / 'case'\n"
        "base.mkdir(parents=True)\n"
        "root = _project(base)\n"
        "os.chdir(root)\n"
        "args = ['source', 'rename', 'GOLDTL.0x00401100', 'gm_RenamedClientOnly',\n"
        "        '--shared-definition', '--json', '--dry-run']\n"
        "payload = cli_payload(CliRunner().invoke(_umbrella(), args))\n"
        "print([Path(p).resolve().relative_to(root.resolve()).as_posix()\n"
        "       for p in payload['input_hashes']])\n"
    )
    outputs = outputs_under_hash_seeds(script, str(tmp_path))
    assert "rebrew-functions.toml" in outputs[0]
    assert set(outputs) == {outputs[0]}
