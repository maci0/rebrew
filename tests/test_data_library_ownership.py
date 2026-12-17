"""Linked library data owners need symbol and selected-member evidence."""

import struct
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from bin_util import make_coff_obj, make_lib_archive, make_pe
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.data.ownership import enrich_library_owners, parse_link_map
from rebrew.data.scan import GlobalEntry, ScanResult


def _cfg(root: Path, **kwargs: object) -> SimpleNamespace:
    return SimpleNamespace(root=root, arch="x86_32", compiler_profile="msvc-6.0", **kwargs)


def _common_object(name: str, size: int) -> bytes:
    obj = bytearray(make_coff_obj(b"", func_symbol=name))
    offset = struct.unpack_from("<I", obj, 8)[0]
    struct.pack_into("<IhH", obj, offset + 8, size, 0, 0)
    return bytes(obj)


def test_map_distinguishes_archives_common_objects_functions_and_imports() -> None:
    rows = parse_link_map(
        " 0003:00000000 ___argc 117663d4 LIBCMT:crt0dat.obj\n"
        " 0003:00000004 _g 117663d8 <common>\n"
        " 0003:00000008 _source 117663dc C:\\game\\source.obj\n"
        " 0001:00000000 _init 10001000 f C:\\SDK\\CRT.lib:heap.obj\n"
        " 0002:00000000 __imp__GetVersion@0 10024000 KERNEL32:KERNEL32.dll\n"
        " 0001:00000004 _import 10001004 f i KERNEL32:KERNEL32.dll\n"
    )
    assert [(r.name, r.library, r.member, r.common, r.is_function) for r in rows] == [
        ("___argc", "LIBCMT", "crt0dat.obj", False, False),
        ("_g", "", "", True, False),
        ("_source", "", "", False, False),
        ("_init", "CRT.lib", "heap.obj", False, True),
    ]


def test_map_resolves_each_symbol_section_from_the_segment_table() -> None:
    rows = parse_link_map(
        " 0002:00000000 000001a0H .idata$5                DATA\r\n"
        " 0002:000001a0 00002468H .rdata                  DATA\r\n"
        " 0003:00000000 00000004H .CRT$XCA                DATA\r\n"
        " 0003:00000030 0000d5dcH .data                   DATA\r\n"
        " 0003:0000d610 01732f8cH .bss                    DATA\r\n"
        " 0002:00000200 __real@4@4008fa00000000000000 10025200 a.c.obj\r\n"
        " 0003:00000030 _g 10027030 a.c.obj\r\n"
        " 0003:0000d610 _b 10034610 a.c.obj\r\n"
        " 0004:00000000 _orphan 10040000 a.c.obj\r\n"
    )
    assert [(r.name, r.section, r.object) for r in rows] == [
        ("__real@4@4008fa00000000000000", ".rdata", "a.c.obj"),
        ("_g", ".data", "a.c.obj"),
        ("_b", ".bss", "a.c.obj"),
        ("_orphan", "", "a.c.obj"),
    ]


def test_map_keeps_flags_and_paths_with_wide_columns() -> None:
    line = " 0001:00000000 _init 10001000 f f" + " " * 256 + "C:\\My SDK\\CRT.lib:heap.obj  "
    [row] = parse_link_map(line)
    assert (row.name, row.library, row.member, row.is_function) == (
        "_init",
        "CRT.lib",
        "heap.obj",
        True,
    )


def test_map_matches_symbol_name_even_if_reference_va_drifted(tmp_path: Path) -> None:
    link_map = tmp_path / "server.map"
    link_map.write_text(" 0003:00000000 ___argc 117663d4 LIBCMT:crt0dat.obj\n")
    entry = GlobalEntry("__argc", va=0x100354C4, declared_in=["crt_globals.h"])
    scan = ScanResult(globals={entry.name: entry})
    cfg = _cfg(tmp_path, raw_link=tmp_path / "server.dll", external_libs={})
    enrich_library_owners(scan, cfg)
    assert entry.defined_in == []
    owner = entry.library_owners[0]
    assert (owner["library"], owner["member"], owner["symbol"]) == (
        "LIBCMT",
        "crt0dat.obj",
        "___argc",
    )
    assert owner["linked_va"] == "0x117663d4"
    assert owner["evidence"] == "link-map"
    assert len(owner["map_hash"]) == 64
    assert scan.to_dict()["summary"]["library_owned"] == 1


def test_library_keys_are_normalized_once_per_spelling_per_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.data import ownership as data_ownership

    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0003:00000000 _a 10000000 CRT.lib:one.obj\n"
        " 0003:00000004 _b 10000004 CRT.lib:two.obj\n"
        " 0003:00000008 _c 10000008 crt.LIB:three.obj\n"
    )
    original = data_ownership.library_key
    calls = []

    def key(name: str) -> str:
        calls.append(name)
        return original(name)

    monkeypatch.setattr(data_ownership, "library_key", key)
    monkeypatch.setattr(data_ownership, "cached_data_archives", lambda cfg: {})
    cfg = _cfg(tmp_path)
    for _ in range(2):
        scan = ScanResult(globals={name: GlobalEntry(name) for name in ("a", "b", "c")})
        enrich_library_owners(scan, cfg, link_map)
        assert [scan.globals[name].library_owners[0]["library"] for name in ("a", "b", "c")] == [
            "CRT.lib",
            "CRT.lib",
            "crt.LIB",
        ]
    assert calls == ["CRT.lib", "crt.LIB"] * 2


def test_cached_parse_link_map_reuses_parse_until_stat_changes(tmp_path: Path) -> None:
    import os
    import time

    from rebrew.data.ownership import cached_parse_link_map, clear_link_map_cache

    link_map = tmp_path / "server.map"
    link_map.write_text(" 0003:00000000 _a 10000000 CRT.lib:one.obj\n")
    # Age the map out of the racily-clean window so the memo may publish.
    aged = time.time() - 10
    os.utime(link_map, (aged, aged))
    clear_link_map_cache()
    rows1, hash1 = cached_parse_link_map(link_map)
    rows2, hash2 = cached_parse_link_map(link_map)
    assert rows1 is rows2
    assert hash1 == hash2
    assert [row.name for row in rows1] == ["_a"]
    # A rewrite (new size/ctime/inode class) misses and re-parses.
    link_map.write_text(
        " 0003:00000000 _a 10000000 CRT.lib:one.obj\n 0003:00000004 _b 10000004 CRT.lib:two.obj\n"
    )
    rows3, hash3 = cached_parse_link_map(link_map)
    assert [row.name for row in rows3] == ["_a", "_b"]
    assert hash3 != hash1


def test_library_key_unifies_nfd_and_sharp_s_spellings() -> None:
    from rebrew.data.ownership import library_key

    assert library_key("cafe\u0301.lib") == library_key("CAFÉ.LIB")
    assert library_key("straße.lib") == library_key("STRASSE.LIB")


def test_library_key_collision_keeps_last_map_spelling_for_common_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.data import ownership as data_ownership

    archive = tmp_path / "crt.lib"
    archive.write_bytes(b"archive")
    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0001:00000000 _one 10000000 f CRT.lib:one.obj\n"
        " 0001:00000004 _two 10000004 f crt.LIB:two.obj\n"
        " 0003:00000008 _g 10000008 <common>\n"
    )
    monkeypatch.setattr(data_ownership, "cached_data_archives", lambda cfg: {"crt": archive})

    def definitions(path, members, names, explicit):
        assert members == {"one.obj", "two.obj"}
        return {"_g": ["one.obj"]}

    monkeypatch.setattr(data_ownership, "_common_definitions", definitions)
    entry = GlobalEntry("g")
    enrich_library_owners(ScanResult(globals={"g": entry}), _cfg(tmp_path), link_map)
    assert entry.library_owners[0]["library"] == "crt.LIB"
    assert entry.library_owners[0]["member"] == "one.obj"


def test_no_prefix_header_or_va_guessing(tmp_path: Path) -> None:
    link_map = tmp_path / "server.map"
    link_map.write_text(" 0003:00000000 ___argc 100354c4 LIBCMT:crt0dat.obj\n")
    entry = GlobalEntry("g_crt_argc", va=0x100354C4, declared_in=["crt_globals.h"])
    scan = ScanResult(globals={entry.name: entry})
    enrich_library_owners(scan, _cfg(tmp_path), link_map)
    assert entry.library_owners == []


def test_common_owner_requires_a_selected_defining_member(tmp_path: Path) -> None:
    archive = tmp_path / "crt.lib"
    archive.write_bytes(
        make_lib_archive(
            [
                ("heap.obj", _common_object("_g", 4)),
                ("unused.obj", _common_object("_g", 4)),
                ("reader.obj", _common_object("_g", 0)),
            ]
        )
    )
    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0001:00000000 _heap_init 10001000 f CRT:heap.obj\n"
        " 0001:00000020 _read 10001020 f CRT:reader.obj\n"
        " 0003:00000000 _g 117663d4 <common>\n"
    )
    entry = GlobalEntry("g")
    scan = ScanResult(globals={"g": entry})
    cfg = _cfg(tmp_path, external_libs={"CRT": "./crt.lib"})
    enrich_library_owners(scan, cfg, link_map)
    owner = entry.library_owners[0]
    assert (owner["library"], owner["member"]) == ("CRT", "heap.obj")
    assert owner["evidence"] == "link-map+archive"
    assert len(owner["archive_hash"]) == 64
    # Selecting a second defining member makes COMMON attribution ambiguous.
    link_map.write_text(link_map.read_text() + " 0001:00000040 _other 10001040 f CRT:unused.obj\n")
    enrich_library_owners(scan, cfg, link_map)
    assert entry.library_owners == []


def test_map_source_or_function_never_becomes_a_library_data_owner(tmp_path: Path) -> None:
    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0003:00000000 _g 100354c4 local.obj\n 0001:00000000 _fn 10001000 f CRT:code.obj\n"
    )
    scan = ScanResult(
        globals={"g": GlobalEntry("g", defined_in=["local.c"]), "fn": GlobalEntry("fn")}
    )
    enrich_library_owners(scan, _cfg(tmp_path), link_map)
    assert scan.globals["g"].defined_in == ["local.c"]
    assert all(not g.library_owners for g in scan.globals.values())


def test_missing_auto_map_is_optional_explicit_missing_map_errors(tmp_path: Path) -> None:
    scan = ScanResult(globals={"g": GlobalEntry("g")})
    cfg = _cfg(tmp_path, raw_link=tmp_path / "missing.dll")
    enrich_library_owners(scan, cfg)
    assert scan.globals["g"].library_owners == []
    with pytest.raises(FileNotFoundError):
        enrich_library_owners(scan, cfg, tmp_path / "missing.map")


def test_data_cli_exposes_explicit_library_owners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    import rebrew.data.cli as cli

    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "crt.h",
        "/* ADDRESS: SERVER 0x100354c4 */\nextern int __argc;\n",
        metadata_fields={"SERVER.0x100354c4": {"kind": "GLOBAL"}},
        metadata_dir=tmp_path,
    )
    link_map = tmp_path / "server.map"
    link_map.write_text(" 0003:00000000 ___argc 117663d4 LIBCMT:crt0dat.obj\n")
    cfg = _cfg(
        tmp_path,
        reversed_dir=src,
        target_binary=tmp_path / "missing.dll",
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
        external_libs={},
        target_name="SERVER",
        all_targets=["SERVER"],
    )
    monkeypatch.setattr(cli, "require_config", lambda **kwargs: cfg)
    result = CliRunner().invoke(cli.app, ["list", "--link-map", str(link_map), "--json"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert payload["globals"]["__argc"]["library_owners"][0]["member"] == "crt0dat.obj"
    assert payload["summary"]["library_owned"] == 1


def test_stock_cache_case_matches_the_stock_lib_cli(tmp_path: Path) -> None:
    from rebrew.library.match import stock_lib_cache

    cache = stock_lib_cache(tmp_path, "CRT.LIB", "msvc-6.0")
    cache.parent.mkdir(parents=True)
    cache.write_bytes(make_lib_archive([("heap.obj", _common_object("_g", 4))]))
    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0001:00000000 _init 10001000 f CRT:heap.obj\n 0003:00000000 _g 117663d4 <common>\n"
    )
    scan = ScanResult(globals={"g": GlobalEntry("g")})
    enrich_library_owners(scan, _cfg(tmp_path, external_libs={"CRT": "CRT.lib"}), link_map)
    assert scan.globals["g"].library_owners[0]["member"] == "heap.obj"


def test_colliding_map_symbols_do_not_choose_a_library(tmp_path: Path) -> None:
    link_map = tmp_path / "server.map"
    link_map.write_text(
        " 0003:00000000 _g 117663d4 CRT:first.obj\n 0003:00000004 _g 117663d8 CRT:second.obj\n"
    )
    scan = ScanResult(globals={"g": GlobalEntry("g")})
    enrich_library_owners(scan, _cfg(tmp_path), link_map)
    assert scan.globals["g"].library_owners == []


def test_removed_auto_map_clears_derived_library_owners(tmp_path: Path) -> None:
    link_map = tmp_path / "server.map"
    link_map.write_text(" 0003:00000000 _g 117663d4 CRT:first.obj\n")
    scan = ScanResult(globals={"g": GlobalEntry("g")})
    cfg = _cfg(tmp_path, raw_link=tmp_path / "server.dll")
    enrich_library_owners(scan, cfg)
    assert scan.globals["g"].library_owners
    link_map.unlink()
    enrich_library_owners(scan, cfg)
    assert scan.globals["g"].library_owners == []


def test_backing_owners_resolve_chains_without_inventing_cycle_owners(tmp_path: Path) -> None:
    scan = ScanResult(
        globals={
            "root": GlobalEntry("root", defined_in=["root.c"]),
            "field": GlobalEntry("field", backing="root", storage_kind="alias"),
            "view": GlobalEntry("view", backing="field", storage_kind="alias"),
            "cycle_a": GlobalEntry("cycle_a", backing="cycle_b"),
            "cycle_b": GlobalEntry("cycle_b", backing="cycle_a"),
        }
    )
    enrich_library_owners(scan, _cfg(tmp_path))
    assert scan.globals["field"].defined_in == []
    assert scan.globals["field"].generated_owners == ["root.c (via root)"]
    assert scan.globals["view"].generated_owners
    assert not scan.globals["cycle_a"].generated_owners
    assert not scan.globals["cycle_b"].generated_owners


def test_backing_owners_resolve_a_chain_deeper_than_the_recursion_limit(tmp_path: Path) -> None:
    """Each link of the chain was one recursive call, so a deep chain raised RecursionError."""
    import sys

    depth = sys.getrecursionlimit() + 10
    # The deepest alias comes first, so resolving it walks the whole chain at once.
    globals_map = {
        f"g{i}": GlobalEntry(f"g{i}", backing=f"g{i - 1}", storage_kind="alias")
        for i in range(depth, 0, -1)
    }
    globals_map["g0"] = GlobalEntry("g0", defined_in=["root.c"])
    scan = ScanResult(globals=globals_map)
    enrich_library_owners(scan, _cfg(tmp_path))
    assert scan.globals["g1"].generated_owners == ["root.c (via g0)"]
    [deepest] = scan.globals[f"g{depth}"].generated_owners
    assert deepest.startswith("root.c (via g0) (via g1)")
    assert deepest.endswith(f"(via g{depth - 1})")


def test_explicit_native_label_does_not_depend_on_reference_va(tmp_path: Path) -> None:
    link_map = tmp_path / "game.map"
    link_map.write_text(" 0003:00000000 __iob 20003000 CRT:file.obj\n")
    entry = GlobalEntry(
        "historical_streams", va=0x10001000, link_symbol="__iob", storage_kind="alias"
    )
    enrich_library_owners(ScanResult(globals={entry.name: entry}), _cfg(tmp_path), link_map)
    assert entry.library_owners[0]["symbol"] == "__iob"
    assert entry.library_owners[0]["member"] == "file.obj"


@pytest.mark.parametrize("replace_archive", [False, True])
def test_unmapped_explicit_archive_symbol_needs_selected_unique_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_archive: bool
) -> None:
    import hashlib

    from rebrew.data import ownership as data_ownership

    archive = tmp_path / "crt.lib"
    original = make_lib_archive([("runtime.obj", _common_object("_private", 4))])
    archive.write_bytes(original)
    if replace_archive:
        parse = data_ownership._common_definitions

        def replace_after_parse(*args, **kwargs):
            definitions = parse(*args, **kwargs)
            replacement = archive.with_suffix(".new")
            replacement.write_bytes(
                make_lib_archive([("runtime.obj", _common_object("_other", 4))])
            )
            replacement.replace(archive)
            return definitions

        monkeypatch.setattr(data_ownership, "_common_definitions", replace_after_parse)
    link_map = tmp_path / "game.map"
    link_map.write_text(" 0001:00000000 _init 10001000 f CRT:runtime.obj\n")
    entry = GlobalEntry("historical_name", link_symbol="_private")
    cfg = _cfg(tmp_path, external_libs={"CRT": "./crt.lib"})
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg, link_map)
    assert entry.library_owners[0]["evidence"] == "link-map+archive-symbol"
    assert entry.library_owners[0]["archive_hash"] == hashlib.sha256(original).hexdigest()
    assert "linked_va" not in entry.library_owners[0]
    link_map.write_text("")
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg, link_map)
    assert not entry.library_owners


def test_external_compilation_source_can_own_data(tmp_path: Path) -> None:
    import json

    source = tmp_path / "vendor" / "crc.c"
    source.parent.mkdir()
    source.write_text("static unsigned int crc_table[256];\n")
    build = tmp_path / "build"
    build.mkdir()
    link_map = build / "game.map"
    link_map.write_text(" 0003:00000000 _crc_table 20003000 crc.c.obj\n")
    (build / "compile_commands.json").write_text(json.dumps([{"file": str(source)}]))
    entry = GlobalEntry("crc_table")
    cfg = _cfg(tmp_path, reversed_dir=tmp_path / "src")
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg, link_map)
    assert entry.defined_in == ["../vendor/crc.c"]
    assert not entry.library_owners


@pytest.mark.parametrize("where", ["outside", "fifo"])
def test_compilation_source_outside_the_project_or_not_a_file_is_not_read(
    tmp_path: Path, where: str
) -> None:
    """Compile-database entries naming a file outside the project or a FIFO in it are not opened (D-engines10-1801)."""

    import json
    import os

    root = tmp_path / "project"
    build = root / "build"
    build.mkdir(parents=True)
    if where == "outside":
        source = tmp_path / "other-project" / "secret.c"
        source.parent.mkdir()
        source.write_text("int g_x = 5;\n")
    else:
        source = root / "src" / "secret.c"
        source.parent.mkdir()
        os.mkfifo(source)
    link_map = build / "game.map"
    link_map.write_text(" 0003:00000000 _g_x 20003000 secret.c.obj\n")
    (build / "compile_commands.json").write_text(json.dumps([{"file": str(source)}]))
    entry = GlobalEntry("g_x")
    cfg = _cfg(root, reversed_dir=root / "src")
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg, link_map)
    assert entry.defined_in == []


def test_import_slot_is_linker_owned_without_a_link_map(tmp_path: Path) -> None:
    from rebrew.formats.import_table import parse_imports

    binary = tmp_path / "game.dll"
    binary.write_bytes(make_pe(b"\xc3", imports=[("KERNEL32.dll", ["GetVersion"])]))
    (slot,) = [record["iat_va"] for record in parse_imports(binary)]
    entry = GlobalEntry("__imp_GetVersion", va=slot)
    cfg = _cfg(tmp_path, target_binary=binary)
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg)
    assert entry.storage_kind == "import"
    assert entry.generated_owners == ["linker:KERNEL32.dll!GetVersion"]
    assert not entry.library_owners


def test_ordinal_import_slot_keeps_the_ordinal_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.formats.import_table as import_table

    binary = tmp_path / "game.dll"
    binary.write_bytes(b"MZ")
    record = {"dll": "MFC42.DLL", "name": "ordinal_6467", "iat_va": 0x402000}
    monkeypatch.setattr(
        import_table,
        "read_imports",
        lambda _path: [{**record, "ordinal": 6467, "hint_name_rva": None}],
    )
    entry = GlobalEntry("__imp_ord6467", va=0x402000)
    enrich_library_owners(
        ScanResult(globals={entry.name: entry}), _cfg(tmp_path, target_binary=binary)
    )
    assert entry.generated_owners == ["linker:MFC42.DLL!#6467"]


@pytest.mark.parametrize(
    "header", [b"\x7fELF" + b"\x00" * 60, b"MZ" + b"\x00" * 58 + b"\x40\x00\x00\x00NE"]
)
def test_non_pe_image_gets_no_import_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: bytes
) -> None:
    """`binary_format` defaults to pe, so an ELF or NE target reaches this path."""
    import rebrew.formats.import_table as import_table

    binary = tmp_path / "game.bin"
    binary.write_bytes(header)
    record = {"dll": "KERNEL", "name": "GetVersion", "iat_va": 0x402000, "ordinal": None}
    monkeypatch.setattr(
        import_table, "read_imports", lambda _path: [{**record, "hint_name_rva": None}]
    )
    entry = GlobalEntry("slot", va=0x402000)
    enrich_library_owners(
        ScanResult(globals={entry.name: entry}), _cfg(tmp_path, target_binary=binary)
    )
    assert entry.storage_kind != "import"
    assert not entry.generated_owners


def test_explicit_function_symbol_is_not_a_data_owner(tmp_path: Path) -> None:
    archive = tmp_path / "crt.lib"
    archive.write_bytes(
        make_lib_archive([("runtime.obj", make_coff_obj(b"\xc3", func_symbol="_fn"))])
    )
    link_map = tmp_path / "game.map"
    link_map.write_text(" 0001:00000000 _fn 10001000 f CRT:runtime.obj\n")
    entry = GlobalEntry("misnamed_data", link_symbol="_fn")
    cfg = _cfg(tmp_path, external_libs={"CRT": "./crt.lib"})
    enrich_library_owners(ScanResult(globals={entry.name: entry}), cfg, link_map)
    assert not entry.library_owners


class TestSourceOwnershipScanCost:
    def test_each_source_is_parsed_once_per_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json
        from unittest.mock import Mock

        from rebrew.c_syntax.parser import find_variable_roles

        source = tmp_path / "globals.c"
        source.write_text("int first; int second; extern int external;\n")
        link_map = tmp_path / "game.map"
        link_map.write_text(
            " 0003:00000000 _first 20003000 globals.c.obj\n"
            " 0003:00000004 _second 20003004 globals.c.obj\n"
            " 0003:00000008 _external 20003008 globals.c.obj\n"
        )
        (tmp_path / "compile_commands.json").write_text(json.dumps([{"file": str(source)}]))
        parse = Mock(wraps=find_variable_roles)
        monkeypatch.setattr("rebrew.c_syntax.parser.find_variable_roles", parse)
        cfg = _cfg(tmp_path, reversed_dir=tmp_path)
        scan = ScanResult(
            globals={name: GlobalEntry(name) for name in ("first", "second", "external")}
        )
        enrich_library_owners(scan, cfg, link_map)
        assert parse.call_count == 1
        assert scan.globals["first"].defined_in == ["globals.c"]
        assert scan.globals["second"].defined_in == ["globals.c"]
        assert scan.globals["external"].defined_in == []

        source.write_text("int external;\n")
        fresh = ScanResult(globals={"external": GlobalEntry("external")})
        enrich_library_owners(fresh, cfg, link_map)
        assert parse.call_count == 2
        assert fresh.globals["external"].defined_in == ["globals.c"]
