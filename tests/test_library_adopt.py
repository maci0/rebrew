"""`library adopt` records a proved stock-archive identity over a FUNCTION claim."""

from types import SimpleNamespace
from unittest.mock import patch
lazy from pathlib import Path

from bin_util import make_coff_obj, make_lib_archive, make_pe
from typer.testing import CliRunner

from rebrew.app.main import app as umbrella
from rebrew.metadata.functions import get_entry, record_function_identity, update_source_status

CODE = bytes(range(0x10, 0x30))
VA = 0x401000


def _project(tmp_path: Path, members=None):
    pe = tmp_path / "target.exe"
    pe.write_bytes(make_pe(CODE, image_base=0x400000, text_va=0x1000))
    lib = tmp_path / "mylib.lib"
    if members is None:
        members = [("body.obj", make_coff_obj(CODE, func_symbol="_mylibfn"))]
    lib.write_bytes(make_lib_archive(members))
    src = tmp_path / "src"
    src.mkdir()
    (src / "f.c").write_text(f"/* ADDRESS: SERVER 0x{VA:x} */\nint f(void) {{ return 0; }}\n")
    record_function_identity(
        tmp_path,
        module="SERVER",
        va=VA,
        file="src/f.c",
        name="f",
        symbol="_f",
        kind="FUNCTION",
        size=len(CODE),
    )
    update_source_status(tmp_path, "STUB", module="SERVER", va=VA)
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        target_name="SERVER",
        target_binary=pe,
        compiler_profile="msvc-6.0",
        shared_dir=None,
        source_ext=".c",
    )
    return cfg, lib


def _adopt(cfg, lib, *extra: str):
    with (
        patch("rebrew.library.cli.require_config", return_value=cfg),
        patch("rebrew.library.match.external_archive_args", return_value=([lib], [])),
    ):
        return CliRunner().invoke(
            umbrella,
            ["library", "adopt", f"0x{VA:x}", "--reason", "unique stock body", *extra],
        )


class TestLibraryAdopt:
    def test_dry_run_writes_nothing_and_reports_digest(self, tmp_path: Path) -> None:
        cfg, lib = _project(tmp_path)
        result = _adopt(cfg, lib, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        import json as json_mod

        payload = json_mod.loads(result.output)
        assert payload["action"] == "rebind"
        assert payload["symbol"] == "_mylibfn"
        assert len(payload["input_digest"]) == 64
        assert not (cfg.reversed_dir / "library_mylib.h").exists()
        assert get_entry(cfg.metadata_dir, VA, "SERVER")["kind"] == "FUNCTION"

    def test_apply_records_library_identity_and_header(self, tmp_path: Path) -> None:
        cfg, lib = _project(tmp_path)
        preview = _adopt(cfg, lib, "--dry-run", "--json")
        import json as json_mod

        digest = json_mod.loads(preview.output)["input_digest"]
        result = _adopt(cfg, lib, "--expected-digest", digest, "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert row["symbol"] == "_mylibfn"
        assert row["name"] == "mylibfn"
        assert row["file"] == "src/library_mylib.h"
        assert "status" not in row
        assert row["binding_history"][-1]["action"] == "rebind"
        assert row["binding_history"][-1]["previous"]["kind"] == "FUNCTION"
        header = cfg.reversed_dir / "library_mylib.h"
        assert header.is_file()
        assert "Library function identities" in header.read_text()

    def test_adoption_drops_the_previous_byte_verdict(self, tmp_path: Path) -> None:
        # The verdict describes the retired claim's compile; left on the row,
        # status readers would report a byte result for source nobody compiles.
        from rebrew.metadata.functions import set_fields_batch

        cfg, lib = _project(tmp_path)
        set_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": VA,
                    "fields": {
                        "verification": {
                            "status": "EXTRACT_ERROR",
                            "source_hash": "0" * 64,
                            "reference_hash": "1" * 64,
                            "reference_size": str(len(CODE)),
                            "headers_hash": "2" * 64,
                            "compiler_hash": "3" * 64,
                            "toolchain": "(default)",
                            "cflags": "/O2 /Gd",
                            "context_hash": "",
                            "defines": "[]",
                            "input_hash": "4" * 64,
                            "writer": "verify",
                        }
                    },
                }
            ],
        )
        assert (
            get_entry(cfg.metadata_dir, VA, "SERVER")["verification"]["status"] == "EXTRACT_ERROR"
        )
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert "verification" not in row

    def test_wrong_digest_is_refused(self, tmp_path: Path) -> None:
        cfg, lib = _project(tmp_path)
        before = get_entry(cfg.metadata_dir, VA, "SERVER")
        result = _adopt(cfg, lib, "--expected-digest", "0" * 64, "--json")
        assert result.exit_code == 2
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == before

    def test_already_library_replay_converges(self, tmp_path: Path) -> None:
        cfg, lib = _project(tmp_path)
        get_entry(cfg.metadata_dir, VA, "SERVER")
        (cfg.reversed_dir / "library_mylib.h").write_text("/* identities live in metadata */\n")
        from rebrew.metadata.binding_history import change_source_binding

        change_source_binding(
            cfg.metadata_dir,
            "SERVER",
            VA,
            reason="already library",
            identity={
                "file": "src/library_mylib.h",
                "symbol": "_mylibfn",
                "name": "mylibfn",
                "kind": "LIBRARY",
            },
            project_root=cfg.root,
        )
        before = get_entry(cfg.metadata_dir, VA, "SERVER")
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 0, result.output
        import json as json_mod

        assert json_mod.loads(result.output)["action"] == "already_present"
        # A lost-reply retry must not add a second binding_history entry.
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == before

    def test_ambiguous_match_is_refused(self, tmp_path: Path) -> None:
        cfg, lib = _project(
            tmp_path,
            members=[
                ("a.obj", make_coff_obj(CODE, func_symbol="_one")),
                ("b.obj", make_coff_obj(CODE, func_symbol="_two")),
            ],
        )
        before = get_entry(cfg.metadata_dir, VA, "SERVER")
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 2
        assert "ambiguous" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == before

    def test_symbol_selects_one_of_several_byte_identical_aliases(self, tmp_path: Path) -> None:
        # Two archive members carry the same bytes under different symbols; the
        # reviewed symbol is what the identity records, so --symbol must resolve
        # the ambiguity instead of forcing a re-pin of the project.
        cfg, lib = _project(
            tmp_path,
            members=[
                ("a.obj", make_coff_obj(CODE, func_symbol="_one")),
                ("b.obj", make_coff_obj(CODE, func_symbol="_two")),
            ],
        )
        result = _adopt(cfg, lib, "--symbol", "_two", "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert row["symbol"] == "_two"

    def test_symbol_that_names_no_candidate_is_refused(self, tmp_path: Path) -> None:
        cfg, lib = _project(
            tmp_path,
            members=[
                ("a.obj", make_coff_obj(CODE, func_symbol="_one")),
                ("b.obj", make_coff_obj(CODE, func_symbol="_two")),
            ],
        )
        before = get_entry(cfg.metadata_dir, VA, "SERVER")
        result = _adopt(cfg, lib, "--symbol", "_three", "--json")
        assert result.exit_code == 2
        assert "no candidate named" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == before

    def test_no_match_is_refused(self, tmp_path: Path) -> None:
        cfg, lib = _project(tmp_path)
        cfg.target_binary.write_bytes(
            make_pe(bytes(range(0x80, 0xA0)), image_base=0x400000, text_va=0x1000)
        )
        before = get_entry(cfg.metadata_dir, VA, "SERVER")
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 2
        assert "does not match" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == before

    def test_a_project_without_an_archive_names_the_setting(self, tmp_path: Path) -> None:
        """The command has no --lib, so its error must not advise it."""
        cfg, _lib = _project(tmp_path)
        with (
            patch("rebrew.library.cli.require_config", return_value=cfg),
            patch("rebrew.library.match.external_archive_args", return_value=([], [])),
        ):
            result = CliRunner().invoke(
                umbrella, ["library", "adopt", f"0x{VA:x}", "--reason", "r", "--json"]
            )
        assert result.exit_code == 2
        assert "[targets.SERVER.external_libs]" in result.output
        assert "--lib" not in result.output

    def test_vendored_object_match_is_refused(self, tmp_path: Path) -> None:
        cfg, _lib = _project(tmp_path)
        with (
            patch("rebrew.library.cli.require_config", return_value=cfg),
            patch(
                "rebrew.library.match.project_match_index",
                return_value=({"_x": [("x.c.obj", CODE, set())]}, [], []),
            ),
        ):
            result = CliRunner().invoke(
                umbrella,
                ["library", "adopt", f"0x{VA:x}", "--reason", "vendored", "--json"],
            )
        assert result.exit_code == 2
        assert "bind-source" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER")["kind"] == "FUNCTION"


def _bare_project(tmp_path: Path):
    """Same PE/archive as _project, but no metadata row and an inventory entry."""
    import json

    pe = tmp_path / "target.exe"
    pe.write_bytes(make_pe(CODE, image_base=0x400000, text_va=0x1000))
    lib = tmp_path / "mylib.lib"
    lib.write_bytes(make_lib_archive([("body.obj", make_coff_obj(CODE, func_symbol="_mylibfn"))]))
    src = tmp_path / "src"
    src.mkdir()
    inventory = src / "function_structure.json"
    inventory.write_text(json.dumps([{"va": VA, "size": len(CODE), "name": "f"}]), encoding="utf-8")
    return SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        target_name="SERVER",
        target_binary=pe,
        compiler_profile="msvc-6.0",
        shared_dir=None,
        source_ext=".c",
        inventory_file=inventory,
    )


class TestLibraryAdoptNoClaim:
    """Adopt works when the VA has no metadata row; uniqueness is the gate."""

    def test_dry_run_reports_without_writing(self, tmp_path: Path) -> None:
        cfg = _bare_project(tmp_path)
        lib = tmp_path / "mylib.lib"
        result = _adopt(cfg, lib, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        import json as json_mod

        payload = json_mod.loads(result.output)
        assert payload["symbol"] == "_mylibfn"
        assert payload["action"] == "record"
        assert not get_entry(cfg.metadata_dir, VA, "SERVER")
        assert not (cfg.reversed_dir / "library_mylib.h").exists()

    def test_apply_records_library_row_without_history(self, tmp_path: Path) -> None:
        cfg = _bare_project(tmp_path)
        lib = tmp_path / "mylib.lib"
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row is not None
        assert row["kind"] == "LIBRARY"
        assert row["symbol"] == "_mylibfn"
        assert row["file"] == "src/library_mylib.h"
        assert "binding_history" not in row
        assert "status" not in row
        assert (cfg.reversed_dir / "library_mylib.h").is_file()

    def test_concurrent_claim_is_not_overwritten(self, tmp_path: Path) -> None:
        cfg = _bare_project(tmp_path)

        def claim(*_args: object) -> None:
            record_function_identity(
                cfg.metadata_dir,
                module="SERVER",
                va=VA,
                file="src/claimed.c",
                name="claimed",
                symbol="_claimed",
                kind="FUNCTION",
            )

        with patch("rebrew.library.identify.prepare_library_header", side_effect=claim):
            result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
        assert result.exit_code == 2, result.output
        assert "inputs changed" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER")["file"] == "src/claimed.c"

    def test_inventory_extent_change_invalidates_the_preview(self, tmp_path: Path) -> None:
        import json

        cfg = _bare_project(tmp_path)
        lib = tmp_path / "mylib.lib"
        preview = _adopt(cfg, lib, "--dry-run", "--json")
        assert preview.exit_code == 0, preview.output
        digest = json.loads(preview.output)["input_digest"]
        cfg.inventory_file.write_text(json.dumps([{"va": VA, "size": len(CODE) - 1}]))
        result = _adopt(cfg, lib, "--expected-digest", digest, "--json")
        assert result.exit_code == 2, result.output
        assert not get_entry(cfg.metadata_dir, VA, "SERVER")
        assert not (cfg.reversed_dir / "library_mylib.h").exists()

    def test_address_only_row_preserves_historical_verdict(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        cfg = _bare_project(tmp_path)
        update_field(cfg.metadata_dir, VA, "size", len(CODE), module="SERVER")
        update_source_status(cfg.metadata_dir, "EXACT", module="SERVER", va=VA)
        result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert "status" not in row
        assert row["binding_history"][-1]["previous"]["status"] == "EXACT"
        assert row["size"] == len(CODE)


class TestLibraryAdoptSymbolNames:
    """A unique archive match with no C-identifier name still gets a row."""

    def test_mangled_symbol_gets_a_safe_display_name(self, tmp_path: Path) -> None:
        from bin_util import make_coff_obj, make_lib_archive, make_pe

        pe = tmp_path / "target.exe"
        pe.write_bytes(make_pe(CODE, image_base=0x400000, text_va=0x1000))
        lib = tmp_path / "dx.lib"
        lib.write_bytes(
            make_lib_archive([("body.obj", make_coff_obj(CODE, func_symbol="?fn@@YA"))])
        )
        src = tmp_path / "src"
        src.mkdir()
        (src / "f.c").write_text(f"/* ADDRESS: SERVER 0x{VA:x} */\nint f(void) {{ return 0; }}\n")
        record_function_identity(
            tmp_path,
            module="SERVER",
            va=VA,
            file="src/f.c",
            name="f",
            symbol="_f",
            kind="FUNCTION",
            size=len(CODE),
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="SERVER",
            target_binary=pe,
            compiler_profile="msvc-6.0",
            shared_dir=None,
            source_ext=".c",
        )
        result = _adopt(cfg, lib, "--json")
        assert result.exit_code == 0, result.output
        row = get_entry(tmp_path, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert row["symbol"] == "?fn@@YA"
        assert row["name"] == "fn_YA"
        assert row["name"].isidentifier()


def test_adopt_missing_row_records_reviewed_inventory_size(tmp_path: Path) -> None:
    cfg = _bare_project(tmp_path)
    result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 0, result.output
    assert get_entry(cfg.metadata_dir, VA, "SERVER")["size"] == len(CODE)


def test_adopt_retired_row_records_reviewed_inventory_size(tmp_path: Path) -> None:
    from rebrew.metadata.binding_history import change_source_binding

    cfg = _bare_project(tmp_path)
    record_function_identity(
        cfg.metadata_dir,
        module="SERVER",
        va=VA,
        file="src/old.c",
        kind="LIBRARY",
        name="old",
        symbol="_old",
    )
    change_source_binding(cfg.metadata_dir, "SERVER", VA, reason="retired")
    result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 0, result.output
    row = get_entry(cfg.metadata_dir, VA, "SERVER")
    assert row["size"] == len(CODE)
    assert [event["action"] for event in row["binding_history"]] == ["retire", "rebind"]


def test_adopt_rejects_conflicting_stored_size(tmp_path: Path) -> None:
    from rebrew.metadata.functions import update_field

    cfg = _bare_project(tmp_path)
    update_field(cfg.metadata_dir, VA, "size", len(CODE) - 1, module="SERVER")
    before = get_entry(cfg.metadata_dir, VA, "SERVER")
    result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 2, result.output
    assert get_entry(cfg.metadata_dir, VA, "SERVER") == before


def test_adopt_rechecks_inventory_after_review_before_writing(tmp_path: Path) -> None:
    import json

    from rebrew.metadata.binding_history import change_source_binding

    cfg = _bare_project(tmp_path)
    record_function_identity(
        cfg.metadata_dir,
        module="SERVER",
        va=VA,
        file="src/old.c",
        kind="LIBRARY",
        name="old",
        symbol="_old",
    )
    change_source_binding(cfg.metadata_dir, "SERVER", VA, reason="retired")
    before = get_entry(cfg.metadata_dir, VA, "SERVER")

    def mutate_inventory(*_args: object) -> None:
        cfg.inventory_file.write_text(json.dumps([{"va": VA, "size": len(CODE) - 1}]))

    with patch("rebrew.library.identify.prepare_library_header", side_effect=mutate_inventory):
        result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 2, result.output
    assert get_entry(cfg.metadata_dir, VA, "SERVER") == before


def test_adopt_rejects_inventory_created_after_review(tmp_path: Path) -> None:
    import json

    cfg, lib = _project(tmp_path)
    inventory = cfg.reversed_dir / "function_structure.json"
    before = get_entry(cfg.metadata_dir, VA, "SERVER")

    def create_inventory(*_args: object) -> None:
        inventory.write_text(json.dumps([{"va": VA, "size": len(CODE) - 1}]))

    with patch("rebrew.library.identify.prepare_library_header", side_effect=create_inventory):
        result = _adopt(cfg, lib, "--json")
    assert result.exit_code == 2, result.output
    assert get_entry(cfg.metadata_dir, VA, "SERVER") == before


def test_adopt_picks_the_same_object_for_a_comdat_in_several_members(tmp_path: Path) -> None:
    import json as json_mod

    members = [
        (f"{letter}.obj", make_coff_obj(CODE, func_symbol="_mylibfn")) for letter in "hgfedcba"
    ]
    cfg, lib = _project(tmp_path, members)
    result = _adopt(cfg, lib, "--dry-run", "--json")
    assert result.exit_code == 0, result.output
    assert json_mod.loads(result.output)["object"].endswith("a.obj")


def _wrong_library_row(tmp_path: Path, module: str) -> None:
    (tmp_path / "src" / "library_mylib.h").write_text("/* identities live in metadata */\n")
    record_function_identity(
        tmp_path,
        module=module,
        va=VA,
        file="src/library_mylib.h",
        kind="LIBRARY",
        name="wrong",
        symbol="_wrong",
    )


def test_adopt_corrects_a_library_row_naming_another_symbol(tmp_path: Path) -> None:
    cfg = _bare_project(tmp_path)
    _wrong_library_row(tmp_path, "SERVER")
    result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 0, result.output
    row = get_entry(cfg.metadata_dir, VA, "SERVER")
    assert (row["kind"], row["symbol"]) == ("LIBRARY", "_mylibfn")
    assert row["binding_history"][-1]["previous"]["symbol"] == "_wrong"


def test_adopt_updates_the_archive_family_row_instead_of_adding_one(tmp_path: Path) -> None:
    cfg = _bare_project(tmp_path)
    _wrong_library_row(tmp_path, "MYLIB")
    result = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert result.exit_code == 0, result.output
    assert get_entry(cfg.metadata_dir, VA, "MYLIB")["symbol"] == "_mylibfn"
    assert get_entry(cfg.metadata_dir, VA, "SERVER") == {}
    again = _adopt(cfg, tmp_path / "mylib.lib", "--json")
    assert again.exit_code == 0, again.output
    import json as json_mod

    assert json_mod.loads(again.output)["action"] == "already_present"
    assert get_entry(cfg.metadata_dir, VA, "SERVER") == {}


def test_adopt_short_body_with_explicit_symbol() -> None:
    from rebrew.library.match import match_complete_body

    short_body = b"\x59\x5b\xc2\x04\x00"  # 5 bytes (< MIN_BYTES)
    idx = {"__NLG_Dispatch": [("LIBCMT:exsup.obj", short_body, frozenset())]}
    # Default guards reject bodies shorter than MIN_BYTES.
    assert match_complete_body(idx, short_body) == []
    # Explicit reviewed --symbol lowers min_bytes=1, min_fixed_fraction=0.0.
    assert match_complete_body(idx, short_body, min_bytes=1, min_fixed_fraction=0.0) == [
        ("__NLG_Dispatch", "LIBCMT:exsup.obj")
    ]


def test_explicit_symbol_needs_one_fixed_byte() -> None:
    from rebrew.library.match import match_complete_body

    # Every byte is a relocation field: nothing left to compare.
    idx = {"_f": [("LIB:a.obj", b"\x00\x00\x00\x00", frozenset(range(4)))]}
    assert match_complete_body(idx, b"\x12\x34\x56\x78", min_bytes=1, min_fixed_fraction=0.0) == []


def test_adopt_symbol_binds_a_body_shorter_than_four_bytes(tmp_path: Path) -> None:
    import json as json_mod

    # MSVC's inline `D3DXQUATERNION::D3DXQUATERNION()`: mov eax, ecx; ret.
    ctor = b"\x8b\xc1\xc3"
    # The next COMDAT ends the constructor at 3 bytes, as in d3dxmath.obj.
    next_body = b"\x8b\xc1\xc2\x04\x00"
    symbol = "??0Q@@QA"  # make_coff_obj keeps a primary name within 8 bytes
    cfg, lib = _project(
        tmp_path,
        [
            (
                "d3dxmath.obj",
                make_coff_obj(ctor + next_body, func_symbol=symbol, extra_funcs=[("_next", 3)]),
            )
        ],
    )
    cfg.target_binary.write_bytes(make_pe(ctor + next_body, image_base=0x400000, text_va=0x1000))
    from rebrew.metadata.functions import update_field

    update_field(cfg.metadata_dir, VA, "size", len(ctor), module="SERVER")
    result = _adopt(cfg, lib, "--symbol", symbol, "--json")
    assert result.exit_code == 0, result.output
    payload = json_mod.loads(result.output)
    assert payload["object"].endswith("d3dxmath.obj")
    row = get_entry(cfg.metadata_dir, VA, "SERVER")
    assert (row["kind"], row["symbol"], row["size"]) == ("LIBRARY", symbol, len(ctor))


# Two linker-placed code sections with no symbol starting the extent: a
# 20-byte piece, CC fill to the 16-byte alignment, then a 12-byte piece whose
# bytes 2..5 are a DIR32 fixup (the image holds the resolved address).
_SEC_A = bytes(range(0x40, 0x54))
_SEC_B = bytes([0x8B, 0x0D, 0, 0, 0, 0, 0x51, 0xE8, 0x90, 0x90, 0x59, 0xC3])
_ALIGN16_TEXT = 0x60500020
_SEC_IMAGE = _SEC_A + b"\xcc" * 12 + _SEC_B[:2] + b"\x78\x56\x34\x12" + _SEC_B[6:]


def _section_project(tmp_path: Path, image: bytes = _SEC_IMAGE, size: int | None = None):
    pe = tmp_path / "target.exe"
    pe.write_bytes(make_pe(image + b"\x00" * 16, image_base=0x400000, text_va=0x1000))
    lib = tmp_path / "mylib.lib"
    lib.write_bytes(
        make_lib_archive(
            [
                ("a.obj", make_coff_obj(_SEC_A, section_chars=_ALIGN16_TEXT, func_symbol="_a")),
                (
                    "b.obj",
                    make_coff_obj(
                        _SEC_B,
                        section_chars=_ALIGN16_TEXT,
                        func_symbol="_b",
                        relocs=[(2, 0x06, "_g")],
                    ),
                ),
            ]
        )
    )
    src = tmp_path / "src"
    src.mkdir()
    record_function_identity(
        tmp_path,
        module="SERVER",
        va=VA,
        file="src/f.c",
        name="f",
        symbol="_f",
        kind="FUNCTION",
        size=size or len(image),
    )
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        target_name="SERVER",
        target_binary=pe,
        compiler_profile="msvc-6.0",
        shared_dir=None,
        source_ext=".c",
    )
    return cfg, lib


class TestLibraryAdoptSections:
    """`--section` adopts symbol-less archive code (``.text$x`` funclets, section prefixes)."""

    def test_auto_tiles_sections_and_records_evidence(self, tmp_path: Path) -> None:
        import json as json_mod

        cfg, lib = _section_project(tmp_path)
        result = _adopt(cfg, lib, "--section", "auto", "--json")
        assert result.exit_code == 0, result.output
        payload = json_mod.loads(result.output)
        assert payload["action"] == "rebind"
        expected = [
            {"offset": 0, "size": 20, "object": "mylib.lib:a.obj", "section": 1, "name": ".text"},
            {"offset": 32, "size": 12, "object": "mylib.lib:b.obj", "section": 1, "name": ".text"},
        ]
        assert payload["sections"] == expected
        row = get_entry(cfg.metadata_dir, VA, "SERVER")
        assert row["kind"] == "LIBRARY"
        assert row["file"] == "src/library_mylib.h"
        assert row["symbol"] == row["name"] == "mylib_sections_00401000"
        assert row["library_sections"] == expected
        replay = _adopt(cfg, lib, "--section", "auto", "--json")
        assert replay.exit_code == 0, replay.output
        assert json_mod.loads(replay.output)["action"] == "already_present"
        assert get_entry(cfg.metadata_dir, VA, "SERVER") == row

    def test_named_sections_in_order(self, tmp_path: Path) -> None:
        cfg, lib = _section_project(tmp_path)
        result = _adopt(cfg, lib, "--section", "a.obj:1", "--section", "mylib.lib:b.obj:1")
        assert result.exit_code == 0, result.output
        assert len(get_entry(cfg.metadata_dir, VA, "SERVER")["library_sections"]) == 2

    def test_named_sections_out_of_order_are_refused(self, tmp_path: Path) -> None:
        cfg, lib = _section_project(tmp_path)
        result = _adopt(cfg, lib, "--section", "b.obj:1", "--section", "a.obj:1", "--json")
        assert result.exit_code != 0
        assert "not whole code sections" in result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER")["kind"] == "FUNCTION"

    def test_unknown_section_is_refused(self, tmp_path: Path) -> None:
        cfg, lib = _section_project(tmp_path)
        result = _adopt(cfg, lib, "--section", "a.obj:2", "--json")
        assert result.exit_code != 0
        assert "names 0 archive code sections" in result.output

    def test_prefix_before_a_symbol_row_matches_the_whole_section(self, tmp_path: Path) -> None:
        # The extent ends inside b.obj's section, where another row starts.
        cfg, lib = _section_project(tmp_path, size=36)
        result = _adopt(cfg, lib, "--section", "auto", "--json")
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, VA, "SERVER")["library_sections"][-1] == {
            "offset": 32,
            "size": 4,
            "object": "mylib.lib:b.obj",
            "section": 1,
            "name": ".text",
        }

    def test_changed_fixed_byte_is_refused(self, tmp_path: Path) -> None:
        image = bytearray(_SEC_IMAGE)
        image[-1] = 0xC2
        cfg, lib = _section_project(tmp_path, image=bytes(image))
        result = _adopt(cfg, lib, "--section", "auto", "--json")
        assert result.exit_code != 0
        assert "not whole code sections of any linked archive" in result.output

    def test_fill_that_breaks_alignment_is_refused(self, tmp_path: Path) -> None:
        image = _SEC_A + b"\xcc" * 4 + _SEC_IMAGE[32:]
        cfg, lib = _section_project(tmp_path, image=image)
        result = _adopt(cfg, lib, "--section", "auto", "--json")
        assert result.exit_code != 0

    def test_section_and_symbol_are_exclusive(self, tmp_path: Path) -> None:
        cfg, lib = _section_project(tmp_path)
        result = _adopt(cfg, lib, "--section", "auto", "--symbol", "_a", "--json")
        assert result.exit_code != 0
        assert "mutually exclusive" in result.output


class TestLibrarySectionsField:
    def test_malformed_entry_is_rejected(self, tmp_path: Path) -> None:
        import pytest

        from rebrew.metadata.functions import update_field

        record_function_identity(
            tmp_path, module="SERVER", va=VA, file="src/f.c", name="f", symbol="_f", kind="FUNCTION"
        )
        with pytest.raises(ValueError, match="library_sections"):
            update_field(tmp_path, VA, "library_sections", [{"offset": 0}], "SERVER")
        good = [{"offset": 0, "size": 4, "object": "a.lib:b.obj", "section": 3, "name": ".text$x"}]
        update_field(tmp_path, VA, "library_sections", good, "SERVER")
        assert get_entry(tmp_path, VA, "SERVER")["library_sections"] == good
