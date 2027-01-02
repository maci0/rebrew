"""Tests for rebrew library match: byte-compare reversed functions vs .lib archives."""

import json
import struct
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from bin_util import make_coff_obj, make_lib_archive, make_pe
from cli_json import cli_payload
from source_util import write_source
from tree_snapshot import snapshot_with_stat
from typer.testing import CliRunner

CODE = bytes(range(1, 41))  # 40 distinct bytes; same in lib and target
LIB_CODE = CODE


class TestNativeCallees:
    @pytest.mark.parametrize("case", ["missing", "outside", "self", "alias", "prefix_only"])
    def test_unresolved_edges_survive_and_full_callee_differences_reject(
        self, tmp_path: Path, case: str
    ) -> None:
        from rebrew.library.match import index_library, resolve_native_callees

        wrapper = (b"\x90" * 4 + b"\xe8" + bytes(4) + b"\x90" * 4 + b"\xc3").ljust(16, b"\0")
        leaf = b"\x90" * 63 + b"\xc3"
        callee = "_alias" if case == "alias" else "_leaf"
        members = [
            (
                "wrapper.obj",
                make_coff_obj(wrapper, func_symbol="_wrapper", relocs=[(5, 0x14, callee)]),
            )
        ]
        if case != "missing":
            members.append(("leaf.obj", make_coff_obj(leaf, func_symbol="_leaf")))
        if case == "alias":
            members.append(("alias.obj", _alias_obj("_alias", "_leaf", 0)))
        archive = tmp_path / "fixture.lib"
        archive.write_bytes(make_lib_archive(members))
        va = 0x401000
        target = 0x900000 if case == "outside" else va if case == "self" else va + 0x80
        linked = bytearray(wrapper)
        linked[5:9] = (target - va - 9).to_bytes(4, "little", signed=True)
        native_leaf = bytearray(leaf)
        if case == "prefix_only":
            native_leaf[40] = 0x40
        binary = tmp_path / "native.exe"
        binary.write_bytes(make_pe(bytes(linked).ljust(0x80, b"\x90") + native_leaf))
        match = [("_wrapper", "fixture.lib:wrapper.obj")]
        kept, evidence = resolve_native_callees(
            index_library(archive),
            match,
            binary=binary,
            va=va,
            compared_size=16,
            archives=[archive],
            objects=[],
        )
        assert kept == ([] if case == "prefix_only" else match)
        assert evidence[0]["status"] == ("contradicted" if case == "prefix_only" else "unresolved")

    @pytest.mark.parametrize("native", ["reader", "writer", "game"])
    @pytest.mark.parametrize("opcode", [0xE8, 0xE9])
    @pytest.mark.parametrize("addend", [0, 4])
    def test_resolve_wrapper_from_complete_native_callee(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native: str, opcode: int, addend: int
    ) -> None:
        """Masked wrappers cannot identify origin without their called body."""
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        wrapper = (
            b"\x90" * 4 + bytes([opcode]) + addend.to_bytes(4, "little") + b"\x90" * 4 + b"\xc3"
        ).ljust(16, b"\0")
        reader = (b"\x55\x8b\xec" + b"\x90" * 12 + b"\x31\xc0\x5d\xc3").ljust(20, b"\0")
        writer = (b"\x55\x8b\xec" + b"\x90" * 12 + b"\xb8\x01\x00\x00\x00\x5d\xc3").ljust(24, b"\0")
        (tmp_path / "reversed" / "function_structure.json").write_text(
            json.dumps([{"va": va, "size": len(wrapper)}])
        )
        linked = bytearray(wrapper)
        linked[5:9] = (0x80 - 9 + addend).to_bytes(4, "little", signed=True)
        child = {"reader": reader, "writer": writer, "game": b"\x40" * 32}[native]
        pe.write_bytes(make_pe(bytes(linked).ljust(0x80, b"\x90") + child))
        lib.write_bytes(
            make_lib_archive(
                [
                    (
                        "reader.obj",
                        make_coff_obj(wrapper, func_symbol="_read", relocs=[(5, 0x14, "_reader")]),
                    ),
                    (
                        "writer.obj",
                        make_coff_obj(wrapper, func_symbol="_write", relocs=[(5, 0x14, "_writer")]),
                    ),
                    ("readbody.obj", make_coff_obj(reader, func_symbol="_reader")),
                    ("writebody.obj", make_coff_obj(writer, func_symbol="_writer")),
                ]
            )
        )
        _mock_cfg(tmp_path, pe, monkeypatch)
        result = CliRunner().invoke(
            app, ["--lib", str(lib), "--va", hex(va), "--resolve-callees", "--json"]
        )
        assert result.exit_code == (0 if native == "game" else 1), result.output
        report = cli_payload(result)
        assert report["library"] == (native != "game")
        if native != "game":
            assert report["symbol"] == {"reader": "_read", "writer": "_write"}[native]
        assert len(report["callee_resolution"]) == 2
        for candidate in report["callee_resolution"]:
            assert candidate["calls"][0]["va"] == hex(va + 0x80)


def _alias_obj(alias: str, target: str, machine: int) -> bytes:
    """Empty COFF member with a weak alias; target index counts a preceding AUX."""
    strings = target.encode() + b"\0" + alias.encode() + b"\0"
    symbols = struct.pack("<8sIhHBB", b".text", 0, 1, 0, 3, 1) + bytes(18)
    symbols += struct.pack("<IIIhHBB", 0, 4, 0, 0, 0, 2, 0)
    symbols += struct.pack("<IIIhHBB", 0, 5 + len(target), 0, 0, 0, 105, 1)
    symbols += struct.pack("<II10s", 2, 3, bytes(10))
    header = struct.pack("<HHIIIHH", machine, 1, 0, 60, 5, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", b".text", 0, 0, 0, 0, 0, 0, 0, 0, 0x60000020)
    return header + section + symbols + struct.pack("<I", len(strings) + 4) + strings


def _write_project(tmp_path: Path) -> tuple[Path, Path, int]:
    """Write a fake project: target PE + reversed source + a library.

    Returns (pe_path, lib_path, va).
    """
    image_base = 0x400000
    text_va = 0x1000
    va = image_base + text_va
    pe_path = tmp_path / "target.dll"
    pe_path.write_bytes(make_pe(CODE, image_base=image_base, text_va=text_va))

    obj = make_coff_obj(LIB_CODE, func_symbol="_mylibfn")
    lib_path = tmp_path / "mylib.lib"
    lib_path.write_bytes(make_lib_archive([("mylib.obj", obj)]))

    src = tmp_path / "reversed"
    src.mkdir(exist_ok=True)
    (src / "function_structure.json").write_text(json.dumps([{"va": va, "size": len(CODE)}]))
    write_source(
        src / "foo.c",
        f"/* ADDRESS: SERVER 0x{va:x} */\nint foo(void) {{ return 0; }}\n",
        encoding="utf-8",
        metadata_fields={f"SERVER.0x{va:x}": {"kind": "FUNCTION"}},
    )
    return pe_path, lib_path, va


def _mock_cfg(tmp_path: Path, pe_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=tmp_path / "reversed",
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
        shared_dir=None,
        target_binary=pe_path,
    )
    import rebrew.cli as cli_mod
    import rebrew.library.match as lm

    monkeypatch.setattr(cli_mod, "require_config", lambda **kw: cfg)
    monkeypatch.setattr(lm, "require_config", lambda **kw: cfg)
    return cfg


class TestLibMatch:
    @pytest.mark.parametrize("single_va", [False, True])
    @pytest.mark.parametrize("scope", ["archive", "archive-and-objects", "project"])
    def test_explicit_archive_excludes_automatic_vendored_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single_va: bool, scope: str
    ) -> None:
        import rebrew.library.match as lm

        pe, lib, va = _write_project(tmp_path)
        lib.write_bytes(make_lib_archive([("other.obj", make_coff_obj(b"\x90" * 40))]))
        _mock_cfg(tmp_path, pe, monkeypatch)
        monkeypatch.setattr(lm, "external_archive_args", lambda cfg: ([lib], []))
        obj = tmp_path / "build" / "vendored.obj"
        obj.parent.mkdir()
        obj.write_bytes(make_coff_obj(CODE, func_symbol="_vendor"))
        db = obj.parent / "compile_commands.json"
        db.write_text(
            json.dumps(
                [
                    {
                        "file": str(tmp_path / "references" / "zlib" / "vendored.c"),
                        "command": f"cl /c /Fo{obj}",
                    }
                ]
            )
        )
        args = ["--json"]
        if scope != "project":
            args += ["--lib", str(lib)]
        if scope == "archive-and-objects":
            args += ["--compile-commands", str(db)]
        if single_va:
            args += ["--va", hex(va)]
        result = CliRunner().invoke(lm.app, args)
        expected_match = scope != "archive"
        assert result.exit_code == int(expected_match), result.output
        report = cli_payload(result)
        if single_va:
            assert report["library"] is expected_match
        else:
            assert report["count"] == int(expected_match)

    @pytest.mark.parametrize("single_va", [False, True])
    @pytest.mark.parametrize("machine", [0, 0x14C])
    def test_weak_aliases_remain_ambiguous(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single_va: bool, machine: int
    ) -> None:
        """Zero-code aliases forward bodies/fixups without inventing a unique name."""
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        members = [
            ("chain.obj", _alias_obj("_chain", "_alias", machine)),
            ("alias.obj", _alias_obj("_alias", "_mylibfn", machine)),
            ("missing.obj", _alias_obj("_missing", "_absent", machine)),
            ("cycle1.obj", _alias_obj("_cycle1", "_cycle2", machine)),
            ("cycle2.obj", _alias_obj("_cycle2", "_cycle1", machine)),
            ("body.obj", make_coff_obj(CODE, func_symbol="_mylibfn", relocs=[(8, 0x14, "_call")])),
        ]
        lib.write_bytes(make_lib_archive(members))
        before = lib.read_bytes()
        _mock_cfg(tmp_path, pe, monkeypatch)
        args = ["--lib", str(lib), "--json"]
        if single_va:
            args.extend(["--va", hex(va)])
        res = CliRunner().invoke(app, args)
        assert res.exit_code == 1, res.output
        report = cli_payload(res)
        hit = report if single_va else report["findings"][0]
        assert hit["symbol"] is None
        assert hit["object"] is None
        assert {c["symbol"] for c in hit["candidates"]} == {"_mylibfn", "_alias", "_chain"}
        assert {c["object"] for c in hit["candidates"]} == {
            "mylib.lib:body.obj",
            "mylib.lib:alias.obj -> mylib.lib:body.obj",
            "mylib.lib:chain.obj -> mylib.lib:alias.obj -> mylib.lib:body.obj",
        }
        assert lib.read_bytes() == before

    @pytest.mark.parametrize("tail", [b"\x90" * 12, b"\x90" * 16, b"\x90" * 11 + b"\x40"])
    def test_complete_extent_and_object_padding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tail: bytes
    ) -> None:
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        lib.write_bytes(
            make_lib_archive([("body.obj", make_coff_obj(CODE + tail, func_symbol="_body"))])
        )
        _mock_cfg(tmp_path, pe, monkeypatch)
        result = CliRunner().invoke(app, ["--lib", str(lib), "--json"])
        assert cli_payload(result)["count"] == int(len(tail) == 12 and tail[-1] == 0x90)

    def test_native_padding_bytes_are_compared(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A real ``int3`` ending the native extent is code, not padding to drop.

        The library body differs only in that last byte (``nop``), so it is
        not the same function.
        """
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        native = CODE[:39] + b"\xcc"
        pe.write_bytes(make_pe(native))
        lib.write_bytes(
            make_lib_archive([("body.obj", make_coff_obj(CODE[:39] + b"\x90", func_symbol="_b"))])
        )
        _mock_cfg(tmp_path, pe, monkeypatch)
        result = CliRunner().invoke(app, ["--lib", str(lib), "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["count"] == 0

    @pytest.mark.parametrize("single", [False, True])
    def test_matching_prefix_is_not_a_complete_native_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single: bool
    ) -> None:
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        native = CODE + b"\x40" * 51
        pe.write_bytes(make_pe(native))
        (tmp_path / "reversed" / "function_structure.json").write_text(
            json.dumps([{"va": va, "size": len(native)}])
        )
        lib.write_bytes(make_lib_archive([("body.obj", make_coff_obj(CODE, func_symbol="_body"))]))
        _mock_cfg(tmp_path, pe, monkeypatch)
        args = ["--lib", str(lib), "--json"] + (["--va", hex(va)] if single else [])
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert (report["library"] if single else report["count"]) == 0

    def test_flags_reversed_library_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.match import app

        pe_path, lib_path, _ = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib_path)])
        assert res.exit_code == 1, res.output
        assert "_mylibfn" in res.output

    def test_clean_function_not_flagged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.match import app

        pe_path, lib_path, va = _write_project(tmp_path)
        # overwrite the reversed source's function region check: point the
        # binary at different bytes so nothing in the lib matches.
        other = bytes(range(0x80, 0xA8))
        pe_path.write_bytes(make_pe(other, image_base=0x400000, text_va=0x1000))
        assert va == 0x401000
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib_path)])
        assert res.exit_code == 0, res.output

    def test_allowlist_suppresses(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.library.match import app

        pe_path, lib_path, va = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        allow = tmp_path / "allow.txt"
        allow.write_text(f"# displaced for the link\n0x{va:x}\n", encoding="utf-8")
        res = CliRunner().invoke(app, ["--lib", str(lib_path), "--allow", str(allow), "--json"])
        assert res.exit_code == 0, res.output
        assert cli_payload(res) == {"findings": [], "count": 0}

    def test_va_verdict(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.library.match import app

        pe_path, lib_path, va = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib_path), "--va", f"0x{va:x}"])
        assert res.exit_code == 1, res.output
        assert "_mylibfn" in res.output

    def test_va_rejects_truncated_float_metadata_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Inventory absent; metadata size 12.9 must not truncate to 12 and
        # extract a shorter body (false archive match / wrong mismatch).
        import rebrew.library.match as lm
        from rebrew.library.match import app

        pe_path, lib_path, va = _write_project(tmp_path)
        (tmp_path / "reversed" / "function_structure.json").unlink()
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        monkeypatch.setattr(lm, "native_sizes", lambda _cfg: {})
        monkeypatch.setattr(
            "rebrew.metadata.functions.get_entry",
            lambda *_a, **_k: {"size": 12.9},
        )
        res = CliRunner().invoke(app, ["--lib", str(lib_path), "--va", f"0x{va:x}", "--json"])
        assert res.exit_code == 2, res.output
        combined = f"{res.output}{res.exception or ''}".lower()
        # Exact: a bare "extent" also matches a wrong error path naming an
        # extent, which would hide a 12.9->12 truncation elsewhere.
        assert "no native extent" in combined, combined

    @pytest.mark.parametrize("ambiguous", [False, True])
    def test_address_only_native_match_needs_no_source_claim(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambiguous: bool
    ) -> None:
        from rebrew.library.match import app
        from rebrew.metadata.functions import update_field

        pe = tmp_path / "target.dll"
        body = bytes(range(1, 17))
        pe.write_bytes(make_pe(body, image_base=0x400000, text_va=0x1000))
        members = [("one.obj", make_coff_obj(body, func_symbol="_one"))]
        if ambiguous:
            members.append(("two.obj", make_coff_obj(body, func_symbol="_two")))
        lib = tmp_path / "native.lib"
        lib.write_bytes(make_lib_archive(members))
        (tmp_path / "reversed").mkdir()
        _mock_cfg(tmp_path, pe, monkeypatch)
        update_field(tmp_path, 0x401000, "size", len(body), module="SERVER")
        before = snapshot_with_stat(tmp_path)
        result = CliRunner().invoke(app, ["--lib", str(lib), "--va", "0x401000", "--json"])
        assert result.exit_code == 1, result.output
        report = cli_payload(result)
        assert report["library"] is True
        assert report["symbol"] == (None if ambiguous else "_one")
        assert len(report["candidates"]) == (2 if ambiguous else 1)
        assert snapshot_with_stat(tmp_path) == before

    def test_va_short_library_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A library body shorter than the 32-byte window, followed by other
        code, is still library code at --va with no metadata size.

        Regression: the window ran into the next function, so small LIBCMT
        functions (__errno, __fileno, _malloc) read as safe to reverse."""
        from rebrew.library.match import app

        body = bytes(range(1, 13))  # 12-byte library function
        pe = tmp_path / "target.dll"
        pe.write_bytes(
            make_pe(body + bytes(range(0x80, 0xA0)), image_base=0x400000, text_va=0x1000)
        )
        lib = tmp_path / "mylib.lib"
        lib.write_bytes(make_lib_archive([("s.obj", make_coff_obj(body, func_symbol="_small"))]))
        (tmp_path / "reversed").mkdir()
        _mock_cfg(tmp_path, pe, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib), "--va", "0x401000", "--json"])
        assert res.exit_code == 2, res.output
        assert "no native extent" in cli_payload(res)["error"]

    @pytest.mark.parametrize("single_va", [False, True])
    def test_masked_wrappers_report_all_candidate_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single_va: bool
    ) -> None:
        """Identical wrappers prove library origin without identifying a callee."""
        from rebrew.library.match import app

        pe, lib, va = _write_project(tmp_path)
        members = [
            (name + ".obj", make_coff_obj(CODE, func_symbol=name, relocs=[(8, 0x14, callee)]))
            for name, callee in (("_fread", "__fread_lk"), ("_fwrite", "__fwrite_lk"))
        ]
        lib.write_bytes(make_lib_archive(members))
        _mock_cfg(tmp_path, pe, monkeypatch)
        args = ["--lib", str(lib), "--json"]
        if single_va:
            args.extend(["--va", f"0x{va:x}"])
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 1, result.output
        report = cli_payload(result)
        finding = report if single_va else report["findings"][0]
        assert finding["symbol"] is None
        assert finding["object"] is None
        assert {candidate["symbol"] for candidate in finding["candidates"]} == {"_fread", "_fwrite"}
        assert {candidate["object"] for candidate in finding["candidates"]} == {
            f"{lib.name}:_fread.obj",
            f"{lib.name}:_fwrite.obj",
        }

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        from rebrew.library.match import app

        pe_path, lib_path, _ = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib_path), "--json"])
        assert res.exit_code == 1, res.output
        out = cli_payload(res)
        assert out["count"] == 1
        assert out["findings"][0]["symbol"] == "_mylibfn"

    def test_configured_archive_is_project_relative(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A path spec names a file under the root, from any directory, with either separator."""
        from rebrew.library.match import app

        pe_path, lib_path, _ = _write_project(tmp_path)
        (tmp_path / "libs").mkdir()
        lib_path.rename(tmp_path / "libs" / "mylib.lib")
        cfg = _mock_cfg(tmp_path, pe_path, monkeypatch)
        cfg.external_libs = {"MYLIB": "libs\\mylib.lib"}
        monkeypatch.chdir(tmp_path / "reversed")
        res = CliRunner().invoke(app, ["--json"])
        assert res.exit_code == 1, res.output
        assert [f["symbol"] for f in cli_payload(res)["findings"]] == ["_mylibfn"]

    def test_static_helper_symbol_detected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression: MSVC marks helpers like _initterm STATIC; they are
        absent from the archive symbol index and must still be matched."""
        from rebrew.library.match import app

        image_base = 0x400000
        text_va = 0x1000
        code = bytes(range(0x30, 0x58))  # helper body at offset 0
        pe = tmp_path / "target.dll"
        pe.write_bytes(make_pe(code, image_base=image_base, text_va=text_va))
        lib = tmp_path / "mylib.lib"
        # external _myfunc occupies offset 0..3 and returns; the STATIC helper
        # follows (code that ran into it would make it a label of _myfunc).
        blob = make_coff_obj(
            b"\x90\x90\x90\xc3" + code,
            func_symbol="_myfunc",
            section_symbols=[("_static_helper", 4)],
        )
        lib.write_bytes(make_lib_archive([("lib.obj", blob)]))
        src = tmp_path / "reversed"
        src.mkdir(exist_ok=True)
        va = image_base + text_va
        (src / "function_structure.json").write_text(json.dumps([{"va": va, "size": len(code)}]))
        write_source(
            src / "foo.c",
            f"/* ADDRESS: SERVER 0x{va:x} */\nint foo(void) {{ return 0; }}\n",
            encoding="utf-8",
            metadata_fields={f"SERVER.0x{va:x}": {"kind": "FUNCTION"}},
        )
        _mock_cfg(tmp_path, pe, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib)])
        assert res.exit_code == 1, res.output
        assert "_static_helper" in res.output

    def test_missing_lib_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.library.match import app

        pe_path, _, _ = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--json"])
        assert res.exit_code == 2, res.output
        assert cli_payload(res)["error"].startswith("nothing to check against: pass --lib")

    def test_bad_va_is_json_usage_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.match import app

        pe_path, lib_path, _ = _write_project(tmp_path)
        _mock_cfg(tmp_path, pe_path, monkeypatch)
        res = CliRunner().invoke(app, ["--lib", str(lib_path), "--va", "zz", "--json"])
        assert res.exit_code == 2, res.output
        assert cli_payload(res)["error"] == "Invalid hex VA: 'zz'"


class TestLoadAllowlist:
    def test_none_is_empty(self) -> None:
        from rebrew.library.match import load_allowlist

        assert load_allowlist(None) == set()

    def test_hex_entries_comments_and_blanks(self, tmp_path: Path) -> None:
        from rebrew.library.match import load_allowlist

        p = tmp_path / "allow.txt"
        p.write_text("# known CRT\n0x401000\n\n  0x401010  # inline\n", encoding="utf-8")
        assert load_allowlist(p) == {0x401000, 0x401010}

    def test_utf8_bom_is_tolerated(self, tmp_path: Path) -> None:
        from rebrew.library.match import load_allowlist

        p = tmp_path / "allow.txt"
        p.write_bytes("\ufeff0x401000\n".encode())
        assert load_allowlist(p) == {0x401000}

    def test_malformed_entry_exits_cleanly(self, tmp_path: Path) -> None:
        import typer

        from rebrew.library.match import load_allowlist

        p = tmp_path / "allow.txt"
        p.write_text("0x401000\nnot-a-va\n", encoding="utf-8")
        with pytest.raises(typer.Exit):
            load_allowlist(p, json_mode=True)


class TestMatchBytesRelocGuard:
    @pytest.mark.parametrize("leading", [False, True])
    def test_masked_and_unmasked_candidates(self, leading: bool) -> None:
        from rebrew.library.match import match_bytes, match_leading_body

        data = bytes(range(16))
        changed = bytes([255]) + data[1:]
        index = {
            "plain": [("a", data, set()), ("a", data, set())],
            "different": [("b", changed, set())],
            "masked": [("c", changed, {0, 1, 2, 3, 4, 5, 6, 7, -1, 100})],
            "too_masked": [("d", data, set(range(9)))],
        }
        match = match_leading_body if leading else match_bytes
        assert match(index, data) == [("plain", "a"), ("masked", "c")]

    def test_partial_head_buckets_preserve_order_and_short_probes(self) -> None:
        from rebrew.library.match import match_bytes, match_complete_body, match_leading_body

        data = b"\x55\x8b" + b"\x42" * 10
        index = {
            "second_masked": [("a", b"\x55\xff" + data[2:], {1})],
            "both_masked": [("b", b"\xff\xff" + data[2:], {0, 1})],
            "exact": [("c", data, set())],
            "first_masked": [("d", b"\xff\x8b" + data[2:], {0})],
            "wrong_second": [("e", b"\xff\xfe" + data[2:], {0})],
        }
        expected = [(symbol, entries[0][0]) for symbol, entries in index.items()]
        for match in (match_bytes, match_complete_body, match_leading_body):
            assert match(index, data) == expected[:-1]
        assert match_bytes(index, data[:1], min_bytes=1, min_fixed_fraction=0.0) == expected

    @pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 128, 129])
    def test_padding_scan_stops_at_code_across_chunk_boundaries(self, length: int) -> None:
        from rebrew.library.match import _pad_start

        prefix = b"\x90\xcc\x00"
        padding = (b"\x90\xcc" * length)[:length]
        assert _pad_start(prefix + padding) == len(prefix)
        assert _pad_start(padding) == 0

    def test_complete_body_padding_limit_and_relocations(self) -> None:
        from rebrew.library.match import match_complete_body

        index = {
            "padded": [("a", CODE + b"\x90" * 15, set())],
            "too_long": [("b", CODE + b"\x90" * 16, set())],
            "relocated_padding": [("c", CODE + b"\xcc", {len(CODE)})],
            "non_padding": [("d", CODE + b"\x40", set())],
        }
        assert match_complete_body(index, CODE) == [("padded", "a")]

    def test_leading_body_keeps_longest_ties(self) -> None:
        from rebrew.library.match import match_leading_body

        index = {
            "short": [("s.obj", CODE[:8], set())],
            "read": [("r.obj", CODE[:12], set())],
            "write": [("w.obj", CODE[:12], set()), ("w.obj", CODE[:12], set())],
            "different": [("d.obj", b"\xff" * 20, set())],
        }
        assert match_leading_body(index, CODE) == [("read", "r.obj"), ("write", "w.obj")]

    @pytest.mark.parametrize("leading", [False, True])
    def test_unmasked_mismatch_rejects_when_all_relocs_are_in_window(self, leading: bool) -> None:
        """Relocation masks cover only their own offsets: a body that differs at an
        unmasked byte is not a match even when every reloc lies inside the window."""
        from rebrew.library.match import match_bytes, match_leading_body

        data = bytes(range(16))
        body = bytearray(data)
        body[12] ^= 0xFF
        index = {"sym": [("obj", bytes(body), {0, 1, 2, 3})]}
        match = match_leading_body if leading else match_bytes
        assert match(index, data) == []
        body[12] = data[12]
        body[2] ^= 0xFF  # a differing byte under a mask is still a match
        index = {"sym": [("obj", bytes(body), {0, 1, 2, 3})]}
        assert match(index, data) == [("sym", "obj")]

    def test_relocs_beyond_window_do_not_reject_a_match(self) -> None:
        """Reloc offsets past the compared window must not tighten the
        mostly-relocation guard: only masks inside [0, len(data)) matter."""
        from rebrew.library.match import match_bytes

        body = bytes(range(20))
        data = body[:16]
        # 8 in-range relocs (bytes 0..7) and one far past the window.
        relocs = {0, 1, 2, 3, 4, 5, 6, 7, 100}
        index = {"sym": [("obj", body, relocs)]}
        # In-range fixed bytes = 16 - 8 = 8 == 0.5 * 16, so the match stands;
        # the old `len(data) - len(relocs)` guard computed 7 and skipped it.
        assert match_bytes(index, data) == [("sym", "obj")]

    def test_fixed_fraction_uses_exact_decimal_cut_not_float_product(self) -> None:
        """84996/100000 sits below the decimal 0.85 cut (same case as
        ``library.presence.classify``). Cross-multiply must refuse it and
        accept the exact 85000/100000 boundary; ``0.5`` stays exact too."""
        from rebrew.library.match import _enough_fixed_bytes

        assert _enough_fixed_bytes(84_996, 100_000, 0.85) is False
        assert _enough_fixed_bytes(85_000, 100_000, 0.85) is True
        assert _enough_fixed_bytes(8, 16, 0.5) is True
        assert _enough_fixed_bytes(7, 16, 0.5) is False

    def test_matchers_apply_exact_fixed_byte_threshold(self) -> None:
        from rebrew.library.match import match_bytes, match_complete_body

        data = b"\x55" * 100
        index = {
            "at_cut": [("a", data, set(range(15)))],
            "below_cut": [("b", data, set(range(16)))],
            "fully_masked": [("c", data, set(range(100)))],
        }
        for match in (match_bytes, match_complete_body):
            assert match(index, data, min_fixed_fraction=0.85) == [("at_cut", "a")]
        assert match_bytes(index, data, min_fixed_fraction=0.0) == [
            ("at_cut", "a"),
            ("below_cut", "b"),
            ("fully_masked", "c"),
        ]
        assert match_complete_body(index, data, min_fixed_fraction=0.0) == [
            ("at_cut", "a"),
            ("below_cut", "b"),
        ]

    def test_concurrent_probes_over_distinct_indexes_stay_separate(self) -> None:
        """Request threads probing different indexes must never receive a
        peer's buckets: the one-slot memo is shared mutable state, so its
        check and publish run under one lock (free-threaded builds have no
        GIL to hide a torn publish)."""
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.library.match import Index, match_bytes

        def make(tag: str, head: int) -> tuple[Index, bytes, list[tuple[str, str]]]:
            body = bytes([head, head + 1]) + bytes(range(14))
            index: Index = {f"sym_{tag}_{i}": [("o", body, set())] for i in range(64)}
            index[f"target_{tag}"] = [("o", body, set())]
            expected = [(f"sym_{tag}_{i}", "o") for i in range(64)] + [(f"target_{tag}", "o")]
            return index, body, expected

        idx_a, body_a, exp_a = make("a", 0xAA)
        idx_b, body_b, exp_b = make("b", 0x11)

        def probe(worker: int) -> None:
            for step in range(200):
                if (worker + step) % 2 == 0:
                    assert match_bytes(idx_a, body_a) == exp_a
                else:
                    assert match_bytes(idx_b, body_b) == exp_b

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(probe, range(8)))

    @pytest.mark.parametrize(
        "fraction",
        [float("nan"), float("inf"), -0.1, True, "0.5", None],
    )
    def test_corrupt_fraction_never_matches(self, fraction: object) -> None:
        from rebrew.library.match import _enough_fixed_bytes

        assert _enough_fixed_bytes(8, 16, fraction) is False  # ty: ignore[invalid-argument-type] -- corrupt fraction values are the refusal under test


class TestOrderedSectionTiling:
    def test_consumes_sections_in_order_across_alignment_padding(self) -> None:
        from rebrew.library.gen_flirt_pat import CodeSection
        from rebrew.library.match import tile_sections

        first = CodeSection(1, ".text", b"\x55", frozenset(), 1)
        second = CodeSection(2, ".text", b"\x8b", frozenset(), 4)
        entries = [("first.obj", first), ("second.obj", second)]
        window = b"\x55\xcc\x90\x00\x8b\x90"
        assert tile_sections(window, len(window), 0x1000, entries, ordered=True) == [
            (0, "first.obj", first),
            (4, "second.obj", second),
        ]
        assert tile_sections(window, 4, 0x1000, entries, ordered=True) is None
        assert tile_sections(window, len(window), 0x1000, entries[::-1], ordered=True) is None


class TestUnorderedSectionTiling:
    def test_compares_complete_sections_with_and_without_relocations(self) -> None:
        from rebrew.library.gen_flirt_pat import CodeSection
        from rebrew.library.match import tile_sections

        plain = CodeSection(1, ".text", b"\x55\x8b", frozenset(), 1)
        masked = CodeSection(2, ".text", b"\x01\x89\xc3", frozenset({0}), 1)
        misleading = CodeSection(3, ".text", b"\x55\x8a", frozenset(), 1)
        entries = [("masked.obj", masked), ("plain.obj", plain), ("wrong.obj", misleading)]
        window = b"\x55\x8b\x7f\x89\xc3"
        assert tile_sections(window, len(window), 0x1000, entries, ordered=False) == [
            (0, "plain.obj", plain),
            (2, "masked.obj", masked),
        ]
        assert tile_sections(window[:-1], len(window) - 1, 0x1000, entries, ordered=False) is None

    def test_two_byte_buckets_preserve_duplicate_section_ties(self) -> None:
        from rebrew.library.gen_flirt_pat import CodeSection
        from rebrew.library.match import tile_sections

        first_masked = CodeSection(1, ".text", b"\x00\x89", frozenset({0}), 1)
        second_masked = CodeSection(1, ".text", b"\x55\x88", frozenset({1}), 1)
        exact = CodeSection(1, ".text", b"\x55\x89", frozenset(), 1)
        entries = [("same.obj", section) for section in (first_masked, second_masked, exact)]
        unrelated = CodeSection(3, ".text", b"\x55\x99", frozenset(), 1)
        entries.extend((f"other{i}.obj", unrelated) for i in range(16))
        assert tile_sections(b"\x55\x89", 2, 0x1000, entries, ordered=False) == [
            (0, "same.obj", second_masked),
        ]
        short = CodeSection(2, ".text", b"\x55", frozenset(), 1)
        assert tile_sections(b"\x55", 1, 0x1000, [("short.obj", short)], ordered=False) == [
            (0, "short.obj", short),
        ]


class TestIndexObjects:
    """Loose .obj indexing for libraries vendored as source (no .LIB)."""

    def test_matches_a_named_object(self, tmp_path: Path) -> None:
        from rebrew.library.match import index_objects

        obj = tmp_path / "mylib.obj"
        obj.write_bytes(make_coff_obj(LIB_CODE, func_symbol="_mylibfn"))
        index = index_objects([obj])
        assert "_mylibfn" in index
        name, body, _relocs = index["_mylibfn"][0]
        assert name == "mylib.obj"
        assert body == LIB_CODE

    def test_short_file_is_skipped(self, tmp_path: Path) -> None:
        """A truncated object is skipped with a note, not a crash."""
        from rebrew.library.match import index_objects

        obj = tmp_path / "stub.obj"
        obj.write_bytes(b"\x00\x00\x00\x00")
        assert index_objects([obj]) == {}


class TestVendoredObjects:
    """Which objects in a build database come from a source-vendored tree."""

    def _db(self, tmp_path: Path, entries: list[dict[str, str]]) -> Path:
        import json

        db = tmp_path / "build" / "compile_commands.json"
        db.parent.mkdir(parents=True, exist_ok=True)
        db.write_text(json.dumps(entries), encoding="utf-8")
        return db

    def test_picks_only_references_entries(self, tmp_path: Path) -> None:
        from rebrew.library.match import vendored_objects

        vendored_obj = tmp_path / "build" / "ref.obj"
        own_obj = tmp_path / "build" / "own.obj"
        vendored_obj.parent.mkdir(parents=True, exist_ok=True)
        vendored_obj.write_bytes(b"x")
        own_obj.write_bytes(b"x")
        db = self._db(
            tmp_path,
            [
                {
                    "directory": str(tmp_path),
                    "file": "/proj/references/zlib/adler32.c",
                    "command": f"cl /c /Fo{vendored_obj} /proj/references/zlib/adler32.c",
                },
                {
                    "directory": str(tmp_path),
                    "file": "/proj/src/main.c",
                    "command": f"cl /c /Fo{own_obj} /proj/src/main.c",
                },
            ],
        )
        assert vendored_objects(db, tmp_path) == [vendored_obj]

    @pytest.mark.parametrize("relative", [False, True])
    @pytest.mark.parametrize("separator", ["", ":", ": "])
    def test_quoted_object_paths_preserve_spaces(
        self, tmp_path: Path, relative: bool, separator: str
    ) -> None:
        from rebrew.library.match import vendored_objects

        obj = tmp_path / "build" / "vendor output" / "ref.obj"
        obj.parent.mkdir(parents=True)
        obj.write_bytes(b"object")
        output = obj.relative_to(tmp_path) if relative else obj
        db = self._db(
            tmp_path,
            [
                {
                    "directory": str(tmp_path),
                    "file": "/proj/references/x.c",
                    "command": f'cl /c /Fo{separator}"{output}" /proj/references/x.c',
                }
            ],
        )
        assert vendored_objects(db, tmp_path) == [obj]

    def test_missing_database_is_empty(self, tmp_path: Path) -> None:
        from rebrew.library.match import vendored_objects

        assert vendored_objects(tmp_path / "nope.json", tmp_path) == []

    def test_malformed_database_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.library.match import vendored_objects

        db = tmp_path / "compile_commands.json"
        db.write_text("[{", encoding="utf-8")
        with caplog.at_level("WARNING", logger="rebrew.library.match"):
            assert vendored_objects(db, tmp_path) == []
        assert "unreadable build database" in caplog.text

    def test_relative_output_resolves_against_directory(self, tmp_path: Path) -> None:
        from rebrew.library.match import vendored_objects

        (tmp_path / "build").mkdir()
        (tmp_path / "build" / "ref.obj").write_bytes(b"x")
        db = self._db(
            tmp_path,
            [
                {
                    "directory": str(tmp_path),
                    "file": "/proj/references/x.c",
                    "command": "cl /c /Fobuild/ref.obj /proj/references/x.c",
                }
            ],
        )
        assert vendored_objects(db, tmp_path) == [tmp_path / "build" / "ref.obj"]


class TestStockLib:
    """Docker stock-LIB extraction plus the SHA-256 stock check."""

    def _runtime(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import shutil

        import rebrew.library.match as lm

        monkeypatch.setattr(lm, "container_runtime", lambda: "docker")
        monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    @pytest.mark.parametrize("directories", [("Lib",), ("LIB",), ("lib",), ("LIB", "lib")])
    def test_stock_directory_case_is_resolved_without_guessing_ambiguous_siblings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directories: tuple[str, ...]
    ) -> None:
        import subprocess

        import rebrew.library.match as lm
        from rebrew.compiler.toolchain import ToolchainError

        self._runtime(monkeypatch)
        root = tmp_path / "bcc50"
        for spelling in directories:
            library_dir = root / spelling
            library_dir.mkdir(parents=True)
            (library_dir / "CW32.LIB").write_bytes(b"!<arch>\n")
        monkeypatch.setattr(
            lm, "stock_lib_dir", lambda profile, name: ("test/image", str(root / "Lib"))
        )
        dest = tmp_path / ".scratch" / "cw32.LIB"

        def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "-c" not in argv:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
            start = argv.index("-c")
            # Run the actual lookup/copy shell against the temporary image tree.
            script = argv[start + 1].replace('"/out/$3"', '"$3"')
            return subprocess.run(
                ["sh", "-c", script, "sh", argv[-3], argv[-2], str(dest.parent / argv[-1])],
                capture_output=True,
                text=True,
                check=False,
            )

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        if len(directories) > 1:
            with pytest.raises(ToolchainError, match="several library directories"):
                lm.ensure_stock_lib(dest, profile="borland-5.0", name="cw32.lib")
            assert not dest.exists()
        else:
            assert lm.ensure_stock_lib(dest, profile="borland-5.0", name="cw32.lib")
            assert dest.read_bytes() == b"!<arch>\n"

    def test_cache_path_is_scoped_to_the_profile(self, tmp_path: Path) -> None:
        """Two profiles must not share one extracted archive.

        The archive's bytes come from the profile's image and
        ``ensure_stock_lib`` accepts any file already at the path, so a
        name-only key made the first extraction outlive every later profile.
        """
        import rebrew.library.match as lm

        first = lm.stock_lib_cache(tmp_path, "LIBCMT.LIB", "msvc-6.0")
        second = lm.stock_lib_cache(tmp_path, "LIBCMT.LIB", "msvc-6.0-sp6")
        assert first != second
        assert first.name == "msvc-6.0_libcmt_stock.LIB"
        assert first.parent == tmp_path / ".scratch"

    def test_ensure_stock_lib_extracts_from_registry_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        seen: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            seen.append(list(argv))
            # The container copies to a staging name beside the destination;
            # the host renames it into place only after a complete archive.
            (dest.parent / argv[-1]).write_bytes(b"!<arch>\n")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True
        argv = seen[0]
        assert "rebrew/msvc:6.0-sp6-win32" in argv
        assert "/opt/msvc6.0-sp6/VC98/Lib" in argv
        assert "LIBCMT.LIB" in argv
        assert "--network=none" in argv
        # The mount source is resolved, so a relative or symlinked scratch dir
        # still names one absolute host path (docker reads a relative -v source
        # against the daemon's cwd, not rebrew's).
        assert f"{dest.parent.resolve()}:/out" in argv

    def test_ensure_stock_lib_replaces_a_partial_cached_archive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A copy killed mid-transfer must not be reused as the toolchain library."""
        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        dest.parent.mkdir()
        dest.write_bytes(b"!<arch>\npartial")
        complete = b"!<arch>\n"

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            (dest.parent / argv[-1]).write_bytes(complete)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True
        assert dest.read_bytes() == complete
        assert lm.stock_lib_valid(dest) is True

    def test_ensure_stock_lib_rejects_a_truncated_extraction(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A member that ends past EOF is not published as the cached archive."""
        import rebrew.library.match as lm
        from rebrew.compiler.toolchain import ToolchainError

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            header = b"member/".ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
            header += b"644".ljust(8) + b"100".ljust(10) + b"`\n"
            (dest.parent / argv[-1]).write_bytes(b"!<arch>\n" + header)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        with pytest.raises(ToolchainError, match="complete archive"):
            lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert not dest.exists()

    def test_ensure_stock_lib_reextracts_after_image_retag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A tag rebuilt under the same profile must not serve the old image's bytes.

        The cache path is keyed by profile, so validity alone outlived the
        extraction's image; the digest sidecar (keyed by image id) is what
        proves currency, and a miss under the current id re-extracts and
        records the new bytes so the next call reuses them container-free.
        """
        import hashlib

        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        dest.parent.mkdir()
        dest.write_bytes(b"!<arch>\n")
        image_id = "sha256:" + "ab" * 32
        monkeypatch.setattr(lm, "_stock_image_id", lambda runtime, image: image_id)
        runs: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            runs.append(list(argv))
            (dest.parent / argv[-1]).write_bytes(b"!<arch>\n")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True
        assert len(runs) == 1
        recorded = lm._stock_digests(dest.parent / lm.STOCK_DIGEST_CACHE)
        key = f"{image_id}|/opt/msvc6.0-sp6/VC98/Lib|LIBCMT.LIB"
        assert recorded[key] == hashlib.sha256(dest.read_bytes()).hexdigest()
        # Proven current now: a second call reuses without a container run.
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True
        assert len(runs) == 1

    def test_ensure_stock_lib_reextracts_a_hand_edited_copy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bytes that no longer match the recorded digest are not reused as stock."""
        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        dest.parent.mkdir()
        dest.write_bytes(b"!<arch>\n")
        monkeypatch.setattr(lm, "_stock_image_id", lambda runtime, image: "sha256:" + "ab" * 32)
        lm._store_stock_digest(
            dest.parent / lm.STOCK_DIGEST_CACHE,
            f"{'sha256:' + 'ab' * 32}|/opt/msvc6.0-sp6/VC98/Lib|LIBCMT.LIB",
            "64" * 32,
        )
        runs: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            runs.append(list(argv))
            (dest.parent / argv[-1]).write_bytes(b"!<arch>\n")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True
        assert len(runs) == 1

    def test_ensure_stock_lib_reuses_without_readable_image_id(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Unreadable identity keeps the offline structural reuse contract."""
        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        dest.parent.mkdir()
        dest.write_bytes(b"!<arch>\n")
        monkeypatch.setattr(lm, "_stock_image_id", lambda runtime, image: None)

        def fail_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            raise AssertionError("container must not run for a structurally valid copy")

        monkeypatch.setattr(lm, "run_process_group", fail_run)
        assert lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB") is True

    def test_ensure_stock_lib_timeout_kills_container(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A timed-out extract must kill its container, not orphan it under dockerd."""
        import subprocess as sp

        import rebrew.compiler.toolchain as tc
        import rebrew.library.match as lm
        from rebrew.compiler.toolchain import ToolchainError

        self._runtime(monkeypatch)
        dest = tmp_path / ".scratch" / "libcmt_stock.LIB"
        seen: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            seen.append(list(argv))
            raise sp.TimeoutExpired(argv, 120)

        killed: list[tuple[str, str]] = []
        monkeypatch.setattr(
            tc, "kill_container", lambda name, **kw: killed.append((name, kw.get("runtime", "")))
        )
        monkeypatch.setattr(lm, "run_process_group", fake_run)
        with pytest.raises(ToolchainError, match="timed out"):
            lm.ensure_stock_lib(dest, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert killed == [(seen[0][seen[0].index("--name") + 1], "docker")]
        assert not dest.exists()

    def test_assert_library_is_stock_runs_offline_read_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        path = tmp_path / "libcmt_stock.LIB"
        path.write_bytes(b"STOCK")
        seen: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            seen.append(list(argv))
            return SimpleNamespace(returncode=0, stdout="aaaa  stock\naaaa  /out/x\n", stderr="")

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        hashing = next(argv for argv in seen if "run" in argv)
        assert "--network=none" in hashing
        assert f"{tmp_path.resolve()}:/out:ro" in hashing

    def test_stock_digest_is_cached_per_image_and_local_copy_rechecked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        import typer

        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        path = tmp_path / "libcmt_stock.LIB"
        path.write_bytes(b"STOCK")
        digest = hashlib.sha256(b"STOCK").hexdigest()
        runs: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            if "inspect" in argv:
                return SimpleNamespace(returncode=0, stdout="sha256:abc\n", stderr="")
            runs.append(list(argv))
            return SimpleNamespace(
                returncode=0, stdout=f"{digest}  stock\n{digest}  /out/x\n", stderr=""
            )

        monkeypatch.setattr(lm, "run_process_group", fake_run)
        lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert len(runs) == 1
        path.write_bytes(b"EDITED")
        with pytest.raises(typer.Exit) as exc:
            lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert exc.value.exit_code == 2
        assert "differs from the toolchain's stock LIBCMT.LIB" in exc.value.message  # ty: ignore[missing-attribute]
        assert len(runs) == 1

    def test_assert_library_is_stock_rejects_divergent_copy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import typer

        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        path = tmp_path / "libcmt_stock.LIB"
        path.write_bytes(b"EDITED")
        monkeypatch.setattr(
            lm,
            "run_process_group",
            lambda argv, **kw: SimpleNamespace(
                returncode=0, stdout="aaaa  stock\nbbbb  /out/x\n", stderr=""
            ),
        )
        with pytest.raises(typer.Exit) as exc:
            lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert exc.value.exit_code == 2
        assert "differs from the toolchain's stock LIBCMT.LIB" in exc.value.message  # ty: ignore[missing-attribute]

    def test_assert_library_is_stock_errors_on_one_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A run that hashes fewer than two files is an error, not a pass."""
        import typer

        import rebrew.library.match as lm

        self._runtime(monkeypatch)
        path = tmp_path / "libcmt_stock.LIB"
        path.write_bytes(b"STOCK")
        monkeypatch.setattr(
            lm,
            "run_process_group",
            lambda argv, **kw: SimpleNamespace(returncode=0, stdout="aaaa  stock\n", stderr=""),
        )
        with pytest.raises(typer.Exit) as exc:
            lm.assert_library_is_stock(path, profile="msvc-6.0-sp6", name="LIBCMT.LIB")
        assert exc.value.exit_code == 2
        assert "cannot verify libcmt_stock.LIB against" in exc.value.message  # ty: ignore[missing-attribute]
        assert "the image did not hash both files" in exc.value.message  # ty: ignore[missing-attribute]


@pytest.mark.parametrize("failure", ["missing_extent", "unreadable_bytes"])
def test_batch_match_fails_closed_for_unchecked_functions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from rebrew.library.match import app

    pe, lib, va = _write_project(tmp_path)
    _mock_cfg(tmp_path, pe, monkeypatch)
    if failure == "missing_extent":
        (tmp_path / "reversed" / "function_structure.json").write_text("[]")
    else:

        def fail_extract(*args, **kwargs):
            raise ValueError("bad native address")

        monkeypatch.setattr("rebrew.formats.binary_loader.extract_bytes_at_va", fail_extract)
    result = CliRunner().invoke(app, ["--lib", str(lib), "--json"])
    assert result.exit_code == 2, result.output
    report = cli_payload(result)
    assert report["count"] == 0
    assert report["unchecked"][0]["va"] == f"0x{va:08x}"
    assert report["unchecked"][0]["reason"]


class TestCoffAliasResolution:
    def test_deferred_aliases_see_the_same_bodies_as_archive_order_passes(self) -> None:
        from rebrew.library.match import Index, _resolve_aliases

        index: Index = {"root": [("root.obj", b"a", set())], "extra": [("extra.obj", b"b", set())]}
        _resolve_aliases(
            index,
            [
                ("early", "joined", "early.obj"),
                ("joined", "root", "join.obj"),
                ("later", "joined", "later.obj"),
                ("joined", "extra", "extend.obj"),
                ("cycle_a", "cycle_b", "a.obj"),
                ("cycle_b", "cycle_a", "b.obj"),
                ("missing_alias", "missing", "missing.obj"),
            ],
        )
        assert list(index) == ["root", "extra", "joined", "later", "early"]
        assert index["later"] == [("later.obj -> join.obj -> root.obj", b"a", set())]
        assert index["early"] == [
            ("early.obj -> join.obj -> root.obj", b"a", set()),
            ("early.obj -> extend.obj -> extra.obj", b"b", set()),
        ]
