"""Unit tests for ``rebrew match-lib`` (archive extraction, matching, flag-grid, and metadata apply)."""

from __future__ import annotations

import json
import types
from typing import Any
lazy from pathlib import Path

from typer.testing import CliRunner
lazy import pytest

from rebrew.match_lib import (
    LibraryMatch,
    TargetFunction,
    app,
    apply_library_matches,
    build_flag_grid,
    extract_ar_members,
    match_object_files,
    probe_flag_grid,
)
from rebrew.metadata.functions import load_metadata, update_statuses_batch


def _make_ar_member(name: str, data: bytes) -> bytes:
    header = (f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data):<10}`\n").encode("ascii")
    pad = b"\n" if len(data) & 1 else b""
    return header + data + pad


def _build_ar(members: list[tuple[str, bytes]]) -> bytes:
    return b"!<arch>\n" + b"".join(_make_ar_member(n, d) for n, d in members)


class TestArchiveExtraction:
    def test_extracts_standard_gnu_long_and_bsd_members(self, tmp_path: Path) -> None:
        elf_a = b"\x7fELF" + b"\x01" * 17  # odd size -> tests 2-byte alignment padding
        elf_b = b"\x7fELF" + b"\x02" * 20
        bsd_name = b"very_long_bsd_member_name.o\x00"
        elf_c = b"\x7fELF" + b"\x03" * 16

        strtab = b"very_long_gnu_member_name.o/\n"
        archive_bytes = _build_ar(
            [
                ("/", b"\x00\x00\x00\x00"),  # symbol table -> skipped
                ("//", strtab),  # GNU long filename table
                ("short.o/", elf_a),
                ("/0", elf_b),
                (f"#1/{len(bsd_name)}", bsd_name + elf_c),
                ("README.txt/", b"not an object"),  # non-object -> skipped
            ]
        )
        ar_path = tmp_path / "libsample.a"
        ar_path.write_bytes(archive_bytes)

        out = extract_ar_members(ar_path, tmp_path / "out")
        assert len(out) == 3
        assert [p.read_bytes() for p in out] == [elf_a, elf_b, elf_c]
        assert out[0].name.endswith("short.o")
        assert out[1].name.endswith("very_long_gnu_member_name.o")
        assert out[2].name.endswith("very_long_bsd_member_name.o")

    def test_standalone_object_passthrough(self, tmp_path: Path) -> None:
        obj = tmp_path / "single.o"
        obj.write_bytes(b"\x7fELF" + b"\x00" * 32)
        assert extract_ar_members(obj, tmp_path / "out") == [obj]


class TestFlagGrid:
    def test_build_flag_grid_replaces_opt_and_expands_cartesian(self) -> None:
        grid = build_flag_grid("-mthumb -O2 -Wall")
        assert len(grid) == 20
        assert all("-O2" not in c or c.count("-O") == 1 for c in grid)
        assert "-mthumb -Wall -O0" in grid
        assert "-mthumb -Wall -O3" in grid
        assert "-mthumb -Wall -O3 -DNDEBUG" in grid
        assert "-mthumb -Wall -O3 -DNDEBUG -fPIC" in grid
        assert "-mthumb -Wall -Os -fPIC -fno-exceptions" in grid
        # Does not duplicate -DNDEBUG if already present in base_cflags.
        dedup_grid = build_flag_grid("-mthumb -DNDEBUG -O2")
        assert all(c.count("-DNDEBUG") == 1 for c in dedup_grid if "-DNDEBUG" in c)

    def test_probe_flag_grid_selects_winning_cflags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "lib.cpp"
        src.write_text("int foo(void) { return 42; }\n", encoding="utf-8")

        target_bytes = b"\x2a\x20\x70\x47\x00\xbf\x00\xbf\x00\xbf\x00\xbf"
        target_funcs = [
            TargetFunction(va=0x1000, size=len(target_bytes), name="foo", raw_bytes=target_bytes)
        ]

        def fake_compile(
            cfg: Any,
            source_path: Any,
            cflags: Any,
            workdir: Any,
            **kwargs: Any,
        ) -> tuple[str | None, str]:
            out_obj = Path(workdir) / (kwargs.get("obj_name") or "out.o")
            # Only `-Os` + `-fPIC` produces the exact bytes.
            if "-Os" in str(cflags) and "-fPIC" in str(cflags):
                out_obj.write_bytes(b"WIN")
            else:
                out_obj.write_bytes(b"LOSE")
            return str(out_obj), ""

        monkeypatch.setattr("rebrew.match_lib.compile_to_obj", fake_compile)
        monkeypatch.setattr("rebrew.match_lib.list_obj_defined_functions", lambda p: ["foo"])
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda p, sym: (
                (target_bytes, {}, [])
                if Path(p).read_bytes() == b"WIN"
                else (b"\x00" * len(target_bytes), {}, [])
            ),
        )

        cfg = types.SimpleNamespace(cflags="-mthumb -O2", compiler_profile="gcc-12.3.0")
        winning, results = probe_flag_grid(cfg, [src], target_funcs, seed_limit=1)  # type: ignore[arg-type]
        assert "-Os" in winning and "-fPIC" in winning
        assert len(results) == 20
        assert max(r.matched for r in results) == 1


class TestObjectMatching:
    def test_symbol_exact_reloc_and_stripped_byte_matching(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "lib.o"
        obj.write_bytes(b"dummy")

        exact_bytes = bytes(range(16))
        reloc_obj_bytes = bytes(
            [0x10, 0x20, 0x30, 0x40, 0x00, 0x00, 0x00, 0x00, 0x90, 0x91, 0x92, 0x93]
        )
        reloc_tgt_bytes = bytes(
            [0x10, 0x20, 0x30, 0x40, 0xDE, 0xAD, 0xBE, 0xEF, 0x90, 0x91, 0x92, 0x93]
        )
        # Tiny reloc-heavy wrapper (12 bytes with 2 relocs -> only 4 unmasked bytes):
        # must NOT false-match in stripped byte-only mode.
        tiny_wrapper_obj = bytes(
            [0x08, 0xB5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xBD]
        )
        tiny_wrapper_tgt = bytes(
            [0x08, 0xB5, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x08, 0xBD]
        )

        target_funcs = [
            TargetFunction(va=0x1000, size=16, name="memcpy", raw_bytes=exact_bytes),
            TargetFunction(va=0x2000, size=12, name="fcn.00002000", raw_bytes=reloc_tgt_bytes),
            TargetFunction(va=0x3000, size=12, name="unrelated_fn", raw_bytes=tiny_wrapper_tgt),
        ]

        sym_map = {
            "memcpy": (exact_bytes, {}, []),
            "init_helper": (reloc_obj_bytes, {4: "callee"}, []),
            "__env_lock": (tiny_wrapper_obj, {2: "a", 6: "b"}, []),
        }
        monkeypatch.setattr("rebrew.match_lib.list_obj_defined_functions", lambda _p: list(sym_map))
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda _p, sym: sym_map[sym],
        )

        matches = match_object_files([obj], target_funcs, min_stripped_size=8, cflags="-Os")
        assert [(m.va, m.symbol, m.status, m.match_mode) for m in matches] == [
            (0x1000, "memcpy", "EXACT", "symbol"),
            (0x2000, "init_helper", "RELOC", "bytes"),
        ]


class TestApplyAndCli:
    def test_apply_writes_library_rows_without_clobbering_existing(self, tmp_path: Path) -> None:
        cfg = types.SimpleNamespace(metadata_dir=tmp_path, module="MCU")
        # Seed an existing matched user function at 0x1000 that must NOT be clobbered.
        update_statuses_batch(
            tmp_path,
            [
                {
                    "module": "MCU",
                    "va": 0x1000,
                    "new_status": "EXACT",
                    "updated_by": "match",
                    "fields": {"size": 16},
                    "identity": {"kind": "FUNCTION", "file": "src/user.c", "name": "user_memcpy"},
                }
            ],
        )

        matches = [
            LibraryMatch(
                va=0x1000,
                size=16,
                symbol="memcpy",
                target_name="user_memcpy",
                status="EXACT",
                member="memcpy.o",
                match_mode="symbol",
                cflags="-Os",
            ),
            LibraryMatch(
                va=0x2000,
                size=28,
                symbol="memset",
                target_name="fcn_00002000",
                status="RELOC",
                member="memset.o",
                match_mode="bytes",
                cflags="-Os",
                reloc_count=1,
            ),
        ]

        applied, skipped = apply_library_matches(cfg, matches, note="newlib-nano 10.3")  # type: ignore[arg-type]
        assert applied == 1
        assert skipped == 1

        meta = load_metadata(tmp_path, deepcopy=False)
        # 0x1000 preserved untouched
        assert meta[("MCU", 0x1000)]["kind"] == "FUNCTION"
        assert meta[("MCU", 0x1000)]["file"] == "src/user.c"
        # 0x2000 recorded as LIBRARY
        row = meta[("MCU", 0x2000)]
        assert row["kind"] == "LIBRARY"
        assert row["status"] == "RELOC"
        assert row["size"] == 28
        assert row["note"] == "newlib-nano 10.3"
        assert row["cflags"] == "-Os"
        assert row["name"] == "memset"

    def test_cli_dry_run_vs_apply_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "memset.o"
        obj.write_bytes(b"\x7fELF" + b"\x00" * 32)
        code = bytes(range(24))
        cfg = types.SimpleNamespace(
            metadata_dir=tmp_path,
            module="MCU",
            cflags="-Os",
            target_binary=tmp_path / "fw.elf",
        )

        monkeypatch.setattr("rebrew.match_lib.require_config", lambda **_kw: cfg)
        monkeypatch.setattr(
            "rebrew.match_lib.load_target_functions",
            lambda _cfg: [TargetFunction(va=0x8007B10, size=24, name="memset", raw_bytes=code)],
        )
        monkeypatch.setattr("rebrew.match_lib.list_obj_defined_functions", lambda _p: ["memset"])
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda _p, _sym: (code, {}, []),
        )

        runner = CliRunner()
        res_dry = runner.invoke(
            app, ["--archive", str(obj), "--note", "newlib 10.3", "--dry-run", "--json"]
        )
        assert res_dry.exit_code == 0, res_dry.output
        data_dry = json.loads(res_dry.output)
        assert data_dry["matched"] == 1
        assert data_dry["exact"] == 1
        assert data_dry["applied"] == 0
        assert data_dry["dry_run"] is True
        assert not (tmp_path / "rebrew-functions.toml").exists()

        res_apply = runner.invoke(
            app, ["--archive", str(obj), "--note", "newlib 10.3", "--apply", "--json"]
        )
        assert res_apply.exit_code == 0, res_apply.output
        data_apply = json.loads(res_apply.output)
        assert data_apply["applied"] == 1
        assert data_apply["dry_run"] is False
        meta = load_metadata(tmp_path, deepcopy=False)
        assert meta[("MCU", 0x8007B10)]["kind"] == "LIBRARY"
        assert meta[("MCU", 0x8007B10)]["status"] == "EXACT"

    def test_unstripped_target_skips_by_size_cross_symbol_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "paho.o"
        obj.write_bytes(b"dummy")

        body = bytes(range(24))
        target_funcs = [
            # Named (unstripped) target function with identical bytes but different name:
            # must NOT be matched via stripped by_size fallback.
            TargetFunction(
                va=0x4000, size=24, name="Socket_setWriteContinueCallback", raw_bytes=body
            ),
            # Stripped synthetic-named target function: SHOULD still match via bytes mode.
            TargetFunction(va=0x5000, size=24, name="fcn_00005000", raw_bytes=body),
        ]

        monkeypatch.setattr(
            "rebrew.match_lib.list_obj_defined_functions",
            lambda _p: ["SSLSocket_handleOpensslInit"],
        )
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda _p, _sym: (body, {}, []),
        )

        matches = match_object_files([obj], target_funcs, min_stripped_size=8)
        assert [(m.va, m.target_name, m.match_mode) for m in matches] == [
            (0x5000, "fcn_00005000", "bytes"),
        ]

    def test_relative_include_dirs_resolved_against_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        inc_dir = tmp_path / "inc"
        inc_dir.mkdir()
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "foo.c").write_text("int foo(void) { return 1; }\n", encoding="utf-8")

        seen_includes: list[list[str] | None] = []

        def fake_compile(
            cfg: Any,
            source_path: Any,
            cflags: Any,
            workdir: Any,
            **kwargs: Any,
        ) -> tuple[str | None, str]:
            seen_includes.append(kwargs.get("extra_include_dirs"))
            return None, "missing header"

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.match_lib.compile_to_obj", fake_compile)
        cfg = types.SimpleNamespace(
            metadata_dir=tmp_path,
            module="MCU",
            cflags="-O2",
            compiler_profile="gcc-12.3.0",
            target_binary=tmp_path / "fw.elf",
        )
        monkeypatch.setattr("rebrew.match_lib.require_config", lambda **_kw: cfg)
        monkeypatch.setattr("rebrew.match_lib.load_target_functions", lambda _cfg: [])

        runner = CliRunner()
        res = runner.invoke(
            app,
            ["--source-dir", "src", "-I", "inc", "--verbose", "--json"],
        )
        assert res.exit_code == 0, res.output
        assert seen_includes == [[str(inc_dir.resolve())]]
        payload = json.loads(res.output)
        assert payload["failed"] == 1
        assert payload["compile_errors"] == [
            {"source": str(Path("src/foo.c")), "error": "missing header"}
        ]

    def test_verbose_prints_compile_stderr_in_text_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "bad.c").write_text("bad syntax\n", encoding="utf-8")

        monkeypatch.setattr(
            "rebrew.match_lib.compile_to_obj",
            lambda *_a, **_kw: (None, "bad.c:1:1: error: expected ';'"),
        )
        cfg = types.SimpleNamespace(
            metadata_dir=tmp_path,
            module="MCU",
            cflags="-O2",
            compiler_profile="gcc-12.3.0",
            target_binary=tmp_path / "fw.elf",
        )
        monkeypatch.setattr("rebrew.match_lib.require_config", lambda **_kw: cfg)
        monkeypatch.setattr("rebrew.match_lib.load_target_functions", lambda _cfg: [])

        runner = CliRunner()
        res_quiet = runner.invoke(app, ["--source-dir", str(src_dir)])
        assert res_quiet.exit_code == 0
        assert "expected ';'" not in res_quiet.output

        res_verbose = runner.invoke(app, ["--source-dir", str(src_dir), "-v"])
        assert res_verbose.exit_code == 0
        assert "expected ';'" in res_verbose.output


class TestMultiVaAndCloneMatching:
    """Multi-VA duplicate symbol matching and GCC IPA clone suffix normalization."""

    def test_matches_multiple_vas_sharing_same_symbol(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "dup.o"
        obj.write_bytes(b"\x7fELF")
        code = b"\x00\xbf\x70\x47\x00\xbf\x70\x47"

        monkeypatch.setattr("rebrew.match_lib.list_obj_defined_functions", lambda _p: ["helper"])
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda _p, _s: (code, {}, []),
        )
        targets = [
            TargetFunction(va=0x1000, size=len(code), name="helper", raw_bytes=code),
            TargetFunction(va=0x2000, size=len(code), name="helper", raw_bytes=code),
        ]
        matches = match_object_files([obj], targets)
        assert [m.va for m in matches] == [0x1000, 0x2000]
        assert all(m.status == "EXACT" for m in matches)

    def test_matches_gcc_ipa_clone_with_different_numeric_suffix(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "clone.o"
        obj.write_bytes(b"\x7fELF")
        code = b"\x10\xb5\x00\x20\x10\xbd\x00\xbf"

        monkeypatch.setattr(
            "rebrew.match_lib.list_obj_defined_functions",
            lambda _p: ["MQTTAsync_unpersistCommand.isra.0"],
        )
        monkeypatch.setattr(
            "rebrew.match_lib.parse_obj_symbol_and_relocs",
            lambda _p, _s: (code, {}, []),
        )
        targets = [
            TargetFunction(
                va=0x3000,
                size=len(code),
                name="MQTTAsync_unpersistCommand.isra.7",
                raw_bytes=code,
            ),
            TargetFunction(
                va=0x4000,
                size=len(code),
                name="MQTTAsync_unpersistCommand.isra.12",
                raw_bytes=code,
            ),
        ]
        matches = match_object_files([obj], targets)
        assert [m.va for m in matches] == [0x3000, 0x4000]
        assert matches[0].target_name == "MQTTAsync_unpersistCommand.isra.7"
        assert matches[1].target_name == "MQTTAsync_unpersistCommand.isra.12"
