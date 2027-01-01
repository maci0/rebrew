"""Tests for rebrew.buildsys.objdiff: COFF target-object synthesis + objdiff config."""

import json
import mmap
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from bin_util import make_elf, make_pe
from source_util import write_source
from typer.testing import CliRunner

import rebrew.buildsys.objdiff as objdiff_project

runner = CliRunner()


def _fake_ann(va: int, size: int, name: str, symbol: str = "", module: str = "FUNCTION") -> Any:
    from rebrew.metadata.bindings import SourceBinding

    return SourceBinding(
        va=va,
        size=size,
        name=name,
        symbol=symbol,
        module="T",
        status="STUB",
        kind=module,
        filepath="a.c",
    )


class TestWriteCoffObject:
    def test_roundtrip_i386(self, tmp_path: Path) -> None:
        """The synthesized object must be a parseable i386 COFF with the
        expected symbols and section content."""
        path = tmp_path / "f.o"
        objdiff_project.write_coff_object(
            path,
            [
                ("_first", 0, b"\x55\x8b\xec"),
                ("_second", 16, b"\xb8\x01\x00\x00\x00"),
            ],
        )
        data = path.read_bytes()
        machine, nsec, _ts, sym_off, n_syms, _optsz, _chars = struct.unpack_from("<HHIIIHH", data)
        assert machine == 0x014C
        assert nsec == 1
        assert n_syms == 2
        # Section raw data starts at 60 and holds the two blobs with padding.
        assert data[60:63] == b"\x55\x8b\xec"
        assert data[76:81] == b"\xb8\x01\x00\x00\x00"
        # Symbols: value = section offset, section 1, EXTERNAL.
        first_sym = struct.unpack_from("<8sIHHBB", data, sym_off)
        assert first_sym[1] == 0  # value
        assert first_sym[2] == 1  # section 1
        assert first_sym[4] == 2  # EXTERNAL
        assert first_sym[0].rstrip(b"\x00") == b"_first"

    def test_parseable_by_objdump(self, tmp_path: Path) -> None:
        """The object must be readable by an independent COFF parser (the
        same class of reader objdiff uses).  binutils objdump is the
        closest available proxy."""
        import shutil
        import subprocess

        if shutil.which("objdump") is None:
            pytest.skip("objdump not available")
        path = tmp_path / "f.o"
        objdiff_project.write_coff_object(
            path,
            [("_first", 0, b"\xc3"), ("_long_function_name_over_8", 16, b"\x90")],
        )
        r = subprocess.run(
            ["objdump", "-t", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert "_first" in r.stdout
        assert "_long_function_name_over_8" in r.stdout

    def test_arm_machine_parameter(self, tmp_path: Path) -> None:
        """The multi-arch path is a machine parameter, not a fork."""
        path = tmp_path / "arm.o"
        objdiff_project.write_coff_object(path, [("arm_fn", 0, b"\x00")], machine=0x01C0)
        machine = struct.unpack_from("<H", path.read_bytes(), 0)[0]
        assert machine == 0x01C0

    def test_a_non_unicode_symbol_is_refused(self, tmp_path: Path) -> None:
        """A lone surrogate cannot be encoded; replacing it would rename the symbol."""
        path = tmp_path / "bad.o"
        with pytest.raises(ValueError, match="not valid Unicode"):
            objdiff_project.write_coff_object(path, [("caf\ud800", 0, b"\xc3")])
        assert not path.exists()

    @pytest.mark.parametrize(
        "offset,match",
        [
            (-1, "negative placement offset"),
            (True, "must be an int, got bool"),
            (1.5, "must be an int, got float"),
            (0x1_0000_0000, "section limit"),
        ],
    )
    def test_unplaceable_offsets_raise(self, tmp_path: Path, offset: object, match: str) -> None:
        """A bool/float offset must not silently place, and an offset past
        the u32 COFF section size must refuse before allocating its pad."""
        path = tmp_path / "bad.o"
        with pytest.raises(ValueError, match=match):
            objdiff_project.write_coff_object(path, [("_f", offset, b"\x90")])  # ty: ignore[invalid-argument-type] -- parametrized bad offsets are the case under test
        assert not path.exists()

    def test_elf32_body_past_offset_limit_raises(self, tmp_path: Path) -> None:
        """A body just under the u32 cap still pushes ELF32 symtab/shoff
        fields past u32; refuse with ValueError, not a bare struct error."""
        # Mapped, not allocated: the refusal reads the length only.
        blob: Any = mmap.mmap(-1, 0xFFFFFFFF - 8)
        path = tmp_path / "big.o"
        with pytest.raises(ValueError, match="ELF32 offset limit"):
            objdiff_project.write_elf_object(path, [("_f", 0, blob)], pointer_size=4)
        assert not path.exists()

    def test_overlapping_placements_raise(self, tmp_path: Path) -> None:
        """Overlapping placements must fail loud, never emit a corrupt
        object (the old code skipped `symbols.append`, desyncing the symbol
        table from the section bytes)."""
        path = tmp_path / "overlap.o"
        with pytest.raises(ValueError, match="overlapping placement"):
            objdiff_project.write_coff_object(
                path,
                [("_first", 0, b"\x55\x8b\xec"), ("_overlap", 1, b"\xb8\x01")],
            )


class TestObjdiffProject:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        return SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            reversed_dir=src,
            root=tmp_path,
            target_name="T",
            metadata_dir=tmp_path,
            source_ext=".c",
            module="T",
        )

    def test_generates_units_and_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = self._cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x55\x8b\xec\x5d\xc3"))
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        write_source(
            src_file,
            "/* ADDRESS: T 0x401000 */\nint a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION"}},
        )

        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        bindings = Mock(return_value=[(src_file, [_fake_ann(0x401000, 5, "a", "_a")])])
        monkeypatch.setattr(objdiff_project, "iter_source_bindings", bindings)
        out = tmp_path / "objdiff.json"
        r = runner.invoke(
            objdiff_project.app,
            ["--output", str(out), "--target-dir", str(tmp_path / "target")],
        )
        assert r.exit_code == 0
        bindings.assert_called_once_with(
            [src_file],
            target="T",
            metadata_dir=cfg.metadata_dir,
            project_root=getattr(cfg, "root", None),
            inventory_only=True,
        )
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["custom_make"] == "rebrew"
        assert doc["custom_args"] == ["build", "objdiff-driver", "T"]
        assert len(doc["units"]) == 1
        unit = doc["units"][0]
        assert unit["name"] == "funcs/a.c"
        assert unit["base_path"] == "build/objdiff/current/funcs/a.c.o"
        # Target object exists and is a valid COFF.
        target = Path(unit["target_path"])
        assert target.exists()
        assert struct.unpack_from("<H", target.read_bytes(), 0)[0] == 0x014C

    def test_target_object_keeps_trailing_padding_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The synthesized target holds every byte of the extent, ``int3`` tail included.

        objdiff compares it with the compiled object, which ends in the same
        bytes, so a trimmed target shows a diff on a matching function.
        """
        from bin_util import make_pe

        cfg = self._cfg(tmp_path)
        code = b"\x55\x8b\xec\x5d\xc3\xcc\xcc"
        cfg.target_binary.write_bytes(make_pe(code))
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: T 0x401000 */\nint a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION", "size": len(code)}},
        )
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        out = tmp_path / "objdiff.json"
        r = runner.invoke(
            objdiff_project.app,
            ["--output", str(out), "--target-dir", str(tmp_path / "target")],
        )
        assert r.exit_code == 0, r.output
        (unit,) = json.loads(out.read_text(encoding="utf-8"))["units"]
        obj = Path(unit["target_path"]).read_bytes()
        size, offset = struct.unpack_from("<II", obj, 20 + 16)
        assert obj[offset : offset + size] == code

    def test_extract_failure_skips_function_with_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One bad function must not abort the project: it is skipped with a
        warning while good functions still synthesize (binary_similarity
        `_load_side` parity)."""
        from rebrew.formats.binary_model import MAX_BINARY_SIZE

        cfg = self._cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\x55\x8b\xec\x5d\xc3"))
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        write_source(
            src_file,
            "/* ADDRESS: T 0x401000 */\nint a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION"}},
        )

        # The bad row's size is over the read cap, so extraction raises ValueError.
        monkeypatch.setattr(
            objdiff_project,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, **_kw: [
                (
                    src_file,
                    [
                        _fake_ann(0x401000, 5, "good", "_good"),
                        _fake_ann(0x402000, MAX_BINARY_SIZE + 1, "bad", "_bad"),
                    ],
                )
            ],
        )
        units = objdiff_project._synthesize_target_objects(cfg, tmp_path / "target")
        assert len(units) == 1
        obj = Path(units[0]["target_path"]).read_bytes()
        size, offset = struct.unpack_from("<II", obj, 20 + 16)
        assert obj[offset : offset + size] == b"\x55\x8b\xec\x5d\xc3"

    def test_build_entry_maps_object_to_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        src_file.write_text("int a(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        base = tmp_path / "build" / "objdiff" / "current" / "funcs" / "a.c.o"
        base.parent.mkdir(parents=True, exist_ok=True)
        calls: list[tuple] = []

        def _fake_compile(cfg_, source, cflags, workdir, **kw):
            calls.append((source, cflags, workdir, kw.get("obj_name")))
            return str(workdir / (kw.get("obj_name") or "x.o")), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: (None, ""),
        )
        from rebrew.app.main import app

        result = runner.invoke(app, ["build", "objdiff-driver", "T", str(base)])
        assert result.exit_code == 0, result.output
        assert len(calls) == 1
        assert calls[0][0] == src_file
        assert calls[0][3] == base.name

    def test_build_entry_splits_quoted_flags_like_test(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A quoted define stays one argument, as `rebrew test` passes it."""
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        flags: list[object] = []

        def _fake_compile(cfg_, source, cflags, workdir, **kw):
            flags.append(cflags)
            return str(workdir / kw["obj_name"]), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: (None, '/O2 /D "GREETING=hi there"'),
        )
        from rebrew.app.main import app

        base = tmp_path / "build" / "objdiff" / "current" / "a.c.o"
        result = runner.invoke(app, ["build", "objdiff-driver", "T", str(base)])
        assert result.exit_code == 0, result.output
        assert flags == [["/O2", "/D", "GREETING=hi there"]]

    def test_build_entry_refuses_parent_escape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An object path escaping the project must not name a source to compile.

        The shim stripped ``build/objdiff/current/`` and joined the rest onto
        reversed_dir with only an existence check, so a crafted base_path
        compiled a file outside the project.
        """
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        outside = tmp_path.parent / "outside.c"
        outside.write_text("int outside(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_to_obj",
            lambda *a, **kw: calls.append(a) or ("x.o", ""),
        )
        from rebrew.app.main import app

        result = runner.invoke(
            app, ["build", "objdiff-driver", "T", "build/objdiff/current/../../outside.c.o"]
        )
        assert result.exit_code == 2, result.output
        assert calls == []

    def test_build_entry_refuses_absolute_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An absolute base_path resolves as itself, so it must be contained too."""
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        outside = tmp_path / "outside.c"
        outside.write_text("int outside(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_to_obj",
            lambda *a, **kw: calls.append(a) or ("x.o", ""),
        )
        from rebrew.app.main import app

        result = runner.invoke(
            app, ["build", "objdiff-driver", "T", str(outside.with_suffix(".c.o"))]
        )
        assert result.exit_code == 2, result.output
        assert calls == []

    def test_build_entry_json_reports_the_object_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        (cfg.reversed_dir / "funcs" / "a.c").write_text(
            "int a(void){return 0;}\n", encoding="utf-8"
        )
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: (None, ""),
        )
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_to_obj",
            lambda cfg_, source, cflags, workdir, **kw: (str(workdir / kw["obj_name"]), ""),
        )
        from rebrew.app.main import app

        base = tmp_path / "build" / "objdiff" / "current" / "funcs" / "a.c.o"
        result = runner.invoke(app, ["build", "objdiff-driver", "T", str(base), "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == {"output": str(base)}
        assert result.stderr == ""

    def test_build_entry_json_error_names_the_escaping_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        from rebrew.app.main import app

        result = runner.invoke(
            app,
            [
                "build",
                "objdiff-driver",
                "T",
                "build/objdiff/current/../../outside.c.o",
                "--json",
            ],
        )
        assert result.exit_code == 2, result.output
        assert result.stdout == ""
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "failure"
        assert "source path escapes the project" in error["message"]

    @pytest.mark.parametrize("argv", [["-x"], ["-x", "base.o"]])
    def test_build_entry_names_an_unknown_option(self, argv: list[str]) -> None:
        """Stray flags are usage errors rather than target names."""
        from rebrew.app.main import app

        result = runner.invoke(app, ["build", "objdiff-driver", *argv])
        assert result.exit_code == 2
        assert "No such option: -x" in result.output

    def test_build_entry_uses_annotation_overrides(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The shim must resolve the file's own TOOLCHAIN/CFLAGS and module;
        passing empty strings compiled the base object with different flags
        than test/verify (objdiff showed a mismatch for an EXACT function)."""
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        write_source(
            src_file,
            "/* ADDRESS: T 0x1000 */\n\n\n\nint a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={
                "T.0x1000": {
                    "kind": "FUNCTION",
                    "size": 5,
                    "toolchain": "msvc-5.0",
                    "cflags": "/O1",
                }
            },
        )
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        base = tmp_path / "build" / "objdiff" / "current" / "funcs" / "a.c.o"
        base.parent.mkdir(parents=True, exist_ok=True)
        seen: dict[str, str] = {}
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg_, d, tool, cfl, mod: (
                seen.update(tool=tool, cflags=cfl, module=mod),
                ("msvc-5.0", "/O1"),
            )[1],
        )
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_to_obj",
            lambda cfg_, source, cflags, workdir, **kw: (str(workdir / kw["obj_name"]), ""),
        )
        from rebrew.app.main import app

        result = runner.invoke(app, ["build", "objdiff-driver", "T", str(base)])
        assert result.exit_code == 0, result.output
        assert seen == {"tool": "msvc-5.0", "cflags": "/O1", "module": "T"}

    def test_watch_patterns_follow_reversed_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The config's watch globs come from cfg.reversed_dir, not a literal
        ``src/``: a project under ``reversed/`` never triggered a rebuild."""
        cfg = self._cfg(tmp_path)
        cfg.reversed_dir = tmp_path / "reversed"
        cfg.reversed_dir.mkdir(exist_ok=True)
        cfg.target_binary.write_bytes(make_pe(b"\x55\x8b\xec\x5d\xc3"))
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        write_source(
            src_file,
            "/* ADDRESS: T 0x401000 */\nint a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr(
            objdiff_project, "require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            objdiff_project,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, **_kw: [
                (src_file, [_fake_ann(0x401000, 5, "a", "_a")])
            ],
        )
        out = tmp_path / "objdiff.json"
        r = runner.invoke(
            objdiff_project.app,
            ["--output", str(out), "--target-dir", str(tmp_path / "target")],
        )
        assert r.exit_code == 0
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert doc["watch_patterns"] == ["reversed/**/*.c", "reversed/**/*.h"]

    def test_watch_patterns_default_src_layout(self, tmp_path: Path) -> None:
        """The default src/ layout keeps the historical globs."""
        cfg = self._cfg(tmp_path)
        assert objdiff_project._watch_patterns(cfg) == ["src/**/*.c", "src/**/*.h"]


class TestSynthesizeOrdering(TestObjdiffProject):
    def test_out_of_va_order_functions_do_not_overlap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Annotations arrive in source order; a file listing a higher VA first
        must still synthesize (write_coff_object rejects decreasing offsets)."""
        cfg = self._cfg(tmp_path)
        body = b"\x55\x8b\xec\x5d\xc3"
        cfg.target_binary.write_bytes(make_pe(body.ljust(0x10, b"\xcc") + body))
        (cfg.reversed_dir / "funcs").mkdir(exist_ok=True)
        src_file = cfg.reversed_dir / "funcs" / "a.c"
        write_source(
            src_file,
            "/* ADDRESS: T 0x401010 */\nint b(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401010": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr(
            objdiff_project,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, **_kw: [
                (
                    src_file,
                    [_fake_ann(0x401010, 5, "b", "_b"), _fake_ann(0x401000, 5, "a", "_a")],
                )
            ],
        )
        units = objdiff_project._synthesize_target_objects(cfg, tmp_path / "target")
        assert len(units) == 1
        assert Path(units[0]["target_path"]).read_bytes()[:2] == b"\x4c\x01"


class TestMultiArchAndElfObjects:
    @pytest.mark.parametrize(
        ("arch", "expected_machine"),
        [
            ("x86_32", 0x014C),
            ("x86_64", 0x8664),
            ("arm32", 0x01C0),
            ("arm32-thumb", 0x01C4),
            ("thumb", 0x01C4),
            ("mips32", 0x0166),
            ("ppc32", 0x01F0),
        ],
    )
    def test_synthesize_coff_machine_follows_arch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, expected_machine: int
    ) -> None:
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            reversed_dir=tmp_path / "src",
            root=tmp_path,
            target_name="T",
            metadata_dir=tmp_path,
            source_ext=".c",
            module="T",
            arch=arch,
            format="pe",
        )
        cfg.reversed_dir.mkdir(exist_ok=True)
        cfg.target_binary.write_bytes(make_pe(b"\x00\x00\x00\x00"))
        src_file = cfg.reversed_dir / "a.c"
        src_file.write_text("int a(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, **_kw: [
                (src_file, [_fake_ann(0x401000, 4, "a", "a")])
            ],
        )
        units = objdiff_project._synthesize_target_objects(cfg, tmp_path / "target")
        assert len(units) == 1
        machine = struct.unpack_from("<H", Path(units[0]["target_path"]).read_bytes(), 0)[0]
        assert machine == expected_machine

    @pytest.mark.parametrize(
        ("arch", "pointer_size", "endian"),
        [
            ("mips32", 4, "big"),
            ("ppc32", 4, "big"),
            ("x86_64", 8, "little"),
        ],
    )
    def test_write_elf_object_roundtrip_via_lief(
        self, tmp_path: Path, arch: str, pointer_size: int, endian: str
    ) -> None:
        import lief

        path = tmp_path / f"{arch}.o"
        objdiff_project.write_elf_object(
            path,
            [("fn_a", 0, b"\x01\x02\x03\x04"), ("fn_b", 8, b"\x05\x06\x07\x08")],
            arch=arch,
            pointer_size=pointer_size,
            endian=endian,
        )
        elf = lief.ELF.parse(str(path))
        assert elf is not None
        assert elf.header.file_type == lief.ELF.Header.FILE_TYPE.REL
        assert elf.header.identity_data.name == ("MSB" if endian == "big" else "LSB")
        assert elf.header.identity_class.name == ("ELF64" if pointer_size == 8 else "ELF32")
        syms = {s.name: (s.value, s.size) for s in elf.symbols if s.name}
        assert syms["fn_a"] == (0, 4)
        assert syms["fn_b"] == (8, 4)

    def test_synthesize_elf_target_emits_elf_object(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import lief

        cfg = SimpleNamespace(
            target_binary=tmp_path / "game.elf",
            reversed_dir=tmp_path / "src",
            root=tmp_path,
            target_name="T",
            metadata_dir=tmp_path,
            source_ext=".c",
            module="T",
            arch="mips32",
            format="elf",
            pointer_size=4,
            endian="big",
        )
        cfg.reversed_dir.mkdir(exist_ok=True)
        cfg.target_binary.write_bytes(
            make_elf(
                bytes.fromhex("03e00008 00000000"),
                image_base=0x80000000,
                text_va=0x80001000,
                machine=8,
                endian=">",
            )
        )
        src_file = cfg.reversed_dir / "a.c"
        src_file.write_text("int a(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            objdiff_project,
            "iter_source_bindings",
            lambda sources, target=None, metadata_dir=None, project_root=None, **_kw: [
                (src_file, [_fake_ann(0x80001000, 8, "my_fn", "my_fn")])
            ],
        )
        units = objdiff_project._synthesize_target_objects(cfg, tmp_path / "target")
        assert len(units) == 1
        target = Path(units[0]["target_path"])
        assert target.read_bytes()[:4] == b"\x7fELF"
        elf = lief.ELF.parse(str(target))
        assert elf is not None
        assert elf.header.machine_type == lief.ELF.ARCH.MIPS
        assert any(s.name == "my_fn" and s.size == 8 for s in elf.symbols)
