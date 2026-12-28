"""Tests for ``rebrew.binary.asm``: disasm, NASM conversion, inline C, batch extraction."""

from pathlib import Path
from shutil import which
from types import SimpleNamespace

import pytest
from cli_json import cli_payload
from source_util import write_source

from rebrew.binary.asm import (
    _parse_annotations,
    build_function_lookup,
    disasm_bytes,
    disassemble_to_nasm,
    generate_inline_c,
    verify_roundtrip,
)

# push ebp; mov ebp, esp; sub esp, 8; mov eax, 1; leave; ret
_CODE = bytes.fromhex("558bec83ec08b801000000c9c3")

# Real nasm on PATH: same host dep CI installs.  Without it, round-trip
# helpers return soft failures that look like product bugs (nasm_ok == 0).
requires_nasm = pytest.mark.skipif(
    which("nasm") is None,
    reason="nasm not on PATH (install nasm; CI and `make test` require it)",
)


def _cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True, exist_ok=True)
    defaults: dict = {
        "root": tmp_path,
        "target_name": "SERVER",
        "target_binary": tmp_path / "fake.dll",
        "reversed_dir": src,
        "metadata_dir": tmp_path,
        "module": "SERVER",
        "source_ext": ".c",
        "compiler_profile": "msvc",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestDisasmBytes:
    def test_basic(self) -> None:
        out = disasm_bytes(_CODE, 0x1000)
        # Exact listing: substring checks accept a truncated dump that still
        # contains ``55`` / ``push`` / the entry VA somewhere in the text.
        assert out == (
            "  00001000  55                    push   ebp\n"
            "  00001001  8bec                  mov    ebp, esp\n"
            "  00001003  83ec08                sub    esp, 8\n"
            "  00001006  b801000000            mov    eax, 1\n"
            "  0000100B  c9                    leave  \n"
            "  0000100C  c3                    ret    "
        )

    def test_capstone_missing_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys

        monkeypatch.setitem(sys.modules, "capstone", None)
        with pytest.raises(RuntimeError, match="capstone not installed"):
            disasm_bytes(_CODE, 0x1000)


class TestHexMode:
    def test_empty_extract_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A VA outside the binary image must error, not print an empty dump."""
        import typer

        from rebrew.binary.asm import _run_hex_mode

        cfg = _cfg(tmp_path)
        # _hex_view checks the binary exists before extracting; without this
        # file the test passes on "Binary not found", never reaching the
        # empty-extract branch it names.
        cfg.target_binary.write_bytes(b"MZ")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"")
        with pytest.raises(typer.Exit) as exc:
            _run_hex_mode(0x99999999, 16, cfg, False, False)
        assert exc.value.exit_code == 2
        assert "No code at VA 0x99999999" in exc.value.message  # type: ignore[attr-defined]


@requires_nasm
class TestDisassembleToNasm:
    def test_roundtrip_simple(self) -> None:
        src, stats = disassemble_to_nasm(_CODE, 0x1000, "my_func")
        assert stats["total_instructions"] == 6
        # Exact split for this corpus on the pinned nasm: `mov ebp, esp`
        # (0x8bec) is the one db fallback; the other five emit as NASM.
        assert stats["nasm_ok"] == 5
        assert stats["db_fallbacks"] == 1
        # Every instruction is accounted for as NASM or a db fallback:
        # a dropped instruction (neither emitted) passes the >= check.
        assert stats["nasm_ok"] + stats["db_fallbacks"] == stats["total_instructions"]
        assert "bits 32" in src
        assert "org 0x00001000" in src

    def test_verify_roundtrip(self) -> None:
        src, _ = disassemble_to_nasm(_CODE, 0x1000)
        passed, msg = verify_roundtrip(src, _CODE)
        assert passed is True, msg
        assert msg == f"PASS: all {len(_CODE)} B identical"


class TestGenerateInlineC:
    def test_msvc_default(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path, compiler_profile="msvc")
        out = generate_inline_c(b"\x55\x90", cfg, 0x1000, "_my_func")
        # Identity is not a marker line, and the string helper writes no TOML.
        assert "// FUNCTION:" not in out
        assert "// SIZE:" not in out
        assert "SOURCE:" not in out
        assert "ADDRESS:" in out
        assert "__declspec(naked) void my_func(void)" in out
        assert "__asm {" in out
        # Raw-byte emission: byte-exact by construction, no MASM syntax.
        assert "_emit 0x55" in out
        assert "_emit 0x90" in out
        # Mnemonics survive as comments.
        assert "/* push ebp */" in out
        assert not (tmp_path / "rebrew-functions.toml").exists()

    def test_comment_uses_the_target_arch(self, tmp_path: Path) -> None:
        """ARM bytes are not commented as x86. BL at 0x1000 targets 0x1010."""
        cfg = _cfg(tmp_path, arch="arm32")
        code = (0xEB000002).to_bytes(4, "little")
        out = generate_inline_c(code, cfg, 0x1000, "_f")
        assert "/* bl #0x1010 */" in out

    def test_gcc_clang(self) -> None:
        cfg = _cfg(Path("/tmp"), compiler_profile="clang-18.1.8")
        out = generate_inline_c(b"\xb8\x01\x00\x00\x00", cfg, 0x1000, None)
        assert "__asm__(" in out
        assert '".byte 0xb8, 0x01, 0x00, 0x00, 0x00' in out
        assert "func_00001000" in out  # default symbol fallback
        assert "// FUNCTION:" not in out
        assert "// SIZE:" not in out

    def test_naked_fenced_for_round_trip(self) -> None:
        """The naked reconstruction must sit behind the REBREW_ALLOW_NAKED
        fence: the exact-bytes branch for round-trip verification, an
        idiomatic C fallback for the comparison build.  Never a GA mutation."""
        cfg = _cfg(Path("/tmp"), compiler_profile="msvc")
        out = generate_inline_c(b"\xb8\x01\x00\x00\x00", cfg, 0x1000, "_my_func")
        assert "#ifdef REBREW_ALLOW_NAKED" in out
        assert "#else" in out
        assert "#endif" in out
        # naked only inside the guarded branch
        naked_idx = out.index("#ifdef REBREW_ALLOW_NAKED")
        else_idx = out.index("#else")
        endif_idx = out.index("#endif")
        assert "__declspec(naked)" in out[naked_idx:else_idx]
        assert "__declspec(naked)" not in out[else_idx:endif_idx]
        # fallback branch compiles as plain C
        assert "idiomatic C89 fallback" in out
        assert "void my_func(void)" in out

    def test_naked_gcc_attribute(self) -> None:
        cfg = _cfg(Path("/tmp"), compiler_profile="mingw-16.2.0")
        out = generate_inline_c(b"\xb8\x01\x00\x00\x00", cfg, 0x1000, None)
        assert "__attribute__((naked))" in out

    def test_decorated_symbol_is_a_c_name(self, tmp_path: Path) -> None:
        """A decorated symbol is emitted and recorded as the C name.

        ``lstrip("_")`` wrote ``void hook@@12(void)`` and stored that as
        the row name. ``@keeps@4`` and ``_sleepish@4`` kept their
        decoration. ``__foo`` became ``foo``. The stored symbol stays
        the linker spelling. A cdecl ``_foo`` is still ``foo``.
        """
        from rebrew.binary.asm import _record_inline_c_identity
        from rebrew.metadata.functions import get_entry

        cfg = _cfg(tmp_path, compiler_profile="msvc")
        code = b"\xc3"
        cases = (
            ("hook@@12", "hook"),
            ("@keeps@4", "keeps"),
            ("_sleepish@4", "sleepish"),
            ("__foo", "_foo"),
            ("_foo", "foo"),
        )
        for index, (symbol, want) in enumerate(cases):
            va = 0x1000 + index
            out = generate_inline_c(code, cfg, va, symbol)
            assert f"void {want}(void)" in out, symbol
            path = tmp_path / f"{want}_{index}.c"
            path.write_text(out, encoding="utf-8")
            _record_inline_c_identity(cfg, path, va, code, symbol)
            entry = get_entry(tmp_path, va, "SERVER")
            assert entry is not None
            assert entry["name"] == want, symbol
            assert entry["symbol"] == symbol

    def test_size_matches_emitted_bytes(self, tmp_path: Path) -> None:
        """The naked branch emits one byte per ``_emit``, and a file write
        records that count. The string itself has no SIZE line and no row."""
        from rebrew.binary.asm import _record_inline_c_identity
        from rebrew.metadata.functions import get_entry

        cfg = _cfg(tmp_path, compiler_profile="msvc")
        code = bytes.fromhex("558bec83ec08b801000000c9c3")  # _CODE
        out = generate_inline_c(code, cfg, 0x1000, "_f")
        assert "// SIZE:" not in out
        assert "// FUNCTION:" not in out
        emitted = sum(1 for line in out.splitlines() if "_emit 0x" in line)
        assert emitted == len(code)
        assert not (tmp_path / "rebrew-functions.toml").exists()

        path = tmp_path / "f.c"
        path.write_text(out, encoding="utf-8")
        _record_inline_c_identity(cfg, path, 0x1000, code, "_f")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["source"] == "naked"
        assert entry["kind"] == "FUNCTION"
        assert entry["name"] == "f"
        assert entry["symbol"] == "_f"
        assert entry["size"] == len(code)
        assert entry["file"] == "f.c"
        assert "status" not in entry

        # No project marker: the row is keyed TARGET, still FUNCTION.
        cfg.module = ""
        _record_inline_c_identity(cfg, path, 0x2000, code, "_f")
        target = get_entry(tmp_path, 0x2000, "TARGET")
        assert target["kind"] == "FUNCTION"
        assert target["name"] == "f"
        assert target["symbol"] == "_f"
        assert target["size"] == len(code)
        assert "status" not in target

    def test_batch_inline_c_writes_naked_skeletons(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--all --inline-c writes a naked skeleton per annotated function and
        records ``source = "naked"`` in the function store, the whole-binary
        byte-coverage baseline."""
        from rebrew.binary.asm import batch_extract_nasm

        cfg = _cfg(tmp_path)
        src_dir = cfg.reversed_dir
        src_dir.mkdir(parents=True, exist_ok=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: SERVER 0x10001000 */\n\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 8}},
        )
        write_source(
            src_dir / "g.c",
            "/* ADDRESS: SERVER 0x10002000 */\n\nint g(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION", "size": 6}},
        )
        code = bytes.fromhex("558bec83ec08")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda *a, **k: code,
        )
        out = tmp_path / "naked"
        batch_extract_nasm(cfg, out, inline_c=True)

        files = sorted(out.glob("*.c"))
        assert len(files) == 2
        text = files[0].read_text(encoding="utf-8")
        assert "SOURCE: naked" not in text
        assert "ADDRESS: SERVER" in text
        assert "// FUNCTION:" not in text
        assert "// SIZE:" not in text
        assert "_emit 0x55" in text
        assert "REBREW_ALLOW_NAKED" in text
        from rebrew.metadata.functions import get_entry

        # Both annotated functions become rows. Size is the extracted code,
        # symbol is the one parsed from the .c, name drops one leading _.
        for va, name, filename in (
            (0x10001000, "f", "f.c.10001000.c"),
            (0x10002000, "g", "g.c.10002000.c"),
        ):
            entry = get_entry(cfg.metadata_dir, va, "SERVER")
            assert entry["source"] == "naked"
            assert entry["kind"] == "FUNCTION"
            assert entry["name"] == name
            assert entry["symbol"] == f"_{name}"
            assert entry["size"] == len(code)
            assert entry["file"] == f"naked/{filename}"
            assert "status" not in entry  # A changed provider has no fresh byte verdict.
            assert entry["binding_history"][-1]["previous"]["status"] == "STUB"
        store = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "SERVER.0x10001000" in store
        assert "SERVER.0x10002000" in store

    def test_batch_inline_c_stubs_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary.asm import batch_extract_nasm

        cfg = _cfg(tmp_path)
        src_dir = cfg.reversed_dir
        src_dir.mkdir(parents=True, exist_ok=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: SERVER 0x10001000 */\n\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 8}},
        )
        write_source(
            src_dir / "g.c",
            "/* ADDRESS: SERVER 0x10002000 */\n\nint g(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION", "size": 6}},
        )
        from rebrew.metadata.functions import update_source_status

        # STATUS lives in rebrew-functions.toml now: f.c is EXACT (skipped by
        # stubs_only), g.c stays STUB.
        update_source_status(tmp_path, "EXACT", "SERVER", 0x10001000, force=True)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda *a, **k: bytes.fromhex("558bec83ec08"),
        )
        out = tmp_path / "naked"
        batch_extract_nasm(cfg, out, stubs_only=True, inline_c=True)
        # Only the STUB one: count alone also passes if stubs_only is
        # inverted and the EXACT f is written instead of g.
        files = sorted(out.glob("*.c"))
        assert [p.name for p in files] == ["g.c.10002000.c"]
        assert "0x10002000" in files[0].read_text(encoding="utf-8")
        assert "0x10001000" not in files[0].read_text(encoding="utf-8")


class TestParseAnnotations:
    def test_filters_statuses_and_sizes(self, tmp_path: Path) -> None:
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\n\n\nint f(void) { return 0; }\n/* ADDRESS: SERVER 0x2000 */\nint g(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "FUNCTION", "size": 10},
                "SERVER.0x2000": {"kind": "FUNCTION"},
            },
        )
        results = _parse_annotations(src, metadata_dir=tmp_path)
        assert len(results) == 1
        assert results[0]["va"] == 0x1000
        assert results[0]["size"] == 10

    def test_metadata_dir_passthrough(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_source_status

        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        update_source_status(tmp_path, "STUB", "SERVER", 0x1000)
        update_field_guard = __import__("rebrew.metadata.functions", fromlist=["update_field"])
        update_field_guard.update_field(tmp_path, 0x1000, "size", 12, "SERVER")
        results = _parse_annotations(src, metadata_dir=tmp_path)
        assert len(results) == 1
        assert results[0]["size"] == 12
        assert results[0]["status"] == "STUB"


class TestBuildFunctionLookup:
    def test_from_sources_and_ghidra(self, tmp_path: Path) -> None:
        import json

        from rebrew.config import FUNCTION_STRUCTURE_JSON

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / FUNCTION_STRUCTURE_JSON).write_text(
            json.dumps([{"va": "0x1000", "name": "ghidra_fn", "size": 10}]),
            encoding="utf-8",
        )
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x2000 */\n\nint local_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "FUNCTION", "symbol": "_local_fn"}},
        )
        lookup = build_function_lookup(cfg)  # type: ignore[arg-type]
        assert lookup[0x1000] == ("ghidra_fn", "")
        assert lookup[0x2000] == ("local_fn", "STUB")

    def test_bad_file_skipped(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        # A .c file that raises OSError on read (directory named *.c).
        (cfg.reversed_dir / "bad.c").mkdir()
        lookup = build_function_lookup(cfg)  # type: ignore[arg-type]
        assert lookup == {}


class TestBatchExtractNasm:
    def test_batch_writes_asm_files(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.binary.asm import batch_extract_nasm

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\n\n\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 12}},
        )
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: _CODE)
        out_dir = tmp_path / "nasm"
        result = batch_extract_nasm(cfg, out_dir, verify_flag=True)  # type: ignore[arg-type]
        # Multi-function sources share a stem: output names carry the VA.
        out_file = out_dir / "f.c.00001000.asm"
        assert out_file.exists()
        assert result["total"] == 1
        assert result["written"] == 1
        assert result["ok"] + result["failed"] == 1
        assert result["skipped"] == 0
        assert result["files"] == [str(out_file)]
        # The written file is the NASM disassembly of the extracted bytes,
        # not an empty/truncated placeholder a broken extractor could leave.
        text = out_file.read_text(encoding="utf-8")
        assert "bits 32" in text
        # ``push ebp`` alone would pass with every remaining instruction
        # missing; the file must carry the whole extracted function.
        for mnemonic in ("push ebp", "sub esp", "mov eax", "leave", "ret"):
            assert mnemonic in text, mnemonic

    def test_batch_skips_stubs_only_filter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary.asm import batch_extract_nasm

        cfg = _cfg(tmp_path)
        # write_source defaults status to STUB, which stubs_only would admit;
        # an EXACT entry is the non-STUB case the filter must reject.
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\n\n\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 12, "status": "EXACT"}},
        )
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: _CODE)
        out_dir = tmp_path / "nasm"
        result = batch_extract_nasm(cfg, out_dir, stubs_only=True)  # type: ignore[arg-type]
        # Non-STUB entry is filtered out entirely: no VA-suffixed file, no
        # bare-stem file, and the payload reports zero selected entries.
        assert result["total"] == 0
        assert result["files"] == []
        assert not (out_dir / "f.c.00001000.asm").exists()
        assert not (out_dir / "f.c.asm").exists()
        assert list(out_dir.glob("*.asm")) == []

    def test_batch_extraction_error_skips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary.asm import batch_extract_nasm

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\n\n\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 12}},
        )

        def _none(*a: object, **k: object) -> None:
            return None

        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", _none)
        out_dir = tmp_path / "nasm"
        result = batch_extract_nasm(cfg, out_dir)  # type: ignore[arg-type]
        assert result["total"] == 1
        assert result["skipped"] == 1
        assert result["ok"] == 0
        assert result["written"] == 0
        assert result["files"] == []
        assert not (out_dir / "f.c.00001000.asm").exists()
        assert not (out_dir / "f.c.asm").exists()
        assert list(out_dir.glob("*.asm")) == []


class TestBatchOutDirResolution:
    """--out-dir in batch mode must resolve against the project root, not the
    CWD (running from a project subdirectory must not leak output there)."""

    def _setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
        captured: dict[str, object] = {}

        def fake_require_config(target=None, json_mode=False):
            return SimpleNamespace(root=tmp_path, target_binary=tmp_path / "x.dll")

        def fake_batch(
            cfg, out_dir, verify_flag=False, stubs_only=False, inline_c=False, dry_run=False
        ):
            captured["out_dir"] = out_dir
            return {"verify_exit": 0}

        monkeypatch.setattr("rebrew.binary.asm.require_config", fake_require_config)
        monkeypatch.setattr("rebrew.binary.asm.batch_extract_nasm", fake_batch)
        return captured

    def test_relative_out_dir_resolves_against_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary.asm import app

        captured = self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["batch", "--output", "output/asm"])
        assert result.exit_code == 0
        assert captured["out_dir"] == tmp_path / "output" / "asm"

    def test_default_out_dir_resolves_against_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary.asm import app

        captured = self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["batch"])
        assert result.exit_code == 0
        assert captured["out_dir"] == tmp_path / "output" / "asm"

    def test_absolute_out_dir_unchanged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary.asm import app

        captured = self._setup(tmp_path, monkeypatch)
        out_dir = tmp_path / "elsewhere" / "nasm"
        result = CliRunner().invoke(app, ["batch", "--output", str(out_dir)])
        assert result.exit_code == 0
        assert captured["out_dir"] == out_dir


class TestHexModeTruncation:
    def test_short_extract_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
    ) -> None:
        """Requesting more bytes than the image holds must warn and report
        truncated in JSON, not silently return a short dump."""
        import json

        from capstone import CS_ARCH_X86, CS_MODE_32

        from rebrew.binary.asm import _run_hex_mode

        cfg = _cfg(tmp_path, capstone_arch=CS_ARCH_X86, capstone_mode=CS_MODE_32)
        (tmp_path / "fake.dll").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )
        _run_hex_mode(0x1000, 100, cfg, False, True)  # requested 100, got 8
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert payload["truncated"] is True
        assert payload["requested_size"] == 100
        assert payload["size"] == 8
        assert "warning" in captured.err


# ---------------------------------------------------------------------------
# Stale function-list size: warn + extend (or warn-only with explicit --size)
# ---------------------------------------------------------------------------


class TestStaleSizeWarning:
    """A stale function-list size truncates the dump mid-instruction and
    breaks calling-convention inference: `rebrew binary asm show` must warn and extend
    (default size) or warn only (explicit --size)."""

    _PROJECT_TOML = """\
[project]
name = "stale-probe"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/SERVER"
bin_dir = "bin/SERVER"
source_ext = ".c"
module = "SERVER"

[compiler]
profile = "mingw-16.2.0"
runner = ""
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
"""

    def _project(self, tmp_path: Path) -> Path:
        from bin_util import make_pe

        root = tmp_path / "project"
        (root / "original").mkdir(parents=True)
        (root / "src" / "SERVER").mkdir(parents=True)
        (root / "bin" / "SERVER").mkdir(parents=True)
        # 64 bytes of real (non-padding) code so a 60-byte dump extracts
        # cleanly and is not trimmed away as linker padding.
        code = bytes.fromhex("558bec83ec08b801000000c9c3") * 4
        (root / "original" / "mini_pe.exe").write_bytes(make_pe(code, text_va=0x1000))
        (root / "rebrew-project.toml").write_text(self._PROJECT_TOML, encoding="utf-8")
        # No functions.txt → effective size falls back to 32.
        return root

    def test_default_size_extends_and_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        # The real function runs past the declared size.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            # Mirror the real signature: with_kind=True returns (extent, kind).
            lambda *a, **k: (60, "ret") if k.get("with_kind") else 60,
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["stale_size"] is True
        assert payload["requested_size"] == 32  # the stale default
        assert payload["size"] == 60  # extended dump
        assert "stale" in result.stderr

    def test_explicit_size_warns_but_honors_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            # Mirror the real signature: with_kind=True returns (extent, kind).
            lambda *a, **k: (60, "ret") if k.get("with_kind") else 60,
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(
            app, ["binary", "asm", "show", "0x401000", "--size", "10", "--json"]
        )
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["stale_size"] is False  # explicit --size honored
        assert payload["requested_size"] == 10
        assert payload["size"] == 10
        assert "may be stale" in result.stderr

    def test_negative_size_errors_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A negative --size must error cleanly instead of surfacing as the
        misleading 'No code at VA ... outside the binary image' (the negative
        length made extract_raw_bytes return nothing for a valid VA)."""
        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        monkeypatch.chdir(root)
        result = CliRunner().invoke(
            app, ["binary", "asm", "show", "0x401000", "--size", "-5", "--json"]
        )
        assert result.exit_code == 2
        assert "--size must be a positive integer" in result.output
        assert "outside the binary image" not in result.output

    def test_accurate_size_no_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        # Extent EQUAL to the declared size → nothing stale.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda *a, **k: (32, "ret") if k.get("with_kind") else 32,
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["stale_size"] is False
        assert "stale" not in result.stderr

    def test_declared_size_past_code_is_truncated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A declared size larger than the walked extent is padding, not code.

        Regression on guild-rebrew: a function-list size is a gap to
        the NEXT entry, so it can overrun into inter-function padding.  Decoding
        that padding is not harmless when it is 0x09, which disassembles as
        ``or dword ptr [ecx], ecx`` -- it inflated
        CrashDumpUnhandledExceptionFilter from 673 instructions to 724 and made
        the function look like it used a different calling convention.
        """

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        # Declared window is 32; the code really ends at 16.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda *a, **k: (16, "ret") if k.get("with_kind") else 16,
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["size"] == 16
        assert payload["stale_size"] is True

    def test_jmp_terminated_walk_does_not_truncate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A `jmp` terminator may be a loop branch, so it must NOT truncate.

        The walk stops at the first terminator, so a mid-function `jmp` yields a
        smaller extent than the truth.  Truncating to it would cut the dump
        short, which is worse than the padding it was meant to remove.
        """

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda *a, **k: (16, "jmp") if k.get("with_kind") else 16,
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["size"] == 32  # declared size kept

    def test_non_x86_skips_extent_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        toml = self._PROJECT_TOML.replace('arch = "x86_32"', 'arch = "x86_16"')
        (root / "rebrew-project.toml").write_text(toml, encoding="utf-8")
        calls: list[object] = []

        def _boom(*a, **k):
            calls.append(a)  # would raise for a 16-bit target if called
            raise AssertionError("extent check must not run for non-x86_32")

        monkeypatch.setattr("rebrew.formats.binary_loader.function_extent_from_disasm", _boom)
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert result.exit_code == 0, result.stdout
        payload = cli_payload(result)
        assert payload["stale_size"] is False
        assert calls == []  # never invoked

    @pytest.mark.parametrize(
        ("arch", "convention"), [("x86_32", "cdecl"), ("x86_64", "unknown"), ("arm64", "unknown")]
    )
    def test_only_32_bit_x86_has_a_cdecl(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, convention: str
    ) -> None:
        """A plain ``ret`` ends every x86-64 and ARM64 function; both read cdecl."""
        from typer.testing import CliRunner

        from rebrew.app.main import app

        root = self._project(tmp_path)
        toml = self._PROJECT_TOML.replace('arch = "x86_32"', f'arch = "{arch}"')
        (root / "rebrew-project.toml").write_text(toml, encoding="utf-8")
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000"])
        assert result.exit_code == 0, result.output
        assert ("Calling convention: cdecl" in result.stderr) is (convention == "cdecl")
        assert "Calling convention: unknown" not in result.stderr
        result = CliRunner().invoke(app, ["binary", "asm", "show", "0x401000", "--json"])
        assert cli_payload(result)["calling_convention"] == convention


class TestHexDisassembly:
    """``hex_disassembly()`` is the importable form of ``rebrew binary asm show --format hex``."""

    def test_returns_the_cli_listing(self, tmp_path: Path) -> None:
        from bin_util import make_pe

        from rebrew.binary.asm import hex_disassembly
        from rebrew.config import ProjectConfig

        code = bytes.fromhex("b801000000c3")  # mov eax, 1; ret
        binary = tmp_path / "original" / "target.exe"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(make_pe(code, text_va=0x1000))
        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = ProjectConfig(
            root=tmp_path,
            target_binary=binary,
            reversed_dir=src,
            module="SERVER",
        )
        text = hex_disassembly(cfg, 0x401000, len(code))
        lines = text.splitlines()
        assert lines[0].startswith("  0x00401000:  b801000000")
        assert "mov" in lines[0]
        assert lines[-1].strip().endswith("ret")
        assert text.endswith("\n")

    def test_arm_bl_annotates_the_callee(self, tmp_path: Path) -> None:
        """An ARM BL prints ``#0x``. The callee name still has to be annotated."""
        import json

        from bin_util import make_pe

        from rebrew.binary.asm import hex_disassembly
        from rebrew.config import ProjectConfig

        # BL at 0x401000, imm 2: target = 0x401000 + 8 + 8 = 0x401010.
        code = (0xEB000002).to_bytes(4, "little")
        binary = tmp_path / "original" / "target.exe"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(make_pe(code, text_va=0x1000))
        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        (src / "function_structure.json").write_text(
            json.dumps([{"va": 0x401010, "size": 4, "name": "callee"}]),
            encoding="utf-8",
        )
        cfg = ProjectConfig(
            root=tmp_path,
            target_binary=binary,
            reversed_dir=src,
            module="SERVER",
            arch="arm32",
        )
        text = hex_disassembly(cfg, 0x401000, len(code))
        assert "bl" in text
        assert "; callee" in text

    def test_hex_dump_renders_nonprintable_as_dot(self) -> None:
        from rebrew.binary.asm import _hex_dump_text

        text = _hex_dump_text(b"\x55\x89\xe5AB\x7f\x80", 0x1000)
        assert text == "  0x00001000:  55 89 e5 41 42 7f 80                              U..AB..\n"

    def test_missing_binary_raises(self, tmp_path: Path) -> None:
        from rebrew.binary.asm import hex_disassembly
        from rebrew.config import ProjectConfig

        cfg = ProjectConfig(
            root=tmp_path,
            target_binary=tmp_path / "absent.exe",
            reversed_dir=tmp_path,
        )
        with pytest.raises(FileNotFoundError, match="Binary not found"):
            hex_disassembly(cfg, 0x401000, 4)
