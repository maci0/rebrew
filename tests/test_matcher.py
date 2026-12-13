"""Tests for rebrew.matcher core, compiler, scoring, and parsers."""

import re
import struct
from pathlib import Path
from typing import Any

import pytest

from rebrew.matcher import (
    diff_functions,
    generate_flag_combinations,
    list_obj_symbols,
    parse_obj_symbol_bytes,
    score_candidate,
)

# -------------------------
# COFF parser tests
# -------------------------


def _make_minimal_coff_obj(symbol_name: str, code: bytes) -> bytes:
    """Build a minimal valid COFF .obj with one .text section and one symbol."""
    # Section: .text
    sec_name = b".text\x00\x00\x00"
    raw_size = len(code)
    # Section header starts at offset 20 (after FILE_HEADER)
    raw_ptr = 20 + 40  # FILE_HEADER + 1 section header

    # Symbol table starts after raw data
    ptr_symtab = raw_ptr + raw_size

    # Build symbol name (8 bytes). If <= 8 chars, inline; else use string table.
    sym_name_bytes = symbol_name.encode("ascii")
    if len(sym_name_bytes) <= 8:
        sym_name_field = sym_name_bytes.ljust(8, b"\x00")
        string_table = struct.pack("<I", 4)  # empty string table (just size)
    else:
        # Long name: zeros(4) + offset into string table
        str_offset = 4  # right after the size field
        sym_name_field = b"\x00\x00\x00\x00" + struct.pack("<I", str_offset)
        str_data = sym_name_bytes + b"\x00"
        string_table = struct.pack("<I", 4 + len(str_data)) + str_data

    num_symbols = 1

    # IMAGE_FILE_HEADER
    file_header = struct.pack(
        "<HHIIIHH",
        0x14C,  # Machine: i386
        1,  # NumberOfSections
        0,  # TimeDateStamp
        ptr_symtab,  # PointerToSymbolTable
        num_symbols,  # NumberOfSymbols
        0,  # SizeOfOptionalHeader
        0,  # Characteristics
    )

    # Section header
    section_header = sec_name + struct.pack(
        "<IIIIIIHHI",
        0,  # VirtualSize
        0,  # VirtualAddress
        raw_size,  # SizeOfRawData
        raw_ptr,  # PointerToRawData
        0,  # PointerToRelocations
        0,  # PointerToLinenumbers
        0,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        0x60000020,  # Characteristics (CODE|EXECUTE|READ)
    )

    # Symbol table entry (18 bytes)
    symbol_entry = sym_name_field + struct.pack(
        "<IhHBB",
        0,  # Value (offset in section)
        1,  # SectionNumber (1-based)
        0x20,  # Type (function)
        2,  # StorageClass (EXTERNAL)
        0,  # NumberOfAuxSymbols
    )

    return file_header + section_header + code + symbol_entry + string_table


def test_parse_coff_obj_basic(tmp_path: Path) -> None:
    """Test COFF parser with a minimal synthetic .obj."""
    code = b"\x55\x8b\xec\x33\xc0\x5d\xc3"  # push ebp; mov ebp,esp; xor eax,eax; pop ebp; ret
    obj_data = _make_minimal_coff_obj("_myfunc", code)
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(obj_data)

    code_result, relocs = parse_obj_symbol_bytes(obj_path, "_myfunc")
    assert code_result is not None
    assert code_result == code
    assert relocs == {}  # the synthetic section carries no relocations


def test_parse_coff_obj_long_name(tmp_path: Path) -> None:
    """Test COFF parser with symbol name longer than 8 chars (string table)."""
    code = b"\xc2\x0c\x00"  # ret 0xC
    obj_data = _make_minimal_coff_obj("_DllMainCRTStartup@12", code)
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(obj_data)

    code_result, relocs = parse_obj_symbol_bytes(obj_path, "_DllMainCRTStartup@12")
    assert code_result is not None
    assert code_result == code


def test_parse_coff_obj_line_number_symbols_do_not_end_the_function(tmp_path: Path) -> None:
    """``.bf``/``.lf``/``.ef`` (an object built with COFF line numbers) are no
    boundary: ``.lf`` at offset 1 cut the function to its first byte."""
    from bin_util import make_coff_obj

    code = b"\xb8\x01\x00\x00\x00\xc3"  # mov eax, 1; ret
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(make_coff_obj(code, section_symbols=[(".bf", 0), (".lf", 1), (".ef", 6)]))

    code_result, _relocs = parse_obj_symbol_bytes(obj_path, "_myfunc")
    assert code_result == code + b"\x00\x00"  # the section's alignment padding


def test_parse_coff_obj_symbol_not_found(tmp_path: Path) -> None:
    """Test COFF parser returns None for missing symbol."""
    code = b"\xc3"
    obj_data = _make_minimal_coff_obj("_other", code)
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(obj_data)

    code_result, relocs = parse_obj_symbol_bytes(obj_path, "_nothere")
    assert code_result is None


def test_list_obj_symbols(tmp_path: Path) -> None:
    """Test listing symbols from a synthetic .obj."""
    code = b"\xc3"
    obj_data = _make_minimal_coff_obj("_myfunc", code)
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(obj_data)

    names = list_obj_symbols(obj_path)
    assert "_myfunc" in names


def test_list_obj_symbols_unparseable_coff_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A truncated COFF object warns instead of silently listing no symbols."""
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(b"hello world this is not an object file at all......")
    with caplog.at_level("WARNING"):
        assert list_obj_symbols(obj_path) == []
    assert "cannot detect object format" in caplog.text


def test_list_obj_symbols_unparseable_omf_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An OMF-detected object that fails to parse warns instead of silently listing none."""
    obj_path = tmp_path / "test.obj"
    # 0x88 with a plausible length detects as OMF, but holds no code record.
    obj_path.write_bytes(bytes([0x88, 0x04, 0x00, 0x00, 0xFF, 0xFF]))
    with caplog.at_level("WARNING"):
        assert list_obj_symbols(obj_path) == []
    assert "cannot parse OMF object" in caplog.text


def test_parse_coff_obj_trims_padding(tmp_path: Path) -> None:
    """Test that trailing 0xCC/0x90 is trimmed but not 0x00."""
    code = b"\x55\x8b\xec\xc2\x0c\x00\xcc\xcc\x90"
    obj_data = _make_minimal_coff_obj("_func", code)
    obj_path = tmp_path / "test.obj"
    obj_path.write_bytes(obj_data)

    code_result, relocs = parse_obj_symbol_bytes(obj_path, "_func")
    assert code_result is not None
    # Should keep 0x00 (part of ret 0xC) but trim 0xCC and 0x90
    assert code_result == b"\x55\x8b\xec\xc2\x0c\x00"


def test_parse_coff_obj_too_small(tmp_path: Path) -> None:
    """Test that files smaller than COFF header return None gracefully."""
    obj_path = tmp_path / "tiny.obj"
    obj_path.write_bytes(b"\x00" * 10)

    code, relocs = parse_obj_symbol_bytes(obj_path, "_func")
    assert code is None
    assert relocs is None


# -------------------------
# Flag sweep tests
# -------------------------


def test_generate_flag_combinations_basic() -> None:
    """Default sweep (targeted/msvc-6.0) is sorted, deduped, and exact.

    A ``len >= 2`` check passes on two arbitrary strings; pinning the
    count, order, empty baseline, and a known member catches a dropped
    or duplicated axis the sibling quick-tier pin cannot see here.
    """
    combos = generate_flag_combinations()
    assert isinstance(combos, list)
    assert all(isinstance(c, str) for c in combos)
    assert len(combos) == 1152
    assert len(set(combos)) == 1152
    assert combos == sorted(combos)
    assert combos[0] == ""
    assert "/Ox /Gr" in combos


def test_generate_flag_combinations_dedup() -> None:
    """Test that generated combinations have no duplicates."""
    combos = generate_flag_combinations()
    assert len(combos) == len(set(combos))


def test_generate_flag_combinations_max_limit() -> None:
    """Full-tier sampling must stay inside the memory bound.

    ``targeted < 2000`` also passes a ballooned targeted tier (1999) and
    never exercises the sampler that enforces ``_MAX_SWEEP_COMBOS``. The
    exact sampled count pins the step arithmetic; a regression that
    skipped sampling or used the wrong step would still look "bounded".
    """
    import warnings

    from rebrew.matcher.compiler import _MAX_SWEEP_COMBOS

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        combos = generate_flag_combinations(tier="full")
    # Missing this warning means sampling was skipped and the raw product leaked.
    assert any("memory bound" in str(w.message) for w in caught)
    assert len(combos) <= _MAX_SWEEP_COMBOS
    # 6,193,152 raw pairs, step 65 → 95,280 kept (see compiler warning).
    assert len(combos) == 95_280
    assert len(set(combos)) == 95_280


def test_generate_flag_combinations_full_axes() -> None:
    """Generated combos must cover the main MSVC6 sweep axes, not just /O*.

    Token membership, not substring: ``"/O" in joined`` passes on
    ``/Ox`` alone, and a glued ``/Gz/Oy`` token would satisfy both
    needles while handing the compiler an unparseable flag.
    """
    combos = generate_flag_combinations()
    tokens = {token for combo in combos for token in combo.split()}
    for needle in ("/G3", "/Gd", "/Gr", "/Gz", "/Oy", "/Op"):
        assert needle in tokens, f"expected flag axis {needle!r} in generated combos"
    assert "/Ox" in tokens
    assert tokens <= {
        "/G3",
        "/G4",
        "/G5",
        "/G6",
        "/GB",
        "/Gd",
        "/Gr",
        "/Gz",
        "/O1",
        "/O2",
        "/Od",
        "/Og",
        "/Op",
        "/Os",
        "/Ot",
        "/Ox",
        "/Oy",
        "/Oy-",
    }


# -------------------------
# diff_functions tests
# -------------------------


def test_diff_functions_identical() -> None:
    """Test diff with identical bytes produces all-match results."""
    code = b"\x55\x8b\xec\x33\xc0\x5d\xc3"
    result = diff_functions(code, code, as_dict=True)
    assert isinstance(result, dict)
    assert result["target_size"] == len(code)
    # push/mov/xor/pop/ret: five exact rows. ``exact == total > 0`` also
    # passes a truncated decode that still reported every surviving row exact.
    assert result["summary"] == {
        "exact": 5,
        "reloc": 0,
        "reg": 0,
        "structural": 0,
        "invalid": 0,
        "total": 5,
    }
    assert all(insn["match"] == "==" for insn in result["instructions"])


def test_diff_functions_different() -> None:
    """Test diff detects structural differences."""
    target = b"\x55\x8b\xec\x33\xc0\x5d\xc3"
    cand = b"\x55\x8b\xec\x8b\xc1\x5d\xc3"
    result = diff_functions(target, cand, as_dict=True)
    assert isinstance(result, dict)
    # xor eax,eax vs mov eax,ecx is the only structural row; ``structural > 0``
    # / a bare ``**`` membership check also pass mis-classifying a neighbour.
    assert [insn["match"] for insn in result["instructions"]] == [
        "==",
        "==",
        "**",
        "==",
        "==",
    ]
    assert result["summary"] == {
        "exact": 4,
        "reloc": 0,
        "reg": 0,
        "structural": 1,
        "invalid": 0,
        "total": 5,
    }


def test_diff_functions_summary_only_implies_as_dict(capsys: pytest.CaptureFixture[str]) -> None:
    """summary_only returns the counts dict without printing, even without as_dict."""
    code = b"\x55\x8b\xec\x33\xc0\x5d\xc3"
    result = diff_functions(code, code, summary_only=True)
    assert isinstance(result, dict)
    assert result["summary"] == {
        "exact": 5,
        "reloc": 0,
        "reg": 0,
        "structural": 0,
        "invalid": 0,
        "total": 5,
    }
    assert "mnemonics" in result
    assert "instructions" not in result
    assert capsys.readouterr().out == ""


def test_diff_functions_length_mismatch() -> None:
    """Test diff handles different lengths."""
    target = b"\x55\x8b\xec\xc3"
    cand = b"\x55\x8b\xec\x33\xc0\xc3"
    result = diff_functions(target, cand, as_dict=True)
    assert isinstance(result, dict)
    assert (result["target_size"], result["candidate_size"]) == (4, 6)
    # push/mov align; the extra xor shifts ret, so the tail rows differ.
    assert [insn["match"] for insn in result["instructions"]] == ["==", "==", "**", "**"]
    assert result["summary"]["exact"] == 2
    assert result["summary"]["structural"] == 2
    assert result["mnemonics"]["candidate"] == ["push", "mov", "xor", "ret"]


# -------------------------
# Score function tests
# -------------------------


def test_score_exact_match() -> None:
    """Test that identical bytes produce a low/perfect score."""
    code = b"\x55\x8b\xec\x33\xc0\x5d\xc3"
    sc = score_candidate(code, code)
    assert sc.length_diff == 0
    assert sc.byte_score == 0.0
    # Shorter than _PROLOGUE_LEN, so no bonus: the score is exactly zero.
    assert sc.prologue_bonus == 0.0
    assert sc.total == 0.0


def test_score_exact_match_takes_the_prologue_bonus() -> None:
    """Identical bytes past the prologue length earn the bonus in full."""
    from rebrew.matcher.scoring import _PROLOGUE_BONUS, _PROLOGUE_LEN

    code = bytes(range(_PROLOGUE_LEN)) * 2
    sc = score_candidate(code, code)
    assert sc.prologue_bonus == _PROLOGUE_BONUS
    assert sc.total == _PROLOGUE_BONUS


def test_score_empty_candidate() -> None:
    """Test scoring with empty candidate gives high total."""
    sc = score_candidate(b"\xc3", b"")
    assert sc.length_diff == 1
    # Empty candidate: 1 missing byte + full mnemonic miss. ``total > 0``
    # also passes a scorer that only charged the length term.
    assert (sc.byte_score, sc.mnemonic_score, sc.reloc_score) == (1.0, 100.0, 0.0)
    assert sc.total == 21003.0


class TestDiffFunctionsEdges:
    def test_identical_bytes_do_not_override_an_invalid_binding(self) -> None:
        code = b"\xe8\0\0\0\0\xc3"
        result = diff_functions(code, code, {1: "_callee"}, invalid_relocs=[1], as_dict=True)
        assert result is not None
        assert result["instructions"][0]["match"] == "XX"
        assert result["summary"]["structural"] == result["summary"]["invalid"] == 1

    def test_invalid_reloc_xx(self, capsys) -> None:
        from rebrew.matcher.scoring import diff_functions

        # Differing bytes inside a reloc window with an invalid reloc at offset 0
        # → "XX" classification in print mode; folded into structural in as_dict.
        target = b"\x55\x89\xe5\xc3"
        cand = b"\x57\x89\xe5\xc3"
        diff_functions(target, cand, reloc_offsets=[0], invalid_relocs=[0])
        out = capsys.readouterr().out
        assert re.search(r"(?:MS\s+|[│|]\s*)XX(?:\s|[│|])", out)
        result = diff_functions(target, cand, reloc_offsets=[0], invalid_relocs=[0], as_dict=True)
        assert result is not None
        # All three instructions overlap the invalid four-byte window.
        assert result["summary"]["structural"] == 3

    def test_reloc_normalized_not_invalid(self, capsys) -> None:
        """A differing reloc slot WITHOUT an invalid reloc marker shows the
        reloc-normalized marker (~~), not XX."""
        from rebrew.matcher.scoring import diff_functions

        target = b"\x55\x89\xe5\xc3"
        cand = b"\x57\x89\xe5\xc3"
        diff_functions(target, cand, reloc_offsets=[0], invalid_relocs=None)
        out = capsys.readouterr().out
        assert not re.search(r"(?:MS\s+|[│|]\s*)XX(?:\s|[│|])", out)
        assert re.search(r"(?:MS\s+|[│|]\s*)~~(?:\s|[│|])", out)

    def test_invalid_reloc_outside_code_still_normalized(self, capsys) -> None:
        """An invalid reloc entirely beyond the code does not mark any byte XX;
        the reloc-normalized comparison still shows ~~."""
        from rebrew.matcher.scoring import diff_functions

        target = b"\x55\x89\xe5\xc3"
        cand = b"\x57\x89\xe5\xc3"
        diff_functions(target, cand, reloc_offsets=[0], invalid_relocs=[100])
        out = capsys.readouterr().out
        assert not re.search(r"(?:MS\s+|[│|]\s*)XX(?:\s|[│|])", out)
        assert re.search(r"(?:MS\s+|[│|]\s*)~~(?:\s|[│|])", out)

    def test_build_invalid_reloc_mask_boundaries(self) -> None:
        from rebrew.matcher.scoring import _build_invalid_reloc_mask

        # Empty / None input → empty mask.
        assert _build_invalid_reloc_mask(b"\x00\x01\x02", None) == []
        assert _build_invalid_reloc_mask(b"\x00\x01\x02", []) == []

        # Pointer-size span at offset 0.
        assert _build_invalid_reloc_mask(b"abcd", [0]) == [True, True, True, True]

        # Negative offset cannot overlap the buffer (end clamps negative) →
        # all-False, no bytes wrongly marked.
        mask = _build_invalid_reloc_mask(b"abcd", [-5])
        assert mask == [False, False, False, False]

        # Offset entirely beyond the buffer → all-False mask (never True).
        mask = _build_invalid_reloc_mask(b"abcd", [100])
        assert mask == [False, False, False, False]

        # Partial overlap at the tail: offset 2 in a five-byte buffer marks offsets 2 through 4.
        mask = _build_invalid_reloc_mask(b"abcde", [2])
        assert mask == [False, False, True, True, True]

    def test_print_mode_output(self, capsys) -> None:
        from rebrew.matcher.scoring import diff_functions

        diff_functions(b"\x55\xc3", b"\x55\xc3")
        out = capsys.readouterr().out
        assert "Target" in out
        assert "== : exact match" in out
        assert "2 exact match(es)" in out

    def test_mismatches_only_filters(self, capsys) -> None:
        from rebrew.matcher.scoring import diff_functions

        diff_functions(b"\x55\xc3", b"\x90\xc3", mismatches_only=True)
        out = capsys.readouterr().out
        assert "** and XX lines only" in out


class TestDockerPathForwardsExtraIncludes:
    @pytest.mark.parametrize("profile", ["msvc-6.0", "gcc-14.2.0"])
    def test_temp_candidate_keeps_shared_headers(self, tmp_path, monkeypatch, profile) -> None:
        """Diff and GA candidates retain the shared root after staging their source."""
        from types import SimpleNamespace

        from rebrew.matcher.compiler import build_candidate_obj_only

        shared = tmp_path / "src"
        parent = shared / "Units" / "allocator"
        parent.mkdir(parents=True)
        (shared / "tracking.h").write_text("int tracked(void);\n")
        includes = [str(parent)]

        def compile_candidate(cfg, source, flags, workdir, **kwargs):
            assert source.read_text() == '#include "tracking.h"\nint f(void){return tracked();}\n'
            roots = [Path(p) for p in kwargs.get("extra_include_dirs", [])]
            assert any((p / "tracking.h").is_file() for p in roots)
            assert roots[0] == parent
            obj = workdir / "cand.obj"
            obj.write_bytes(_make_minimal_coff_obj("_f", b"\xc3"))
            return str(obj), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", compile_candidate)
        result = build_candidate_obj_only(
            '#include "tracking.h"\nint f(void){return tracked();}\n',
            "cl.exe",
            "",
            "/O2",
            "_f",
            profile=profile,
            cfg=SimpleNamespace(shared_dir=shared),
            extra_include_dirs=includes,
        )
        assert result.ok and result.obj_bytes == b"\xc3"
        assert includes == [str(parent)]

    def test_build_candidate_obj_only_passes_extra_include_dirs(self, monkeypatch) -> None:
        """The GA/diff docker path must forward the original source's parent
        dir so relative #includes resolve in the container (rebrew diff on
        relative-include functions was COMPILE_ERROR without it)."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        seen: dict[str, object] = {}

        def _fake_compile_to_obj(cfg, src, cflags, workdir, **kwargs):
            seen["extra"] = kwargs.get("extra_include_dirs")
            (workdir / "cand.obj").write_bytes(b"\x00" * 8)
            return str(workdir / "cand.obj"), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.parse_obj_symbol_and_relocs",
            lambda obj, sym: (b"\x00" * 8, {}, []),
        )
        res = build_candidate_obj_only(
            "int f(void){return 1;}",
            "cl.exe",
            "",
            "/O2",
            "_f",
            profile="msvc-6.0",
            extra_include_dirs=["/proj/src/server_c"],
        )
        assert res.ok is True
        assert seen.get("extra") == ["/proj/src/server_c"]


class TestRawCompilerCacheKey:
    def test_cache_key_tracks_compiler_binary_content(self, tmp_path, monkeypatch) -> None:
        """An in-place compiler upgrade must not be served the old binary's objects."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        compiler = tmp_path / "cc"
        compiler.write_bytes(b"compiler v1")
        keys: list[str] = []

        class _RecordingCache:
            def get(self, key: str) -> bytes | None:
                keys.append(key)
                return b"obj"

            def put(self, key: str, obj_bytes: bytes) -> None:
                raise AssertionError("cache hit expected")

            @property
            def volume(self) -> int:
                return 0

            @property
            def count(self) -> int:
                return 0

            def clear(self) -> None:
                keys.clear()

            def is_open(self) -> bool:
                return True

            def close(self) -> None:
                pass

            def stats(self) -> dict[str, int | float]:
                return {}

        monkeypatch.setattr(
            "rebrew.matcher.compiler.parse_obj_symbol_and_relocs",
            lambda obj, sym: (b"\xc3", {}, []),
        )

        def _build() -> None:
            res = build_candidate_obj_only(
                "int f(void){return 1;}",
                str(compiler),
                "",
                "/O2",
                "_f",
                cache=_RecordingCache(),
            )
            assert res.ok is True

        _build()
        _build()
        compiler.write_bytes(b"compiler v2, a different build")
        _build()
        assert keys[0] == keys[1]
        assert keys[2] != keys[1]

    @pytest.mark.parametrize("caller_env", [False, True])
    def test_compiler_sees_only_keyed_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caller_env: bool
    ) -> None:
        """Ambient CPATH/CL/INCLUDE would change the object without changing the key."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        for name in (
            "SOURCE_DATE_EPOCH",
            "DISPLAY",
            "XAUTHORITY",
            "WINEPREFIX",
            "WINEPATH",
            "TEMP",
            "TMP",
        ):
            monkeypatch.delenv(name, raising=False)
        for name in ("CPATH", "CL", "_CL_", "INCLUDE", "LIB", "TZ"):
            monkeypatch.setenv(name, "ambient")
        monkeypatch.setenv("PATH", "/usr/bin")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("TMPDIR", str(tmp_path))
        compiler = tmp_path / "cc"
        compiler.write_bytes(b"compiler")
        seen: list[dict[str, str]] = []

        def _run(cmd: list[str], **kwargs: Any) -> Any:
            seen.append(kwargs["env"])
            raise OSError("not run")

        monkeypatch.setattr("rebrew.matcher.compiler.run_process_group", _run)
        env = {"PATH": "/vc/bin", "INCLUDE": "/vc/include", "LIB": "/vc/lib", "CL": "/Od"}
        res = build_candidate_obj_only(
            "int f(void){return 1;}",
            str(compiler),
            "",
            "/O2",
            "_f",
            env=env if caller_env else None,
        )
        assert not res.ok
        expected = (
            {
                "PATH": "/vc/bin",
                "INCLUDE": "/vc/include",
                "LIB": "/vc/lib",
                "LC_ALL": "C",
                "TZ": "UTC0",
                "ZERO_AR_DATE": "1",
                "CCACHE_DISABLE": "1",
                "SCCACHE_DISABLE": "1",
            }
            if caller_env
            else {
                "PATH": "/usr/bin",
                "HOME": str(tmp_path),
                "TMPDIR": str(tmp_path),
                "LC_ALL": "C",
                "TZ": "UTC0",
                "ZERO_AR_DATE": "1",
                "CCACHE_DISABLE": "1",
                "SCCACHE_DISABLE": "1",
            }
        )
        # Workdir is a random temp dir: only its ``=.`` suffix is pinned.
        prefix_map = seen[0].pop("BUILD_PATH_PREFIX_MAP", "")
        assert prefix_map.endswith("=.")
        assert len(prefix_map) > 2
        assert seen == [expected]


class TestCandidateCompileCache:
    def test_image_backed_candidate_skips_the_disk_cache(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each candidate compiles from a fresh temp dir, which the key hashes,
        so a disk entry could never be read back and would only evict others."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        seen: dict[str, Any] = {}

        def _fake_compile_to_obj(
            cfg: Any, src: Path, cflags: list[str], workdir: Path, **kwargs: Any
        ) -> Any:
            seen.update(kwargs)
            (workdir / "cand.obj").write_bytes(b"\x00" * 8)
            return str(workdir / "cand.obj"), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.parse_obj_symbol_and_relocs",
            lambda obj, sym: (b"\x00" * 8, {}, []),
        )
        unused_cache: Any = object()
        res = build_candidate_obj_only(
            "int f(void){return 1;}",
            "cl.exe",
            "",
            "/O2",
            "_f",
            profile="msvc-6.0",
            cache=unused_cache,
        )
        assert res.ok
        assert seen["use_cache"] is False
        # Production omits ``cache`` (default None), so an ``is None`` check
        # passes even without the call. Pin the regression: the caller's
        # cache must not be forwarded, however the omission is spelled.
        assert seen.get("cache") is not unused_cache
